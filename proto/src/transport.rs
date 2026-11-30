//! Outbound mutual TLS on `127.0.0.1` with SPKI pinning.
//!
//! There is no constructor that skips certificate verification. Client
//! authentication is mandatory on every acceptor. The socket address type only
//! names the loopback interface.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::relay::{OpaquePayload, RoutingMetadata};
use crate::{DeviceId, OrgId, RendezvousId};

/// The only address this module binds or dials.
pub const LOOPBACK_V4: &str = "127.0.0.1";

/// Leading bytes of an encoded [`WireFrame`] body.
pub const FRAME_MAGIC: &[u8; 4] = b"ENK1";

/// Body version stored after the magic.
pub const FRAME_VERSION: u8 = 1;

/// Largest opaque payload accepted on a frame.
pub const MAX_FRAME_PAYLOAD: usize = 1024 * 1024;

const MAX_FRAME_BYTES: usize = MAX_FRAME_PAYLOAD + 512;

/// SHA-256 of a peer certificate SubjectPublicKeyInfo.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpkiPin([u8; 32]);

impl std::fmt::Debug for SpkiPin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("SpkiPin")
            .field(&hex_pin(&self.0))
            .finish()
    }
}

impl SpkiPin {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// DNS name plus the server SPKI a dialer will accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerPin {
    dns_name: String,
    spki: SpkiPin,
}

impl ServerPin {
    pub fn new(dns_name: impl Into<String>, spki: SpkiPin) -> Result<Self, TransportError> {
        let dns_name = dns_name.into();
        match ServerName::try_from(dns_name.clone()) {
            Ok(ServerName::DnsName(_)) => Ok(Self { dns_name, spki }),
            _ => Err(TransportError::Identity(
                "server pin requires a DNS name".into(),
            )),
        }
    }

    pub fn dns_name(&self) -> &str {
        &self.dns_name
    }

    pub fn spki(&self) -> SpkiPin {
        self.spki
    }
}

/// One or more client SPKIs an acceptor will accept. An empty set cannot be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPinSet {
    pins: Vec<SpkiPin>,
}

impl ClientPinSet {
    pub fn new(pins: Vec<SpkiPin>) -> Result<Self, TransportError> {
        if pins.is_empty() {
            return Err(TransportError::Unpinned);
        }
        Ok(Self { pins })
    }

    pub fn only(pin: SpkiPin) -> Self {
        Self { pins: vec![pin] }
    }

    fn contains(&self, pin: &SpkiPin) -> bool {
        self.pins.iter().any(|candidate| candidate == pin)
    }
}

/// Certificate and PKCS#8 key presented during mutual TLS.
#[derive(Clone)]
pub struct CertifiedIdentity {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    spki: SpkiPin,
}

impl std::fmt::Debug for CertifiedIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CertifiedIdentity")
            .field("spki", &self.spki)
            .finish_non_exhaustive()
    }
}

impl CertifiedIdentity {
    pub fn from_der(
        certificate_der: Vec<u8>,
        private_key_pkcs8: Vec<u8>,
    ) -> Result<Self, TransportError> {
        let cert = CertificateDer::from(certificate_der.clone());
        let spki = spki_of(&cert).map_err(identity_err)?;
        if private_key_pkcs8.is_empty() {
            return Err(TransportError::Identity("empty private key".into()));
        }
        Ok(Self {
            cert_der: certificate_der,
            key_der: private_key_pkcs8,
            spki,
        })
    }

    pub fn spki(&self) -> SpkiPin {
        self.spki
    }

    fn certs(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

/// Loopback port. The address is always [`LOOPBACK_V4`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackAddr {
    port: u16,
}

impl LoopbackAddr {
    pub fn new(port: u16) -> Self {
        Self { port }
    }

    pub fn port(self) -> u16 {
        self.port
    }

    fn socket(self) -> SocketAddr {
        SocketAddr::from((loopback_ip(), self.port))
    }
}

impl std::fmt::Display for LoopbackAddr {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{LOOPBACK_V4}:{}", self.port)
    }
}

/// TCP listener bound to [`LOOPBACK_V4`].
pub struct LoopbackListener {
    listener: TcpListener,
}

impl LoopbackListener {
    pub async fn accept_pinned(
        &self,
        identity: &CertifiedIdentity,
        clients: &ClientPinSet,
    ) -> Result<MutualStream, TransportError> {
        let (tcp, peer) = self.listener.accept().await.map_err(io_err)?;
        if peer.ip() != IpAddr::V4(loopback_ip()) {
            return Err(TransportError::NotLoopback);
        }
        let config = server_config(identity, clients)?;
        let stream = TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .map_err(map_tls)?;
        Ok(MutualStream { stream })
    }
}

/// Mutual TLS stream. Frames are length-prefixed [`WireFrame`] values.
pub struct MutualStream {
    stream: tokio_rustls::server::TlsStream<TcpStream>,
}

impl std::fmt::Debug for MutualStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MutualStream")
    }
}

/// Dialed side of a mutual TLS session.
pub struct ClientStream {
    stream: tokio_rustls::client::TlsStream<TcpStream>,
}

impl std::fmt::Debug for ClientStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ClientStream")
    }
}

impl ClientStream {
    pub async fn connect(
        addr: LoopbackAddr,
        identity: &CertifiedIdentity,
        server: &ServerPin,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(addr.socket()).await.map_err(io_err)?;
        let config = client_config(identity, server)?;
        let name = server_name(&server.dns_name)?;
        let stream = TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(map_tls)?;
        Ok(Self { stream })
    }
}

impl ClientStream {
    pub async fn write_frame(&mut self, frame: &WireFrame) -> Result<(), TransportError> {
        write_frame(&mut self.stream, frame).await
    }

    pub async fn read_frame(&mut self) -> Result<WireFrame, TransportError> {
        read_frame(&mut self.stream).await
    }
}

impl MutualStream {
    pub async fn write_frame(&mut self, frame: &WireFrame) -> Result<(), TransportError> {
        write_frame(&mut self.stream, frame).await
    }

    pub async fn read_frame(&mut self) -> Result<WireFrame, TransportError> {
        read_frame(&mut self.stream).await
    }
}

/// Bind an ephemeral port on [`LOOPBACK_V4`].
pub async fn bind_loopback() -> Result<(LoopbackListener, LoopbackAddr), TransportError> {
    bind_loopback_port(0).await
}

/// Bind `port` on [`LOOPBACK_V4`]. Port `0` asks the kernel for an ephemeral port.
///
/// There is no bind function for any other address.
pub async fn bind_loopback_port(
    port: u16,
) -> Result<(LoopbackListener, LoopbackAddr), TransportError> {
    let listener = TcpListener::bind(LoopbackAddr::new(port).socket())
        .await
        .map_err(io_err)?;
    let bound = listener.local_addr().map_err(io_err)?;
    if bound.ip() != IpAddr::V4(loopback_ip()) {
        return Err(TransportError::NotLoopback);
    }
    Ok((
        LoopbackListener { listener },
        LoopbackAddr::new(bound.port()),
    ))
}

/// What a frame is for. The relay forwards `Data` and may answer with `Denied`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Data = 1,
    Ack = 2,
    Denied = 3,
}

impl FrameKind {
    fn from_byte(byte: u8) -> Result<Self, TransportError> {
        match byte {
            1 => Ok(Self::Data),
            2 => Ok(Self::Ack),
            3 => Ok(Self::Denied),
            _ => Err(TransportError::Frame),
        }
    }
}

/// Metadata the relay may read, plus an opaque payload it must not interpret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub kind: FrameKind,
    pub metadata: RoutingMetadata,
    pub payload: OpaquePayload,
}

impl WireFrame {
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(TransportError::Frame);
        }
        let mut out = Vec::new();
        out.extend_from_slice(FRAME_MAGIC);
        out.push(FRAME_VERSION);
        out.push(self.kind as u8);
        write_token(&mut out, self.metadata.org_id.as_str())?;
        write_token(&mut out, self.metadata.session_id.as_str())?;
        write_token(&mut out, self.metadata.source.as_str())?;
        write_token(&mut out, self.metadata.destination.as_str())?;
        let len = u32::try_from(self.payload.len()).map_err(|_| TransportError::Frame)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.payload.as_slice());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() < FRAME_MAGIC.len() + 2 {
            return Err(TransportError::Frame);
        }
        if &bytes[..4] != FRAME_MAGIC.as_slice() || bytes[4] != FRAME_VERSION {
            return Err(TransportError::Frame);
        }
        let kind = FrameKind::from_byte(bytes[5])?;
        let mut cursor = 6;
        let org_id =
            OrgId::new(read_token(bytes, &mut cursor)?).map_err(|_| TransportError::Frame)?;
        let session_id = RendezvousId::new(read_token(bytes, &mut cursor)?)
            .map_err(|_| TransportError::Frame)?;
        let source =
            DeviceId::new(read_token(bytes, &mut cursor)?).map_err(|_| TransportError::Frame)?;
        let destination =
            DeviceId::new(read_token(bytes, &mut cursor)?).map_err(|_| TransportError::Frame)?;
        if bytes.len() < cursor + 4 {
            return Err(TransportError::Frame);
        }
        let len = u32::from_be_bytes(
            bytes[cursor..cursor + 4]
                .try_into()
                .map_err(|_| TransportError::Frame)?,
        ) as usize;
        cursor += 4;
        if len > MAX_FRAME_PAYLOAD || bytes.len() != cursor + len {
            return Err(TransportError::Frame);
        }
        Ok(Self {
            kind,
            metadata: RoutingMetadata {
                org_id,
                session_id,
                source,
                destination,
            },
            payload: OpaquePayload::new(bytes[cursor..].to_vec()),
        })
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum TransportError {
    #[error("loopback socket failed: {0}")]
    Io(Box<str>),
    #[error("mutual tls handshake failed: {0}")]
    Handshake(Box<str>),
    #[error("peer certificate did not match the pin")]
    PinMismatch,
    #[error("peer certificate name did not match the pin")]
    NameMismatch,
    #[error("frame was malformed or too large")]
    Frame,
    #[error("address was not 127.0.0.1")]
    NotLoopback,
    #[error("local identity was rejected: {0}")]
    Identity(Box<str>),
    #[error("client pin set was empty")]
    Unpinned,
}

struct PinServerVerifier {
    expected_name: String,
    pin: SpkiPin,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for PinServerVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinServerVerifier")
            .field("expected_name", &self.expected_name)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        let spki = spki_of(end_entity)?;
        if spki != self.pin {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        match server_name {
            ServerName::DnsName(name) if name.as_ref() == self.expected_name => {
                Ok(ServerCertVerified::assertion())
            }
            _ => Err(Error::InvalidCertificate(CertificateError::NotValidForName)),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct PinClientVerifier {
    pins: ClientPinSet,
    hints: Vec<rustls::DistinguishedName>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for PinClientVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinClientVerifier")
            .field("pins", &self.pins)
            .finish_non_exhaustive()
    }
}

impl ClientCertVerifier for PinClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        let spki = spki_of(end_entity)?;
        if self.pins.contains(&spki) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(
    identity: &CertifiedIdentity,
    server: &ServerPin,
) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinServerVerifier {
        expected_name: server.dns_name.clone(),
        pin: server.spki,
        provider: Arc::clone(&provider),
    });
    // rustls names the custom-verifier builder `dangerous`. The verifier above
    // still fail-closes unless the leaf SPKI and DNS name both match the pin.
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(identity_err)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(identity.certs(), identity.key())
        .map_err(identity_err)?;
    Ok(Arc::new(config))
}

fn server_config(
    identity: &CertifiedIdentity,
    clients: &ClientPinSet,
) -> Result<Arc<ServerConfig>, TransportError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinClientVerifier {
        pins: clients.clone(),
        hints: Vec::new(),
        provider: Arc::clone(&provider),
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(identity_err)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.certs(), identity.key())
        .map_err(identity_err)?;
    Ok(Arc::new(config))
}

fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn spki_of(cert: &CertificateDer<'_>) -> Result<SpkiPin, Error> {
    let parsed = rustls::server::ParsedCertificate::try_from(cert)?;
    let digest = Sha256::digest(parsed.subject_public_key_info().as_ref());
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(SpkiPin(bytes))
}

fn server_name(dns_name: &str) -> Result<ServerName<'static>, TransportError> {
    match ServerName::try_from(dns_name.to_string()) {
        Ok(name @ ServerName::DnsName(_)) => Ok(name),
        _ => Err(TransportError::Identity(
            "server pin requires a DNS name".into(),
        )),
    }
}

fn loopback_ip() -> Ipv4Addr {
    LOOPBACK_V4.parse().expect("loopback literal")
}

fn write_token(out: &mut Vec<u8>, token: &str) -> Result<(), TransportError> {
    let len = u8::try_from(token.len()).map_err(|_| TransportError::Frame)?;
    out.push(len);
    out.extend_from_slice(token.as_bytes());
    Ok(())
}

fn read_token<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a str, TransportError> {
    if *cursor >= bytes.len() {
        return Err(TransportError::Frame);
    }
    let len = usize::from(bytes[*cursor]);
    *cursor += 1;
    if bytes.len() < *cursor + len {
        return Err(TransportError::Frame);
    }
    let token =
        std::str::from_utf8(&bytes[*cursor..*cursor + len]).map_err(|_| TransportError::Frame)?;
    *cursor += len;
    Ok(token)
}

async fn write_frame<S>(stream: &mut S, frame: &WireFrame) -> Result<(), TransportError>
where
    S: AsyncWriteExt + Unpin,
{
    let body = frame.encode()?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(TransportError::Frame);
    }
    let len = u32::try_from(body.len()).map_err(|_| TransportError::Frame)?;
    stream.write_all(&len.to_be_bytes()).await.map_err(io_err)?;
    stream.write_all(&body).await.map_err(io_err)?;
    stream.flush().await.map_err(io_err)?;
    Ok(())
}

async fn read_frame<S>(stream: &mut S) -> Result<WireFrame, TransportError>
where
    S: AsyncReadExt + Unpin,
{
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.map_err(io_err)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(TransportError::Frame);
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(io_err)?;
    WireFrame::decode(&body)
}

fn io_err(error: std::io::Error) -> TransportError {
    TransportError::Io(error.to_string().into_boxed_str())
}

fn identity_err(error: Error) -> TransportError {
    TransportError::Identity(error.to_string().into_boxed_str())
}

fn map_tls(error: std::io::Error) -> TransportError {
    if let Some(classified) = error.get_ref().and_then(classify_tls) {
        return classified;
    }
    TransportError::Handshake(error.to_string().into_boxed_str())
}

fn classify_tls(err: &(dyn std::error::Error + Send + Sync + 'static)) -> Option<TransportError> {
    let tls = err.downcast_ref::<Error>()?;
    let Error::InvalidCertificate(certificate) = tls else {
        return None;
    };
    Some(match certificate {
        CertificateError::NotValidForName => TransportError::NameMismatch,
        CertificateError::UnknownIssuer | CertificateError::BadEncoding => {
            TransportError::PinMismatch
        }
        _ => return None,
    })
}

fn hex_pin(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
