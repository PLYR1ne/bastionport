//! Loopback mutual-TLS acceptor for the local control plane.
//!
//! The listener is created with [`enki_proto::bind_loopback_port`], which binds
//! `127.0.0.1` only. A connection without a pinned client certificate is refused
//! by the transport. Postgres work runs outside the accept runtime so the store
//! can keep its own connection.

use std::io::Write;
use std::sync::{Arc, Mutex};

use enki_proto::{
    bind_loopback_port, decode_hex_array, CertifiedIdentity, ClientPinSet, FrameKind, MutualStream,
    OpaquePayload, WireFrame, LOOPBACK_V4,
};

use crate::local_api::apply_control_request;
use crate::plane::LocalControlPlane;
use crate::store::ControlStore;
use crate::MemoryPlane;

/// Default control-plane port. The host is always [`LOOPBACK_V4`].
pub const DEFAULT_LISTEN_PORT: u16 = 7444;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Transport(#[from] enki_proto::TransportError),
    #[error("{0}")]
    Message(String),
}

/// Read a 32-byte seed from raw bytes or hex text.
pub fn parse_seed(bytes: &[u8]) -> Result<[u8; 32], ServeError> {
    if bytes.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(bytes);
        return Ok(seed);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ServeError::Message("seed must be 32 bytes or hex".into()))?;
    decode_hex_array(text.trim()).map_err(|error| ServeError::Message(error.to_string()))
}

/// Bind [`LOOPBACK_V4`] and serve identity, enrollment, and lease commands.
///
/// The loop runs until the process is stopped. A single failed frame is logged
/// by the caller; this function returns only when the bind itself fails.
pub async fn run_control_plane(
    port: u16,
    identity: &CertifiedIdentity,
    clients: &ClientPinSet,
    plane: &mut MemoryPlane,
) -> Result<std::convert::Infallible, ServeError> {
    let (listener, addr) = bind_loopback_port(port).await?;
    println!("listening {addr} mtls=required host={LOOPBACK_V4} store=memory");
    let _ = std::io::stdout().flush();
    loop {
        match listener.accept_pinned(identity, clients).await {
            Ok(mut stream) => {
                if let Err(error) = dispatch_one(&mut stream, plane).await {
                    eprintln!("{error}");
                }
            }
            Err(error) => eprintln!("{error}"),
        }
    }
}

async fn dispatch_one(
    stream: &mut enki_proto::MutualStream,
    plane: &mut MemoryPlane,
) -> Result<(), ServeError> {
    let frame = stream.read_frame().await?;
    let text = std::str::from_utf8(frame.payload.control_plane_bytes())
        .map_err(|_| ServeError::Message("command body must be utf-8".into()))?;
    let (kind, body) = match apply_control_request(plane, text) {
        Ok(body) => (FrameKind::Ack, body),
        Err(body) => (FrameKind::Denied, body),
    };
    let reply = WireFrame {
        kind,
        metadata: frame.metadata,
        payload: OpaquePayload::new(body.into_bytes()),
    };
    stream.write_frame(&reply).await?;
    Ok(())
}

/// Bind [`LOOPBACK_V4`] and serve the same commands against a `Send` store.
///
/// Store calls run on the blocking pool. [`PostgresStore`](crate::PostgresStore)
/// keeps its own runtime, and that runtime must not start on the accept thread.
pub async fn run_durable_control_plane<S>(
    port: u16,
    identity: &CertifiedIdentity,
    clients: &ClientPinSet,
    plane: LocalControlPlane<S>,
) -> Result<std::convert::Infallible, ServeError>
where
    S: ControlStore + Send + 'static,
{
    let plane = Arc::new(Mutex::new(plane));
    let (listener, addr) = bind_loopback_port(port).await?;
    println!("listening {addr} mtls=required host={LOOPBACK_V4} store=postgres");
    let _ = std::io::stdout().flush();
    loop {
        match listener.accept_pinned(identity, clients).await {
            Ok(mut stream) => {
                if let Err(error) = dispatch_durable(&mut stream, &plane).await {
                    eprintln!("{error}");
                }
            }
            Err(error) => eprintln!("{error}"),
        }
    }
}

async fn dispatch_durable<S>(
    stream: &mut MutualStream,
    plane: &Arc<Mutex<LocalControlPlane<S>>>,
) -> Result<(), ServeError>
where
    S: ControlStore + Send + 'static,
{
    let frame = stream.read_frame().await?;
    let text = std::str::from_utf8(frame.payload.control_plane_bytes())
        .map_err(|_| ServeError::Message("command body must be utf-8".into()))?
        .to_string();
    let metadata = frame.metadata;
    let plane = Arc::clone(plane);
    let outcome = tokio::task::spawn_blocking(move || {
        let mut guard = plane
            .lock()
            .map_err(|_| "control plane lock poisoned".to_string())?;
        apply_control_request(&mut guard, &text)
    })
    .await
    .map_err(|error| ServeError::Message(error.to_string()))?;
    let (kind, body) = match outcome {
        Ok(body) => (FrameKind::Ack, body),
        Err(body) => (FrameKind::Denied, body),
    };
    let reply = WireFrame {
        kind,
        metadata,
        payload: OpaquePayload::new(body.into_bytes()),
    };
    stream.write_frame(&reply).await?;
    Ok(())
}
