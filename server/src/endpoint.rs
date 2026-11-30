//! Pinned loopback acceptor for a control-plane acknowledgement.
//!
//! The request payload stays inside the opaque frame and is not stored.

use enki_proto::{
    CertifiedIdentity, ClientPinSet, FrameKind, LoopbackListener, OpaquePayload, TransportError,
    WireFrame,
};

#[derive(Debug, thiserror::Error)]
pub enum EndpointError {
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// Accept one mutual-TLS frame and answer with a fixed ack payload.
pub async fn accept_ack(
    listener: &LoopbackListener,
    identity: &CertifiedIdentity,
    clients: &ClientPinSet,
) -> Result<(), EndpointError> {
    let mut stream = listener.accept_pinned(identity, clients).await?;
    let frame = stream.read_frame().await?;
    let ack = WireFrame {
        kind: FrameKind::Ack,
        metadata: frame.metadata,
        payload: OpaquePayload::new(b"enki-ack".to_vec()),
    };
    stream.write_frame(&ack).await?;
    Ok(())
}
