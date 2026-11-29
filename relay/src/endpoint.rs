//! Accept two pinned loopback peers and forward one opaque frame.
//!
//! The per-org limiter runs before the destination socket is accepted and
//! before the payload is written. The payload is not copied into the broker.

use std::sync::Mutex;

use enki_proto::{
    CertifiedIdentity, ClientPinSet, FrameKind, LoopbackListener, OpaquePayload, TransportError,
    WireFrame,
};

use crate::{ForwardPermit, RelayError, SessionBroker};

#[derive(Debug, thiserror::Error)]
pub enum RelayServeError {
    #[error(transparent)]
    Relay(#[from] RelayError),
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// Read one frame from the first pinned peer, admit it, then write it to the second.
///
/// On a rate-limit failure the destination is not accepted and the denied reply
/// carries an empty payload.
pub async fn serve_one(
    broker: &Mutex<SessionBroker>,
    listener: &LoopbackListener,
    identity: &CertifiedIdentity,
    clients: &ClientPinSet,
    now: i64,
) -> Result<ForwardPermit, RelayServeError> {
    let mut source = listener.accept_pinned(identity, clients).await?;
    let frame = source.read_frame().await?;
    let decision = {
        let mut broker = broker.lock().expect("broker lock");
        if broker.session(&frame.metadata.session_id).is_none() {
            broker.open_rendezvous(&frame.metadata, now)?;
        }
        broker.forward_frame(&frame.metadata, &frame.payload, now)
    };
    let permit = match decision {
        Ok(permit) => permit,
        Err(error) => {
            let denied = WireFrame {
                kind: FrameKind::Denied,
                metadata: frame.metadata.clone(),
                payload: OpaquePayload::new(Vec::new()),
            };
            let _ = source.write_frame(&denied).await;
            return Err(RelayServeError::Relay(error));
        }
    };
    let mut destination = listener.accept_pinned(identity, clients).await?;
    destination.write_frame(&frame).await?;
    Ok(permit)
}
