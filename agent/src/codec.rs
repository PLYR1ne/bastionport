//! Plugin boundary for video codecs.
//!
//! The Apache-2.0 core ships an uncompressed passthrough. Patented codecs stay
//! behind [`VideoCodecPlugin`] and are not linked here.

use crate::capture::CapturedFrame;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedAccessUnit {
    pub codec_id: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Rejected,
}

/// Encodes a frame that the session guard has already authorized.
pub trait VideoCodecPlugin {
    fn codec_id(&self) -> &str;
    fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedAccessUnit, CodecError>;
}

/// Copies raw pixels. This is not a patented codec.
#[derive(Clone, Debug, Default)]
pub struct UncompressedPlugin;

impl UncompressedPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl VideoCodecPlugin for UncompressedPlugin {
    fn codec_id(&self) -> &str {
        "enki-raw-v1"
    }

    fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedAccessUnit, CodecError> {
        Ok(EncodedAccessUnit {
            codec_id: self.codec_id().to_string(),
            bytes: frame.pixels.clone(),
        })
    }
}
