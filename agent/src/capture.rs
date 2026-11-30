//! Screen capture boundary. Headless stand-ins keep unit tests off a real display.

/// One captured desktop frame. Pixels are uncompressed and codec-agnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    Unavailable,
}

/// Produces frames only after the session guard has allowed screen access.
pub trait ScreenCaptureBackend {
    fn capture_frame(&mut self) -> Result<CapturedFrame, CaptureError>;
}

/// Returns a fixed frame. Used when no display server is present.
#[derive(Clone, Debug)]
pub struct HeadlessCapture {
    frame: CapturedFrame,
    captures: u64,
}

impl HeadlessCapture {
    pub fn new(frame: CapturedFrame) -> Self {
        Self { frame, captures: 0 }
    }

    pub fn captures(&self) -> u64 {
        self.captures
    }
}

impl ScreenCaptureBackend for HeadlessCapture {
    fn capture_frame(&mut self) -> Result<CapturedFrame, CaptureError> {
        self.captures = self.captures.saturating_add(1);
        Ok(self.frame.clone())
    }
}
