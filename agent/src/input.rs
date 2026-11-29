//! Input injection boundary. The headless injector records events and touches no devices.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputKind {
    KeyDown { code: u16 },
    PointerMove { x: i32, y: i32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: InputKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    Rejected,
}

/// Injects an event only after the session guard has allowed input.
pub trait InputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), InputError>;
}

/// Records events in order. It does not open an input device.
#[derive(Clone, Debug, Default)]
pub struct HeadlessInjector {
    events: Vec<InputEvent>,
}

impl HeadlessInjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[InputEvent] {
        &self.events
    }
}

impl InputInjector for HeadlessInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<(), InputError> {
        self.events.push(event.clone());
        Ok(())
    }
}
