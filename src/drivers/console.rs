//! Minimal console driver using the Device Communication Layer I/O primitives.
//! Demonstrates MMIO writes to VGA text buffer.

#![allow(dead_code)]

use crate::device_communication_layer::{DeviceClass, DeviceDriver, DeviceError, DeviceId, DriverCapabilities};
use crate::device::device_io;

pub struct ConsoleDriver;

impl ConsoleDriver {
    pub const fn new() -> Self {
        Self
    }
}

impl DeviceDriver for ConsoleDriver {
    fn name(&self) -> &'static str {
        "console"
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::new(true, true, false, false, false)
    }

    fn open(&self, _id: DeviceId) -> Result<(), DeviceError> {
        // Draw a small banner via MMIO to show the driver is functioning.
        device_io::vga_write_row(2, "Console driver initialized", 0x0f);
        Ok(())
    }

    fn read(&self, _id: DeviceId, _buf: &mut [u8]) -> Result<usize, DeviceError> {
        // Not implemented for now.
        Err(DeviceError::Unsupported)
    }

    fn write(&self, _id: DeviceId, buf: &[u8]) -> Result<usize, DeviceError> {
        // As a demo, echo to the next VGA row (row 3)
        let s = core::str::from_utf8(buf).unwrap_or("[non-utf8]");
        device_io::vga_write_row(3, s, 0x0a);
        Ok(buf.len())
    }
}

// Provide a 'static instance to satisfy &'static dyn DeviceDriver
static CONSOLE_DRIVER: ConsoleDriver = ConsoleDriver::new();

// Optional: a tiny registration helper, if used by init code elsewhere.
pub fn register_console_driver() {
    // Ignore errors if already registered.
    let _ = crate::device_communication_layer::register_driver(&CONSOLE_DRIVER);
}