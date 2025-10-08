//! A minimal dummy driver demonstrating the DeviceDriver trait.

#![allow(dead_code)]

use crate::device_communication_layer::{copy_into, DeviceClass, DeviceDriver, DeviceError, DeviceId, DriverCapabilities};

pub struct DummyDriver;

impl DeviceDriver for DummyDriver {
    fn name(&self) -> &'static str {
        "dummy0"
    }
    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }
    fn capabilities(&self) -> DriverCapabilities {
        // Simple char-style read/write
        DriverCapabilities::new(true, true, false, false, false)
    }
    fn open(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }
    fn close(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }
    fn read(&self, _id: DeviceId, buf: &mut [u8]) -> Result<usize, DeviceError> {
        // Fill the buffer with zeros to demonstrate a successful read.
        for b in buf.iter_mut() {
            *b = 0;
        }
        Ok(buf.len())
    }
    fn write(&self, _id: DeviceId, buf: &[u8]) -> Result<usize, DeviceError> {
        // Accept and "drop" all bytes; echo-like behavior is easy to add.
        Ok(buf.len())
    }
    fn ioctl(&self, _id: DeviceId, _cmd: u64, _arg: usize) -> Result<(), DeviceError> {
        // No custom control supported by dummy.
        Err(DeviceError::Unsupported)
    }
}

/// Optional helper for tests: a simple loopback read (copy src to dst).
#[allow(unused)]
pub fn loopback(dst: &mut [u8], src: &[u8]) -> usize {
    copy_into(dst, src)
}