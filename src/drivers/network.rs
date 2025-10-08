//! Network device driver skeleton.

#![allow(dead_code)]

use crate::device_communication_layer::{DeviceClass, DeviceDriver, DeviceError, DeviceId, DriverCapabilities};

pub struct NetworkDriver;

impl DeviceDriver for NetworkDriver {
    fn name(&self) -> &'static str {
        "net0"
    }
    fn class(&self) -> DeviceClass {
        DeviceClass::Network
    }
    fn capabilities(&self) -> DriverCapabilities {
        // Typical NIC: read/write (rx/tx), interrupts for packet rx, often DMA
        DriverCapabilities::new(true, true, true, true, true)
    }
    fn open(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }
    fn close(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }
    fn read(&self, _id: DeviceId, _buf: &mut [u8]) -> Result<usize, DeviceError> {
        Err(DeviceError::Unsupported)
    }
    fn write(&self, _id: DeviceId, _buf: &[u8]) -> Result<usize, DeviceError> {
        Err(DeviceError::Unsupported)
    }
    fn ioctl(&self, _id: DeviceId, _cmd: u64, _arg: usize) -> Result<(), DeviceError> {
        // e.g., set MAC address, set MTU, etc., in the future
        Err(DeviceError::Unsupported)
    }
}