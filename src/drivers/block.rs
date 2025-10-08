//! Block device driver skeleton.

#![allow(dead_code)]

use crate::device_communication_layer::{DeviceClass, DeviceDriver, DeviceError, DeviceId, DriverCapabilities};

pub struct BlockDriver;

impl DeviceDriver for BlockDriver {
    fn name(&self) -> &'static str {
        "block0"
    }
    fn class(&self) -> DeviceClass {
        DeviceClass::Block
    }
    fn capabilities(&self) -> DriverCapabilities {
        // Typical block device: read/write, may use DMA
        DriverCapabilities::new(true, true, false, false, true)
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
}