//! Higher-level device abstraction built on top of the Device Communication Layer (DCL).

#![allow(dead_code)]

use crate::device_communication_layer as dcl;
pub use dcl::{DeviceClass, DeviceDriver, DeviceError, DeviceId};

/// A handle which binds a driver with a concrete device instance (DeviceId).
#[derive(Copy, Clone)]
pub struct DeviceHandle {
    driver: &'static dyn DeviceDriver,
    id: DeviceId,
}

impl DeviceHandle {
    pub fn new(driver: &'static dyn DeviceDriver, id: DeviceId) -> Self {
        Self { driver, id }
    }

    pub fn open(&self) -> Result<(), DeviceError> {
        self.driver.open(self.id)
    }

    pub fn close(&self) -> Result<(), DeviceError> {
        self.driver.close(self.id)
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, DeviceError> {
        self.driver.read(self.id, buf)
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, DeviceError> {
        self.driver.write(self.id, buf)
    }

    pub fn ioctl(&self, cmd: u64, arg: usize) -> Result<(), DeviceError> {
        self.driver.ioctl(self.id, cmd, arg)
    }

    pub fn class(&self) -> DeviceClass {
        self.driver.class()
    }

    pub fn name(&self) -> &'static str {
        self.driver.name()
    }
}

/// Open the first driver matching a class with the provided DeviceId.
pub fn open_by_class(class: DeviceClass, id: DeviceId) -> Result<DeviceHandle, DeviceError> {
    if let Some(driver) = dcl::find_driver_by_class(class) {
        let handle = DeviceHandle::new(driver, id);
        handle.open()?;
        Ok(handle)
    } else {
        Err(DeviceError::NotFound)
    }
}

/// Open a driver by name with the provided DeviceId.
pub fn open_by_name(name: &str, id: DeviceId) -> Result<DeviceHandle, DeviceError> {
    if let Some(driver) = dcl::find_driver_by_name(name) {
        let handle = DeviceHandle::new(driver, id);
        handle.open()?;
        Ok(handle)
    } else {
        Err(DeviceError::NotFound)
    }
}