//! Device Driver Management: boot-time loader/initializer and registry helpers.
//! - Registers built-in drivers
//! - Binds initial DeviceId -> driver mappings
//! - Provides a simple listing API
//! - Prints "Successful Device Driver Management Setup" on success

#![allow(dead_code)]

use crate::device_communication_layer as dcl;
pub use dcl::{
    bind_device, bind_device_to_driver, list_driver_metadata, register_driver, DeviceDriver, DeviceError, DeviceId,
};

// Bring in built-in drivers
use crate::drivers::{block::BlockDriver, console::ConsoleDriver, dummy::DummyDriver, network::NetworkDriver};

static CONSOLE_DRIVER: ConsoleDriver = ConsoleDriver;
static BLOCK_DRIVER: BlockDriver = BlockDriver;
static NETWORK_DRIVER: NetworkDriver = NetworkDriver;
static DUMMY_DRIVER: DummyDriver = DummyDriver;

/// Initialize and register all built-in drivers and bind default device instances.
pub fn init_drivers() {
    // 1) Register drivers into the global registry
    let _ = register_driver(&CONSOLE_DRIVER);
    let _ = register_driver(&BLOCK_DRIVER);
    let _ = register_driver(&NETWORK_DRIVER);
    let _ = register_driver(&DUMMY_DRIVER);

    // 2) Bind default device instances (example majors/minors)
    let _ = bind_device(DeviceId::new(1, 0), CONSOLE_DRIVER.name()); // console -> (1,0)
    let _ = bind_device(DeviceId::new(8, 0), BLOCK_DRIVER.name());   // block0  -> (8,0)
    let _ = bind_device(DeviceId::new(10, 0), NETWORK_DRIVER.name()); // net0   -> (10,0)
    let _ = bind_device(DeviceId::new(0, 0), DUMMY_DRIVER.name());   // dummy0  -> (0,0)

    // 3) Print confirmation line using DCL's VGA helper
    dcl::dcl_print_status_line("Successful Device Driver Management Setup");
}

/// Enumerate registered driver metadata into the provided buffer.
/// Returns number of entries written (up to out.len()).
pub fn list_drivers(out: &mut [dcl::DriverMetadata]) -> usize {
    list_driver_metadata(out)
}