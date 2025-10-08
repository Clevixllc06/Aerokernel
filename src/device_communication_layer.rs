//! Device Communication Layer (DCL) - Device Abstraction Framework + Driver Management.
//! Provides:
//! - Device classes (Block, Char, Network)
//! - DeviceDriver trait (DDI): open/close/read/write/ioctl + capabilities()
//! - Global driver registry with metadata (name, class, capabilities)
//! - Device table mapping DeviceId to concrete driver references
//! - init() function to confirm Device Abstraction Framework setup
//! - Helper functions for registering drivers and binding devices
//! - I/O Communication Layer: MMIO + Port I/O wrappers, kernel buffers, async I/O tokens

#![allow(dead_code)]

use core::cmp::min;

// Device classes supported by the kernel.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DeviceClass {
    Block,
    Char,
    Network,
}

// Device identifier (major/minor).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct DeviceId {
    pub major: u16,
    pub minor: u16,
}

impl DeviceId {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

// Device I/O error codes. Expand as you implement more details.
#[derive(Copy, Clone)]
pub enum DeviceError {
    Busy,
    NotFound,
    AlreadyExists,
    Invalid,
    Unsupported,
    Io,
    WouldBlock,
}

// Driver capability flags (no_std friendly, no external bitflags).
#[derive(Copy, Clone, Default)]
pub struct DriverCapabilities {
    pub read: bool,
    pub write: bool,
    pub ioctl: bool,
    pub interrupts: bool,
    pub dma: bool,
}

impl DriverCapabilities {
    pub const fn new(read: bool, write: bool, ioctl: bool, interrupts: bool, dma: bool) -> Self {
        Self {
            read,
            write,
            ioctl,
            interrupts,
            dma,
        }
    }
}

// Driver metadata stored alongside the driver reference.
#[derive(Copy, Clone)]
pub struct DriverMetadata {
    pub name: &'static str,
    pub class: DeviceClass,
    pub caps: DriverCapabilities,
}

// Device Driver Interface (DDI).
// Drivers plug into the kernel via this interface.
pub trait DeviceDriver {
    // Driver's stable name. Should be unique across the system.
    fn name(&self) -> &'static str;

    // The device class for this driver.
    fn class(&self) -> DeviceClass;

    // Optional capability descriptor. Default: no special capabilities.
    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::default()
    }

    // Open a device instance.
    fn open(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }

    // Close a device instance.
    fn close(&self, _id: DeviceId) -> Result<(), DeviceError> {
        Ok(())
    }

    // Read bytes from the device into `buf`. Returns bytes read.
    fn read(&self, _id: DeviceId, _buf: &mut [u8]) -> Result<usize, DeviceError> {
        Err(DeviceError::Unsupported)
    }

    // Write bytes from `buf` into the device. Returns bytes written.
    fn write(&self, _id: DeviceId, _buf: &[u8]) -> Result<usize, DeviceError> {
        Err(DeviceError::Unsupported)
    }

    // Device-specific control command.
    fn ioctl(&self, _id: DeviceId, _cmd: u64, _arg: usize) -> Result<(), DeviceError> {
        Err(DeviceError::Unsupported)
    }
}

// ---------------------------------------------------------------
// Global driver registry with metadata
// ---------------------------------------------------------------

const MAX_DRIVERS: usize = 32;

// One entry in the driver registry.
#[derive(Copy, Clone)]
struct DriverEntry {
    driver: &'static dyn DeviceDriver,
    meta: DriverMetadata,
}

// SAFETY: Access through safe wrappers only.
static mut DRIVER_REGISTRY: [Option<DriverEntry>; MAX_DRIVERS] = [None; MAX_DRIVERS];

// Register a driver into the global registry.
// Fails if name already exists or registry is full.
// Returns the assigned slot index on success.
pub fn register_driver(driver: &'static dyn DeviceDriver) -> Result<usize, DeviceError> {
    unsafe {
        // Ensure unique name
        let name = driver.name();
        for slot in DRIVER_REGISTRY.iter().flatten() {
            if slot.meta.name == name {
                return Err(DeviceError::AlreadyExists);
            }
        }
        // Build metadata
        let meta = DriverMetadata {
            name,
            class: driver.class(),
            caps: driver.capabilities(),
        };
        // Find free slot
        for (i, slot) in DRIVER_REGISTRY.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(DriverEntry { driver, meta });
                return Ok(i);
            }
        }
    }
    Err(DeviceError::Busy)
}

// Unregister a driver by its name.
pub fn unregister_driver_by_name(name: &str) -> Result<(), DeviceError> {
    unsafe {
        for slot in DRIVER_REGISTRY.iter_mut() {
            if let Some(entry) = slot.as_ref() {
                if entry.meta.name == name {
                    *slot = None;
                    return Ok(());
                }
            }
        }
    }
    Err(DeviceError::NotFound)
}

// Find a driver by name.
pub fn find_driver_by_name(name: &str) -> Option<&'static dyn DeviceDriver> {
    unsafe {
        for slot in DRIVER_REGISTRY.iter() {
            if let Some(entry) = slot {
                if entry.meta.name == name {
                    return Some(entry.driver);
                }
            }
        }
    }
    None
}

// Iterate drivers by class and return the first match.
pub fn find_driver_by_class(class: DeviceClass) -> Option<&'static dyn DeviceDriver> {
    unsafe {
        for slot in DRIVER_REGISTRY.iter() {
            if let Some(entry) = slot {
                if entry.meta.class == class {
                    return Some(entry.driver);
                }
            }
        }
    }
    None
}

// Expose a read-only snapshot of driver metadata for debugging or listing.
// Fills `out` with up to `out.len()` entries and returns the count copied.
pub fn list_driver_metadata(out: &mut [DriverMetadata]) -> usize {
    let mut n = 0;
    unsafe {
        for slot in DRIVER_REGISTRY.iter() {
            if let Some(entry) = slot {
                if n < out.len() {
                    out[n] = entry.meta;
                    n += 1;
                } else {
                    break;
                }
            }
        }
    }
    n
}

// ---------------------------------------------------------------
// Device table: map DeviceId -> driver ref
// ---------------------------------------------------------------

const MAX_DEVICE_INSTANCES: usize = 64;

#[derive(Copy, Clone)]
struct DeviceBinding {
    id: DeviceId,
    driver: &'static dyn DeviceDriver,
}

// SAFETY: Access through safe wrappers only.
static mut DEVICE_TABLE: [Option<DeviceBinding>; MAX_DEVICE_INSTANCES] = [None; MAX_DEVICE_INSTANCES];

// Bind a DeviceId to a registered driver by name.
pub fn bind_device(id: DeviceId, driver_name: &str) -> Result<(), DeviceError> {
    let driver = find_driver_by_name(driver_name).ok_or(DeviceError::NotFound)?;
    bind_device_to_driver(id, driver)
}

// Bind a DeviceId directly to a driver reference.
pub fn bind_device_to_driver(id: DeviceId, driver: &'static dyn DeviceDriver) -> Result<(), DeviceError> {
    unsafe {
        // No duplicate bindings for same id
        for slot in DEVICE_TABLE.iter_mut() {
            if let Some(binding) = slot.as_ref() {
                if binding.id == id {
                    return Err(DeviceError::AlreadyExists);
                }
            }
        }
        // Insert new binding
        for slot in DEVICE_TABLE.iter_mut() {
            if slot.is_none() {
                *slot = Some(DeviceBinding { id, driver });
                return Ok(());
            }
        }
    }
    Err(DeviceError::Busy)
}

// Lookup the driver bound to a DeviceId.
pub fn lookup_device(id: DeviceId) -> Option<&'static dyn DeviceDriver> {
    unsafe {
        for slot in DEVICE_TABLE.iter() {
            if let Some(binding) = slot {
                if binding.id == id {
                    return Some(binding.driver);
                }
            }
        }
    }
    None
}

// Optional helper: bound copy for device buffers.
#[inline]
pub fn copy_into(dst: &mut [u8], src: &[u8]) -> usize {
    let n = min(dst.len(), src.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

// ---------------------------------------------------------------
// Minimal VGA text output (no_std) for status lines
// ---------------------------------------------------------------

const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;
const VGA_HEIGHT: usize = 25;

fn vga_row_is_empty(row: usize) -> bool {
    let vga_ptr = VGA_BUFFER_ADDR as *const u8;
    let offset = row * VGA_WIDTH * 2;
    unsafe { *vga_ptr.add(offset) == 0 }
}

fn vga_write_line(row: usize, text: &str, color: u8) {
    let vga_ptr = VGA_BUFFER_ADDR as *mut u8;
    for (i, byte) in text.bytes().enumerate() {
        if i >= VGA_WIDTH {
            break;
        }
        let offset = (row * VGA_WIDTH + i) * 2;
        unsafe {
            *vga_ptr.add(offset) = byte;
            *vga_ptr.add(offset + 1) = color;
        }
    }
}

// Public helper for other device modules to print a status line
// to the first empty VGA row, or the last row if the screen is full.
pub fn dcl_print_status_line(text: &str) {
    // Find first empty row
    let mut row = None;
    for r in 0..VGA_HEIGHT {
        if vga_row_is_empty(r) {
            row = Some(r);
            break;
        }
    }
    let target = row.unwrap_or(VGA_HEIGHT - 1);
    vga_write_line(target, text, 0x0a); // light green on black
}

// DCL initialization. Call this during kernel init.
// Prints the success line required by the spec.
pub fn init() {
    dcl_print_status_line("Successful Device Abstraction Framework Setup");
    // Initialize I/O Communication Layer too (MMIO/Port I/O, buffers, async).
    io::init();
}

// ---------------------------------------------------------------
// I/O Communication Layer
// - Port I/O wrappers via x86_64 crate
// - MMIO (volatile) access wrappers
// - No-alloc ring buffer for kernel/device data exchange
// - Placeholder async I/O tokens (non-blocking, completes immediately)
// ---------------------------------------------------------------
pub mod io {
    use core::marker::PhantomData;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use x86_64::instructions::port::Port;

    // -------------------------
    // Port I/O (x86 in/out)
    // -------------------------

    #[inline]
    pub fn inb(port: u16) -> u8 {
        unsafe { Port::<u8>::new(port).read() }
    }

    #[inline]
    pub fn outb(port: u16, val: u8) {
        unsafe { Port::<u8>::new(port).write(val) }
    }

    #[inline]
    pub fn inw(port: u16) -> u16 {
        unsafe { Port::<u16>::new(port).read() }
    }

    #[inline]
    pub fn outw(port: u16, val: u16) {
        unsafe { Port::<u16>::new(port).write(val) }
    }

    #[inline]
    pub fn inl(port: u16) -> u32 {
        unsafe { Port::<u32>::new(port).read() }
    }

    #[inline]
    pub fn outl(port: u16, val: u32) {
        unsafe { Port::<u32>::new(port).write(val) }
    }

    // -------------------------
    // MMIO (volatile) Register Access
    // -------------------------

    // Generic MMIO view over a register array of T.
    pub struct Mmio<T> {
        base: *mut T,
        _pd: PhantomData<T>,
    }

    impl<T: Copy> Mmio<T> {
        // Safety: The caller must ensure base points to valid device memory mapped into the kernel
        // with at least `len` elements accessible as needed by read/write calls.
        pub const unsafe fn new(base_addr: usize) -> Self {
            Self {
                base: base_addr as *mut T,
                _pd: PhantomData,
            }
        }

        #[inline]
        pub fn read(&self, index: usize) -> T {
            unsafe { read_volatile(self.base.add(index)) }
        }

        #[inline]
        pub fn write(&self, index: usize, val: T) {
            unsafe { write_volatile(self.base.add(index), val) }
        }
    }

    pub type Mmio8 = Mmio<u8>;
    pub type Mmio16 = Mmio<u16>;
    pub type Mmio32 = Mmio<u32>;

    // -------------------------
    // Kernel Buffer (no-alloc ring buffer)
    // -------------------------

    pub struct IoBuffer<const N: usize> {
        buf: [u8; N],
        head: usize,
        tail: usize,
        len: usize,
    }

    impl<const N: usize> IoBuffer<N> {
        pub const fn new() -> Self {
            Self {
                buf: [0; N],
                head: 0,
                tail: 0,
                len: 0,
            }
        }

        pub const fn capacity(&self) -> usize {
            N
        }

        pub fn clear(&mut self) {
            self.head = 0;
            self.tail = 0;
            self.len = 0;
        }

        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        pub fn is_full(&self) -> bool {
            self.len == N
        }

        // Write as much as fits. Returns bytes written.
        pub fn write(&mut self, src: &[u8]) -> usize {
            let mut written = 0;
            for &b in src {
                if self.len == N {
                    break;
                }
                self.buf[self.head] = b;
                self.head = (self.head + 1) % N;
                self.len += 1;
                written += 1;
            }
            written
        }

        // Read as much as available. Returns bytes read.
        pub fn read(&mut self, dst: &mut [u8]) -> usize {
            let mut read = 0;
            for d in dst.iter_mut() {
                if self.len == 0 {
                    break;
                }
                *d = self.buf[self.tail];
                self.tail = (self.tail + 1) % N;
                self.len -= 1;
                read += 1;
            }
            read
        }
    }

    // -------------------------
    // Async I/O Tokens (Placeholder)
    // Non-blocking submission returning a token id.
    // For now, submission completes immediately.
    // -------------------------

    static NEXT_TOKEN_ID: AtomicU64 = AtomicU64::new(1);
    static COMPLETED_COUNT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Copy, Clone)]
    pub struct IoToken {
        id: u64,
    }

    impl IoToken {
        pub fn id(&self) -> u64 {
            self.id
        }
    }

    fn alloc_token() -> IoToken {
        let id = NEXT_TOKEN_ID.fetch_add(1, Ordering::AcqRel);
        IoToken { id }
    }

    // Simulate immediate completion
    fn mark_completed() {
        let _ = COMPLETED_COUNT.fetch_add(1, Ordering::AcqRel);
    }

    pub fn submit_read(_dev: crate::device_communication_layer::DeviceId, _dst: &mut [u8]) -> IoToken {
        let t = alloc_token();
        // In a real driver, trigger DMA/interrupt; here we complete immediately.
        mark_completed();
        t
    }

    pub fn submit_write(_dev: crate::device_communication_layer::DeviceId, _src: &[u8]) -> IoToken {
        let t = alloc_token();
        // In a real driver, trigger DMA/interrupt; here we complete immediately.
        mark_completed();
        t
    }

    pub fn is_complete(_token: &IoToken) -> bool {
        // Placeholder: immediate completion => always true.
        true
    }

    pub fn init() {
        // If needed, initialize I/O data structures here later.
        crate::device_communication_layer::dcl_print_status_line("Successful Device I/O Communication Setup");
    }
}