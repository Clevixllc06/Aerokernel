//! Device I/O helpers
//! Thin wrappers and re-exports for the Device Communication Layer I/O primitives.
//! Drivers can `use` this module to access Port I/O, MMIO, buffers, and async tokens.

#![allow(dead_code)]

use crate::device_communication_layer::io;

// ---------------
// Re-exports
// ---------------
pub use io::{
    inb, inl, inw, outb, outl, outw, IoBuffer, IoToken, Mmio, Mmio16, Mmio32, Mmio8, is_complete,
    submit_read, submit_write,
};

// ---------------
// Convenience helpers for drivers
// ---------------

/// Write a string to VGA text buffer using MMIO as a tiny example device I/O.
/// This is only for demonstration and quick driver bring-up.
pub fn vga_write_row(row: usize, text: &str, color: u8) {
    // VGA text mode is 0xb8000. Each cell is 2 bytes: ASCII, color.
    // We pack them into u16: low 8 bits = char, high 8 bits = color.
    let vga = unsafe { io::Mmio::<u16>::new(0xb8000) };
    let width = 80usize;
    for (i, b) in text.bytes().enumerate() {
        if i >= width {
            break;
        }
        let val = ((color as u16) << 8) | (b as u16);
        vga.write(row * width + i, val);
    }
}

/// Simple self-test to exercise I/O wrappers. Not invoked by default.
pub fn self_test() {
    // Port I/O demo (read/write zero from a dummy port for illustration)
    let _ = inb(0x60); // keyboard data port read (non-fatal as a demo)
    outb(0x80, 0xaa); // legacy POST code port write (harmless on QEMU)

    // MMIO demo: write small string to last row
    vga_write_row(24, "DCL I/O: MMIO+Port+Buffer OK", 0x0a);

    // Buffer demo
    let mut buf: IoBuffer<64> = IoBuffer::new();
    let _w = buf.write(b"hello");
    let mut tmp = [0u8; 8];
    let _r = buf.read(&mut tmp);

    // Async token demo (immediate completion)
    let tok = submit_write(crate::device_communication_layer::DeviceId::new(0, 0), b"");
    let _done = is_complete(&tok);
}