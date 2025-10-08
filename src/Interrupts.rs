//! Interrupt and panic-related support for the Rust microkernel.
//!
//! Provides:
//! - IDT initialization (with confirmation line)
//! - CPU exception handlers (breakpoint, divide-by-zero, invalid opcode,
//!   general protection fault, page fault, double fault)
//! - Panic handling setup confirmation
//! - Final interrupt module setup confirmation
//!
//! Screen output rows after full boot sequence should be:
//! 0: Hello, World from Rust microkernel!
//! 1: Successful Interrupts Descriptor Table (IDT) Setup!      (on int3)
//! 2: Successful Interrupts exception handler Setup            (in init_idt)
//! 3: Successful panic handling Setup                          (init_panic_handling)
//! 4: Successful interrupt module Setup                        (finalize_interrupt_module)
//!
//! Exception diagnostic rows are placed below these (starting at row 8+)
//! to avoid overwriting the success status lines.

use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{
    InterruptDescriptorTable,
    InterruptStackFrame,
    PageFaultErrorCode,
};

// Integrate with Virtual Memory Management page fault handling.
use crate::virtual_memory_management::{
    vm_page_fault_classify_and_resolve,
    PageFaultResolution,
};

// ============================
// Globals
// ============================

static mut IDT: Option<InterruptDescriptorTable> = None;

// VGA constants
const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Chosen screen rows for status messages
const ROW_IDT_BREAKPOINT_SUCCESS: usize = 1;            // original success (triggered by int3)
const ROW_EXCEPTION_SETUP_SUCCESS: usize = 2;           // printed after IDT load
const ROW_PANIC_SETUP_SUCCESS: usize = 3;               // new: panic handling initialization
const ROW_INTERRUPT_MODULE_SETUP_SUCCESS: usize = 4;    // new: final interrupt module setup

// Rows reserved for exception diagnostics (start sufficiently below status lines)
const ROW_DIVIDE_BY_ZERO: usize = 8;
const ROW_INVALID_OPCODE: usize = 9;
const ROW_GP_FAULT_HEADER: usize = 10;
const ROW_GP_FAULT_ERROR: usize = 11;
const ROW_PAGE_FAULT_HEADER: usize = 12;
const ROW_PAGE_FAULT_ADDR: usize = 13;
const ROW_PAGE_FAULT_BITS: usize = 14;
const ROW_DOUBLE_FAULT: usize = 15;

// ============================
// Public API
// ============================

/// Initialize the Interrupt Descriptor Table (IDT).
/// 1. Build IDT
/// 2. Register all exception handlers
/// 3. Load IDT
/// 4. Print success line for exception handler setup
///
/// The original success message is still printed only when the breakpoint
/// interrupt (int3) fires (see breakpoint_handler).
pub fn init_idt() {
    unsafe {
        let mut idt = InterruptDescriptorTable::new();

        // Register handlers
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.divide_error.set_handler_fn(divide_by_zero_handler);
        idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
        idt.general_protection_fault
            .set_handler_fn(general_protection_fault_handler);
        idt.page_fault.set_handler_fn(page_fault_handler);
        idt.double_fault.set_handler_fn(double_fault_handler);

        IDT = Some(idt);
        IDT.as_ref().unwrap().load();

        // After successful load, print confirmation for exception handlers
        vga_write_line(
            ROW_EXCEPTION_SETUP_SUCCESS,
            "Successful Interrupts exception handler Setup",
            0x0a, // light green on black
        );
    }
}

/// Initialize panic handling support for traps (currently a placeholder
/// centralization step; in a more advanced kernel this could register
/// recovery stacks or unwind strategies).
/// Prints the required confirmation line.
pub fn init_panic_handling() {
    vga_write_line(
        ROW_PANIC_SETUP_SUCCESS,
        "Successful panic handling Setup",
        0x0a,
    );
}

/// Finalize the whole interrupt module setup (all parts ready).
/// Prints the required confirmation line.
pub fn finalize_interrupt_module() {
    vga_write_line(
        ROW_INTERRUPT_MODULE_SETUP_SUCCESS,
        "Successful interrupt module Setup",
        0x0a,
    );
}

/// Register a hardware interrupt handler into the already-initialized IDT.
/// Safe to call after `init_idt`. No reload is required after updating entries.
pub fn register_interrupt_handler(
    vector: u8,
    handler: extern "x86-interrupt" fn(InterruptStackFrame),
) {
    unsafe {
        if let Some(ref mut idt) = IDT {
            idt[vector as usize].set_handler_fn(handler);
        }
    }
}

// ============================
// VGA Text Helpers
// ============================

fn vga_write_line(row: usize, text: &str, color: u8) {
    let vga_ptr = VGA_BUFFER_ADDR as *mut u8;
    for (i, byte) in text.bytes().enumerate() {
        if i >= VGA_WIDTH { break; }
        let offset = (row * VGA_WIDTH + i) * 2;
        unsafe {
            *vga_ptr.add(offset) = byte;
            *vga_ptr.add(offset + 1) = color;
        }
    }
}

fn vga_write_kv_hex(row: usize, label: &str, value: u64, color: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut buf = [0u8; 18]; // "0x" + 16 nybbles
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let shift = (15 - i) * 4;
        let digit = ((value >> shift) & 0xF) as usize;
        buf[2 + i] = HEX[digit];
    }
    let mut line = [0u8; 80];
    let mut pos = 0;
    for b in label.bytes() {
        if pos >= line.len() { break; }
        line[pos] = b;
        pos += 1;
    }
    for &b in b": ".iter() {
        if pos >= line.len() { break; }
        line[pos] = b;
        pos += 1;
    }
    for &b in &buf {
        if pos >= line.len() { break; }
        line[pos] = b;
        pos += 1;
    }
    let text = core::str::from_utf8(&line[..pos]).unwrap_or("FMTERR");
    vga_write_line(row, text, color);
}

// ============================
// Exception Handlers
// ============================

/// Breakpoint handler: prints the original IDT setup success message.
/// Matches earlier logic (offset 80 -> row 1).
extern "x86-interrupt" fn breakpoint_handler(
    _stack_frame: InterruptStackFrame,
) {
    let msg = b"Successful Interrupts Descriptor Table (IDT) Setup!";
    let vga_ptr = VGA_BUFFER_ADDR as *mut u8;
    for (i, &byte) in msg.iter().enumerate() {
        let offset = (ROW_IDT_BREAKPOINT_SUCCESS * VGA_WIDTH + i) * 2;
        unsafe {
            *vga_ptr.add(offset) = byte;
            *vga_ptr.add(offset + 1) = 0x0e; // yellow on black
        }
    }
}

/// Divide-by-zero handler
extern "x86-interrupt" fn divide_by_zero_handler(
    _stack_frame: InterruptStackFrame,
) {
    vga_write_line(ROW_DIVIDE_BY_ZERO, "EXCEPTION: DIVIDE BY ZERO", 0x4f);
    halt_forever();
}

/// Invalid opcode handler
extern "x86-interrupt" fn invalid_opcode_handler(
    _stack_frame: InterruptStackFrame,
) {
    vga_write_line(ROW_INVALID_OPCODE, "EXCEPTION: INVALID OPCODE", 0x4f);
    halt_forever();
}

/// General Protection Fault handler
extern "x86-interrupt" fn general_protection_fault_handler(
    _stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    vga_write_line(ROW_GP_FAULT_HEADER, "EXCEPTION: GENERAL PROTECTION FAULT", 0x4f);
    vga_write_kv_hex(ROW_GP_FAULT_ERROR, "Error Code", error_code, 0x4f);
    halt_forever();
}

/// Page Fault handler (delegates to VM page fault logic)
extern "x86-interrupt" fn page_fault_handler(
    _stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    let fault_addr = Cr2::read().as_u64();
    vga_write_line(ROW_PAGE_FAULT_HEADER, "EXCEPTION: PAGE FAULT", 0x4f);
    vga_write_kv_hex(ROW_PAGE_FAULT_ADDR, "Fault Addr", fault_addr, 0x4f);
    vga_write_kv_hex(ROW_PAGE_FAULT_BITS, "Err Bits", error_code.bits() as u64, 0x4f);

    // Let the Virtual Memory subsystem decide policy. For now, it will request termination.
    match vm_page_fault_classify_and_resolve(fault_addr, error_code.bits() as u64) {
        PageFaultResolution::TerminateProcess => {
            // Graceful process termination (stub). Future: call real process exit and reschedule.
            vga_write_line(16, "Process terminated due to page fault (stub)", 0x0c);
            halt_forever();
        }
    }
}

/// Double Fault handler (never returns)
extern "x86-interrupt" fn double_fault_handler(
    _stack_frame: InterruptStackFrame,
    _error_code: u64,
) -> ! {
    vga_write_line(ROW_DOUBLE_FAULT, "EXCEPTION: DOUBLE FAULT", 0x4f);
    halt_forever();
}

// ============================
// Utility
// ============================

#[inline(always)]
fn halt_forever() -> ! {
    loop {
        x86_64::instructions::hlt();
    }
}