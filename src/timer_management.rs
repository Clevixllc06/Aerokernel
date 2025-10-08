//! Timer management: PIT setup, timer tick interrupt handling, and simple system timekeeping.
//!
//! - Programs the PIT (channel 0) for a basic 100 Hz rate.
//! - Remaps and configures the legacy 8259 PIC to vectors 0x20..0x2F.
//! - Installs an IRQ0 timer interrupt handler into the IDT.
//! - Unmasks IRQ0 on the PIC and enables CPU interrupts (IF).
//! - Prints confirmation lines for initialization and tick handling setup.
//! - Adds a simple monotonic timekeeping facility based on PIT ticks
//!   and prints confirmation lines for timekeeping and final timer module setup.
//!
//! Screen output rows after full boot sequence (added):
//! 5: Successful timer management initialization
//! 6: Successful timer tick handlling Setup
//! 7: Successful system timekeeping Setup
//! 8: Successful timer management module Setup
//!
//! Note: Exception diagnostics in Interrupts.rs start at row 8. In a
//! successful boot (no exceptions), the lines printed at rows 7 and 8 will be
//! visible as shown above.

use x86_64::instructions::port::Port;
use x86_64::structures::idt::InterruptStackFrame;
use core::sync::atomic::{AtomicU64, Ordering};

// VGA constants (match the rest of the kernel)
const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Rows for messages
const ROW_TIMER_INIT_SUCCESS: usize = 5;
const ROW_TIMER_TICK_SETUP_SUCCESS: usize = 6;
const ROW_TIMEKEEPING_SETUP_SUCCESS: usize = 7;
const ROW_TIMER_MODULE_SETUP_SUCCESS: usize = 8;

// PIT constants
const PIT_FREQUENCY_HZ: u32 = 100;      // 100 Hz tick
const PIT_INPUT_HZ: u32 = 1_193_182;    // 1.193182 MHz
const PIT_CMD_PORT: u16 = 0x43;
const PIT_CH0_PORT: u16 = 0x40;

// Command byte for PIT channel 0, lobyte/hibyte, mode 3 (square wave), binary
const PIT_CMD_CH0_LOHI_MODE3: u8 = 0x36; // 00 11 011 0

// PIC (8259) constants
const PIC1_CMD: u16  = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16  = 0xA0;
const PIC2_DATA: u16 = 0xA1;
const PIC_EOI: u8 = 0x20;

const PIC_MASTER_OFFSET: u8 = 0x20; // remap master IRQs to 0x20..0x27
const PIC_SLAVE_OFFSET:  u8 = 0x28; // remap slave  IRQs to 0x28..0x2F

// IRQ0 (timer) vector after remap
const TIMER_IRQ_VECTOR: u8 = PIC_MASTER_OFFSET + 0;

// Tick counter (used for monotonic timekeeping)
static TICKS: AtomicU64 = AtomicU64::new(0);

/// Initialize the PIT, set up IRQ0 tick handling, enable interrupts, and set up timekeeping.
/// - PIT is initialized first
/// - The timer interrupt handler is registered into the IDT
/// - PIC is remapped and IRQ0 is unmasked
/// - CPU interrupts are enabled
/// - Timekeeping is initialized (tick counter reset)
/// - Confirmation lines are printed for all steps
pub fn init_timer() {
    // 1) Program PIT channel 0 (100 Hz)
    let divisor: u16 = match PIT_INPUT_HZ.checked_div(PIT_FREQUENCY_HZ) {
        Some(d) if d > 0 => d as u16,
        _ => 0, // fallback; should not happen with chosen constants
    };

    unsafe {
        let mut cmd = Port::<u8>::new(PIT_CMD_PORT);
        let mut ch0 = Port::<u8>::new(PIT_CH0_PORT);
        cmd.write(PIT_CMD_CH0_LOHI_MODE3);
        ch0.write((divisor & 0xFF) as u8);
        ch0.write((divisor >> 8) as u8);
    }

    // Confirmation line (row 5) for PIT init
    vga_write_line(
        ROW_TIMER_INIT_SUCCESS,
        "Successful timer management initialization",
        0x0a, // light green on black
    );

    // 2) Register the IRQ0 handler into the IDT (IDT already initialized in Interrupts::init_idt)
    crate::Interrupts::register_interrupt_handler(TIMER_IRQ_VECTOR, timer_interrupt_handler);

    // 3) Remap PICs to avoid conflicts with CPU exception vectors and restore masks
    unsafe { pic_remap(PIC_MASTER_OFFSET, PIC_SLAVE_OFFSET); }

    // 4) Unmask only IRQ0 (timer). Keep all others masked.
    unsafe { set_pic_masks(0b1111_1110, 0xFF); }

    // Prepare timekeeping state (reset tick counter to 0)
    TICKS.store(0, Ordering::Relaxed);

    // 5) Enable CPU interrupts
    x86_64::instructions::interrupts::enable();

    // 6) Confirmation line (row 6) for tick handling setup
    vga_write_line(
        ROW_TIMER_TICK_SETUP_SUCCESS,
        "Successful timer tick handlling Setup",
        0x0a, // light green on black
    );

    // 7) Initialize timekeeping (monotonic uptime based on PIT ticks)
    init_timekeeping();

    // 8) Finalize the timer management module setup
    finalize_timer_management_module();
}

// ============================
// System timekeeping (monotonic)
// ============================

/// Initialize system timekeeping (monotonic uptime).
/// Currently this just resets the tick counter and prints a confirmation line.
pub fn init_timekeeping() {
    TICKS.store(0, Ordering::Relaxed);
    vga_write_line(
        ROW_TIMEKEEPING_SETUP_SUCCESS,
        "Successful system timekeeping Setup",
        0x0a, // light green on black
    );
}

/// Finalize timer management module setup (status only).
pub fn finalize_timer_management_module() {
    vga_write_line(
        ROW_TIMER_MODULE_SETUP_SUCCESS,
        "Successful timer management module Setup",
        0x0a, // light green on black
    );
}

/// Returns the number of PIT ticks since boot (monotonic).
#[inline]
pub fn time_since_boot_ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Returns the milliseconds since boot (monotonic), derived from PIT ticks.
#[inline]
pub fn time_since_boot_millis() -> u64 {
    let ticks = time_since_boot_ticks();
    // millis = ticks * 1000 / freq
    ticks.saturating_mul(1000) / (PIT_FREQUENCY_HZ as u64)
}

/// Returns the microseconds since boot (monotonic), derived from PIT ticks.
#[inline]
pub fn time_since_boot_micros() -> u64 {
    let ticks = time_since_boot_ticks();
    // micros = ticks * 1_000_000 / freq
    ticks.saturating_mul(1_000_000) / (PIT_FREQUENCY_HZ as u64)
}

/// Busy-wait for at least the specified number of milliseconds using the monotonic ticks.
#[allow(dead_code)]
pub fn sleep_millis(ms: u64) {
    let target = time_since_boot_millis().saturating_add(ms);
    while time_since_boot_millis() < target {
        // hint: hlt here would reduce CPU use, but we keep it simple/busy for now
        core::sync::atomic::spin_loop_hint();
    }
}

// ============================
// Timer IRQ handler (IRQ0)
// ============================

extern "x86-interrupt" fn timer_interrupt_handler(_stack_frame: InterruptStackFrame) {
    // Bump tick count
    TICKS.fetch_add(1, Ordering::Relaxed);

    // Hook the minimal scheduler to implement preemptive time slicing on ticks.
    // This will preempt the current thread (via context switch stub) when the slice expires.
    crate::minimal_scheduling::on_timer_tick();

    // Send End Of Interrupt (EOI) to master PIC (IRQ0 is on master)
    unsafe {
        let mut pic1 = Port::<u8>::new(PIC1_CMD);
        pic1.write(PIC_EOI);
    }
}

// ============================
// PIC utilities
// ============================

/// Remap the legacy PICs to the given vector offsets.
/// Standard sequence (ICW1..ICW4) with 8086 mode.
unsafe fn pic_remap(offset1: u8, offset2: u8) {
    let mut pic1_cmd  = Port::<u8>::new(PIC1_CMD);
    let mut pic1_data = Port::<u8>::new(PIC1_DATA);
    let mut pic2_cmd  = Port::<u8>::new(PIC2_CMD);
    let mut pic2_data = Port::<u8>::new(PIC2_DATA);

    // Save current masks
    let a1 = pic1_data.read();
    let a2 = pic2_data.read();

    // Start initialization sequence
    // ICW1: start init, expect ICW4
    pic1_cmd.write(0x11);
    pic2_cmd.write(0x11);

    // ICW2: vector offsets
    pic1_data.write(offset1);
    pic2_data.write(offset2);

    // ICW3: master has a slave at IRQ2 (0b0000_0100), slave identity at 2
    pic1_data.write(0x04);
    pic2_data.write(0x02);

    // ICW4: 8086/88 mode
    pic1_data.write(0x01);
    pic2_data.write(0x01);

    // Restore saved masks
    pic1_data.write(a1);
    pic2_data.write(a2);
}

/// Set PIC interrupt masks for master and slave.
/// A '1' bit masks (disables) the corresponding IRQ line.
unsafe fn set_pic_masks(master_mask: u8, slave_mask: u8) {
    let mut pic1_data = Port::<u8>::new(PIC1_DATA);
    let mut pic2_data = Port::<u8>::new(PIC2_DATA);
    pic1_data.write(master_mask);
    pic2_data.write(slave_mask);
}

// ============================
// VGA Text Helper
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