//! Process Management: PCB / Task Structure + Process Table / List + Basic Scheduling + Context Switching + Process Termination (Exit).
//!
//! This module introduces the minimal data structures needed to represent a
//! process/task in the system and a fixed-size Process Table / List that:
//! - Holds all active PCBs
//! - Allows lookup by PID
//! - Tracks free/used slots
//!
//! It is allocator-free and works under no_std.
//!
//! Provided:
//! - TaskState: basic scheduling state
//! - CpuState: simplified saved CPU register state
//! - MemoryInfo: basic memory pointers (to be extended later)
//! - Pcb: the Process Control Block / Task structure
//! - Fixed-size PCB table with PID allocator and helpers
//! - init_process_management(): initializes PCB state and prints status line
//! - init_process_table(): finalizes Process Table setup and prints status line
//! - init_process_creation(): initializes the (demo) process creation subsystem and prints status line
//! - spawn(): creates a new process (PID, stack, initial CPU state) and enqueues it to ready queue
//! - Basic Round-Robin/FIFO scheduler:
//!     - init_process_scheduling(): initialize scheduler state and print status line
//!     - schedule_on_timer_tick(): timer-triggered RR rotation
//!     - yield_current(): cooperative yield
//!     - exit_current(): terminate current process and schedule next
//! - Context Switching (logical/minimal):
//!     - init_context_switching(): initialize context switching subsystem and print status line
//!     - save_current_process_state(): save current stack pointer into the PCB (best-effort snapshot)
//!     - load_process_state(pid): read saved CPU state from PCB
//!     - switch_to_process(next_pid): logically switch from current to next (updates PCB states and CURRENT_PID)
//! - Process Termination (Exit):
//!     - init_process_termination(): initialize termination submodule and print status line
//!     - terminate_process(pid): remove from ready queue + free PCB slot + release resources
//!     - exit_current(): terminate the current process and schedule next
//! - Finalization:
//!     - finalize_process_management_module(): print Process management module setup success line
//!
//! On successful initialization, prints:
//! - "Successful timer Process Control Block (PCB) / Task Structure Setup"
//! - "Successful Process Table / List Setup"
//! - "Successful Process Creation (Fork/Spawn) Setup"
//! - "Successful Process Scheduling (Basic Round-Robin or FIFO) Setup"
//! - "Successful Context Switching Setup"
//! - "Successful Process Termination (Exit) Setup"
//! - "Successful Process management module Setup"
//!
//! Note: The context switching here is a logical/safe scaffold that updates PCB
//! state and CURRENT_PID. It avoids inline assembly and does not actually jump to
//! another instruction pointer. It is suitable for compiling and running under
//! the current environment while providing the structure/API for real context
//! switching to be integrated later.

use core::sync::atomic::{AtomicU32, Ordering};

// VGA constants (same as other modules)
const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Rows for the setup confirmation lines
// Keep these below exception/timer rows to avoid overlap.
const ROW_PCB_SETUP_SUCCESS: usize = 16;
const ROW_PROCESS_TABLE_SETUP_SUCCESS: usize = 17;
const ROW_PROCESS_CREATION_SETUP_SUCCESS: usize = 18;
const ROW_PROCESS_SCHEDULING_SETUP_SUCCESS: usize = 19;
const ROW_CONTEXT_SWITCHING_SETUP_SUCCESS: usize = 20;
const ROW_PROCESS_TERMINATION_SETUP_SUCCESS: usize = 21;
const ROW_PROCESS_MGMT_MODULE_SETUP_SUCCESS: usize = 22;

// ===== Task/Scheduling State =====

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum TaskState {
    Ready,
    Running,
    Blocked,
}

// ===== CPU State Placeholder =====
// This is a simplified register state. It is sufficient as a placeholder
// for future context switching work. Fields are u64 to match x86_64.

#[derive(Copy, Clone)]
pub struct CpuState {
    // General purpose registers
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8:  u64,
    pub r9:  u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    // Instruction pointer and flags
    pub rip: u64,
    pub rflags: u64,

    // Stack pointer (current/last-saved)
    pub rsp: u64,
}

// A safe zeroed state constructor
impl CpuState {
    pub const fn zero() -> Self {
        Self {
            rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: 0,
            r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
            rip: 0, rflags: 0, rsp: 0,
        }
    }
}

// ===== Basic Memory Information =====
// To be extended once a memory manager is added.

#[derive(Copy, Clone)]
pub struct MemoryInfo {
    pub code_start: usize,
    pub code_end:   usize,
    pub data_start: usize,
    pub data_end:   usize,
    pub heap_start: usize,
    pub heap_end:   usize,
    pub stack_start: usize,
    pub stack_end:   usize,
}

impl MemoryInfo {
    pub const fn empty() -> Self {
        Self {
            code_start: 0, code_end: 0,
            data_start: 0, data_end: 0,
            heap_start: 0, heap_end: 0,
            stack_start: 0, stack_end: 0,
        }
    }
}

// ===== Process Control Block (PCB) =====

#[derive(Copy, Clone)]
pub struct Pcb {
    pub pid: u32,
    pub parent_pid: Option<u32>,

    pub state: TaskState,

    // Saved CPU state for this task
    pub cpu: CpuState,

    // Explicit stack pointers (may duplicate cpu.rsp for clarity)
    pub kernel_stack_ptr: u64,
    pub user_stack_ptr: Option<u64>,

    // Index into the fixed kernel stack pool (if allocated by spawn)
    pub kstack_index: Option<usize>,

    // Basic memory info (placeholders for now)
    pub mem: MemoryInfo,
}

// ===== Fixed-size PCB table and PID allocator =====

const MAX_PROCS: usize = 16;

static NEXT_PID: AtomicU32 = AtomicU32::new(1);

// Safety: accessed only within unsafe blocks in this module; no concurrency yet.
static mut PCB_TABLE: [Option<Pcb>; MAX_PROCS] = [None; MAX_PROCS];

// ---- PID management ----

#[allow(dead_code)]
pub fn allocate_pid() -> u32 {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

// ---- Basic process creation/removal/lookup ----

#[allow(dead_code)]
pub fn create_process(parent: Option<u32>, mem: MemoryInfo, kernel_sp: u64, user_sp: Option<u64>) -> Option<u32> {
    let pid = allocate_pid();
    let pcb = Pcb {
        pid,
        parent_pid: parent,
        state: TaskState::Ready,
        cpu: CpuState::zero(),
        kernel_stack_ptr: kernel_sp,
        user_stack_ptr: user_sp,
        kstack_index: None, // Unknown (not from our internal pool)
        mem,
    };

    unsafe {
        for slot in PCB_TABLE.iter_mut() {
            if slot.is_none() {
                *slot = Some(pcb);
                return Some(pid);
            }
        }
    }
    None
}

#[allow(dead_code)]
pub fn get_process(pid: u32) -> Option<Pcb> {
    unsafe {
        for slot in PCB_TABLE.iter() {
            if let Some(p) = slot {
                if p.pid == pid {
                    return Some(*p);
                }
            }
        }
    }
    None
}

fn get_process_mut(pid: u32) -> Option<&'static mut Pcb> {
    unsafe {
        for slot in PCB_TABLE.iter_mut() {
            if let Some(p) = slot.as_mut() {
                if p.pid == pid {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[allow(dead_code)]
pub fn remove_process(pid: u32) -> bool {
    unsafe {
        for slot in PCB_TABLE.iter_mut() {
            if let Some(p) = slot {
                if p.pid == pid {
                    *slot = None;
                    return true;
                }
            }
        }
    }
    false
}

// ===== Process Table / List helpers =====

/// Initialize the PCB structures and print the PCB setup line.
pub fn init_process_management() {
    // Clear PCB table and reset PID counter
    unsafe {
        for slot in PCB_TABLE.iter_mut() {
            *slot = None;
        }
    }
    NEXT_PID.store(1, Ordering::Relaxed);

    // Print confirmation line
    vga_write_line(
        ROW_PCB_SETUP_SUCCESS,
        "Successful timer Process Control Block (PCB) / Task Structure Setup",
        0x0a, // light green on black
    );
}

/// Initialize the Process Table / List and print the additional success line.
pub fn init_process_table() {
    // Table is already cleared in init_process_management().
    // This function finalizes the Process Table initialization and reports success.
    vga_write_line(
        ROW_PROCESS_TABLE_SETUP_SUCCESS,
        "Successful Process Table / List Setup",
        0x0a, // light green on black
    );
}

/// Returns true if a process with the given PID exists.
#[allow(dead_code)]
pub fn process_exists(pid: u32) -> bool {
    get_process(pid).is_some()
}

/// Returns the number of used slots (active processes).
#[allow(dead_code)]
pub fn process_count() -> usize {
    unsafe {
        let mut used = 0;
        for slot in PCB_TABLE.iter() {
            if slot.is_some() {
                used += 1;
            }
        }
        used
    }
}

/// Returns the total capacity of the process table.
#[allow(dead_code)]
pub const fn process_capacity() -> usize {
    MAX_PROCS
}

/// Returns the number of free slots.
#[allow(dead_code)]
pub fn process_free_slots() -> usize {
    process_capacity() - process_count()
}

/// Fills `out` with PIDs of active processes, returning the number written.
#[allow(dead_code)]
pub fn list_pids(out: &mut [u32]) -> usize {
    let mut n = 0;
    unsafe {
        for slot in PCB_TABLE.iter() {
            if let Some(pcb) = slot {
                if n < out.len() {
                    out[n] = pcb.pid;
                    n += 1;
                } else {
                    break;
                }
            }
        }
    }
    n
}

/// Returns the index of the first free slot (useful for debugging).
#[allow(dead_code)]
pub fn first_free_slot() -> Option<usize> {
    unsafe {
        for (i, slot) in PCB_TABLE.iter().enumerate() {
            if slot.is_none() {
                return Some(i);
            }
        }
    }
    None
}

// ===== Process Creation (Fork/Spawn) =====
// - Initialize a new PCB
// - Assign PID
// - Allocate stack
// - Set initial register state (entry point, stack pointer)
// - Add PCB to the ready queue

const KERNEL_STACK_SIZE: usize = 4096;

// Simple fixed pool of kernel stacks and usage flags
// Safety: accessed under unsafe blocks; single-core init/demo usage.
static mut KERNEL_STACKS: [[u8; KERNEL_STACK_SIZE]; MAX_PROCS] = [[0; KERNEL_STACK_SIZE]; MAX_PROCS];
static mut KSTACK_IN_USE: [bool; MAX_PROCS] = [false; MAX_PROCS];

// Demo ready queue: ring buffer of PIDs.
// Safety: accessed under unsafe blocks; single-core init/demo usage.
static mut READY_QUEUE: [u32; MAX_PROCS] = [0; MAX_PROCS];
static mut READY_HEAD: usize = 0;
static mut READY_TAIL: usize = 0;

fn ready_queue_init() {
    unsafe {
        READY_HEAD = 0;
        READY_TAIL = 0;
        for i in 0..MAX_PROCS {
            READY_QUEUE[i] = 0;
        }
    }
}

fn ready_enqueue(pid: u32) -> bool {
    unsafe {
        let next_tail = (READY_TAIL + 1) % MAX_PROCS;
        if next_tail == READY_HEAD {
            // queue full
            return false;
        }
        READY_QUEUE[READY_TAIL] = pid;
        READY_TAIL = next_tail;
        true
    }
}

#[allow(dead_code)]
pub fn ready_dequeue() -> Option<u32> {
    unsafe {
        if READY_HEAD == READY_TAIL {
            return None;
        }
        let pid = READY_QUEUE[READY_HEAD];
        READY_QUEUE[READY_HEAD] = 0;
        READY_HEAD = (READY_HEAD + 1) % MAX_PROCS;
        Some(pid)
    }
}

// Remove all instances of pid from the ready queue.
fn ready_remove(pid: u32) -> bool {
    unsafe {
        // Calculate current count
        let count = if READY_TAIL >= READY_HEAD {
            READY_TAIL - READY_HEAD
        } else {
            (MAX_PROCS - READY_HEAD) + READY_TAIL
        };

        let mut removed = false;
        for _ in 0..count {
            if let Some(p) = ready_dequeue() {
                if p != pid {
                    let _ = ready_enqueue(p);
                } else {
                    removed = true;
                }
            }
        }
        removed
    }
}

fn allocate_kernel_stack_top() -> Option<(usize, u64)> {
    unsafe {
        for i in 0..MAX_PROCS {
            if !KSTACK_IN_USE[i] {
                KSTACK_IN_USE[i] = true;

                // Compute the top-of-stack address
                let base_ptr = KERNEL_STACKS.as_mut_ptr().add(i) as *mut u8;
                let top_ptr = base_ptr.add(KERNEL_STACK_SIZE) as u64;
                return Some((i, top_ptr));
            }
        }
    }
    None
}

fn free_kernel_stack(index: usize) {
    unsafe {
        if index < MAX_PROCS {
            KSTACK_IN_USE[index] = false;
            // Optional: zero stack memory for cleanliness (omitted for speed)
        }
    }
}

#[allow(dead_code)]
pub fn init_process_creation() {
    // Initialize ready queue and any internal state
    ready_queue_init();

    // Print confirmation line
    vga_write_line(
        ROW_PROCESS_CREATION_SETUP_SUCCESS,
        "Successful Process Creation (Fork/Spawn) Setup",
        0x0a, // light green on black
    );

    // Initialize scheduler state and print success line
    init_process_scheduling();

    // Initialize context switching scaffold and print success line
    init_context_switching();

    // Initialize termination (exit) submodule and print success line
    init_process_termination();

    // Finalize the whole Process management module and print success line
    finalize_process_management_module();
}

/// Spawn a new process with the given entry point (instruction pointer).
/// Returns the new PID on success.
#[allow(dead_code)]
pub fn spawn(entry_point: u64) -> Option<u32> {
    // 1) Allocate PID
    let pid = allocate_pid();

    // 2) Allocate a kernel stack and compute top-of-stack (stack grows down)
    let (kstack_idx, kstack_top) = match allocate_kernel_stack_top() {
        Some(v) => v,
        None => return None,
    };

    // 3) Initialize PCB with initial CPU state
    let mut cpu = CpuState::zero();
    cpu.rip = entry_point;
    cpu.rsp = kstack_top;

    let pcb = Pcb {
        pid,
        parent_pid: None,
        state: TaskState::Ready,
        cpu,
        kernel_stack_ptr: kstack_top,
        user_stack_ptr: None,
        kstack_index: Some(kstack_idx),
        mem: MemoryInfo::empty(),
    };

    // 4) Store PCB in the first free slot of the PCB_TABLE
    let mut stored = false;
    unsafe {
        for slot in PCB_TABLE.iter_mut() {
            if slot.is_none() {
                *slot = Some(pcb);
                stored = true;
                break;
            }
        }
    }
    if !stored {
        // In a more complete kernel, free the stack here.
        free_kernel_stack(kstack_idx);
        return None;
    }

    // 5) Enqueue PID into the ready queue
    if !ready_enqueue(pid) {
        // Mark the PCB/stack as free again here.
        let _ = remove_process(pid);
        free_kernel_stack(kstack_idx);
        return None;
    }

    Some(pid)
}

// ===== Basic Round-Robin / FIFO Scheduler =====
//
// - Maintains CURRENT_PID
// - On each timer tick or explicit yield, moves the current process
//   to the tail of the ready queue (if still runnable) and runs the next.
// - exit_current() removes the running process and picks the next.
//
// With Context Switching scaffold:
// - rr_rotate() now uses switch_to_process(next_pid) to perform the logical switch.

static mut CURRENT_PID: Option<u32> = None;

/// Initialize the scheduler and print success line.
///
/// Safe to call even when no processes exist yet.
pub fn init_process_scheduling() {
    unsafe {
        CURRENT_PID = None;
    }
    vga_write_line(
        ROW_PROCESS_SCHEDULING_SETUP_SUCCESS,
        "Successful Process Scheduling (Basic Round-Robin or FIFO) Setup",
        0x0a, // light green on black
    );
}

/// Initialize the context switching subsystem and print success line.
///
/// This is a minimal, safe scaffold that saves/loads PCB.cpu state logically
/// and updates CURRENT_PID. It does not perform real register switching yet.
pub fn init_context_switching() {
    vga_write_line(
        ROW_CONTEXT_SWITCHING_SETUP_SUCCESS,
        "Successful Context Switching Setup",
        0x0a, // light green on black
    );
}

/// Initialize the termination subsystem and print success line.
pub fn init_process_termination() {
    vga_write_line(
        ROW_PROCESS_TERMINATION_SETUP_SUCCESS,
        "Successful Process Termination (Exit) Setup",
        0x0a, // light green on black
    );
}

/// Finalize the entire Process management module and print success line.
pub fn finalize_process_management_module() {
    vga_write_line(
        ROW_PROCESS_MGMT_MODULE_SETUP_SUCCESS,
        "Successful Process management module Setup",
        0x0a, // light green on black
    );
}

/// Internal helper: set task state for a pid.
fn set_task_state(pid: u32, state: TaskState) {
    if let Some(p) = get_process_mut(pid) {
        p.state = state;
    }
}

/// Internal: pick next ready process and perform a logical context switch.
/// Returns the pid selected, if any.
fn pick_next_ready_to_run() -> Option<u32> {
    if let Some(next_pid) = ready_dequeue() {
        let _ = switch_to_process(next_pid);
        Some(next_pid)
    } else {
        // No ready tasks; nothing to run
        unsafe { CURRENT_PID = None; }
        None
    }
}

/// Called by timer tick to perform a round-robin rotation.
/// Exported so the timer module can call into the scheduler.
#[allow(dead_code)]
pub fn schedule_on_timer_tick() {
    rr_rotate();
}

/// Cooperative yield from the current task.
#[allow(dead_code)]
pub fn yield_current() {
    rr_rotate();
}

/// Terminate a specific process (remove from ready queue, free resources, free PCB slot).
#[allow(dead_code)]
pub fn terminate_process(pid: u32) -> bool {
    // Remove from ready queue
    let _ = ready_remove(pid);

    // Release resources (stack, memory placeholders)
    if let Some(pcb) = get_process(pid) {
        if let Some(idx) = pcb.kstack_index {
            free_kernel_stack(idx);
        }
        // Memory cleanup is a placeholder for now
        // (Once a memory manager exists, release regions owned by this process)
    }

    // Remove PCB entry
    let removed = remove_process(pid);

    // If it was the current process, clear CURRENT_PID
    let was_current = unsafe { CURRENT_PID == Some(pid) };
    if was_current {
        unsafe { CURRENT_PID = None; }
    }

    removed
}

/// Terminate the current task (simulate exit) and schedule next.
#[allow(dead_code)]
pub fn exit_current() {
    let cur = unsafe { CURRENT_PID };
    if let Some(pid) = cur {
        let _ = terminate_process(pid);
    }
    // Pick next task
    let _ = pick_next_ready_to_run();
}

/// Return current running pid, if any.
#[allow(dead_code)]
pub fn current_pid() -> Option<u32> {
    unsafe { CURRENT_PID }
}

// ===== Context Switching (Scaffold) =====
//
// The following functions provide a minimal, safe interface for context
// switching without inline assembly. They keep PCB.cpu in sync and update
// CURRENT_PID. Real register transfer/jump would be integrated later.

/// Save current process state (best-effort snapshot).
///
/// Captures a best-effort stack pointer using the address of a local variable,
/// and stores it into the current process's PCB (cpu.rsp + kernel_stack_ptr).
#[allow(dead_code)]
pub fn save_current_process_state() -> bool {
    let cur = unsafe { CURRENT_PID };
    if let Some(pid) = cur {
        // Derive a best-effort "current" stack pointer from a local variable address.
        let local = 0u8;
        let approx_rsp = (&local as *const u8 as usize) as u64;

        if let Some(p) = get_process_mut(pid) {
            p.cpu.rsp = approx_rsp;
            p.kernel_stack_ptr = approx_rsp;
            // We leave RIP/RFLAGS as-is (no actual trapframe here).
            return true;
        }
    }
    false
}

/// Load the saved process state for a given pid (read-only copy).
#[allow(dead_code)]
pub fn load_process_state(pid: u32) -> Option<CpuState> {
    get_process(pid).map(|p| p.cpu)
}

/// Update CPU registers from a CpuState (no-op placeholder).
///
/// In a real kernel this would use arch-specific code to load registers and
/// transfer control. Here it is intentionally a no-op for safety.
#[allow(dead_code)]
pub fn update_cpu_registers_from(_state: &CpuState) {
    // no-op in this scaffold
}

/// Switch execution (logically) to the chosen process.
/// - Saves the current process state (best-effort).
/// - Marks the next process as Running.
/// - Updates CURRENT_PID.
/// - Keeps PCB.cpu/kernel_stack_ptr consistent.
///
/// Returns true on success.
#[allow(dead_code)]
pub fn switch_to_process(next_pid: u32) -> bool {
    // 1) Save current (best-effort)
    let _ = save_current_process_state();

    // 2) Set next as Running
    set_task_state(next_pid, TaskState::Running);

    // 3) Update CURRENT_PID
    unsafe { CURRENT_PID = Some(next_pid); }

    // 4) Keep next PCB's stack pointers consistent with its saved CPU state
    if let Some(p) = get_process_mut(next_pid) {
        // Ensure the kernel stack pointer follows the saved rsp
        if p.cpu.rsp != 0 {
            p.kernel_stack_ptr = p.cpu.rsp;
        }
        // Placeholder for real register application:
        update_cpu_registers_from(&p.cpu);
        true
    } else {
        false
    }
}

/// Core RR step: move current to Ready (if still valid) and run next in queue.
fn rr_rotate() {
    // 1) If there is a current running task, place it back to Ready and enqueue it.
    let cur = unsafe { CURRENT_PID };
    if let Some(pid) = cur {
        // Only re-enqueue if it still exists (not exited) and in Running/Ready state
        if let Some(pcb) = get_process(pid) {
            if pcb.state == TaskState::Running || pcb.state == TaskState::Ready {
                set_task_state(pid, TaskState::Ready);
                let _ = ready_enqueue(pid); // ignore if queue full in this demo
            }
        }
    }

    // 2) Select next ready task and perform a logical context switch
    let _ = pick_next_ready_to_run();
}

// ===== VGA Text Helper =====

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