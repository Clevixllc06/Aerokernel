//! Thread Management (Foundational Component + Thread Creation + Scheduling + Context Switching + Thread Exit + Thread Synchronization Stubs)
//!
//! Provided so far:
//! - ThreadState enum
//! - ThreadControlBlock (TCB) structure skeleton
//! - CpuContext structure placeholder (register snapshot for context switching)
//! - Thread Table (fixed-size array of optional TCBs)
//! - Ready Queue (FIFO of runnable thread ids) – simple ring buffer
//! - Thread Creation (thread_create): allocates stack, initializes context, enqueues thread
//! - Thread Scheduling (schedule_next_thread): basic Round-Robin selection
//! - Context Switching (context_switch): stub + partial register preservation
//! - Thread Exit (thread_exit): mark terminated, free resources, remove from table and ready queue
//! - Thread Synchronization Stubs: thread_join + basic Mutex/Semaphore placeholders
//!
//! Printed lines (row numbers):
//!   Row 30: "Successful ThreadState enum Setup"
//!   Row 31: "Successful ThreadControlBlock (TCB) structure Setup"
//!   Row 32: "Successful Thread Table & Ready Queue Setup"
//!   Row 33: "Successful Thread Creation (thread_create) Setup"
//!   Row 34: "Successful Thread Scheduling (schedule_next_thread) Setup"
//!   Row 35: "Successful Context Switching (context_switch) Setup"
//!   Row 36: "Successful Thread Exit (thread_exit) Setup"
//!   Row 37: "Successful Thread Synchronization Stubs Setup"
//!   Row 38: "Successful Thread management module Setup"
//!
//! Future expansions may include:
//! - Real stack allocation via physical + virtual memory manager
//! - Full context switch assembly stubs (save/restore all required registers & FPU/SSE/AVX state)
//! - Thread destruction & cleanup
//! - Priority scheduling
//! - Blocking / wakeup integration
//! - User vs kernel threads
//!
//! Color scheme: light green (0x0a) on black for success lines.

#![allow(dead_code)]

const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Row assignments
const ROW_THREAD_STATE_ENUM_SUCCESS: usize = 30;
const ROW_TCB_STRUCTURE_SUCCESS: usize = 31;
const ROW_THREAD_TABLE_READY_QUEUE_SUCCESS: usize = 32;
const ROW_THREAD_CREATION_SUCCESS: usize = 33;
const ROW_THREAD_SCHEDULING_SUCCESS: usize = 34;
const ROW_THREAD_CONTEXT_SWITCHING_SUCCESS: usize = 35;
const ROW_THREAD_EXIT_SUCCESS: usize = 36;
const ROW_THREAD_SYNC_STUBS_SUCCESS: usize = 37;
const ROW_THREAD_MANAGEMENT_MODULE_SUCCESS: usize = 38;

// Maximum number of threads supported in this early prototype.
const MAX_THREADS: usize = 64;

// Per-thread stack size (early fixed-size approach)
const THREAD_STACK_SIZE: usize = 4096;

// Core thread lifecycle states.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ThreadState {
    /// Runnable and awaiting CPU time.
    Ready,
    /// Currently executing.
    Running,
    /// Waiting on an event / resource.
    Blocked,
    /// Finished; resources pending reclamation.
    Terminated,
}

/// Minimal CPU register context snapshot used during a (future) context switch.
///
/// Marked #[repr(C)] to ensure predictable layout for any future
/// assembly-language save/restore routines.
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct CpuContext {
    // General purpose registers (subset placeholder)
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbx: u64,
    pub rbp: u64,
    // Return RIP saved elsewhere (e.g., stack) in many ABIs; included for clarity.
    pub rip: u64,
    // Stack pointer snapshot (may duplicate TCB stack pointer field depending on design)
    pub rsp: u64,
    // RFLAGS (processor status)
    pub rflags: u64,
}

/// Thread Control Block (TCB)
///
/// Represents per-thread metadata needed by the scheduler and context switch
/// layer. This is a foundational skeleton that will be expanded as features
/// are implemented.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ThreadControlBlock {
    pub id: u64,
    pub stack_top: *mut u8,
    pub context: CpuContext,
    pub state: ThreadState,
    pub priority: u8,
}

impl ThreadControlBlock {
    /// Create a new TCB instance.
    ///
    /// In a more complete implementation:
    /// - Stack setup would push a return/trampoline frame.
    /// - context.rip would point to an entry wrapper that enables interrupts, etc.
    pub fn new(id: u64, stack_top: *mut u8, entry_point: u64) -> Self {
        let mut ctx = CpuContext::default();
        ctx.rip = entry_point;
        ctx.rsp = stack_top as u64;
        ctx.rflags = 0x202; // IF bit set
        ThreadControlBlock {
            id,
            stack_top,
            context: ctx,
            state: ThreadState::Ready,
            priority: 0,
        }
    }

    /// Legacy placeholder constructor (kept for backward compatibility if needed).
    pub fn new_placeholder(id: u64, stack_top: *mut u8, entry_point: u64) -> Self {
        Self::new(id, stack_top, entry_point)
    }
}

/// Global thread table: fixed-size array of optional TCBs.
static mut THREAD_TABLE: [Option<ThreadControlBlock>; MAX_THREADS] = [None; MAX_THREADS];

/// Early fixed-size stack pool for threads.
/// Each slot i corresponds to THREAD_TABLE[i] when allocated.
///
/// Safety: no synchronization yet (single-core bootstrap assumption).
static mut THREAD_STACKS: [[u8; THREAD_STACK_SIZE]; MAX_THREADS] = [[0; THREAD_STACK_SIZE]; MAX_THREADS];

/// Simple ring buffer ready queue storing thread ids (u64).
struct ReadyQueue {
    buffer: [u64; MAX_THREADS],
    head: usize,
    tail: usize,
    len: usize,
}

impl ReadyQueue {
    const fn new() -> Self {
        Self {
            buffer: [0; MAX_THREADS],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, tid: u64) -> bool {
        if self.len == MAX_THREADS {
            return false;
        }
        self.buffer[self.tail] = tid;
        self.tail = (self.tail + 1) % MAX_THREADS;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let tid = self.buffer[self.head];
        self.head = (self.head + 1) % MAX_THREADS;
        self.len -= 1;
        Some(tid)
    }

    #[allow(unused)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Remove a specific thread id from the queue while preserving order of others.
    /// Returns true if the item was found and removed.
    fn remove(&mut self, tid: u64) -> bool {
        if self.len == 0 {
            return false;
        }
        let n = self.len;
        let mut removed = false;
        for _ in 0..n {
            if let Some(cur) = self.pop() {
                if cur != tid {
                    let _ = self.push(cur);
                } else {
                    removed = true;
                }
            }
        }
        removed
    }
}

static mut READY_QUEUE: ReadyQueue = ReadyQueue::new();

/// Tracks the currently running thread (if any).
static mut CURRENT_THREAD_ID: Option<u64> = None;

/// Allocate a new placeholder thread (legacy function).
#[allow(dead_code)]
pub fn allocate_thread(entry_point: u64) -> Option<u64> {
    unsafe {
        for (idx, slot) in THREAD_TABLE.iter_mut().enumerate() {
            if slot.is_none() {
                let tid = idx as u64;
                // Placeholder null stack pointer until real stacks are implemented (legacy)
                let stack_ptr: *mut u8 = core::ptr::null_mut();
                let tcb = ThreadControlBlock::new_placeholder(tid, stack_ptr, entry_point);
                *slot = Some(tcb);
                let _ = READY_QUEUE.push(tid);
                return Some(tid);
            }
        }
    }
    None
}

/// Public API: Create a new kernel thread.
///
/// Steps:
/// 1. Find a free TCB slot.
/// 2. Allocate a stack from the static stack pool.
/// 3. Compute top-of-stack (grow-down model).
/// 4. Initialize CpuContext (RIP = entry function, RSP = stack top).
/// 5. Insert TCB into table.
/// 6. Enqueue thread id into ready queue.
///
/// Returns Some(thread_id) on success, None if table full.
pub fn thread_create(entry: extern "C" fn()) -> Option<u64> {
    unsafe {
        for (idx, slot) in THREAD_TABLE.iter_mut().enumerate() {
            if slot.is_none() {
                let tid = idx as u64;

                // Stack base for this thread
                let stack_base_ptr = THREAD_STACKS[idx].as_mut_ptr();

                // Top of stack (end of the allocated slice). Stacks grow downward.
                let mut stack_top = stack_base_ptr.add(THREAD_STACK_SIZE);

                // Align stack to 16 bytes (System V ABI / common convention)
                let aligned = (stack_top as usize & !0xF) as *mut u8;
                stack_top = aligned;

                let entry_addr = entry as usize as u64;

                let tcb = ThreadControlBlock::new(tid, stack_top, entry_addr);
                *slot = Some(tcb);

                let _ = READY_QUEUE.push(tid);
                return Some(tid);
            }
        }
    }
    None
}

/// Pop next runnable thread id (Round-Robin style).
#[allow(dead_code)]
pub fn dequeue_ready_thread() -> Option<u64> {
    unsafe { READY_QUEUE.pop() }
}

/// Basic Round-Robin scheduler: selects the next runnable thread.
///
/// Behavior:
/// - If there is a currently running thread that is still in Running state,
///   it is downgraded to Ready and re-enqueued (classic RR rotation).
/// - Pops the next thread id from READY_QUEUE.
/// - Marks that thread Running and updates CURRENT_THREAD_ID.
/// - Returns a mutable reference to its TCB (Option).
///
/// Notes:
/// - No actual context switch performed here; higher layer would use the
///   returned TCB.context to perform register/state restore.
/// - Does not yet handle Blocked/Terminated cleanup transitions.
/// - Safe wrapper around unsafe static mut usage (single-core assumption).
pub fn schedule_next_thread() -> Option<&'static mut ThreadControlBlock> {
    unsafe {
        // Re-queue current running thread (if still runnable)
        if let Some(cur_id) = CURRENT_THREAD_ID {
            let slot = &mut THREAD_TABLE[cur_id as usize];
            if let Some(tcb) = slot {
                if tcb.state == ThreadState::Running {
                    tcb.state = ThreadState::Ready;
                    let _ = READY_QUEUE.push(cur_id);
                }
            }
        }

        // Select next runnable
        if let Some(next_id) = READY_QUEUE.pop() {
            if let Some(tcb) = THREAD_TABLE[next_id as usize].as_mut() {
                tcb.state = ThreadState::Running;
                CURRENT_THREAD_ID = Some(next_id);
                return Some(tcb);
            }
        }

        // Nothing runnable
        None
    }
}

/// Return the currently running thread id (if any).
#[allow(dead_code)]
pub fn current_thread_id() -> Option<u64> {
    unsafe { CURRENT_THREAD_ID }
}

/// Thread exit: mark terminated, free its resources, and remove it from scheduler structures.
///
/// Returns true on success, false if the TID was invalid or not allocated.
pub fn thread_exit(tid: u64) -> bool {
    unsafe {
        let idx = tid as usize;
        if idx >= MAX_THREADS {
            return false;
        }

        if let Some(tcb) = THREAD_TABLE[idx].as_mut() {
            // Mark as terminated
            tcb.state = ThreadState::Terminated;

            // Remove from ready queue if present
            let _ = READY_QUEUE.remove(tid);

            // If it's the current thread, clear the marker
            if CURRENT_THREAD_ID == Some(tid) {
                CURRENT_THREAD_ID = None;
            }

            // "Free" resources in our prototype:
            // - Zero the stack slot
            THREAD_STACKS[idx] = [0u8; THREAD_STACK_SIZE];

            // - Remove TCB entry from table
            THREAD_TABLE[idx] = None;

            return true;
        }

        false
    }
}

/// Sample kernel thread function (does nothing yet).
extern "C" fn sample_kernel_thread() {
    loop {
        // Placeholder: in a real system we'd yield or wait for an event.
    }
}

/// Initialize the ThreadState enum subsystem.
pub fn init_thread_state_enum() {
    vga_write_line(
        ROW_THREAD_STATE_ENUM_SUCCESS,
        "Successful ThreadState enum Setup",
        0x0a,
    );
}

/// Initialize the ThreadControlBlock structure skeleton.
pub fn init_thread_control_block_structure() {
    let _dummy_stack: *mut u8 = core::ptr::null_mut();
    let _tcb = ThreadControlBlock::new_placeholder(0, _dummy_stack, 0);
    vga_write_line(
        ROW_TCB_STRUCTURE_SUCCESS,
        "Successful ThreadControlBlock (TCB) structure Setup",
        0x0a,
    );
}

/// Initialize the Thread Table & Ready Queue. Inserts a bootstrap placeholder kernel thread (id 0).
pub fn init_thread_table_and_ready_queue() {
    unsafe {
        if THREAD_TABLE[0].is_none() {
            let stack_base_ptr = THREAD_STACKS[0].as_mut_ptr();
            let mut stack_top = stack_base_ptr.add(THREAD_STACK_SIZE);
            let aligned = (stack_top as usize & !0xF) as *mut u8;
            stack_top = aligned;
            let tcb0 = ThreadControlBlock::new(0, stack_top, 0);
            THREAD_TABLE[0] = Some(tcb0);
            let _ = READY_QUEUE.push(0);
        }
    }
    vga_write_line(
        ROW_THREAD_TABLE_READY_QUEUE_SUCCESS,
        "Successful Thread Table & Ready Queue Setup",
        0x0a,
    );
}

/// Initialize thread creation facility.
/// Creates one sample kernel thread (id > 0) to demonstrate allocation.
///
/// Prints: "Successful Thread Creation (thread_create) Setup" at row 33.
pub fn init_thread_creation() {
    // Create a test thread (its code loops forever; it will not run yet until scheduled).
    let _ = thread_create(sample_kernel_thread);

    vga_write_line(
        ROW_THREAD_CREATION_SUCCESS,
        "Successful Thread Creation (thread_create) Setup",
        0x0a,
    );
}

/// Initialize the basic Round-Robin scheduler infrastructure.
/// Performs an initial schedule pass to mark a thread Running (if any),
/// then prints the success line.
pub fn init_thread_scheduling() {
    let _ = schedule_next_thread();
    vga_write_line(
        ROW_THREAD_SCHEDULING_SUCCESS,
        "Successful Thread Scheduling (schedule_next_thread) Setup",
        0x0a,
    );
}

/// Context switch initialization: currently sets up a stub facility for saving/loading
/// minimal CPU state. This does NOT yet perform a real jump between threads; instead,
/// it prepares the data structures and demonstrates how a future real switch would
/// operate.
///
/// Prints success line at row 35.
pub fn init_context_switching() {
    vga_write_line(
        ROW_THREAD_CONTEXT_SWITCHING_SUCCESS,
        "Successful Context Switching (context_switch) Setup",
        0x0a,
    );
}

/// Initialize the Thread Exit component (prints success line at row 36).
pub fn init_thread_exit() {
    vga_write_line(
        ROW_THREAD_EXIT_SUCCESS,
        "Successful Thread Exit (thread_exit) Setup",
        0x0a,
    );
}

/// Perform a (placeholder) context switch between the currently running thread and
/// the next scheduled thread.
///
/// What this stub does:
/// - Saves a minimal subset of the current CPU state (rsp, rbp) into the current TCB.
/// - Invokes the scheduler to pick the next thread.
/// - Loads the saved stack pointer of the next thread into its TCB context for inspection.
/// - DOES NOT modify the real hardware registers to transfer execution.
/// 
/// Safety / Limitations:
/// - This is a non-preemptive placeholder; actual execution does not migrate.
/// - In the future, this will be replaced (or gated behind a feature) with real
///   inline assembly that saves/restores callee-saved registers and transfers control.
#[allow(unused)]
pub fn context_switch_stub() {
    unsafe {
        // Save current thread minimal context
        if let Some(cur_id) = CURRENT_THREAD_ID {
            if let Some(cur_tcb) = THREAD_TABLE[cur_id as usize].as_mut() {
                let rsp_val: u64;
                let rbp_val: u64;
                core::arch::asm!("mov {}, rsp", out(reg) rsp_val);
                core::arch::asm!("mov {}, rbp", out(reg) rbp_val);
                cur_tcb.context.rsp = rsp_val;
                cur_tcb.context.rbp = rbp_val;
                // For a real implementation we would also capture r12-r15, rbx, rflags, and a return RIP.
            }
        }

        // Schedule the next runnable thread (updates CURRENT_THREAD_ID)
        let _next = schedule_next_thread();

        // (Future) Load next thread context (rsp, general registers, rip) and jump.
        // For now we intentionally do nothing to avoid destabilizing early bootstrap.
    }
}

/// (Sketch) Example of how a real context switch might look using inline assembly.
/// Not compiled by default. Provide behind a cfg if later needed.
///
/// Outline (not executed):
/// unsafe fn context_switch_real(from: &mut ThreadControlBlock, to: &mut ThreadControlBlock) { ... }

/// -------------------------------
/// Thread Synchronization Stubs
/// -------------------------------

/// Wait until another thread terminates (busy-wait stub).
///
/// Notes:
/// - Returns false if `tid` is invalid or if the caller tries to join itself.
/// - This early stub spins until the target thread slot is either in Terminated state
///   OR the slot becomes None (which happens after cleanup in thread_exit).
pub fn thread_join(tid: u64) -> bool {
    let idx = tid as usize;
    if idx >= MAX_THREADS {
        return false;
    }
    unsafe {
        if CURRENT_THREAD_ID == Some(tid) {
            // joining self is undefined; return false in this stub
            return false;
        }
        loop {
            let slot_ref = &THREAD_TABLE[idx];
            if slot_ref.is_none() {
                break;
            }
            if let Some(tcb) = slot_ref.as_ref() {
                if tcb.state == ThreadState::Terminated {
                    break;
                }
            }
            core::hint::spin_loop();
        }
    }
    true
}

/// Minimal Mutex placeholder to enable call sites and future integration with
/// proper blocking/wakeup and ownership checks.
/// This stub uses a naive spin lock approach and expects &mut self (exclusive access).
#[derive(Copy, Clone)]
pub struct MutexStub {
    locked: bool,
    owner: Option<u64>,
}

impl MutexStub {
    pub const fn new() -> Self {
        Self { locked: false, owner: None }
    }

    /// Acquire the mutex with a simple spin loop.
    /// `requester` is the thread id acquiring the lock (for debugging/ownership).
    pub fn lock(&mut self, requester: u64) {
        while self.locked {
            core::hint::spin_loop();
        }
        self.locked = true;
        self.owner = Some(requester);
    }

    /// Release the mutex if held by `requester`.
    pub fn unlock(&mut self, requester: u64) {
        if self.owner == Some(requester) {
            self.owner = None;
            self.locked = false;
        }
    }

    /// Read-only check for locked status.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

/// Minimal counting semaphore placeholder.
/// This stub uses busy-waiting and requires &mut self.
#[derive(Copy, Clone)]
pub struct SemaphoreStub {
    count: isize,
}

impl SemaphoreStub {
    pub const fn new(initial: isize) -> Self {
        Self { count: initial }
    }

    /// Decrement when available; busy-wait otherwise.
    pub fn wait(&mut self) {
        while self.count <= 0 {
            core::hint::spin_loop();
        }
        self.count -= 1;
    }

    /// Increment and (in a real kernel) wake one waiter.
    pub fn signal(&mut self) {
        self.count += 1;
    }

    pub fn current(&self) -> isize {
        self.count
    }
}

/// Initialize Thread Synchronization Stubs (prints rows 37 and 38).
pub fn init_thread_synchronization_stubs() {
    // Print success for synchronization stubs component
    vga_write_line(
        ROW_THREAD_SYNC_STUBS_SUCCESS,
        "Successful Thread Synchronization Stubs Setup",
        0x0a,
    );

    // Print final success for the overall Thread management module
    vga_write_line(
        ROW_THREAD_MANAGEMENT_MODULE_SUCCESS,
        "Successful Thread management module Setup",
        0x0a,
    );
}

/// Minimal VGA writer for a single line.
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