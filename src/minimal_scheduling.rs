//! Minimal Scheduling: Scheduler Data Structures + Scheduling Policies (Minimal)
//
//! Goal: Provide the core data structures for a simple scheduler:
//! - ReadyQueue (ring buffer FIFO) that stores schedulable entities
//! - SchedulerState holding the ready queue and current entity
//! - Entity identifiers that can reference either a Thread (TCB id) or Process (PCB pid)
//!
//! Keep it simple first (just a queue) and add a minimal policy layer.
//! ✅ Foundation for everything else, plus a working decision-making core.
//!
//! Integration note:
//! - This module offers basic scheduling decisions (FIFO / Round-Robin) around a ready queue.
//! - It avoids direct lookup into other modules’ private tables. Integration hooks can be
//!   added later to resolve TIDs/PIDs to TCB/PCB references.
//!
//! On init, prints:
//! - "Successful Scheduler Data Structures Setup" (row 39)
//! - "Successful Scheduling Policies (Minimal) Setup" (row 40)
//! - "Successful Scheduler Core Functions Setup" (row 41)
//! - "Successful Integration with Timer Management Setup" (row 42)
//! - "Successful System Calls for Scheduling Setup" (row 43)
//! - "Successful Context Switching Hooks Setup" (row 44)
//! - "Successful Debugging & Tracing Tools Setup" (row 45)
//! - "Successful minimal scheduling module Setup" (row 46)
// 
// Allow unused in staged kernel bring-up.
#![allow(dead_code)]

use crate::threadmanagement::ThreadControlBlock as TCB;

const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Choose free rows after previous modules:
// - row 39 used for Scheduler Data Structures (existing)
// - row 40 for Scheduling Policies (Minimal) success line
// - row 41 for Scheduler Core Functions success line
// - row 42 for Integration with Timer Management success line
// - row 43 for System Calls for Scheduling success line
// - row 44 for Context Switching Hooks success line
// - row 45 for Debugging & Tracing Tools success line
// - row 46 for Minimal Scheduling Module success line
const ROW_SCHEDULER_DATA_STRUCTURES_SUCCESS: usize = 39;
const ROW_SCHEDULING_POLICIES_SUCCESS: usize = 40;
const ROW_SCHEDULER_CORE_FUNCTIONS_SUCCESS: usize = 41;
const ROW_SCHEDULER_TIMER_INTEGRATION_SUCCESS: usize = 42;
const ROW_SCHEDULER_SYSCALLS_SUCCESS: usize = 43;
const ROW_SCHEDULER_CONTEXT_HOOKS_SUCCESS: usize = 44;
const ROW_SCHEDULER_DEBUG_TRACING_SUCCESS: usize = 45;
const ROW_MINIMAL_SCHEDULING_MODULE_SUCCESS: usize = 46;

// Public handle aliases for clarity when interfacing with other modules
pub type ThreadId = u64; // matches threadmanagement.rs
pub type ProcessId = u32; // matches processmanagement.rs

/// A schedulable entity can be a thread (TCB id) or a process (PID).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SchedEntityId {
    Thread(ThreadId),
    Process(ProcessId),
}

/// Minimal set of scheduling policies.
/// - FIFO: Always take the front of the ready queue; current is not re-enqueued.
/// - RoundRobin: Move current (if any) to the back, then pick the front.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SchedulingPolicy {
    Fifo,
    RoundRobin,
}

/// Simple ring-buffer FIFO for schedulable entities.
/// Fixed capacity, no dynamic allocations.
const READY_CAPACITY: usize = 128;

#[derive(Copy, Clone)]
struct ReadyQueue {
    buffer: [SchedEntityId; READY_CAPACITY],
    head: usize,
    tail: usize,
    len: usize,
}

impl ReadyQueue {
    const fn new() -> Self {
        Self {
            buffer: [SchedEntityId::Thread(0); READY_CAPACITY],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, ent: SchedEntityId) -> bool {
        if self.len == READY_CAPACITY {
            return false;
        }
        self.buffer[self.tail] = ent;
        self.tail = (self.tail + 1) % READY_CAPACITY;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<SchedEntityId> {
        if self.len == 0 {
            return None;
        }
        let ent = self.buffer[self.head];
        self.head = (self.head + 1) % READY_CAPACITY;
        self.len -= 1;
        Some(ent)
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn len(&self) -> usize {
        self.len
    }

    /// Remove a specific entity (if present) while preserving order of others.
    fn remove(&mut self, target: SchedEntityId) -> bool {
        if self.len == 0 {
            return false;
        }
        let n = self.len;
        let mut removed = false;
        for _ in 0..n {
            if let Some(cur) = self.pop() {
                if cur != target {
                    let _ = self.push(cur);
                } else {
                    removed = true;
                }
            }
        }
        removed
    }

    /// Read-only iteration snapshot of up to `limit` entities in FIFO order.
    fn snapshot(&self, out_ids: &mut [u64], out_kinds: &mut [u8]) -> u8 {
        let limit = core::cmp::min(out_ids.len(), out_kinds.len());
        let mut count: usize = 0;
        let mut idx = self.head;
        let mut remaining = self.len;
        while remaining > 0 && count < limit {
            let ent = self.buffer[idx];
            match ent {
                SchedEntityId::Thread(t) => {
                    out_kinds[count] = 0; // T
                    out_ids[count] = t as u64;
                }
                SchedEntityId::Process(p) => {
                    out_kinds[count] = 1; // P
                    out_ids[count] = p as u64;
                }
            }
            idx = (idx + 1) % READY_CAPACITY;
            remaining -= 1;
            count += 1;
        }
        count as u8
    }
}

/// Global scheduler state holding the ready queue, the current entity, and the policy.
struct SchedulerState {
    ready: ReadyQueue,
    current: Option<SchedEntityId>,
    policy: SchedulingPolicy,
}

impl SchedulerState {
    const fn new() -> Self {
        Self {
            ready: ReadyQueue::new(),
            current: None,
            policy: SchedulingPolicy::RoundRobin, // sensible default
        }
    }
}

// Safety: single-core bootstrap assumption; no concurrent mutation.
static mut SCHEDULER_STATE: SchedulerState = SchedulerState::new();

// ---------------------------------------------------------
// Context Switching Hooks: registration and orchestration
// ---------------------------------------------------------

// Optional hook: resolve a ThreadId -> owning ProcessId.
// If not registered, PCB switching will be skipped.
type ResolvePidFromTidHook = fn(ThreadId) -> Option<ProcessId>;
static mut RESOLVE_PID_FROM_TID_HOOK: Option<ResolvePidFromTidHook> = None;

// Optional hook: obtain the current running ThreadId (after a switch stub).
// Lets us discover the next TID selected by threadmanagement::context_switch_stub().
type GetCurrentTidHook = fn() -> Option<ThreadId>;
static mut GET_CURRENT_TID_HOOK: Option<GetCurrentTidHook> = None;

// Optional hook: perform a PCB switch (address space / mm context).
// Called with (old_pid, new_pid); Either may be None during early boot.
type SwitchPcbHook = fn(Option<ProcessId>, Option<ProcessId>);
static mut SWITCH_PCB_HOOK: Option<SwitchPcbHook> = None;

// Track our notion of the currently active ProcessId to drive PCB switching decisions.
static mut CURRENT_PID_TRACKED: Option<ProcessId> = None;

/// Register a resolver to map ThreadId -> ProcessId.
pub fn register_tcb_to_pid_resolver(hook: ResolvePidFromTidHook) {
    unsafe { RESOLVE_PID_FROM_TID_HOOK = Some(hook) }
}

/// Register a getter that returns the current running ThreadId.
pub fn register_current_thread_getter(hook: GetCurrentTidHook) {
    unsafe { GET_CURRENT_TID_HOOK = Some(hook) }
}

/// Register a hook that performs the low-level PCB switch between processes.
pub fn register_pcb_switch_hook(hook: SwitchPcbHook) {
    unsafe { SWITCH_PCB_HOOK = Some(hook) }
}

/// Initialization entry for the context switching hooks.
/// Prints the success line at row 44.
pub fn init_scheduler_context_switching_hooks() {
    unsafe {
        CURRENT_PID_TRACKED = None;
    }
    vga_write_line(
        ROW_SCHEDULER_CONTEXT_HOOKS_SUCCESS,
        "Successful Context Switching Hooks Setup",
        0x0a, // light green on black
    );
}

/// Internal: try to switch PCB after the thread switch stub has picked a next TID.
/// This executes after the stub so we can query the selected TID via a registered getter.
fn maybe_switch_pcb_after_stub() {
    // Obtain next ThreadId (if the getter is available)
    let next_tid = unsafe { GET_CURRENT_TID_HOOK.and_then(|f| f()) };
    // Resolve its owning ProcessId if possible
    let next_pid = match (next_tid, unsafe { RESOLVE_PID_FROM_TID_HOOK }) {
        (Some(tid), Some(resolver)) => resolver(tid),
        _ => None,
    };

    // Issue PCB switch if a hook is present
    if let Some(switch_pcb) = unsafe { SWITCH_PCB_HOOK } {
        let old_pid = unsafe { CURRENT_PID_TRACKED };
        switch_pcb(old_pid, next_pid);
        unsafe { CURRENT_PID_TRACKED = next_pid; }
    }

    // Tracing: record which thread is now running (if enabled).
    if tracing_is_enabled() {
        if let Some(tid) = next_tid {
            trace_running_entity(Some(SchedEntityId::Thread(tid)));
        } else {
            trace_running_entity(None);
        }
    }
}

/// Centralized, hooks-aware context switch:
/// - Keeps local Round-Robin bookkeeping coherent
/// - Invokes low-level thread switch stub (already provided)
/// - Applies PCB switch via registered hooks (if available)
fn perform_context_switch_with_hooks() {
    // Maintain this module's RR notion of "current" entity.
    scheduler_yield_current();

    // Perform safe low-level thread rotation.
    // Per design, the stub does:
    //  - save minimal context of current
    //  - call threadmanagement::schedule_next_thread()
    //  - choose next thread
    crate::threadmanagement::context_switch_stub();

    // After the stub chose next TID, resolve and switch PCB if hooks are available.
    maybe_switch_pcb_after_stub();
}

// ------------------------------
// Initialization entry points
// ------------------------------

/// Initialization entry for the Scheduler Data Structures.
/// Prints the success line at row 39.
pub fn init_scheduler_data_structures() {
    // Ensure a clean initial state (not strictly necessary due to const init)
    unsafe {
        SCHEDULER_STATE = SchedulerState::new();
    }

    vga_write_line(
        ROW_SCHEDULER_DATA_STRUCTURES_SUCCESS,
        "Successful Scheduler Data Structures Setup",
        0x0a, // light green on black
    );
}

/// Initialization entry for minimal scheduling policies (FIFO / Round-Robin).
/// Prints the success line at row 40.
pub fn init_scheduling_policies_minimal() {
    // Keep default policy (RoundRobin) or set explicitly if desired
    unsafe {
        SCHEDULER_STATE.policy = SchedulingPolicy::RoundRobin;
    }

    vga_write_line(
        ROW_SCHEDULING_POLICIES_SUCCESS,
        "Successful Scheduling Policies (Minimal) Setup",
        0x0a, // light green on black
    );
}

/// Initialize Scheduler Core Functions (wrappers and integration stubs).
/// Also initializes the scheduling-related system calls.
/// Prints the success line at row 41 and the syscalls success line at row 43.
pub fn init_scheduler_core_functions() {
    vga_write_line(
        ROW_SCHEDULER_CORE_FUNCTIONS_SUCCESS,
        "Successful Scheduler Core Functions Setup",
        0x0a, // light green on black
    );

    // Initialize system-call interface for scheduling.
    init_scheduler_syscalls();

    // Initialize Context Switching Hooks.
    init_scheduler_context_switching_hooks();
}

// -------------------------------
// Ready queue primitive helpers
// -------------------------------

/// Enqueue a thread by its ThreadId into the ready queue.
pub fn scheduler_enqueue_thread(tid: ThreadId) -> bool {
    unsafe { SCHEDULER_STATE.ready.push(SchedEntityId::Thread(tid)) }
}

/// Enqueue a process by its ProcessId into the ready queue.
pub fn scheduler_enqueue_process(pid: ProcessId) -> bool {
    unsafe { SCHEDULER_STATE.ready.push(SchedEntityId::Process(pid)) }
}

/// Dequeue next schedulable entity (if any).
pub fn scheduler_dequeue() -> Option<SchedEntityId> {
    unsafe { SCHEDULER_STATE.ready.pop() }
}

/// Remove a specific entity from the ready queue (if present).
pub fn scheduler_remove(ent: SchedEntityId) -> bool {
    unsafe { SCHEDULER_STATE.ready.remove(ent) }
}

/// Set the currently running entity (no policy enforcement here).
pub fn scheduler_set_current(ent: Option<SchedEntityId>) {
    unsafe {
        SCHEDULER_STATE.current = ent;
    }
}

/// Get the currently running entity (if any).
pub fn scheduler_current() -> Option<SchedEntityId> {
    unsafe { SCHEDULER_STATE.current }
}

/// Ready queue status helpers.
pub fn scheduler_ready_is_empty() -> bool {
    unsafe { SCHEDULER_STATE.ready.is_empty() }
}

pub fn scheduler_ready_len() -> usize {
    unsafe { SCHEDULER_STATE.ready.len() }
}

/// Policy getters/setters.
pub fn scheduler_set_policy(policy: SchedulingPolicy) {
    unsafe {
        SCHEDULER_STATE.policy = policy;
    }
}

pub fn scheduler_policy() -> SchedulingPolicy {
    unsafe { SCHEDULER_STATE.policy }
}

/// Minimal decision-making core:
/// - For FIFO: pick the next from the ready queue and set it as current.
/// - For RoundRobin: move current (if any) to the back, then pick next from the ready queue.
///
/// Returns the chosen next entity (if any).
pub fn scheduler_pick_next() -> Option<SchedEntityId> {
    // For tracing decisions, capture "previous" current before changes.
    let prev_current = unsafe { SCHEDULER_STATE.current };

    let (policy, next) = unsafe {
        match SCHEDULER_STATE.policy {
            SchedulingPolicy::Fifo => {
                let next = SCHEDULER_STATE.ready.pop();
                if next.is_some() {
                    SCHEDULER_STATE.current = next;
                }
                (SchedulingPolicy::Fifo, next)
            }
            SchedulingPolicy::RoundRobin => {
                // Move current (if any) to the end, simulating time-slice expiration.
                if let Some(cur) = SCHEDULER_STATE.current.take() {
                    let _ = SCHEDULER_STATE.ready.push(cur);
                }
                let next = SCHEDULER_STATE.ready.pop();
                if next.is_some() {
                    SCHEDULER_STATE.current = next;
                }
                (SchedulingPolicy::RoundRobin, next)
            }
        }
    };

    // Tracing: record a decision and current running entity after pick.
    if tracing_is_enabled() {
        let reason = unsafe { LAST_SWITCH_REASON };
        trace_scheduler_decision(reason, policy, prev_current, next);
        if let Some(n) = next {
            trace_running_entity(Some(n));
        }
    }

    next
}

/// Yield the current entity voluntarily (cooperative scheduling).
/// Effectively re-enqueues current at the back and clears it.
/// The next call to `scheduler_pick_next` will take the next ready entity.
pub fn scheduler_yield_current() {
    unsafe {
        if let Some(cur) = SCHEDULER_STATE.current.take() {
            let _ = SCHEDULER_STATE.ready.push(cur);
        }
    }
}

// -------------------------------
// Scheduler Core Functions (API)
// -------------------------------

/// Add a thread (by TCB reference) to the minimal scheduler's ready queue.
/// Returns true if enqueued.
pub fn add_to_ready_queue(thread: &mut TCB) -> bool {
    let tid = thread.id;
    unsafe { SCHEDULER_STATE.ready.push(SchedEntityId::Thread(tid)) }
}

/// Remove the next thread from the minimal scheduler's ready queue (FIFO order).
/// Returns Some(ThreadId) if one was available.
pub fn remove_from_ready_queue() -> Option<ThreadId> {
    unsafe {
        SCHEDULER_STATE
            .ready
            .pop()
            .and_then(|ent| match ent {
                SchedEntityId::Thread(tid) => Some(tid),
                _ => None,
            })
    }
}

/// Pick the next thread to run based on the current minimal policy.
///
/// Note:
/// - This function advances this module's internal ready queue state.
/// - To obtain a concrete TCB to operate on, it delegates to the thread management
///   scheduler which returns a &'static mut TCB (using its own ready queue).
pub fn pick_next_thread() -> Option<&'static mut TCB> {
    // Advance local policy state (keeps this module's bookkeeping coherent)
    let _ = scheduler_pick_next();

    // Delegate to thread management to obtain the next actual TCB handle.
    // This calls into the existing Round-Robin thread scheduler.
    crate::threadmanagement::schedule_next_thread()
}

/// Cooperative yield: re-enqueue current entity locally and invoke
/// the thread/process context-switch scaffold to rotate execution.
///
/// This enables manual "scheduling" without timer integration.
pub fn yield_cpu() {
    // Mark reason for tracing before the switch path
    set_last_switch_reason(DecisionReason::VoluntaryYield);
    // Use the centralized, hooks-aware context switch path
    perform_context_switch_with_hooks();
}

// ---------------------------------------------------------
// Integration with Timer Management (Preemptive Scheduling)
// ---------------------------------------------------------

// Default time slice in timer ticks (from PIT), can be tuned.
const DEFAULT_TIME_SLICE_TICKS: u64 = 5;

// Global time-slice counters (single-core bootstrap assumption).
static mut TIME_SLICE_TICKS: u64 = DEFAULT_TIME_SLICE_TICKS;
static mut SLICE_REMAINING: u64 = DEFAULT_TIME_SLICE_TICKS;

/// Initialize timer integration for preemptive scheduling and print success line.
pub fn init_scheduler_timer_integration() {
    unsafe {
        TIME_SLICE_TICKS = DEFAULT_TIME_SLICE_TICKS;
        SLICE_REMAINING = TIME_SLICE_TICKS;
    }
    vga_write_line(
        ROW_SCHEDULER_TIMER_INTEGRATION_SUCCESS,
        "Successful Integration with Timer Management Setup",
        0x0a, // light green on black
    );
}

/// Optional: configure time slice length in PIT ticks.
#[allow(unused)]
pub fn set_time_slice_ticks(ticks: u64) {
    unsafe {
        TIME_SLICE_TICKS = if ticks == 0 { 1 } else { ticks };
        SLICE_REMAINING = TIME_SLICE_TICKS;
    }
}

/// Hook called by the timer interrupt on every tick.
/// - Decrements remaining slice
/// - When expired, preempts current thread and resets slice
pub fn on_timer_tick() {
    let mut do_preempt = false;
    unsafe {
        if SLICE_REMAINING > 0 {
            SLICE_REMAINING -= 1;
        }
        if SLICE_REMAINING == 0 {
            // reset and preempt
            SLICE_REMAINING = TIME_SLICE_TICKS;
            do_preempt = true;
        }
    }

    if do_preempt {
        set_last_switch_reason(DecisionReason::TimeSliceExpired);
        // Use the centralized, hooks-aware context switch path
        perform_context_switch_with_hooks();
    }
}

// ---------------------------------------------------------
// System Calls for Scheduling: yield() and set_priority()
// ---------------------------------------------------------

/// Very small fixed-size priority table for processes.
/// Priority is optional initially; scheduler policy remains Round-Robin for now.
/// Values are stored for future use or debugging.
const MAX_PRIORITY_ENTRIES: usize = 64;

#[derive(Copy, Clone)]
struct PriorityEntry {
    pid: ProcessId,
    prio: u8,
    in_use: bool,
}

struct PriorityTable {
    entries: [PriorityEntry; MAX_PRIORITY_ENTRIES],
}

impl PriorityTable {
    const fn new() -> Self {
        Self {
            entries: [PriorityEntry {
                pid: 0,
                prio: 0,
                in_use: false,
            }; MAX_PRIORITY_ENTRIES],
        }
    }

    fn set(&mut self, pid: ProcessId, prio: u8) -> bool {
        // Update if exists
        for e in self.entries.iter_mut() {
            if e.in_use && e.pid == pid {
                e.prio = prio;
                return true;
            }
        }
        // Insert if space
        for e in self.entries.iter_mut() {
            if !e.in_use {
                e.in_use = true;
                e.pid = pid;
                e.prio = prio;
                return true;
            }
        }
        false
    }

    fn get(&self, pid: ProcessId) -> Option<u8> {
        for e in self.entries.iter() {
            if e.in_use && e.pid == pid {
                return Some(e.prio);
            }
        }
        None
    }

    #[allow(unused)]
    fn remove(&mut self, pid: ProcessId) -> bool {
        for e in self.entries.iter_mut() {
            if e.in_use && e.pid == pid {
                e.in_use = false;
                return true;
            }
        }
        false
    }
}

// Safety: single core, serialized init.
static mut PRIORITY_TABLE: PriorityTable = PriorityTable::new();

/// Initialize the kernel-side system-call interface for scheduling.
/// Prints the success line at row 43.
pub fn init_scheduler_syscalls() {
    // In a future step, this is where we'd register syscall numbers/handlers
    // into the syscall/trap table. For now, these are direct callable stubs.
    vga_write_line(
        ROW_SCHEDULER_SYSCALLS_SUCCESS,
        "Successful System Calls for Scheduling Setup",
        0x0a, // light green on black
    );
}

/// Kernel syscall stub: voluntary yield by the current thread/process.
/// - Re-enqueues current in Round-Robin fashion
/// - Triggers a cooperative context switch
pub fn sys_yield() {
    // Same implementation as yield_cpu, but exposed as syscall interface
    set_last_switch_reason(DecisionReason::VoluntaryYield);
    perform_context_switch_with_hooks();
}

/// Kernel syscall stub: set a process's priority (optional at first).
/// Returns true on success; the scheduling policy remains RR for now.
pub fn sys_set_priority(pid: ProcessId, priority: u8) -> bool {
    unsafe { PRIORITY_TABLE.set(pid, priority) }
}

/// Optional getter to inspect stored priority.
#[allow(unused)]
pub fn get_priority(pid: ProcessId) -> Option<u8> {
    unsafe { PRIORITY_TABLE.get(pid) }
}

// -----------------------------------
// Scheduling hooks for integration
// -----------------------------------

/// Hook: called when a new thread is created.
/// For now, simply enqueue to ready queue.
pub fn hook_thread_created(tid: ThreadId) {
    let _ = scheduler_enqueue_thread(tid);
}

/// Hook: called when a thread exits.
/// For now, remove from ready queue if present.
pub fn hook_thread_exit(tid: ThreadId) {
    let _ = scheduler_remove(SchedEntityId::Thread(tid));
}

/// Hook: called when a process priority changes (via syscall).
/// Currently a no-op beyond storing priority; placeholder for future policy.
pub fn hook_process_priority_changed(_pid: ProcessId, _new_prio: u8) {
    // Future: reorder multi-queues or adjust weights
}

// -----------------------------------
// Debugging & Tracing Tools
// -----------------------------------

/// Tracing: why a thread was chosen (last triggering cause).
#[repr(u8)]
#[derive(Copy, Clone)]
pub enum DecisionReason {
    None = 0,
    TimeSliceExpired = 1,
    VoluntaryYield = 2,
    FifoFront = 3,
    RoundRobin = 4,
}

#[repr(u8)]
#[derive(Copy, Clone)]
enum TraceKind {
    Running = 0,
    Decision = 1,
    QueueDump = 2,
}

#[derive(Copy, Clone)]
struct TraceEvent {
    kind: u8,          // TraceKind
    reason: u8,        // DecisionReason (for Decision)
    cur_kind: u8,      // 0=Thread,1=Process,255=None
    cur_id: u64,       // current entity id
    next_kind: u8,     // 0=Thread,1=Process,255=None
    next_id: u64,      // next entity id (for Decision/Running)
    ready_len: u16,    // current ready queue length
    snap_len: u8,      // number of items in snapshot arrays
    snap_kinds: [u8; 8],
    snap_ids: [u64; 8],
    seq: u32,          // monotonically increasing sequence
}

impl TraceEvent {
    const fn zero() -> Self {
        Self {
            kind: 0,
            reason: DecisionReason::None as u8,
            cur_kind: 255,
            cur_id: 0,
            next_kind: 255,
            next_id: 0,
            ready_len: 0,
            snap_len: 0,
            snap_kinds: [255; 8],
            snap_ids: [0; 8],
            seq: 0,
        }
    }
}

const TRACE_CAPACITY: usize = 128;
static mut TRACE_BUF: [TraceEvent; TRACE_CAPACITY] = [TraceEvent::zero(); TRACE_CAPACITY];
static mut TRACE_HEAD: usize = 0;
static mut TRACE_LEN: usize = 0;
static mut TRACE_SEQ: u32 = 0;
static mut TRACING_ENABLED: bool = false;
static mut LAST_SWITCH_REASON: DecisionReason = DecisionReason::None;

/// Initialize debugging and tracing tools for the scheduler (prints row 45).
pub fn init_scheduler_debug_tracing_tools() {
    unsafe {
        TRACING_ENABLED = false; // off by default
        TRACE_HEAD = 0;
        TRACE_LEN = 0;
        TRACE_SEQ = 0;
        LAST_SWITCH_REASON = DecisionReason::None;
    }
    vga_write_line(
        ROW_SCHEDULER_DEBUG_TRACING_SUCCESS,
        "Successful Debugging & Tracing Tools Setup",
        0x0a, // light green on black
    );
}

/// Finalize minimal scheduling module (prints row 46).
pub fn finalize_minimal_scheduling_module_setup() {
    vga_write_line(
        ROW_MINIMAL_SCHEDULING_MODULE_SUCCESS,
        "Successful minimal scheduling module Setup",
        0x0a, // light green on black
    );
}

/// Enable or disable tracing at runtime.
pub fn tracing_enable(enabled: bool) {
    unsafe { TRACING_ENABLED = enabled; }
}

/// Query tracing enabled state.
pub fn tracing_is_enabled() -> bool {
    unsafe { TRACING_ENABLED }
}

/// Clear the trace buffer.
pub fn tracing_clear() {
    unsafe {
        TRACE_HEAD = 0;
        TRACE_LEN = 0;
        TRACE_SEQ = 0;
    }
}

/// Set the last switch reason (used to annotate next decision).
fn set_last_switch_reason(r: DecisionReason) {
    unsafe { LAST_SWITCH_REASON = r; }
}

/// Internal: push a trace event (ring buffer).
fn trace_push(mut ev: TraceEvent) {
    if !tracing_is_enabled() {
        return;
    }
    unsafe {
        ev.seq = TRACE_SEQ;
        TRACE_SEQ = TRACE_SEQ.wrapping_add(1);

        let pos = (TRACE_HEAD + TRACE_LEN) % TRACE_CAPACITY;
        TRACE_BUF[pos] = ev;
        if TRACE_LEN < TRACE_CAPACITY {
            TRACE_LEN += 1;
        } else {
            TRACE_HEAD = (TRACE_HEAD + 1) % TRACE_CAPACITY;
        }
    }
}

/// Record which entity is running (Some) or idle/none (None).
fn trace_running_entity(ent: Option<SchedEntityId>) {
    if !tracing_is_enabled() {
        return;
    }
    let mut ev = TraceEvent::zero();
    ev.kind = TraceKind::Running as u8;
    ev.reason = DecisionReason::None as u8;
    ev.ready_len = scheduler_ready_len() as u16;
    match ent {
        Some(SchedEntityId::Thread(t)) => {
            ev.next_kind = 0;
            ev.next_id = t as u64;
        }
        Some(SchedEntityId::Process(p)) => {
            ev.next_kind = 1;
            ev.next_id = p as u64;
        }
        None => {
            ev.next_kind = 255;
            ev.next_id = 0;
        }
    }
    trace_push(ev);
}

/// Record a scheduler decision plus a short snapshot of the ready queue.
fn trace_scheduler_decision(
    reason: DecisionReason,
    policy: SchedulingPolicy,
    prev: Option<SchedEntityId>,
    next: Option<SchedEntityId>,
) {
    if !tracing_is_enabled() {
        return;
    }
    let mut ev = TraceEvent::zero();
    ev.kind = TraceKind::Decision as u8;
    ev.reason = match policy {
        SchedulingPolicy::Fifo => DecisionReason::FifoFront as u8,
        SchedulingPolicy::RoundRobin => DecisionReason::RoundRobin as u8,
    };
    // If we have a more specific external reason (timer vs yield), prefer it.
    let external = reason as u8;
    if external != DecisionReason::None as u8 {
        ev.reason = external;
    }
    ev.ready_len = scheduler_ready_len() as u16;

    match prev {
        Some(SchedEntityId::Thread(t)) => {
            ev.cur_kind = 0;
            ev.cur_id = t as u64;
        }
        Some(SchedEntityId::Process(p)) => {
            ev.cur_kind = 1;
            ev.cur_id = p as u64;
        }
        None => {
            ev.cur_kind = 255;
            ev.cur_id = 0;
        }
    }
    match next {
        Some(SchedEntityId::Thread(t)) => {
            ev.next_kind = 0;
            ev.next_id = t as u64;
        }
        Some(SchedEntityId::Process(p)) => {
            ev.next_kind = 1;
            ev.next_id = p as u64;
        }
        None => {
            ev.next_kind = 255;
            ev.next_id = 0;
        }
    }

    // Snapshot first few ready entries
    let mut ids: [u64; 8] = [0; 8];
    let mut kinds: [u8; 8] = [255; 8];
    let snap_len = unsafe { SCHEDULER_STATE.ready.snapshot(&mut ids, &mut kinds) };
    ev.snap_len = snap_len;
    ev.snap_ids = ids;
    ev.snap_kinds = kinds;

    trace_push(ev);
}

/// Dump a short snapshot of the current ready queue into the trace buffer.
pub fn trace_queue_state_snapshot() {
    if !tracing_is_enabled() {
        return;
    }
    let mut ev = TraceEvent::zero();
    ev.kind = TraceKind::QueueDump as u8;
    ev.reason = DecisionReason::None as u8;
    ev.ready_len = scheduler_ready_len() as u16;

    let mut ids: [u64; 8] = [0; 8];
    let mut kinds: [u8; 8] = [255; 8];
    let snap_len = unsafe { SCHEDULER_STATE.ready.snapshot(&mut ids, &mut kinds) };
    ev.snap_len = snap_len;
    ev.snap_ids = ids;
    ev.snap_kinds = kinds;

    trace_push(ev);
}

/// Optional: simplistic monitor command handler (stub) for a future kernel monitor.
/// Supported commands:
/// - "sched.trace" -> dump recent trace to VGA starting from `start_row`
/// - "sched.queue" -> dump current ready queue snapshot to VGA
/// - "sched.current" -> print current entity on one line
pub fn monitor_handle_command(cmd: &str, start_row: usize) -> usize {
    match cmd {
        "sched.trace" => dump_trace_to_vga(start_row, 20),
        "sched.queue" => dump_ready_queue_to_vga(start_row),
        "sched.current" => {
            dump_current_entity_to_vga(start_row);
            1
        }
        _ => 0,
    }
}

/// Dump recent trace events to VGA starting at `start_row`, up to `max_rows`.
/// Returns the number of rows written.
pub fn dump_trace_to_vga(start_row: usize, max_rows: usize) -> usize {
    let mut rows = 0usize;

    // Compose from oldest to newest
    let (head, len) = unsafe { (TRACE_HEAD, TRACE_LEN) };
    for i in 0..len {
        if rows >= max_rows {
            break;
        }
        let idx = (head + i) % TRACE_CAPACITY;
        let ev = unsafe { TRACE_BUF[idx] };
        let mut buf = [b' '; VGA_WIDTH];
        let mut w = 0usize;

        // Prefix with sequence
        append_str(&mut buf, &mut w, "SEQ=");
        append_u32_hex(&mut buf, &mut w, ev.seq);

        append_str(&mut buf, &mut w, " ");

        match ev.kind {
            x if x == TraceKind::Running as u8 => {
                append_str(&mut buf, &mut w, "RUN ");
                append_str(&mut buf, &mut w, "cur=");
                append_entity(&mut buf, &mut w, ev.next_kind, ev.next_id);
            }
            x if x == TraceKind::Decision as u8 => {
                append_str(&mut buf, &mut w, "DEC ");
                append_str(&mut buf, &mut w, "reason=");
                append_reason(&mut buf, &mut w, ev.reason);
                append_str(&mut buf, &mut w, " prev=");
                append_entity(&mut buf, &mut w, ev.cur_kind, ev.cur_id);
                append_str(&mut buf, &mut w, " next=");
                append_entity(&mut buf, &mut w, ev.next_kind, ev.next_id);
                append_str(&mut buf, &mut w, " len=");
                append_u16_dec(&mut buf, &mut w, ev.ready_len);
            }
            x if x == TraceKind::QueueDump as u8 => {
                append_str(&mut buf, &mut w, "Q ");
                append_str(&mut buf, &mut w, "len=");
                append_u16_dec(&mut buf, &mut w, ev.ready_len);
                append_str(&mut buf, &mut w, " [");
                let n = core::cmp::min(ev.snap_len as usize, 8);
                for j in 0..n {
                    if j > 0 {
                        append_str(&mut buf, &mut w, ",");
                    }
                    append_entity(&mut buf, &mut w, ev.snap_kinds[j], ev.snap_ids[j]);
                }
                append_str(&mut buf, &mut w, "]");
            }
            _ => {
                append_str(&mut buf, &mut w, "UNK");
            }
        }

        vga_write_line_bytes(start_row + rows, &buf[..w], 0x0f);
        rows += 1;
    }

    rows
}

/// Dump the current ready queue snapshot to VGA starting at `start_row`.
/// Returns the number of rows written (always 1).
pub fn dump_ready_queue_to_vga(start_row: usize) -> usize {
    let mut buf = [b' '; VGA_WIDTH];
    let mut w = 0usize;
    let len = scheduler_ready_len() as u16;

    append_str(&mut buf, &mut w, "READY len=");
    append_u16_dec(&mut buf, &mut w, len);
    append_str(&mut buf, &mut w, " [");

    let mut ids: [u64; 8] = [0; 8];
    let mut kinds: [u8; 8] = [255; 8];
    let snap_len = unsafe { SCHEDULER_STATE.ready.snapshot(&mut ids, &mut kinds) };

    for i in 0..(snap_len as usize) {
        if i > 0 {
            append_str(&mut buf, &mut w, ",");
        }
        append_entity(&mut buf, &mut w, kinds[i], ids[i]);
    }
    append_str(&mut buf, &mut w, "]");

    vga_write_line_bytes(start_row, &buf[..w], 0x0f);
    1
}

/// Dump the current entity to VGA on a single line at `start_row`.
fn dump_current_entity_to_vga(start_row: usize) {
    let mut buf = [b' '; VGA_WIDTH];
    let mut w = 0usize;
    append_str(&mut buf, &mut w, "CUR=");

    match scheduler_current() {
        Some(SchedEntityId::Thread(t)) => append_entity(&mut buf, &mut w, 0, t as u64),
        Some(SchedEntityId::Process(p)) => append_entity(&mut buf, &mut w, 1, p as u64),
        None => append_str(&mut buf, &mut w, "None"),
    }

    vga_write_line_bytes(start_row, &buf[..w], 0x0f);
}

// ---------------------------
// Minimal ASCII formatting
// ---------------------------

fn append_str(buf: &mut [u8], w: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *w >= buf.len() { break; }
        buf[*w] = b;
        *w += 1;
    }
}

fn append_entity(buf: &mut [u8], w: &mut usize, kind: u8, id: u64) {
    match kind {
        0 => append_str(buf, w, "T:0x"),
        1 => append_str(buf, w, "P:0x"),
        _ => { append_str(buf, w, "None"); return; }
    }
    append_u64_hex(buf, w, id);
}

fn append_reason(buf: &mut [u8], w: &mut usize, reason: u8) {
    match reason {
        x if x == DecisionReason::TimeSliceExpired as u8 => append_str(buf, w, "Slice"),
        x if x == DecisionReason::VoluntaryYield as u8 => append_str(buf, w, "Yield"),
        x if x == DecisionReason::FifoFront as u8 => append_str(buf, w, "FIFO"),
        x if x == DecisionReason::RoundRobin as u8 => append_str(buf, w, "RR"),
        _ => append_str(buf, w, "None"),
    }
}

fn append_u16_dec(buf: &mut [u8], w: &mut usize, mut v: u16) {
    // simple decimal without allocation
    let mut tmp = [0u8; 5];
    let mut i = 0;
    if v == 0 {
        append_str(buf, w, "0");
        return;
    }
    while v > 0 && i < tmp.len() {
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        if *w < buf.len() {
            buf[*w] = tmp[i];
            *w += 1;
        }
    }
}

fn append_u32_hex(buf: &mut [u8], w: &mut usize, v: u32) {
    append_hex(buf, w, v as u64, 8);
}

fn append_u64_hex(buf: &mut [u8], w: &mut usize, v: u64) {
    append_hex(buf, w, v, 16);
}

fn append_hex(buf: &mut [u8], w: &mut usize, mut v: u64, digits: usize) {
    let hex = b"0123456789abcdef";
    let mut out = [b'0'; 16];
    let mut i = digits;
    if i == 0 { return; }
    while i > 0 {
        i -= 1;
        out[i] = hex[(v & 0xF) as usize];
        v >>= 4;
    }
    for k in 0..digits {
        if *w >= buf.len() { break; }
        buf[*w] = out[k];
        *w += 1;
    }
}

// -----------------------------------

/// Minimal VGA single-line writer (same style as other modules).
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

/// Minimal VGA writer from byte slice (no UTF-8 validation).
fn vga_write_line_bytes(row: usize, bytes: &[u8], color: u8) {
    let vga_ptr = VGA_BUFFER_ADDR as *mut u8;
    let n = core::cmp::min(bytes.len(), VGA_WIDTH);
    for i in 0..n {
        let offset = (row * VGA_WIDTH + i) * 2;
        unsafe {
            *vga_ptr.add(offset) = bytes[i];
            *vga_ptr.add(offset + 1) = color;
        }
    }
}