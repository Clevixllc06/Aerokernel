//! Inter-Process Communication (IPC)
//! Part 1: Message Structure / IPC Buffer
//! Part 2: Send / Receive Primitives
//! Part 3: Blocking & Non-Blocking Modes
//! Part 4: Message Queues / Mailboxes (per-process FIFO)
//! Part 5: IPC System Calls Integration
//! Part 6: Security / Validation (Sender/Receiver validation, permission & memory write checks)
//! Part 7: Basic RPC (Remote Procedure Call) Stub (request–reply based on IPC)
//!
//! Additions in Part 4:
//! - Per-process mailboxes (simple fixed-size FIFO queues)
//! - Initialization printing line (Row 25):
//!       "Successful Message Queues / Mailboxes Setup"
//! - When mailboxes are initialized, `send()` enqueues directly into the
//!   destination process's mailbox instead of the global ring.
//! - `receive_message()` pulls from the caller's mailbox when mailboxes are active.
//!
//! Additions in Part 5 (System Calls Integration):
//! - Initialization printing line (Row 26):
//!       "Successful IPC System Calls Integration Setup"
//! - Syscall-facing helper functions for send / receive.
//! - Optional hook registration for process existence checks and user buffer validation.
//! - Simple negative error code mapping for user space.
//!
//! Additions in Part 6 (Security / Validation):
//! - Initialization printing line (Row 27):
//!       "Successful Security / Validation Setup"
//! - Enforces (if initialized):
//!     * Sender & receiver PID validation via existing process-existence hook
//!     * Optional access control hook (sender, receiver, type, length)
//!     * Optional memory write check hook before copying data to user buffers
//! - Provides registration APIs:
//!     register_ipc_access_control_hook()
//!     register_memory_write_check_hook()
//!
//! Additions in Part 7 (Basic RPC Stub):
//! - Initialization printing line (Row 28):
//!       "Successful Basic RPC (Remote Procedure Call) Stub Setup"
//! - Finalization printing line (Row 29):
//!       "Successful Inter-Process Communication (IPC) module Setup"
//! - Lightweight request–reply helpers built on top of IPC with correlation IDs:
//!     * rpc_call_blocking() for clients
//!     * rpc_send_reply() for servers
//!     * rpc_parse(), rpc_is_request(), rpc_is_reply() utilities
//!
//! Design (early prototype):
//! - Mailboxes are lazily created upon first send to a PID.
//! - Each mailbox has a small fixed capacity (MAILBOX_CAPACITY).
//! - If a mailbox is full and using non-blocking mode, send returns QueueFull.
//! - Blocking send (SendMode::Blocking) busy-spins until there is space.
//! - System calls layer provides a stable interface without exposing
//!   kernel-internal details. Hooks allow later integration with actual
//!   process table & memory safety checks.
//! - RPC is implemented as a framed payload within MessageType::Rpc
//!   including a tiny header (correlation ID, method, flags, length).
//!
//! Previously added (Parts 1-4):
//! - Global message ring buffer
//! - Send/Receive primitives (non-blocking & blocking receive)
//! - Synchronous send_receive pattern
//! - Blocking & Non-Blocking send modes
//! - Per-process mailboxes
//!
//! NOTE (general):
//! - All blocking currently busy-waits (no scheduler integration yet).
//! - Future improvements: integrate with process state (Blocked/Ready) and
//!   scheduler yielding, plus wakeups on enqueue/dequeue.
//!
//! VGA Text Row Usage (tail rows):
//!   Row 22: Successful Message Structure / IPC Buffer Setup
//!   Row 23: Successful Send / Receive Primitives Setup
//!   Row 24: Successful Blocking & Non Blocking Modes Setup
//!   Row 25: Successful Message Queues / Mailboxes Setup
//!   Row 26: Successful IPC System Calls Integration Setup
//!   Row 27: Successful Security / Validation Setup
//!   Row 28: Successful Basic RPC (Remote Procedure Call) Stub Setup
//!   Row 29: Successful Inter-Process Communication (IPC) module Setup
#![allow(dead_code)]

use core::mem::MaybeUninit;
use x86_64::instructions::interrupts::without_interrupts;

// ============================
// VGA Output (local helper)
// ============================

const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;
const ROW_IPC_SETUP_SUCCESS: usize = 22;
const ROW_IPC_SEND_RECV_SETUP_SUCCESS: usize = 23;
const ROW_IPC_BLOCKING_NONBLOCKING_SETUP_SUCCESS: usize = 24;
const ROW_IPC_MAILBOX_SETUP_SUCCESS: usize = 25;
const ROW_IPC_SYSCALLS_SETUP_SUCCESS: usize = 26;
const ROW_IPC_SECURITY_VALIDATION_SETUP_SUCCESS: usize = 27;
const ROW_IPC_BASIC_RPC_SETUP_SUCCESS: usize = 28;
const ROW_IPC_MODULE_SETUP_SUCCESS: usize = 29;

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

// ============================
// Message Types & Structures
// ============================

/// Simple message type classification.
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MessageType {
    User = 0,
    System = 1,
    Signal = 2,
    Rpc = 3,
    Unknown = 0xFFFF,
}

impl From<u16> for MessageType {
    fn from(v: u16) -> Self {
        match v {
            0 => MessageType::User,
            1 => MessageType::System,
            2 => MessageType::Signal,
            3 => MessageType::Rpc,
            _ => MessageType::Unknown,
        }
    }
}

/// IPC message header.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct IpcMessageHeader {
    pub sender_pid: u32,
    pub receiver_pid: u32,
    pub msg_type: MessageType,
    pub payload_len: u32,
}

pub const IPC_MAX_PAYLOAD: usize = 256;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct IpcMessage {
    pub header: IpcMessageHeader,
    pub payload: [u8; IPC_MAX_PAYLOAD],
}

impl core::fmt::Debug for IpcMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let used = self.header.payload_len as usize;
        let shown = if used > 16 { 16 } else { used };
        write!(
            f,
            "IpcMessage {{ from: {}, to: {}, type: {:?}, len: {}, first_bytes: {:?} }}",
            self.header.sender_pid,
            self.header.receiver_pid,
            self.header.msg_type,
            self.header.payload_len,
            &self.payload[..shown]
        )
    }
}

impl IpcMessage {
    pub fn new(
        sender_pid: u32,
        receiver_pid: u32,
        msg_type: MessageType,
        data: &[u8],
    ) -> Self {
        let mut msg = IpcMessage {
            header: IpcMessageHeader {
                sender_pid,
                receiver_pid,
                msg_type,
                payload_len: core::cmp::min(data.len(), IPC_MAX_PAYLOAD) as u32,
            },
            payload: [0u8; IPC_MAX_PAYLOAD],
        };
        let copy_len = msg.header.payload_len as usize;
        msg.payload[..copy_len].copy_from_slice(&data[..copy_len]);
        msg
    }
}

// ============================
// Global IPC Ring Buffer (Legacy)
// ============================

pub const IPC_QUEUE_CAPACITY: usize = 32;

static mut IPC_QUEUE: MaybeUninit<[MaybeUninit<IpcMessage>; IPC_QUEUE_CAPACITY]> = MaybeUninit::uninit();
static mut IPC_HEAD: usize = 0;
static mut IPC_TAIL: usize = 0;
static mut IPC_COUNT: usize = 0;

static mut IPC_INITIALIZED: bool = false;
static mut IPC_SEND_RECV_PRIMITIVES_INITIALIZED: bool = false;
static mut IPC_BLOCKING_MODES_INITIALIZED: bool = false;
static mut IPC_MAILBOXES_INITIALIZED: bool = false;
static mut IPC_SYSCALLS_INITIALIZED: bool = false;
static mut IPC_SECURITY_VALIDATION_INITIALIZED: bool = false;
// Part 7 (RPC) init and finalization flags
static mut IPC_BASIC_RPC_INITIALIZED: bool = false;
static mut IPC_MODULE_FINALIZED: bool = false;

// ============================
// Per-Process Mailboxes
// ============================
//
// Early prototype: fixed number of mailbox slots, each bound to a PID on demand.
//
const MAX_MAILBOXES: usize = 16;         // Match early process table size
const MAILBOX_CAPACITY: usize = 8;       // Messages per mailbox (tunable)

struct Mailbox {
    in_use: bool,
    pid: u32,
    msgs: [MaybeUninit<IpcMessage>; MAILBOX_CAPACITY],
    head: usize,
    tail: usize,
    count: usize,
}

static mut MAILBOXES: MaybeUninit<[MaybeUninit<Mailbox>; MAX_MAILBOXES]> = MaybeUninit::uninit();

/// Initialize mailbox storage (called as part of init_ipc_message_queues_mailboxes()).
unsafe fn init_mailbox_array() {
    let ptr = MAILBOXES.as_mut_ptr();
    // Build an uninitialized array then fill each slot.
    let mut temp: [MaybeUninit<Mailbox>; MAX_MAILBOXES] = core::mem::MaybeUninit::uninit().assume_init();
    for slot in temp.iter_mut() {
        slot.write(Mailbox {
            in_use: false,
            pid: 0,
            msgs: [MaybeUninit::<IpcMessage>::uninit(); MAILBOX_CAPACITY],
            head: 0,
            tail: 0,
            count: 0,
        });
    }
    ptr.write(temp);
}

unsafe fn mailbox_lookup(pid: u32) -> Option<&'static mut Mailbox> {
    let mbx_arr = &mut *MAILBOXES.as_mut_ptr();
    for slot in mbx_arr.iter_mut() {
        let m = slot.as_mut_ptr();
        if (*m).in_use && (*m).pid == pid {
            return Some(&mut *m);
        }
    }
    None
}

unsafe fn mailbox_get_or_create(pid: u32) -> Option<&'static mut Mailbox> {
    if let Some(m) = mailbox_lookup(pid) {
        return Some(m);
    }
    // Find a free one
    let mbx_arr = &mut *MAILBOXES.as_mut_ptr();
    for slot in mbx_arr.iter_mut() {
        let m = slot.as_mut_ptr();
        if !(*m).in_use {
            (*m).in_use = true;
            (*m).pid = pid;
            (*m).head = 0;
            (*m).tail = 0;
            (*m).count = 0;
            return Some(&mut *m);
        }
    }
    None
}

unsafe fn mailbox_enqueue(pid: u32, msg: &IpcMessage) -> Result<(), IpcError> {
    let mbx = mailbox_get_or_create(pid).ok_or(IpcError::QueueFull)?;
    if mbx.count == MAILBOX_CAPACITY {
        return Err(IpcError::QueueFull);
    }
    mbx.msgs[mbx.tail].as_mut_ptr().write(*msg);
    mbx.tail = (mbx.tail + 1) % MAILBOX_CAPACITY;
    mbx.count += 1;
    Ok(())
}

unsafe fn mailbox_dequeue(pid: u32) -> Result<Option<IpcMessage>, IpcError> {
    let mbx = match mailbox_lookup(pid) {
        Some(m) => m,
        None => return Ok(None),
    };
    if mbx.count == 0 {
        return Ok(None);
    }
    let msg = *mbx.msgs[mbx.head].as_ptr();
    mbx.head = (mbx.head + 1) % MAILBOX_CAPACITY;
    mbx.count -= 1;
    Ok(Some(msg))
}

// ============================
// Errors
// ============================

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum IpcError {
    NotInitialized,
    QueueFull,
    QueueEmpty,
    PayloadTooLarge,
    WouldBlock,
    InvalidProcess,
    AccessDenied,
    InvalidBuffer,
}

// ============================
// Initialization
// ============================

fn queue_initialized() -> bool {
    unsafe { IPC_INITIALIZED }
}

pub fn init_ipc_message_structure() {
    unsafe {
        if !IPC_INITIALIZED {
            let ptr = IPC_QUEUE.as_mut_ptr();
            ptr.write([MaybeUninit::<IpcMessage>::uninit(); IPC_QUEUE_CAPACITY]);
            IPC_HEAD = 0;
            IPC_TAIL = 0;
            IPC_COUNT = 0;
            IPC_INITIALIZED = true;
        }
    }
    vga_write_line(
        ROW_IPC_SETUP_SUCCESS,
        "Successful Message Structure / IPC Buffer Setup",
        0x0a,
    );
}

pub fn init_ipc_send_receive_primitives() {
    unsafe {
        if queue_initialized() && !IPC_SEND_RECV_PRIMITIVES_INITIALIZED {
            IPC_SEND_RECV_PRIMITIVES_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_SEND_RECV_SETUP_SUCCESS,
                "Successful Send / Receive Primitives Setup",
                0x0a,
            );
        }
    }
}

pub fn init_ipc_blocking_and_nonblocking_modes() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && !IPC_BLOCKING_MODES_INITIALIZED
        {
            IPC_BLOCKING_MODES_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_BLOCKING_NONBLOCKING_SETUP_SUCCESS,
                "Successful Blocking & Non Blocking Modes Setup",
                0x0a,
            );
        }
    }
}

/// Initialize per-process message queues / mailboxes (Part 4).
pub fn init_ipc_message_queues_mailboxes() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && IPC_BLOCKING_MODES_INITIALIZED
            && !IPC_MAILBOXES_INITIALIZED
        {
            init_mailbox_array();
            IPC_MAILBOXES_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_MAILBOX_SETUP_SUCCESS,
                "Successful Message Queues / Mailboxes Setup",
                0x0a,
            );
        }
    }
}

/// Initialize IPC System Calls Integration (Part 5).
pub fn init_ipc_system_calls_integration() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && IPC_BLOCKING_MODES_INITIALIZED
            && IPC_MAILBOXES_INITIALIZED
            && !IPC_SYSCALLS_INITIALIZED
        {
            IPC_SYSCALLS_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_SYSCALLS_SETUP_SUCCESS,
                "Successful IPC System Calls Integration Setup",
                0x0a,
            );
        }
    }
}

/// Initialize IPC Security / Validation (Part 6).
/// Requires earlier parts including system calls integration.
/// When active, send/receive pathways enforce optional hooks.
pub fn init_ipc_security_validation() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && IPC_BLOCKING_MODES_INITIALIZED
            && IPC_MAILBOXES_INITIALIZED
            && IPC_SYSCALLS_INITIALIZED
            && !IPC_SECURITY_VALIDATION_INITIALIZED
        {
            IPC_SECURITY_VALIDATION_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_SECURITY_VALIDATION_SETUP_SUCCESS,
                "Successful Security / Validation Setup",
                0x0a,
            );
        }
    }
}

// ============================
// Legacy Global Queue Helpers
// ============================

pub fn send_message(msg: &IpcMessage) -> Result<(), IpcError> {
    if !queue_initialized() {
        return Err(IpcError::NotInitialized);
    }

    without_interrupts(|| {
        unsafe {
            if IPC_COUNT == IPC_QUEUE_CAPACITY {
                return Err(IpcError::QueueFull);
            }
            let queue_ref = &mut *IPC_QUEUE.as_mut_ptr();
            queue_ref[IPC_TAIL].as_mut_ptr().write(*msg);
            IPC_TAIL = (IPC_TAIL + 1) % IPC_QUEUE_CAPACITY;
            IPC_COUNT += 1;
            Ok(())
        }
    })
}

/// When mailboxes are active, this now pops only from the receiver's mailbox.
/// Otherwise, it performs the legacy global queue scan.
pub fn receive_message(receiver_pid: u32) -> Result<Option<IpcMessage>, IpcError> {
    if !queue_initialized() {
        return Err(IpcError::NotInitialized);
    }

    unsafe {
        if IPC_MAILBOXES_INITIALIZED {
            return mailbox_dequeue(receiver_pid);
        }
    }

    // Legacy global queue path
    without_interrupts(|| {
        unsafe {
            if IPC_COUNT == 0 {
                return Ok(None);
            }

            let queue_ref = &mut *IPC_QUEUE.as_mut_ptr();
            let mut idx = IPC_HEAD;
            for _ in 0..IPC_COUNT {
                let msg_ptr = queue_ref[idx].as_ptr();
                let msg_ref = &*msg_ptr;
                if msg_ref.header.receiver_pid == receiver_pid {
                    let found = *msg_ref;

                    // Shift subsequent elements backward
                    let mut read_pos = idx;
                    for _ in 0..(IPC_COUNT - 1 - ((idx + IPC_QUEUE_CAPACITY - IPC_HEAD) % IPC_QUEUE_CAPACITY)) {
                        let next_pos = (read_pos + 1) % IPC_QUEUE_CAPACITY;
                        let next_msg = *queue_ref[next_pos].as_ptr();
                        queue_ref[read_pos].as_mut_ptr().write(next_msg);
                        read_pos = next_pos;
                    }

                    // Adjust tail and count
                    IPC_TAIL = if IPC_TAIL == 0 { IPC_QUEUE_CAPACITY - 1 } else { IPC_TAIL - 1 };
                    IPC_COUNT -= 1;

                    return Ok(Some(found));
                }
                idx = (idx + 1) % IPC_QUEUE_CAPACITY;
            }
            Ok(None)
        }
    })
}

/// Debug helper: pop oldest (global queue only)
pub fn receive_any() -> Result<Option<IpcMessage>, IpcError> {
    if !queue_initialized() {
        return Err(IpcError::NotInitialized);
    }
    unsafe {
        if IPC_MAILBOXES_INITIALIZED {
            // Not meaningful with mailboxes active; return first non-empty mailbox message (debug).
            for i in 0..MAX_MAILBOXES {
                let mbx_arr = &mut *MAILBOXES.as_mut_ptr();
                let mbx = &mut *mbx_arr[i].as_mut_ptr();
                if mbx.in_use && mbx.count > 0 {
                    let msg = *mbx.msgs[mbx.head].as_ptr();
                    mbx.head = (mbx.head + 1) % MAILBOX_CAPACITY;
                    mbx.count -= 1;
                    return Ok(Some(msg));
                }
            }
            return Ok(None);
        }
    }
    without_interrupts(|| {
        unsafe {
            if IPC_COUNT == 0 {
                return Ok(None);
            }
            let queue_ref = &mut *IPC_QUEUE.as_mut_ptr();
            let msg = *queue_ref[IPC_HEAD].as_ptr();
            IPC_HEAD = (IPC_HEAD + 1) % IPC_QUEUE_CAPACITY;
            IPC_COUNT -= 1;
            Ok(Some(msg))
        }
    })
}

pub fn queued_messages() -> usize {
    unsafe {
        if IPC_MAILBOXES_INITIALIZED {
            // Sum mailbox counts (debug).
            let mut total = 0;
            let arr = &*MAILBOXES.as_ptr();
            for slot in arr.iter() {
                let mbx = &*slot.as_ptr();
                if mbx.in_use {
                    total += mbx.count;
                }
            }
            total
        } else {
            IPC_COUNT
        }
    }
}

// ============================
// High-Level Send/Receive API
// ============================

pub fn send(sender_pid: u32, dest_pid: u32, msg_type: MessageType, data: &[u8]) -> Result<(), IpcError> {
    if data.len() > IPC_MAX_PAYLOAD {
        return Err(IpcError::PayloadTooLarge);
    }

    // Security validation (if enabled)
    unsafe {
        if IPC_SECURITY_VALIDATION_INITIALIZED {
            if let Some(h) = PROCESS_EXISTS_HOOK {
                if !h(sender_pid) || !h(dest_pid) {
                    return Err(IpcError::InvalidProcess);
                }
            }
            if let Some(ac) = IPC_ACCESS_CONTROL_HOOK {
                if !ac(sender_pid, dest_pid, msg_type, data.len()) {
                    return Err(IpcError::AccessDenied);
                }
            }
        }
    }

    let msg = IpcMessage::new(sender_pid, dest_pid, msg_type, data);

    unsafe {
        if IPC_MAILBOXES_INITIALIZED {
            // Non-blocking mailbox enqueue path (caller can choose blocking via send_with_mode)
            return mailbox_enqueue(dest_pid, &msg);
        }
    }

    // Legacy global queue path
    send_message(&msg)
}

pub fn receive_nonblocking(receiver_pid: u32) -> Result<Option<IpcMessage>, IpcError> {
    receive_message(receiver_pid)
}

pub fn receive_blocking(receiver_pid: u32) -> Result<IpcMessage, IpcError> {
    loop {
        match receive_message(receiver_pid)? {
            Some(m) => return Ok(m),
            None => {
                // busy spin
            }
        }
    }
}

pub fn send_receive(
    sender_pid: u32,
    dest_pid: u32,
    msg_type: MessageType,
    data: &[u8],
) -> Result<IpcMessage, IpcError> {
    send(sender_pid, dest_pid, msg_type, data)?;

    loop {
        match receive_message(sender_pid)? {
            Some(reply) => {
                if reply.header.sender_pid == dest_pid {
                    return Ok(reply);
                } else {
                    // Discard unexpected messages (future: queue locally)
                }
            }
            None => {
                // spin
            }
        }
    }
}

// ============================
// Send Modes (Part 3)
// ============================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SendMode {
    Blocking,
    NonBlocking,
}

pub fn send_with_mode(
    sender_pid: u32,
    dest_pid: u32,
    msg_type: MessageType,
    data: &[u8],
    mode: SendMode,
) -> Result<(), IpcError> {
    match mode {
        SendMode::NonBlocking => send(sender_pid, dest_pid, msg_type, data),
        SendMode::Blocking => {
            loop {
                match send(sender_pid, dest_pid, msg_type, data) {
                    Ok(()) => return Ok(()),
                    Err(IpcError::QueueFull) => {
                        // busy wait
                        continue;
                    }
                    Err(e @ IpcError::AccessDenied)
                    | Err(e @ IpcError::InvalidProcess)
                    | Err(e @ IpcError::InvalidBuffer)
                    | Err(e @ IpcError::PayloadTooLarge)
                    | Err(e @ IpcError::NotInitialized) => return Err(e),
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

pub fn send_blocking(sender_pid: u32, dest_pid: u32, msg_type: MessageType, data: &[u8]) -> Result<(), IpcError> {
    send_with_mode(sender_pid, dest_pid, msg_type, data, SendMode::Blocking)
}

pub fn send_nonblocking(sender_pid: u32, dest_pid: u32, msg_type: MessageType, data: &[u8]) -> Result<(), IpcError> {
    send_with_mode(sender_pid, dest_pid, msg_type, data, SendMode::NonBlocking)
}

// ============================
// Part 5: IPC System Calls Integration
// ============================
//
// Negative return codes (simple convention):
//  -1: NotInitialized
//  -2: PayloadTooLarge
//  -3: QueueFull
//  -4: WouldBlock / QueueEmpty (non-blocking receive no data)
//  -5: InvalidProcess (destination or sender invalid)
//  -6: InvalidBuffer (failed buffer validation / memory write check)
//  -7: UnknownMessageType
//  -8: AccessDenied (permission hook failure)
//  -9: SecurityNotReady (security requested but not initialized)
//  -99: Unknown op
//
// On successful send: return 0
// On successful receive: return payload length (>=0)

static mut PROCESS_EXISTS_HOOK: Option<fn(u32) -> bool> = None;
static mut VALIDATE_USER_BUFFER_HOOK: Option<fn(*const u8, usize) -> bool> = None;
static mut VALIDATE_USER_BUFFER_MUT_HOOK: Option<fn(*mut u8, usize) -> bool> = None;

// Part 6 additional security hooks
static mut IPC_ACCESS_CONTROL_HOOK: Option<fn(u32, u32, MessageType, usize) -> bool> = None;
static mut MEMORY_WRITE_CHECK_HOOK: Option<fn(u32, *mut u8, usize) -> bool> = None;

pub fn register_process_exists_hook(f: fn(u32) -> bool) {
    unsafe { PROCESS_EXISTS_HOOK = Some(f); }
}

pub fn register_validate_user_ro_hook(f: fn(*const u8, usize) -> bool) {
    unsafe { VALIDATE_USER_BUFFER_HOOK = Some(f); }
}

pub fn register_validate_user_rw_hook(f: fn(*mut u8, usize) -> bool) {
    unsafe { VALIDATE_USER_BUFFER_MUT_HOOK = Some(f); }
}

// Part 6 hook registrations
pub fn register_ipc_access_control_hook(f: fn(u32, u32, MessageType, usize) -> bool) {
    unsafe { IPC_ACCESS_CONTROL_HOOK = Some(f); }
}

pub fn register_memory_write_check_hook(f: fn(u32, *mut u8, usize) -> bool) {
    unsafe { MEMORY_WRITE_CHECK_HOOK = Some(f); }
}

fn map_ipc_error(e: IpcError) -> i32 {
    match e {
        IpcError::NotInitialized => -1,
        IpcError::PayloadTooLarge => -2,
        IpcError::QueueFull => -3,
        IpcError::WouldBlock | IpcError::QueueEmpty => -4,
        IpcError::InvalidProcess => -5,
        IpcError::InvalidBuffer => -6,
        IpcError::AccessDenied => -8,
    }
}

/// Syscall wrapper for sending an IPC message.
///
/// Arguments:
///  sender_pid
///  dest_pid
///  msg_type_raw (u16)
///  user_buf (pointer to user data)
///  len (bytes)
//  blocking (bool: true=blocking send, false=non-blocking)
///
/// Returns:
///  0 on success, negative error code on failure.
pub fn syscall_ipc_send(
    sender_pid: u32,
    dest_pid: u32,
    msg_type_raw: u16,
    user_buf: *const u8,
    len: usize,
    blocking: bool,
) -> i32 {
    unsafe {
        if !IPC_INITIALIZED
            || !IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            || !IPC_BLOCKING_MODES_INITIALIZED
        {
            return -1;
        }
    }

    // Validate processes if hook present (destination always; sender if security is on or for consistency)
    unsafe {
        if let Some(h) = PROCESS_EXISTS_HOOK {
            if !h(dest_pid) || !h(sender_pid) {
                return -5;
            }
        }
    }

    // Validate user buffer if hook present
    unsafe {
        if let Some(v) = VALIDATE_USER_BUFFER_HOOK {
            if !v(user_buf, len) {
                return -6;
            }
        }
    }

    if len > IPC_MAX_PAYLOAD {
        return -2;
    }

    let msg_type = MessageType::from(msg_type_raw);
    if matches!(msg_type, MessageType::Unknown) {
        return -7;
    }

    // Security: access control if initialized
    unsafe {
        if IPC_SECURITY_VALIDATION_INITIALIZED {
            if let Some(ac) = IPC_ACCESS_CONTROL_HOOK {
                if !ac(sender_pid, dest_pid, msg_type, len) {
                    return -8;
                }
            }
        }
    }

    // Copy user buffer
    let mut local_buf = [0u8; IPC_MAX_PAYLOAD];
    let copy_len = core::cmp::min(len, IPC_MAX_PAYLOAD);
    if copy_len > 0 {
        unsafe {
            if !user_buf.is_null() {
                let src_slice = core::slice::from_raw_parts(user_buf, copy_len);
                local_buf[..copy_len].copy_from_slice(src_slice);
            }
        }
    }

    let result = if blocking {
        send_blocking(sender_pid, dest_pid, msg_type, &local_buf[..copy_len])
    } else {
        send_nonblocking(sender_pid, dest_pid, msg_type, &local_buf[..copy_len])
    };

    match result {
        Ok(()) => 0,
        Err(e) => map_ipc_error(e),
    }
}

/// Syscall wrapper for receiving an IPC message.
///
/// Arguments:
///  receiver_pid
///  out_buf (pointer to writable user buffer)
///  max_len
///  blocking (bool)
///  out_sender_pid (pointer to u32 to receive sender PID)
///  out_msg_type (pointer to u16 to receive message type)
///
/// Returns:
///  payload length on success (>=0), negative error code on failure or no message (non-blocking).
pub fn syscall_ipc_receive(
    receiver_pid: u32,
    out_buf: *mut u8,
    max_len: usize,
    blocking: bool,
    out_sender_pid: *mut u32,
    out_msg_type: *mut u16,
) -> i32 {
    unsafe {
        if !IPC_INITIALIZED
            || !IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            || !IPC_BLOCKING_MODES_INITIALIZED
        {
            return -1;
        }
    }

    // Validate output buffer if hook present
    unsafe {
        if let Some(v) = VALIDATE_USER_BUFFER_MUT_HOOK {
            if !v(out_buf, max_len) {
                return -6;
            }
        }
    }

    // Additional security memory write check (receiver writes)
    unsafe {
        if IPC_SECURITY_VALIDATION_INITIALIZED {
            if let Some(mw) = MEMORY_WRITE_CHECK_HOOK {
                if !mw(receiver_pid, out_buf, max_len) {
                    return -6;
                }
            }
            // Optional process existence for receiver too
            if let Some(h) = PROCESS_EXISTS_HOOK {
                if !h(receiver_pid) {
                    return -5;
                }
            }
        }
    }

    let receive_res = if blocking {
        receive_blocking(receiver_pid).map(Some)
    } else {
        receive_nonblocking(receiver_pid)
    };

    let msg_opt = match receive_res {
        Ok(m) => m,
        Err(e) => return map_ipc_error(e),
    };

    let msg = match msg_opt {
        Some(m) => m,
        None => return -4, // Would block / no message
    };

    // Copy payload to user buffer
    let actual_len = msg.header.payload_len as usize;
    let copy_len = core::cmp::min(actual_len, max_len);
    if copy_len > 0 {
        unsafe {
            if !out_buf.is_null() {
                let dst_slice = core::slice::from_raw_parts_mut(out_buf, copy_len);
                dst_slice.copy_from_slice(&msg.payload[..copy_len]);
            }
        }
    }

    unsafe {
        if !out_sender_pid.is_null() {
            *out_sender_pid = msg.header.sender_pid;
        }
        if !out_msg_type.is_null() {
            *out_msg_type = msg.header.msg_type as u16;
        }
    }

    actual_len as i32
}

/// Optional unified dispatcher (example):
///  op_code: 0 = send, 1 = receive
///
///  For send (op_code=0):
///    arg0=sender_pid, arg1=dest_pid, arg2=msg_type_raw, arg3=data_ptr, arg4=len, arg5=blocking (0/1)
///  For receive (op_code=1):
///    arg0=receiver_pid, arg1=out_buf, arg2=max_len, arg3=blocking (0/1),
///    arg4=out_sender_pid ptr, arg5=out_msg_type ptr
pub fn ipc_syscall_dispatch(
    op_code: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> i64 {
    match op_code {
        0 => syscall_ipc_send(
            arg0 as u32,
            arg1 as u32,
            arg2 as u16,
            arg3 as *const u8,
            arg4 as usize,
            arg5 != 0,
        ) as i64,
        1 => syscall_ipc_receive(
            arg0 as u32,
            arg1 as *mut u8,
            arg2 as usize,
            arg3 != 0,
            arg4 as *mut u32,
            arg5 as *mut u16,
        ) as i64,
        _ => -99, // Unknown op
    }
}

// ============================
// Part 7: Basic RPC (Remote Procedure Call) Stub
// ============================
//
// A small frame header is prepended to IPC payload when msg_type == MessageType::Rpc.

use core::mem::size_of;
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicU32, Ordering};

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RpcHeader {
    pub correlation_id: u32,
    pub method: u16,
    pub flags: u16,   // bit 0 => 1 for reply, 0 for request; other bits reserved
    pub data_len: u32,
}

const RPC_HEADER_SIZE: usize = size_of::<RpcHeader>();
const RPC_FLAG_REPLY: u16 = 0x0001;

static RPC_CORRELATION_COUNTER: AtomicU32 = AtomicU32::new(1);

fn rpc_pack_into(buf: &mut [u8], hdr: &RpcHeader, data: &[u8]) -> usize {
    // Writes header + data into buf, returns total bytes written (<= IPC_MAX_PAYLOAD)
    let max = buf.len();
    if max < RPC_HEADER_SIZE {
        return 0;
    }
    unsafe {
        let dst_hdr = buf.as_mut_ptr() as *mut RpcHeader;
        dst_hdr.write(*hdr);
    }
    let space_for_data = max - RPC_HEADER_SIZE;
    let copy_len = core::cmp::min(space_for_data, data.len());
    if copy_len > 0 {
        unsafe {
            let dst = buf.as_mut_ptr().add(RPC_HEADER_SIZE);
            let src = data.as_ptr();
            copy_nonoverlapping(src, dst, copy_len);
        }
    }
    RPC_HEADER_SIZE + copy_len
}

fn rpc_unpack<'a>(payload: &'a [u8], total_len: usize) -> Option<(RpcHeader, &'a [u8])> {
    if total_len < RPC_HEADER_SIZE || total_len > payload.len() {
        return None;
    }
    let mut hdr = RpcHeader { correlation_id: 0, method: 0, flags: 0, data_len: 0 };
    unsafe {
        let src_hdr = payload.as_ptr() as *const RpcHeader;
        hdr = *src_hdr;
    }
    let data_total_avail = total_len - RPC_HEADER_SIZE;
    let data_len = core::cmp::min(hdr.data_len as usize, data_total_avail);
    let data_slice = &payload[RPC_HEADER_SIZE..(RPC_HEADER_SIZE + data_len)];
    Some((hdr, data_slice))
}

/// Initialize Basic RPC stub (prints row 28).
pub fn init_ipc_basic_rpc_stub() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && IPC_BLOCKING_MODES_INITIALIZED
            && IPC_MAILBOXES_INITIALIZED
            && IPC_SYSCALLS_INITIALIZED
            && IPC_SECURITY_VALIDATION_INITIALIZED
            && !IPC_BASIC_RPC_INITIALIZED
        {
            IPC_BASIC_RPC_INITIALIZED = true;
            vga_write_line(
                ROW_IPC_BASIC_RPC_SETUP_SUCCESS,
                "Successful Basic RPC (Remote Procedure Call) Stub Setup",
                0x0a,
            );
        }
    }
}

/// Final line indicating IPC module is fully set up (prints row 29).
pub fn finalize_ipc_module_setup() {
    unsafe {
        if queue_initialized()
            && IPC_SEND_RECV_PRIMITIVES_INITIALIZED
            && IPC_BLOCKING_MODES_INITIALIZED
            && IPC_MAILBOXES_INITIALIZED
            && IPC_SYSCALLS_INITIALIZED
            && IPC_SECURITY_VALIDATION_INITIALIZED
            && IPC_BASIC_RPC_INITIALIZED
            && !IPC_MODULE_FINALIZED
        {
            IPC_MODULE_FINALIZED = true;
            vga_write_line(
                ROW_IPC_MODULE_SETUP_SUCCESS,
                "Successful Inter-Process Communication (IPC) module Setup",
                0x0a,
            );
        }
    }
}

/// Returns true if the message is an RPC request (msg_type=Rpc and flags bit0==0).
pub fn rpc_is_request(msg: &IpcMessage) -> bool {
    if msg.header.msg_type != MessageType::Rpc {
        return false;
    }
    if let Some((hdr, _)) = rpc_unpack(&msg.payload, msg.header.payload_len as usize) {
        return (hdr.flags & RPC_FLAG_REPLY) == 0;
    }
    false
}

/// Returns true if the message is an RPC reply (msg_type=Rpc and flags bit0==1).
pub fn rpc_is_reply(msg: &IpcMessage) -> bool {
    if msg.header.msg_type != MessageType::Rpc {
        return false;
    }
    if let Some((hdr, _)) = rpc_unpack(&msg.payload, msg.header.payload_len as usize) {
        return (hdr.flags & RPC_FLAG_REPLY) != 0;
    }
    false
}

/// Parse an RPC message, returning (header, data) if well-formed.
pub fn rpc_parse<'a>(msg: &'a IpcMessage) -> Option<(RpcHeader, &'a [u8])> {
    if msg.header.msg_type != MessageType::Rpc {
        return None;
    }
    rpc_unpack(&msg.payload, msg.header.payload_len as usize)
}

/// Client-side helper: perform a blocking RPC call.
/// - client_pid: caller PID
/// - server_pid: target server PID
/// - method: user-defined method ID
/// - req_data: request payload
/// - out_reply: destination buffer to copy the reply payload into
/// Returns: number of reply bytes copied on success.
pub fn rpc_call_blocking(
    client_pid: u32,
    server_pid: u32,
    method: u16,
    req_data: &[u8],
    out_reply: &mut [u8],
) -> Result<usize, IpcError> {
    unsafe {
        if !IPC_BASIC_RPC_INITIALIZED {
            return Err(IpcError::NotInitialized);
        }
    }

    let corr = RPC_CORRELATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let req_hdr = RpcHeader {
        correlation_id: corr,
        method,
        flags: 0,
        data_len: core::cmp::min(req_data.len(), IPC_MAX_PAYLOAD.saturating_sub(RPC_HEADER_SIZE)) as u32,
    };

    // Build framed request payload
    let mut frame = [0u8; IPC_MAX_PAYLOAD];
    let total_req_len = rpc_pack_into(&mut frame, &req_hdr, req_data);
    if total_req_len == 0 {
        return Err(IpcError::PayloadTooLarge);
    }

    // Send request (blocking until enqueued)
    send_blocking(client_pid, server_pid, MessageType::Rpc, &frame[..total_req_len])?;

    // Wait for matching reply (from same server, same correlation id)
    loop {
        match receive_message(client_pid)? {
            Some(msg) => {
                if msg.header.sender_pid != server_pid || msg.header.msg_type != MessageType::Rpc {
                    // Discard unrelated messages (future: local queue)
                    continue;
                }
                if let Some((hdr, data)) = rpc_unpack(&msg.payload, msg.header.payload_len as usize) {
                    if (hdr.flags & RPC_FLAG_REPLY) != 0 && hdr.correlation_id == corr && hdr.method == method {
                        let copy_len = core::cmp::min(out_reply.len(), data.len());
                        if copy_len > 0 {
                            out_reply[..copy_len].copy_from_slice(&data[..copy_len]);
                        }
                        return Ok(data.len());
                    }
                }
            }
            None => {
                // spin
            }
        }
    }
}

/// Server-side helper: send an RPC reply to a specific client with a given correlation id/method.
pub fn rpc_send_reply(
    server_pid: u32,
    client_pid: u32,
    correlation_id: u32,
    method: u16,
    reply_data: &[u8],
) -> Result<(), IpcError> {
    unsafe {
        if !IPC_BASIC_RPC_INITIALIZED {
            return Err(IpcError::NotInitialized);
        }
    }
    let hdr = RpcHeader {
        correlation_id,
        method,
        flags: RPC_FLAG_REPLY,
        data_len: core::cmp::min(reply_data.len(), IPC_MAX_PAYLOAD.saturating_sub(RPC_HEADER_SIZE)) as u32,
    };
    let mut frame = [0u8; IPC_MAX_PAYLOAD];
    let total_len = rpc_pack_into(&mut frame, &hdr, reply_data);
    if total_len == 0 {
        return Err(IpcError::PayloadTooLarge);
    }
    send_blocking(server_pid, client_pid, MessageType::Rpc, &frame[..total_len])
}