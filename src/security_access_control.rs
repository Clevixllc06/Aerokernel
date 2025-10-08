//! Security & Access Control: User/Kernel Mode Separation + Process/Thread Privilege Model
//!
//! Phase 1 (existing):
//! - Track CPU privilege intent (Kernel vs User) in software
//! - Define a syscall/trap entry point (int 0x80) and register it in the IDT
//! - Enforce that privileged operations pass through a controlled gate
//! - Provide mode switching scaffolding (syscall -> kernel -> return to user)
//!
//! Phase 2 (new):
//! - Introduce a Process & Thread Privilege Model
//! - Define SecurityContext (UID/GID/Capabilities/Role) and attach per-process/per-thread
//! - Define access-right concepts: memory (R/W/X + kernel-only vs user), IPC, and system resources
//! - Provide simple policy checks and an initialization path
//!
//! Notes:
//! - This is a scaffold suitable for a teaching microkernel and is conservative by default.
//! - It avoids touching PCB/TCB structs directly by keeping per-PID/TID security tables in this module.
//!
//! On successful init, prints (rows 23..24):
//!   "Successful User/Kernel Mode Separation Setup"
//!   "Successful Process & Thread Privilege Model Setup"
//!
//! Memory Protection (this change):
//! - Security hooks around virtual memory mapping and permission updates.
//! - Per-process memory access control (user cannot touch kernel space).
//! - Page fault security policy helper (classify allowed on-demand vs deny).
//! - Prints: "Successful Memory Protection Setup"
//!
//! IPC Security (this change):
//! - Authentication: Only authorized processes can communicate over IPC (sender/receiver checks).
//! - Validation: Enforce message size caps and basic type rules.
//! - Access rules: Policy-based sender->receiver permission check (caps/roles/GID).
//! - Isolation: Naive flood control with a per-PID send budget and simple allow/deny ACLs.
//! - Prints: "Successful IPC Security Setup"
//!
//! ACLs & Capabilities (this change):
//! - Kernel-managed ACLs for memory regions, IPC endpoints, devices.
//! - Capability tokens for rights delegation (unforgeable kernel-minted tokens).
//! - Prints: "Successful Access Control Lists (ACLs) & Capabilities Security Setup"
//!
//! System Call Filtering (this change):
//! - Per-process syscall permission masks (bitmask of allowed syscall numbers).
//! - Validation function to check a caller’s rights before dispatch.
//! - Optional integration stub in syscall trap handler via a registered context provider.
//! - Prints: "Successful System Call Filtering Setup"
//!
//! Auditing & Logging (this change):
//! - Kernel ring buffer for security events (no_std-friendly).
//! - Track: invalid syscalls, unauthorized memory access, IPC denials, memory protection violations.
//! - Provide simple APIs to append events and retrieve snapshots for debugging/tracing.
//! - Prints: "Successful Auditing & Logging Setup"
//!
//! Future Extensions (Crypto, Sandboxing, Authentication) (this change):
//! - Lightweight crypto stubs for IPC/auth (toy XOR keystream, replace later).
//! - Sandboxed runtime profiles with quotas/policy hooks (IPC budget override, memory mapping quota, exec restriction).
//! - Minimal user authentication layer (toy password hash, attach SecurityContext on login).
//! - Prints: "Successful Future Extensions (Crypto, Sandboxing, Authentication) Setup"
//! - Finalizes with: "Successful Security & Access Control Setup"

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use core::cmp::min;
use x86_64::structures::idt::InterruptStackFrame;

// VGA constants (consistent with other modules)
const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;

// Screen rows reserved for this module’s init confirmation
const ROW_USER_KERNEL_SEP_SETUP_SUCCESS: usize = 23;
const ROW_PRIVILEGE_MODEL_SETUP_SUCCESS: usize = 24;

// Chosen syscall vector for trap-based system calls
const SYSCALL_VECTOR: u8 = 0x80;

// Bring in VM types to integrate with page-table management
use crate::virtual_memory_management as vm;
use crate::virtual_memory_management::{
    AccessType as VmAccessType,
    MemoryRegion, Permissions, ProcessAddressSpace, RegionType,
    USER_SPACE_START, USER_SPACE_END, KERNEL_SPACE_START, KERNEL_SPACE_END,
};

// Bring in IPC types/hooks to enforce IPC Security
use crate::ipc::{self, MessageType, IPC_MAX_PAYLOAD};

// -----------------------------------------------------------------------------
// Execution Mode tracking (software scaffold)
// -----------------------------------------------------------------------------

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ExecutionMode {
    Kernel = 0,
    User = 1,
}

// Default to Kernel during early boot
static CURRENT_MODE: AtomicU8 = AtomicU8::new(ExecutionMode::Kernel as u8);

// -----------------------------------------------------------------------------
// Process/Thread Security & Privileges
// -----------------------------------------------------------------------------

pub type UID = u32;
pub type GID = u32;
pub type Pid = u32;
pub type Tid = u32;

/// Roles are a coarse RBAC tier on top of capabilities.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum SecurityRole {
    Kernel,
    System,
    User,
}

/// Bitmask-style capability set. Keep in a simple u64 for no_std friendliness.
#[derive(Copy, Clone)]
pub struct Capabilities {
    bits: u64,
}

impl Capabilities {
    pub const fn from_bits(bits: u64) -> Self {
        Self { bits }
    }

    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    pub const fn all() -> Self {
        Self { bits: u64::MAX }
    }

    pub fn contains(&self, other: Capabilities) -> bool {
        (self.bits & other.bits) == other.bits
    }

    pub fn insert(&mut self, other: Capabilities) {
        self.bits |= other.bits;
    }

    pub const CAP_IPC: Capabilities = Capabilities { bits: 1 << 0 };
    pub const CAP_TIMER: Capabilities = Capabilities { bits: 1 << 1 };
    pub const CAP_IOPORTS: Capabilities = Capabilities { bits: 1 << 2 };
    pub const CAP_MEM_MAP: Capabilities = Capabilities { bits: 1 << 3 };
    pub const CAP_SCHED: Capabilities = Capabilities { bits: 1 << 4 };
    pub const CAP_KERNEL: Capabilities = Capabilities { bits: 1 << 63 }; // "god" bit
}

/// IPC Permission policy (simple starter ACL).
#[derive(Copy, Clone)]
pub struct IpcPolicy {
    /// Allow IPC among threads/processes with the same GID.
    pub allow_same_gid: bool,
    /// Require the sender to have CAP_IPC at minimum.
    pub require_cap_ipc: bool,
}

/// Memory access domain.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum MemoryDomain {
    KernelOnly,
    UserAccessible,
}

/// Memory permissions are R/W/X flags.
pub mod memperm {
    pub const READ: u8 = 1 << 0;
    pub const WRITE: u8 = 1 << 1;
    pub const EXECUTE: u8 = 1 << 2;

    #[inline]
    pub fn subset(requested: u8, allowed: u8) -> bool {
        (requested & allowed) == requested
    }
}

/// System resources we may gate by capability.
#[derive(Copy, Clone)]
pub enum SystemResource {
    Timers,
    IOPorts,
    MemoryMapping,
    Scheduler,
}

/// The security context attached to a process or thread.
#[derive(Copy, Clone)]
pub struct SecurityContext {
    pub uid: UID,
    pub gid: GID,
    pub role: SecurityRole,
    pub caps: Capabilities,
    pub ipc: IpcPolicy,
}

impl SecurityContext {
    pub const fn kernel_default() -> Self {
        SecurityContext {
            uid: 0,
            gid: 0,
            role: SecurityRole::Kernel,
            caps: Capabilities::from_bits(
                Capabilities::CAP_KERNEL.bits
                    | Capabilities::CAP_IPC.bits
                    | Capabilities::CAP_TIMER.bits
                    | Capabilities::CAP_IOPORTS.bits
                    | Capabilities::CAP_MEM_MAP.bits
                    | Capabilities::CAP_SCHED.bits,
            ),
            ipc: IpcPolicy {
                allow_same_gid: true,
                require_cap_ipc: true,
            },
        }
    }

    pub const fn user_default(uid: UID, gid: GID) -> Self {
        SecurityContext {
            uid,
            gid,
            role: SecurityRole::User,
            // Minimal capabilities: can use IPC primitives, no kernel privileges.
            caps: Capabilities::from_bits(Capabilities::CAP_IPC.bits),
            ipc: IpcPolicy {
                allow_same_gid: true,
                require_cap_ipc: true,
            },
        }
    }
}

// Keep fixed-size tables to avoid dynamic allocation.
const MAX_PROCESSES: usize = 32;
const MAX_THREADS: usize = 64;

// Note: Option<SecurityContext> is Copy because SecurityContext is Copy.
static mut PROCESS_SECURITY: [Option<SecurityContext>; MAX_PROCESSES] = [None; MAX_PROCESSES];
static mut THREAD_SECURITY: [Option<SecurityContext>; MAX_THREADS] = [None; MAX_THREADS];

/// Assign a SecurityContext to a process ID (PID).
pub fn set_process_security(pid: Pid, ctx: SecurityContext) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES {
        return false;
    }
    unsafe {
        PROCESS_SECURITY[idx] = Some(ctx);
    }
    true
}

/// Assign a SecurityContext to a thread ID (TID).
pub fn set_thread_security(tid: Tid, ctx: SecurityContext) -> bool {
    let idx = tid as usize;
    if idx >= MAX_THREADS {
        return false;
    }
    unsafe {
        THREAD_SECURITY[idx] = Some(ctx);
    }
    true
}

/// Fetch the thread's SecurityContext, or fall back to the process if thread not set.
/// If neither is set, return None.
pub fn get_thread_security(tid: Tid, pid: Pid) -> Option<SecurityContext> {
    let t_idx = tid as usize;
    let p_idx = pid as usize;
    unsafe {
        if t_idx < MAX_THREADS {
            if let Some(ctx) = THREAD_SECURITY[t_idx] {
                return Some(ctx);
            }
        }
        if p_idx < MAX_PROCESSES {
            return PROCESS_SECURITY[p_idx];
        }
    }
    None
}

/// Fetch the process-level SecurityContext if present.
pub fn get_process_security(pid: Pid) -> Option<SecurityContext> {
    let p_idx = pid as usize;
    unsafe {
        if p_idx < MAX_PROCESSES {
            return PROCESS_SECURITY[p_idx];
        }
    }
    None
}

/// Check whether a context is allowed to access a region in a given domain with requested perms.
pub fn mem_access_allowed(ctx: &SecurityContext, domain: MemoryDomain, requested_perms: u8, region_perms: u8) -> bool {
    // Kernel-only regions require Kernel role or CAP_KERNEL
    if domain == MemoryDomain::KernelOnly {
        if !(ctx.role == SecurityRole::Kernel || ctx.caps.contains(Capabilities::CAP_KERNEL)) {
            return false;
        }
    }
    // Permissions must be a subset of region's allowed perms
    memperm::subset(requested_perms, region_perms)
}

/// Check IPC: can 'from' send to 'to'?
pub fn ipc_send_allowed(from: &SecurityContext, to: &SecurityContext) -> bool {
    // Must have the IPC capability if required
    if from.ipc.require_cap_ipc && !from.caps.contains(Capabilities::CAP_IPC) {
        return false;
    }
    // Sending to Kernel requires kernel capability
    if to.role == SecurityRole::Kernel && !from.caps.contains(Capabilities::CAP_KERNEL) {
        return false;
    }
    // Same-GID allowed if policy says so
    if from.gid == to.gid && from.ipc.allow_same_gid {
        return true;
    }
    // Otherwise, simple conservative policy: allow user->user (different GID) if both have IPC caps
    if from.role == SecurityRole::User && to.role == SecurityRole::User {
        return from.caps.contains(Capabilities::CAP_IPC) && to.caps.contains(Capabilities::CAP_IPC);
    }
    // System or kernel roles: default allow if sender has kernel cap
    if from.caps.contains(Capabilities::CAP_KERNEL) {
        return true;
    }
    false
}

/// Check if a context can use a system resource.
pub fn resource_access_allowed(ctx: &SecurityContext, res: SystemResource) -> bool {
    match res {
        SystemResource::Timers => ctx.caps.contains(Capabilities::CAP_TIMER) || ctx.caps.contains(Capabilities::CAP_KERNEL),
        SystemResource::IOPorts => ctx.caps.contains(Capabilities::CAP_IOPORTS) || ctx.caps.contains(Capabilities::CAP_KERNEL),
        SystemResource::MemoryMapping => ctx.caps.contains(Capabilities::CAP_MEM_MAP) || ctx.caps.contains(Capabilities::CAP_KERNEL),
        SystemResource::Scheduler => ctx.caps.contains(Capabilities::CAP_SCHED) || ctx.caps.contains(Capabilities::CAP_KERNEL),
    }
}

// -----------------------------------------------------------------------------
// Public API: Initialization
// -----------------------------------------------------------------------------

/// Initialize User/Kernel Mode Separation scaffolding and the Privilege Model:
/// - Set initial execution mode to Kernel
/// - Register a syscall trap gate (int 0x80) into the IDT
/// - Initialize per-process/per-thread security tables with defaults
/// - Print success lines
/// - Initialize IPC Security hooks (authentication, validation, isolation)
pub fn init_user_kernel_mode_separation() {
    // Start in Kernel mode during boot
    CURRENT_MODE.store(ExecutionMode::Kernel as u8, Ordering::Relaxed);

    // Register syscall trap gate with the IDT set up by Interrupts::init_idt
    crate::Interrupts::register_interrupt_handler(SYSCALL_VECTOR, syscall_trap_handler);

    // Print confirmation for user/kernel mode separation
    vga_write_line(
        ROW_USER_KERNEL_SEP_SETUP_SUCCESS,
        "Successful User/Kernel Mode Separation Setup",
        0x0a, // light green on black
    );

    // Initialize privilege model defaults
    init_privilege_model();

    // Initialize auditing & logging (ring buffer + success line)
    init_auditing_and_logging();

    // Print confirmation for privilege model setup
    vga_write_line(
        ROW_PRIVILEGE_MODEL_SETUP_SUCCESS,
        "Successful Process & Thread Privilege Model Setup",
        0x0a, // light green on black
    );

    // Initialize IPC security (register hooks + print)
    init_ipc_security();
}

fn init_privilege_model() {
    // Kernel process/thread (PID 0/TID 0) gets full privileges
    let kctx = SecurityContext::kernel_default();
    let _ = set_process_security(0, kctx);
    let _ = set_thread_security(0, kctx);

    // Example user process/thread (PID 1/TID 1) gets minimal user privileges
    let uctx = SecurityContext::user_default(1000, 1000);
    let _ = set_process_security(1, uctx);
    let _ = set_thread_security(1, uctx);

    // Additional boot-time policies, ACLs, or capability distributions could be added here.
}

// -----------------------------------------------------------------------------
// Mode query/manipulation helpers (scaffold)
// -----------------------------------------------------------------------------

/// Returns true if the current (software-tracked) mode is User.
#[allow(dead_code)]
pub fn is_user_mode() -> bool {
    CURRENT_MODE.load(Ordering::Relaxed) == (ExecutionMode::User as u8)
}

/// Returns true if the current (software-tracked) mode is Kernel.
#[allow(dead_code)]
pub fn is_kernel_mode() -> bool {
    CURRENT_MODE.load(Ordering::Relaxed) == (ExecutionMode::Kernel as u8)
}

/// Enter user mode (scaffold).
/// In a fully implemented kernel this would set up a ring-3 stack/frame and iretq/sysret.
/// Here it simply updates the software-visible mode flag.
#[allow(dead_code)]
pub fn enter_user_mode_stub() {
    CURRENT_MODE.store(ExecutionMode::User as u8, Ordering::Relaxed);
}

// -----------------------------------------------------------------------------
// Syscall Trap Handler (scaffold)
// -----------------------------------------------------------------------------

/// Optional provider to supply (tid, pid, syscall_no) for validation during trap handling.
type SyscallContextProvider = fn() -> (Tid, Pid, u16);
static mut SYSCALL_CTX_PROVIDER: Option<SyscallContextProvider> = None;

/// Register a provider to obtain (tid, pid, syscall_no) during the syscall trap.
pub fn register_syscall_context_provider(provider: SyscallContextProvider) {
    unsafe {
        SYSCALL_CTX_PROVIDER = Some(provider);
    }
}

/// Central gate for privileged operations via syscall (trap-based).
/// In a full implementation this handler would:
/// - Save a trapframe
/// - Switch to kernel stacks if needed (via TSS)
/// - Validate/dispatch syscall numbers and arguments
/// - Perform privileged work
/// - Restore context and return to user mode
extern "x86-interrupt" fn syscall_trap_handler(_stack: InterruptStackFrame) {
    // We are executing in the kernel by virtue of a trap; mark it in the software tracker
    let prev = CURRENT_MODE.swap(ExecutionMode::Kernel as u8, Ordering::Relaxed);

    // --- BEGIN privileged syscall dispatch (stub + validation) ---
    // If a context provider exists, validate syscall permission before proceeding.
    // This demonstrates where the filtering check belongs in the dispatch path.
    unsafe {
        if let Some(provider) = SYSCALL_CTX_PROVIDER {
            let (tid, pid, syscall_no) = provider();
            if !sac_validate_syscall(tid, pid, syscall_no) {
                // Audit invalid/denied syscall
                sac_audit_invalid_syscall(tid, pid, syscall_no);
                // Deny: in a real kernel, set errno/return code and skip performing the syscall.
                core::sync::atomic::spin_loop_hint();
            } else {
                // Allowed: placeholder for actual dispatch work
                core::sync::atomic::spin_loop_hint();
            }
        } else {
            // No provider registered yet; do minimal placeholder work.
            core::sync::atomic::spin_loop_hint();
        }
    }
    // --- END privileged syscall dispatch (stub) ---

    // “Return” to user mode if the trap originated from user mode (scaffold)
    if prev == (ExecutionMode::User as u8) {
        CURRENT_MODE.store(ExecutionMode::User as u8, Ordering::Relaxed);
    } else {
        // If we trapped while already in kernel (e.g., internal), stay in kernel mode
        CURRENT_MODE.store(ExecutionMode::Kernel as u8, Ordering::Relaxed);
    }
}

// -----------------------------------------------------------------------------
// Memory Protection (Security & Access Control side)
// - Hooks for mapping and permission changes
// - User-space cannot access kernel-space pages
// - Page-fault policy helper (non-present in user-space => candidate for demand load)
// -----------------------------------------------------------------------------

/// Convert VM Permissions into simple R/W/X bits for mem_access_allowed helper.
#[inline]
fn perms_to_bits(perms: Permissions) -> u8 {
    let mut b = 0u8;
    if perms.read { b |= memperm::READ; }
    if perms.write { b |= memperm::WRITE; }
    if perms.execute { b |= memperm::EXECUTE; }
    b
}

/// Return true if VA is in kernel range.
#[inline]
fn va_in_kernel(va: u64) -> bool {
    va >= KERNEL_SPACE_START && va <= KERNEL_SPACE_END
}

/// Return true if entire [start,end] lies in user range.
#[inline]
fn range_in_user(start: u64, end: u64) -> bool {
    start >= USER_SPACE_START && end <= USER_SPACE_END && start <= end
}

/// Denial reasons for memory mapping/permission attempts (for auditing).
#[repr(u8)]
#[derive(Copy, Clone)]
enum MemDenyReason {
    NoCap = 1,
    UserMapsKernel = 2,
    UserMappingNotUser = 3,
    ExceedsAcl = 4,
    KernelMapMustBeSupervisor = 5,
    UserModifyKernel = 6,
    UserDropUserBit = 7,
    ZeroSize = 8,
    NoCtx = 9,
    IpcBufferInvalid = 10,
    SandboxQuota = 11,
    ExecForbidden = 12,
}

/// Wrapper: permission check for memory mapping actions by a subject context.
fn can_subject_map_region(ctx: &SecurityContext, start: u64, end: u64, perms: Permissions) -> Result<(), MemDenyReason> {
    // Fast-path: subject has mapping capability (or kernel "god" bit via resource_access_allowed)
    if !resource_access_allowed(ctx, SystemResource::MemoryMapping) {
        // Capability-token fallback: if a capability token grants mapping on a registered region
        if let Some((rid, region)) = mem_acl_find_covering(start, end) {
            if sac_cap_token_allows(ctx.uid as Pid /* holder pid can be PID, we use PID in tokens */,
                                    CapTarget::MemoryRegion(rid),
                                    capright::MEM_MAP)
            {
                // Also ensure requested perms are within region ACL perms
                if !memperm::subset(perms_to_bits(perms), region.perms) {
                    return Err(MemDenyReason::ExceedsAcl);
                }
                // Proceed with additional domain checks below
            } else {
                return Err(MemDenyReason::NoCap);
            }
        } else {
            return Err(MemDenyReason::NoCap);
        }
    }

    // Users may only map user-accessible regions and must set perms.user=true for user addresses.
    if ctx.role != SecurityRole::Kernel {
        if !range_in_user(start, end) {
            return Err(MemDenyReason::UserMapsKernel);
        }
        if !perms.user {
            return Err(MemDenyReason::UserMappingNotUser);
        }
        // If there is an ACL region covering this mapping, requested perms must be within ACL
        if let Some((_rid, region)) = mem_acl_find_covering(start, end) {
            if region.domain == MemoryDomain::KernelOnly {
                return Err(MemDenyReason::UserMapsKernel);
            }
            if !memperm::subset(perms_to_bits(perms), region.perms) {
                return Err(MemDenyReason::ExceedsAcl);
            }
        }
    } else {
        // Kernel may map anywhere; enforce that kernel-space mappings are non-user
        if start >= KERNEL_SPACE_START && perms.user {
            return Err(MemDenyReason::KernelMapMustBeSupervisor);
        }
    }

    Ok(())
}

// (Sandbox quota book-keeping; defined here for use below)
static mut SANDBOX_MAPPED_BYTES: [u64; MAX_PROCESSES] = [0; MAX_PROCESSES];

/// Security-checked API to map a user region for a process.
/// This is the security wrapper you would call from a memory-mapping syscall path.
pub fn sac_map_user_region_for_process(
    tid: Tid,
    pid: Pid,
    process: &mut ProcessAddressSpace,
    start_va: u64,
    size: u64,
    perms: Permissions,
) -> Result<(), &'static str> {
    let ctx = get_thread_security(tid, pid).ok_or("security: no security context")?;
    // Compute inclusive end; guard size=0
    if size == 0 {
        sac_audit_mem_unauthorized(pid, tid, start_va, MemDenyReason::ZeroSize);
        return Err("security: zero-size region");
    }

    // Sandboxing: enforce optional exec restriction and mapping quota (if profile exists)
    if let Some(profile) = sac_get_sandbox_profile(pid) {
        if profile.forbid_exec && perms.execute {
            sac_audit_mem_unauthorized(pid, tid, start_va, MemDenyReason::ExecForbidden);
            return Err("security: sandbox forbids executable mappings");
        }
        if let Some(limit) = profile.max_user_map_bytes {
            let used = unsafe { SANDBOX_MAPPED_BYTES[pid as usize] };
            let new_used = used.saturating_add(size);
            if new_used > limit {
                sac_audit_mem_unauthorized(pid, tid, start_va, MemDenyReason::SandboxQuota);
                return Err("security: sandbox memory quota exceeded");
            }
            // Tentatively bump; roll back on failure below
            unsafe { SANDBOX_MAPPED_BYTES[pid as usize] = new_used; }
        }
    }

    let end_va = start_va.saturating_add(size - 1);
    if let Err(reason) = can_subject_map_region(&ctx, start_va, end_va, perms) {
        sac_audit_mem_unauthorized(pid, tid, start_va, reason);
        // Roll back tentative quota bump (if any)
        if let Some(profile) = sac_get_sandbox_profile(pid) {
            if profile.max_user_map_bytes.is_some() {
                unsafe {
                    SANDBOX_MAPPED_BYTES[pid as usize] = SANDBOX_MAPPED_BYTES[pid as usize].saturating_sub(size);
                }
            }
        }
        return Err(match reason {
            MemDenyReason::NoCap => "security: subject lacks CAP_MEM_MAP or token",
            MemDenyReason::UserMapsKernel => "security: user cannot map kernel space",
            MemDenyReason::UserMappingNotUser => "security: user mappings must be user-accessible",
            MemDenyReason::ExceedsAcl => "security: requested perms exceed region ACL",
            MemDenyReason::KernelMapMustBeSupervisor => "security: kernel-space mapping must be supervisor-only",
            _ => "security: mapping denied",
        });
    }

    // Build region and delegate to VM
    let region = MemoryRegion::new(start_va, size, perms, RegionType::User);
    match vm::map_user_memory(process, region) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Roll back tentative quota bump (if any) on failure
            if let Some(profile) = sac_get_sandbox_profile(pid) {
                if profile.max_user_map_bytes.is_some() {
                    unsafe {
                        SANDBOX_MAPPED_BYTES[pid as usize] = SANDBOX_MAPPED_BYTES[pid as usize].saturating_sub(size);
                    }
                }
            }
            Err(e)
        }
    }
}

/// Security-checked API to adjust permissions of a page/region.
/// Kernel-only addresses require kernel role/cap; users can only touch user space.
pub fn sac_set_page_permissions(
    tid: Tid,
    pid: Pid,
    va: u64,
    perms: Permissions,
) -> Result<(), &'static str> {
    let ctx = match get_thread_security(tid, pid) {
        Some(c) => c,
        None => {
            sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::NoCtx);
            return Err("security: no security context");
        }
    };

    // Disallow user from changing any kernel-space mapping.
    if ctx.role != SecurityRole::Kernel && va_in_kernel(va) {
        sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::UserModifyKernel);
        return Err("security: user cannot modify kernel-space permissions");
    }

    // For user-space VA, enforce that user bit stays set for user subjects.
    if ctx.role != SecurityRole::Kernel && !perms.user {
        sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::UserDropUserBit);
        return Err("security: user cannot drop user-accessible bit");
    }

    // Sandboxing: optional exec restriction
    if let Some(profile) = sac_get_sandbox_profile(pid) {
        if profile.forbid_exec && perms.execute {
            sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::ExecForbidden);
            return Err("security: sandbox forbids executable permissions");
        }
    }

    // Also require MAP capability for changing permissions OR a token on a covering region
    if !resource_access_allowed(&ctx, SystemResource::MemoryMapping) {
        if let Some((rid, _region)) = mem_acl_find_covering(va, va) {
            if !sac_cap_token_allows(ctx.uid as Pid, CapTarget::MemoryRegion(rid), capright::MEM_MAP) {
                sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::NoCap);
                return Err("security: subject lacks CAP_MEM_MAP or token");
            }
        } else {
            sac_audit_mem_unauthorized(pid, tid, va, MemDenyReason::NoCap);
            return Err("security: subject lacks CAP_MEM_MAP");
        }
    }

    vm::set_page_permissions(va, perms)
}

/// Security-checked user-space access test helper (diagnostics).
/// Consults both security domain policy and current PTEs via VM.
pub fn sac_check_user_access(
    tid: Tid,
    pid: Pid,
    va: u64,
    access: VmAccessType,
) -> bool {
    let ctx = match get_thread_security(tid, pid) {
        Some(c) => c,
        None => return false,
    };

    // User subjects cannot access kernel-space addresses.
    if ctx.role != SecurityRole::Kernel && va_in_kernel(va) {
        return false;
    }

    // Delegate to VM PTE-based check (this models CPU/MMU enforcement).
    let is_user = ctx.role != SecurityRole::Kernel;
    vm::check_access(va, is_user, access)
}

// Page fault error code bits (copied to avoid coupling to other modules)
const PF_ERR_P:   u64 = 1 << 0; // 0=non-present, 1=protection violation
const PF_ERR_WR:  u64 = 1 << 1; // 1=write, 0=read
const PF_ERR_US:  u64 = 1 << 2; // 1=user, 0=supervisor
const PF_ERR_RSVD:u64 = 1 << 3; // 1=reserved bit set
const PF_ERR_ID:  u64 = 1 << 4; // 1=instruction fetch

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SacPageFaultAction {
    /// Allowed to resolve via on-demand mapping/lazy allocation by VM.
    AllowDemandLoad,
    /// Deny as a security violation; terminate process.
    DenyTerminate,
}

/// Security page-fault policy helper.
/// Distinguish invalid user->kernel or permission violations (deny) vs.
/// non-present user faults that could be on-demand load (allow).
pub fn sac_classify_page_fault(
    tid: Tid,
    pid: Pid,
    fault_addr: u64,
    error_bits: u64,
) -> SacPageFaultAction {
    let ctx = match get_thread_security(tid, pid) {
        Some(c) => c,
        None => {
            sac_audit_mem_violation(pid, tid, fault_addr, error_bits);
            return SacPageFaultAction::DenyTerminate
        }
    };

    let is_user = (error_bits & PF_ERR_US) != 0;
    let is_present_violation = (error_bits & PF_ERR_P) != 0;

    // Any attempt by user to touch kernel-space is a deny.
    if is_user && va_in_kernel(fault_addr) {
        sac_audit_mem_violation(pid, tid, fault_addr, error_bits);
        return SacPageFaultAction::DenyTerminate;
    }

    // Reserved-bit or similar malformations are denied.
    if (error_bits & PF_ERR_RSVD) != 0 {
        sac_audit_mem_violation(pid, tid, fault_addr, error_bits);
        return SacPageFaultAction::DenyTerminate;
    }

    // Protection violations => deny (write to RO, exec on NX, etc.).
    if is_present_violation {
        sac_audit_mem_violation(pid, tid, fault_addr, error_bits);
        return SacPageFaultAction::DenyTerminate;
    }

    // Non-present user-space fault => candidate for demand paging/lazy allocation.
    if is_user && (fault_addr >= USER_SPACE_START && fault_addr <= USER_SPACE_END) {
        // Optional: also require CAP_MEM_MAP for auto-fixups; conservative kernels may not.
        if resource_access_allowed(&ctx, SystemResource::MemoryMapping) {
            return SacPageFaultAction::AllowDemandLoad;
        }
    }

    // Default conservative stance
    sac_audit_mem_violation(pid, tid, fault_addr, error_bits);
    SacPageFaultAction::DenyTerminate
}

/// Initialization entry point for this Memory Protection component.
/// Prints "Successful Memory Protection Setup".
pub fn init_memory_protection() {
    vga_print_next_line_security("Successful Memory Protection Setup");
}

// -----------------------------------------------------------------------------
// IPC Security (Security & Access Control side)
// - Authentication: validate sender/receiver process existence and privileges
// - Validation: check message sizes and types
// - Access rules: only allowed processes can talk (policy + allow/deny ACL)
// - Isolation: naive send-rate budget per PID
// -----------------------------------------------------------------------------

// Simple per-source allow/deny ACLs.
// With MAX_PROCESSES=32, we can pack ACLs into a 32-bit bitset per source.
static mut IPC_ALLOW_MATRIX: [u32; MAX_PROCESSES] = [0; MAX_PROCESSES];
static mut IPC_DENY_MATRIX: [u32; MAX_PROCESSES] = [0; MAX_PROCESSES];

// Naive flood control: per-PID budget in a sliding window (requires periodic decay/reset).
static mut IPC_SEND_COUNTERS: [u32; MAX_PROCESSES] = [0; MAX_PROCESSES];
const IPC_SEND_BUDGET_PER_WINDOW: u32 = 1024; // default budget

// Optional sandbox-driven per-PID IPC budget overrides (None => use default).
static mut SANDBOX_IPC_BUDGET_OVERRIDE: [Option<u32>; MAX_PROCESSES] = [None; MAX_PROCESSES];

#[inline]
fn acl_set_bit(bitmap: &mut u32, dst: usize) {
    *bitmap |= 1u32 << (dst as u32);
}
#[inline]
fn acl_clear_bit(bitmap: &mut u32, dst: usize) {
    *bitmap &= !(1u32 << (dst as u32));
}
#[inline]
fn acl_has_bit(bitmap: u32, dst: usize) -> bool {
    (bitmap & (1u32 << (dst as u32))) != 0
}

/// Allow src->dst IPC explicitly.
pub fn sac_ipc_allow(src: Pid, dst: Pid) -> bool {
    let s = src as usize;
    let d = dst as usize;
    if s >= MAX_PROCESSES || d >= MAX_PROCESSES { return false; }
    unsafe {
        acl_set_bit(&mut IPC_ALLOW_MATRIX[s], d);
        // If it was denied earlier, remove that deny entry.
        acl_clear_bit(&mut IPC_DENY_MATRIX[s], d);
    }
    true
}

/// Deny src->dst IPC explicitly.
pub fn sac_ipc_deny(src: Pid, dst: Pid) -> bool {
    let s = src as usize;
    let d = dst as usize;
    if s >= MAX_PROCESSES || d >= MAX_PROCESSES { return false; }
    unsafe {
        acl_set_bit(&mut IPC_DENY_MATRIX[s], d);
        // Remove any prior allow entry to make deny take precedence.
        acl_clear_bit(&mut IPC_ALLOW_MATRIX[s], d);
    }
    true
}

/// Clear all explicit ACLs for a PID (both allow and deny).
pub fn sac_ipc_clear_acls(pid: Pid) -> bool {
    let p = pid as usize;
    if p >= MAX_PROCESSES { return false; }
    unsafe {
        IPC_ALLOW_MATRIX[p] = 0;
        IPC_DENY_MATRIX[p] = 0;
    }
    true
}

#[inline]
fn acl_is_denied(src: Pid, dst: Pid) -> bool {
    let s = src as usize;
    let d = dst as usize;
    if s >= MAX_PROCESSES || d >= MAX_PROCESSES { return true; } // out-of-range: deny
    unsafe { acl_has_bit(IPC_DENY_MATRIX[s], d) }
}

#[inline]
fn acl_is_allowed(src: Pid, dst: Pid) -> bool {
    let s = src as usize;
    let d = dst as usize;
    if s >= MAX_PROCESSES || d >= MAX_PROCESSES { return false; }
    unsafe { acl_has_bit(IPC_ALLOW_MATRIX[s], d) }
}

#[inline]
fn rate_limit_check_and_bump(sender: Pid, cost: u32) -> bool {
    let s = sender as usize;
    if s >= MAX_PROCESSES { return false; }
    unsafe {
        let budget = SANDBOX_IPC_BUDGET_OVERRIDE[s].unwrap_or(IPC_SEND_BUDGET_PER_WINDOW);
        let cur = IPC_SEND_COUNTERS[s];
        // Deny if exceeding budget
        if cur >= budget { return false; }
        let new = cur.saturating_add(cost).min(budget);
        IPC_SEND_COUNTERS[s] = new;
    }
    true
}

/// Optional periodic decay (call from a timer tick to drain counters).
pub fn sac_ipc_security_on_timer_tick() {
    unsafe {
        for c in IPC_SEND_COUNTERS.iter_mut() {
            // Simple decay: halve the usage each tick (avoids zeroing spikes).
            let cur = *c;
            *c = cur / 2;
        }
    }
}

// ---- IPC hooks ----

fn hook_process_exists(pid: u32) -> bool {
    get_process_security(pid as Pid).is_some()
}

/// Reasons for IPC denial (for auditing).
#[repr(u8)]
#[derive(Copy, Clone)]
enum IpcDenyReason {
    Size = 1,
    NoCtxSrc = 2,
    NoCtxDst = 3,
    MsgType = 4,
    Rate = 5,
    AclDeny = 6,
    Policy = 7,
    TokenMissing = 8,
}

fn hook_ipc_access_control(sender_pid: u32, dest_pid: u32, msg_type: MessageType, len: usize) -> bool {
    // Validate size early
    if len > IPC_MAX_PAYLOAD {
        sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::Size);
        return false;
    }

    // Authentication: both processes must have security contexts
    let from = match get_process_security(sender_pid as Pid) {
        Some(c) => c,
        None => {
            sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::NoCtxSrc);
            return false;
        }
    };
    let to = match get_process_security(dest_pid as Pid) {
        Some(c) => c,
        None => {
            sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::NoCtxDst);
            return false;
        }
    };

    // Basic message-type rules: only Kernel/System roles can send System messages
    if msg_type == MessageType::System {
        if !(from.role == SecurityRole::Kernel || from.role == SecurityRole::System) {
            sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::MsgType);
            return false;
        }
    }

    // Isolation: naive rate limiting (cost ~= payload bytes + header unit)
    let cost = (len as u32).saturating_add(1);
    if !rate_limit_check_and_bump(sender_pid as Pid, cost) {
        sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::Rate);
        return false;
    }

    // Enforce explicit deny first
    if acl_is_denied(sender_pid as Pid, dest_pid as Pid) {
        sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::AclDeny);
        return false;
    }

    // Policy: require ipc_send_allowed (caps/roles/GID rules)
    if !ipc_send_allowed(&from, &to) {
        // Capability-token fallback for delegation: if sender holds a SEND token to 'dest_pid', allow.
        if !sac_cap_token_allows(sender_pid as Pid, CapTarget::IpcToPid(dest_pid as Pid), capright::IPC_SEND) {
            sac_audit_ipc_denied(sender_pid as Pid, dest_pid as Pid, IpcDenyReason::Policy);
            return false;
        } else {
            // permitted by token
            return true;
        }
    }

    // If an explicit allow exists, it's good; otherwise default policy (above) already passed.
    let _explicit_allow = acl_is_allowed(sender_pid as Pid, dest_pid as Pid);
    true
}

fn hook_memory_write_check(receiver_pid: u32, out_buf: *mut u8, max_len: usize) -> bool {
    // Validate pointer/length sanity
    if max_len > IPC_MAX_PAYLOAD {
        sac_audit_mem_unauthorized(receiver_pid as Pid, receiver_pid as Tid, out_buf as u64, MemDenyReason::IpcBufferInvalid);
        return false;
    }
    if max_len > 0 && out_buf.is_null() {
        sac_audit_mem_unauthorized(receiver_pid as Pid, receiver_pid as Tid, 0, MemDenyReason::IpcBufferInvalid);
        return false;
    }

    // Validate that receiver can write to the provided user buffer start and end addresses
    let pid = receiver_pid as Pid;
    let tid = receiver_pid as Tid; // in absence of TID info, use PID as TID surrogate
    let start = out_buf as u64;
    let end = start.saturating_add(max_len.saturating_sub(1) as u64);

    // Detect overflow
    if end < start {
        sac_audit_mem_unauthorized(pid, tid, start, MemDenyReason::IpcBufferInvalid);
        return false;
    }

    // Check start and end addresses for write access
    let start_ok = sac_check_user_access(tid, pid, start, VmAccessType::Write);
    let end_ok = sac_check_user_access(tid, pid, end, VmAccessType::Write);
    if !(start_ok && end_ok) {
        sac_audit_mem_unauthorized(pid, tid, start, MemDenyReason::IpcBufferInvalid);
        return false;
    }
    true
}

/// Initialize IPC Security: register hooks with IPC subsystem and print confirmation.
pub fn init_ipc_security() {
    // Register hooks (idempotent)
    ipc::register_process_exists_hook(hook_process_exists);
    ipc::register_ipc_access_control_hook(hook_ipc_access_control);
    ipc::register_memory_write_check_hook(hook_memory_write_check);

    // Optional boot ACL examples (uncomment to pin policies)
    // let _ = sac_ipc_allow(1, 0); // allow user PID 1 to send to kernel PID 0
    // let _ = sac_ipc_deny(1, 2);  // deny PID 1 -> PID 2

    // Print confirmation line
    vga_print_next_line_security("Successful IPC Security Setup");
}

// -----------------------------------------------------------------------------
// ACLs & Capabilities: Memory Regions, Devices, Tokens
// -----------------------------------------------------------------------------

// ---------- Memory Region ACLs ----------

const MAX_MEM_ACL_REGIONS: usize = 64;

#[derive(Copy, Clone)]
struct MemAclRegion {
    start: u64,
    end: u64,      // inclusive
    perms: u8,     // memperm bits
    domain: MemoryDomain,
    allowed_pids: u32, // bitset: MAX_PROCESSES <= 32
}

static mut MEM_ACL_TABLE: [Option<MemAclRegion>; MAX_MEM_ACL_REGIONS] = [None; MAX_MEM_ACL_REGIONS];

fn mem_acl_find_covering(start: u64, end: u64) -> Option<(u16, MemAclRegion)> {
    unsafe {
        for (i, ent) in MEM_ACL_TABLE.iter().enumerate() {
            if let Some(region) = ent {
                if start >= region.start && end <= region.end {
                    return Some((i as u16, *region));
                }
            }
        }
    }
    None
}

#[inline]
fn pid_bit(pid: Pid) -> u32 {
    if (pid as usize) < MAX_PROCESSES { 1u32 << (pid as u32) } else { 0 }
}

/// Register a memory region ACL. Returns a region ID if inserted.
pub fn sac_mem_acl_add_region(start: u64, size: u64, perms: Permissions, domain: MemoryDomain) -> Option<u16> {
    if size == 0 { return None; }
    let end = start.saturating_add(size - 1);
    let entry = MemAclRegion {
        start,
        end,
        perms: perms_to_bits(perms),
        domain,
        allowed_pids: 0,
    };
    unsafe {
        for (i, slot) in MEM_ACL_TABLE.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(entry);
                return Some(i as u16);
            }
        }
    }
    None
}

/// Allow a PID for a previously-registered ACL region.
pub fn sac_mem_acl_allow(region_id: u16, pid: Pid) -> bool {
    let idx = region_id as usize;
    if idx >= MAX_MEM_ACL_REGIONS { return false; }
    unsafe {
        if let Some(ref mut r) = MEM_ACL_TABLE[idx] {
            r.allowed_pids |= pid_bit(pid);
            return true;
        }
    }
    false
}

/// Remove a memory ACL region.
#[allow(dead_code)]
pub fn sac_mem_acl_remove(region_id: u16) -> bool {
    let idx = region_id as usize;
    if idx >= MAX_MEM_ACL_REGIONS { return false; }
    unsafe {
        MEM_ACL_TABLE[idx] = None;
    }
    true
}

/// Check if a PID is allowed by memory ACLs for [start,end] and requested perms.
/// If no ACL region covers the entire range, default allow (policy-only).
pub fn sac_mem_acl_check(pid: Pid, start: u64, end: u64, requested_perms: u8, subject_is_kernel: bool) -> bool {
    if let Some((_rid, region)) = mem_acl_find_covering(start, end) {
        if !subject_is_kernel && region.domain == MemoryDomain::KernelOnly {
            return false;
        }
        if !memperm::subset(requested_perms, region.perms) {
            return false;
        }
        let bit = pid_bit(pid);
        return (region.allowed_pids & bit) != 0;
    }
    // No ACL registered: permit via higher-level policy
    true
}

// ---------- Device ACLs ----------

pub type DeviceId = u8;
const MAX_DEVICES: usize = 16;

static mut DEVICE_ALLOW_MATRIX: [u32; MAX_DEVICES] = [0; MAX_DEVICES];
static mut DEVICE_DENY_MATRIX: [u32; MAX_DEVICES] = [0; MAX_DEVICES];

#[inline]
fn device_idx(dev: DeviceId) -> Option<usize> {
    let d = dev as usize;
    if d < MAX_DEVICES { Some(d) } else { None }
}

/// Explicitly allow PID to use a device.
pub fn sac_device_allow(pid: Pid, dev: DeviceId) -> bool {
    if let Some(i) = device_idx(dev) {
        unsafe {
            DEVICE_ALLOW_MATRIX[i] |= pid_bit(pid);
            DEVICE_DENY_MATRIX[i] &= !pid_bit(pid);
        }
        true
    } else {
        false
    }
}

/// Explicitly deny PID to use a device.
pub fn sac_device_deny(pid: Pid, dev: DeviceId) -> bool {
    if let Some(i) = device_idx(dev) {
        unsafe {
            DEVICE_DENY_MATRIX[i] |= pid_bit(pid);
            DEVICE_ALLOW_MATRIX[i] &= !pid_bit(pid);
        }
        true
    } else {
        false
    }
}

/// Check device access: deny if in deny matrix; otherwise require IOPorts (or Kernel).
pub fn sac_device_access_allowed(ctx: &SecurityContext, pid: Pid, dev: DeviceId) -> bool {
    let Some(i) = device_idx(dev) else { return false; };
    let bit = pid_bit(pid);
    unsafe {
        if (DEVICE_DENY_MATRIX[i] & bit) != 0 {
            return false;
        }
        // If explicitly allowed, require capability; if no ACL set, still require capability.
        let needs_cap = true;
        if needs_cap {
            resource_access_allowed(ctx, SystemResource::IOPorts)
        } else {
            true
        }
    }
}

// ---------- Capability Tokens ----------

#[derive(Copy, Clone)]
pub enum CapTarget {
    MemoryRegion(u16), // region_id from MEM_ACL_TABLE
    IpcToPid(Pid),
    Device(DeviceId),
}

pub mod capright {
    // Memory rights
    pub const MEM_MAP:  u32 = 1 << 0;
    pub const MEM_READ: u32 = 1 << 1;
    pub const MEM_WRITE:u32 = 1 << 2;
    pub const MEM_EXEC: u32 = 1 << 3;
    // IPC rights
    pub const IPC_SEND: u32 = 1 << 16;
    pub const IPC_RECV: u32 = 1 << 17;
    // Device rights
    pub const DEV_USE:  u32 = 1 << 24;
}

#[derive(Copy, Clone)]
struct TokenEntry {
    id: u64,
    holder: Pid,
    target: CapTarget,
    rights: u32,
    in_use: bool,
}

const MAX_TOKENS: usize = 128;
static mut TOKENS: [TokenEntry; MAX_TOKENS] = [TokenEntry { id: 0, holder: 0, target: CapTarget::IpcToPid(0), rights: 0, in_use: false }; MAX_TOKENS];
static NEXT_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

/// Mint a capability token for a holder PID, targeting a resource with specific rights.
pub fn sac_cap_mint(holder: Pid, target: CapTarget, rights: u32) -> Option<u64> {
    let id = NEXT_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
    unsafe {
        for slot in TOKENS.iter_mut() {
            if !slot.in_use {
                *slot = TokenEntry { id, holder, target, rights, in_use: true };
                return Some(id);
            }
        }
    }
    None
}

/// Revoke a token by ID.
pub fn sac_cap_revoke(id: u64) -> bool {
    unsafe {
        for slot in TOKENS.iter_mut() {
            if slot.in_use && slot.id == id {
                slot.in_use = false;
                return true;
            }
        }
    }
    false
}

/// Transfer ownership of a token to a new holder PID.
#[allow(dead_code)]
pub fn sac_cap_transfer(id: u64, new_holder: Pid) -> bool {
    unsafe {
        for slot in TOKENS.iter_mut() {
            if slot.in_use && slot.id == id {
                slot.holder = new_holder;
                return true;
            }
        }
    }
    false
}

fn cap_target_eq(a: CapTarget, b: CapTarget) -> bool {
    match (a, b) {
        (CapTarget::MemoryRegion(x), CapTarget::MemoryRegion(y)) => x == y,
        (CapTarget::IpcToPid(x), CapTarget::IpcToPid(y)) => x == y,
        (CapTarget::Device(x), CapTarget::Device(y)) => x == y,
        _ => false,
    }
}

/// Check if a holder has a token for target with required_rights.
pub fn sac_cap_token_allows(holder: Pid, target: CapTarget, required_rights: u32) -> bool {
    unsafe {
        for slot in TOKENS.iter() {
            if slot.in_use && slot.holder == holder && cap_target_eq(slot.target, target) {
                if (slot.rights & required_rights) == required_rights {
                    return true;
                }
            }
        }
    }
    false
}

/// Initialize ACLs & Capabilities subsystem and print confirmation.
pub fn init_acls_and_capabilities_security() {
    // Example boot-time ACL/CAP configuration can be placed here if desired.
    // e.g., allow PID 1 to use device 0:
    // let _ = sac_device_allow(1, 0);

    vga_print_next_line_security("Successful Access Control Lists (ACLs) & Capabilities Security Setup");
}

// -----------------------------------------------------------------------------
// System Call Filtering
// - Per-process syscall permission masks
// - Validation before syscall dispatch
// -----------------------------------------------------------------------------

/// Maximum syscall number supported by the mask (0..=63 -> 64 syscalls).
const MAX_SYSCALLS: u16 = 64;

/// A simple set of syscall numbers to illustrate policy.
/// These are examples; use/extend as the kernel’s syscall set evolves.
#[repr(u16)]
#[derive(Copy, Clone)]
pub enum Syscall {
    // IPC
    IpcSend = 1,
    IpcRecv = 2,
    // Memory
    MapUserMemory = 10,
    SetPagePerms = 11,
    MapIoMemory = 12,
    // Scheduling / Threads
    ThreadCreate = 40,
    ThreadExit = 41,
    ThreadYield = 42,
    // Timer
    TimerCreate = 60,
    TimerCancel = 61,
}

impl Syscall {
    #[inline]
    pub fn num(self) -> u16 { self as u16 }
}

/// Per-process syscall permission mask:
/// Each bit i authorizes syscall number i (0..63).
static mut PROCESS_SYSCALL_MASKS: [u64; MAX_PROCESSES] = [0; MAX_PROCESSES];

#[inline]
fn bit_for(syscall_no: u16) -> Option<u64> {
    if syscall_no < 64 { Some(1u64 << syscall_no) } else { None }
}

/// Set full syscall mask for a process (replace).
pub fn sac_set_process_syscall_mask(pid: Pid, mask: u64) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    unsafe {
        PROCESS_SYSCALL_MASKS[idx] = mask;
    }
    true
}

/// Allow a single syscall for a process.
pub fn sac_allow_syscall(pid: Pid, syscall_no: u16) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    if let Some(bit) = bit_for(syscall_no) {
        unsafe { PROCESS_SYSCALL_MASKS[idx] |= bit; }
        true
    } else {
        false
    }
}

/// Deny a single syscall for a process.
pub fn sac_deny_syscall(pid: Pid, syscall_no: u16) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    if let Some(bit) = bit_for(syscall_no) {
        unsafe { PROCESS_SYSCALL_MASKS[idx] &= !bit; }
        true
    } else {
        false
    }
}

/// Query whether a process is allowed to invoke a syscall number.
pub fn sac_is_syscall_allowed_for_pid(pid: Pid, syscall_no: u16) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    if let Some(bit) = bit_for(syscall_no) {
        unsafe { (PROCESS_SYSCALL_MASKS[idx] & bit) != 0 }
    } else {
        false
    }
}

/// Validation API to be called before syscall dispatch.
/// - Kernel role is always allowed.
/// - Otherwise, the syscall number must be permitted by the process mask.
/// - If no security context is found, deny.
pub fn sac_validate_syscall(tid: Tid, pid: Pid, syscall_no: u16) -> bool {
    let ctx = match get_thread_security(tid, pid) {
        Some(c) => c,
        None => return false,
    };

    if ctx.role == SecurityRole::Kernel {
        return true;
    }

    sac_is_syscall_allowed_for_pid(pid, syscall_no)
}

/// Initialize default syscall masks and print confirmation line.
/// - PID 0 (kernel): allow all syscalls.
/// - PID 1 (example user): allow IPC send/recv + thread yield only (restrictive baseline).
pub fn init_syscall_filtering() {
    // Kernel: allow all
    let _ = sac_set_process_syscall_mask(0, u64::MAX);

    // Example user baseline: minimal allowed set
    let _ = sac_set_process_syscall_mask(1, 0);
    let _ = sac_allow_syscall(1, Syscall::IpcSend.num());
    let _ = sac_allow_syscall(1, Syscall::IpcRecv.num());
    let _ = sac_allow_syscall(1, Syscall::ThreadYield.num());

    // Example: explicitly deny MapIoMemory for normal users by not adding it.

    vga_print_next_line_security("Successful System Call Filtering Setup");
}

// -----------------------------------------------------------------------------
// Auditing & Logging
// - Kernel ring buffer for security-relevant events
// - Track: Invalid syscalls, IPC denials, unauthorized memory attempts,
//          memory protection violations
// - Provide simple retrieval functions for debugging/tracing
// -----------------------------------------------------------------------------

#[repr(u8)]
#[derive(Copy, Clone)]
enum EventKind {
    InvalidSyscall = 1,
    IpcDenied = 2,
    UnauthorizedMem = 3,
    MemProtViolation = 4,
}

#[derive(Copy, Clone)]
pub struct SecurityEvent {
    pub seq: u64,
    pub kind: EventKind,
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

const LOG_CAPACITY: usize = 256;
static mut SEC_LOG: [SecurityEvent; LOG_CAPACITY] = [SecurityEvent { seq: 0, kind: EventKind::InvalidSyscall, a: 0, b: 0, c: 0 }; LOG_CAPACITY];
static LOG_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
fn audit_log(kind: EventKind, a: u64, b: u64, c: u64) {
    let seq = LOG_SEQ.fetch_add(1, Ordering::Relaxed);
    let idx = (seq as usize) % LOG_CAPACITY;
    unsafe {
        SEC_LOG[idx] = SecurityEvent { seq, kind, a, b, c };
    }
}

/// Retrieve up to out.len() most recent events into out, returns number copied.
pub fn audit_snapshot_recent(out: &mut [SecurityEvent]) -> usize {
    let head = LOG_SEQ.load(Ordering::Relaxed).saturating_sub(1);
    if head == 0 || out.is_empty() {
        return 0;
    }
    let n = core::cmp::min(out.len(), LOG_CAPACITY);
    // Copy last n events in ascending seq order
    for i in 0..n {
        let seq = head.saturating_sub((n - 1 - i) as u64);
        let idx = (seq as usize) % LOG_CAPACITY;
        unsafe {
            out[i] = SEC_LOG[idx];
        }
    }
    n
}

// Convenience wrappers for common audit events
#[inline]
fn sac_audit_invalid_syscall(tid: Tid, pid: Pid, syscall_no: u16) {
    audit_log(EventKind::InvalidSyscall, pid as u64, tid as u64, syscall_no as u64);
}

#[inline]
fn sac_audit_ipc_denied(src: Pid, dst: Pid, reason: IpcDenyReason) {
    audit_log(EventKind::IpcDenied, src as u64, dst as u64, reason as u64);
}

#[inline]
fn sac_audit_mem_unauthorized(pid: Pid, tid: Tid, addr: u64, reason: MemDenyReason) {
    // a = (pid<<32)|tid, b = address, c = reason code
    let a = ((pid as u64) << 32) | (tid as u64);
    audit_log(EventKind::UnauthorizedMem, a, addr, reason as u64);
}

#[inline]
fn sac_audit_mem_violation(pid: Pid, tid: Tid, addr: u64, error_bits: u64) {
    // a = (pid<<32)|tid, b = address, c = raw PF error bits
    let a = ((pid as u64) << 32) | (tid as u64);
    audit_log(EventKind::MemProtViolation, a, addr, error_bits);
}

/// Initialize Auditing & Logging subsystem.
/// - Resets the sequence counter (logical clear) and prints success line.
pub fn init_auditing_and_logging() {
    LOG_SEQ.store(1, Ordering::Relaxed);
    // Note: We do not zero the buffer explicitly; the seq reset is sufficient for readers.
    vga_print_next_line_security("Successful Auditing & Logging Setup");
}

// -----------------------------------------------------------------------------
// Future Extensions (Crypto, Sandboxing, Authentication)
// - Lightweight crypto stubs
// - Sandboxed runtime profiles and quotas
// - Minimal user authentication stubs
// -----------------------------------------------------------------------------

// ----------------- Lightweight Crypto (toy stubs; replace later) -----------------

#[derive(Copy, Clone)]
pub struct CryptoKey {
    bytes: [u8; 32],
}

impl CryptoKey {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }
}

static mut CRYPTO_KEY_TABLE: [Option<CryptoKey>; MAX_PROCESSES] = [None; MAX_PROCESSES];

/// Set a per-process symmetric key (toy example).
pub fn sac_crypto_set_key_for_pid(pid: Pid, key: CryptoKey) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    unsafe { CRYPTO_KEY_TABLE[idx] = Some(key); }
    true
}

/// XOR keystream derived from key bytes (toy; NOT secure).
fn toy_keystream_byte(key: &CryptoKey, i: usize) -> u8 {
    let k = key.bytes[i % key.bytes.len()];
    // simple non-linear-ish mix to avoid a static repeat (still toy)
    k.rotate_left(((i as u32) & 7) as u32) ^ ((i as u8).wrapping_mul(0x5b))
}

/// In-place encrypt/decrypt (same operation for XOR keystream).
pub fn sac_crypto_xor_in_place(pid: Pid, buf: &mut [u8]) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    let key = unsafe { CRYPTO_KEY_TABLE[idx] };
    let Some(k) = key else { return false; };
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= toy_keystream_byte(&k, i);
    }
    true
}

// ----------------- Sandboxing Profiles & Quotas -----------------

#[derive(Copy, Clone)]
pub struct SandboxProfile {
    /// Optional per-window IPC budget override (in "cost units"); None => default.
    pub max_ipc_bytes_per_window: Option<u32>,
    /// Optional total bytes allowed to be mapped in user space (very naive accounting).
    pub max_user_map_bytes: Option<u64>,
    /// Forbid mappings/permissions that set execute in user space.
    pub forbid_exec: bool,
}

static mut SANDBOX_PROFILE_TABLE: [Option<SandboxProfile>; MAX_PROCESSES] = [None; MAX_PROCESSES];

/// Attach a sandbox profile to a PID.
/// Also applies IPC budget override if present.
pub fn sac_set_sandbox_profile(pid: Pid, profile: SandboxProfile) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    unsafe {
        SANDBOX_PROFILE_TABLE[idx] = Some(profile);
        match profile.max_ipc_bytes_per_window {
            Some(b) => { SANDBOX_IPC_BUDGET_OVERRIDE[idx] = Some(b); }
            None => { SANDBOX_IPC_BUDGET_OVERRIDE[idx] = None; }
        }
        // max_user_map_bytes enforced during mapping calls via SANDBOX_MAPPED_BYTES
    }
    true
}

#[inline]
fn sac_get_sandbox_profile(pid: Pid) -> Option<SandboxProfile> {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return None; }
    unsafe { SANDBOX_PROFILE_TABLE[idx] }
}

/// Clear sandbox state (profile + quotas) for a PID.
#[allow(dead_code)]
pub fn sac_clear_sandbox_profile(pid: Pid) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    unsafe {
        SANDBOX_PROFILE_TABLE[idx] = None;
        SANDBOX_IPC_BUDGET_OVERRIDE[idx] = None;
        SANDBOX_MAPPED_BYTES[idx] = 0;
    }
    true
}

// ----------------- Minimal Authentication (toy) -----------------

const MAX_USERS: usize = 32;

#[derive(Copy, Clone)]
struct UserRec {
    uid: UID,
    gid: GID,
    pass_hash: [u8; 32], // toy hash
    in_use: bool,
}

static mut USER_DB: [UserRec; MAX_USERS] = [UserRec { uid: 0, gid: 0, pass_hash: [0; 32], in_use: false }; MAX_USERS];

fn toy_hash_password(pw: &str) -> [u8; 32] {
    // Very naive, deterministic hash to avoid heap/crypto deps (NOT secure!).
    let mut out = [0u8; 32];
    let bytes = pw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let idx = i % 32;
        out[idx] = out[idx].wrapping_mul(33).wrapping_add(b).wrapping_add((i as u8).rotate_left((i % 8) as u32));
    }
    // Mix length
    let len = bytes.len() as u8;
    for i in 0..32 {
        out[i] ^= len.wrapping_mul(0x5a).rotate_left((i % 8) as u32);
    }
    out
}

fn consttime_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// Register a user (uid,gid,password) in a fixed DB (toy).
pub fn sac_auth_register_user(uid: UID, gid: GID, password: &str) -> bool {
    let hash = toy_hash_password(password);
    unsafe {
        // If user exists, update
        for u in USER_DB.iter_mut() {
            if u.in_use && u.uid == uid {
                u.gid = gid;
                u.pass_hash = hash;
                return true;
            }
        }
        // Else insert into free slot
        for u in USER_DB.iter_mut() {
            if !u.in_use {
                u.uid = uid;
                u.gid = gid;
                u.pass_hash = hash;
                u.in_use = true;
                return true;
            }
        }
    }
    false
}

/// Attempt login: if credentials are valid, attach a user SecurityContext to PID.
pub fn sac_auth_login(pid: Pid, uid: UID, password: &str) -> bool {
    let hash = toy_hash_password(password);
    let mut found: Option<(UID, GID)> = None;
    unsafe {
        for u in USER_DB.iter() {
            if u.in_use && u.uid == uid && consttime_eq(&u.pass_hash, &hash) {
                found = Some((u.uid, u.gid));
                break;
            }
        }
    }
    if let Some((u, g)) = found {
        let ctx = SecurityContext::user_default(u, g);
        set_process_security(pid, ctx)
    } else {
        false
    }
}

/// Logout: clear process security context (caller can re-assign later).
#[allow(dead_code)]
pub fn sac_auth_logout(pid: Pid) -> bool {
    let idx = pid as usize;
    if idx >= MAX_PROCESSES { return false; }
    unsafe {
        PROCESS_SECURITY[idx] = None;
    }
    true
}

/// Initialize Future Extensions (Crypto, Sandboxing, Authentication) and print confirmation.
pub fn init_future_extensions() {
    // Authentication: register a demo user (uid=1000,gid=1000) and ensure PID 1 is "logged in".
    let _ = sac_auth_register_user(1000, 1000, "password");
    let _ = sac_auth_login(1, 1000, "password");

    // Crypto: assign a per-process toy key for PID 1 (replace with real crypto later).
    let demo_key = CryptoKey::new([0x42; 32]);
    let _ = sac_crypto_set_key_for_pid(1, demo_key);

    // Sandboxing: restrict PID 1 slightly as a demo.
    let profile = SandboxProfile {
        max_ipc_bytes_per_window: Some(512), // tighter than default 1024
        max_user_map_bytes: Some(16 * 4096), // allow up to 16 pages (toy accounting)
        forbid_exec: true,                   // forbid executable maps in user
    };
    let _ = sac_set_sandbox_profile(1, profile);

    vga_print_next_line_security("Successful Future Extensions (Crypto, Sandboxing, Authentication) Setup");
}

/// Finalize Security & Access Control module and print confirmation.
pub fn finalize_security_access_control() {
    vga_print_next_line_security("Successful Security & Access Control Setup");
}

// -----------------------------------------------------------------------------
// VGA helpers
// -----------------------------------------------------------------------------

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

/// Print to the next empty VGA text row (80x25), avoiding overwriting prior lines.
fn vga_print_next_line_security(s: &str) {
    let vga = 0xb8000 as *mut u8;
    let cols = 80usize;
    let rows = 25usize;
    let bytes_per_row = cols * 2;

    // Find first row whose first cell is empty (character byte == 0)
    let mut target_row = None;
    for row in 0..rows {
        let off = row * bytes_per_row;
        unsafe {
            if *vga.add(off) == 0 {
                target_row = Some(row);
                break;
            }
        }
    }
    let row = target_row.unwrap_or(rows - 1);
    let off = row * bytes_per_row;

    // Write string (clamped to 80 columns)
    let bytes = s.as_bytes();
    let limit = min(bytes.len(), cols);
    for i in 0..limit {
        let ch = bytes[i];
        unsafe {
            *vga.add(off + i * 2) = ch;
            *vga.add(off + i * 2 + 1) = 0x0a; // light green
        }
    }

    // Clear remaining cells on the row (optional, cosmetic)
    for i in limit..cols {
        unsafe {
            *vga.add(off + i * 2) = 0;
            *vga.add(off + i * 2 + 1) = 0x0f;
        }
    }
}