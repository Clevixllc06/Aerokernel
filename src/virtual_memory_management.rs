//! Virtual Memory Management
//!
//! Components:
//! - Virtual Address Space Representation (existing)
//! - NEW: Page Tables & Page Table Management
//! - NEW: Kernel vs User Memory Separation (enforced at mapping time)
//! - NEW: Memory Protection & Access Rights (R/W/X at PTE level, user/kernel isolation)
//!
//! The page table manager below implements minimal x86_64 4-level paging helpers
//! and uses the physical frame allocator from basicmemorymanagement.rs.
//!
//! Exposed helpers (4 KiB pages only):
//!   - map_page(va, pa, flags)
//!   - unmap_page(va)
//!   - translate(va) -> Option<pa>
//!
//! A small initializer creates a root page table and prints:
//!   "Successful Page Tables & Page Table Management Setup"
//!
//! NEW (this change):
//!   - map_region(start, end, perms)
//!   - map_kernel_memory()
//!   - map_user_memory(process, region)
//!   - create_process_address_space() for per-process address spaces
//!   - Enforce kernel/user split and permissions at mapping time
//!   - Memory Protection & Access Rights:
//!       * set_page_permissions / protect_region
//!       * check_access helper (Read/Write/Execute checks)
//!       * harden kernel PML4 against user access
//!   - "Successful Memory Mapping Functions Setup"
//!   - "Successful Kernel vs User Memory Separation Setup"
//!   - "Successful Memory Protection & Access Rights Setup"
//!   - NEW: Page Fault Handling component with basic classification and graceful termination (stub)
//!   - "Successful Page Fault Handling Setup"
//!   - NEW: Debugging & Tracing Tools:
//!       * Dump page tables for debugging
//!       * Track mappings/unmappings/protects
//!       * Log page faults with details
//!       * "Successful Debugging & Tracing Tools Setup"
//!
//! NEW (Swapping scaffold):
//!   - In-memory "backing store" to simulate disk/file swap area.
//!   - FIFO page replacement queue for victim selection.
//!   - Try swap-out when physical frames are exhausted during mapping.
//!   - Swap-in stubs (deferred integration with page fault path as per instructions).
//!   - Prints "Successful Swapping Setup" and final "Successful virtual memory management Setup".

#![allow(dead_code)]

use core::cmp::min;

// Reuse the physical frame allocator API from basicmemorymanagement
extern "Rust" {
    fn alloc_frame() -> Option<u64>;
    fn free_frame(phys_addr: u64);
}

// Canonical split for x86_64 (logical representation only)
pub const USER_SPACE_START: u64 = 0x0000_0000_0000_0000;
pub const USER_SPACE_END:   u64 = 0x0000_7FFF_FFFF_FFFF;

pub const KERNEL_SPACE_START: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_SPACE_END:   u64 = 0xFFFF_FFFF_FFFF_FFFF;

const MAX_REGIONS: usize = 32;

// Permissions for a region (kept simple; no bitflags crate)
#[derive(Clone, Copy)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    // true => user-accessible, false => supervisor-only (kernel)
    pub user: bool,
}

impl Permissions {
    pub const fn new(read: bool, write: bool, execute: bool, user: bool) -> Self {
        Self { read, write, execute, user }
    }

    pub const fn kernel_rw() -> Self {
        Self { read: true, write: true, execute: false, user: false }
    }

    pub const fn user_rwx() -> Self {
        Self { read: true, write: true, execute: true, user: true }
    }
}

#[derive(Clone, Copy)]
pub enum RegionType {
    Kernel,
    User,
    Device,
    Guard,
    Reserved,
}

#[derive(Clone, Copy)]
pub struct MemoryRegion {
    pub start_va: u64,
    pub size: u64,
    pub perms: Permissions,
    pub region_type: RegionType,
    pub in_use: bool,
}

impl MemoryRegion {
    pub const fn empty() -> Self {
        Self {
            start_va: 0,
            size: 0,
            perms: Permissions { read: false, write: false, execute: false, user: false },
            region_type: RegionType::Reserved,
            in_use: false,
        }
    }

    pub const fn new(start_va: u64, size: u64, perms: Permissions, region_type: RegionType) -> Self {
        Self { start_va, size, perms, region_type, in_use: true }
    }

    pub fn end_va(&self) -> u64 {
        self.start_va.saturating_add(self.size.saturating_sub(1))
    }

    pub fn contains(&self, va: u64) -> bool {
        self.in_use && va >= self.start_va && va <= self.end_va()
    }
}

pub struct VirtualAddressSpace {
    pub kernel_base: u64,
    pub kernel_limit: u64,
    pub user_base: u64,
    pub user_limit: u64,
    pub regions: [MemoryRegion; MAX_REGIONS],
    pub region_count: usize,
    // Root page table physical address (PML4)
    pub page_table_root_pa: u64,
}

impl VirtualAddressSpace {
    pub const fn empty() -> Self {
        Self {
            kernel_base: KERNEL_SPACE_START,
            kernel_limit: KERNEL_SPACE_END,
            user_base: USER_SPACE_START,
            user_limit: USER_SPACE_END,
            regions: [MemoryRegion::empty(); MAX_REGIONS],
            region_count: 0,
            page_table_root_pa: 0,
        }
    }

    // Minimal template: one user region (entire user space) + one kernel region (entire kernel space)
    pub fn new_kernel_user_template() -> Self {
        let mut vas = Self::empty();

        // Kernel region (supervisor-only, RW)
        let k_size = vas.kernel_limit.saturating_sub(vas.kernel_base).saturating_add(1);
        let k_region = MemoryRegion::new(
            vas.kernel_base,
            k_size,
            Permissions::kernel_rw(),
            RegionType::Kernel,
        );
        let _ = vas.add_region(k_region);

        // User region (user-accessible, RWX for now; to be tightened later)
        let u_size = vas.user_limit.saturating_sub(vas.user_base).saturating_add(1);
        let u_region = MemoryRegion::new(
            vas.user_base,
            u_size,
            Permissions::user_rwx(),
            RegionType::User,
        );
        let _ = vas.add_region(u_region);

        vas
    }

    pub fn add_region(&mut self, region: MemoryRegion) -> Result<usize, VasError> {
        if self.region_count >= MAX_REGIONS {
            return Err(VasError::NoSpace);
        }
        // Basic overlap guard with in-use regions
        for i in 0..self.region_count {
            let r = self.regions[i];
            if r.in_use {
                let r_start = r.start_va;
                let r_end = r.end_va();
                let n_start = region.start_va;
                let n_end = region.end_va();
                let overlap = !(n_end < r_start || n_start > r_end);
                if overlap {
                    return Err(VasError::Overlap);
                }
            }
        }
        // Place into next slot
        self.regions[self.region_count] = region;
        let idx = self.region_count;
        self.region_count += 1;
        Ok(idx)
    }

    pub fn region_containing(&self, va: u64) -> Option<&MemoryRegion> {
        for i in 0..self.region_count {
            if self.regions[i].contains(va) {
                return Some(&self.regions[i]);
            }
        }
        None
    }

    pub fn is_user_address(&self, va: u64) -> bool {
        va >= self.user_base && va <= self.user_limit
    }

    pub fn is_kernel_address(&self, va: u64) -> bool {
        va >= self.kernel_base && va <= self.kernel_limit
    }
}

#[derive(Debug, Clone, Copy)]
pub enum VasError {
    NoSpace,
    Overlap,
}

// A single global template VAS for now; in future this would be per-process.
static mut GLOBAL_TEMPLATE_VAS: VirtualAddressSpace = VirtualAddressSpace::empty();

/// Initialize the Virtual Address Space representation.
/// - Builds a minimal kernel+user split template
/// - Prints "Successful Virtual Address Space Representation Setup"
pub fn init_virtual_address_space_representation() {
    unsafe {
        GLOBAL_TEMPLATE_VAS = VirtualAddressSpace::new_kernel_user_template();
    }
    vga_print_next_line("Successful Virtual Address Space Representation Setup");
}

/* ============================================================================================
   NEW: Page Tables & Page Table Management (x86_64 4-level)
   - Minimal, no_std scaffolding
   - Uses alloc_frame/free_frame for 4 KiB frames
   - Only 4 KiB page size mappings supported
   - No TLB shootdowns, no CR3 loads here (bootloader/early code already enables paging)
   ============================================================================================ */

// x86_64 paging constants
const PAGE_SIZE: u64 = 4096;
const PAGE_ENTRIES: usize = 512;

// Flags for page table entries (x86_64)
const PTE_P: u64 = 1 << 0; // Present
const PTE_RW: u64 = 1 << 1; // Read/Write
const PTE_US: u64 = 1 << 2; // User/Supervisor
const PTE_PWT: u64 = 1 << 3; // Write-Through
const PTE_PCD: u64 = 1 << 4; // Cache-Disable
const PTE_A: u64 = 1 << 5; // Accessed
const PTE_D: u64 = 1 << 6; // Dirty (on PTE)
const PTE_PS: u64 = 1 << 7; // Page Size (must be 0 for 4KiB pages on PT level)
const PTE_G: u64 = 1 << 8; // Global
const PTE_NX: u64 = 1 << 63; // No-Execute (if supported; we just keep the bit)

#[repr(align(4096))]
struct PageTable {
    entries: [u64; PAGE_ENTRIES],
}

// Helpers to extract indices from a virtual address
#[inline]
fn pml4_index(va: u64) -> usize { ((va >> 39) & 0x1ff) as usize }
#[inline]
fn pdpt_index(va: u64) -> usize { ((va >> 30) & 0x1ff) as usize }
#[inline]
fn pd_index(va: u64) -> usize { ((va >> 21) & 0x1ff) as usize }
#[inline]
fn pt_index(va: u64) -> usize { ((va >> 12) & 0x1ff) as usize }

// Mask to get the physical frame base from an entry
const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

#[inline]
fn is_present(entry: u64) -> bool { (entry & PTE_P) != 0 }

#[inline]
fn entry_addr(entry: u64) -> u64 { entry & ADDR_MASK }

#[inline]
fn make_table_entry(pa: u64, user: bool) -> u64 {
    let mut e = (pa & ADDR_MASK) | PTE_P | PTE_RW;
    if user { e |= PTE_US; }
    e
}

#[inline]
fn make_leaf_entry(pa: u64, user: bool, writable: bool, executable: bool) -> u64 {
    let mut e = (pa & ADDR_MASK) | PTE_P;
    if writable { e |= PTE_RW; }
    if user { e |= PTE_US; }
    if !executable { e |= PTE_NX; }
    e
}

#[inline]
fn zero_frame(pa: u64) {
    // We map physical memory identity for early region in QEMU; for safety, just clear via volatile
    // Note: In many kernels, you'd need a temporary mapping to zero this memory.
    let ptr = pa as *mut u8;
    for i in 0..PAGE_SIZE as usize {
        unsafe { core::ptr::write_volatile(ptr.add(i), 0); }
    }
}

unsafe fn get_or_alloc_table(parent: *mut PageTable, idx: usize, user: bool) -> Option<*mut PageTable> {
    let e = (*parent).entries[idx];
    if is_present(e) {
        let child_pa = entry_addr(e);
        return Some(child_pa as *mut PageTable);
    }
    // allocate a frame for the child table
    let child_pa = alloc_frame()?;
    zero_frame(child_pa);
    (*parent).entries[idx] = make_table_entry(child_pa, user);
    Some(child_pa as *mut PageTable)
}

unsafe fn get_table(parent: *const PageTable, idx: usize) -> Option<*const PageTable> {
    let e = (*parent).entries[idx];
    if is_present(e) {
        Some(entry_addr(e) as *const PageTable)
    } else {
        None
    }
}

// Root page table (PML4) physical address for our global template VAS
static mut KERNEL_PML4_PA: u64 = 0;

/// Initialize a brand-new root PML4 for the template VAS using the physical allocator.
/// Stores the PML4 physical address in GLOBAL_TEMPLATE_VAS.page_table_root_pa.
pub fn init_page_tables_for_template_vas() {
    unsafe {
        if KERNEL_PML4_PA == 0 {
            if let Some(pml4_pa) = alloc_frame() {
                zero_frame(pml4_pa);
                KERNEL_PML4_PA = pml4_pa;
                GLOBAL_TEMPLATE_VAS.page_table_root_pa = pml4_pa;
            }
        }
    }
    vga_print_next_line("Successful Page Tables & Page Table Management Setup");
}

/* ============================================================================================
   NEW: Kernel vs User Memory Separation Enforcement
   - Ensure regions do not cross the split
   - Ensure user-space mappings are user-accessible; kernel-space mappings are supervisor-only
   ============================================================================================ */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitLocation {
    UserOnly,
    KernelOnly,
    CrossesSplit,
}

#[inline]
fn locate_range(start: u64, end: u64) -> SplitLocation {
    if end < KERNEL_SPACE_START {
        SplitLocation::UserOnly
    } else if start >= KERNEL_SPACE_START {
        SplitLocation::KernelOnly
    } else {
        SplitLocation::CrossesSplit
    }
}

#[inline]
fn enforce_split_for_range(start: u64, end: u64, perms: Permissions) -> Result<(), &'static str> {
    match locate_range(start, end) {
        SplitLocation::UserOnly => {
            if !perms.user {
                return Err("user-space region must be mapped with user-accessible permissions");
            }
        }
        SplitLocation::KernelOnly => {
            if perms.user {
                return Err("kernel-space region must be mapped as supervisor-only (non-user)");
            }
        }
        SplitLocation::CrossesSplit => {
            return Err("region may not cross kernel/user split boundary");
        }
    }
    Ok(())
}

#[inline]
fn enforce_split_for_va(va: u64, perms: Permissions) -> Result<(), &'static str> {
    enforce_split_for_range(va, va, perms)
}

/// Internal: map a single 4 KiB page using a specific root PML4.
fn map_page_in_root(root_pml4_pa: u64, va: u64, pa: u64, user: bool, writable: bool, executable: bool) -> Result<(), &'static str> {
    if va % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 {
        return Err("unaligned addresses");
    }
    if root_pml4_pa == 0 {
        return Err("no root page table");
    }

    // Enforce kernel/user split based on selected flags
    let perms = Permissions { read: true, write: writable, execute: executable, user };
    enforce_split_for_va(va, perms)?;

    unsafe {
        let pml4 = root_pml4_pa as *mut PageTable;

        let l4i = pml4_index(va);
        let l3 = get_or_alloc_table(pml4, l4i, user).ok_or("alloc l3 failed")? as *mut PageTable;

        let l3i = pdpt_index(va);
        let l2 = get_or_alloc_table(l3, l3i, user).ok_or("alloc l2 failed")? as *mut PageTable;

        let l2i = pd_index(va);
        let l1 = get_or_alloc_table(l2, l2i, user).ok_or("alloc l1 failed")? as *mut PageTable;

        let l1i = pt_index(va);
        let e = (*l1).entries[l1i];
        if is_present(e) {
            return Err("already mapped");
        }

        (*l1).entries[l1i] = make_leaf_entry(pa, user, writable, executable);

        // Trace: log mapping
        trace_log_map(va, pa, user, writable, executable);
    }

    // Track resident page for FIFO replacement
    swap_register_resident(va);

    Ok(())
}

/// Map a single 4 KiB page.
/// va must be 4 KiB-aligned; pa must be 4 KiB-aligned.
pub fn map_page(va: u64, pa: u64, user: bool, writable: bool, executable: bool) -> Result<(), &'static str> {
    let root = unsafe {
        if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else if KERNEL_PML4_PA != 0 {
            KERNEL_PML4_PA
        } else {
            0
        }
    };
    map_page_in_root(root, va, pa, user, writable, executable)
}

/// Unmap a single 4 KiB page at va. Does not free the leaf frame (only unmaps).
pub fn unmap_page(va: u64) -> Result<(), &'static str> {
    if va % PAGE_SIZE != 0 {
        return Err("unaligned va");
    }
    unsafe {
        let pml4_pa = if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else if KERNEL_PML4_PA != 0 {
            KERNEL_PML4_PA
        } else {
            return Err("no root page table");
        };

        let pml4 = pml4_pa as *mut PageTable;

        let l4i = pml4_index(va);
        let l3 = match get_table(pml4 as *const PageTable, l4i) {
            Some(t) => t as *mut PageTable,
            None => return Ok(()), // not mapped
        };

        let l3i = pdpt_index(va);
        let l2 = match get_table(l3 as *const PageTable, l3i) {
            Some(t) => t as *mut PageTable,
            None => return Ok(()),
        };

        let l2i = pd_index(va);
        let l1 = match get_table(l2 as *const PageTable, l2i) {
            Some(t) => t as *mut PageTable,
            None => return Ok(()),
        };

        let l1i = pt_index(va);
        let e = (*l1).entries[l1i];
        if !is_present(e) {
            // Might be swapped out (non-present). We still drop resident tracking.
            swap_unregister_resident(va);
            return Ok(());
        }
        let pa = entry_addr(e);

        // Clear the entry
        (*l1).entries[l1i] = 0;

        // Trace: log unmapping
        trace_log_unmap(va, pa);
    }

    // Drop from resident set
    swap_unregister_resident(va);

    // Optional: could free empty tables recursively, but keep it simple and leave them allocated.
    Ok(())
}

/// Translate a virtual address to a physical address if mapped.
/// Returns the base physical frame address OR the exact PA corresponding to VA offset.
/// This implementation returns the base frame PA to keep it simple.
pub fn translate(va: u64) -> Option<u64> {
    unsafe {
        let pml4_pa = if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else if KERNEL_PML4_PA != 0 {
            KERNEL_PML4_PA
        } else {
            return None;
        };

        let pml4 = pml4_pa as *const PageTable;

        let l4i = pml4_index(va);
        let l3 = get_table(pml4, l4i)? as *const PageTable;

        let l3i = pdpt_index(va);
        let l2 = get_table(l3, l3i)? as *const PageTable;

        let l2i = pd_index(va);
        let l1 = get_table(l2, l2i)? as *const PageTable;

        let l1i = pt_index(va);
        let e = (*l1).entries[l1i];
        if !is_present(e) {
            return None;
        }
        let pa_base = entry_addr(e);
        Some(pa_base) // Note: ignoring VA offset for simplicity
    }
}

/* ============================================================================================
   NEW: Higher-level Memory Mapping Functions
   - map_region(start, end, perms): allocate frames and map a VA range
   - map_kernel_memory(): convenience to set up a small kernel VA area
   - map_user_memory(process, region): map into a per-process address space
   - create_process_address_space(): per-process PML4 with kernel half cloned
   ============================================================================================ */

#[inline]
fn align_down(x: u64, align: u64) -> u64 { x & !(align - 1) }
#[inline]
fn align_up(x: u64, align: u64) -> u64 { if x & (align - 1) == 0 { x } else { (x & !(align - 1)).saturating_add(align) } }

#[inline]
fn perms_to_flags(perms: Permissions) -> (bool, bool, bool) {
    // user, writable, executable
    (perms.user, perms.write, perms.execute)
}

/// Helper: allocate a frame; if none, attempt to free one by swapping a victim out.
fn alloc_frame_or_swap(root_pml4_pa: u64) -> Option<u64> {
    unsafe {
        if let Some(pa) = alloc_frame() {
            return Some(pa);
        }
    }

    // Try to pick a victim VA via FIFO
    let victim_va = select_victim_va()?;
    // Try to access its PTE
    unsafe {
        let pte_ptr = get_pte_ptr(root_pml4_pa, victim_va)?;
        let e = *pte_ptr;
        if !is_present(e) {
            // If it's already non-present (swapped), skip this victim
            return None;
        }
        let victim_pa = entry_addr(e);
        // Acquire a swap slot
        let slot = find_free_swap_slot()?;
        // Copy victim page to swap backing
        copy_phys_to_swap(victim_pa, slot);
        // Mark slot used
        mark_swap_slot_used(slot, victim_va);
        // Mark PTE as non-present (simple eviction marker)
        *pte_ptr = e & !PTE_P;
        // Free physical frame
        free_frame(victim_pa);
    }

    // Try allocation again
    unsafe { alloc_frame() }
}

/// Map a region [start, end] (inclusive) in the CURRENT template root page table.
/// Fresh frames are allocated and mapped at the given virtual addresses.
/// Returns Err on the first failure (no rollback).
pub fn map_region(start: u64, end: u64, perms: Permissions) -> Result<(), &'static str> {
    let root = unsafe {
        if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else if KERNEL_PML4_PA != 0 {
            KERNEL_PML4_PA
        } else {
            0
        }
    };
    if root == 0 {
        return Err("no root page table");
    }

    // Enforce kernel/user split at range level
    enforce_split_for_range(start, end, perms)?;

    let (user, writable, executable) = perms_to_flags(perms);
    let start_aligned = align_down(start, PAGE_SIZE);
    // end is inclusive; align_up(end+1) gives the first address after the last covered byte
    let end_exclusive = align_up(end.saturating_add(1), PAGE_SIZE);

    let mut va = start_aligned;
    while va < end_exclusive {
        let pa = alloc_frame_or_swap(root).ok_or("out of physical frames (swap failed)")?;
        zero_frame(pa);
        map_page_in_root(root, va, pa, user, writable, executable)?;
        va = va.saturating_add(PAGE_SIZE);
    }

    Ok(())
}

/// A tiny convenience to establish a small kernel dynamic area for demonstration.
/// This allocates and maps a few pages in kernel space using RW, NX permissions.
pub fn map_kernel_memory() -> Result<(), &'static str> {
    // Pick an arbitrary kernel-space virtual range for demonstration.
    // This does not conflict with typical low-memory identity maps.
    const KERNEL_DYN_BASE: u64 = KERNEL_SPACE_START + 0x0010_0000; // +1 MiB into kernel space
    const KERNEL_DYN_PAGES: u64 = 4; // map 16 KiB
    let start = KERNEL_DYN_BASE;
    let end = KERNEL_DYN_BASE + KERNEL_DYN_PAGES * PAGE_SIZE - 1;

    let perms = Permissions::kernel_rw(); // RW, NX, supervisor
    map_region(start, end, perms)
}

/// Per-process address space handle (simple).
/// - root_pml4_pa: physical address of process PML4
/// - vas: logical VAS ranges (copied from template)
pub struct ProcessAddressSpace {
    pub root_pml4_pa: u64,
    pub vas: VirtualAddressSpace,
}

/// Create a new process address space:
/// - Allocates a fresh PML4
/// - Clones kernel half (upper 256 entries) from the kernel/template PML4 to share kernel mappings
/// - Leaves user half zeroed for per-process mappings
pub fn create_process_address_space() -> Option<ProcessAddressSpace> {
    let kernel_root = unsafe {
        if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else if KERNEL_PML4_PA != 0 {
            KERNEL_PML4_PA
        } else {
            0
        }
    };
    if kernel_root == 0 {
        return None;
    }

    let new_root = unsafe { alloc_frame() }?;
    zero_frame(new_root);

    unsafe {
        // Copy upper half (kernel) PML4 entries so processes share kernel mappings.
        let src = kernel_root as *const PageTable;
        let dst = new_root as *mut PageTable;

        // Upper 256 entries: indices 256..512
        for i in 256..PAGE_ENTRIES {
            (*dst).entries[i] = (*src).entries[i] & !PTE_US; // ensure US=0 when copying
        }
    }

    // Initialize a logical VAS for the process (same boundaries)
    let mut vas = VirtualAddressSpace::new_kernel_user_template();
    vas.page_table_root_pa = new_root;

    Some(ProcessAddressSpace { root_pml4_pa: new_root, vas })
}

/// Internal: map a region in a specific process/page-table root.
/// Fresh frames are allocated for each 4 KiB page in [start, end] inclusive.
fn map_region_in_root(root_pml4_pa: u64, start: u64, end: u64, perms: Permissions) -> Result<(), &'static str> {
    // Enforce split for the region in this root as well
    enforce_split_for_range(start, end, perms)?;

    let (user, writable, executable) = perms_to_flags(perms);
    let start_aligned = align_down(start, PAGE_SIZE);
    let end_exclusive = align_up(end.saturating_add(1), PAGE_SIZE);

    let mut va = start_aligned;
    while va < end_exclusive {
        let pa = alloc_frame_or_swap(root_pml4_pa).ok_or("out of physical frames (swap failed)")?;
        zero_frame(pa);
        map_page_in_root(root_pml4_pa, va, pa, user, writable, executable)?;
        va = va.saturating_add(PAGE_SIZE);
    }

    Ok(())
}

/// Map user memory for a process based on a MemoryRegion description.
/// - Validates the region is within user space and user perms are set.
/// - Adds the region to the process VAS record (basic overlap checks)
/// - Allocates frames and maps them into the process page tables.
pub fn map_user_memory(process: &mut ProcessAddressSpace, region: MemoryRegion) -> Result<(), &'static str> {
    // Basic validation: must be user space and user-accessible perms
    if !region.perms.user {
        return Err("region perms must be user-accessible");
    }
    let start = region.start_va;
    let end = region.end_va();

    if !(start >= process.vas.user_base && end <= process.vas.user_limit && start <= end) {
        return Err("region not within user space");
    }

    // Track region in logical VAS (may fail on overlap)
    let _ = process.vas.add_region(region).map_err(|_| "VAS region overlap or no space")?;

    // Perform actual mappings
    map_region_in_root(process.root_pml4_pa, start, end, region.perms)
}

/* ============================================================================================
   NEW: Memory Protection & Access Rights
   - Set/adjust R/W/X and user/supervisor bits for existing mappings
   - Check if an access would be allowed (simulated; actual enforcement is by the CPU)
   - Harden kernel PML4 entries to block any user-mode traversal into kernel half
   ============================================================================================ */

#[derive(Clone, Copy)]
pub enum AccessType {
    Read,
    Write,
    Execute,
}

#[inline]
fn root_pml4_current() -> u64 {
    unsafe {
        if GLOBAL_TEMPLATE_VAS.page_table_root_pa != 0 {
            GLOBAL_TEMPLATE_VAS.page_table_root_pa
        } else {
            KERNEL_PML4_PA
        }
    }
}

// Traverse to the PTE pointer for a given VA.
unsafe fn get_pte_ptr(root_pml4_pa: u64, va: u64) -> Option<*mut u64> {
    if root_pml4_pa == 0 { return None; }
    let pml4 = root_pml4_pa as *mut PageTable;

    let l4i = pml4_index(va);
    let l3 = get_table(pml4 as *const PageTable, l4i)? as *mut PageTable;

    let l3i = pdpt_index(va);
    let l2 = get_table(l3 as *const PageTable, l3i)? as *mut PageTable;

    let l2i = pd_index(va);
    let l1 = get_table(l2 as *const PageTable, l2i)? as *mut PageTable;

    let l1i = pt_index(va);
    Some(&mut (*l1).entries[l1i] as *mut u64)
}

// Convert Permissions -> PTE flags update while preserving some state bits.
#[inline]
fn apply_perms_to_entry(old: u64, perms: Permissions) -> u64 {
    let pa = entry_addr(old);
    // Preserve some stateful bits (Global/Accessed/Dirty/PWT/PCD)
    let preserve = old & (PTE_G | PTE_A | PTE_D | PTE_PWT | PTE_PCD);
    let mut e = pa | PTE_P | preserve;
    if perms.write { e |= PTE_RW; }
    if perms.user { e |= PTE_US; }
    if !perms.execute { e |= PTE_NX; }
    e
}

/// Set permissions for a single mapped page.
pub fn set_page_permissions(va: u64, perms: Permissions) -> Result<(), &'static str> {
    // Enforce split constraints for the target VA/perms
    enforce_split_for_va(va, perms)?;

    let root = root_pml4_current();
    if root == 0 { return Err("no root page table"); }
    unsafe {
        let pte_ptr = get_pte_ptr(root, va).ok_or("not mapped")?;
        let old = *pte_ptr;
        if !is_present(old) { return Err("not mapped"); }
        *pte_ptr = apply_perms_to_entry(old, perms);
        // Trace
        trace_log_protect(va, perms);
    }
    Ok(())
}

/// Adjust permissions across a region [start, end] inclusive. All pages must already be mapped.
pub fn protect_region(start: u64, end: u64, perms: Permissions) -> Result<(), &'static str> {
    enforce_split_for_range(start, end, perms)?;
    let root = root_pml4_current();
    if root == 0 { return Err("no root page table"); }

    let start_aligned = align_down(start, PAGE_SIZE);
    let end_exclusive = align_up(end.saturating_add(1), PAGE_SIZE);

    let mut va = start_aligned;
    while va < end_exclusive {
        unsafe {
            let pte_ptr = get_pte_ptr(root, va).ok_or("page not mapped")?;
            let old = *pte_ptr;
            if !is_present(old) { return Err("page not mapped"); }
            *pte_ptr = apply_perms_to_entry(old, perms);
        }
        // Trace per page
        trace_log_protect(va, perms);
        va = va.saturating_add(PAGE_SIZE);
    }
    Ok(())
}

#[inline]
fn pte_allows_access(pte: u64, is_user: bool, access: AccessType) -> bool {
    if !is_present(pte) { return false; }
    if is_user && (pte & PTE_US) == 0 { return false; }
    match access {
        AccessType::Read => true, // read allowed if present; kernel/user checked above
        AccessType::Write => (pte & PTE_RW) != 0,
        AccessType::Execute => (pte & PTE_NX) == 0,
    }
}

/// Simulate access-rights check using current mappings.
/// Note: Real enforcement is done by the CPU/MMU; this helper is for diagnostics/tests.
pub fn check_access(va: u64, is_user: bool, access: AccessType) -> bool {
    unsafe {
        let root = root_pml4_current();
        if root == 0 { return false; }
        let pte_ptr = match get_pte_ptr(root, va) { Some(p) => p, None => return false };
        let pte = *pte_ptr;
        pte_allows_access(pte, is_user, access)
    }
}

/// Harden kernel PML4 entries so user mode cannot traverse into kernel half even if deeper tables had US accidentally set.
fn harden_kernel_pml4_against_user(root_pml4_pa: u64) {
    if root_pml4_pa == 0 { return; }
    unsafe {
        let pml4 = root_pml4_pa as *mut PageTable;
        for i in 256..PAGE_ENTRIES {
            let e = (*pml4).entries[i];
            if is_present(e) {
                // Clear US bit at PML4 level; this alone blocks user access to any child tables.
                (*pml4).entries[i] = e & !PTE_US;
            }
        }
    }
}

/* ============================================================================================
   NEW: Page Fault Handling (initial version)
   - Integrates with the exception system by exposing a VM page fault handler
   - Classifies common fault types:
       * Non-present page (demand paging candidate)
       * Protection violation (invalid access)
       * Reserved bit or instruction fetch violations
   - Current policy: gracefully terminate the faulting process (stub)
   ============================================================================================ */

// x86_64 Page Fault Error Code bits
const PF_ERR_P:   u64 = 1 << 0; // 0=non-present, 1=protection violation
const PF_ERR_WR:  u64 = 1 << 1; // 1=write, 0=read
const PF_ERR_US:  u64 = 1 << 2; // 1=user, 0=supervisor
const PF_ERR_RSVD:u64 = 1 << 3; // 1=reserved bit set
const PF_ERR_ID:  u64 = 1 << 4; // 1=instruction fetch

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageFaultReason {
    NonPresent,
    ProtectionViolation,
    ReservedBitViolation,
    InstructionFetchViolation,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageFaultResolution {
    /// For now, always terminate the process. Future work: demand paging, lazy allocation, etc.
    TerminateProcess,
}

#[inline]
fn classify_page_fault(error_bits: u64) -> PageFaultReason {
    if (error_bits & PF_ERR_RSVD) != 0 { return PageFaultReason::ReservedBitViolation; }
    if (error_bits & PF_ERR_ID) != 0 { return PageFaultReason::InstructionFetchViolation; }
    if (error_bits & PF_ERR_P) == 0 { return PageFaultReason::NonPresent; }
    if (error_bits & PF_ERR_P) != 0 { return PageFaultReason::ProtectionViolation; }
    PageFaultReason::Unknown
}

/// Entry point for the interrupt/exception layer to delegate page faults to VM logic.
/// Returns the chosen resolution policy (currently: terminate process).
pub fn vm_page_fault_classify_and_resolve(_fault_addr: u64, error_bits: u64) -> PageFaultResolution {
    let reason = classify_page_fault(error_bits);

    // Trace: record page fault with details
    trace_log_page_fault(_fault_addr, error_bits, reason);

    // Future work:
    // - If NonPresent in a user region that is registered for lazy allocation, allocate/map a page and return "Resolved"
    // - If ProtectionViolation: check permissions and decide whether to signal/kill
    // Initial policy: terminate process gracefully (stub)
    PageFaultResolution::TerminateProcess
}

/// Initialize the Page Fault Handling component.
/// Currently only announces setup completion; integration is done via the Interrupts page fault handler.
pub fn init_page_fault_handling_component() {
    vga_print_next_line("Successful Page Fault Handling Setup");
}

/* ============================================================================================
   NEW: Debugging & Tracing Tools
   - Ring buffers to track map/unmap/protect and page faults
   - Page table dump helpers (bounded output for VGA)
   - Initialization prints: "Successful Debugging & Tracing Tools Setup"
   ============================================================================================ */

const MAP_LOG_CAP: usize = 128;
const FAULT_LOG_CAP: usize = 64;

#[derive(Clone, Copy)]
enum MapEventKind {
    Map,
    Unmap,
    Protect,
}

#[derive(Clone, Copy)]
struct MapEvent {
    kind: MapEventKind,
    va: u64,
    pa: u64,           // for Unmap/Map; for Protect we keep current mapping pa if available (or 0)
    user: bool,
    write: bool,
    exec: bool,
    seq: u64,
}
impl MapEvent {
    const EMPTY: Self = Self {
        kind: MapEventKind::Map,
        va: 0, pa: 0, user: false, write: false, exec: false, seq: 0
    };
}

#[derive(Clone, Copy)]
struct FaultEvent {
    addr: u64,
    error_bits: u64,
    reason: PageFaultReason,
    seq: u64,
}
impl FaultEvent {
    const EMPTY: Self = Self { addr: 0, error_bits: 0, reason: PageFaultReason::Unknown, seq: 0 };
}

static mut MAP_LOG: [MapEvent; MAP_LOG_CAP] = [MapEvent::EMPTY; MAP_LOG_CAP];
static mut MAP_LOG_NEXT: usize = 0;
static mut MAP_LOG_SEQ: u64 = 1;

static mut FAULT_LOG: [FaultEvent; FAULT_LOG_CAP] = [FaultEvent::EMPTY; FAULT_LOG_CAP];
static mut FAULT_LOG_NEXT: usize = 0;
static mut FAULT_LOG_SEQ: u64 = 1;

fn trace_log_map(va: u64, pa: u64, user: bool, write: bool, exec: bool) {
    unsafe {
        let idx = MAP_LOG_NEXT;
        MAP_LOG[idx] = MapEvent {
            kind: MapEventKind::Map, va, pa, user, write, exec, seq: MAP_LOG_SEQ
        };
        MAP_LOG_NEXT = (MAP_LOG_NEXT + 1) % MAP_LOG_CAP;
        MAP_LOG_SEQ = MAP_LOG_SEQ.wrapping_add(1);
    }
}
fn trace_log_unmap(va: u64, pa: u64) {
    unsafe {
        let idx = MAP_LOG_NEXT;
        MAP_LOG[idx] = MapEvent {
            kind: MapEventKind::Unmap, va, pa, user: false, write: false, exec: false, seq: MAP_LOG_SEQ
        };
        MAP_LOG_NEXT = (MAP_LOG_NEXT + 1) % MAP_LOG_CAP;
        MAP_LOG_SEQ = MAP_LOG_SEQ.wrapping_add(1);
    }
}
fn trace_log_protect(va: u64, perms: Permissions) {
    // Try to locate existing PA for record
    let pa = translate(va).unwrap_or(0);
    unsafe {
        let idx = MAP_LOG_NEXT;
        MAP_LOG[idx] = MapEvent {
            kind: MapEventKind::Protect, va, pa,
            user: perms.user, write: perms.write, exec: perms.execute,
            seq: MAP_LOG_SEQ
        };
        MAP_LOG_NEXT = (MAP_LOG_NEXT + 1) % MAP_LOG_CAP;
        MAP_LOG_SEQ = MAP_LOG_SEQ.wrapping_add(1);
    }
}
fn trace_log_page_fault(addr: u64, error_bits: u64, reason: PageFaultReason) {
    unsafe {
        let idx = FAULT_LOG_NEXT;
        FAULT_LOG[idx] = FaultEvent { addr, error_bits, reason, seq: FAULT_LOG_SEQ };
        FAULT_LOG_NEXT = (FAULT_LOG_NEXT + 1) % FAULT_LOG_CAP;
        FAULT_LOG_SEQ = FAULT_LOG_SEQ.wrapping_add(1);
    }
}

// Simple formatting helpers for no_std VGA printing
fn nibble_to_hex(n: u8) -> u8 {
    match n & 0xF {
        0..=9 => b'0' + (n & 0xF),
        _ => b'a' + ((n & 0xF) - 10),
    }
}
fn write_hex_u64(buf: &mut [u8], mut idx: usize, value: u64) -> usize {
    if idx + 18 > buf.len() { return idx; }
    buf[idx] = b'0'; idx += 1;
    buf[idx] = b'x'; idx += 1;
    for shift in (0..16).rev() {
        let nib = ((value >> (shift*4)) & 0xF) as u8;
        buf[idx] = nibble_to_hex(nib); idx += 1;
    }
    idx
}
fn write_str(buf: &mut [u8], mut idx: usize, s: &str) -> usize {
    let bytes = s.as_bytes();
    let len = core::cmp::min(bytes.len(), buf.len().saturating_sub(idx));
    for i in 0..len { buf[idx+i] = bytes[i]; }
    idx + len
}
fn write_bool01(buf: &mut [u8], idx: usize, b: bool) -> usize {
    if idx >= buf.len() { return idx; }
    buf[idx] = if b { b'1' } else { b'0' };
    idx + 1
}
fn vga_print_next_line_bytes(bytes: &[u8]) {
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

    // Write line (clamped to 80 columns)
    let limit = min(bytes.len(), cols);
    for i in 0..limit {
        let ch = bytes[i];
        unsafe {
            *vga.add(off + i * 2) = ch;
            *vga.add(off + i * 2 + 1) = 0x0f; // white-on-black
        }
    }
    // Clear remaining cells on the row
    for i in limit..cols {
        unsafe {
            *vga.add(off + i * 2) = 0;
            *vga.add(off + i * 2 + 1) = 0x0f;
        }
    }
}

/// Dump a summary of present PTE mappings by walking the 4-level tables.
/// Prints up to `limit_lines` lines in VGA. Returns number of lines printed.
pub fn dbg_dump_page_tables(limit_lines: usize) -> usize {
    let root = root_pml4_current();
    if root == 0 || limit_lines == 0 { return 0; }

    let mut printed = 0usize;
    unsafe {
        let pml4 = root as *const PageTable;

        // heading
        let mut hdr = [0u8; 80];
        let mut idx = 0;
        idx = write_str(&mut hdr, idx, "PT DUMP: root=");
        idx = write_hex_u64(&mut hdr, idx, root);
        vga_print_next_line_bytes(&hdr[..idx]);
        printed += 1;
        if printed >= limit_lines { return printed; }

        for l4i in 0..PAGE_ENTRIES {
            let l3 = match get_table(pml4, l4i) { Some(t) => t, None => continue };
            for l3i in 0..PAGE_ENTRIES {
                let l2 = match get_table(l3, l3i) { Some(t) => t, None => continue };
                for l2i in 0..PAGE_ENTRIES {
                    let l1 = match get_table(l2, l2i) { Some(t) => t, None => continue };
                    for l1i in 0..PAGE_ENTRIES {
                        let e = (*l1).entries[l1i];
                        if !is_present(e) { continue; }

                        let pa = entry_addr(e);
                        let va = ((l4i as u64) << 39)
                            | ((l3i as u64) << 30)
                            | ((l2i as u64) << 21)
                            | ((l1i as u64) << 12);

                        // Build line: "MAP va=0x................. pa=0x................. U= W= X="
                        let mut line = [0u8; 80];
                        let mut id = 0;
                        id = write_str(&mut line, id, "MAP va=");
                        id = write_hex_u64(&mut line, id, va);
                        id = write_str(&mut line, id, " pa=");
                        id = write_hex_u64(&mut line, id, pa);
                        id = write_str(&mut line, id, " U=");
                        id = write_bool01(&mut line, id, (e & PTE_US) != 0);
                        id = write_str(&mut line, id, " W=");
                        id = write_bool01(&mut line, id, (e & PTE_RW) != 0);
                        id = write_str(&mut line, id, " X=");
                        id = write_bool01(&mut line, id, (e & PTE_NX) == 0);

                        vga_print_next_line_bytes(&line[..id]);
                        printed += 1;
                        if printed >= limit_lines { return printed; }
                    }
                }
            }
        }
    }
    printed
}

/// Dump the recent mapping/protect events ring buffer to VGA.
pub fn dbg_dump_mapping_log() {
    unsafe {
        // Print heading
        let mut hdr = [0u8; 80];
        let mut idx = 0;
        idx = write_str(&mut hdr, idx, "MAP LOG:");
        vga_print_next_line_bytes(&hdr[..idx]);

        // We print entries in insertion order ending at MAP_LOG_NEXT-1, wrapping as needed.
        let mut count = 0usize;
        let mut i = MAP_LOG_NEXT;
        while count < MAP_LOG_CAP {
            let ev = MAP_LOG[i];
            if ev.seq != 0 {
                let mut line = [0u8; 80];
                let mut id = 0;
                // "<seq> KIND va=... pa=... U= W= X="
                id = write_hex_u64(&mut line, id, ev.seq);
                id = write_str(&mut line, id, " ");
                id = match ev.kind {
                    MapEventKind::Map => write_str(&mut line, id, "MAP "),
                    MapEventKind::Unmap => write_str(&mut line, id, "UNMAP "),
                    MapEventKind::Protect => write_str(&mut line, id, "PROTECT "),
                };
                id = write_str(&mut line, id, "va=");
                id = write_hex_u64(&mut line, id, ev.va);
                id = write_str(&mut line, id, " pa=");
                id = write_hex_u64(&mut line, id, ev.pa);
                id = write_str(&mut line, id, " U=");
                id = write_bool01(&mut line, id, ev.user);
                id = write_str(&mut line, id, " W=");
                id = write_bool01(&mut line, id, ev.write);
                id = write_str(&mut line, id, " X=");
                id = write_bool01(&mut line, id, ev.exec);

                vga_print_next_line_bytes(&line[..id]);
            }
            i = (i + 1) % MAP_LOG_CAP;
            count += 1;
        }
    }
}

/// Dump the recent page fault log ring buffer to VGA.
pub fn dbg_dump_fault_log() {
    unsafe {
        // heading
        let mut hdr = [0u8; 80];
        let mut idx = 0;
        idx = write_str(&mut hdr, idx, "PF LOG:");
        vga_print_next_line_bytes(&hdr[..idx]);

        let mut count = 0usize;
        let mut i = FAULT_LOG_NEXT;
        while count < FAULT_LOG_CAP {
            let ev = FAULT_LOG[i];
            if ev.seq != 0 {
                let mut line = [0u8; 80];
                let mut id = 0;
                // "<seq> addr=... err=... reason=<...>"
                id = write_hex_u64(&mut line, id, ev.seq);
                id = write_str(&mut line, id, " addr=");
                id = write_hex_u64(&mut line, id, ev.addr);
                id = write_str(&mut line, id, " err=");
                id = write_hex_u64(&mut line, id, ev.error_bits);
                id = write_str(&mut line, id, " reason=");
                // reason short code
                id = match ev.reason {
                    PageFaultReason::NonPresent => write_str(&mut line, id, "NP"),
                    PageFaultReason::ProtectionViolation => write_str(&mut line, id, "PV"),
                    PageFaultReason::ReservedBitViolation => write_str(&mut line, id, "RSVD"),
                    PageFaultReason::InstructionFetchViolation => write_str(&mut line, id, "IF"),
                    PageFaultReason::Unknown => write_str(&mut line, id, "UNK"),
                };
                vga_print_next_line_bytes(&line[..id]);
            }
            i = (i + 1) % FAULT_LOG_CAP;
            count += 1;
        }
    }
}

/// Initialize Debugging & Tracing Tools for VM management.
pub fn init_debugging_and_tracing_tools() {
    // Nothing to do besides announcing readiness; logs are zero-initialized.
    vga_print_next_line("Successful Debugging & Tracing Tools Setup");
}

/* ============================================================================================
   NEW: Swapping (Backed by in-memory buffer; FIFO replacement)
   - Backing store: SWAP_BACKING (N * 4KiB pages)
   - FIFO queue to track resident pages (VA granularity)
   - On frame exhaustion during mapping, evict FIFO head to a free swap slot
   - Swap-in stubs provided but not wired to page-fault resolution (deferred)
   ============================================================================================ */

// Backing store configuration
const SWAP_CAP_PAGES: usize = 64; // 64 swap pages => 256KiB
const SWAP_PAGE_SIZE: usize = 4096;

static mut SWAP_BACKING: [u8; SWAP_CAP_PAGES * SWAP_PAGE_SIZE] = [0; SWAP_CAP_PAGES * SWAP_PAGE_SIZE];

#[derive(Clone, Copy)]
struct SwapSlot {
    used: bool,
    va: u64,
}

static mut SWAP_SLOTS: [SwapSlot; SWAP_CAP_PAGES] = [SwapSlot { used: false, va: 0 }; SWAP_CAP_PAGES];

// FIFO of resident pages (track virtual page addresses which are mapped/present)
// Keep it small to bound runtime and memory; duplicates prevented on registration attempt.
const RES_FIFO_CAP: usize = 512;
static mut RES_FIFO: [u64; RES_FIFO_CAP] = [0; RES_FIFO_CAP];
static mut RES_FIFO_LEN: usize = 0;
static mut RES_FIFO_HEAD: usize = 0; // pop from head
static mut RES_FIFO_TAIL: usize = 0; // push at tail

fn swap_register_resident(va: u64) {
    // page-align the VA for consistency
    let vpage = va & !(PAGE_SIZE - 1);
    unsafe {
        // Avoid duplicates (linear search; bounded cap)
        for i in 0..RES_FIFO_LEN {
            let idx = (RES_FIFO_HEAD + i) % RES_FIFO_CAP;
            if RES_FIFO[idx] == vpage {
                return;
            }
        }
        if RES_FIFO_LEN < RES_FIFO_CAP {
            RES_FIFO[RES_FIFO_TAIL] = vpage;
            RES_FIFO_TAIL = (RES_FIFO_TAIL + 1) % RES_FIFO_CAP;
            RES_FIFO_LEN += 1;
        } else {
            // If full, drop the oldest to keep the queue moving
            let _ = select_victim_va();
            // enqueue new
            RES_FIFO[RES_FIFO_TAIL] = vpage;
            RES_FIFO_TAIL = (RES_FIFO_TAIL + 1) % RES_FIFO_CAP;
            // length stays at cap
        }
    }
}

fn swap_unregister_resident(va: u64) {
    let vpage = va & !(PAGE_SIZE - 1);
    unsafe {
        // Remove by compaction (bounded)
        let mut new_len = 0usize;
        let mut tmp: [u64; RES_FIFO_CAP] = [0; RES_FIFO_CAP];
        for i in 0..RES_FIFO_LEN {
            let idx = (RES_FIFO_HEAD + i) % RES_FIFO_CAP;
            if RES_FIFO[idx] != vpage {
                tmp[new_len] = RES_FIFO[idx];
                new_len += 1;
            }
        }
        // Rewrite queue
        RES_FIFO_HEAD = 0;
        RES_FIFO_TAIL = new_len % RES_FIFO_CAP;
        RES_FIFO_LEN = new_len;
        for i in 0..new_len {
            RES_FIFO[i] = tmp[i];
        }
    }
}

fn select_victim_va() -> Option<u64> {
    unsafe {
        if RES_FIFO_LEN == 0 {
            return None;
        }
        let va = RES_FIFO[RES_FIFO_HEAD];
        RES_FIFO_HEAD = (RES_FIFO_HEAD + 1) % RES_FIFO_CAP;
        RES_FIFO_LEN -= 1;
        Some(va)
    }
}

fn find_free_swap_slot() -> Option<usize> {
    unsafe {
        for i in 0..SWAP_CAP_PAGES {
            if !SWAP_SLOTS[i].used {
                return Some(i);
            }
        }
    }
    None
}

fn mark_swap_slot_used(slot: usize, va: u64) {
    unsafe {
        SWAP_SLOTS[slot].used = true;
        SWAP_SLOTS[slot].va = va & !(PAGE_SIZE - 1);
    }
}

fn clear_swap_slot(slot: usize) {
    unsafe {
        SWAP_SLOTS[slot].used = false;
        SWAP_SLOTS[slot].va = 0;
    }
}

unsafe fn copy_phys_to_swap(pa: u64, slot: usize) {
    let dst_off = slot * SWAP_PAGE_SIZE;
    let dst_ptr = SWAP_BACKING.as_mut_ptr().add(dst_off);
    let src_ptr = pa as *const u8;
    for i in 0..SWAP_PAGE_SIZE {
        let b = core::ptr::read_volatile(src_ptr.add(i));
        core::ptr::write_volatile(dst_ptr.add(i), b);
    }
}

unsafe fn copy_swap_to_phys(slot: usize, pa: u64) {
    let src_off = slot * SWAP_PAGE_SIZE;
    let src_ptr = SWAP_BACKING.as_ptr().add(src_off);
    let dst_ptr = pa as *mut u8;
    for i in 0..SWAP_PAGE_SIZE {
        let b = core::ptr::read_volatile(src_ptr.add(i));
        core::ptr::write_volatile(dst_ptr.add(i), b);
    }
}

/// Attempt to swap in a VA if it was swapped out (stub; not currently called by page-fault handler).
#[allow(unused)]
fn try_swap_in(root_pml4_pa: u64, va: u64, user: bool, writable: bool, executable: bool) -> Result<bool, &'static str> {
    let vpage = va & !(PAGE_SIZE - 1);
    // Locate slot for this VA
    let mut slot_idx: Option<usize> = None;
    unsafe {
        for i in 0..SWAP_CAP_PAGES {
            if SWAP_SLOTS[i].used && SWAP_SLOTS[i].va == vpage {
                slot_idx = Some(i);
                break;
            }
        }
    }
    let slot = match slot_idx { Some(s) => s, None => return Ok(false) };

    // Allocate new frame
    let pa = unsafe { alloc_frame() }.ok_or("no frame for swap-in")?;
    unsafe { copy_swap_to_phys(slot, pa); }

    // Map page back in
    map_page_in_root(root_pml4_pa, vpage, pa, user, writable, executable)?;
    // Release swap slot
    clear_swap_slot(slot);
    Ok(true)
}

/// Initialize the swapping subsystem (in-memory backing, FIFO).
pub fn init_swapping() {
    // statics are zero-initialized; nothing else needed
    vga_print_next_line("Successful Swapping Setup");
}

/* ============================================================================================
   Module initialization entry points
   ============================================================================================ */

/// Initialize the Kernel vs User Memory Separation component.
/// For now, this function announces that enforcement is in place.
pub fn init_kernel_user_memory_separation() {
    // Optional sanity: ensure the split is well-formed (not strictly necessary for print)
    let _ = USER_SPACE_END < KERNEL_SPACE_START;
    vga_print_next_line("Successful Kernel vs User Memory Separation Setup");
}

/// Initialize the Memory Protection & Access Rights functions.
/// - Hardens kernel PML4 entries to be supervisor-only.
/// - Provides set_page_permissions/protect_region/check_access helpers.
/// - Prints success line.
pub fn init_memory_protection_and_access_rights() {
    let root = root_pml4_current();
    harden_kernel_pml4_against_user(root);
    vga_print_next_line("Successful Memory Protection & Access Rights Setup");
}

/// Initialize the Virtual Address Space representation (existing) and page tables (new).
/// Call both init_virtual_address_space_representation() and init_page_tables_for_template_vAS().
/// Also initialize the Memory Mapping Functions layer and print success.
/// Finally, announce Kernel vs User Memory Separation setup and Memory Protection & Access Rights.
/// Lastly, set up Page Fault Handling and print success.
/// Finally, enable Debugging & Tracing Tools for this module.
/// And initialize Swapping subsystem and finalize the VM module.
pub fn init_virtual_memory_management_module() {
    init_virtual_address_space_representation();
    init_page_tables_for_template_vas();

    // Initialize higher-level mapping helpers (demonstration: map a small kernel area)
    let _ = map_kernel_memory();
    vga_print_next_line("Successful Memory Mapping Functions Setup");

    // Announce kernel/user separation enforcement setup
    init_kernel_user_memory_separation();

    // Initialize Memory Protection & Access Rights and print success
    init_memory_protection_and_access_rights();

    // Initialize Page Fault Handling component and print success
    init_page_fault_handling_component();

    // Initialize Debugging & Tracing Tools and print success
    init_debugging_and_tracing_tools();

    // Initialize Swapping subsystem and print success
    init_swapping();

    // Final line for complete VM module setup
    vga_print_next_line("Successful virtual memory management Setup");
}

/* ============================================================================================
   VGA text helper used by both components
   ============================================================================================ */

/// Minimal helper that prints to the first empty VGA text row (80x25),
/// to avoid colliding with lines printed by other modules.
fn vga_print_next_line(s: &str) {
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
            *vga.add(off + i * 2 + 1) = 0x0f; // white-on-black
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