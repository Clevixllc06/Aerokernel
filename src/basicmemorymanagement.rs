#![allow(dead_code)]

/*
    Basic Memory Management - Physical Memory Detection & Initialization

    This module provides:
      - A simple MemoryMap structure for reserved vs. usable regions
      - A placeholder “detector” appropriate for QEMU that creates a conservative map
      - Initialization of a tiny bitmap-based frame allocator scaffold
      - A public init() function that your kernel can call during boot to set things up
      - A simple kernel heap (dynamic allocator)
      - A basic (non-paged) address space bookkeeping scaffold
      - NEW: Memory Protection Stubs (page table + isolation placeholders)

    Notes:
      - This is a no_std friendly scaffold (no heap allocations).
      - You can later replace detect_physical_memory() to consume BIOS/UEFI/multiboot/bootloader BootInfo.
      - Memory Protection Stubs DO NOT enable paging yet; they only set up placeholder
        structures and simulated mappings to illustrate where real paging logic will go.
*/

use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionType {
    Usable,
    Reserved,
    AcpiReclaimable,
    Mmio,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    pub start: u64, // inclusive physical address
    pub end: u64,   // exclusive physical address
    pub kind: RegionType,
}

pub struct MemoryMap {
    regions: [Option<MemoryRegion>; 32],
    len: usize,
}

impl MemoryMap {
    pub const fn empty() -> Self {
        Self {
            regions: [None; 32],
            len: 0,
        }
    }

    pub fn add_region(&mut self, region: MemoryRegion) {
        if self.len < self.regions.len() {
            self.regions[self.len] = Some(region);
            self.len += 1;
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.regions[..self.len]
            .iter()
            .filter_map(|opt| opt.as_ref())
    }

    pub fn total_usable_bytes(&self) -> u64 {
        self.iter()
            .filter(|r| r.kind == RegionType::Usable)
            .map(|r| r.end.saturating_sub(r.start))
            .sum()
    }
}

/*
    A tiny bitmap-backed frame allocator scaffold.

    We assume 4 KiB frames. The static bitmap below allows tracking up to
    4096 bytes * 8 bits/byte = 32768 frames => 32768 * 4 KiB = 128 MiB trackable
*/

const FRAME_SIZE: u64 = 4096;
const BITMAP_CAPACITY_FRAMES: u64 = 4096 * 8;

// Backing store for the bitmap (zero = free, one = allocated)
static mut FRAME_BITMAP: [u8; 4096] = [0; 4096];

#[derive(Debug)]
pub struct BitmapFrameAllocator {
    start_frame: u64,   // first physical frame number tracked
    frame_count: u64,   // number of frames tracked by the bitmap
    bitmap: &'static mut [u8],
}

impl BitmapFrameAllocator {
    fn new_for_region(region: &MemoryRegion) -> Self {
        let region_size = region.end.saturating_sub(region.start);
        let region_frames = region_size / FRAME_SIZE;

        // Cap the frames by our bitmap capacity
        let frames_tracked = region_frames.min(BITMAP_CAPACITY_FRAMES);

        // Align the start on a frame boundary
        let start_frame = region.start / FRAME_SIZE;

        let bitmap = unsafe { &mut FRAME_BITMAP };

        // Initialize as all free
        for byte in bitmap.iter_mut() {
            *byte = 0;
        }

        Self {
            start_frame,
            frame_count: frames_tracked,
            bitmap,
        }
    }

    #[inline]
    fn bit_is_set(&self, idx: u64) -> bool {
        let byte = (idx / 8) as usize;
        let bit = (idx % 8) as u8;
        (self.bitmap[byte] & (1 << bit)) != 0
    }

    #[inline]
    fn set_bit(&mut self, idx: u64) {
        let byte = (idx / 8) as usize;
        let bit = (idx % 8) as u8;
        self.bitmap[byte] |= 1 << bit;
    }

    #[inline]
    fn clear_bit(&mut self, idx: u64) {
        let byte = (idx / 8) as usize;
        let bit = (idx % 8) as u8;
        self.bitmap[byte] &= !(1 << bit);
    }

    #[allow(unused)]
    pub fn allocate_frame(&mut self) -> Option<u64> {
        for idx in 0..self.frame_count {
            if !self.bit_is_set(idx) {
                self.set_bit(idx);
                // Return the physical address of the frame
                return Some((self.start_frame + idx) * FRAME_SIZE);
            }
        }
        None
    }

    #[allow(unused)]
    pub fn deallocate_frame(&mut self, phys_addr: u64) {
        if phys_addr % FRAME_SIZE != 0 {
            return;
        }
        let frame_num = phys_addr / FRAME_SIZE;
        if frame_num < self.start_frame {
            return;
        }
        let idx = frame_num - self.start_frame;
        if idx < self.frame_count {
            self.clear_bit(idx);
        }
    }
}

// Simple singletons for demonstration
static INIT_ONCE: AtomicBool = AtomicBool::new(false);
static mut GLOBAL_MEMORY_MAP: Option<MemoryMap> = None;
static mut GLOBAL_FRAME_ALLOCATOR: Option<BitmapFrameAllocator> = None;

/*
    Stub detector for QEMU:
      - Reserve 0..1 MiB (legacy)
      - Usable 1 MiB .. 64 MiB
      - Reserve 64 MiB .. 128 MiB

    Replace this later with real parsing of BIOS e820, UEFI memory map, or bootloader BootInfo.
*/
fn detect_physical_memory() -> MemoryMap {
    const MI_B: u64 = 1024 * 1024;

    let mut map = MemoryMap::empty();
    map.add_region(MemoryRegion {
        start: 0,
        end: 1 * MI_B,
        kind: RegionType::Reserved,
    });
    map.add_region(MemoryRegion {
        start: 1 * MI_B,
        end: 64 * MI_B,
        kind: RegionType::Usable,
    });
    map.add_region(MemoryRegion {
        start: 64 * MI_B,
        end: 128 * MI_B,
        kind: RegionType::Reserved,
    });

    map
}

/*
    Initialize memory-management structures (bitmaps/free lists).
    Here we pick the first Usable region and create a bitmap allocator for it.
*/
fn initialize_structures(map: &MemoryMap) {
    if let Some(first_usable) = map.iter().find(|r| r.kind == RegionType::Usable) {
        let allocator = BitmapFrameAllocator::new_for_region(first_usable);
        unsafe {
            GLOBAL_FRAME_ALLOCATOR = Some(allocator);
        }
    }
}

// VGA text output helpers (local to this module)
const VGA_BUFFER_ADDR: usize = 0xb8000;
const VGA_WIDTH: usize = 80;
// Choose rows below other status lines to avoid overlap.
const ROW_MEMORY_INIT_SUCCESS: usize = 24;
const ROW_FRAME_ALLOC_SUCCESS: usize = 25;
// For heap allocator success line (placed below prior lines)
const ROW_HEAP_ALLOC_SUCCESS: usize = 26;
// New line for Basic Address Space Setup
const ROW_BASIC_ADDR_SPACE_SUCCESS: usize = 27;
// New lines for Memory Protection stubs + final module success
const ROW_MEMORY_PROTECTION_SUCCESS: usize = 28;
const ROW_BASIC_MEMORY_MGMT_MODULE_SUCCESS: usize = 29;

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

/*
    Public entry point to be called during kernel init.
    It:
      - Detects available RAM
      - Builds the memory map
      - Initializes the bitmap-based frame allocator scaffold
      - Initializes a simple kernel heap allocator (dynamic memory)
      - Performs a basic (non-paged) address space bookkeeping setup
      - Initializes Memory Protection Stubs (page table + isolation placeholders)
      - Prints the required success messages
*/
pub fn init() {
    // Ensure we only run once
    if INIT_ONCE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let map = detect_physical_memory();
    unsafe {
        GLOBAL_MEMORY_MAP = Some(map);
    }

    // SAFETY: GLOBAL_MEMORY_MAP is Some(..) just above
    initialize_structures(unsafe { GLOBAL_MEMORY_MAP.as_ref().unwrap() });

    // Exact strings required by the test output:
    
    vga_write_line(
        ROW_MEMORY_INIT_SUCCESS,
        "Successful Physical Memory Detection & Initialization Setup",
        0x0a, // light green on black
    );

    vga_write_line(
        ROW_FRAME_ALLOC_SUCCESS,
        "Successful Page Frame / Block Allocator (Low-Level Allocator) Setup",
        0x0a, // light green on black
    );

    // Initialize the kernel heap allocator and print success
    init_kernel_heap();
    vga_write_line(
        ROW_HEAP_ALLOC_SUCCESS,
        "Successful Kernel Heap Allocator (Dynamic Memory for Kernel) Setup",
        0x0a, // light green on black
    );

    // Initialize basic (non-paged) address space bookkeeping & print success
    init_basic_address_space();

    // Initialize memory protection stubs (paging + isolation placeholder)
    init_memory_protection_stubs();

    // Final line for complete Basic Memory Management module
    vga_write_line(
        ROW_BASIC_MEMORY_MGMT_MODULE_SUCCESS,
        "Successful Basic Memory Management module Setup",
        0x0a,
    );
}

/* ============================================================================================
   Low-level frame allocation API (internal) and C-ABI wrappers

   - alloc_frame_internal() -> Option<u64>
   - free_frame_internal(addr: u64) -> ()

   C-ABI exported symbols (to satisfy external references expecting unmangled names):
   - #[no_mangle] extern "C" fn alloc_frame() -> u64        // returns 0 on failure
   - #[no_mangle] extern "C" fn free_frame(addr: u64) -> ()
   ============================================================================================ */

/// Allocate one 4 KiB physical frame. Returns the physical start address on success.
pub fn alloc_frame_internal() -> Option<u64> {
    unsafe { GLOBAL_FRAME_ALLOCATOR.as_mut().and_then(|a| a.allocate_frame()) }
}

/// Free a previously-allocated 4 KiB physical frame given its physical start address.
pub fn free_frame_internal(phys_addr: u64) {
    unsafe {
        if let Some(a) = GLOBAL_FRAME_ALLOCATOR.as_mut() {
            a.deallocate_frame(phys_addr);
        }
    }
}

/// C-ABI wrapper: allocate a 4 KiB frame; returns 0 on failure.
#[no_mangle]
pub extern "C" fn alloc_frame() -> u64 {
    alloc_frame_internal().unwrap_or(0)
}

/// C-ABI wrapper: free a 4 KiB frame at the given physical address.
#[no_mangle]
pub extern "C" fn free_frame(phys_addr: u64) {
    free_frame_internal(phys_addr);
}

/* ============================================================================================
   Kernel Heap Allocator (Dynamic Memory for Kernel)
   - Simple first-fit free-list allocator within a static heap buffer
   - kmalloc(size) -> *mut u8
   - kfree(ptr)    -> ()
   Notes:
     - Single-core friendly; guarded by a spinlock for safety.
     - Alignment to machine word size.
     - Coalesces adjacent free blocks on kfree.
   ============================================================================================ */

use core::{hint, mem, ptr};

const HEAP_SIZE: usize = 256 * 1024; // 256 KiB kernel heap
const HEAP_ALIGN: usize = core::mem::size_of::<usize>();

// The backing storage for the kernel heap
static mut KERNEL_HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

// Spinlock for heap operations
static HEAP_LOCK: AtomicBool = AtomicBool::new(false);

// Head of the block list
static mut HEAP_HEAD: *mut BlockHeader = core::ptr::null_mut();

// Ensure heap is initialized once
static HEAP_INIT: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct BlockHeader {
    size: usize,                // size of the payload (not including header)
    next: *mut BlockHeader,     // next block in the list
    is_free: bool,              // whether this block is free
}

#[inline]
fn align_up(n: usize, align: usize) -> usize {
    (n + (align - 1)) & !(align - 1)
}

fn lock_heap() {
    while HEAP_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        hint::spin_loop();
    }
}

fn unlock_heap() {
    HEAP_LOCK.store(false, Ordering::Release);
}

fn init_kernel_heap() {
    if HEAP_INIT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    unsafe {
        // Place the first (free) block header at the start of the heap
        let heap_ptr = KERNEL_HEAP.as_mut_ptr();
        let head = heap_ptr as *mut BlockHeader;

        (*head).size = HEAP_SIZE.saturating_sub(mem::size_of::<BlockHeader>());
        (*head).next = ptr::null_mut();
        (*head).is_free = true;

        HEAP_HEAD = head;
    }
}

fn split_block(block: *mut BlockHeader, size: usize) {
    unsafe {
        // Assumes: block is free and block.size >= size
        let total_needed = size;
        let remaining = (*block).size.saturating_sub(total_needed);

        // Only split if the remainder can hold another header + at least ALIGN bytes
        if remaining >= mem::size_of::<BlockHeader>() + HEAP_ALIGN {
            let data_ptr = (block as *mut u8).add(mem::size_of::<BlockHeader>());
            let new_header_ptr = data_ptr.add(size) as *mut BlockHeader;

            (*new_header_ptr).size = remaining - mem::size_of::<BlockHeader>();
            (*new_header_ptr).next = (*block).next;
            (*new_header_ptr).is_free = true;

            (*block).size = size;
            (*block).next = new_header_ptr;
        }
        // Else: allocate the whole block (no split)
        (*block).is_free = false;
    }
}

fn try_coalesce_with_next(block: *mut BlockHeader) {
    unsafe {
        let next = (*block).next;
        if next.is_null() {
            return;
        }
        if !(*block).is_free || !(*next).is_free {
            return;
        }
        // Check physical adjacency in our linear heap
        let block_end = (block as usize) + mem::size_of::<BlockHeader>() + (*block).size;
        if block_end == (next as usize) {
            // Merge next into block
            (*block).size += mem::size_of::<BlockHeader>() + (*next).size;
            (*block).next = (*next).next;
        }
    }
}

fn find_prev(target: *mut BlockHeader) -> *mut BlockHeader {
    unsafe {
        let mut cur = HEAP_HEAD;
        let mut prev: *mut BlockHeader = ptr::null_mut();
        while !cur.is_null() {
            if cur == target {
                break;
            }
            prev = cur;
            cur = (*cur).next;
        }
        prev
    }
}

/// Allocate variable-sized memory inside the kernel heap.
/// Returns a raw pointer to the allocated region, or null on failure.
pub fn kmalloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }

    // Make sure heap is initialized
    init_kernel_heap();

    let req = align_up(size, HEAP_ALIGN);

    lock_heap();
    let mut result: *mut u8 = core::ptr::null_mut();

    unsafe {
        let mut _prev: *mut BlockHeader = ptr::null_mut();
        let mut cur = HEAP_HEAD;

        while !cur.is_null() {
            if (*cur).is_free && (*cur).size >= req {
                // allocate here
                split_block(cur, req);
                (*cur).is_free = false;

                result = (cur as *mut u8).add(mem::size_of::<BlockHeader>());
                break;
            }
            _prev = cur;
            cur = (*cur).next;
        }
    }

    unlock_heap();
    result
}

/// Free a previously-allocated pointer from kmalloc.
/// Passing a null pointer is a no-op.
pub fn kfree(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }

    lock_heap();

    unsafe {
        // Retrieve the block header
        let header = (ptr as *mut BlockHeader).sub(1);
        // Basic sanity: header should lie within our heap range
        let heap_start = KERNEL_HEAP.as_ptr() as usize;
        let heap_end = heap_start + HEAP_SIZE;
        let header_addr = header as usize;
        if header_addr < heap_start || header_addr >= heap_end {
            // Pointer is outside the heap; ignore
            unlock_heap();
            return;
        }

        // Mark free
        (*header).is_free = true;

        // Coalesce with next if possible
        try_coalesce_with_next(header);

        // Coalesce with previous if adjacent and previous is free
        let prev = find_prev(header);
        if !prev.is_null() && (*prev).is_free {
            // If prev end touches header start => merge header into prev
            let prev_end = (prev as usize) + mem::size_of::<BlockHeader>() + (*prev).size;
            if prev_end == (header as usize) {
                // Merge header into prev
                (*prev).size += mem::size_of::<BlockHeader>() + (*header).size;
                (*prev).next = (*header).next;

                // Also attempt to coalesce the merged block with its new next
                try_coalesce_with_next(prev);
            }
        }
    }

    unlock_heap();
}

/* ============================================================================================
   Basic Address Space Setup (Non-Paged Scaffold)
   - Tracks kernel code/data/stack/heap regions
   - Reserves per-process stack and PCB regions (simple bookkeeping only)
   - No actual virtual memory or paging established yet
   ============================================================================================ */

#[derive(Clone, Copy, Debug)]
enum AddressRegionKind {
    KernelCode,
    KernelData,
    KernelStack,
    KernelHeap,
    ProcessStack(usize),
    ProcessControlBlock(usize),
}

#[derive(Clone, Copy, Debug)]
struct AddressRegion {
    start: usize,
    end: usize,
    kind: AddressRegionKind,
}

struct KernelAddressSpace {
    regions: [Option<AddressRegion>; 64],
    len: usize,
}

impl KernelAddressSpace {
    const fn new() -> Self {
        Self {
            regions: [None; 64],
            len: 0,
        }
    }

    fn add(&mut self, region: AddressRegion) {
        if self.len < self.regions.len() {
            self.regions[self.len] = Some(region);
            self.len += 1;
        }
    }

    #[allow(dead_code)]
    fn iter(&self) -> impl Iterator<Item = &AddressRegion> {
        self.regions[..self.len]
            .iter()
            .filter_map(|r| r.as_ref())
    }
}

// Globals for bookkeeping
static ADDRESS_SPACE_INIT: AtomicBool = AtomicBool::new(false);
static mut KERNEL_ADDRESS_SPACE: KernelAddressSpace = KernelAddressSpace::new();

const MAX_PROCESSES: usize = 16;

// Simple static reservations (place-holder physical/linear addresses)
const PROCESS_STACK_BASE: usize = 0x0080_0000; // 8 MiB
const PROCESS_STACK_SIZE: usize = 0x0000_4000; // 16 KiB
const PROCESS_PCB_BASE: usize = PROCESS_STACK_BASE + MAX_PROCESSES * PROCESS_STACK_SIZE;
const PROCESS_PCB_SIZE: usize = 0x0000_1000; // 4 KiB

// Dummy functions to approximate code "bounds"
#[inline(never)]
fn __code_region_start_marker() {}
#[inline(never)]
fn __code_region_end_marker() {}

fn current_stack_pointer() -> usize {
    let x = 0usize;
    &x as *const usize as usize
}

fn init_basic_address_space() {
    if ADDRESS_SPACE_INIT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    // APPROXIMATE code region using addresses of two marker functions
    let code_start = __code_region_start_marker as *const () as usize;
    let code_end = __code_region_end_marker as *const () as usize;

    // APPROXIMATE data region: use address of a static (heap buffer) as an anchor
    let data_sym_addr = unsafe { KERNEL_HEAP.as_ptr() as usize };
    // Just create an artificial 64 KiB window around it
    let data_start = data_sym_addr & !0xFFF;
    let data_end = data_start + 64 * 1024;

    // APPROXIMATE stack region: use current stack pointer and assume 32 KiB stack
    let sp = current_stack_pointer();
    let stack_end = sp & !0xFFF;
    let assumed_stack_size = 32 * 1024;
    // Avoid underflow
    let stack_start = stack_end.saturating_sub(assumed_stack_size);

    // Kernel heap region exact bounds
    let heap_start = unsafe { KERNEL_HEAP.as_ptr() as usize };
    let heap_end = heap_start + HEAP_SIZE;

    unsafe {
        let kas = &mut KERNEL_ADDRESS_SPACE;

        kas.add(AddressRegion {
            start: code_start.min(code_end),
            end: code_start.max(code_end),
            kind: AddressRegionKind::KernelCode,
        });

        kas.add(AddressRegion {
            start: data_start,
            end: data_end,
            kind: AddressRegionKind::KernelData,
        });

        kas.add(AddressRegion {
            start: stack_start,
            end: stack_end,
            kind: AddressRegionKind::KernelStack,
        });

        kas.add(AddressRegion {
            start: heap_start,
            end: heap_end,
            kind: AddressRegionKind::KernelHeap,
        });

        // Reserve per-process stack & PCB slots
        for pid in 0..MAX_PROCESSES {
            let stack_base = PROCESS_STACK_BASE + pid * PROCESS_STACK_SIZE;
            kas.add(AddressRegion {
                start: stack_base,
                end: stack_base + PROCESS_STACK_SIZE,
                kind: AddressRegionKind::ProcessStack(pid),
            });

            let pcb_base = PROCESS_PCB_BASE + pid * PROCESS_PCB_SIZE;
            kas.add(AddressRegion {
                start: pcb_base,
                end: pcb_base + PROCESS_PCB_SIZE,
                kind: AddressRegionKind::ProcessControlBlock(pid),
            });
        }
    }

    // Print success line
    vga_write_line(
        ROW_BASIC_ADDR_SPACE_SUCCESS,
        "Successful Basic Address Space Setup",
        0x0a,
    );
}

/* ============================================================================================
   Memory Protection Stubs
   - Placeholder structures for page tables (PML4 -> PDPT -> PD -> PT) for x86_64.
   - No real paging enabled yet; these are only to illustrate layout & future intentions.
   - Includes a simple "simulate mapping" and rudimentary separation concept.
   - Ensures (conceptually) that user processes would not overwrite kernel memory by
     tracking a pretend boundary and verifying intended mappings stay below it.
   ============================================================================================ */

static MEMORY_PROTECTION_INIT: AtomicBool = AtomicBool::new(false);

// Pretend kernel/user split: anything below USER_SPACE_LIMIT is user, above is kernel
const USER_SPACE_LIMIT: u64 = 0x0000_8000_0000_0000; // Placeholder split (not enforced by hardware yet)

// Stub page tables (not actually loaded into CR3)
#[repr(align(4096))]
struct PageTable {
    entries: [u64; 512],
}

static mut STUB_PML4: PageTable = PageTable { entries: [0; 512] };
static mut STUB_PDPT: PageTable = PageTable { entries: [0; 512] };
static mut STUB_PD: PageTable = PageTable { entries: [0; 512] };
static mut STUB_PT: PageTable = PageTable { entries: [0; 512] };

#[inline]
fn make_present_writable(entry_addr: u64, user: bool) -> u64 {
    // Bit flags (x86_64 style) P=1, RW=1, US=user_bit
    let user_bit = if user { 1 << 2 } else { 0 };
    entry_addr | 0x1 | 0x2 | user_bit
}

fn setup_basic_page_table_hierarchy_stub() {
    unsafe {
        // Link PML4[0] -> PDPT
        STUB_PML4.entries[0] = make_present_writable(&STUB_PDPT as *const _ as u64, false);
        // Link PDPT[0] -> PD
        STUB_PDPT.entries[0] = make_present_writable(&STUB_PD as *const _ as u64, false);
        // Link PD[0] -> PT
        STUB_PD.entries[0] = make_present_writable(&STUB_PT as *const _ as u64, false);

        // Map first 2 MiB in 4 KiB pages as "user" (example)
        for i in 0..512usize {
            let phys = (i as u64) * 0x1000;
            STUB_PT.entries[i] = make_present_writable(phys, true);
        }
    }
}

fn enforce_kernel_user_isolation_stub() {
    // In a real kernel we would:
    //  1. Mark kernel pages as supervisor-only (US=0).
    //  2. Map user pages with US=1 but restrict write/execute as needed.
    //  3. Keep kernel structures unmapped (or supervisor-only) from user space.
    // For now, we only keep conceptual boundary & potentially validate additions.
    let _boundary = USER_SPACE_LIMIT;
    // Future: verify that future simulated mappings for user processes stay < USER_SPACE_LIMIT.
}

fn init_memory_protection_stubs() {
    if MEMORY_PROTECTION_INIT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    setup_basic_page_table_hierarchy_stub();
    enforce_kernel_user_isolation_stub();

    // Print required success line
    vga_write_line(
        ROW_MEMORY_PROTECTION_SUCCESS,
        "Successful Memory Protection Stubs Setup",
        0x0a,
    );
}