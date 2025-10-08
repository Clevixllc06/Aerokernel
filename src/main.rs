//! Minimal Rust microkernel with VGA text output, IDT, and panic handling setup.

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]

mod Interrupts;
mod timer_management;
mod processmanagement;
mod basicmemorymanagement;
mod ipc; // IPC module (Parts 1–7)
mod threadmanagement; // Thread management (ThreadState enum + TCB skeleton + Thread Table & Ready Queue + Thread Creation + Scheduling + Context Switching + Thread Exit + Thread Synchronization S[...]
mod minimal_scheduling; // Scheduler Data Structures + Minimal Policies
mod virtual_memory_management; // NEW: Virtual Address Space Representation + paging + swapping
mod security_access_control; // NEW: Security & Access Control - User/Kernel Mode Separation

// NEW: Device Communication Layer + drivers
mod device_communication_layer;
mod device;
mod drivers;

use core::panic::PanicInfo;
use bootloader::{entry_point, BootInfo};

// Entry point
entry_point!(kernel_main);

fn kernel_main(_boot_info: &'static BootInfo) -> ! {
    // 1. Setup VGA text buffer output (row 0)
    let text = b"Hello, World from Rust microkernel!";
    let vga_buffer = 0xb8000 as *mut u8;
    for (i, &byte) in text.iter().enumerate() {
        unsafe {
            *vga_buffer.add(i * 2) = byte;
            *vga_buffer.add(i * 2 + 1) = 0x0f; // white-on-black
        }
    }

    // 2. Initialize IDT (prints line for exception handler setup at row 2)
    Interrupts::init_idt();

    // (Original behavior) trigger a breakpoint to test IDT -> prints row 1
    x86_64::instructions::interrupts::int3();

    // 3. Initialize panic handling (prints row 3)
    Interrupts::init_panic_handling();

    // 4. Finalize whole interrupt module setup (prints row 4)
    Interrupts::finalize_interrupt_module();

    // 5. Initialize timer management module (prints rows 5..8)
    timer_management::init_timer();

    // 6. Initialize process management (PCB / Task structure) (prints row 16)
    processmanagement::init_process_management();

    // 7. Initialize Process Table / List (prints the additional success line)
    processmanagement::init_process_table();

    // 8. Initialize Process Creation (Fork/Spawn) and submodules (rows 18..22)
    processmanagement::init_process_creation();

    // 9. Initialize Basic Memory Management - Physical Memory Detection & Initialization
    basicmemorymanagement::init();

    // 10. Initialize IPC Message Structure / IPC Buffer
    ipc::init_ipc_message_structure();

    // 11. Initialize Send / Receive IPC primitives
    ipc::init_ipc_send_receive_primitives();

    // 12. Initialize Blocking & Non-Blocking Modes for IPC
    ipc::init_ipc_blocking_and_nonblocking_modes();

    // 13. Initialize Message Queues / Mailboxes
    ipc::init_ipc_message_queues_mailboxes();

    // 14. Initialize IPC System Calls Integration
    ipc::init_ipc_system_calls_integration();

    // 15. Initialize IPC Security / Validation layer
    ipc::init_ipc_security_validation();

    // 16. Initialize Basic RPC (request-reply) stub
    ipc::init_ipc_basic_rpc_stub();

    // 17. Finalize IPC module
    ipc::finalize_ipc_module_setup();

    // 18. Initialize ThreadState enum
    threadmanagement::init_thread_state_enum();

    // 19. Initialize ThreadControlBlock (TCB) structure skeleton
    threadmanagement::init_thread_control_block_structure();

    // 20. Initialize Thread Table & Ready Queue
    threadmanagement::init_thread_table_and_ready_queue();

    // 21. Initialize Thread Creation API (thread_create)
    threadmanagement::init_thread_creation();

    // 22. Initialize Thread Scheduling (Round-Robin)
    threadmanagement::init_thread_scheduling();

    // 23. Initialize Context Switching (context_switch) component
    threadmanagement::init_context_switching();

    // 24. Initialize Thread Exit (thread_exit) component
    threadmanagement::init_thread_exit();

    // 25. Initialize Thread Synchronization Stubs (thread_join, mutex, semaphore) and finalize thread management module
    threadmanagement::init_thread_synchronization_stubs();

    // 26. Initialize minimal scheduling data structures module (prints row 39)
    minimal_scheduling::init_scheduler_data_structures();

    // 27. Initialize minimal scheduling policies (FIFO / Round-Robin) (prints row 40)
    minimal_scheduling::init_scheduling_policies_minimal();

    // 28. Initialize Scheduler Core Functions (prints the new success line)
    minimal_scheduling::init_scheduler_core_functions();

    // 28.5 Initialize Scheduler Integration with Timer Management (prints the additional success line)
    minimal_scheduling::init_scheduler_timer_integration();

    // 28.6 Initialize Debugging & Tracing Tools for minimal scheduling (prints the additional success line)
    minimal_scheduling::init_scheduler_debug_tracing_tools();

    // 28.7 Finalize minimal scheduling module (prints the additional success line)
    minimal_scheduling::finalize_minimal_scheduling_module_setup();

    // 28.8 Initialize full Virtual Memory Management module (prints all VM success lines including SWAPPING and final VM setup)
    virtual_memory_management::init_virtual_memory_management_module();

    // 28.9 Initialize Security & Access Control: User/Kernel Mode Separation (prints its success line)
    security_access_control::init_user_kernel_mode_separation();

    // 28.10 Initialize Security & Access Control: Memory Protection (new success line)
    security_access_control::init_memory_protection();

    // 28.11 Initialize Security & Access Control: ACLs & Capabilities (new success line)
    security_access_control::init_acls_and_capabilities_security();

    // 28.12 Initialize Security & Access Control: System Call Filtering (new success line)
    security_access_control::init_syscall_filtering();

    // 28.13 Initialize Security & Access Control: Future Extensions (Crypto, Sandboxing, Authentication)
    security_access_control::init_future_extensions();

    // 28.14 Finalize Security & Access Control module
    security_access_control::finalize_security_access_control();

    // NEW: 28.15 Initialize Device Abstraction Framework + Device Driver Management
    device_communication_layer::init();            // prints "Successful Device Abstraction Framework Setup"
    device::driver_management::init_drivers();     // prints "Successful Device Driver Management Setup"

    // 29. Halt-forever loop
    loop {
        // In future: x86_64::instructions::hlt();
    }
}

// ============================
// Panic handler
// ============================

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}