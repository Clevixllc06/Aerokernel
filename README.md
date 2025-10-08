# hello-microkernel (Rust + QEMU)

A minimal "Hello World" Rust microkernel that boots in QEMU and writes to the VGA text buffer.

## Prereqs (Ubuntu)

```bash
sudo apt update
sudo apt install build-essential qemu-system-x86
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env
rustup toolchain install nightly
rustup default nightly
rustup component add rust-src llvm-tools-preview
cargo install bootimage
```

## Build

```bash
# From this project directory:
cargo bootimage
```

This produces a bootable image at:
```
target/x86_64-blog_os/debug/bootimage-hello-microkernel.bin
```

## Run in QEMU

```bash
qemu-system-x86_64 -drive format=raw,file=target/x86_64-unknown-none/release/bootimage-hello-microkernel.bin
```

You should see `Hello, World from Rust microkernel!` in the top-left of the QEMU window.

## Notes

- Uses `bootloader = 0.9.23` to make a bootable disk image via `cargo bootimage`.
- `#![no_std]` + custom panic handler; writes directly to VGA memory (`0xb8000`). 
- `.cargo/config.toml` sets the custom `x86_64-blog_os.json` target and the `bootimage` runner.
- If you prefer serial output, you can add `uart_16550` and print to COM1, but VGA keeps dependencies minimal here.
```
