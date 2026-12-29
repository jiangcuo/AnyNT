# AnyNT Manager (Rust + Slint)

Native UTM-style desktop manager and companion CLI for AnyNT (`x86_64` Linux & `LoongArch64` Linux).
It reuses the existing C++ AnyNT binaries (`anynt`, `pntsetup`, `pntview`, `pntgpu`, `pntsound`) without modifying the kernel build.

## Workspace Layout

- `crates/anynt-core`: Shared management library (instance configs under `~/.local/share/anynt`, auto-detected Btrfs/XFS reflink COW & ext4 fast/full snapshots, `pntsetup` live extraction, detached `setsid` background sessions, passive `/proc` process & RSS monitor, cache cleanup).
- `crates/anyntctl`: Headless CLI sharing `anynt-core` (for terminal workflows and SSH automation).
- `crates/anynt-manager`: Single-page UTM-style native Slint GUI (`backend-winit` + `renderer-femtovg` + `renderer-software` — zero Skia/WebView dependency, builds cleanly on both `x86_64` and `LoongArch64`).

## Build

```bash
cd manager
cargo build --release
```

Binaries are written to `manager/target/release/anynt-manager` and `manager/target/release/anyntctl`.

## Environment Variables

- `ANYNT_HOME`: Override instance metadata/storage directory (default: `~/.local/share/anynt`).
- `ANYNT_BIN_DIR`: Directory containing `anynt`, `pntsetup`, and `pntview` (auto-discovered from `../build`, `/root/AnyNT/build`, `/usr/local/bin`, and `PATH`).
- `SLINT_BACKEND=winit-software`: Optional pure software rendering fallback on headless/VNC hosts without OpenGL.
