# AnyNT

**Run user-space Windows 11 directly on Linux for fast Windows development, building, testing, and services — without KVM or virtual machines.**

> **Notice (GPL-3.0 & Attribution):** AnyNT is an independent fork of [PocketNT](https://github.com/everettjf/PocketNT) (v0.2.9), licensed under [GNU GPL v3](LICENSE) (see [ADDITIONAL-TERMS.md](ADDITIONAL-TERMS.md)). AnyNT is not affiliated with or endorsed by the PocketNT project or its authors.

## Why AnyNT (vs. KVM Windows VMs)

- **Millisecond startup**: Launch Windows CLI tools in **~27 ms** cold start instead of waiting 15–40 s for a full VM to boot.
- **Lightweight filesystems & containers**: Run directly on Linux directories, Btrfs/XFS reflink clones, or stateless Docker OverlayFS — no multi-GB virtual disk images, and no NTFS, Windows Defender, or VBS overhead (~100–200 MB RAM).
- **Real Windows dev workflows from Linux**: Compile, test, and run unmodified Windows toolchains and background services directly from your Linux shell or CI pipeline.
- **Multi-architecture Linux support**: Native CPU speed on `x86_64` and `ARM64` Linux, plus `LoongArch64` via embedded Box64 DynaRec + LBT.

## Supported Linux Architectures

| Host Architecture | Windows Guest | Execution Engine | Graphics (D3D / Vulkan) |
| --- | --- | --- | --- |
| **x86_64 Linux** | Windows 11 x64 + 32-bit WOW64 | Native CPU (`SUD`) | Mesa Vulkan / WARP |
| **ARM64 Linux (4K)** | Windows 11 ARM64 + x64 & 32-bit x86 via Microsoft Prism | Native CPU (`seccomp`) | WARP / Vulkan |
| **LoongArch64 Linux (4K)** | Windows 11 x64 + 32-bit WOW64 | Embedded Box64 DynaRec + LBT | Mesa Vulkan / WARP |

## Verified Dev & Service Workloads

| Category | Verified Toolchains & Workloads |
| --- | --- |
| **C / C++** | MSYS2 UCRT64 `GCC` / `Clang` / `mingw32-make`, native MSVC (`cl.exe` / `link.exe` / `nmake.exe`) |
| **Rust** | `rustup`, `rustc`, `cargo` build & test workflows |
| **.NET & Visual Studio** | `.NET` C# SDK (`dotnet build` / `test` / `publish`), unattended `Visual Studio Build Tools` installer, `MSBuild` |
| **Flutter & Dart** | `dart` JIT/AOT, `flutter doctor`, `flutter create`, `flutter test`, `flutter build bundle` |
| **32-bit Legacy (WOW64)** | 32-bit x86 CLI tools, compilers, and services (`x86_64`, `ARM64` Prism, `LoongArch64`) |
| **HTTP Services & GUI** | `Nginx`, `Caddy`, and optional full Windows 11 desktop / GUI apps via `pntview` |

## Performance Snapshot

Measured on `x86_64` Linux (Intel Core i5-12400) against native Debian 12 — see [docs/benchmarks.md](docs/benchmarks.md) for full methodology and KVM comparisons:

- **~27 ms cold startup** and **~100–200 MB** memory footprint with shared Linux page cache.
- **94%–102% native CPU compute** (NIST SciMark 2.0 `100.5%–101.8%`, 12-thread scaling `102.3%`, CoreMark `94.1%`).
- **~0% Docker OverlayFS overhead** and **1.14×–1.27×** single-TU C/C++ compile speed vs. native Linux.

## Quick Start

### 1. Build a Linux Package (`.deb` / `.tar.zst`) or Build from Source

Build a complete distribution package bundling `anynt`, `anyntctl`, `anynt-manager`, `pntsetup`, `pntview`, `pntgpu`, `pntsound`, and Windows guest drivers:

```bash
./scripts/package_linux.sh
```

Or build from source directly:

```bash
# x86_64 or ARM64 Linux (C++ runtime, setup tool, viewer, GPU/audio servers)
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"

# LoongArch64 Linux (4K kernel; see docs/porting/la64_box64.md)
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBOX64_ROOT=/path/to/box64
cmake --build build -j"$(nproc)"

# Rust CLI (anyntctl) & desktop manager (anynt-manager)
(cd manager && cargo build --release --workspace)
```

### 2. Create & Run a Windows 11 Instance

Use an official Windows 11 ISO (matching your host's guest architecture; bring your own valid Windows 11 license):

```bash
# Inspect editions and extract a managed instance
anyntctl editions /path/to/win11.iso
anyntctl extract win11 /path/to/win11.iso --edition 1

# Run Windows commands directly from Linux (use the instance ID printed above)
anyntctl exec <id> cmd.exe /c ver

# Optional: start a background session, open the desktop viewer, or launch the GUI manager
anyntctl start <id>
anyntctl desktop <id>
anynt-manager
```

Or invoke the runtime directly against an extracted rootfs directory:

```bash
anynt --root /path/to/rootfs --no-console cmd.exe /c ver
```

For stateless CI and containerized Windows builds/desktops on Docker, see [container/README.md](container/README.md).

## Components

- **`anynt` (`kernel/`)**: User-space Windows NT kernel and Win32 subsystem runtime for Linux.
- **`anyntctl` & `anynt-manager` ([manager/README.md](manager/README.md))**: Rust CLI and native Slint desktop manager for instances, COW snapshots, drives, and sessions.
- **`pntsetup` (`setup/`)**: Extracts Windows 11 ISO / ESD / WIM images directly into a Linux rootfs directory.
- **`pntview`, `pntgpu`, `pntsound` (`host/`, `driver/`)**: Optional Linux desktop viewer, Vulkan GPU server, and PipeWire/ALSA audio server.
- **Container Runtime ([container/README.md](container/README.md))**: Docker image and entrypoint for headless CLI, OverlayFS, and VNC desktop containers.

## License

AnyNT is free software licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). Windows binaries and Windows applications are not included and remain subject to their respective licenses.
