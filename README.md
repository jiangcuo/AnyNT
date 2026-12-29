# AnyNT

**Run unmodified Windows 11 x64 programs and desktops inside Linux — natively on x86_64, on LoongArch64 via Box64 LBT, and inside Docker containers — without KVM or a virtual machine.**

> **Notice (GPL-3.0 & Attribution):** AnyNT is an independent fork of [PocketNT](https://github.com/everettjf/PocketNT) (v0.2.9), licensed under [GNU GPL v3](LICENSE) (see [ADDITIONAL-TERMS.md](ADDITIONAL-TERMS.md)). AnyNT is not affiliated with or endorsed by the PocketNT project or its authors.

## What AnyNT Changes & Adds

Upstream PocketNT targets ARM64 Android phones. **AnyNT** extends the user-mode NT kernel to Linux servers, desktops, and containers across multiple CPU architectures while keeping changes modular for clean upstream merges:

- **Native x86_64 Linux Engine (`kernel/src/arch/x64_sud/trap_sud.cpp`, `kernel/src/arch/x64_sud/enter_sud.S`, `kernel/src/arch/x64_common.cpp`)**:
  - Executes unmodified Windows 11 x64 and **32-bit WOW64** binaries directly on x86_64 CPUs at native hardware speed — zero binary translation, zero KVM.
  - Intercepts Windows `syscall (0F 05)` instructions via Linux `PR_SET_SYSCALL_USER_DISPATCH` (SUD) with a per-thread selector and custom `SA_RESTORER` (`anynt_rt_sigreturn`) inside an always-allowed code window.
  - Maps the Windows TEB to `%gs` via `arch_prctl(ARCH_SET_GS)` while Linux glibc keeps its TLS in `%fs`.
- **LoongArch64 + Box64 LBT Engine (`kernel/src/arch/la64_box64/trap_box64.cpp`)**:
  - Runs Windows 11 x64 and **32-bit WOW64** programs and desktop on LoongArch64 Linux (4K page kernel) via embedded Box64 DynaRec + Loongson Binary Translation (LBT), with compact 4-level lazy jump tables (`8.4×–12.4×` lower translation metadata RAM).
- **MSYS2 / UCRT64 / ConPTY / `mintty` Support**:
  - Supports native Windows developer toolchains including MSYS2 UCRT64 (`gcc`/`g++` 16.2, `mingw32-make`, `bash`, `mintty`), headless `conhost.exe`, cross-process Cygwin `fork()` symlinks, pipe EOF signaling, `\Device\Null`, and cross-process handle refcounting.
- **Linux Desktop & Media Stack**:
  - **`pntgpu` (`driver/gpu/server.cpp`)**: Direct3D 9/11/12 over desktop Linux Vulkan (Mesa ANV / RADV / NVIDIA) without Android `AHardwareBuffer` dependencies.
  - **`pntsound` (`driver/sound/main.cpp`)**: Linux PipeWire and ALSA audio backends.
  - **`pntview` (`host/pntview/pntview.cpp`)**: Native Linux SDL2/Xvnc desktop viewer speaking the `win32k/host.cpp` framebuffer & input protocol, with headless screenshot and scripted UI testing support.
- **Win32 Credential UI Shim (`driver/credui/`)**:
  - Clean-room Win32 `pntwincredui.dll` replacing the UWP/XAML `CredentialUIBroker.exe` path so `mstsc.exe` and other apps can display native credential dialogs.
- **Win11 26H1 (Build 28000) x64 & WOW64 Support**:
  - Verified x64 ntdll/win32u ABI (`docs/porting/x64_abi_verified.md`), 3-layer WOW64 architecture (`docs/porting/x64_wow64_arch.md`), Build 28000 DirectComposition resource IDs, and x64 `NtUserRegisterClassExWOW` 16-bit `fnid` fix.
- **Linux Docker Container Runtime (`container/`)**:
  - Multi-stage `Dockerfile.x86_64` and `entrypoint.sh` supporting headless CLI execution, stateless read-only OverlayFS rootfs sharing (zero measurable overhead), and full VNC + Vulkan GPU Windows 11 desktop containers.

## Performance Highlights (x86_64 SUD)

Measured on Intel Core i5-12400 (6C/12T) comparing AnyNT (Windows 11 x64 + MSYS2 UCRT64 GCC 16.2) against native Debian 12 Linux (GCC 12.2) — see [docs/benchmarks.md](docs/benchmarks.md) for full details and KVM comparisons:

- **~27 ms cold startup** (`anynt --no-console`), ~100–200 MB RAM footprint, **~0% Docker OverlayFS overhead**.
- **94%–102% native CPU compute**: NIST SciMark 2.0 `100.5%–101.8%`, 12-thread CPU scaling `102.3%`, EEMBC CoreMark `94.1%`.
- **1.14×–1.27× single-TU compile speed**: C++20 STL (`1.265 s` vs `1.109 s`), 9.2 MB `sqlite3.c -O2` (`20.39 s` vs `16.44 s`), matching tuned KVM Windows 11 without NTFS/Defender/VBS overhead.

## Architecture Matrix

| Host Architecture | Execution Engine | Guest Architecture | GPU (D3D11) | Status |
| --- | --- | --- | --- | --- |
| **x86_64 Linux** | Native CPU + `PR_SET_SYSCALL_USER_DISPATCH` | Windows 11 x64 + 32-bit WOW64 | Mesa Vulkan (ANV/RADV) / WARP | Supported |
| **LoongArch64 Linux (4K)** | Embedded Box64 DynaRec + LBT | Windows 11 x64 + 32-bit WOW64 | Mesa RADV Vulkan / WARP | Supported |
| **ARM64 Android/Linux** | Upstream seccomp + `svc` (preserved) | Windows 11 ARM64 / Prism | Vulkan / AHardwareBuffer | Upstream |

## Quick Start (Linux)

### 1. Build Locally on Linux

On **x86_64 Linux**:

```bash
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

On **LoongArch64 Linux (4K kernel)**, patch Box64 with `kernel/src/arch/la64_box64/patches/box64-pocketnt-embed.patch` and pass `-DBOX64_ROOT=/path/to/box64` (see [docs/porting/la64_box64.md](docs/porting/la64_box64.md)):

```bash
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBOX64_ROOT=/path/to/box64
cmake --build build -j"$(nproc)"
```

This builds `anynt`, `pntsetup`, `pntgpu`, `pntsound`, and `pntview` in `build/`.

### 2. Prepare a Windows 11 x64 RootFS

Extract an official Windows 11 x64 ISO using `pntsetup` (you need your own valid Windows 11 license):

```bash
./build/pntsetup /path/to/win11_x64.iso /path/to/rootfs-x64
```

### 3. Run Windows Programs Directly

```bash
./build/anynt --root /path/to/rootfs-x64 cmd.exe /c ver
```

### 4. Run Inside Docker

See [container/README.md](container/README.md) for CLI mode, stateless OverlayFS mode, and full VNC + GPU desktop container instructions.

## License

AnyNT is free software licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). Windows binaries and Windows applications are not included and remain subject to their respective licenses.
