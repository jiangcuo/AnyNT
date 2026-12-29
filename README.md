# AnyNT

**Run unmodified Windows 11 x64 programs and desktops inside Linux — natively on x86_64, on LoongArch64 via Box64 LBT, and inside Docker containers — without KVM or a virtual machine.**

> **Notice (GPL-3.0 & Attribution):** AnyNT is an independent fork of [PocketNT](https://github.com/everettjf/PocketNT) (v0.2.9), licensed under [GNU GPL v3](LICENSE) (see [ADDITIONAL-TERMS.md](ADDITIONAL-TERMS.md)). AnyNT is not affiliated with or endorsed by the PocketNT project or its authors.

## What AnyNT Changes & Adds

Upstream PocketNT targets ARM64 Android phones. **AnyNT** extends the user-mode NT kernel to Linux servers, desktops, and containers across multiple CPU architectures while keeping changes modular for clean upstream merges:

- **Native x86_64 Linux Engine (`kernel/src/trap_x64_sud.cpp`, `kernel/src/enter_x64.S`)**:
  - Executes unmodified Windows 11 x64 binaries directly on x86_64 CPUs at native hardware speed — zero binary translation, zero KVM.
  - Intercepts Windows `syscall (0F 05)` instructions via Linux `PR_SET_SYSCALL_USER_DISPATCH` (SUD) with a per-thread selector and custom `SA_RESTORER` (`anynt_rt_sigreturn`) inside an always-allowed code window.
  - Maps the Windows TEB to `%gs` via `arch_prctl(ARCH_SET_GS)` while Linux glibc keeps its TLS in `%fs`.
- **LoongArch64 + Box64 LBT Engine (`kernel/src/trap_x64.cpp`)**:
  - Runs Windows 11 x64 programs and desktop on LoongArch64 Linux (4K page kernel) via embedded Box64 DynaRec + Loongson Binary Translation (LBT).
- **Linux Desktop & Media Stack**:
  - **`pntgpu` (`driver/gpu/server.cpp`)**: Direct3D 11 over desktop Linux Vulkan (Mesa ANV / RADV / NVIDIA) without Android `AHardwareBuffer` dependencies.
  - **`pntsound` (`driver/sound/main.cpp`)**: Linux PipeWire and ALSA audio backends.
  - **`pntview` (`host/pntview/pntview.cpp`)**: Native Linux SDL2/Xvnc desktop viewer speaking the `win32k/host.cpp` framebuffer & input protocol, with headless screenshot and scripted UI testing support.
- **Win32 Credential UI Shim (`driver/credui/`)**:
  - Clean-room Win32 `pntwincredui.dll` replacing the UWP/XAML `CredentialUIBroker.exe` path so `mstsc.exe` and other apps can display native credential dialogs.
- **Win11 26H1 (Build 28000) x64 Support**:
  - Verified x64 ntdll/win32u ABI (`docs/porting/x64_abi_verified.md`), Build 28000 DirectComposition resource IDs, and x64 `NtUserRegisterClassExWOW` 16-bit `fnid` fix.
- **Linux Docker Container Runtime (`container/`)**:
  - Multi-stage `Dockerfile.x86_64` and `entrypoint.sh` supporting headless CLI execution, stateless read-only OverlayFS rootfs sharing, and full VNC + Vulkan GPU Windows 11 desktop containers.

## Architecture Matrix

| Host Architecture | Execution Engine | Guest Architecture | GPU (D3D11) | Status |
| --- | --- | --- | --- | --- |
| **x86_64 Linux** | Native CPU + `PR_SET_SYSCALL_USER_DISPATCH` | Windows 11 x64 | Mesa Vulkan (ANV/RADV) / WARP | Supported |
| **LoongArch64 Linux (4K)** | Embedded Box64 DynaRec + LBT | Windows 11 x64 | Mesa RADV Vulkan / WARP | Supported |
| **ARM64 Android/Linux** | Upstream seccomp + `svc` (preserved) | Windows 11 ARM64 / Prism | Vulkan / AHardwareBuffer | Upstream |

## Quick Start (x86_64 Linux)

### 1. Build Locally on Linux

```bash
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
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
