# Building AnyNT on LoongArch64 (Box64 + LBT Backend)

AnyNT runs unmodified Windows 11 x64 and 32-bit WOW64 programs on LoongArch64 Linux by embedding [Box64](https://github.com/ptitSeb/box64) (LA64 DynaRec + Loongson Binary Translation hardware extension) as an in-process static library (`libbox64_cpu.a`) behind `kernel/src/arch/la64_box64/trap_box64.cpp`.

## 1. Host Prerequisites

- **4 KiB Page-Size Linux Kernel**: Windows x64 binaries require 4 KiB page granularity (`getconf PAGESIZE` must print `4096`). Standard 16 KiB LoongArch64 kernels will fail to map Windows sections cleanly; install a 4 KiB LoongArch64 kernel (for example, AOSC OS `linux-kernel-*-4k`).
- **LBT Hardware Support (Recommended)**: Loongson-3A6000 and newer CPUs expose `lbt_x86` in `/proc/cpuinfo` (`HWCAP_LOONGARCH_LBT_X86`), which accelerates x86 flag computation and x87/FPU state inside Box64 DynaRec.
- **Build Tools**: `cmake >= 3.20`, `ninja`, `gcc`/`g++` (C++20), `pkg-config`, and optionally `vulkan-headers`/`libvulkan-dev` (for `pntgpu`), `libsdl2-dev` (for `pntview`), and `libpipewire-0.3-dev`/`libasound2-dev` (for `pntsound`).

## 2. Prepare Patched Box64 Source

All AnyNT-specific Box64 changes live in `kernel/src/arch/la64_box64/patches/box64-pocketnt-embed.patch` and are strictly guarded under `#ifdef BOX64_EMBED` (zero effect on standard Box64 builds):

```bash
git clone https://github.com/ptitSeb/box64.git /path/to/box64
cd /path/to/box64
git checkout e2738036495d00516e805ff6430075d83ec78b87
git apply /path/to/AnyNT/kernel/src/arch/la64_box64/patches/box64-pocketnt-embed.patch
```

The patch adds:
- Embedded CPU callbacks (`SYSCALL`, `IRETQ`, per-thread `suspend_doorbell` + `BRK 0x42` safepoints).
- LA64 DynaRec and interpreter fixes for unaligned 16-bit `LOCK` atomic instructions.
- Mode-safe WOW64 Heaven's Gate transitions (`CS=0x33 <-> CS=0x23`) for `jmp far`, `call far`, `retf`, and `iret_to_next`, plus `is32bits` block-lookup protection.
- Compact 4-level 48-bit jump table `(16, 16, 10, 6)`, lazy self-patching direct jump slots (`la64_next_lazy` / `LinkNextLazy`), and `runtime_workspace` tail `MADV_DONTNEED` reclamation (`8.4×–12.4×` lower per-process Box64 writable metadata footprint).

## 3. Build AnyNT on LoongArch64

### Option A: Single-Step In-Tree Build (Recommended)

Point `BOX64_ROOT` to the patched Box64 checkout; CMake builds `libbox64_cpu.a` and `anynt` together:

```bash
cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBOX64_ROOT=/path/to/box64
cmake --build build -j"$(nproc)"
```

### Option B: Prebuilt `libbox64_cpu.a` (Fast Kernel Rebuilds)

Build `box64-embed` once separately, then pass `-DBOX64_CPU_LIB` when configuring `kernel`:

```bash
cmake -S kernel/src/arch/la64_box64/box64-embed -B build-box64 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBOX64_ROOT=/path/to/box64
cmake --build build-box64 -j"$(nproc)"

# Optional standalone CPU engine unit tests (11/11 in both DynaRec & interpreter modes)
./build-box64/test_box64_cpu

cmake -S kernel -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBOX64_CPU_LIB="$(pwd)/build-box64/libbox64_cpu.a"
cmake --build build -j"$(nproc)"
```

## 4. Runtime Environment Variables

- `BOX64_DYNAREC=1` (default) / `0`: Toggle LA64 DynaRec vs interpreter mode for debugging.
- `BOX64_DYNAREC_STRONGMEM=1` (default): Memory ordering level for multi-threaded Windows code.
- `BOX64_LOG=0..3`: Box64 diagnostic verbosity.
- `POCKETNT_X86=0`: Disable 32-bit WOW64 support (enabled automatically when `SysWOW64\ntdll.dll` and `System32\wow64cpu.dll` exist in the rootfs).
