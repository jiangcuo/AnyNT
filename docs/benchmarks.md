# AnyNT Benchmarks (x86_64 Linux SUD vs Native Linux & KVM)

This report documents reproducible compilation, runtime, startup, and syscall benchmarks comparing unmodified Windows 11 x64 binaries running under **AnyNT** (`PR_SET_SYSCALL_USER_DISPATCH`, zero binary translation) against **native Linux** on the exact same machine, along with an engineering comparison against **Windows 11 KVM VMs**.

## Test Environment

| Component | Configuration |
| --- | --- |
| **CPU** | Intel Core i5-12400 (6 cores / 12 threads, x86_64) |
| **Memory** | 30 GiB RAM |
| **Host OS** | Proxmox VE / Debian 12 (x86_64 Linux) |
| **Native Linux Toolchain** | GCC / G++ 12.2.0 (`Debian 12.2.0-14+deb12u1`), GNU Make |
| **AnyNT Guest Environment** | Windows 11 26H1 (Build 28000.1719) x64 rootfs + MSYS2 UCRT64 GCC / G++ 16.2.0, `mingw32-make 4.4.1` |
| **Container Runtime** | Docker image `anynt:x86_64` with read-only `/rootfs` + `tmpfs` OverlayFS |

All timed benchmarks were run warm-cache (1 warmup + 2–3 measured runs, reporting median). Windows compilation times were measured in-session with `QueryPerformanceCounter` (QPC) to separate build time from AnyNT's cold-start cost (measured separately below).

---

## 1. Cold Startup & Container Footprint

One of AnyNT's biggest practical advantages over traditional KVM virtual machines is **millisecond-level cold startup** and **shared Linux page cache / filesystem**:

| Metric | AnyNT (Host / Docker) | Typical KVM Windows 11 VM |
| --- | :---: | :---: |
| **Cold process launch overhead** (`anynt --no-console`) | **~27 ms** | 15–40 s full OS boot |
| **Minimum memory footprint** | **~100–200 MB** (shared Linux page cache) | 4–8 GiB static guest RAM |
| **Container rootfs overhead** (Docker `tmpfs` OverlayFS) | **~0.0%** (`3.303 s` vs `3.306 s` on `sqlite3.c -O0`) | Requires VirtIO-FS / SMB / separate disk image |
| **Filesystem layer** | Direct host `ext4` / `tmpfs` (no NTFS, no Defender, no VBS) | NTFS + VirtIO-SCSI/blk + Windows Defender / VBS |

---

## 2. GCC / G++ Compilation Throughput (Lower is Better)

| Workload | Native Linux (GCC 12.2) | AnyNT Host (UCRT64 GCC 16.2) | Ratio (AnyNT / Linux) | Notes |
| --- | :---: | :---: | :---: | --- |
| **`cpp_stl_pure.cpp` (`-std=c++20 -O2`, compile + link)** | 1.109 s | **1.265 s** | **1.14×** (~88% native) | 15+ C++20 STL headers + template instantiation |
| **`sqlite3.c -O2 -c`** (9.2 MB, ~250k LOC) | 16.436 s | **20.392 s** | **1.24×** (~81% native) | Heavy optimization; GCC 16.2 runs heavier `-O2` passes than GCC 12.2 (863M vs 726M GGC) |
| **`sqlite3.c -O0 -c`** (9.2 MB, ~250k LOC) | 2.613 s | **3.306 s** | **1.27×** (~79% native) | Frontend parsing + I/O + assembly |
| **Docker `anynt-win11`: `sqlite3.c -O0 -c`** | 2.613 s | **3.303 s** | **1.26×** (0% container loss) | Writable `tmpfs` OverlayFS inside Docker |
| **25-TU C Project `-O2`, `make -j1`** | 2.604 s | **6.023 s** | **2.31×** | 26 `gcc` invocations (~80 Windows PE spawns) |
| **25-TU C Project `-O2`, `make -j6`** | 0.499 s | **1.405 s** | **2.81×** | **4.29×** parallel speedup vs `-j1` |
| **25-TU C Project `-O2`, `make -j12`** | 0.424 s | **1.282 s** | **3.03×** | **4.70×** parallel speedup vs `-j1` |
| **`hello.c -O2`** (tiny compile + link) | 0.024 s | **0.218 s** | **9.11×** | Pure short-process spawn (`gcc -> cc1 -> as -> collect2 -> ld`) |

---

## 3. Compiled Binary CPU Runtime Performance (Higher is Better)

Because AnyNT executes x86_64 Windows user-mode machine code directly on the host CPU with zero binary translation, pure compute workloads run at **native bare-metal speed**:

| Standard Benchmark | Native Linux ELF (GCC 12.2) | AnyNT Windows PE (GCC 16.2) | AnyNT / Linux |
| --- | :---: | :---: | :---: |
| **NIST SciMark 2.0 (`-O2` Composite, MFLOPS)** | 3584.30 | **3649.83** | **101.8%** |
| **NIST SciMark 2.0 (`-O3` Composite, MFLOPS)** | 4574.63 | **4597.19** | **100.5%** |
| └ `-O3` LU / Sparse / FFT / SOR / MonteCarlo | 10272 / 5031 / 3393 / 3176 / 1001 | **10058 / 5024 / 3771 / 3128 / 1004** | 97.9% – 111.1% |
| **Multi-thread CPU Scaling — 1T (`-O3`, Miter/s)** | 374.24 | **367.93** | **98.3%** |
| **Multi-thread CPU Scaling — 6T (`-O3`, Miter/s)** | 2035.19 | **2025.05** | **99.5%** |
| **Multi-thread CPU Scaling — 12T (`-O3`, Miter/s)** | 3433.22 | **3512.15** | **102.3%** (9.55× scaling) |
| **EEMBC CoreMark (`-O2`, 400k iters, Validated)** | 39,946.7 | **37,589.3** | **94.1%** |
| **EEMBC CoreMark (`-O3`, 400k iters, Validated)** | 37,766.7 | **35,438.0** | **93.8%** |

> The ~6% difference on CoreMark reflects Win64 vs SysV x86_64 calling conventions (4 vs 6 register arguments + 32-byte shadow space) and GCC 16 vs GCC 12 codegen on function-call-heavy kernels rather than AnyNT runtime overhead.

---

## 4. Microbenchmarks & Bottleneck Analysis

| Operation | Native Linux | AnyNT (Win32) | Ratio | Root Cause |
| --- | :---: | :---: | :---: | --- |
| User-mode time read (`vDSO` vs `KUSER_SHARED_DATA`) | 13.1 ns | **2.1 ns** | 0.16× (faster) | Direct shared-page memory load |
| Kernel syscall (`getpid` vs `NtQueryPerformanceCounter`) | 74.5 ns | **985.6 ns** | **13.2×** | Each NT syscall traps via Linux SUD `SIGSYS` + `rt_sigreturn` |
| File `open + close` | 728.5 ns | **5493.3 ns** | **7.5×** | NT path resolution + case-insensitive lookup + `SIGSYS` |
| Thread `create + join` | 13.8 µs | **57.6 µs** | **4.2×** | Win32 thread/TEB setup |
| Spawn `gcc --version` (10× avg) | 15.4 ms (`bash`) | **29.2 ms** (`cmd`) / **95.1 ms** (`MSYS2 bash`) | **1.9×** / **6.2×** | Win32 `CreateProcess` ~29 ms; MSYS2 Cygwin `fork()` emulation adds ~66 ms |

### Practical Takeaways

1. **Comparable to (or faster than) KVM Windows 11 for real builds**: Even on bare-metal Windows 11, MSYS2/MinGW builds are typically 1.5×–2.0× slower than native Linux due to `CreateProcess`, NTFS small-file metadata, and Windows Defender scanning; inside KVM, VirtIO random I/O and optional VBS add another 10%–30%+. Because AnyNT runs directly on Linux `ext4`/`tmpfs` with zero NTFS/Defender/VBS tax, real compilation throughput (1.14×–1.27× single-TU, 2.3×–3.0× multi-TU) matches tuned KVM Windows 11 while starting in **~27 ms** inside a lightweight Docker container.
2. **Avoid heavy `SIGSYS` or `bash fork()` loops**: Prefer native Win32 build drivers (`mingw32-make`, `ninja`, direct `ucrt64\bin\gcc.exe`) over MSYS2 `bash` shell loops when building large multi-file projects (3.3× lower per-process spawn latency).
3. **Where KVM still wins**: Tight NT-syscall-bound workloads (millions of `syscall`s/sec, where KVM stays inside guest Ring 0 without VM-Exit at ~150–300 ns vs AnyNT's ~986 ns `SIGSYS`) and workloads requiring Windows kernel drivers.
