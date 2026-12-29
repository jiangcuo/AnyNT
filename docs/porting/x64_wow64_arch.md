# AnyNT x64 Architecture Split & 32-bit WOW64 Implementation Notes

This document records the architecture split under `kernel/src/arch/` and the
exact Windows 11 x64 WOW64 (`wow64.dll` / `wow64cpu.dll`) ABI details verified
on Linux x86_64 (native SUD) so that both x86_64 SUD and LoongArch64 Box64
share one clean codebase with zero merge conflicts.

## 1. 3-Layer Code Organization

```text
kernel/src/
├── trap.cpp, enter.S                  # Upstream ARM64 (untouched for clean upstream merges)
├── boot.cpp, image.cpp, vm.cpp, nt/   # Shared NT kernel + shared x64/WOW64 policy
└── arch/
    ├── x64_common.hpp                 # Shared Windows x64 ABI constants, Context ops, backend hooks
    ├── x64_common.cpp                 # Shared x64 + WOW64 stack growth, TEB TID, suspend/resume,
    │                                  #   exception/APC/callback frame builders, create/exit thread
    ├── x64_sud/                       # Native x86_64 Linux SUD + FSGSBASE + CS=0x23 compat backend
    │   ├── trap_sud.cpp
    │   └── enter_sud.S
    └── la64_box64/                    # LoongArch64 Box64 (+ LBT) embedded CPU backend
        └── trap_box64.cpp
```

### Shared Backend Contract (`x64_common.hpp`)

Each x64 host backend only implements:
- `Call` register accessors (`sp`, `arg`, `arg_safe`, `set_return`, `frame_pointer`, `return_address`)
- `context_from_uc` / `context_to_uc` (preserving `SegCs = 0x23` vs `0x33` when `g_wow` is active)
- `raise_exception` / `deliver_apc` / `user_callback` / `guest_call` / `NtCallbackReturn`
- `trap_init` / `trap_report_init` / `trap_thread_init` / `run_initial_thread` / `exit_current_thread`
- 4 tiny hooks called by `x64_common.cpp`: `x64_backend_request_stop`, `x64_backend_prepare_exit`, `x64_backend_on_thread_start`, `x64_backend_host_stack_size`

## 2. Shared x64 WOW64 Mechanics (Applies to Both x86_64 SUD & LoongArch64 Box64)

1. **Detection (`kernel/src/image.cpp`)**:
   - `x86_allowed()` checks `C:\Windows\SysWOW64\ntdll.dll` and `C:\Windows\System32\wow64cpu.dll` (respecting `POCKETNT_X86=0`).
   - `ImageInfo::runs()` accepts `IMAGE_FILE_MACHINE_I386` whenever `g_wow` is true.
2. **Process & Thread Init (`kernel/src/boot.cpp`)**:
   - `WOW64INFO.NativeMachine` (`peb32 + 0x810`) is set to `IMAGE_FILE_MACHINE_AMD64` (`0x8664`).
   - `LdrSystemDllInitBlock` (`0x128` bytes on Win11 26H1 x64 `ntdll.dll`) uses the same offsets (`+0x08` delta, `+0x18..+0x50` 8 shared `ntdll32` exports).
   - `WOW64_CPURESERVED` at `TEB64 + 0x1488` (`TlsSlots[1]`) holds `{Flags:u16, Machine:u16}` followed by `0x2CC`-byte `WOW64_CONTEXT`.
3. **`wow64cpu.dll` Below 4 GiB (`kernel/src/nt/file.cpp`)**:
   - `wow64cpu.dll` exports `BTCpuGetBopCode()`, returning either `WOW64SVC` (`+0x3010`) or `W64SVC` (`+0x7000`), which `wow64.dll` stores in the 32-bit `TEB32->WOW32Reserved` (`FS:[0xC0]`).
   - `W64SVC` contains `ea <reloc64 at +0x7001>` initialized to `0x0000003480007009` with a `DIR64` relocation from preferred base `0x180000000`. When relocated to any address `base < 0x100000000`, `0x0000003480007009 + (base - 0x180000000)` becomes `(0x0033 << 32) | (base + 0x7009)`, producing `jmp far 0x0033:(base+0x7009)`.
   - Therefore `nt/file.cpp` forces `zero_bits = 0x7FFFFFFF` when mapping `wow64cpu.dll` in WOW64 processes.
4. **32-bit Exception Dispatch (`Wow64PrepareForException`)**:
   - `raise_exception()` MUST push the `KiUserExceptionDispatcher` frame onto the **faulting stack (`ctx.Rsp`, i.e., the 32-bit stack when `CS=0x23`)**, while setting `SegCs = 0x33` in the trap context and keeping `SegCs = 0x23` and `Rsp = esp32` inside the saved `CONTEXT`.
   - `ntdll!KiUserExceptionDispatcher` invokes `wow64!Wow64PrepareForException`, which computes `ContextRecord->Rsp - current_rsp`, copies that exception frame from the 32-bit stack onto `R14` (the 64-bit stack), switches `RSP` to `R14`, and hands off to `wow64cpu!BTCpuResetToConsistentState`.
5. **Live 32-bit `SuspendThread` + `GetThreadContext` / `SetThreadContext` (`kernel/src/nt/process.cpp`)**:
   - `NtQueryInformationThread(ThreadWow64Context = 0x1D)` and `NtSetInformationThread(0x1D)` inspect `thread_context(*th, live)`: if the target thread is currently stopped in 32-bit mode (`live.SegCs == 0x23`), they read/write directly against the live 64-bit trap context (preserving `SegCs = 0x23` in `x64_merge_context`) instead of returning stale `WOW64_CPURESERVED` values.
6. **System Info (`kernel/src/nt/system.cpp`)**:
   - `SystemSupportedProcessorArchitectures` (`0xB5`/`0xE6`) clears the `Process` bit (`0x80000`) on `AMD64` (`0x00078664`) when `wow == true`, so `IsWow64Process2` reports `processMachine = 0x014C`, `nativeMachine = 0x8664`.

## 3. Native x86_64 SUD 32-bit Compat Mode (`kernel/src/arch/x64_sud/`)

- **1 MiB-Aligned `SignalTls` Altstack Pool**: Each signal stack slot (`512` slots, `1 MiB` aligned) stores `{host_fsbase, teb64, teb32, sud_selector, is_wow}` at offset `0`. On any signal entry (`SIGSYS`, `SIGSEGV`/`SIGTRAP`/..., `SIGUSR1`, `SIGUSR2`), `enter_sud.S` computes `%rsp & ~0xFFFFF` to recover TLS even if `GS.base` was zeroed by `wow64cpu.dll`'s `mov gs, 0x2b`!
- **Atomic Signal Exit Ordering**: On returning to guest in `enter_sud.S` (inside `[anynt_sud_allow_start, anynt_sud_allow_end)`):
  1. Heal `GS.base = teb64` via `wrgsbase`.
  2. Set `t_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK` while `FS.base` is still valid.
  3. When `is_wow != 0`: load `DS = ES = FS = 0x2B` (Linux flat 4 GiB `__USER_DS` — required because a NULL `FS=0` selector faults in `CS=0x23` even when `FS.base` is set), then `wrfsbase(teb32)`.
  4. Execute `rt_sigreturn` (`syscall 15`) which restores `CS=0x23` or `CS=0x33` atomically; Linux 6.x preserves `FS=0x2B` + `FS.base=TEB32` across signals and context switches.
- **`wow64cpu.dll` `mov fs, 0x53` `#GP` Emulation**: With `KUSER_SHARED_DATA.ProcessorFeatures[22]` (`PF_RDWRFSGSBASE_AVAILABLE`) kept `0`, `wow64cpu.dll`'s slow-reset path executes `mov gs, 0x2b` followed by `41 8E E0` (`mov fs, r8d` with `0x53`), raising `#GP`. `trap_sud.cpp`'s `match_mov_fs_insn()` skips the instruction, and `enter_sud.S` heals both `GS.base = TEB64` and `FS=0x2B / FS.base = TEB32` before returning to guest.

## 4. LoongArch64 Box64 32-bit WOW64 (`kernel/src/arch/la64_box64/`)

Because all shared WOW64 policy lives in `kernel/src/{image,boot,sxs,nt/file,nt/process,nt/system}.cpp` and `kernel/src/arch/x64_common.cpp`, 32-bit WOW64 on LoongArch64 only requires the Box64 embedded CPU hooks in `trap_box64.cpp` + `box64-embed` (see [la64_box64.md](la64_box64.md)):
- **Mode-Safe Heaven's Gate (`CS=0x33 <-> CS=0x23`)**: `FF /5` (`jmp far`), `FF /3` (`call far`), `0xCA`/`0xCB` (`retf`), and `iret_to_next` switch `emu->segs[_CS]` cleanly between `0x33` (64-bit) and `0x23` (32-bit) in both the Box64 interpreter and LA64 DynaRec, with `fastDBGetBlock_embed` guarding `is32bits` on block lookup.
- **TEB32 Segment Mapping**: `trap_box64.cpp` initializes `fs_base = th->teb + kWowTeb` for WOW64 threads; `mov fs, 0x53` preserves `fs_base = TEB32` and `mov gs, 0x2b` preserves `gs_base = TEB64`.
- **Exception, Callback, and Context Parity**: `box64_cpu_get_regs` reports `seg_cs = 0x23` while executing 32-bit code, `context_to_uc` preserves `CS=0x23` when `g_wow` is active, and `raise_exception` / `deliver_apc` / `user_callback` / `guest_call` force `CS=0x33` when entering 64-bit `ntdll.dll` dispatchers. Both `SysWOW64` utilities and 32-bit installers (such as NSIS) run end-to-end under DynaRec + LBT.
