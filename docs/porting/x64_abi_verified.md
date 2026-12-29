# Verified Windows 11 x64 (Build 28000 / 26H1) Rootfs & ntdll/win32u ABI

Generated on LoongArch64 host `loong` (`7.1.13-aosc-main-4k`, 4096-byte page size) directly from the unpacked rootfs at `/root/pocketnt-la64/rootfs-x64/`.

---

## 1. Windows Image & Rootfs Metadata

- **Source ISO**: `/mnt/pve/nfs/template/iso/zh-cn_windows_11_business_editions_version_26h1_updated_march_2026_x64_dvd_d6bda57b.iso`
- **Edition Unpacked**: Index `3` — `Professional` (`Windows 11 专业版`, `zh-CN`, WIM Arch `9` = AMD64, Build `28000`, `Client`)
- **Unpacked Size**: `4.6 GiB` (4,800,032,469 bytes extracted, verified `ok` by `pntsetup`)
- **SysWOW64 Present**: **Yes** (`Windows/SysWOW64/` unpacked with 32-bit `PE32` Intel i386 binaries, e.g., `SysWOW64/ntdll.dll` machine `0x014c`, `10.0.28000.1643`, and `SysWOW64/comctl32.dll`)
- **UUS / WinSxS / Registry**: `Windows/UUS/amd64/{UusBrain,wuapicore,wupscore,wutrust}.dll`, `Windows/System32/comctl32.dll` (`6.10.28000.1643`, v6 from WinSxS `amd64_microsoft.windows.common-controls`), `Windows/System32/config/{DEFAULT,SAM,SECURITY,SOFTWARE,SYSTEM}` present.

### Verified Core PE Files

| File | Size | Machine | PE Magic | FileVersion |
|---|---:|---|---|---|
| `Windows/System32/ntdll.dll` | 2,497,216 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1643` |
| `Windows/System32/win32u.dll` | 170,944 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1643` |
| `Windows/System32/kernel32.dll` | 836,272 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1516` |
| `Windows/System32/cmd.exe` | 348,160 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1643` |
| `Windows/System32/user32.dll` | 1,881,568 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1643` |
| `Windows/System32/shell32.dll` | 7,782,096 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1643` |
| `Windows/System32/comctl32.dll` | 2,712,992 | `0x8664` (AMD64) | `0x20b` (PE32+) | `6.10.28000.1643` |
| `Windows/explorer.exe` | 3,203,768 | `0x8664` (AMD64) | `0x20b` (PE32+) | `10.0.28000.1719` |
| `Windows/SysWOW64/ntdll.dll` | 1,817,192 | `0x014c` (i386) | `0x10b` (PE32) | `10.0.28000.1643` |

*(Note for `kernel/src/boot.hpp` / `sxs.cpp`: this rootfs is Build `28000` (26H1), `comctl32.dll` is `6.10.28000.1643`.)*

---

## 2. Syscall Stubs (`ntdll.dll` & `win32u.dll`)

### Exact Byte Pattern (100% Uniform Across All Syscall Stubs)

- **`ntdll.dll`**: **489** `Nt*` exports match `4C 8B D1 B8 <u32 ssn>`, SSN range `0x0000` (`NtAccessCheck`) .. `0x01E9` (`NtWaitLowEventPair`).
  - The only 6 non-matching `Nt*` exports are user-mode helpers/forwarders: `NtGetTickCount`, `NtQuerySystemTime`, `NtdllDefWindowProc_A/W`, `NtdllDialogWndProc_A/W`.
- **`win32u.dll`**: **1,482** `Nt*` exports match `4C 8B D1 B8 <u32 ssn>`, SSN range `0x1000` (`NtUserGetThreadState`) .. `0x15C9` (`NtUserSetWindowLongPtr`).
  - 47 deprecated/removed `Nt*` exports in `win32u.dll` alias RVA `0x1010` (`NtUserYieldTask` stub returning 0).
- **100% of all 489 + 1,482 = 1,971 stubs** share the exact 24-byte sequence (padded to 32 bytes):

```asm
; Example: ntdll!NtClose (RVA 0x15f100, VA 0x18015f100)
+0x00: 4c 8b d1                    mov    r10, rcx
+0x03: b8 <ssn:u32>                mov    eax, 0xf
+0x08: f6 04 25 08 03 fe 7f 01     test   byte ptr [0x7ffe0308], 0x1
+0x10: 75 03                       jne    +0x15
+0x12: 0f 05                       syscall
+0x14: c3                          ret
+0x15: cd 2e                       int    0x2e
+0x17: c3                          ret
+0x18: 0f 1f 84 00 00 00 00 00     nop    dword ptr [rax + rax]
```

### Critical Requirements for `syscall.cpp` & `trap_x64.cpp`

1. **SSN Extraction**: Match bytes `[0..3] == {0x4C, 0x8B, 0xD1, 0xB8}` and read `u32 ssn = *(u32*)(va + 4)`. (Verify `va[0x12] == 0x0F && va[0x13] == 0x05` optionally.)
2. **`KUSER_SHARED_DATA` (`0x7FFE0000`)**:
   - **`[0x7FFE0308]` (`SystemCall`)**: Bit 0 **MUST be `0`** so every stub executes `0F 05` (`syscall`) rather than `CD 2E` (`int 0x2e`).
   - **`NtGetTickCount`** reads `u64` from `[0x7FFE0320]` (`TickCountQuad`) and `u32` from `[0x7FFE0004]` (`TickCountMultiplier`), returning `(TickCountQuad * TickCountMultiplier) >> 24`.
   - **`NtQuerySystemTime`** reads `u64` from `[0x7FFE0014]` (`SystemTime`).
3. **x64 Windows Syscall Calling Convention (at `0F 05`)**:
   - `RAX` = 32-bit SSN
   - `R10` = arg 0 (copied from `RCX` by `mov r10, rcx`, since `syscall` clobbers `RCX` on real x64)
   - `RDX` = arg 1
   - `R8`  = arg 2
   - `R9`  = arg 3
   - `[RSP + 0x28 + (i - 4) * 8]` = arg `i` for `i >= 4` (`[RSP + 0x00]` is the caller's return address pushed by `call NtXxx`, `[RSP + 0x08..0x27]` is the 32-byte shadow space).
   - Return value (`NTSTATUS`) in `RAX`. `RIP` after `box64_syscall_fn` resumes at `+0x14` (`ret`) unless the syscall replaced `RIP` (e.g., `NtContinue`, `NtContinueEx`, `NtCallbackReturn`, `NtRaiseException`, APC delivery).

### Sample Verified SSNs (Build 28000.1643)

| Service (`ntdll.dll`) | SSN (Hex) | SSN (Dec) | RVA |
|---|---:|---:|---|
| `NtWaitForSingleObject` | `0x0004` | 4 | `0x0015efa0` |
| `NtCallbackReturn` | `0x0005` | 5 | `0x0015efc0` |
| `NtReadFile` | `0x0006` | 6 | `0x0015efe0` |
| `NtWriteFile` | `0x0008` | 8 | `0x0015f020` |
| `NtClose` | `0x000f` | 15 | `0x0015f100` |
| `NtAllocateVirtualMemory` | `0x0018` | 24 | `0x0015f220` |
| `NtQueryInformationProcess` | `0x0019` | 25 | `0x0015f240` |
| `NtFreeVirtualMemory` | `0x001e` | 30 | `0x0015f2e0` |
| `NtQueryVirtualMemory` | `0x0023` | 35 | `0x0015f380` |
| `NtMapViewOfSection` | `0x0028` | 40 | `0x0015f420` |
| `NtUnmapViewOfSection` | `0x002a` | 42 | `0x0015f460` |
| `NtTerminateProcess` | `0x002c` | 44 | `0x0015f4a0` |
| `NtOpenFile` | `0x0033` | 51 | `0x0015f580` |
| `NtDelayExecution` | `0x0034` | 52 | `0x0015f5a0` |
| `NtQuerySystemInformation` | `0x0036` | 54 | `0x0015f5e0` |
| `NtContinue` | `0x0043` | 67 | `0x0015f780` |
| `NtQueueApcThread` | `0x0045` | 69 | `0x0015f7c0` |
| `NtYieldExecution` | `0x0046` | 70 | `0x0015f7e0` |
| `NtCreateSection` | `0x004a` | 74 | `0x0015f860` |
| `NtProtectVirtualMemory` | `0x0050` | 80 | `0x0015f920` |
| `NtResumeThread` | `0x0052` | 82 | `0x0015f960` |
| `NtTerminateThread` | `0x0053` | 83 | `0x0015f980` |
| `NtCreateFile` | `0x0055` | 85 | `0x0015f9c0` |
| `NtWaitForMultipleObjects` | `0x005b` | 91 | `0x0015fa70` |
| `NtContinueEx` | `0x00a5` | 165 | `0x001603b0` |
| `NtCreateThreadEx` | `0x00c9` | 201 | `0x00160830` |
| `NtCreateUserProcess` | `0x00d1` | 209 | `0x00160930` |
| `NtGetContextThread` | `0x00fb` | 251 | `0x00160e70` |
| `NtRaiseException` | `0x0175` | 373 | `0x00161db0` |
| `NtRaiseHardError` | `0x0176` | 374 | `0x00161dd0` |
| `NtSetContextThread` | `0x019b` | 411 | `0x00162270` |
| `NtSuspendThread` | `0x01d0` | 464 | `0x00162910` |
| `NtTestAlert` | `0x01d4` | 468 | `0x00162990` |

| Sample Service (`win32u.dll`) | SSN (Hex) | SSN (Dec) | RVA |
|---|---:|---:|---|
| `NtUserGetThreadState` | `0x1000` | 4096 | `0x00001290` |
| `NtUserPeekMessage` | `0x1001` | 4097 | `0x000012b0` |
| `NtUserGetKeyState` | `0x1002` | 4098 | `0x000012d0` |
| `NtUserInvalidateRect` | `0x1003` | 4099 | `0x000012f0` |
| `NtUserGetMessage` | `0x1004` | 4100 | `0x00001310` |
| `NtGdiBitBlt` | `0x1006` | 4102 | `0x00001350` |
| `NtUserGetDC` | `0x1008` | 4104 | `0x00001390` |
| `NtUserTranslateMessage` | `0x100b` | 4107 | `0x000013f0` |
| `NtUserPostMessage` | `0x100d` | 4109 | `0x00001430` |
| `NtUserDispatchMessage` | `0x1031` | 4145 | `0x000018b0` |
| `NtUserShowWindow` | `0x1052` | 4178 | `0x00001cd0` |
| `NtUserCreateWindowEx` | `0x106f` | 4207 | `0x00002070` |
| `NtUserDestroyWindow` | `0x1095` | 4245 | `0x00002530` |

---

## 3. Verified x64 `CONTEXT` Layout (`sizeof == 0x4D0`)

Directly verified from `ntdll!RtlCaptureContext` (`0x180126d80`) and `ntdll!RtlRestoreContext` (`0x1801271e0..0x1801272f9`):

| Offset | Size | Field | Notes |
|---|---:|---|---|
| `0x000..0x02F` | 48 | `P1Home .. P6Home` | Scratch/home space (reused by `KiUserApcDispatcher` & `KiUserExceptionDispatcher`!) |
| `0x030` | 4 | `ContextFlags` | `CONTEXT_AMD64=0x00100000`, `CONTROL=0x1`, `INTEGER=0x2`, `SEGMENTS=0x4`, `FLOATING_POINT=0x8`, `DEBUG=0x10`, `FULL=0x10000B`, `ALL=0x10001F` |
| `0x034` | 4 | `MxCsr` | Default `0x1F80` |
| `0x038` | 2 | `SegCs` | **MUST be `0x0033` (ring-3 64-bit CS)** — see Box64 `iretq` note below! |
| `0x03A` | 2 | `SegDs` | `0x002B` |
| `0x03C` | 2 | `SegEs` | `0x002B` |
| `0x03E` | 2 | `SegFs` | `0x0053` |
| `0x040` | 2 | `SegGs` | `0x002B` |
| `0x042` | 2 | `SegSs` | **MUST be `0x002B` (ring-3 SS)** — see Box64 `iretq` note below! |
| `0x044` | 4 | `EFlags` | Default `0x00000202` |
| `0x048..0x077` | 48 | `Dr0, Dr1, Dr2, Dr3, Dr6, Dr7` | Debug registers |
| `0x078` | 8 | `Rax` | |
| `0x080` | 8 | `Rcx` | |
| `0x088` | 8 | `Rdx` | |
| `0x090` | 8 | `Rbx` | |
| `0x098` | 8 | `Rsp` | |
| `0x0A0` | 8 | `Rbp` | |
| `0x0A8` | 8 | `Rsi` | |
| `0x0B0` | 8 | `Rdi` | |
| `0x0B8` | 8 | `R8` | |
| `0x0C0` | 8 | `R9` | |
| `0x0C8` | 8 | `R10` | |
| `0x0D0` | 8 | `R11` | |
| `0x0D8` | 8 | `R12` | |
| `0x0E0` | 8 | `R13` | |
| `0x0E8` | 8 | `R14` | |
| `0x0F0` | 8 | `R15` | |
| `0x0F8` | 8 | `Rip` | |
| `0x100..0x2FF` | 512 | `FltSave` (`XMM_SAVE_AREA32`) | `fxsave`/`fxrstor`; `MxCsr` at `+0x118`, `Xmm0..Xmm15` at `+0x1A0..+0x29F` (`Xmm6` at `+0x200`) |
| `0x300..0x4CF` | 464 | `VectorRegister[26]` + `VectorControl` + `DebugControl` + `LastBranch*` | Total `sizeof(CONTEXT) == 0x4D0` |

### CRITICAL CATCH: `RtlRestoreContext` Executes User-Mode `iretq` (`48 CF`)!

Verified at `0x18012716d..0x1801272f9`:
- When `(ContextFlags & 0xFFFFFF3F) == 0x0010000F` (`CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT`), `RtlRestoreContext` restores FPU/XMM via `fxrstor [rcx+0x100]`, builds an `iretq` frame `[Rip, SegCs, EFlags, Rsp, SegSs]` on the stack, restores all GPRs, and executes **`48 CF` (`iretq`)**.
- Otherwise (e.g., if `ContextFlags == 0x10000B` without `CONTEXT_SEGMENTS`, or `CONTEXT_DEBUG_REGISTERS` is set), `RtlRestoreContext` calls `ZwContinue(Context, FALSE)` instead.
- **Box64 compatibility (`box64/src/emu/x64run.c:1793` & `dynarec_la64_00_3.c:698`)**:
  - Box64 **does** implement `0xCF` (`iretq`), **AND checks**:
    - `(new_cs & 3) == 3` (otherwise emits `SIGSEGV` GPF!)
    - `new_cs != 0x23` (`0x23` switches Box64 to 32-bit mode; 64-bit mode requires `0x33`!)
    - `new_ss != 0 && (new_ss & 3) == 3` (otherwise emits `SIGSEGV` GPF!)
  - **Action for `@box64-cpu` & `@kernel-x64`**:
    1. `@box64-cpu`: initialize `emu->segs[_CS] = 0x33`, `emu->segs[_SS] = 0x2B`, `emu->segs[_DS] = 0x2B`, `emu->segs[_ES] = 0x2B`, `emu->segs[_FS] = 0x53`, `emu->segs[_GS] = 0x2B` in `box64_cpu_create_thread` so `RtlCaptureContext` captures valid selectors.
    2. `@kernel-x64`: always populate `SegCs = 0x33, SegDs = 0x2B, SegEs = 0x2B, SegFs = 0x53, SegGs = 0x2B, SegSs = 0x2B` in every `CONTEXT` constructed by the kernel (`raise_exception`, `deliver_apc`, `thread_context`, initial thread context).

---

## 4. Verified Disassembly & Layouts of ntdll Entry Points / Dispatchers

### 4.1 `LdrInitializeThunk` (`RVA 0x0ce9a0`, `VA 0x1800ce9a0`)

```asm
1800ce9a0 <LdrInitializeThunk>:
1800ce9a0: 40 53                 push   rbx
1800ce9a2: 48 83 ec 20           sub    rsp, 0x20
1800ce9a6: 48 8b d9              mov    rbx, rcx            ; RBX = PCONTEXT
1800ce9a9: e8 1a 00 00 00        call   0x1800ce9c8         ; LdrpInitialize(RCX=PCONTEXT, RDX=NtdllBase)
1800ce9ae: b2 01                 mov    dl, 0x1             ; TestAlert = TRUE
1800ce9b0: 48 8b cb              mov    rcx, rbx            ; ContextRecord = PCONTEXT
1800ce9b3: e8 c8 0d 09 00        call   0x18015f780         ; ZwContinue(PCONTEXT, TRUE)
1800ce9b8: 8b c8                 mov    ecx, eax
1800ce9ba: e8 31 be f7 ff        call   0x18004a7f0         ; RtlRaiseStatus
```

- **Entry Register Contract**:
  - `RIP` = `LdrInitializeThunk`
  - `RCX` = `PCONTEXT` (address of initial `CONTEXT` struct placed on the thread's stack, whose `Rip = RtlUserThreadStart`, `Rcx = StartRoutine`, `Rdx = StartParameter`, `Rsp = initial_rsp`)
  - `RDX` = `NtdllBase` (verified in `LdrpInitialize` at `0x1800ce9d9: mov rbx, rdx; mov rdi, rcx`)
  - `GS_BASE` = `TEB` (`gs:[0x30] == TEB`, `gs:[0x60] == PEB`)
- **Entry Stack Alignment**:
  - Prologue does `push rbx` (-8) + `sub rsp, 0x20` (-32) = -0x28 before `call LdrpInitialize`.
  - Therefore **`RSP % 16 == 8`** on entry (e.g., place `CONTEXT` 16-byte aligned on stack, then set `RSP = align_down(ctx_addr, 16) - 0x28` so `(RSP - 0x28) % 16 == 0` right before `call LdrpInitialize`).

---

### 4.2 `RtlUserThreadStart` (`RVA 0x086950`, `VA 0x180086950`)

```asm
180086950 <RtlUserThreadStart>:
180086950: 48 83 ec 58           sub    rsp, 0x58
180086954: 4c 8b c9              mov    r9, rcx             ; R9 = StartRoutine
180086957: 48 8b 05 b2 4e 14 00  mov    rax, [0x1801cb810]  ; BaseThreadInitThunk (set by kernel32.dll)
18008695e: 48 85 c0              test   rax, rax
180086961: 74 0f                 je     0x180086972
180086963: 4c 8b c2              mov    r8, rdx             ; R8  = StartParameter
180086966: 48 8b d1              mov    rdx, rcx            ; RDX = StartRoutine
180086969: 33 c9                 xor    ecx, ecx            ; RCX = 0
18008696b: e8 b0 96 0e 00        call   0x180170020         ; -> CFG dispatch -> BaseThreadInitThunk(0, StartRoutine, StartParameter)
180086970: eb 1f                 jmp    0x180086991
180086972: 48 8b ca              mov    rcx, rdx            ; Fallback (no kernel32): RCX = StartParameter
180086975: 49 8b c1              mov    rax, r9             ; RAX = StartRoutine
180086978: e8 a3 96 0e 00        call   0x180170020         ; -> CFG dispatch -> StartRoutine(StartParameter)
18008697d: 8b c8                 mov    ecx, eax
18008697f: e8 1c 00 00 00        call   0x1800869a0         ; RtlExitUserThread(exit_code)
180086985: 8b d0                 mov    edx, eax
180086987: 48 83 c9 ff           or     rcx, -0x1
18008698b: e8 10 8b 0d 00        call   0x18015f4a0         ; ZwTerminateProcess(-1, status)
180086991: 48 83 c4 58           add    rsp, 0x58
180086995: c3                    ret
```

- **Entry Register Contract (inside initial `CONTEXT` resumed by `LdrInitializeThunk` -> `NtContinue`)**:
  - `CONTEXT.Rip` = `RtlUserThreadStart`
  - `CONTEXT.Rcx` = `StartRoutine` (EXE entry point for main thread, or `StartRoutine` from `NtCreateThreadEx`)
  - `CONTEXT.Rdx` = `StartParameter` (PEB address for main thread, or `Argument` from `NtCreateThreadEx`)
  - `CONTEXT.Rsp` = **`RSP % 16 == 8`** (since prologue does `sub rsp, 0x58` -> 16-byte aligned before `call`; e.g., `stack_base - 0x28` when `stack_base` is 16-byte aligned)
  - Note: `0x180170020` jumps to `0x1801644f0` -> `jmp [0x1801df000]`, which defaults to `0x180164610: jmp rax` (pure CFG nop dispatch).

---

### 4.3 `KiUserExceptionDispatcher` (`RVA 0x162fa0`, `VA 0x180162fa0`)

```asm
180162fa0 <KiUserExceptionDispatcher>:
180162fa0: fc                    cld
180162fa1: 48 8b 05 28 d1 07 00  mov    rax, [0x1801e00d0]  ; Wow64PrepareForException (default 0)
180162fa8: 48 85 c0              test   rax, rax
180162fab: 74 0f                 je     0x180162fbc
180162fad: 48 8b cc              mov    rcx, rsp
180162fb0: 48 81 c1 f0 04 00 00  add    rcx, 0x4f0          ; RCX = ExceptionRecord = RSP + 0x4F0
180162fb7: 48 8b d4              mov    rdx, rsp            ; RDX = ContextRecord   = RSP + 0x000
180162fba: ff d0                 call   rax
180162fbc: 48 8b cc              mov    rcx, rsp
180162fbf: 48 81 c1 f0 04 00 00  add    rcx, 0x4f0          ; RCX = ExceptionRecord = RSP + 0x4F0
180162fc6: 48 8b d4              mov    rdx, rsp            ; RDX = ContextRecord   = RSP + 0x000
180162fc9: e8 e2 96 ee ff        call   0x18004c6b0         ; RtlDispatchException(ExceptionRecord, ContextRecord)
180162fce: 84 c0                 test   al, al
180162fd0: 74 0c                 je     0x180162fde
180162fd2: 48 8b cc              mov    rcx, rsp            ; RCX = ContextRecord   = RSP + 0x000
180162fd5: 33 d2                 xor    edx, edx            ; RDX = NULL
180162fd7: e8 a4 db f1 ff        call   0x180080b80         ; RtlRestoreContext(ContextRecord, NULL)
180162fdc: eb 15                 jmp    0x180162ff3
180162fde: 48 8b cc              mov    rcx, rsp
180162fe1: 48 81 c1 f0 04 00 00  add    rcx, 0x4f0          ; RCX = ExceptionRecord = RSP + 0x4F0
180162fe8: 48 8b d4              mov    rdx, rsp            ; RDX = ContextRecord   = RSP + 0x000
180162feb: 45 32 c0              xor    r8b, r8b            ; FirstChance = FALSE
180162fee: e8 bd ed ff ff        call   0x180161db0         ; ZwRaiseException(ExceptionRecord, ContextRecord, FALSE)
180162ff3: 8b c8                 mov    ecx, eax
180162ff5: e8 f6 77 ee ff        call   0x18004a7f0         ; RtlRaiseStatus
```

- **Exact Stack Layout on Entry (`RSP % 16 == 0`!)**:
  - `RSP` MUST be **16-byte aligned** (`RSP % 16 == 0`, because `KiUserExceptionDispatcher` calls `RtlDispatchException` directly without `sub rsp`; `CONTEXT.P1Home..P6Home` at `[RSP+0x00..0x2F]` serve as the callee's 32-byte home space!).
  - **`[RSP + 0x000 .. RSP + 0x4CF]`**: `CONTEXT` (`0x4D0` bytes)
  - **`[RSP + 0x4D0 .. RSP + 0x4EF]`**: 32 bytes padding / `CONTEXT_EX` header (zeroed if no XState)
  - **`[RSP + 0x4F0 .. RSP + 0x587]`**: `EXCEPTION_RECORD` (`0x98` = 152 bytes)
  - Recommended frame reservation: `sp = align_down(old_rsp - 0x5A0, 16)` (or `align_down(old_rsp - 0x600, 16)`).
- **Entry Register Contract**:
  - `RIP` = `KiUserExceptionDispatcher`
  - `RSP` = `sp` (16-byte aligned)
  - No input arguments in registers; all data read from `[RSP]` and `[RSP + 0x4F0]`.

---

### 4.4 `KiUserCallbackDispatcher` (`RVA 0x162f50`, `VA 0x180162f50`)

```asm
180162f50 <KiUserCallbackDispatcher>:
180162f50: 48 8b 4c 24 20              mov    rcx, qword ptr [rsp + 0x20]     ; InputBuffer (u64)
180162f55: 8b 54 24 28                 mov    edx, dword ptr [rsp + 0x28]     ; InputLength (u32)
180162f59: 44 8b 44 24 2c              mov    r8d, dword ptr [rsp + 0x2c]     ; ApiNumber   (u32)
180162f5e: 65 48 8b 04 25 60 00 00 00  mov    rax, qword ptr gs:[0x60]        ; PEB
180162f67: 4c 8b 48 58                 mov    r9, qword ptr [rax + 0x58]      ; PEB->KernelCallbackTable
180162f6b: 4b 8b 04 c1                 mov    rax, qword ptr [r9 + 8*r8]      ; table[ApiNumber]
180162f6f: e8 6c fe ff ff              call   0x180162de0                     ; CFG wrapper -> jmp rax
180162f74: 33 c9                       xor    ecx, ecx                        ; OutputBuffer = NULL
180162f76: 33 d2                       xor    edx, edx                        ; OutputLength = 0
180162f78: 44 8b c0                    mov    r8d, eax                        ; Status = callback retval
180162f7b: e8 40 c0 ff ff              call   0x18015efc0                     ; ZwCallbackReturn(0, 0, status)
180162f80: 8b f0                       mov    esi, eax
180162f82: 8b ce                       mov    ecx, esi
180162f84: e8 67 78 ee ff              call   0x18004a7f0                     ; RtlRaiseStatus
```

- **Exact Stack Layout on Entry (`RSP % 16 == 0`!)**:
  - `RSP` MUST be **16-byte aligned** (`RSP % 16 == 0`, because `180162f6f: call 0x180162de0` pushes an 8-byte return address directly!).
  - **`[RSP + 0x00 .. RSP + 0x1F]`**: 32-byte shadow/home space
  - **`[RSP + 0x20]`**: `u64 InputBuffer`
  - **`[RSP + 0x28]`**: `u32 InputLength`
  - **`[RSP + 0x2C]`**: `u32 ApiNumber`
  - Place the input payload buffer at `[RSP + 0x30]` (or 16-byte aligned at `[RSP + 0x40]`).
- **PEB / TEB Offsets Verified Here**:
  - `TEB + 0x60` (`gs:[0x60]`) = `PEB*`
  - `PEB + 0x58` = `KernelCallbackTable` (`void**`)
- Note: `0x180162de0` saves `rcx/rdx/r8/r9`, calls CFG check `[0x1801e0000]` (defaults to `0x1800fbc20: ret 0`), restores `rcx/rdx/r8/r9`, and `jmp rax`.

---

### 4.5 `KiUserApcDispatcher` (`RVA 0x162e30`, `VA 0x180162e30`)

```asm
180162e30 <KiUserApcDispatcher>:
180162e30: 48 8b 4c 24 18        mov    rcx, qword ptr [rsp + 0x18]     ; NormalRoutine (Context.P4Home)
180162e35: 48 8b c1              mov    rax, rcx                        ; RAX = NormalRoutine
180162e38: 4c 8b cc              mov    r9, rsp                         ; R9  = PCONTEXT (RSP)
180162e3b: 48 c1 f9 02           sar    rcx, 0x2
180162e3f: 48 8b 54 24 08        mov    rdx, qword ptr [rsp + 0x8]      ; RDX = SystemArgument1 (Context.P2Home)
180162e44: 48 f7 d9              neg    rcx
180162e47: 4c 8b 44 24 10        mov    r8, qword ptr [rsp + 0x10]      ; R8  = SystemArgument2 (Context.P3Home)
180162e4c: 48 0f a4 c9 20        shld   rcx, rcx, 0x20
180162e51: 85 c9                 test   ecx, ecx                        ; 0 only for WOW64 negative-encoded or NULL ptr
180162e53: 74 38                 je     0x180162e8d                     ; -> Wow64ApcRoutine path
180162e55: 48 8b 0c 24           mov    rcx, qword ptr [rsp]            ; RCX = NormalContext (Context.P1Home)
180162e59: e8 82 ff ff ff        call   0x180162de0                     ; CFG wrapper -> NormalRoutine(NormalContext, SysArg1, SysArg2, Context)
180162e5e: 48 8b cc              mov    rcx, rsp                        ; RCX = ContextRecord = RSP
180162e61: 48 8b d4              mov    rdx, rsp
180162e64: 48 81 c2 f0 04 00 00  add    rdx, 0x4f0                      ; RDX = ContinueArgument = RSP + 0x4F0 !!
180162e6b: e8 40 d5 ff ff        call   0x1801603b0                     ; ZwContinueEx(RSP, RSP + 0x4F0) !!
180162e70: 85 c0                 test   eax, eax
180162e72: 74 bc                 je     0x180162e30                     ; loop if STATUS_SUCCESS returned
180162e74: 3d 0a 06 00 c0        cmp    eax, 0xc000060a                 ; STATUS_RETURN_ADDRESS_HIJACK_ATTEMPT
180162e79: 75 07                 jne    0x180162e82
180162e7b: b9 30 00 00 00        mov    ecx, 0x30
180162e80: cd 29                 int    0x29                            ; __fastfail
180162e82: 8b f0                 mov    esi, eax
180162e84: 8b ce                 mov    ecx, esi
180162e86: e8 65 79 ee ff        call   0x18004a7f0                     ; RtlRaiseStatus
```

- **Exact Stack Layout on Entry (`RSP % 16 == 0`!)**:
  - `RSP` MUST be **16-byte aligned** (`RSP % 16 == 0`, because `180162e59: call 0x180162de0` pushes an 8-byte return address directly!).
  - **`[RSP + 0x000 .. RSP + 0x4CF]`**: `CONTEXT` (`0x4D0` bytes), with its first 4 `P*Home` slots populated as the APC parameters:
    - **`[RSP + 0x00]` (`Context.P1Home`)** = `NormalContext` (passed in `RCX`)
    - **`[RSP + 0x08]` (`Context.P2Home`)** = `SystemArgument1` (passed in `RDX`)
    - **`[RSP + 0x10]` (`Context.P3Home`)** = `SystemArgument2` (passed in `R8`)
    - **`[RSP + 0x18]` (`Context.P4Home`)** = `NormalRoutine` (invoked via `RAX`; MUST be a canonical positive 64-bit user address `0 < addr < 0x8000000000000000`)
    - `R9` is automatically set to `RSP` (`PCONTEXT`).
  - **`[RSP + 0x4F0 .. RSP + 0x507]`**: `KCONTINUE_ARGUMENT` (24 bytes) passed to **`ZwContinueEx(RSP, RSP + 0x4F0)`**:
    - `+0x4F0` (`u32 ContinueType`) = `1` (`KCONTINUE_RESUME`)
    - `+0x4F4` (`u32 ContinueFlags`) = `1` (`KCONTINUE_FLAG_TEST_ALERT`, so `NtContinueEx` drains queued APCs!)
    - `+0x4F8..0x507` (`u64 Reserved[2]`) = `0, 0`
  - **CRITICAL NOTE**: `KiUserApcDispatcher` calls **`ZwContinueEx`** (SSN `0x00A5`), NOT `ZwContinue`! PocketNT's `NTSYS(NtContinueEx)` already reads `(*gp<u32>(arg + 4) & 1)` when `arg >= 0x10000`, so populating `[RSP + 0x4F0]` with `{1, 1, 0, 0}` works out of the box.

---

### 4.6 Other Verified TEB / Dispatcher Offsets

- **`KiRaiseUserExceptionDispatcher` (`RVA 0x163010`)**: reads `u32 ExceptionCode` from `gs:[0x2C0]` (`TEB + 0x2C0`), calls `RtlRaiseException`.
- **`RtlRestoreContext` stack-bounds helper (`0x180080e20`)**:
  - `gs:[0x30]` = `TEB->Self`
  - `TEB + 0x08` = `StackBase`
  - `TEB + 0x10` = `StackLimit`
  - `TEB + 0x1478` = `DeallocationStack`
