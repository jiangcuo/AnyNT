# Windows 11 Build 28000 CredUI (`mstsc.exe` Password Prompt) Research Report

Date: 2026-12-29  
Target Environment: PocketNT on LoongArch64 + Box64 (`root@10.13.14.6`), Windows 11 26H1 x64 rootfs (Build `28000.1719`)  
Scope: Read-only forensic analysis of `CredentialUIBroker.exe` crash (PID `53437`), classic fallback feasibility (Path A), real XAML broker feasibility (Path B), and clean-room Win32 replacement design (Path C).

---

## Executive Summary

1. **Exact Crash Root Cause (PID `53437`)**: `CredentialUIBroker.exe` fast-failed (`0xc0000409`) because `Windows.UI.XamlHost.dll` (`pcshell\shell\xamlhost\lib\astathreadhost.cpp:149`, RVA `0x19cae`–`0x19cf6`) called `USER32.dll!ord_2561` (`win32u.dll!NtUserEnableMouseInPointerForThread`, syscall `0x1405`), which is **not implemented** in PocketNT and returned `0` (`FALSE`). `Windows.UI.XamlHost.dll` immediately executed `wil::details::in1diag3::_FailFast_Hr` -> `KernelBase!RaiseFailFastException` (`KernelBase+0x10f3f0`) -> `KernelBase!TerminateProcess(-1, 0xc0000409)` (`KernelBase+0x105679` = `0x200d065679`).
2. **Path A (Built-in Classic Win32 Fallback)**: **Not viable.** While `wincredui.dll` + `wincredui.dll.mui` still carry legacy Win32 `DIALOG` templates (`101`, `103`, `104`, `SysCredential`), static call-graph analysis proves they are **only** reachable via the deprecated XP/2003 `CredUIPromptForCredentialsW` API. `CredUIPromptForWindowsCredentialsW` (used by `mstsc.exe`, `mstscax.dll`, and `SspiPromptForCredentialsW`) has **zero** classic Win32 fallback and **no** policy/registry toggle; both its out-of-proc and in-proc branches unconditionally instantiate `Windows.UI.CredDialogController.dll` (XAML).
3. **Path B (Making Real `CredentialUIBroker.exe` Work)**: **Not viable short/medium-term.** Stubbing `NtUserEnableMouseInPointerForThread` only advances 10 instructions before hitting `CoreMessaging.dll!CreateDispatcherQueueController`, `Windows.UI.Xaml.dll` (17.5 MB), `Windows.UI.Cred.dll` (5.54 MB), `InputHost.dll`, `CoreUIComponents.dll`, `Windows.UI.Composition` (undocumented WUC protocol), `CredProvHost`/`CredProvDataModel`, and missing `Microsoft.UI.Xaml.CBS_8wekyb3d8bbwe` / `Windows/SystemApps/` AppX resources. Upstream PocketNT explicitly tracks this as roadmap item `#131` (`PocketNT/docs/programs.md:174`, `PocketNT/docs/roadmap.md:258-272`).
4. **Path C (Clean-Room Win32 Shim — RECOMMENDED)**: **Highly viable (~300–400 LOC, ~1 day effort).** Redirect **`wincredui.dll` -> `pntwincredui.dll`** (with `pntwincredui1.dll` -> stock `wincredui.dll`) in `PocketNT/kernel/src/fs.cpp` using the exact existing `pntsxs.dll` pattern. Implementing a single documented 9-parameter Win32 dialog function (`CredUIInternalPromptForWindowsCredentialsW`, 1:1 with `CredUIPromptForWindowsCredentialsW`) and forwarding the other 15 exports fixes `mstsc.exe`, `SspiPromptForCredentialsW`, and all Win32 callers without modifying any stock Windows files.
5. **Post-CredUI `mstsc.exe` Audit**: **No other XAML/UWP dialogs exist in `mstsc.exe` or `mstscax.dll`.** Server certificate warnings use classic ComCtl32 `TaskDialogIndirect` + `cryptui.dll!CryptUIDlgViewCertificateW`, all 31+11 dialogs in `mstsc*.mui` are Win32 `DIALOG`s, and `lsass.exe` already loads `credssp.dll`, `msv1_0.dll`, `schannel.dll`, `kerberos.dll`, and `negoexts.dll` on PocketNT.

---

## 1. Exact Crash Root Cause of `CredentialUIBroker.exe` (PID `53437`)

### 1.1 Log Timeline & Image Base Map (`/root/pocketnt-la64/vnc_pocketnt.log`)

Observed twice with identical crash address `0x200d065679`: earlier run PID `46857` (lines `4979`–`5518`) and `mstsc.exe` (PID `53198`) run PID `53437` (lines `15888`–`16425`):

| Module | Base Address in PID `53437` | Relevance |
|---|---|---|
| `ntdll.dll` | `0x200cba0000` | `NtRaiseHardError` at `+0x161de4` (`0x200cd01de4`) |
| `KernelBase.dll` | `0x200cf60000` | `RaiseFailFastException` tail at `+0x10f3f0` (`0x200d06f3f0`); `TerminateProcess` at `+0x105679` (`0x200d065679`) |
| `shcore.dll` | `0x200ee50000` | Worker thread `427700` entry at `+0x48d30` (`0x200ee98d30`) |
| `CredentialUIBroker.exe` | `0x2030910000` | Out-of-proc COM host spawned by `rpcss` |
| `Windows.UI.CredDialogController.dll` | `0x2030a30000` | COM `Cred Dialog Controller` (`CLSID {96B42929-...}`) |
| `Windows.UI.XamlHost.dll` | `0x2030aa0000` | ASTA XAML host (`astathreadhost.cpp`), data ref `+0x3c038` (`0x2030adc038`) |
| `Windows.UI.Cred.dll` | `0x2030af0000` | 5.54 MB C++/CX XAML Credential UI (`CredUX`) |

Relevant log lines around the crash (PID `53437`, thread `427700`):
```text
<53437> 4411.216 [thread] created 427700 at 200ee98d30
<53437> 4411.219 [win32k] thread 427700 is a GUI thread
<53437> 4411.219 [syscall] NtUserEnableMouseInPointerForThread (0x1405) is not implemented (7ff0, 686ac, 1, 7fffffff)
<53437> 4411.221 [system] NtQuerySystemInformation class 0x73 not supported
<53437> 4411.221 [hard error] status 0xd0000409
<53437> 4411.221   rip=000000200cd01de4 (ntdll.dll+0x161de4) rsp=0000000000c6e058 ...
<53437> 4411.221   [rsp+00] 000000200d06f3f0 ...
...
<53437> 4411.222   427700 NtUserGetThreadState(e, 2030adc038, c6fc10, c6fc10) -> 686b4
<53437> 4411.222   427700 NtUserGetThreadDesktop(686ac, 686ac, 1, 7fffffff) -> 7ff0
<53437> 4411.222   427700 NtUserSetThreadDesktop(7ff0, 686ac, 1, 7fffffff) -> 1
...
<53437> 4411.222   427700 NtQuerySystemInformation(73, c6e098, 8, 0) -> c0000003
<53437> 4411.222   427700 NtRaiseHardError(d0000409, 0, 0, 0) -> 103
<53437> 4411.222 [process] terminating with 0xc0000409 from 200d065679 0
```

### 1.2 Exact Disassembly Proof

1. **`Windows.UI.XamlHost.dll`** (`ImageBase = 0x180000000`), function `0x180019c7c` (`pcshell\shell\xamlhost\lib\astathreadhost.cpp`, string at `0x180030d58`):
   ```asm
   180019c93: callq *USER32.dll!GetThreadDesktop           ; -> 0x7ff0
   180019ca2: callq *USER32.dll!SetThreadDesktop           ; -> 1 (TRUE)
   180019cae: callq *USER32.dll!ord_2561                   ; -> NtUserEnableMouseInPointerForThread (0x1405)
   180019cba: testl %eax, %eax                             ; returned 0 (unimplemented in PocketNT!)
   180019cbc: je    0x180019cc2
   ...
   180019cc2: callq 0x180026020                            ; GetLastError() -> HRESULT (or E_FAIL 0x80004005)
   ...
   180019cde: testl %eax, %eax
   180019ce0: jns   0x180019cf7                            ; next instruction: CoreMessaging!CreateDispatcherQueueController
   180019ce2: movl  %eax, %r9d                             ; hr
   180019ce5: leaq  0x180030d58(%rip), %r8                 ; "pcshell\\shell\\xamlhost\\lib\\astathreadhost.cpp"
   180019cec: movl  $0x95, %edx                            ; line 149
   180019cf1: callq 0x180026b04                            ; wil::details::in1diag3::_FailFast_Hr -> RaiseFailFastException
   180019cf6: int3
   ```
2. **`USER32.dll` ordinal `2561`** (`RVA 0x6a900`):
   ```asm
   18006a900: jmpq *0x43901(%rip)  # IAT 0x1800ae208 -> win32u.dll!NtUserEnableMouseInPointerForThread
   ```
   In PocketNT (`PocketNT/kernel/src/win32k/misc.cpp`), `NtUserEnableMouseInPointer` (line 295, returns `0`) and `NtUserEnableMouseInPointerForWindow` (line 969, returns `1`) exist, but **`NtUserEnableMouseInPointerForThread` (`0x1405`) is unimplemented**, so the trap handler returns `0` (`FALSE`).
3. **`KernelBase.dll`** (`ImageBase = 0x180000000`, loaded at `0x200cf60000`):
   - `RaiseFailFastException` calls `NtQuerySystemInformation(0x73, ...)` (`0x18010f3af`), then `NtRaiseHardError(0xd0000409, ...)` (`0x18010f3e9`, return address `0x18010f3f0` -> **`0x200d06f3f0`**), then jumps to `0x1801a27d4`:
     ```asm
     1801a27d4: movl (%rbx), %edx       ; 0xc0000409 (STATUS_STACK_BUFFER_OVERRUN / FAST_FAIL)
     1801a27d6: orq  $-1, %rcx          ; GetCurrentProcess()
     1801a27da: callq TerminateProcess  ; 0x180105630
     ```
   - `TerminateProcess` (`0x180105630`):
     ```asm
     180105672: callq *ntdll.dll!NtTerminateProcess
     180105679: nopl  (%rax,%rax)       ; 0x200cf60000 + 0x105679 == 0x200d065679 (exact log crash address!)
     ```

### 1.3 Why `NonAppContainerFailedMip` Was Passed (Not the Cause of the Crash)

Inspecting `SOFTWARE\Classes\CLSID` and `SOFTWARE\Classes\AppID` clarifies the `NonAppContainerFailedMip` argument:
- `CLSID {E45A56CE-399C-45F0-9E6F-BFAACD3C711F}`: `LocalServer32 = "X:\Windows\System32\CredentialUIBroker.exe" NonAppContainerFailedMip`
- `AppID {E45A56CE-399C-45F0-9E6F-BFAACD3C711F}`: **`"Authentication UI CredUI Out of Proc Helper for Non-AppContainer Clients (Failed Mouse In Pointer)"`** (no `RunAs: Interactive User`, unlike `{924DC564-16A6-42EB-929A-9A61FA7DA06F}` which launches `NonAppContainer`).
- In `wincredui.dll!0x1800120c8`, `wincredui` checks `HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Internal.UI.XAMLHost.XAMLHostWindow` (present in `SOFTWARE` hive), unconditionally sets flag `0x10` (`0x18001213e`), and `wincredui!0x180008864` activates `{E45A56CE-...}` first (falling back to `{924DC564-...}` only on `CO_E_SERVER_EXEC_FAILURE` `0x80080005`). Thus `NonAppContainerFailedMip` is Windows 11's normal default desktop CredUI broker launch; the actual crash is the unimplemented `NtUserEnableMouseInPointerForThread` inside `Windows.UI.XamlHost.dll`.
- Note: Thread `427500` also encountered `0x80073d54` (`APPMODEL_ERROR_NO_PACKAGE`) earlier during `windows.staterepositorycore.dll` initialization (log line `16125`), which was handled non-fatally.

---

## 2. Path A — Built-in Classic Win32 Fallback Assessment

**Verdict: NOT VIABLE.**

### 2.1 Findings in `credui.dll`, `wincredui.dll`, `wincredui.dll.mui`

- `credui.dll` (114 KB, 26 exports) has **no UI resources** (`RT_VERSION` only). All prompt APIs are thin wrappers checking `ApiSetQueryApiSetPresence("ext-ms-win-security-credui-internal-l1-1-0")` and forwarding to `wincredui.dll`:
  - `CredUIPromptForWindowsCredentialsW` (`0x2e00`) -> `wincredui!CredUIInternalPromptForWindowsCredentialsW`
  - `CredUIPromptForWindowsCredentialsA` (`0x4d20`) -> `wincredui!CredUIInternalPromptForWindowsCredentialsA` (which in Windows 11 is literally `mov eax, 0x1f; ret` = `ERROR_GEN_FAILURE`!)
  - `CredUIPromptForWindowsCredentialsWorker` (`0x2800`) -> `wincredui!CredUIInternalPromptForWindowsCredentialsWorker`
  - `CredUIPromptForCredentialsW` (`0x4c70`) -> `wincredui!CredUIInternalPromptForCredentialsW`
  - `SspiPromptForCredentialsW` (`0xdff0`) -> calls `wincredui!CredUIInternalPromptForWindowsCredentialsW` at `0x18000e311`!
- `en-US/wincredui.dll.mui` and `zh-CN/wincredui.dll.mui` **do** still contain 3 classic Win32 `RT_DIALOG` templates (`101` classic `SysCredential` dialog, `103` Change Domain Password, `104` Passport/`SysCredential` dialog), and `wincredui.dll` still delay-imports `DialogBoxParamW` (`0x1800218c6`).
- **Critical call-graph finding**: Disassembling all xrefs to `DialogBoxParamW` wrapper `0x180021860` (`0x18001b816`, `0x18001c0c7`) traces exclusively to:
  ```text
  DialogBoxParamW (0x180021860)
    <- 0x18001ae14 / 0x18001c054
      <- 0x1800084c4
        <- CredUIInternalPromptForCredentialsW (0x180013410)  [legacy XP/2003 API ONLY]
  ```
- **`CredUIInternalPromptForWindowsCredentialsW` (`0x180013500`) -> `CredUIInternalPromptForWindowsCredentialsWorker` (`0x180013704`)** has **no path to `DialogBoxParamW`**. It has only two branches:
  1. **Out-of-proc (`CredUIThroughBrokerActivity`, `0x1800087c0`)**: Activates `CredentialUIBroker.exe` (`CLSID {E45A56CE-...}` / `{924DC564-...}` / `{7FC12E96-...}`), which activates `Windows.UI.CredDialogController.dll` (XAML).
  2. **In-proc (`CredUIInProcessActivity`, `0x180013b3f`)**: Calls `CoCreateInstance(CLSID {96B42929-01F1-468C-B521-6294AB438F4A}, IID {8E84D694-46F1-48D5-846E-E2663DD726A1})` — which in `SOFTWARE\Classes\CLSID` points directly to **`%SystemRoot%\System32\windows.ui.creddialogcontroller.dll`** (the exact same XAML controller!).

### 2.2 Registry / Policy Audit

All UTF-16 and ASCII registry strings in `credui.dll`, `wincredui.dll`, `mstsc.exe`, `mstscax.dll`, and `SOFTWARE` hive were audited:
- **Zero** `UseClassicCredUI`, `EnableCredUI`, or classic-fallback keys exist.
- `wincredui.dll` only reads:
  - `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option` (`OptionValue`)
  - `HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Internal.UI.XAMLHost.XAMLHostWindow` — disassembled at `0x1800120c8..0x180012150`: whether `RegOpenKeyExW` succeeds or fails, it only toggles telemetry (`0x18000e978` vs `0x18000ea00`) and **unconditionally** executes `mov dword ptr [rdi], 1; mov al, 1; ret`!
  - `Software\Policies\Microsoft\Windows\SmartCardCredentialProvider`, `System\CurrentControlSet\Control\Lsa\Kerberos\Domains`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Passport`.
- `mstsc.exe` / `mstscax.dll` only import `CredUIPromptForWindowsCredentialsW` (never legacy `CredUIPromptForCredentialsW`).

---

## 3. Path B — Making Real `CredentialUIBroker.exe` (XAML) Work

**Verdict: NOT REALISTIC for this milestone (full UWP/XAML/AppModel bring-up).**

Even if `NtUserEnableMouseInPointerForThread` (`0x1405`) is stubbed to return `1`, `Windows.UI.XamlHost.dll` immediately runs:
- `0x180019d31`: `CoreMessaging.dll!CreateDispatcherQueueController` (also `_FailFast_Hr` at `astathreadhost.cpp:157`)
- Full WinUI / UWP XAML Island initialization across the following dependency stack:

| Component | Size | What It Requires | Status in PocketNT |
|---|---:|---|---|
| `Windows.UI.XamlHost.dll` | 268 KB | `NtUserEnableMouseInPointerForThread`, `CoreMessaging`, `AddDependencyToProcessPackageGraph`, `Microsoft.UI.Xaml.CBS_8wekyb3d8bbwe`, `Windows.UI.Xaml.Hosting.WindowsXamlManager` | Crashes immediately on syscall `0x1405`; CBS package missing |
| `Windows.UI.CredDialogController.dll` | 432 KB | `FindPackagesByPackageFamily`, `ms-appx://Windows.UI.Cred/DefaultApplicationResourcesFluentTheme.xaml`, `ms-resource://Windows.UI.Cred/resources/WindowTitle`, `CredProvDataModel` | `Windows/SystemApps/` & `Program Files/WindowsApps/` absent |
| `Windows.UI.Cred.dll` | 5,540 KB | C++/CX XAML views (`CredUX.XamlRuntimeSite`, `Microsoft.UI.Xaml.Controls.*`), MRT/PRI resource maps, `wincorlib.dll` | Needs full XAML + WinUI CBS + PRI loader |
| `Windows.UI.Xaml.dll` | 17,544 KB | `Windows.UI.Composition` (undocumented DComp/WUC protocol), `InputHost.dll` (1.95 MB), `CoreUIComponents.dll` (2.98 MB), `Windows.UI.dll` (1.36 MB) | Upstream PocketNT explicitly defers to roadmap `#131` |
| `CredDialogBroker.dll` | 164 KB | `Microsoft.CredDialogHost_cw5n1h2txyewy!App` (SystemApp), `ModalExperienceManager`, `RuntimeBroker.exe` | Not present in rootfs |
| `CredProvHost.dll` + `CredProvDataModel.dll` | 1,100 KB | Credential Provider COM servers (`credprovs.dll`, `ngccredprov.dll`, etc.) + RPC | Untested in PocketNT |

Upstream PocketNT already documents this exact limitation:
- `PocketNT/docs/programs.md:174`: `| Remote Desktop Connection | it asks for the password in a window made with XAML |`
- `PocketNT/docs/roadmap.md:258-272`: *"Packaged apps (#131): the package platform and XAML, with `Windows.UI.Composition` drawn on the GPU... XAML talks to the compositor in an undocumented protocol... Remote Desktop Connection stops where it asks for the password, in a window made with XAML."*

---

## 4. Path C — Clean-Room Win32 Replacement (Recommended)

**Verdict: HIGHLY VIABLE, LOW-RISK, ~300–400 LOC, ZERO ROOTFS MUTATION.**

### 4.1 Comparison of Path C Interception Boundaries

| Option | Interception Mechanism | Exports to Forward / Implement | Handles `SspiPromptForCredentialsW`? | Complexity & Risk |
|---|---|---|---|---|
| **C2: `wincredui.dll` shim (`pntwincredui.dll`) [RECOMMENDED]** | `PocketNT/kernel/src/fs.cpp` redirects `wincredui.dll` -> `pntwincredui.dll` & `pntwincredui1.dll` -> stock `wincredui.dll` (exact `pntsxs.dll` pattern) | 15 forwarded to `pntwincredui1.*`; **1 implemented** (`CredUIInternalPromptForWindowsCredentialsW`, identical to public MSDN `CredUIPromptForWindowsCredentialsW`) | **YES (automatically!)** — stock `credui!SspiPromptForCredentialsW` (`0x18000e311`) calls `wincredui!CredUIInternalPromptForWindowsCredentialsW` | **Lowest (~300 LOC).** Stock `credui.dll` untouched; can call stock `credui!CredPackAuthenticationBufferW` / `CredUnPackAuthenticationBufferW` directly with zero circularity. Runs in-process with `hwndParent`. |
| **C1: `credui.dll` shim (`pntcredui.dll`)** | Same `fs.cpp` redirect for `credui.dll` -> `pntcredui.dll` & `pntcredui1.dll` -> stock `credui.dll` | 24 forwarded to `pntcredui1.*`; implement `CredUIPromptForWindowsCredentialsW/A` | **NO** — `pntcredui1.SspiPromptForCredentialsW` directly delay-loads `wincredui.dll`, bypassing `pntcredui.dll`! | Medium. Extra forwarding surface (26 exports) and misses `SspiPromptForCredentialsW` unless reimplemented. |
| **C3: Custom `CredentialUIBroker.exe` COM Server** | Redirect `CredentialUIBroker.exe` in `fs.cpp` | Implement COM `LocalServer32` for CLSIDs `{E45A56CE-...}`, `{924DC564-...}`, `{7FC12E96-...}` and undocumented `IID {0129CA94-3D53-4386-BCEF-F773D0E46CC1}` | Yes | **High & brittle.** Requires RPCSS registration, Session Moniker (`Session:%d!clsid:%s`), `OneCoreCommonProxyStub.dll` marshaling, `VT_UI1` `SAFEARRAY` serialization, extra process launch under Box64, and cross-process focus management. |

### 4.2 Exact Contract Between `mstsc.exe` / `mstscax.dll` and `credui.dll` / `wincredui.dll`

Both `mstsc.exe` and `mstscax.dll` delay-import the exact same **4 functions** from `credui.dll`:
1. `CredUIPromptForWindowsCredentialsW` (1 callsite in `mstsc.exe @ 0x140093483`; 1 callsite in `mstscax.dll @ 0x180475154`, shared `CTSCredManAssistant` code)
2. `CredUnPackAuthenticationBufferW` (3 callsites in `mstscax.dll`: `0x18047542e`, `0x180475506`, `0x1804a8fbf`)
3. `CredPackAuthenticationBufferW` (4 callsites in `mstscax.dll`: `0x1803e492d`, `0x1803e49ce`, `0x18047377a`, `0x1804737d9`)
4. `CredUIParseUserNameW` (3 callsites in `mstscax.dll`)

Disassembly of `mstscax.dll` (`0x180474fd4`–`0x180475630` and `0x180473dd8`) reveals **5 critical implementation requirements** (including one major gotcha):

1. **Public 9-Parameter Signature** (`credui!0x180002e00` forwards all 9 args 1:1 to `wincredui!CredUIInternalPromptForWindowsCredentialsW`):
   ```c
   DWORD WINAPI CredUIInternalPromptForWindowsCredentialsW(
       PCREDUI_INFOW pUiInfo,
       DWORD         dwAuthError,
       ULONG        *pulAuthPackage,
       LPCVOID       pvInAuthBuffer,
       ULONG         ulInAuthBufferSize,
       LPVOID       *ppvOutAuthBuffer,
       ULONG        *pulOutAuthBufferSize,
       BOOL         *pfSave,
       DWORD         dwFlags
   );
   ```
2. **Permissive `dwFlags` Handling**:
   - `mstscax.dll` (`0x180475116`) sets `dwFlags |= 0x80040000` (and optionally `CREDUIWIN_AUTHPACKAGE_ONLY = 0x10` or `CREDUIWIN_IN_CRED_ONLY = 0x20`, `CREDUIWIN_CHECKBOX = 0x2`).
   - Our shim **must ignore unknown/newer high flag bits** (do not return `ERROR_INVALID_PARAMETER` / `ERROR_BAD_ARGUMENTS` for bits like `0x80040000`).
3. **Output Buffer Memory Allocator (`CoTaskMemAlloc`)**:
   - Verified at `mstscax.dll+0x4752cf`: after copying `*ppvOutAuthBuffer` (`*pulOutAuthBufferSize` bytes), `mstscax.dll` zeroes the buffer and frees it via **`OLE32.dll!CoTaskMemFree`**.
   - Therefore `*ppvOutAuthBuffer` **must** be allocated with `CoTaskMemAlloc`.
4. **CRITICAL GOTCHA — Protected Credentials (`CRED_PACK_PROTECTED_CREDENTIALS = 0x1`)**:
   - Disassembly of `mstscax.dll` (`0x1804edc5f` -> `0x1804edd38` -> `0x1804752f8` `UnpackAuthBuffer(fAllowUnprotected=0, ...)`):
     - At `0x18047542d`, `mstscax.dll` calls `CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS /* 1 */, pvBuf, cbBuf, pszUser, &cchUser, NULL, NULL, pszPass, &cchPass)`.
     - If that fails with Win32 error `0x307` (`775`, unprotected buffer), `mstscax.dll` sets `bWasUnprotected = 1` (`0x180475457`) and retries with `dwFlags = 0` (`0x180475505`) to extract the username — **and then at `0x1804755a1..0x1804755cb`, because `fAllowUnprotected == 0`, it zeroes out and frees `pszPassword` (`LocalFree`)!**
   - **Required implementation**: When packing user input via stock `credui.dll!CredPackAuthenticationBufferW`:
     - If `!(dwFlags & CREDUIWIN_GENERIC)`, **first call `CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, userBuf, passBuf, ...)`** (using `CRED_PACK_PROTECTED_CREDENTIALS = 0x1`), which calls stock `CredProtectEx` so `mstscax.dll`'s protected unpack succeeds on the first try and keeps the password!
     - Only fall back to `dwFlags = 0` if `CRED_PACK_PROTECTED_CREDENTIALS` fails (e.g., if `CredProtectEx` is unavailable), or when `dwFlags & CREDUIWIN_GENERIC` is set.
     - **Verification note for implementer**: Test `CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, ...)` + `CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, ...)` under PocketNT's live `lsass.exe` first; if `CredProtectEx` fails on PocketNT, investigate why `lsass`'s `CredProtectEx` RPC failed before falling back.
5. **`*pulAuthPackage` Handling**:
   - When `CREDUIWIN_AUTHPACKAGE_ONLY` (`0x10`) is set, `mstscax.dll!0x180473dd8` resolves `"NTLM"` via `LsaConnectUntrusted` + `LsaLookupAuthenticationPackage` and passes it in `*pulAuthPackage`.
   - If `*pulAuthPackage != 0`, preserve it unchanged.
   - If `*pulAuthPackage == 0`, resolve `"Negotiate"` (fallback `"NTLM"`) via `LsaConnectUntrusted` + `LsaLookupAuthenticationPackage` and write it to `*pulAuthPackage`.

### 4.3 Concrete Implementation Blueprint (`driver/credui/`)

Follows the exact conventions of `PocketNT/driver/sxs/` (`pntsxs.dll`):

1. **Kernel VFS Redirect (`PocketNT/kernel/src/fs.cpp`, ~6 lines)**:
   - Mirror `sxs.dll` -> `pntsxs.dll` / `pntsxs1.dll` -> `sxs.dll`:
     - `C:\Windows\System32\wincredui.dll` (and `SysWOW64\wincredui.dll`) -> `pntwincredui64.dll` / `pntwincredui.dll` (matching `g_ec` naming in `fs.cpp`, and `pntwincredui.dll` on x64-only rootfs where `g_ec == false`, just like `pntsxs.dll`).
     - `C:\Windows\System32\pntwincredui1.dll` -> stock `wincredui.dll`.
2. **Module Definition (`driver/credui/pntwincredui.def`)**:
   ```def
   LIBRARY pntwincredui.dll
   EXPORTS
       CredUIInternalCmdLinePromptForCredentialsA = pntwincredui1.CredUIInternalCmdLinePromptForCredentialsA @1
       CredUIInternalCmdLinePromptForCredentialsW = pntwincredui1.CredUIInternalCmdLinePromptForCredentialsW @2
       CredUIInternalConfirmCredentialsA = pntwincredui1.CredUIInternalConfirmCredentialsA @3
       CredUIInternalConfirmCredentialsW = pntwincredui1.CredUIInternalConfirmCredentialsW @4
       CredUIInternalInitControls = pntwincredui1.CredUIInternalInitControls @5
       CredUIInternalPromptForCredentialsA = pntwincredui1.CredUIInternalPromptForCredentialsA @6
       CredUIInternalPromptForCredentialsW = pntwincredui1.CredUIInternalPromptForCredentialsW @7
       CredUIInternalPromptForWindowsCredentialsA = PntCredUIPromptForWindowsCredentialsA @8
       CredUIInternalPromptForWindowsCredentialsW = PntCredUIPromptForWindowsCredentialsW @9
       CredUIInternalPromptForWindowsCredentialsWorker = pntwincredui1.CredUIInternalPromptForWindowsCredentialsWorker @10
       DllCanUnloadNow = pntwincredui1.DllCanUnloadNow @11
       DllGetClassObject = pntwincredui1.DllGetClassObject @12
       DllRegisterServer = pntwincredui1.DllRegisterServer @13
       DllUnregisterServer = pntwincredui1.DllUnregisterServer @14
       PasskeyOTSPrompt = pntwincredui1.PasskeyOTSPrompt @15
       WHOTSLaunch = pntwincredui1.WHOTSLaunch @16
   ```
3. **Dialog & Auth Logic (`driver/credui/credui.cpp`, ~300 LOC)**:
   - Validate out-pointers (`ppvOutAuthBuffer`, `pulOutAuthBufferSize`, `pulAuthPackage`); zero `*ppvOutAuthBuffer = nullptr`, `*pulOutAuthBufferSize = 0`.
   - If `pvInAuthBuffer && ulInAuthBufferSize`, call `credui!CredUnPackAuthenticationBufferW` (try `CRED_PACK_PROTECTED_CREDENTIALS`, fallback `0`) to pre-fill username (`DOMAIN\user` or `user`) and optional domain.
   - Build an in-memory `DLGTEMPLATE` (or `.rc` dialog resource) with `DialogBoxIndirectParamW(hInst, tmpl, hwndParent, DlgProc, (LPARAM)&ctx)`:
     - Caption: `pUiInfo->pszCaptionText` (default `"Windows Security"`).
     - Message: `pUiInfo->pszMessageText` (e.g., `"Enter your credentials"`).
     - Optional auth error line (red/bold static) if `dwAuthError != 0`, formatted via `FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM, ...)`.
     - `EDIT` for Username (supports `user`, `DOMAIN\user`, `user@domain`; focused initially if empty).
     - `EDIT` with `ES_PASSWORD` for Password (focused initially if username is pre-filled).
     - `BUTTON` (`BS_AUTOCHECKBOX`) `"Remember me"` shown only if `pfSave != nullptr && (dwFlags & CREDUIWIN_CHECKBOX)`, initialized to `*pfSave`.
     - `IDOK` (`BS_DEFPUSHBUTTON`, `"OK"`) and `IDCANCEL` (`"Cancel"`).
     - Center dialog over `hwndParent` (or monitor work area if `hwndParent == NULL`), `SetForegroundWindow`.
   - On `IDCANCEL` / `WM_CLOSE`: wipe password buffer with `SecureZeroMemory` and return `ERROR_CANCELLED` (`1223`).
   - On `IDOK`:
     - Update `*pfSave` if `pfSave` was provided and checkbox shown.
     - Two-pass `CredPackAuthenticationBufferW(packFlags, user, pass, nullptr, &cb)` -> `CoTaskMemAlloc(cb)` -> `CredPackAuthenticationBufferW(packFlags, user, pass, buf, &cb)`, trying `packFlags = CRED_PACK_PROTECTED_CREDENTIALS` first (unless `CREDUIWIN_GENERIC`), falling back to `0`.
     - Ensure `*pulAuthPackage` is populated (`Negotiate` / `NTLM` via LSA if `0`).
     - `SecureZeroMemory` temporary password buffers; return `ERROR_SUCCESS` (`0`).
   - Build in `PocketNT/scripts/build_driver.sh` (or `x86_64-w64-mingw32-g++` / `zig c++`) linking `-luser32 -lgdi32 -lole32 -lcredui -lsecur32`.

### 4.4 Post-Password `mstsc.exe` UI & Auth Stack Verification

Audited all WinRT runtime classes, imports, and MUI resources in `mstsc.exe` and `mstscax.dll`:
- **Zero other XAML/UWP UI dependencies**:
  - `mstsc.exe` contains only 5 WinRT class strings (`UISettings`, `ProtectionPolicyManager`, `WebAuthenticationCoreManager`, `RemoteDesktop`, `SecureDesktop`) — all optional/non-UI (text scale, WIP, Entra ID).
  - `mstscax.dll` contains 26 WinRT class strings (JSON, `HostName`, `ClosedCaptionProperties`, `TouchpadGesturesController`, `UISettings`, `WebAuthenticationCoreManager`) — zero `Windows.UI.Xaml.*` or `CredDialog*`.
- **Certificate Warning Dialog**: Uses classic ComCtl32 **`TaskDialogIndirect`** (`TSExpandableTaskDialog` / `TSExpandableTaskDialogEx`) and **"View Certificate"** uses classic Win32 **`cryptui.dll!CryptUIDlgViewCertificateW`** (already loaded cleanly by PID `53198` at `4405.785`).
- **All Other Dialogs**: Standard Win32 `DIALOG` templates (`31` in `mstsc.exe.mui`, `11` in `mstscax.dll.mui`).
- **SSP / CredSSP / NTLM / TLS Stack**: Verified in `vnc_pocketnt.log` that PocketNT's `lsass.exe` already boots and loads `negoexts.DLL`, `kerberos.DLL`, `msv1_0.DLL`, `schannel.DLL`, and `credssp.dll`, and `mstsc.exe` already loads `SECUR32.dll`, `credssp.dll`, and `cryptui.dll` cleanly before reaching CredUI.

---

## 5. Summary Comparison Matrix

| Path | Feasibility | Engineering Effort | Risk / Scope Creep | Recommendation |
|---|---|---|---|---|
| **Path A: Built-in Classic Win32 Fallback** | **Not viable** (removed from `CredUIPromptForWindowsCredentialsW`; legacy `DialogBoxParamW` only serves deprecated `CredUIPromptForCredentialsW`) | N/A | N/A | **Reject** |
| **Path B: Real `CredentialUIBroker.exe` (XAML)** | **Blocked on full UWP/XAML/AppModel/WUC stack** (`NtUserEnableMouseInPointerForThread` is only crash #1 of dozens) | Months (PocketNT Roadmap `#131`) | Very high (18+ MB XAML, CBS AppX packages, undocumented WUC) | **Defer to long-term XAML roadmap** |
| **Path C (C2): `pntwincredui.dll` Shim via `fs.cpp`** | **Fully viable today**; fixes `mstsc.exe`, `SspiPromptForCredentialsW`, and all Win32 CredUI callers | **~300–400 LOC (~1 day)** | **Very low** (zero rootfs edits, exact `pntsxs.dll` pattern, 1 public MSDN API) | **Strongly Recommended** |
