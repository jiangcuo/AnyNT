// Verification test for pntwincredui.dll and stock credui!CredPackAuthenticationBufferW(PROTECTED).
// Modes:
//   test_credui.exe --pack-only     : headless test of CredPack/UnPack(CRED_PACK_PROTECTED_CREDENTIALS) + LSA
//   test_credui.exe --prompt        : invokes CredUIPromptForWindowsCredentialsW (with mstscax flags 0x80040012)
//                                     and verifies unpacked username/password + CoTaskMemFree

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <ntsecapi.h>
#include <objbase.h>
#include <wincred.h>

#include <cstdio>
#include <cstring>

#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1
#endif

int test_pack_unpack() {
    wchar_t user[] = L"CONTOSO\\alice";
    wchar_t pass[] = L"S3cr3t!Pass";
    DWORD cb = 0;
    BOOL r = CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, user, pass, nullptr, &cb);
    DWORD e1 = GetLastError();
    printf("[pack-test] size query (PROTECTED): ret=%d err=%lu cb=%lu\n", r, (unsigned long)e1, (unsigned long)cb);
    if (!r && e1 != ERROR_INSUFFICIENT_BUFFER) {
        printf("[pack-test] PROTECTED pack FAILED with err=%lu (0x%lx)\n", (unsigned long)e1, (unsigned long)e1);
        return 1;
    }
    PBYTE buf = (PBYTE)CoTaskMemAlloc(cb);
    if (!CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, user, pass, buf, &cb)) {
        DWORD e2 = GetLastError();
        printf("[pack-test] PROTECTED pack pass2 FAILED err=%lu\n", (unsigned long)e2);
        CoTaskMemFree(buf);
        return 2;
    }
    wchar_t u2[256] = {}, d2[256] = {}, p2[256] = {};
    DWORD cu = 256, cd = 256, cp = 256;
    if (!CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, buf, cb, u2, &cu, d2, &cd, p2, &cp)) {
        DWORD e3 = GetLastError();
        printf("[pack-test] PROTECTED unpack FAILED err=%lu (0x%lx)\n", (unsigned long)e3, (unsigned long)e3);
        CoTaskMemFree(buf);
        return 3;
    }
    CoTaskMemFree(buf);
    printf("[pack-test] PROTECTED round-trip PASS: domain='%ls' user='%ls' pass='%ls'\n", d2, u2, p2);
    if (wcscmp(p2, L"S3cr3t!Pass") != 0) {
        printf("[pack-test] password mismatch!\n");
        return 4;
    }
    return 0;
}

int test_prompt(bool direct_dll) {
    // Pack an initial input buffer with username pre-filled
    wchar_t init_u[] = L"Administrator";
    wchar_t init_p[] = L"";
    DWORD in_cb = 0;
    CredPackAuthenticationBufferW(0, init_u, init_p, nullptr, &in_cb);
    PBYTE in_buf = in_cb ? (PBYTE)CoTaskMemAlloc(in_cb) : nullptr;
    if (in_buf) CredPackAuthenticationBufferW(0, init_u, init_p, in_buf, &in_cb);

    CREDUI_INFOW ui{sizeof ui};
    ui.pszCaptionText = L"Windows 安全";
    ui.pszMessageText = L"请输入用于连接到 10.20.1.106 的凭据";
    ULONG pkg = 0;
    LPVOID out_buf = nullptr;
    ULONG out_cb = 0;
    BOOL save = FALSE;
    // Use mstscax.dll's exact flags: 0x80040000 | CREDUIWIN_CHECKBOX (0x2)
    DWORD rc = 0;
    if (direct_dll) {
        HMODULE m = LoadLibraryW(L"pntwincredui.dll");
        if (!m) { printf("[prompt-test] LoadLibrary(pntwincredui.dll) failed err=%lu\n", (unsigned long)GetLastError()); return 9; }
        using Fn = DWORD(WINAPI*)(PCREDUI_INFOW, DWORD, ULONG*, LPCVOID, ULONG, LPVOID*, ULONG*, BOOL*, DWORD);
        auto fn = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(m, "CredUIInternalPromptForWindowsCredentialsW")));
        if (!fn) { printf("[prompt-test] GetProcAddress failed\n"); return 9; }
        rc = fn(&ui, 0, &pkg, in_buf, in_cb, &out_buf, &out_cb, &save, 0x80040002u);
    } else {
        rc = CredUIPromptForWindowsCredentialsW(
            &ui, 0, &pkg, in_buf, in_cb, &out_buf, &out_cb, &save, 0x80040002u);
    }
    if (in_buf) CoTaskMemFree(in_buf);
    printf("[prompt-test] CredUIPromptForWindowsCredentialsW rc=%lu pkg=%lu out_cb=%lu save=%d\n",
           (unsigned long)rc, (unsigned long)pkg, (unsigned long)out_cb, save);
    if (rc != ERROR_SUCCESS || !out_buf || !out_cb) return 10;

    wchar_t u[256] = {}, d[256] = {}, p[256] = {};
    DWORD cu = 256, cd = 256, cp = 256;
    BOOL up = CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, out_buf, out_cb, u, &cu, d, &cd, p, &cp);
    DWORD e = GetLastError();
    CoTaskMemFree(out_buf);
    printf("[prompt-test] UnPack(PROTECTED) ok=%d err=%lu domain='%ls' user='%ls' pass_len=%zu\n",
           up, (unsigned long)e, d, u, wcslen(p));
    if (FILE* f = fopen("C:\\t\\credui_result.txt", "w")) {
        fprintf(f, "rc=%lu pkg=%lu out_cb=%lu save=%d unpack_ok=%d err=%lu user=%ls pass=%ls\n",
                (unsigned long)rc, (unsigned long)pkg, (unsigned long)out_cb, save, up, (unsigned long)e, u, p);
        fclose(f);
    }
    return up ? 0 : 11;
}

int wmain(int argc, wchar_t** argv) {
    if (argc > 1 && wcscmp(argv[1], L"--prompt") == 0) return test_prompt(false);
    if (argc > 1 && wcscmp(argv[1], L"--direct-prompt") == 0) return test_prompt(true);
    return test_pack_unpack();
}
