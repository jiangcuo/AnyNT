// pntwincredui.dll: Clean-room Win32 credential prompt shim for wincredui.dll.
//
// Windows 11's wincredui.dll delegates CredUIInternalPromptForWindowsCredentialsW to
// CredentialUIBroker.exe / Windows.UI.Cred.dll (WinUI XAML). PocketNT intercepts
// wincredui.dll -> pntwincredui.dll (forwarding the other exports to stock wincredui.dll
// as pntwincredui1.dll) and provides a native Win32 modal dialog implementing the exact
// 9-parameter CredUIPromptForWindowsCredentialsW / mstscax.dll contract:
//   - Allocates *ppvOutAuthBuffer with CoTaskMemAlloc
//   - Ignores unknown high dwFlags bits (e.g. mstscax 0x80040000)
//   - Packs with stock credui!CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS)
//     first (falling back to 0 only for CREDUIWIN_GENERIC or if CredProtectEx fails)
//   - Preserves non-zero *pulAuthPackage (or resolves Negotiate/NTLM via LSA when 0)

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <commctrl.h>
#include <ntsecapi.h>
#include <objbase.h>
#include <wincred.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1
#endif
#ifndef CREDUIWIN_GENERIC
#define CREDUIWIN_GENERIC 0x1
#endif
#ifndef CREDUIWIN_CHECKBOX
#define CREDUIWIN_CHECKBOX 0x2
#endif
#ifndef CREDUIWIN_AUTHPACKAGE_ONLY
#define CREDUIWIN_AUTHPACKAGE_ONLY 0x10
#endif
#ifndef CREDUIWIN_IN_CRED_ONLY
#define CREDUIWIN_IN_CRED_ONLY 0x20
#endif
#ifndef EM_SETCUEBANNER
#define EM_SETCUEBANNER 0x1501
#endif

namespace {

HINSTANCE g_hinst = nullptr;

using FnPackW = BOOL(WINAPI*)(DWORD, LPWSTR, LPWSTR, PBYTE, DWORD*);
using FnUnPackW = BOOL(WINAPI*)(DWORD, PVOID, DWORD, LPWSTR, DWORD*, LPWSTR, DWORD*, LPWSTR, DWORD*);
using FnGetDpiForWindow = UINT(WINAPI*)(HWND);

struct CredApi {
    FnPackW pack = nullptr;
    FnUnPackW unpack = nullptr;
};

CredApi resolve_credui() {
    CredApi api{};
    HMODULE mod = GetModuleHandleW(L"credui.dll");
    if (!mod) mod = LoadLibraryW(L"credui.dll");
    if (!mod) return api;
    api.pack = reinterpret_cast<FnPackW>(reinterpret_cast<void*>(GetProcAddress(mod, "CredPackAuthenticationBufferW")));
    api.unpack = reinterpret_cast<FnUnPackW>(reinterpret_cast<void*>(GetProcAddress(mod, "CredUnPackAuthenticationBufferW")));
    return api;
}

struct Strings {
    const wchar_t* default_caption;
    const wchar_t* default_message;
    const wchar_t* user_label;
    const wchar_t* pass_label;
    const wchar_t* user_cue;
    const wchar_t* pass_cue;
    const wchar_t* remember;
    const wchar_t* ok;
    const wchar_t* cancel;
    const wchar_t* need_user;
    const wchar_t* font_face;
};

const Strings& ui_strings() {
    static constexpr Strings kZhHans = {
        L"Windows 安全",
        L"输入你的凭据",
        L"用户名(&U):",
        L"密码(&P):",
        L"用户名 或 域\\用户名",
        L"密码",
        L"记住我的凭据(&R)",
        L"确定",
        L"取消",
        L"请输入用户名。",
        L"Microsoft YaHei UI",
    };
    static constexpr Strings kZhHant = {
        L"Windows 安全性",
        L"輸入您的認證",
        L"使用者名稱(&U):",
        L"密碼(&P):",
        L"使用者名稱 或 網域\\使用者名稱",
        L"密碼",
        L"記住我的認證(&R)",
        L"確定",
        L"取消",
        L"請輸入使用者名稱。",
        L"Microsoft JhengHei UI",
    };
    static constexpr Strings kEn = {
        L"Windows Security",
        L"Enter your credentials",
        L"&User name:",
        L"&Password:",
        L"User name or DOMAIN\\user",
        L"Password",
        L"&Remember me",
        L"OK",
        L"Cancel",
        L"Please enter a user name.",
        L"Segoe UI",
    };
    LANGID lang = GetUserDefaultUILanguage();
    if (PRIMARYLANGID(lang) == LANG_CHINESE) {
        WORD sub = SUBLANGID(lang);
        if (sub == SUBLANG_CHINESE_TRADITIONAL || sub == SUBLANG_CHINESE_HONGKONG || sub == SUBLANG_CHINESE_MACAU) {
            return kZhHant;
        }
        return kZhHans;
    }
    return kEn;
}

std::wstring format_auth_error(DWORD err) {
    if (!err) return {};
    LPWSTR buf = nullptr;
    DWORD n = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, err, 0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::wstring out;
    if (n && buf) {
        out.assign(buf, n);
        while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n' || out.back() == L' ')) out.pop_back();
        LocalFree(buf);
    }
    if (out.empty()) {
        wchar_t tmp[64];
        wsprintfW(tmp, L"Error 0x%08lX", static_cast<unsigned long>(err));
        out = tmp;
    }
    return out;
}

ULONG resolve_default_auth_package() {
    HANDLE lsa = nullptr;
    if (LsaConnectUntrusted(&lsa) != 0 || !lsa) return 0;
    ULONG pkg = 0;
    const char* names[] = {"Negotiate", "NTLM"};
    for (const char* name : names) {
        LSA_STRING s{};
        s.Buffer = const_cast<PCHAR>(name);
        s.Length = static_cast<USHORT>(std::strlen(name));
        s.MaximumLength = s.Length;
        if (LsaLookupAuthenticationPackage(lsa, &s, &pkg) == 0 && pkg != 0) break;
    }
    LsaDeregisterLogonProcess(lsa);
    return pkg;
}

enum ControlId : int {
    IDC_MSG = 1001,
    IDC_ERR = 1002,
    IDC_USER_LBL = 1003,
    IDC_USER = 1004,
    IDC_PASS_LBL = 1005,
    IDC_PASS = 1006,
    IDC_SAVE = 1007,
    IDC_SEP = 1008,
};

struct DialogState {
    HWND parent = nullptr;
    std::wstring caption;
    std::wstring message;
    std::wstring error_text;
    std::wstring init_user;
    bool user_readonly = false;
    bool show_save = false;
    bool save_checked = false;

    std::wstring out_user;
    std::vector<wchar_t> out_pass;
    bool accepted = false;

    HFONT font_body = nullptr;
    HFONT font_title = nullptr;
    HBRUSH brush_white = nullptr;
    HBRUSH brush_footer = nullptr;
    int footer_y = 0;

    ~DialogState() {
        if (!out_pass.empty()) SecureZeroMemory(out_pass.data(), out_pass.size() * sizeof(wchar_t));
        if (font_body) DeleteObject(font_body);
        if (font_title) DeleteObject(font_title);
        if (brush_white) DeleteObject(brush_white);
        if (brush_footer) DeleteObject(brush_footer);
    }
};

UINT window_dpi(HWND hwnd) {
    if (HMODULE u32 = GetModuleHandleW(L"user32.dll")) {
        auto fn = reinterpret_cast<FnGetDpiForWindow>(reinterpret_cast<void*>(GetProcAddress(u32, "GetDpiForWindow")));
        if (fn && hwnd) {
            UINT d = fn(hwnd);
            if (d >= 72 && d <= 480) return d;
        }
    }
    HDC hdc = GetDC(hwnd);
    UINT d = hdc ? static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSY)) : 96;
    if (hdc) ReleaseDC(hwnd, hdc);
    return d ? d : 96;
}

int px(UINT dpi, int dip) { return MulDiv(dip, static_cast<int>(dpi), 96); }

int measure_text_height(HWND hwnd, HFONT font, const std::wstring& text, int max_width) {
    if (text.empty()) return 0;
    HDC hdc = GetDC(hwnd);
    if (!hdc) return 20;
    HGDIOBJ old = SelectObject(hdc, font);
    RECT r{0, 0, max_width, 0};
    DrawTextW(hdc, text.c_str(), static_cast<int>(text.size()), &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(hdc, old);
    ReleaseDC(hwnd, hdc);
    return std::max<int>(r.bottom - r.top, 16);
}

void center_dialog(HWND hdlg, HWND parent) {
    RECT dr{};
    GetWindowRect(hdlg, &dr);
    int dw = dr.right - dr.left;
    int dh = dr.bottom - dr.top;

    RECT target{};
    bool has_parent = parent && IsWindow(parent) && IsWindowVisible(parent) && !IsIconic(parent);
    if (has_parent) {
        GetWindowRect(parent, &target);
    } else {
        HMONITOR mon = MonitorFromWindow(hdlg, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi{sizeof mi};
        if (GetMonitorInfoW(mon, &mi)) target = mi.rcWork;
        else {
            target = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
        }
    }

    int x = target.left + ((target.right - target.left) - dw) / 2;
    int y = target.top + ((target.bottom - target.top) - dh) / 2;

    HMONITOR mon = MonitorFromRect(&target, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{sizeof mi};
    if (GetMonitorInfoW(mon, &mi)) {
        x = std::clamp<int>(x, mi.rcWork.left, std::max<int>(mi.rcWork.left, mi.rcWork.right - dw));
        y = std::clamp<int>(y, mi.rcWork.top, std::max<int>(mi.rcWork.top, mi.rcWork.bottom - dh));
    }
    SetWindowPos(hdlg, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

INT_PTR CALLBACK dialog_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<DialogState*>(GetWindowLongPtrW(hdlg, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        st = reinterpret_cast<DialogState*>(lp);
        SetWindowLongPtrW(hdlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        const Strings& str = ui_strings();
        const UINT dpi = window_dpi(hdlg);
        auto S = [&](int v) { return px(dpi, v); };

        st->brush_white = CreateSolidBrush(RGB(255, 255, 255));
        st->brush_footer = CreateSolidBrush(RGB(243, 243, 243));

        LOGFONTW lf{};
        lf.lfHeight = -MulDiv(9, static_cast<int>(dpi), 72);
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        lf.lfQuality = CLEARTYPE_QUALITY;
        lstrcpynW(lf.lfFaceName, str.font_face, LF_FACESIZE);
        st->font_body = CreateFontIndirectW(&lf);

        LOGFONTW lft = lf;
        lft.lfHeight = -MulDiv(12, static_cast<int>(dpi), 72);
        lft.lfWeight = FW_SEMIBOLD;
        st->font_title = CreateFontIndirectW(&lft);

        SetWindowTextW(hdlg, st->caption.c_str());

        const int client_w = S(420);
        const int margin = S(22);
        const int inner_w = client_w - margin * 2;
        int y = S(18);

        int msg_h = measure_text_height(hdlg, st->font_title, st->message, inner_w);
        HWND hMsg = CreateWindowExW(
            0, L"STATIC", st->message.c_str(),
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
            margin, y, inner_w, msg_h + S(4),
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_MSG)), g_hinst, nullptr);
        SendMessageW(hMsg, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_title), FALSE);
        y += msg_h + S(14);

        if (!st->error_text.empty()) {
            int err_h = measure_text_height(hdlg, st->font_body, st->error_text, inner_w);
            HWND hErr = CreateWindowExW(
                0, L"STATIC", st->error_text.c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                margin, y, inner_w, err_h + S(4),
                hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_ERR)), g_hinst, nullptr);
            SendMessageW(hErr, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
            y += err_h + S(12);
        }

        const int lbl_h = S(18);
        const int edit_h = S(26);

        HWND hUserLbl = CreateWindowExW(
            0, L"STATIC", str.user_label,
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            margin, y, inner_w, lbl_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_USER_LBL)), g_hinst, nullptr);
        SendMessageW(hUserLbl, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
        y += lbl_h + S(4);

        DWORD user_style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL;
        if (st->user_readonly) user_style |= ES_READONLY;
        HWND hUser = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", st->init_user.c_str(),
            user_style,
            margin, y, inner_w, edit_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_USER)), g_hinst, nullptr);
        SendMessageW(hUser, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
        SendMessageW(hUser, EM_SETLIMITTEXT, CREDUI_MAX_USERNAME_LENGTH, 0);
        SendMessageW(hUser, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(str.user_cue));
        y += edit_h + S(12);

        HWND hPassLbl = CreateWindowExW(
            0, L"STATIC", str.pass_label,
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            margin, y, inner_w, lbl_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PASS_LBL)), g_hinst, nullptr);
        SendMessageW(hPassLbl, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
        y += lbl_h + S(4);

        HWND hPass = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
            margin, y, inner_w, edit_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PASS)), g_hinst, nullptr);
        SendMessageW(hPass, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
        SendMessageW(hPass, EM_SETLIMITTEXT, CREDUI_MAX_PASSWORD_LENGTH, 0);
        SendMessageW(hPass, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(str.pass_cue));
        y += edit_h + S(12);

        if (st->show_save) {
            HWND hSave = CreateWindowExW(
                0, L"BUTTON", str.remember,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                margin, y, inner_w, S(22),
                hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SAVE)), g_hinst, nullptr);
            SendMessageW(hSave, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);
            CheckDlgButton(hdlg, IDC_SAVE, st->save_checked ? BST_CHECKED : BST_UNCHECKED);
            y += S(28);
        } else {
            y += S(6);
        }

        st->footer_y = y;
        CreateWindowExW(
            0, L"STATIC", L"",
            WS_CHILD | WS_VISIBLE | SS_ETCHEDHORZ,
            0, y, client_w, S(2),
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_SEP)), g_hinst, nullptr);

        const int footer_h = S(56);
        const int btn_w = S(92);
        const int btn_h = S(28);
        const int btn_y = y + (footer_h - btn_h) / 2;
        const int cancel_x = client_w - margin - btn_w;
        const int ok_x = cancel_x - S(10) - btn_w;

        HWND hOk = CreateWindowExW(
            0, L"BUTTON", str.ok,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            ok_x, btn_y, btn_w, btn_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDOK)), g_hinst, nullptr);
        SendMessageW(hOk, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);

        HWND hCancel = CreateWindowExW(
            0, L"BUTTON", str.cancel,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            cancel_x, btn_y, btn_w, btn_h,
            hdlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDCANCEL)), g_hinst, nullptr);
        SendMessageW(hCancel, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_body), FALSE);

        const int client_h = y + footer_h;
        RECT wr{0, 0, client_w, client_h};
        AdjustWindowRectEx(&wr, static_cast<DWORD>(GetWindowLongPtrW(hdlg, GWL_STYLE)), FALSE,
                           static_cast<DWORD>(GetWindowLongPtrW(hdlg, GWL_EXSTYLE)));
        SetWindowPos(hdlg, nullptr, 0, 0, wr.right - wr.left, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER);
        center_dialog(hdlg, st->parent);
        SetForegroundWindow(hdlg);

        if (!st->init_user.empty()) {
            SetFocus(hPass);
        } else {
            SetFocus(hUser);
        }
        return FALSE;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hdlg, &ps);
        if (st) {
            RECT cr{};
            GetClientRect(hdlg, &cr);
            RECT top{0, 0, cr.right, st->footer_y};
            RECT bot{0, st->footer_y, cr.right, cr.bottom};
            FillRect(hdc, &top, st->brush_white);
            FillRect(hdc, &bot, st->brush_footer);
        }
        EndPaint(hdlg, &ps);
        return TRUE;
    }

    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN: {
        if (!st) break;
        HDC hdc = reinterpret_cast<HDC>(wp);
        HWND ctrl = reinterpret_cast<HWND>(lp);
        int id = GetDlgCtrlID(ctrl);
        if (id == IDOK || id == IDCANCEL) {
            SetBkColor(hdc, RGB(243, 243, 243));
            return reinterpret_cast<INT_PTR>(st->brush_footer);
        }
        SetBkColor(hdc, RGB(255, 255, 255));
        if (id == IDC_ERR) {
            SetTextColor(hdc, RGB(196, 43, 28));
        } else {
            SetTextColor(hdc, RGB(24, 24, 24));
        }
        return reinterpret_cast<INT_PTR>(st->brush_white);
    }

    case WM_COMMAND: {
        const WORD id = LOWORD(wp);
        if (id == IDOK && st) {
            HWND hUser = GetDlgItem(hdlg, IDC_USER);
            HWND hPass = GetDlgItem(hdlg, IDC_PASS);
            int ulen = GetWindowTextLengthW(hUser);
            std::wstring user(static_cast<size_t>(ulen) + 1, L'\0');
            if (ulen > 0) GetWindowTextW(hUser, user.data(), ulen + 1);
            user.resize(static_cast<size_t>(ulen));

            if (user.empty()) {
                MessageBoxW(hdlg, ui_strings().need_user, st->caption.c_str(), MB_OK | MB_ICONWARNING);
                SetFocus(hUser);
                return TRUE;
            }

            int plen = GetWindowTextLengthW(hPass);
            st->out_pass.assign(static_cast<size_t>(plen) + 1, L'\0');
            if (plen > 0) GetWindowTextW(hPass, st->out_pass.data(), plen + 1);

            st->out_user = std::move(user);
            if (st->show_save) {
                st->save_checked = (IsDlgButtonChecked(hdlg, IDC_SAVE) == BST_CHECKED);
            }
            st->accepted = true;
            EndDialog(hdlg, IDOK);
            return TRUE;
        }
        if (id == IDCANCEL) {
            EndDialog(hdlg, IDCANCEL);
            return TRUE;
        }
        break;
    }

    case WM_CLOSE:
        EndDialog(hdlg, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

// Minimal empty DLGTEMPLATE header (controls are built DPI-scaled in WM_INITDIALOG).
struct EmptyDialogTemplate {
    DLGTEMPLATE dlg;
    WORD menu;
    WORD wnd_class;
    WORD title;
};

bool pack_auth_buffer(const CredApi& api, DWORD pack_flags, std::wstring& user, std::vector<wchar_t>& pass,
                      LPVOID* out_buf, ULONG* out_size, DWORD* out_err) {
    if (!api.pack) {
        if (out_err) *out_err = ERROR_PROC_NOT_FOUND;
        return false;
    }
    DWORD cb = 0;
    BOOL ok = api.pack(pack_flags, user.data(), pass.data(), nullptr, &cb);
    DWORD err = GetLastError();
    if (!ok && err != ERROR_INSUFFICIENT_BUFFER) {
        if (out_err) *out_err = err;
        return false;
    }
    if (cb == 0) {
        if (out_err) *out_err = ERROR_INVALID_DATA;
        return false;
    }
    void* mem = CoTaskMemAlloc(cb);
    if (!mem) {
        if (out_err) *out_err = ERROR_OUTOFMEMORY;
        return false;
    }
    std::memset(mem, 0, cb);
    if (!api.pack(pack_flags, user.data(), pass.data(), static_cast<PBYTE>(mem), &cb)) {
        err = GetLastError();
        SecureZeroMemory(mem, cb);
        CoTaskMemFree(mem);
        if (out_err) *out_err = err;
        return false;
    }
    *out_buf = mem;
    *out_size = cb;
    if (out_err) *out_err = ERROR_SUCCESS;
    return true;
}

}  // namespace

extern "C" {

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hinst = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}

DWORD WINAPI PntCredUIPromptForWindowsCredentialsW(
    PCREDUI_INFOW pUiInfo,
    DWORD dwAuthError,
    ULONG* pulAuthPackage,
    LPCVOID pvInAuthBuffer,
    ULONG ulInAuthBufferSize,
    LPVOID* ppvOutAuthBuffer,
    ULONG* pulOutAuthBufferSize,
    BOOL* pfSave,
    DWORD dwFlags) {
    if (!ppvOutAuthBuffer || !pulOutAuthBufferSize || !pulAuthPackage) {
        return ERROR_INVALID_PARAMETER;
    }
    *ppvOutAuthBuffer = nullptr;
    *pulOutAuthBufferSize = 0;

    CredApi api = resolve_credui();
    const Strings& str = ui_strings();

    DialogState st;
    if (pUiInfo && pUiInfo->cbSize >= sizeof(DWORD)) {
        st.parent = pUiInfo->hwndParent;
        if (pUiInfo->pszCaptionText && pUiInfo->pszCaptionText[0]) st.caption = pUiInfo->pszCaptionText;
        if (pUiInfo->pszMessageText && pUiInfo->pszMessageText[0]) st.message = pUiInfo->pszMessageText;
    }
    if (st.caption.empty()) st.caption = str.default_caption;
    if (st.message.empty()) st.message = str.default_message;
    if (dwAuthError) st.error_text = format_auth_error(dwAuthError);

    st.show_save = (pfSave != nullptr) && ((dwFlags & CREDUIWIN_CHECKBOX) != 0);
    st.save_checked = (pfSave != nullptr && *pfSave != FALSE);

    // Pre-fill username from pvInAuthBuffer if supplied.
    if (pvInAuthBuffer && ulInAuthBufferSize > 0 && api.unpack) {
        std::vector<wchar_t> user(CREDUI_MAX_USERNAME_LENGTH + 1, L'\0');
        std::vector<wchar_t> domain(CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1, L'\0');
        std::vector<wchar_t> pass(CREDUI_MAX_PASSWORD_LENGTH + 1, L'\0');
        for (DWORD unpack_flags : {DWORD(CRED_PACK_PROTECTED_CREDENTIALS), DWORD(0)}) {
            DWORD cch_u = static_cast<DWORD>(user.size());
            DWORD cch_d = static_cast<DWORD>(domain.size());
            DWORD cch_p = static_cast<DWORD>(pass.size());
            if (api.unpack(unpack_flags, const_cast<PVOID>(pvInAuthBuffer), ulInAuthBufferSize,
                           user.data(), &cch_u, domain.data(), &cch_d, pass.data(), &cch_p)) {
                std::wstring u(user.data());
                std::wstring d(domain.data());
                if (!d.empty() && !u.empty() && u.find(L'\\') == std::wstring::npos && u.find(L'@') == std::wstring::npos) {
                    st.init_user = d + L"\\" + u;
                } else if (!u.empty()) {
                    st.init_user = u;
                }
                break;
            }
        }
        SecureZeroMemory(pass.data(), pass.size() * sizeof(wchar_t));
    }

    if ((dwFlags & CREDUIWIN_IN_CRED_ONLY) && !st.init_user.empty()) {
        st.user_readonly = true;
    }

    EmptyDialogTemplate tmpl{};
    tmpl.dlg.style = DS_MODALFRAME | WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
    tmpl.dlg.dwExtendedStyle = WS_EX_DLGMODALFRAME;
    tmpl.dlg.cdit = 0;
    tmpl.dlg.x = 0;
    tmpl.dlg.y = 0;
    tmpl.dlg.cx = 220;
    tmpl.dlg.cy = 130;

    INT_PTR dlg_res = DialogBoxIndirectParamW(
        g_hinst, &tmpl.dlg, st.parent, dialog_proc, reinterpret_cast<LPARAM>(&st));
    if (dlg_res != IDOK || !st.accepted) {
        return ERROR_CANCELLED;
    }

    if (st.show_save && pfSave) {
        *pfSave = st.save_checked ? TRUE : FALSE;
    }

    // Pack output buffer with CoTaskMemAlloc:
    // mstscax.dll requires CRED_PACK_PROTECTED_CREDENTIALS (1) unless CREDUIWIN_GENERIC is set.
    DWORD pack_err = ERROR_SUCCESS;
    bool packed = false;
    if (!(dwFlags & CREDUIWIN_GENERIC)) {
        packed = pack_auth_buffer(api, CRED_PACK_PROTECTED_CREDENTIALS, st.out_user, st.out_pass,
                                  ppvOutAuthBuffer, pulOutAuthBufferSize, &pack_err);
        if (!packed) {
            wchar_t dbg[160];
            wsprintfW(dbg, L"[pntwincredui] CredPackAuthenticationBufferW(PROTECTED) failed (err=%lu), falling back to unprotected\n",
                      static_cast<unsigned long>(pack_err));
            OutputDebugStringW(dbg);
        }
    }
    if (!packed) {
        packed = pack_auth_buffer(api, 0, st.out_user, st.out_pass,
                                  ppvOutAuthBuffer, pulOutAuthBufferSize, &pack_err);
    }
    if (!packed) {
        return pack_err ? pack_err : ERROR_GEN_FAILURE;
    }

    if (*pulAuthPackage == 0) {
        *pulAuthPackage = resolve_default_auth_package();
    }
    return ERROR_SUCCESS;
}

DWORD WINAPI PntCredUIPromptForWindowsCredentialsA(
    PCREDUI_INFOA pUiInfo,
    DWORD dwAuthError,
    ULONG* pulAuthPackage,
    LPCVOID pvInAuthBuffer,
    ULONG ulInAuthBufferSize,
    LPVOID* ppvOutAuthBuffer,
    ULONG* pulOutAuthBufferSize,
    BOOL* pfSave,
    DWORD dwFlags) {
    auto widen = [](const char* s) -> std::wstring {
        if (!s || !*s) return {};
        int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
        if (n <= 1) return {};
        std::wstring out(static_cast<size_t>(n - 1), L'\0');
        MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n);
        return out;
    };
    CREDUI_INFOW info_w{sizeof info_w};
    std::wstring cap, msg;
    PCREDUI_INFOW p_w = nullptr;
    if (pUiInfo) {
        info_w.hwndParent = pUiInfo->hwndParent;
        info_w.hbmBanner = pUiInfo->hbmBanner;
        cap = widen(pUiInfo->pszCaptionText);
        msg = widen(pUiInfo->pszMessageText);
        info_w.pszCaptionText = cap.empty() ? nullptr : cap.c_str();
        info_w.pszMessageText = msg.empty() ? nullptr : msg.c_str();
        p_w = &info_w;
    }
    return PntCredUIPromptForWindowsCredentialsW(
        p_w, dwAuthError, pulAuthPackage, pvInAuthBuffer, ulInAuthBufferSize,
        ppvOutAuthBuffer, pulOutAuthBufferSize, pfSave, dwFlags);
}

}  // extern "C"
