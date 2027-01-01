// pntview: Native Linux desktop presentation client for PocketNT.
// Speaks the abstract Unix stream socket protocol defined in PocketNT/kernel/src/win32k/host.cpp
// and PocketNT/kernel/src/win32k/input.cpp.
//
// Features:
// - Connects to abstract Unix socket (\0<session>) or filesystem Unix socket (/path)
// - Sends initial size `z <w> <h>` (or `v <hwnd> <w> <h>`) and optional `r\t<prog>\t...`
// - Receives `f <w> <h> <stride> <offset>` + SCM_RIGHTS memfd, mmaps BGRX framebuffer
// - Applies dirty rect updates (`d x y w h`) to an SDL2 streaming texture (XRGB8888 / BGRX32)
// - Forwards mouse move/buttons/wheel/hwheel, keyboard VK codes + UTF-8/IME text, window resize,
//   focus, bidirectional clipboard (`p`), and applies cursor shapes (`q`)
// - Supports `--headless-dump <bmp>` (zero display server), `--dump-bmp <bmp>` (SDL2/Xvfb),
//   and `--script <file>` for automated interactive desktop verification and multi-screenshot capture

#include <SDL.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using u8 = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;

struct Rect {
    i32 x = 0, y = 0, w = 0, h = 0;
};

struct WindowInfo {
    u64 hwnd = 0;
    bool minimized = false;
    std::string program;
    std::string title;
};

struct Config {
    std::string session = "pocketnt";
    i32 width = 1280;
    i32 height = 720;
    u32 dpi = 0;
    std::string title = "PocketNT";
    u64 view_hwnd = 0;
    std::vector<std::string> run_cmd;
    int connect_timeout_ms = 30000;
    std::string headless_dump;
    std::string sdl_dump;
    std::string script_path;
    bool headless_script = false;
    int wait_ms = 500;
    int max_wait_ms = 10000;
    int min_dirty = 1;
    bool linear_scale = true;
    bool hidpi = false;
    bool verbose = false;
};

std::atomic<bool> g_sig_quit{false};
void on_signal(int) { g_sig_quit.store(true, std::memory_order_release); }

u64 now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

#if defined(__APPLE__)
std::string macos_unix_socket_path(const std::string& name) {
    std::string safe;
    safe.reserve(name.size());
    for (char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
            safe.push_back(c);
        } else {
            safe.push_back('_');
        }
    }
    char prefix[40];
    std::snprintf(prefix, sizeof prefix, "/tmp/anynt-%u-", static_cast<unsigned>(::getuid()));
    std::string path = std::string(prefix) + safe + ".sock";
    if (path.size() >= sizeof(sockaddr_un::sun_path)) {
        u64 h = 0xCBF29CE484222325ull;
        for (unsigned char ch : name) h = (h ^ ch) * 0x100000001B3ull;
        char hbuf[32];
        std::snprintf(hbuf, sizeof hbuf, "%016llx", static_cast<unsigned long long>(h));
        path = std::string(prefix) + hbuf + ".sock";
    }
    return path;
}

void set_fd_cloexec(int fd) {
    if (fd < 0) return;
    int fl = ::fcntl(fd, F_GETFD, 0);
    if (fl >= 0) ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}
#endif

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool write_bmp(const std::string& path, const u8* pixels, i32 w, i32 h, i32 stride) {
    if (!pixels || w <= 0 || h <= 0 || stride < w * 4) return false;
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;

    u8 hdr[54] = {};
    hdr[0] = 'B';
    hdr[1] = 'M';
    auto put32 = [&](int off, u32 v) { std::memcpy(hdr + off, &v, 4); };
    u32 row_bytes = static_cast<u32>(w) * 4u;
    u32 img_bytes = row_bytes * static_cast<u32>(h);
    put32(2, 54u + img_bytes);
    put32(10, 54u);
    put32(14, 40u);
    put32(18, static_cast<u32>(w));
    put32(22, static_cast<u32>(-h));  // top-down BGRX
    put32(26, 1u | (32u << 16));
    put32(34, img_bytes);

    auto write_all = [&](const void* data, size_t n) -> bool {
        const u8* p = static_cast<const u8*>(data);
        while (n > 0) {
            ssize_t k = ::write(fd, p, n);
            if (k < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (k == 0) return false;
            p += k;
            n -= static_cast<size_t>(k);
        }
        return true;
    };

    bool ok = write_all(hdr, sizeof hdr);
    for (i32 y = 0; ok && y < h; ++y) {
        ok = write_all(pixels + static_cast<size_t>(y) * static_cast<size_t>(stride), row_bytes);
    }
    ::close(fd);
    if (!ok) return false;
    return ::rename(tmp.c_str(), path.c_str()) == 0;
}

std::string normalize_clip(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        if (ch != '\r') out.push_back(ch);
    }
    return out;
}

std::string escape_clip(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        if (ch == '\r') continue;
        if (ch == '\\') out += "\\\\";
        else if (ch == '\n') out += "\\n";
        else out += ch;
    }
    return out;
}

std::string unescape_clip(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char next = s[++i];
            out += (next == 'n') ? '\n' : next;
        } else {
            out += s[i];
        }
    }
    return out;
}

// Map SDL_Scancode to Windows Virtual-Key code (VK_*), matching PocketNT/kernel/src/win32k/input.cpp.
u32 sdl_scancode_to_vk(SDL_Scancode sc) {
    if (sc >= SDL_SCANCODE_A && sc <= SDL_SCANCODE_Z) return 'A' + (sc - SDL_SCANCODE_A);
    if (sc >= SDL_SCANCODE_1 && sc <= SDL_SCANCODE_9) return '1' + (sc - SDL_SCANCODE_1);
    if (sc == SDL_SCANCODE_0) return '0';
    if (sc >= SDL_SCANCODE_F1 && sc <= SDL_SCANCODE_F12) return 0x70 + (sc - SDL_SCANCODE_F1);
    if (sc >= SDL_SCANCODE_F13 && sc <= SDL_SCANCODE_F24) return 0x7C + (sc - SDL_SCANCODE_F13);
    switch (sc) {
    case SDL_SCANCODE_RETURN: return 0x0D;
    case SDL_SCANCODE_ESCAPE: return 0x1B;
    case SDL_SCANCODE_BACKSPACE: return 0x08;
    case SDL_SCANCODE_TAB: return 0x09;
    case SDL_SCANCODE_SPACE: return 0x20;
    case SDL_SCANCODE_MINUS: return 0xBD;
    case SDL_SCANCODE_EQUALS: return 0xBB;
    case SDL_SCANCODE_LEFTBRACKET: return 0xDB;
    case SDL_SCANCODE_RIGHTBRACKET: return 0xDD;
    case SDL_SCANCODE_BACKSLASH: return 0xDC;
    case SDL_SCANCODE_NONUSHASH: return 0xDC;
    case SDL_SCANCODE_SEMICOLON: return 0xBA;
    case SDL_SCANCODE_APOSTROPHE: return 0xDE;
    case SDL_SCANCODE_GRAVE: return 0xC0;
    case SDL_SCANCODE_COMMA: return 0xBC;
    case SDL_SCANCODE_PERIOD: return 0xBE;
    case SDL_SCANCODE_SLASH: return 0xBF;
    case SDL_SCANCODE_NONUSBACKSLASH: return 0xE2;
    case SDL_SCANCODE_CAPSLOCK: return 0x14;
    case SDL_SCANCODE_PRINTSCREEN: return 0x2C;
    case SDL_SCANCODE_SCROLLLOCK: return 0x91;
    case SDL_SCANCODE_PAUSE: return 0x13;
    case SDL_SCANCODE_INSERT: return 0x2D;
    case SDL_SCANCODE_HOME: return 0x24;
    case SDL_SCANCODE_PAGEUP: return 0x21;
    case SDL_SCANCODE_DELETE: return 0x2E;
    case SDL_SCANCODE_END: return 0x23;
    case SDL_SCANCODE_PAGEDOWN: return 0x22;
    case SDL_SCANCODE_RIGHT: return 0x27;
    case SDL_SCANCODE_LEFT: return 0x25;
    case SDL_SCANCODE_DOWN: return 0x28;
    case SDL_SCANCODE_UP: return 0x26;
    case SDL_SCANCODE_NUMLOCKCLEAR: return 0x90;
    case SDL_SCANCODE_KP_DIVIDE: return 0x6F;
    case SDL_SCANCODE_KP_MULTIPLY: return 0x6A;
    case SDL_SCANCODE_KP_MINUS: return 0x6D;
    case SDL_SCANCODE_KP_PLUS: return 0x6B;
    case SDL_SCANCODE_KP_ENTER: return 0x0D;
    case SDL_SCANCODE_KP_1: return 0x61;
    case SDL_SCANCODE_KP_2: return 0x62;
    case SDL_SCANCODE_KP_3: return 0x63;
    case SDL_SCANCODE_KP_4: return 0x64;
    case SDL_SCANCODE_KP_5: return 0x65;
    case SDL_SCANCODE_KP_6: return 0x66;
    case SDL_SCANCODE_KP_7: return 0x67;
    case SDL_SCANCODE_KP_8: return 0x68;
    case SDL_SCANCODE_KP_9: return 0x69;
    case SDL_SCANCODE_KP_0: return 0x60;
    case SDL_SCANCODE_KP_PERIOD: return 0x6E;
    case SDL_SCANCODE_APPLICATION: return 0x5D;
    case SDL_SCANCODE_LCTRL: return 0xA2;
    case SDL_SCANCODE_LSHIFT: return 0xA0;
    case SDL_SCANCODE_LALT: return 0xA4;
    case SDL_SCANCODE_LGUI: return 0x5B;
    case SDL_SCANCODE_RCTRL: return 0xA3;
    case SDL_SCANCODE_RSHIFT: return 0xA1;
    case SDL_SCANCODE_RALT: return 0xA5;
    case SDL_SCANCODE_RGUI: return 0x5C;
    case SDL_SCANCODE_MUTE: return 0xAD;
    case SDL_SCANCODE_VOLUMEUP: return 0xAF;
    case SDL_SCANCODE_VOLUMEDOWN: return 0xAE;
    case SDL_SCANCODE_AUDIONEXT: return 0xB0;
    case SDL_SCANCODE_AUDIOPREV: return 0xB1;
    case SDL_SCANCODE_AUDIOSTOP: return 0xB2;
    case SDL_SCANCODE_AUDIOPLAY: return 0xB3;
    default: return 0;
    }
}

SDL_SystemCursor idc_to_sdl_cursor(u32 shape) {
    switch (shape) {
    case 32513: return SDL_SYSTEM_CURSOR_IBEAM;
    case 32514: return SDL_SYSTEM_CURSOR_WAIT;
    case 32515: return SDL_SYSTEM_CURSOR_CROSSHAIR;
    case 32642: return SDL_SYSTEM_CURSOR_SIZENWSE;
    case 32643: return SDL_SYSTEM_CURSOR_SIZENESW;
    case 32644: return SDL_SYSTEM_CURSOR_SIZEWE;
    case 32645: return SDL_SYSTEM_CURSOR_SIZENS;
    case 32646: return SDL_SYSTEM_CURSOR_SIZEALL;
    case 32648: return SDL_SYSTEM_CURSOR_NO;
    case 32649: return SDL_SYSTEM_CURSOR_HAND;
    case 32650: return SDL_SYSTEM_CURSOR_WAITARROW;
    default: return SDL_SYSTEM_CURSOR_ARROW;
    }
}

class SessionClient {
public:
    explicit SessionClient(const Config& cfg) : cfg_(cfg) {}

    ~SessionClient() { stop(); }

    void set_wake_event(u32 sdl_event_type) { sdl_wake_event_ = sdl_event_type; }

    bool connect_and_start() {
        const u64 deadline = cfg_.connect_timeout_ms > 0 ? now_ms() + static_cast<u64>(cfg_.connect_timeout_ms) : ~0ull;
        int fd = -1;
        while (!g_sig_quit.load(std::memory_order_acquire)) {
#if defined(__APPLE__)
            fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd >= 0) {
                set_fd_cloexec(fd);
                int one = 1;
                ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
            }
#else
            fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#endif
            if (fd < 0) {
                fprintf(stderr, "[pntview] socket() failed: %s\n", strerror(errno));
                return false;
            }
            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            socklen_t len = 0;
            if (!cfg_.session.empty() && (cfg_.session[0] == '/' || cfg_.session[0] == '.')) {
                size_t n = std::min(cfg_.session.size(), sizeof(addr.sun_path) - 1);
                std::memcpy(addr.sun_path, cfg_.session.data(), n);
                addr.sun_path[n] = '\0';
                len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n + 1);
#if defined(__APPLE__)
                addr.sun_len = static_cast<unsigned char>(len);
#endif
            } else {
#if defined(__APPLE__)
                const std::string path = macos_unix_socket_path(cfg_.session);
                size_t n = std::min(path.size(), sizeof(addr.sun_path) - 1);
                std::memcpy(addr.sun_path, path.data(), n);
                addr.sun_path[n] = '\0';
                len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n + 1);
                addr.sun_len = static_cast<unsigned char>(len);
#else
                size_t n = std::min(cfg_.session.size(), sizeof(addr.sun_path) - 2);
                addr.sun_path[0] = '\0';
                std::memcpy(addr.sun_path + 1, cfg_.session.data(), n);
                len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + n);
#endif
            }
            if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0) break;
            int err = errno;
            ::close(fd);
            fd = -1;
            if (now_ms() >= deadline) {
                fprintf(stderr, "[pntview] connect(%s) timed out: %s\n", cfg_.session.c_str(), strerror(err));
                return false;
            }
            usleep(50000);
        }
        if (fd < 0) return false;
        sock_fd_ = fd;
        if (cfg_.verbose) fprintf(stderr, "[pntview] connected to session '%s'\n", cfg_.session.c_str());

        send_size(cfg_.width, cfg_.height);
        send_line("f");
        if (!cfg_.run_cmd.empty()) {
            std::string cmd = "r";
            for (const auto& arg : cfg_.run_cmd) {
                cmd.push_back('\t');
                cmd += arg;
            }
            send_line(cmd);
        }

        running_.store(true, std::memory_order_release);
        reader_ = std::thread(&SessionClient::read_loop, this);
        return true;
    }

    void stop() {
        running_.store(false, std::memory_order_release);
        if (sock_fd_ >= 0) ::shutdown(sock_fd_, SHUT_RDWR);
        if (reader_.joinable()) reader_.join();
        if (sock_fd_ >= 0) {
            ::close(sock_fd_);
            sock_fd_ = -1;
        }
        std::lock_guard lk(mu_);
        unmap_locked();
        for (int fd : pending_fds_) ::close(fd);
        pending_fds_.clear();
    }

    bool send_line(const std::string& line) {
        std::lock_guard lk(send_mu_);
        if (sock_fd_ < 0) return false;
        std::string s = line + "\n";
        size_t at = 0;
        while (at < s.size()) {
#if defined(__APPLE__)
            ssize_t n = ::send(sock_fd_, s.data() + at, s.size() - at, 0);
#else
            ssize_t n = ::send(sock_fd_, s.data() + at, s.size() - at, MSG_NOSIGNAL);
#endif
            if (n < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (n == 0) return false;
            at += static_cast<size_t>(n);
        }
        return true;
    }

    void send_size(i32 w, i32 h, u32 dpi = 0) {
        if (cfg_.view_hwnd) {
            send_line("v " + std::to_string(cfg_.view_hwnd) + " " + std::to_string(w) + " " + std::to_string(h));
        } else if (dpi >= 96 && dpi <= 480) {
            send_line("z " + std::to_string(w) + " " + std::to_string(h) + " " + std::to_string(dpi));
        } else if (cfg_.dpi >= 96 && cfg_.dpi <= 480) {
            send_line("z " + std::to_string(w) + " " + std::to_string(h) + " " + std::to_string(cfg_.dpi));
        } else {
            send_line("z " + std::to_string(w) + " " + std::to_string(h));
        }
    }

    bool dump_headless(const std::string& path) {
        const u64 start = now_ms();
        const u64 max_end = start + static_cast<u64>(std::max(cfg_.max_wait_ms, 100));
        std::unique_lock lk(mu_);
        for (;;) {
            if (g_sig_quit.load(std::memory_order_acquire)) break;
            u64 now = now_ms();
            if (has_frame_ && dirty_count_ >= static_cast<u64>(cfg_.min_dirty)) {
                u64 settle_at = last_dirty_ms_ + static_cast<u64>(std::max(cfg_.wait_ms, 0));
                if (now >= settle_at || ended_ || disconnected_) break;
                u64 wait_until = std::min(settle_at, max_end);
                if (now >= wait_until) break;
                cv_.wait_for(lk, std::chrono::milliseconds(wait_until - now));
            } else {
                if (ended_ || disconnected_ || now >= max_end) break;
                cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(50, max_end - now)));
            }
        }
        if (!has_frame_ || !fb_pixels_) {
            fprintf(stderr, "[pntview] no framebuffer received before exit (ended=%d disc=%d)\n",
                    int(ended_), int(disconnected_));
            return false;
        }
        bool ok = write_bmp(path, fb_pixels_, fb_w_, fb_h_, fb_stride_);
        if (cfg_.verbose || !ok) {
            fprintf(stderr, "[pntview] headless dump %s (%dx%d, dirty=%llu): %s\n",
                    path.c_str(), fb_w_, fb_h_, static_cast<unsigned long long>(dirty_count_),
                    ok ? "ok" : "FAILED");
        }
        return ok;
    }

    bool dump_current_bmp(const std::string& path) {
        std::lock_guard lk(mu_);
        if (!has_frame_ || !fb_pixels_) return false;
        return write_bmp(path, fb_pixels_, fb_w_, fb_h_, fb_stride_);
    }

    // Script wait helpers (safe to call from script thread while SDL or headless runs).
    bool wait_shell(int timeout_ms) {
        u64 end = now_ms() + static_cast<u64>(std::max(timeout_ms, 100));
        std::unique_lock lk(mu_);
        while (!shell_ready_ && !ended_ && !disconnected_ && !g_sig_quit.load()) {
            u64 now = now_ms();
            if (now >= end) return false;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(100, end - now)));
        }
        return shell_ready_;
    }

    bool wait_window(const std::string& needle, int timeout_ms) {
        std::string low = to_lower(needle);
        u64 end = now_ms() + static_cast<u64>(std::max(timeout_ms, 100));
        std::unique_lock lk(mu_);
        auto match = [&]() {
            for (const auto& [hwnd, info] : windows_) {
                if (to_lower(info.program).find(low) != std::string::npos ||
                    to_lower(info.title).find(low) != std::string::npos) return true;
            }
            return false;
        };
        while (!match() && !ended_ && !disconnected_ && !g_sig_quit.load()) {
            u64 now = now_ms();
            if (now >= end) return false;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(100, end - now)));
        }
        return match();
    }

    bool wait_dirty_delta(u64 base_dirty, u64 delta, int timeout_ms) {
        u64 end = now_ms() + static_cast<u64>(std::max(timeout_ms, 100));
        std::unique_lock lk(mu_);
        while (dirty_count_ < base_dirty + delta && !ended_ && !disconnected_ && !g_sig_quit.load()) {
            u64 now = now_ms();
            if (now >= end) return false;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(50, end - now)));
        }
        return dirty_count_ >= base_dirty + delta;
    }

    bool wait_clipboard(const std::string& needle, int timeout_ms, std::string& got) {
        u64 end = now_ms() + static_cast<u64>(std::max(timeout_ms, 100));
        std::unique_lock lk(mu_);
        auto match = [&]() {
            return !host_clip_.empty() && (needle.empty() || host_clip_.find(needle) != std::string::npos);
        };
        while (!match() && !ended_ && !disconnected_ && !g_sig_quit.load()) {
            u64 now = now_ms();
            if (now >= end) break;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(50, end - now)));
        }
        got = host_clip_;
        return match();
    }

    bool wait_caret(int timeout_ms, Rect& out) {
        u64 end = now_ms() + static_cast<u64>(std::max(timeout_ms, 100));
        std::unique_lock lk(mu_);
        auto match = [&]() { return caret_.w > 0 && caret_.h > 0; };
        while (!match() && !ended_ && !disconnected_ && !g_sig_quit.load()) {
            u64 now = now_ms();
            if (now >= end) break;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<u64>(50, end - now)));
        }
        out = caret_;
        return match();
    }

    void print_windows() {
        std::lock_guard lk(mu_);
        fprintf(stderr, "[pntview] shell=%d front=%llu dirty=%llu windows=%zu:\n",
                int(shell_ready_), static_cast<unsigned long long>(front_hwnd_),
                static_cast<unsigned long long>(dirty_count_), windows_.size());
        for (const auto& [hwnd, info] : windows_) {
            fprintf(stderr, "  hwnd=%llu min=%d prog='%s' title='%s'\n",
                    static_cast<unsigned long long>(hwnd), int(info.minimized),
                    info.program.c_str(), info.title.c_str());
        }
    }

    void request_quit() {
        {
            std::lock_guard lk(mu_);
            script_quit_ = true;
        }
        wake_ui();
    }

    std::mutex& mutex() { return mu_; }

    const u8* fb_pixels_locked() const { return fb_pixels_; }
    i32 fb_w_locked() const { return fb_w_; }
    i32 fb_h_locked() const { return fb_h_; }
    i32 fb_stride_locked() const { return fb_stride_; }
    bool has_frame_locked() const { return has_frame_; }
    u64 dirty_count_locked() const { return dirty_count_; }
    u64 last_dirty_ms_locked() const { return last_dirty_ms_; }
    bool ended_locked() const { return ended_; }
    bool disconnected_locked() const { return disconnected_; }
    bool script_quit_locked() const { return script_quit_; }

    bool take_recreate_locked() {
        bool v = fb_recreate_;
        fb_recreate_ = false;
        return v;
    }

    void take_dirty_locked(std::vector<Rect>& out) {
        out.swap(dirty_rects_);
        dirty_rects_.clear();
    }

    bool take_cursor_locked(u32& shape) {
        if (!cursor_dirty_) return false;
        cursor_dirty_ = false;
        shape = cursor_shape_;
        return true;
    }

    bool take_clipboard_locked(std::string& text) {
        if (!clip_dirty_) return false;
        clip_dirty_ = false;
        text = host_clip_;
        return true;
    }

    bool take_title_locked(std::string& title) {
        if (!title_dirty_) return false;
        title_dirty_ = false;
        title = dynamic_title_;
        return true;
    }

    bool take_caret_locked(Rect& r) {
        if (!caret_dirty_) return false;
        caret_dirty_ = false;
        r = caret_;
        return true;
    }

    bool take_mouse_held_locked(bool& held) {
        if (!mouse_held_dirty_) return false;
        mouse_held_dirty_ = false;
        held = mouse_held_;
        return true;
    }

    bool take_keep_awake_locked(bool& awake) {
        if (!keep_awake_dirty_) return false;
        keep_awake_dirty_ = false;
        awake = keep_awake_;
        return true;
    }

    void clear_wake_pending() { wake_pending_.store(false, std::memory_order_release); }

private:
    void wake_ui() {
        cv_.notify_all();
        if (sdl_wake_event_ != static_cast<u32>(-1) &&
            !wake_pending_.exchange(true, std::memory_order_acq_rel)) {
            SDL_Event ev{};
            ev.type = sdl_wake_event_;
            SDL_PushEvent(&ev);
        }
    }

    void unmap_locked() {
        if (fb_base_ && fb_map_size_) ::munmap(fb_base_, fb_map_size_);
        fb_base_ = nullptr;
        fb_pixels_ = nullptr;
        fb_map_size_ = 0;
        fb_w_ = fb_h_ = fb_stride_ = 0;
    }

    void handle_frame_line(const std::string& line) {
        int w = 0, h = 0, stride = 0, offset = 0;
        if (std::sscanf(line.c_str() + 2, "%d %d %d %d", &w, &h, &stride, &offset) != 4) return;
        int fd = -1;
        if (!pending_fds_.empty()) {
            fd = pending_fds_.front();
            pending_fds_.pop_front();
        }
        if (fd < 0) {
            fprintf(stderr, "[pntview] received 'f %d %d %d %d' without SCM_RIGHTS fd\n", w, h, stride, offset);
            return;
        }
        if (w <= 0 || h <= 0 || stride < w * 4 || offset < 0) {
            fprintf(stderr, "[pntview] invalid frame geometry: %d %d %d %d\n", w, h, stride, offset);
            ::close(fd);
            return;
        }
        size_t map_size = static_cast<size_t>(offset) + static_cast<size_t>(stride) * static_cast<size_t>(h);
        void* base = ::mmap(nullptr, map_size, PROT_READ, MAP_SHARED, fd, 0);
        int saved_err = errno;
        ::close(fd);
        if (base == MAP_FAILED) {
            fprintf(stderr, "[pntview] mmap(size=%zu) failed: %s\n", map_size, strerror(saved_err));
            return;
        }
        {
            std::lock_guard lk(mu_);
            unmap_locked();
            fb_base_ = static_cast<u8*>(base);
            fb_map_size_ = map_size;
            fb_pixels_ = fb_base_ + offset;
            fb_w_ = w;
            fb_h_ = h;
            fb_stride_ = stride;
            fb_recreate_ = true;
            has_frame_ = true;
            dirty_rects_.clear();
            dirty_rects_.push_back(Rect{0, 0, w, h});
            if (cfg_.verbose) {
                fprintf(stderr, "[pntview] mapped frame %dx%d stride=%d offset=%d\n", w, h, stride, offset);
            }
        }
        wake_ui();
    }

    void handle_line(const std::string& line) {
        if (line.empty()) return;
        if (line.size() >= 2 && line[0] == 'f' && line[1] == ' ') {
            handle_frame_line(line);
            return;
        }
        if (line == "e") {
            std::lock_guard lk(mu_);
            ended_ = true;
            wake_ui();
            return;
        }
        if (line == "m" || line.size() < 2) return;

        const char* a = line.c_str() + 2;
        switch (line[0]) {
        case 'm': {
            int held = 0;
            if (std::sscanf(a, "%d", &held) == 1) {
                std::lock_guard lk(mu_);
                mouse_held_ = (held != 0);
                mouse_held_dirty_ = true;
                if (cfg_.verbose) fprintf(stderr, "[pntview] pointer lock: %d\n", held);
            }
            wake_ui();
            break;
        }
        case 'y': {
            int awake = 0;
            if (std::sscanf(a, "%d", &awake) == 1) {
                std::lock_guard lk(mu_);
                keep_awake_ = (awake != 0);
                keep_awake_dirty_ = true;
            }
            wake_ui();
            break;
        }
        case 'd': {
            int x = 0, y = 0, w = 0, h = 0;
            if (std::sscanf(a, "%d %d %d %d", &x, &y, &w, &h) == 4 && w > 0 && h > 0) {
                std::lock_guard lk(mu_);
                if (has_frame_) {
                    i32 x0 = std::clamp(x, 0, fb_w_);
                    i32 y0 = std::clamp(y, 0, fb_h_);
                    i32 x1 = std::clamp(x + w, 0, fb_w_);
                    i32 y1 = std::clamp(y + h, 0, fb_h_);
                    if (x1 > x0 && y1 > y0) {
                        dirty_rects_.push_back(Rect{x0, y0, x1 - x0, y1 - y0});
                        ++dirty_count_;
                        last_dirty_ms_ = now_ms();
                    }
                }
            }
            wake_ui();
            break;
        }
        case 'h': {
            int v = 0;
            if (std::sscanf(a, "%d", &v) == 1 && v != 0) {
                std::lock_guard lk(mu_);
                shell_ready_ = true;
                if (cfg_.verbose) fprintf(stderr, "[pntview] shell ready (h 1)\n");
            }
            wake_ui();
            break;
        }
        case 'q': {
            unsigned shape = 1;
            if (std::sscanf(a, "%u", &shape) == 1) {
                std::lock_guard lk(mu_);
                cursor_shape_ = shape;
                cursor_dirty_ = true;
            }
            wake_ui();
            break;
        }
        case 'i': {
            int x = 0, y = 0, w = 0, h = 0;
            if (std::sscanf(a, "%d %d %d %d", &x, &y, &w, &h) == 4) {
                std::lock_guard lk(mu_);
                caret_ = Rect{x, y, std::max(0, w), std::max(0, h)};
                caret_dirty_ = true;
            }
            wake_ui();
            break;
        }
        case 'p': {
            std::string text = unescape_clip(line.substr(2));
            {
                std::lock_guard lk(mu_);
                host_clip_ = std::move(text);
                clip_dirty_ = true;
            }
            wake_ui();
            break;
        }
        case 'l': {
            size_t t1 = line.find('\t');
            if (t1 != std::string::npos) {
                size_t t2 = line.find('\t', t1 + 1);
                unsigned long long hwnd = 0;
                int minimized = 0;
                if (std::sscanf(a, "%llu %d", &hwnd, &minimized) == 2 && t2 != std::string::npos) {
                    std::string prog = line.substr(t1 + 1, t2 - t1 - 1);
                    std::string title = line.substr(t2 + 1);
                    std::lock_guard lk(mu_);
                    windows_[hwnd] = WindowInfo{hwnd, minimized != 0, prog, title};
                    if (cfg_.verbose) {
                        fprintf(stderr, "[pntview] window hwnd=%llu min=%d prog='%s' title='%s'\n",
                                hwnd, minimized, prog.c_str(), title.c_str());
                    }
                    if (hwnd == front_hwnd_ && !title.empty()) {
                        dynamic_title_ = title + " - " + cfg_.title;
                        title_dirty_ = true;
                    }
                }
            }
            wake_ui();
            break;
        }
        case '-': {
            unsigned long long hwnd = 0;
            if (std::sscanf(a, "%llu", &hwnd) == 1) {
                std::lock_guard lk(mu_);
                windows_.erase(hwnd);
            }
            wake_ui();
            break;
        }
        case 'w':
        case 'u': {
            unsigned long long hwnd = 0;
            if (std::sscanf(a, "%llu", &hwnd) == 1) {
                std::lock_guard lk(mu_);
                front_hwnd_ = hwnd;
                auto it = windows_.find(hwnd);
                if (it != windows_.end() && !it->second.title.empty()) {
                    dynamic_title_ = it->second.title + " - " + cfg_.title;
                } else {
                    dynamic_title_ = cfg_.title;
                }
                title_dirty_ = true;
            }
            wake_ui();
            break;
        }
        case 'x': {
            int restart = 0;
            std::sscanf(a, "%d", &restart);
            if (cfg_.verbose) fprintf(stderr, "[pntview] session ended (restart=%d)\n", restart);
            {
                std::lock_guard lk(mu_);
                ended_ = true;
            }
            wake_ui();
            break;
        }
        default:
            if (cfg_.verbose && line[0] != 'c' && line[0] != 'i') {
                fprintf(stderr, "[pntview] host: %s\n", line.c_str());
            }
            break;
        }
    }

    void read_loop() {
        std::string line;
        char buf[8192];
        alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int) * 8)];
        while (running_.load(std::memory_order_acquire)) {
            iovec io{buf, sizeof buf};
            msghdr msg{};
            msg.msg_iov = &io;
            msg.msg_iovlen = 1;
            msg.msg_control = ctl;
            msg.msg_controllen = sizeof ctl;

#if defined(__APPLE__)
            ssize_t n = ::recvmsg(sock_fd_, &msg, 0);
#else
            ssize_t n = ::recvmsg(sock_fd_, &msg, MSG_CMSG_CLOEXEC);
#endif
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;

            for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                    size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                    const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
                    for (size_t i = 0; i < count; ++i) {
#if defined(__APPLE__)
                        set_fd_cloexec(fds[i]);
#endif
                        pending_fds_.push_back(fds[i]);
                    }
                }
            }

            for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == '\n') {
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    handle_line(line);
                    line.clear();
                } else {
                    line.push_back(buf[i]);
                }
            }
        }
        {
            std::lock_guard lk(mu_);
            disconnected_ = true;
        }
        wake_ui();
    }

    const Config& cfg_;
    int sock_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread reader_;
    std::mutex send_mu_;
    u32 sdl_wake_event_ = static_cast<u32>(-1);
    std::atomic<bool> wake_pending_{false};

    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<int> pending_fds_;
    u8* fb_base_ = nullptr;
    size_t fb_map_size_ = 0;
    const u8* fb_pixels_ = nullptr;
    i32 fb_w_ = 0, fb_h_ = 0, fb_stride_ = 0;
    bool fb_recreate_ = false;
    bool has_frame_ = false;
    std::vector<Rect> dirty_rects_;
    u64 dirty_count_ = 0;
    u64 last_dirty_ms_ = 0;
    bool shell_ready_ = false;
    bool ended_ = false;
    bool disconnected_ = false;
    bool script_quit_ = false;

    u32 cursor_shape_ = 1;
    bool cursor_dirty_ = false;
    std::string host_clip_;
    bool clip_dirty_ = false;
    std::map<u64, WindowInfo> windows_;
    u64 front_hwnd_ = 0;
    std::string dynamic_title_;
    bool title_dirty_ = false;
    Rect caret_{};
    bool caret_dirty_ = false;
    bool mouse_held_ = false;
    bool mouse_held_dirty_ = false;
    bool keep_awake_ = false;
    bool keep_awake_dirty_ = false;
};

int run_script_commands(const std::string& script_path, SessionClient& client, bool verbose) {
    std::ifstream in(script_path);
    if (!in) {
        fprintf(stderr, "[pntview] cannot open script %s\n", script_path.c_str());
        client.request_quit();
        return 1;
    }
    std::string raw;
    int rc = 0;
    while (std::getline(in, raw) && !g_sig_quit.load()) {
        while (!raw.empty() && (raw.back() == '\r' || raw.back() == ' ' || raw.back() == '\t')) raw.pop_back();
        size_t p = 0;
        while (p < raw.size() && (raw[p] == ' ' || raw[p] == '\t')) ++p;
        std::string line = raw.substr(p);
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        std::string op;
        iss >> op;
        if (verbose) fprintf(stderr, "[script] %s\n", line.c_str());

        if (op == "sleep") {
            int ms = 100;
            iss >> ms;
            usleep(static_cast<useconds_t>(std::max(0, ms)) * 1000u);
        } else if (op == "wait-shell") {
            int ms = 30000;
            iss >> ms;
            bool ok = client.wait_shell(ms);
            fprintf(stderr, "[script] wait-shell(%d): %s\n", ms, ok ? "OK" : "TIMEOUT");
            if (!ok) rc = 1;
        } else if (op == "wait-window") {
            std::string needle;
            int ms = 20000;
            iss >> needle >> ms;
            bool ok = client.wait_window(needle, ms);
            fprintf(stderr, "[script] wait-window(%s, %d): %s\n", needle.c_str(), ms, ok ? "OK" : "TIMEOUT");
            if (!ok) rc = 1;
        } else if (op == "wait-dirty") {
            int count = 1, ms = 10000;
            iss >> count >> ms;
            u64 base = 0;
            {
                std::lock_guard lk(client.mutex());
                base = client.dirty_count_locked();
            }
            bool ok = client.wait_dirty_delta(base, static_cast<u64>(std::max(1, count)), ms);
            if (verbose) fprintf(stderr, "[script] wait-dirty(%d, %d): %s\n", count, ms, ok ? "OK" : "TIMEOUT");
        } else if (op == "dump") {
            std::string path;
            iss >> path;
            bool ok = client.dump_current_bmp(path);
            fprintf(stderr, "[script] dump %s: %s\n", path.c_str(), ok ? "OK" : "FAIL");
            if (!ok) rc = 1;
        } else if (op == "run") {
            std::string arg, cmd = "r";
            while (iss >> arg) {
                cmd.push_back('\t');
                cmd += arg;
            }
            client.send_line(cmd);
        } else if (op == "move") {
            int x = 0, y = 0;
            iss >> x >> y;
            client.send_line("m " + std::to_string(x) + " " + std::to_string(y) + " 0");
        } else if (op == "click") {
            int x = 0, y = 0, btn = 1;
            iss >> x >> y;
            if (!(iss >> btn)) btn = 1;
            client.send_line("m " + std::to_string(x) + " " + std::to_string(y) + " 0");
            usleep(30000);
            client.send_line("m " + std::to_string(x) + " " + std::to_string(y) + " " + std::to_string(btn));
            usleep(60000);
            client.send_line("m " + std::to_string(x) + " " + std::to_string(y) + " 0");
        } else if (op == "key") {
            unsigned vk = 0;
            std::string tok;
            if (iss >> tok) vk = static_cast<unsigned>(std::strtoul(tok.c_str(), nullptr, 0));
            client.send_line("k " + std::to_string(vk) + " 1");
            usleep(40000);
            client.send_line("k " + std::to_string(vk) + " 0");
        } else if (op == "keydown" || op == "keyup") {
            unsigned vk = 0;
            std::string tok;
            if (iss >> tok) vk = static_cast<unsigned>(std::strtoul(tok.c_str(), nullptr, 0));
            client.send_line("k " + std::to_string(vk) + (op == "keydown" ? " 1" : " 0"));
        } else if (op == "text") {
            std::string rest;
            std::getline(iss, rest);
            if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
            client.send_line("t " + rest);
        } else if (op == "send") {
            std::string rest;
            std::getline(iss, rest);
            if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
            client.send_line(rest);
        } else if (op == "windows") {
            client.print_windows();
        } else if (op == "wait-clip") {
            std::string needle;
            int ms = 5000;
            iss >> needle >> ms;
            std::string got;
            bool ok = client.wait_clipboard(needle, ms, got);
            fprintf(stderr, "[script] wait-clip(%s, %d): %s (got='%s')\n",
                    needle.c_str(), ms, ok ? "OK" : "TIMEOUT", got.c_str());
            if (!ok) rc = 1;
        } else if (op == "wait-caret") {
            int ms = 5000;
            iss >> ms;
            Rect cr{};
            bool ok = client.wait_caret(ms, cr);
            fprintf(stderr, "[script] wait-caret(%d): %s (rect=%d,%d %dx%d)\n",
                    ms, ok ? "OK" : "TIMEOUT", cr.x, cr.y, cr.w, cr.h);
            if (!ok) rc = 1;
        } else if (op == "quit") {
            break;
        }
    }
    client.request_quit();
    return rc;
}

void usage(const char* prog) {
    fprintf(stderr,
            "Usage: %s [options] [-- <program> [args...]]\n"
            "  -s, --session <name>       Abstract Unix socket name or /path (default: pocketnt)\n"
            "  -W, --width <px>           Initial desktop width (default: 1280)\n"
            "  -H, --height <px>          Initial desktop height (default: 720)\n"
            "  -t, --title <text>         Window title (default: PocketNT)\n"
            "  -r, --run <prog>           Startup program to run in session\n"
            "  --view <hwnd>              Attach single-window view (v <hwnd> w h)\n"
            "  --connect-timeout <ms>     Socket connect timeout ms (default: 30000, 0=forever)\n"
            "  --headless-dump <bmp>      Pure headless mode (no SDL): dump 32-bit BMP and exit\n"
            "  --dump-bmp <bmp>           SDL/Xvfb mode: dump 32-bit BMP after frame settles and exit\n"
            "  --script <file>            Run interactive command script (wait-shell/wait-window/click/key/text/run/dump)\n"
            "  --headless                 Run --script without SDL window\n"
            "  --wait-ms <ms>             Settle wait ms after dirty rect in dump mode (default: 500)\n"
            "  --max-wait-ms <ms>         Max total wait ms in dump mode (default: 10000)\n"
            "  --min-dirty <n>            Minimum dirty rect updates before dump (default: 1)\n"
            "  --scale <linear|nearest>   Texture scaling filter (default: linear)\n"
            "  --dpi <96..480>            Live Windows DPI sent in z <w> <h> <dpi>\n"
            "  --hidpi                    Send Retina physical pixel size to Windows (auto when POCKETNT_DPI>=144)\n"
            "  -v, --verbose              Verbose logging\n",
            prog);
}

#if defined(__APPLE__)
bool is_mac_cmd_chord_key(SDL_Scancode sc) {
    if (sc >= SDL_SCANCODE_A && sc <= SDL_SCANCODE_Z) {
        // Leave macOS system shortcuts (Cmd+Q quit, Cmd+H hide, Cmd+M minimize) to Cocoa.
        return sc != SDL_SCANCODE_Q && sc != SDL_SCANCODE_H && sc != SDL_SCANCODE_M;
    }
    if (sc >= SDL_SCANCODE_1 && sc <= SDL_SCANCODE_0) return true;
    switch (sc) {
    case SDL_SCANCODE_MINUS:
    case SDL_SCANCODE_EQUALS:
    case SDL_SCANCODE_LEFTBRACKET:
    case SDL_SCANCODE_RIGHTBRACKET:
    case SDL_SCANCODE_BACKSLASH:
    case SDL_SCANCODE_SLASH:
    case SDL_SCANCODE_RETURN:
    case SDL_SCANCODE_BACKSPACE:
        return true;
    default:
        return false;
    }
}
#endif

bool is_ime_composing_key(SDL_Scancode sc, SDL_Keycode sym) {
    if (sym >= 0x20 && sym <= 0x7E) return true;
    switch (sc) {
    case SDL_SCANCODE_RETURN:
    case SDL_SCANCODE_KP_ENTER:
    case SDL_SCANCODE_BACKSPACE:
    case SDL_SCANCODE_ESCAPE:
    case SDL_SCANCODE_TAB:
    case SDL_SCANCODE_SPACE:
    case SDL_SCANCODE_LEFT:
    case SDL_SCANCODE_RIGHT:
    case SDL_SCANCODE_UP:
    case SDL_SCANCODE_DOWN:
    case SDL_SCANCODE_HOME:
    case SDL_SCANCODE_END:
    case SDL_SCANCODE_PAGEUP:
    case SDL_SCANCODE_PAGEDOWN:
        return true;
    default:
        return false;
    }
}

int run_sdl(const Config& cfg, SessionClient& client) {
    SDL_SetHint(SDL_HINT_RENDER_SCALE_QUALITY, cfg.linear_scale ? "1" : "0");
    // Render native macOS/system Chinese & CJK IME candidate UI anchored at SDL_SetTextInputRect.
    SDL_SetHint(SDL_HINT_IME_SHOW_UI, "1");
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_EVENTS) != 0) {
        fprintf(stderr, "[pntview] SDL_Init failed: %s\n", SDL_GetError());
        return 1;
    }

    u32 wake_ev = SDL_RegisterEvents(1);
    if (wake_ev != static_cast<u32>(-1)) client.set_wake_event(wake_ev);

    u32 win_flags = SDL_WINDOW_RESIZABLE | SDL_WINDOW_SHOWN | SDL_WINDOW_ALLOW_HIGHDPI;
    SDL_Window* win = SDL_CreateWindow(
        cfg.title.c_str(), SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
        cfg.width, cfg.height, win_flags);
    if (!win) {
        fprintf(stderr, "[pntview] SDL_CreateWindow failed: %s\n", SDL_GetError());
        SDL_Quit();
        return 1;
    }

    SDL_Renderer* ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
    if (!ren) ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_SOFTWARE);
    if (!ren) {
        fprintf(stderr, "[pntview] SDL_CreateRenderer failed: %s\n", SDL_GetError());
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 1;
    }

    SDL_StartTextInput();

    std::atomic<int> script_rc{0};
    std::thread script_thr;
    if (!cfg.script_path.empty()) {
        script_thr = std::thread([&] {
            script_rc.store(run_script_commands(cfg.script_path, client, cfg.verbose));
        });
    }

    std::map<SDL_SystemCursor, SDL_Cursor*> cursors;
    auto apply_cursor = [&](u32 shape) {
        if (shape == 0) {
            SDL_ShowCursor(SDL_DISABLE);
            return;
        }
        SDL_ShowCursor(SDL_ENABLE);
        SDL_SystemCursor sc = idc_to_sdl_cursor(shape);
        auto it = cursors.find(sc);
        if (it == cursors.end()) {
            SDL_Cursor* cur = SDL_CreateSystemCursor(sc);
            it = cursors.emplace(sc, cur).first;
        }
        if (it->second) SDL_SetCursor(it->second);
    };

    SDL_Texture* tex = nullptr;
    i32 tex_w = 0, tex_h = 0;
    i32 win_w = cfg.width, win_h = cfg.height;
    auto sync_desktop_size = [&]() {
        int lw = cfg.width, lh = cfg.height;
        SDL_GetWindowSize(win, &lw, &lh);
        win_w = std::clamp<i32>(lw, 200, 4096);
        win_h = std::clamp<i32>(lh, 200, 4096);
        i32 send_w = win_w, send_h = win_h;
        if (cfg.hidpi) {
            int pw = 0, ph = 0;
            if (SDL_GetRendererOutputSize(ren, &pw, &ph) == 0 && pw > 0 && ph > 0) {
                send_w = std::clamp<i32>(pw, 200, 4096);
                send_h = std::clamp<i32>(ph, 200, 4096);
            }
        }
        client.send_size(send_w, send_h);
    };
    if (cfg.hidpi) sync_desktop_size();

    u32 buttons = 0;
    std::string last_clip;
    bool last_key_ascii = false;
    u64 last_key_ms = 0;
    bool ime_composing = false;
    bool window_focused = true;
    bool mouse_held = false;
    u64 last_clip_poll_ms = 0;
    std::set<SDL_Scancode> suppressed_scancodes;
    std::set<u32> held_vks;
#if defined(__APPLE__)
    const bool mac_cmd_to_ctrl = [] {
        const char* v = std::getenv("POCKETNT_MAC_CMD_AS_WIN");
        return !(v && v[0] == '1');
    }();
    bool mac_cmd_down = false;
    bool mac_cmd_synth_ctrl = false;
#endif

    auto send_vk = [&](u32 vk, bool down) {
        if (!vk) return;
        if (down) held_vks.insert(vk);
        else held_vks.erase(vk);
        client.send_line("k " + std::to_string(vk) + " " + (down ? "1" : "0"));
    };

    auto release_all_held = [&]() {
        for (u32 vk : held_vks) {
            client.send_line("k " + std::to_string(vk) + " 0");
        }
        held_vks.clear();
        suppressed_scancodes.clear();
        ime_composing = false;
#if defined(__APPLE__)
        mac_cmd_down = false;
        mac_cmd_synth_ctrl = false;
#endif
        buttons = 0;
    };

    auto sync_clipboard_to_host = [&]() {
        if (!SDL_HasClipboardText()) return;
        char* raw = SDL_GetClipboardText();
        if (!raw) return;
        std::string text = normalize_clip(std::string(raw));
        SDL_free(raw);
        if (!text.empty() && text != last_clip) {
            last_clip = text;
            client.send_line("p " + escape_clip(text));
        }
    };

    auto ime_event_follows = [&]() -> bool {
        SDL_PumpEvents();
        SDL_Event peek[8];
        int n = SDL_PeepEvents(peek, 8, SDL_PEEKEVENT, SDL_FIRSTEVENT, SDL_LASTEVENT);
        for (int i = 0; i < n; ++i) {
            if (peek[i].type == SDL_TEXTEDITING) return true;
            if (peek[i].type == SDL_TEXTINPUT) {
                for (const char* p = peek[i].text.text; *p; ++p) {
                    if (static_cast<unsigned char>(*p) >= 0x80) return true;
                }
            }
            if (peek[i].type == SDL_KEYDOWN) break;
        }
        return false;
    };

    auto to_desktop = [&](int wx, int wy, i32& dx, i32& dy) {
        i32 fw = tex_w > 0 ? tex_w : win_w;
        i32 fh = tex_h > 0 ? tex_h : win_h;
        if (win_w > 0 && win_h > 0 && (win_w != fw || win_h != fh)) {
            dx = static_cast<i32>(static_cast<int64_t>(wx) * fw / win_w);
            dy = static_cast<i32>(static_cast<int64_t>(wy) * fh / win_h);
        } else {
            dx = wx;
            dy = wy;
        }
        dx = std::clamp(dx, 0, std::max(0, fw - 1));
        dy = std::clamp(dy, 0, std::max(0, fh - 1));
    };

    auto apply_caret = [&](const Rect& r) {
        if (r.w <= 0 || r.h <= 0) return;
        i32 fw = tex_w > 0 ? tex_w : win_w;
        i32 fh = tex_h > 0 ? tex_h : win_h;
        SDL_Rect sr{};
        if (fw > 0 && fh > 0 && (win_w != fw || win_h != fh)) {
            sr.x = static_cast<int>(static_cast<int64_t>(r.x) * win_w / fw);
            sr.y = static_cast<int>(static_cast<int64_t>(r.y) * win_h / fh);
            sr.w = std::max(1, static_cast<int>(static_cast<int64_t>(r.w) * win_w / fw));
            sr.h = std::max(1, static_cast<int>(static_cast<int64_t>(r.h) * win_h / fh));
        } else {
            sr = SDL_Rect{r.x, r.y, r.w, r.h};
        }
        SDL_SetTextInputRect(&sr);
    };

    const u64 start_ms = now_ms();
    const u64 max_end_ms = start_ms + static_cast<u64>(std::max(cfg.max_wait_ms, 100));
    bool quit = false;
    bool need_present = true;
    int exit_code = 0;

    while (!quit && !g_sig_quit.load(std::memory_order_acquire)) {
        SDL_Event e;
        if (SDL_WaitEventTimeout(&e, 16)) {
            do {
                switch (e.type) {
                case SDL_QUIT:
                    quit = true;
                    break;
                case SDL_WINDOWEVENT:
                    if (e.window.event == SDL_WINDOWEVENT_SIZE_CHANGED || e.window.event == SDL_WINDOWEVENT_RESIZED) {
                        sync_desktop_size();
                        need_present = true;
                    } else if (e.window.event == SDL_WINDOWEVENT_EXPOSED) {
                        need_present = true;
                    } else if (e.window.event == SDL_WINDOWEVENT_FOCUS_GAINED) {
                        window_focused = true;
                        if (mouse_held) SDL_SetRelativeMouseMode(SDL_TRUE);
                        client.send_line("f");
                        sync_clipboard_to_host();
                    } else if (e.window.event == SDL_WINDOWEVENT_FOCUS_LOST) {
                        window_focused = false;
                        if (mouse_held) SDL_SetRelativeMouseMode(SDL_FALSE);
                        release_all_held();
                    } else if (e.window.event == SDL_WINDOWEVENT_ENTER) {
                        sync_clipboard_to_host();
                    }
                    break;
                case SDL_MOUSEMOTION: {
                    i32 dx = 0, dy = 0;
                    to_desktop(e.motion.x, e.motion.y, dx, dy);
                    i32 rx = e.motion.xrel, ry = e.motion.yrel;
                    i32 fw = tex_w > 0 ? tex_w : win_w;
                    i32 fh = tex_h > 0 ? tex_h : win_h;
                    if (win_w > 0 && win_h > 0 && (win_w != fw || win_h != fh)) {
                        rx = static_cast<i32>(std::lround(static_cast<double>(rx) * fw / win_w));
                        ry = static_cast<i32>(std::lround(static_cast<double>(ry) * fh / win_h));
                    }
                    client.send_line("m " + std::to_string(dx) + " " + std::to_string(dy) + " " +
                                     std::to_string(buttons) + " " + std::to_string(rx) + " " +
                                     std::to_string(ry));
                    break;
                }
                case SDL_MOUSEBUTTONDOWN:
                case SDL_MOUSEBUTTONUP: {
                    u32 bit = 0;
                    if (e.button.button == SDL_BUTTON_LEFT) bit = 1;
                    else if (e.button.button == SDL_BUTTON_RIGHT) bit = 2;
                    else if (e.button.button == SDL_BUTTON_MIDDLE) bit = 4;
                    if (bit) {
                        if (e.type == SDL_MOUSEBUTTONDOWN) buttons |= bit;
                        else buttons &= ~bit;
                        i32 dx = 0, dy = 0;
                        to_desktop(e.button.x, e.button.y, dx, dy);
                        client.send_line("m " + std::to_string(dx) + " " + std::to_string(dy) + " " + std::to_string(buttons));
                    }
                    break;
                }
                case SDL_MOUSEWHEEL: {
                    int sign = (e.wheel.direction == SDL_MOUSEWHEEL_FLIPPED) ? -1 : 1;
                    if (e.wheel.y != 0) client.send_line("w " + std::to_string(e.wheel.y * sign * 120));
                    if (e.wheel.x != 0) client.send_line("h " + std::to_string(e.wheel.x * sign * 120));
                    break;
                }
                case SDL_TEXTEDITING: {
                    ime_composing = (e.edit.text[0] != '\0');
                    if (cfg.verbose) {
                        fprintf(stderr, "[pntview] ime editing: '%s' start=%d len=%d\n",
                                e.edit.text, e.edit.start, e.edit.length);
                    }
                    break;
                }
                case SDL_KEYDOWN:
                case SDL_KEYUP: {
                    bool down = (e.type == SDL_KEYDOWN);
                    SDL_Scancode sc = e.key.keysym.scancode;
                    SDL_Keycode sym = e.key.keysym.sym;
                    SDL_Keymod mod = SDL_GetModState();
                    bool mod_cmd = (mod & (KMOD_CTRL | KMOD_ALT | KMOD_GUI)) != 0;

                    if (!down && suppressed_scancodes.erase(sc) > 0) {
                        break;
                    }

                    // Suppress raw key events absorbed by an active IME composition (e.g. macOS Chinese Pinyin)
                    // or when Cocoa queued SDL_TEXTEDITING / non-ASCII SDL_TEXTINPUT in the same keyDown batch.
                    if (down && !mod_cmd && is_ime_composing_key(sc, sym)) {
                        if (ime_composing || ime_event_follows()) {
                            suppressed_scancodes.insert(sc);
                            last_key_ascii = false;
                            break;
                        }
                    }

#if defined(__APPLE__)
                    if (mac_cmd_to_ctrl) {
                        if (sc == SDL_SCANCODE_LGUI || sc == SDL_SCANCODE_RGUI) {
                            if (down) {
                                mac_cmd_down = true;
                            } else {
                                if (mac_cmd_synth_ctrl) {
                                    send_vk(0xA2 /*VK_LCONTROL*/, false);
                                    mac_cmd_synth_ctrl = false;
                                }
                                mac_cmd_down = false;
                            }
                            break;
                        }
                        if (mac_cmd_down && is_mac_cmd_chord_key(sc)) {
                            u32 vk = sdl_scancode_to_vk(sc);
                            if (vk) {
                                if (down) {
                                    if (sc == SDL_SCANCODE_V) sync_clipboard_to_host();
                                    if (!mac_cmd_synth_ctrl && !held_vks.count(0xA2) && !held_vks.count(0xA3)) {
                                        send_vk(0xA2 /*VK_LCONTROL*/, true);
                                        mac_cmd_synth_ctrl = true;
                                    }
                                    last_key_ascii = false;
                                }
                                send_vk(vk, down);
                            }
                            break;
                        }
                    }
#endif

                    u32 vk = sdl_scancode_to_vk(sc);
                    if (vk) {
                        if (down) {
                            if (sc == SDL_SCANCODE_V && (mod & KMOD_CTRL)) sync_clipboard_to_host();
                            last_key_ascii = (!mod_cmd && sym >= 0x20 && sym <= 0x7E);
                            last_key_ms = now_ms();
                        }
                        send_vk(vk, down);
                    }
                    break;
                }
                case SDL_TEXTINPUT: {
                    ime_composing = false;
                    std::string text(e.text.text);
                    if (!text.empty()) {
                        bool single_ascii = (text.size() == 1 && static_cast<u8>(text[0]) >= 0x20 && static_cast<u8>(text[0]) <= 0x7E);
                        if (!(single_ascii && last_key_ascii && (now_ms() - last_key_ms) < 50)) {
                            std::string chunk;
                            for (char ch : text) {
                                if (ch == '\r') continue;
                                if (ch == '\n') {
                                    if (!chunk.empty()) {
                                        client.send_line("t " + chunk);
                                        chunk.clear();
                                    }
                                    send_vk(0x0D /*VK_RETURN*/, true);
                                    send_vk(0x0D /*VK_RETURN*/, false);
                                } else {
                                    chunk.push_back(ch);
                                }
                            }
                            if (!chunk.empty()) client.send_line("t " + chunk);
                        }
                        last_key_ascii = false;
                    }
                    break;
                }
                case SDL_CLIPBOARDUPDATE:
                    sync_clipboard_to_host();
                    break;
                default:
                    break;
                }
            } while (SDL_PollEvent(&e));
        }

        if (window_focused) {
            u64 now = now_ms();
            if (now - last_clip_poll_ms >= 1000) {
                last_clip_poll_ms = now;
                sync_clipboard_to_host();
            }
        }

        u32 cursor_shape = 0;
        bool has_cursor = false;
        std::string new_clip;
        bool has_clip = false;
        std::string new_title;
        bool has_title = false;
        Rect new_caret{};
        bool has_caret = false;
        bool new_mouse_held = false;
        bool has_mouse_held = false;
        bool new_keep_awake = false;
        bool has_keep_awake = false;
        bool ended = false, disc = false, s_quit = false;
        bool has_frame = false;
        u64 dirty_count = 0, last_dirty = 0;

        client.clear_wake_pending();
        {
            std::lock_guard lk(client.mutex());
            has_frame = client.has_frame_locked();
            dirty_count = client.dirty_count_locked();
            last_dirty = client.last_dirty_ms_locked();
            ended = client.ended_locked();
            disc = client.disconnected_locked();
            s_quit = client.script_quit_locked();

            if (client.take_recreate_locked() && client.fb_pixels_locked()) {
                if (tex) SDL_DestroyTexture(tex);
                tex_w = client.fb_w_locked();
                tex_h = client.fb_h_locked();
                tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_XRGB8888, SDL_TEXTUREACCESS_STREAMING, tex_w, tex_h);
                if (!tex) {
                    fprintf(stderr, "[pntview] SDL_CreateTexture(%dx%d) failed: %s\n", tex_w, tex_h, SDL_GetError());
                } else {
                    SDL_SetTextureBlendMode(tex, SDL_BLENDMODE_NONE);
                }
            }

            std::vector<Rect> dirty;
            client.take_dirty_locked(dirty);
            if (tex && client.fb_pixels_locked() && !dirty.empty()) {
                // Coalesce overlapping/nearby dirty rects queued between VSyncs into minimal Metal uploads.
                std::vector<Rect> merged;
                merged.reserve(dirty.size());
                for (const Rect& r : dirty) {
                    i32 rx0 = std::clamp(r.x, 0, tex_w);
                    i32 ry0 = std::clamp(r.y, 0, tex_h);
                    i32 rx1 = std::clamp(r.x + r.w, 0, tex_w);
                    i32 ry1 = std::clamp(r.y + r.h, 0, tex_h);
                    if (rx1 <= rx0 || ry1 <= ry0) continue;
                    Rect cur{rx0, ry0, rx1 - rx0, ry1 - ry0};
                    bool combined = true;
                    while (combined) {
                        combined = false;
                        for (size_t i = 0; i < merged.size(); ++i) {
                            const Rect& m = merged[i];
                            const i32 ux0 = std::min(cur.x, m.x);
                            const i32 uy0 = std::min(cur.y, m.y);
                            const i32 ux1 = std::max(cur.x + cur.w, m.x + m.w);
                            const i32 uy1 = std::max(cur.y + cur.h, m.y + m.h);
                            const int64_t uarea = int64_t(ux1 - ux0) * int64_t(uy1 - uy0);
                            const int64_t sum = int64_t(cur.w) * cur.h + int64_t(m.w) * m.h;
                            if (uarea <= sum + 32768) {
                                cur = Rect{ux0, uy0, ux1 - ux0, uy1 - uy0};
                                merged[i] = merged.back();
                                merged.pop_back();
                                combined = true;
                                break;
                            }
                        }
                    }
                    merged.push_back(cur);
                }
                const u8* px = client.fb_pixels_locked();
                const i32 stride = client.fb_stride_locked();
                for (const Rect& r : merged) {
                    SDL_Rect sr{r.x, r.y, r.w, r.h};
                    const u8* src = px + static_cast<size_t>(r.y) * static_cast<size_t>(stride) + static_cast<size_t>(r.x) * 4u;
                    SDL_UpdateTexture(tex, &sr, src, stride);
                }
                need_present = true;
            }

            has_cursor = client.take_cursor_locked(cursor_shape);
            has_clip = client.take_clipboard_locked(new_clip);
            has_title = client.take_title_locked(new_title);
            has_caret = client.take_caret_locked(new_caret);
            has_mouse_held = client.take_mouse_held_locked(new_mouse_held);
            has_keep_awake = client.take_keep_awake_locked(new_keep_awake);
        }

        if (has_cursor) apply_cursor(cursor_shape);
        if (has_caret) apply_caret(new_caret);
        if (has_mouse_held) {
            mouse_held = new_mouse_held;
            SDL_SetRelativeMouseMode((mouse_held && window_focused) ? SDL_TRUE : SDL_FALSE);
        }
        if (has_keep_awake) {
            if (new_keep_awake) SDL_DisableScreenSaver();
            else SDL_EnableScreenSaver();
        }
        if (has_clip) {
            std::string norm = normalize_clip(new_clip);
            if (norm != last_clip) {
                last_clip = std::move(norm);
                SDL_SetClipboardText(new_clip.c_str());
            }
        }
        if (has_title) SDL_SetWindowTitle(win, new_title.c_str());

        if (need_present) {
            if (tex) {
                SDL_RenderCopy(ren, tex, nullptr, nullptr);
            } else {
                SDL_SetRenderDrawColor(ren, 32, 32, 32, 255);
                SDL_RenderClear(ren);
            }
            SDL_RenderPresent(ren);
            need_present = false;
        }

        if (!cfg.sdl_dump.empty()) {
            u64 now = now_ms();
            bool ready = has_frame && dirty_count >= static_cast<u64>(cfg.min_dirty) &&
                         (now >= last_dirty + static_cast<u64>(std::max(cfg.wait_ms, 0)) || ended || disc);
            if (ready || now >= max_end_ms) {
                if (!client.dump_current_bmp(cfg.sdl_dump)) {
                    fprintf(stderr, "[pntview] failed to dump BMP to %s\n", cfg.sdl_dump.c_str());
                    exit_code = 1;
                }
                quit = true;
            }
        }

        if (ended || disc || s_quit) {
            if (!cfg.sdl_dump.empty() && !quit) {
                if (!client.dump_current_bmp(cfg.sdl_dump)) exit_code = 1;
            }
            quit = true;
        }
    }

    if (script_thr.joinable()) {
        g_sig_quit.store(true);
        script_thr.join();
        if (exit_code == 0) exit_code = script_rc.load();
    }

    for (auto& [k, cur] : cursors) {
        if (cur) SDL_FreeCursor(cur);
    }
    if (tex) SDL_DestroyTexture(tex);
    SDL_StopTextInput();
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(win);
    SDL_Quit();
    return exit_code;
}

}  // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    Config cfg;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need = [&](const char* opt) -> std::string {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing argument for %s\n", opt);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--") {
            for (int j = i + 1; j < argc; ++j) cfg.run_cmd.emplace_back(argv[j]);
            break;
        } else if (a == "-h" || a == "--help") {
            usage(argv[0]);
            return 0;
        } else if (a == "-s" || a == "--session") {
            cfg.session = need(a.c_str());
        } else if (a == "-W" || a == "--width") {
            cfg.width = std::clamp(std::atoi(need(a.c_str()).c_str()), 200, 4096);
        } else if (a == "-H" || a == "--height") {
            cfg.height = std::clamp(std::atoi(need(a.c_str()).c_str()), 200, 4096);
        } else if (a == "-t" || a == "--title") {
            cfg.title = need(a.c_str());
        } else if (a == "-r" || a == "--run") {
            cfg.run_cmd.push_back(need(a.c_str()));
        } else if (a == "--view") {
            cfg.view_hwnd = std::strtoull(need(a.c_str()).c_str(), nullptr, 0);
        } else if (a == "--connect-timeout") {
            cfg.connect_timeout_ms = std::atoi(need(a.c_str()).c_str());
        } else if (a == "--headless-dump") {
            cfg.headless_dump = need(a.c_str());
        } else if (a == "--dump-bmp") {
            cfg.sdl_dump = need(a.c_str());
        } else if (a == "--script") {
            cfg.script_path = need(a.c_str());
        } else if (a == "--headless") {
            cfg.headless_script = true;
        } else if (a == "--wait-ms") {
            cfg.wait_ms = std::atoi(need(a.c_str()).c_str());
        } else if (a == "--max-wait-ms") {
            cfg.max_wait_ms = std::atoi(need(a.c_str()).c_str());
        } else if (a == "--min-dirty") {
            cfg.min_dirty = std::max(1, std::atoi(need(a.c_str()).c_str()));
        } else if (a == "--scale") {
            cfg.linear_scale = (need(a.c_str()) != "nearest");
        } else if (a == "--dpi") {
            cfg.dpi = static_cast<u32>(std::clamp(std::atoi(need(a.c_str()).c_str()), 96, 480));
        } else if (a == "--hidpi") {
            cfg.hidpi = true;
        } else if (a == "-v" || a == "--verbose") {
            cfg.verbose = true;
        } else {
            fprintf(stderr, "unknown option: %s\n", a.c_str());
            usage(argv[0]);
            return 2;
        }
    }

    if (!cfg.hidpi) {
        if (const char* v = std::getenv("POCKETNT_HIDPI"); v && v[0] == '1') {
            cfg.hidpi = true;
        } else if (const char* dpi = std::getenv("POCKETNT_DPI"); dpi && std::atoi(dpi) >= 144) {
            cfg.hidpi = true;
        }
    }

    SessionClient client(cfg);
    if (!client.connect_and_start()) return 1;

    int rc = 0;
    if (!cfg.headless_dump.empty()) {
        rc = client.dump_headless(cfg.headless_dump) ? 0 : 1;
    } else if (!cfg.script_path.empty() && cfg.headless_script) {
        rc = run_script_commands(cfg.script_path, client, cfg.verbose);
    } else {
        rc = run_sdl(cfg, client);
    }
    client.stop();
    return rc;
}
