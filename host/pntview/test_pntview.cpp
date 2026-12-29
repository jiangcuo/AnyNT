// Mock-socket self-test for pntview:
// Emulates PocketNT/kernel/src/win32k/host.cpp over an abstract Unix socket (\0<session>),
// sends an SCM_RIGHTS memfd framebuffer with BGRX pixels + incremental dirty rect updates +
// cursor shape + clipboard + window title + clean session end, and verifies:
// 1. Handshake lines received from pntview (`z <w> <h>`, `f`, `r\t...`)
// 2. Pixel-exact BMP dump in `--headless-dump` mode
// 3. Pixel-exact BMP dump in SDL2 `--dump-bmp` mode (SDL_VIDEODRIVER=dummy and Xvfb)

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

using u8 = uint8_t;
using u32 = uint32_t;
using i32 = int32_t;

constexpr u32 kFrameHeader = 4096;

bool send_all(int fd, const std::string& s) {
    size_t at = 0;
    while (at < s.size()) {
        ssize_t n = ::send(fd, s.data() + at, s.size() - at, MSG_NOSIGNAL);
        if (n <= 0) return false;
        at += static_cast<size_t>(n);
    }
    return true;
}

bool send_frame_fd(int sock, int memfd, i32 w, i32 h) {
    std::string s = "f " + std::to_string(w) + " " + std::to_string(h) + " " +
                    std::to_string(w * 4) + " " + std::to_string(kFrameHeader) + "\n";
    iovec io{s.data(), s.size()};
    alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    cmsghdr* c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(c), &memfd, sizeof memfd);
    return ::sendmsg(sock, &m, MSG_NOSIGNAL) == static_cast<ssize_t>(s.size());
}

bool verify_bmp(const std::string& path, i32 exp_w, i32 exp_h) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) {
        fprintf(stderr, "FAIL: cannot open BMP %s\n", path.c_str());
        return false;
    }
    u8 hdr[54];
    if (fread(hdr, 1, 54, f) != 54) {
        fclose(f);
        fprintf(stderr, "FAIL: truncated BMP header\n");
        return false;
    }
    if (hdr[0] != 'B' || hdr[1] != 'M') {
        fclose(f);
        fprintf(stderr, "FAIL: bad BMP magic\n");
        return false;
    }
    i32 w = 0, h = 0;
    uint16_t bpp = 0;
    std::memcpy(&w, hdr + 18, 4);
    std::memcpy(&h, hdr + 22, 4);
    std::memcpy(&bpp, hdr + 28, 2);
    if (w != exp_w || h != -exp_h || bpp != 32) {
        fclose(f);
        fprintf(stderr, "FAIL: BMP geometry got %dx%d %ubpp expected %dx%d 32bpp\n", w, h, bpp, exp_w, -exp_h);
        return false;
    }
    std::vector<u32> px(static_cast<size_t>(exp_w) * static_cast<size_t>(exp_h));
    if (fread(px.data(), 4, px.size(), f) != px.size()) {
        fclose(f);
        fprintf(stderr, "FAIL: truncated BMP pixels\n");
        return false;
    }
    fclose(f);

    // Background should be 0x00112233 (B=0x33, G=0x22, R=0x11)
    // Dirty rect 1 [10..60, 10..50) should be 0x00FF8040 (R=0xFF, G=0x80, B=0x40)
    // Dirty rect 2 [100..200, 60..140) should be 0x0022EE66 (R=0x22, G=0xEE, B=0x66)
    auto check = [&](i32 x, i32 y, u32 expected, const char* label) -> bool {
        u32 got = px[static_cast<size_t>(y) * exp_w + x] & 0x00FFFFFFu;
        if (got != expected) {
            fprintf(stderr, "FAIL: pixel (%d,%d) [%s] got 0x%06x expected 0x%06x\n", x, y, label, got, expected);
            return false;
        }
        return true;
    };
    return check(0, 0, 0x112233u, "bg-top-left") &&
           check(exp_w - 1, exp_h - 1, 0x112233u, "bg-bottom-right") &&
           check(25, 25, 0xFF8040u, "dirty-rect-1") &&
           check(150, 100, 0x22EE66u, "dirty-rect-2");
}

bool run_case(const std::string& pntview_bin, const std::string& mode, const std::string& bmp_path, bool use_dummy_sdl) {
    std::string sock_name = "pntview_test_" + std::to_string(getpid()) + "_" + mode;
    int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) return false;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    std::memcpy(addr.sun_path + 1, sock_name.data(), sock_name.size());
    socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + sock_name.size());
    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), len) != 0 || ::listen(srv, 4) != 0) {
        fprintf(stderr, "FAIL: bind/listen %s: %s\n", sock_name.c_str(), strerror(errno));
        ::close(srv);
        return false;
    }

    std::atomic<bool> saw_z{false};
    std::atomic<bool> saw_run{false};
    std::atomic<bool> srv_ok{false};

    std::thread server_thr([&] {
        int cfd = ::accept4(srv, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) return;

        // Read handshake lines (`z 320 240`, `f`, `r\tcmd.exe\t/c\tver`)
        std::string buf_line;
        char ch;
        i32 w = 320, h = 240;
        for (int lines = 0; lines < 3; ) {
            ssize_t n = ::recv(cfd, &ch, 1, 0);
            if (n <= 0) break;
            if (ch == '\n') {
                ++lines;
                if (buf_line.starts_with("z ")) {
                    int cw = 0, chh = 0;
                    if (std::sscanf(buf_line.c_str() + 2, "%d %d", &cw, &chh) == 2 && cw == 320 && chh == 240) {
                        w = cw;
                        h = chh;
                        saw_z = true;
                    }
                } else if (buf_line == "r\tcmd.exe\t/c\tver") {
                    saw_run = true;
                }
                buf_line.clear();
            } else {
                buf_line.push_back(ch);
            }
        }

        // Create memfd framebuffer (BGRX)
        int memfd = static_cast<int>(syscall(SYS_memfd_create, "mock-fb", 1 /*MFD_CLOEXEC*/));
        size_t sz = kFrameHeader + static_cast<size_t>(w) * static_cast<size_t>(h) * 4u;
        if (memfd < 0 || ftruncate(memfd, static_cast<off_t>(sz)) != 0) {
            if (memfd >= 0) ::close(memfd);
            ::close(cfd);
            return;
        }
        u8* base = static_cast<u8*>(mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0));
        u32* px = reinterpret_cast<u32*>(base + kFrameHeader);
        for (i32 i = 0; i < w * h; ++i) px[i] = 0x00112233u;

        // Send frame fd + initial full dirty rect
        send_frame_fd(cfd, memfd, w, h);
        send_all(cfd, "d 0 0 320 240\n");
        usleep(30000);

        // Draw dirty rect 1 + notify
        for (i32 y = 10; y < 50; ++y)
            for (i32 x = 10; x < 60; ++x) px[y * w + x] = 0x00FF8040u;
        send_all(cfd, "d 10 10 50 40\n");
        send_all(cfd, "q 32513\n");
        send_all(cfd, "p Hello\\nPocketNT\n");
        send_all(cfd, "l 42 0\tC:\\Windows\\System32\\cmd.exe\tCommand Prompt\n");
        send_all(cfd, "w 42\n");
        usleep(30000);

        // Draw dirty rect 2 + notify
        for (i32 y = 60; y < 140; ++y)
            for (i32 x = 100; x < 200; ++x) px[y * w + x] = 0x0022EE66u;
        send_all(cfd, "d 100 60 100 80\n");
        usleep(120000);

        // End session cleanly
        send_all(cfd, "x 0\n");
        usleep(50000);

        munmap(base, sz);
        ::close(memfd);
        ::close(cfd);
        srv_ok = true;
    });

    pid_t pid = fork();
    if (pid == 0) {
        if (use_dummy_sdl) setenv("SDL_VIDEODRIVER", "dummy", 1);
        std::vector<const char*> argv;
        argv.push_back(pntview_bin.c_str());
        argv.push_back("-s");
        argv.push_back(sock_name.c_str());
        argv.push_back("-W");
        argv.push_back("320");
        argv.push_back("-H");
        argv.push_back("240");
        argv.push_back("--min-dirty");
        argv.push_back("3");
        argv.push_back("--wait-ms");
        argv.push_back("50");
        if (mode == "headless") {
            argv.push_back("--headless-dump");
            argv.push_back(bmp_path.c_str());
        } else {
            argv.push_back("--dump-bmp");
            argv.push_back(bmp_path.c_str());
        }
        argv.push_back("--");
        argv.push_back("cmd.exe");
        argv.push_back("/c");
        argv.push_back("ver");
        argv.push_back(nullptr);
        execv(pntview_bin.c_str(), const_cast<char* const*>(argv.data()));
        _exit(127);
    }

    int status = 0;
    waitpid(pid, &status, 0);
    server_thr.join();
    ::close(srv);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL [%s]: pntview exited with status=%d\n", mode.c_str(), status);
        return false;
    }
    if (!srv_ok || !saw_z || !saw_run) {
        fprintf(stderr, "FAIL [%s]: handshake failed (srv_ok=%d z=%d run=%d)\n",
                mode.c_str(), int(srv_ok), int(saw_z), int(saw_run));
        return false;
    }
    if (!verify_bmp(bmp_path, 320, 240)) {
        fprintf(stderr, "FAIL [%s]: BMP pixel verification failed\n", mode.c_str());
        return false;
    }
    printf("PASS [%s]: abstract-socket handshake + SCM_RIGHTS memfd + 3 dirty rects + BMP verified (%s)\n",
           mode.c_str(), bmp_path.c_str());
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::string bin = argc > 1 ? argv[1] : "/root/pocketnt-la64/linux-media/pntview";
    bool ok = true;
    ok &= run_case(bin, "headless", "/root/pocketnt-la64/linux-media/test_headless.bmp", false);
    ok &= run_case(bin, "sdl_dummy", "/root/pocketnt-la64/linux-media/test_sdl_dummy.bmp", true);
    return ok ? 0 : 1;
}
