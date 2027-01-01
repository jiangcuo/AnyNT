// Cross-platform OS compatibility layer (Linux passthrough / macOS Darwin ARM64).
// Keeps Linux x86_64/ARM64/LoongArch64/Android paths zero-overhead and untouched.
#pragma once

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/futex.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#elif defined(__APPLE__)
#include <Availability.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <os/os_sync_wait_on_address.h>
#include <sys/param.h>
#include <sys/xattr.h>
#endif

#include "nt.hpp"

namespace pn {

// =========================================================================
// macOS ARM64 virtual address layout constants
//   [0, 0x100000000)             : mandatory 4 GiB __PAGEZERO
//   [0x1000000000, 0x7000000000) : Apple Silicon GPU / system carveout
//   [0x7000000000, 1<<46)        : freely mappable guest VA space
// =========================================================================
constexpr u64 kDarwinVaLow        = 0x7000000000ull;
constexpr u64 kDarwinCarveoutLow  = 0x1000000000ull;
constexpr u64 kDarwinCarveoutHigh = 0x7000000000ull;
constexpr u64 kDarwinVaLimit      = 1ull << 46;

// =========================================================================
// Futex (cross-process shared & intra-process 32-bit wait/wake)
// =========================================================================
#if defined(__linux__)

inline long futex_wait(volatile u32* w, u32 val, const timespec* rel_ts = nullptr) {
    return ::syscall(SYS_futex, const_cast<u32*>(w), FUTEX_WAIT, val, rel_ts, nullptr, 0);
}

inline long futex_wait(std::atomic<u32>* w, u32 val, const timespec* rel_ts = nullptr) {
    return ::syscall(SYS_futex, reinterpret_cast<u32*>(w), FUTEX_WAIT, val, rel_ts, nullptr, 0);
}

inline long futex_wait_abs(volatile u32* w, u32 val, const timespec* abs_mono_ts) {
    if (!abs_mono_ts) return futex_wait(w, val, nullptr);
    return ::syscall(SYS_futex, const_cast<u32*>(w), FUTEX_WAIT_BITSET, val, abs_mono_ts, nullptr,
                     FUTEX_BITSET_MATCH_ANY);
}

inline long futex_wait_abs(std::atomic<u32>* w, u32 val, const timespec* abs_mono_ts) {
    return futex_wait_abs(reinterpret_cast<volatile u32*>(w), val, abs_mono_ts);
}

inline long futex_wake(volatile u32* w, u32 n) {
    return ::syscall(SYS_futex, const_cast<u32*>(w), FUTEX_WAKE, n, nullptr, nullptr, 0);
}

inline long futex_wake(std::atomic<u32>* w, u32 n) {
    return ::syscall(SYS_futex, reinterpret_cast<u32*>(w), FUTEX_WAKE, n, nullptr, nullptr, 0);
}

#elif defined(__APPLE__)

inline long futex_wait(volatile u32* w, u32 val, const timespec* rel_ts = nullptr) {
    void* addr = const_cast<u32*>(w);
    if (!rel_ts) {
        return os_sync_wait_on_address(addr, static_cast<uint64_t>(val), sizeof(u32),
                                       OS_SYNC_WAIT_ON_ADDRESS_SHARED);
    }
    if (rel_ts->tv_sec < 0 || (rel_ts->tv_sec == 0 && rel_ts->tv_nsec <= 0)) {
        errno = ETIMEDOUT;
        return -1;
    }
    const uint64_t ns = static_cast<uint64_t>(rel_ts->tv_sec) * 1000000000ull +
                        static_cast<uint64_t>(rel_ts->tv_nsec);
    return os_sync_wait_on_address_with_timeout(addr, static_cast<uint64_t>(val), sizeof(u32),
                                                OS_SYNC_WAIT_ON_ADDRESS_SHARED,
                                                OS_CLOCK_MACH_ABSOLUTE_TIME, ns);
}

inline long futex_wait(std::atomic<u32>* w, u32 val, const timespec* rel_ts = nullptr) {
    return futex_wait(reinterpret_cast<volatile u32*>(w), val, rel_ts);
}

inline long futex_wait_abs(volatile u32* w, u32 val, const timespec* abs_mono_ts) {
    if (!abs_mono_ts) return futex_wait(w, val, nullptr);
    timespec now{};
    ::clock_gettime(CLOCK_MONOTONIC, &now);
    const i64 dsec = static_cast<i64>(abs_mono_ts->tv_sec) - static_cast<i64>(now.tv_sec);
    const i64 dnsec = static_cast<i64>(abs_mono_ts->tv_nsec) - static_cast<i64>(now.tv_nsec);
    const i64 total_ns = dsec * 1000000000ll + dnsec;
    if (total_ns <= 0) {
        errno = ETIMEDOUT;
        return -1;
    }
    return os_sync_wait_on_address_with_timeout(const_cast<u32*>(w), static_cast<uint64_t>(val),
                                                sizeof(u32), OS_SYNC_WAIT_ON_ADDRESS_SHARED,
                                                OS_CLOCK_MACH_ABSOLUTE_TIME,
                                                static_cast<uint64_t>(total_ns));
}

inline long futex_wait_abs(std::atomic<u32>* w, u32 val, const timespec* abs_mono_ts) {
    return futex_wait_abs(reinterpret_cast<volatile u32*>(w), val, abs_mono_ts);
}

inline long futex_wake(volatile u32* w, u32 n) {
    if (n == 0) return 0;
    void* addr = const_cast<u32*>(w);
    int r = (n == 1)
                ? os_sync_wake_by_address_any(addr, sizeof(u32), OS_SYNC_WAKE_BY_ADDRESS_SHARED)
                : os_sync_wake_by_address_all(addr, sizeof(u32), OS_SYNC_WAKE_BY_ADDRESS_SHARED);
    if (r < 0 && errno == ENOENT) return 0;
    return r < 0 ? -1 : static_cast<long>(n);
}

inline long futex_wake(std::atomic<u32>* w, u32 n) {
    return futex_wake(reinterpret_cast<volatile u32*>(w), n);
}

#endif

// =========================================================================
// memfd_create compatibility (anonymous unlinked shared-memory fd)
// =========================================================================
inline int memfd_create_compat(const char* name, bool cloexec = true) {
#if defined(__linux__)
#ifndef MFD_CLOEXEC
    constexpr unsigned int kMfdCloexec = 0x0001u;
#else
    constexpr unsigned int kMfdCloexec = MFD_CLOEXEC;
#endif
    return static_cast<int>(
        ::syscall(SYS_memfd_create, name ? name : "anynt", cloexec ? kMfdCloexec : 0u));
#elif defined(__APPLE__)
    const char* tmpdir = std::getenv("TMPDIR");
    if (!tmpdir || !tmpdir[0]) tmpdir = "/tmp";
    std::string dir(tmpdir);
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();

    std::string safe;
    if (name) {
        for (const char* p = name; *p && safe.size() < 24; ++p) {
            const char c = *p;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-') {
                safe.push_back(c);
            } else {
                safe.push_back('_');
            }
        }
    }
    if (safe.empty()) safe = "mem";

    std::string tmpl = dir + "/anynt-" + safe + "-XXXXXX";
    int fd = ::mkstemp(tmpl.data());
    if (fd < 0) return -1;
    ::unlink(tmpl.c_str());
    if (cloexec) {
        int fl = ::fcntl(fd, F_GETFD, 0);
        if (fl >= 0) ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
    return fd;
#endif
}

// =========================================================================
// Host Thread ID (31-bit session-safe) & tkill
// =========================================================================
#if defined(__linux__)

inline u32 host_tid() { return static_cast<u32>(::gettid()); }

inline pid_t host_pid_of_tid(u32 tid) { return static_cast<pid_t>(tid); }

inline int host_tkill(u32 tid, int sig) {
    return static_cast<int>(::syscall(SYS_tkill, static_cast<pid_t>(tid), sig));
}

#elif defined(__APPLE__)

namespace detail {
struct DarwinTidState {
    static constexpr u32 kMaxSlots = 2048;
    std::atomic<pid_t> owner_pid{0};
    std::atomic<u32> next_slot{1};
    std::atomic<pthread_t> slot_threads[kMaxSlots]{};
    std::atomic<bool> atfork_installed{false};
    std::atomic<bool> key_created{false};
    pthread_key_t slot_key{};

    static void on_thread_exit(void* val) {
        const uintptr_t slot = reinterpret_cast<uintptr_t>(val);
        if (slot == 0 || slot >= kMaxSlots) return;
        auto& st = instance();
        if (st.owner_pid.load(std::memory_order_acquire) != ::getpid()) return;
        pthread_t self = ::pthread_self();
        st.slot_threads[slot].compare_exchange_strong(self, nullptr, std::memory_order_acq_rel);
    }

    static void on_fork_child() {
        auto& st = instance();
        st.owner_pid.store(::getpid(), std::memory_order_relaxed);
        st.next_slot.store(1, std::memory_order_relaxed);
        for (u32 i = 0; i < kMaxSlots; ++i) {
            st.slot_threads[i].store(nullptr, std::memory_order_relaxed);
        }
    }

    static DarwinTidState& instance() {
        static DarwinTidState s;
        return s;
    }

    void ensure_init() {
        if (!atfork_installed.exchange(true, std::memory_order_acq_rel)) {
            ::pthread_atfork(nullptr, nullptr, &on_fork_child);
        }
        if (!key_created.load(std::memory_order_acquire)) {
            static std::mutex key_mu;
            std::lock_guard<std::mutex> lk(key_mu);
            if (!key_created.load(std::memory_order_relaxed)) {
                ::pthread_key_create(&slot_key, &on_thread_exit);
                key_created.store(true, std::memory_order_release);
            }
        }
    }

    u32 alloc_slot(pid_t pid) {
        ensure_init();
        pid_t expected = owner_pid.load(std::memory_order_acquire);
        if (expected != pid) {
            if (owner_pid.compare_exchange_strong(expected, pid, std::memory_order_acq_rel)) {
                next_slot.store(1, std::memory_order_relaxed);
                for (u32 i = 0; i < kMaxSlots; ++i) {
                    slot_threads[i].store(nullptr, std::memory_order_relaxed);
                }
            }
        }
        pthread_t self = ::pthread_self();
        // Probe for an unoccupied slot so wrap-around past 2047 threads NEVER steals
        // slot 1 (main thread) or any other live thread's slot.
        for (u32 tries = 0; tries < kMaxSlots * 2u; ++tries) {
            u32 s = next_slot.fetch_add(1, std::memory_order_relaxed);
            u32 slot = s & 0x7FFu;
            if (slot == 0) continue;  // Never assign slot 0 so tid != 0 and main gets slot 1
            pthread_t empty = nullptr;
            if (slot_threads[slot].compare_exchange_strong(empty, self, std::memory_order_acq_rel)) {
                ::pthread_setspecific(slot_key, reinterpret_cast<void*>(static_cast<uintptr_t>(slot)));
                return slot;
            }
        }
        // Fallback only if >=2047 live threads exist simultaneously: never overwrite slot 1 (main).
        for (;;) {
            u32 s = next_slot.fetch_add(1, std::memory_order_relaxed);
            u32 slot = s & 0x7FFu;
            if (slot <= 1u) continue;
            slot_threads[slot].store(self, std::memory_order_release);
            ::pthread_setspecific(slot_key, reinterpret_cast<void*>(static_cast<uintptr_t>(slot)));
            return slot;
        }
    }
};
}  // namespace detail

inline u32 host_tid() {
    thread_local pid_t t_pid = 0;
    thread_local u32 t_tid = 0;
    const pid_t pid = ::getpid();
    if (t_pid != pid || t_tid == 0) {
        const u32 slot = detail::DarwinTidState::instance().alloc_slot(pid);
        t_pid = pid;
        t_tid = ((static_cast<u32>(pid) & 0xFFFFFu) << 11) | (slot & 0x7FFu);
    }
    return t_tid;
}

inline pid_t host_pid_of_tid(u32 tid) {
    return static_cast<pid_t>((tid >> 11) & 0xFFFFFu);
}

inline int host_tkill(u32 tid, int sig) {
    const pid_t pid = host_pid_of_tid(tid);
    if (pid == ::getpid()) {
        const u32 slot = tid & 0x7FFu;
        pthread_t pt = detail::DarwinTidState::instance().slot_threads[slot].load(std::memory_order_acquire);
        if (pt) {
            int r = ::pthread_kill(pt, sig);
            if (r != 0) {
                errno = r;
                return -1;
            }
            return 0;
        }
    }
    return ::kill(pid, sig);
}

#endif

// =========================================================================
// Unix domain sockets (Linux abstract namespace vs macOS /tmp filesystem path)
// =========================================================================
#if defined(__APPLE__)
inline std::string unix_socket_path(const std::string& name) {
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
        // Hash long names deterministically with FNV-1a so path always fits 104B sun_path.
        u64 h = 0xCBF29CE484222325ull;
        for (unsigned char ch : name) h = (h ^ ch) * 0x100000001B3ull;
        char hbuf[32];
        std::snprintf(hbuf, sizeof hbuf, "%016llx", static_cast<unsigned long long>(h));
        path = std::string(prefix) + hbuf + ".sock";
    }
    return path;
}
#endif

inline socklen_t unix_socket_addr(sockaddr_un& a, const std::string& name) {
    std::memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
#if defined(__linux__)
    const size_t max_len = sizeof(a.sun_path) - 1;
    const size_t n = name.size() < max_len ? name.size() : max_len;
    a.sun_path[0] = '\0';
    std::memcpy(a.sun_path + 1, name.data(), n);
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + n);
#elif defined(__APPLE__)
    const std::string path = unix_socket_path(name);
    const size_t n = path.size() < (sizeof(a.sun_path) - 1) ? path.size() : (sizeof(a.sun_path) - 1);
    std::memcpy(a.sun_path, path.data(), n);
    a.sun_path[n] = '\0';
    const socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n + 1);
    a.sun_len = static_cast<unsigned char>(len);
    return len;
#endif
}

inline void unix_socket_unlink(const std::string& name) {
#if defined(__APPLE__)
    const std::string path = unix_socket_path(name);
    ::unlink(path.c_str());
#else
    (void)name;
#endif
}

// =========================================================================
// Socket / pipe helpers (CLOEXEC, NONBLOCK, NOSIGPIPE, SEQPACKET, SCM_RIGHTS)
// =========================================================================
#if defined(__linux__)
constexpr int kSeqPacketType = SOCK_SEQPACKET;
#else
constexpr int kSeqPacketType = SOCK_STREAM;
#endif

inline void set_fd_cloexec(int fd) {
    if (fd < 0) return;
    int fl = ::fcntl(fd, F_GETFD, 0);
    if (fl >= 0) ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

inline void set_fd_nonblock(int fd) {
    if (fd < 0) return;
    int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

inline void set_sock_nosigpipe(int fd) {
#if defined(__APPLE__)
    if (fd < 0) return;
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#else
    (void)fd;
#endif
}

inline int socket_cloexec(int domain, int type, int proto, bool nonblock = false) {
#if defined(__linux__)
    int flags = SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    return ::socket(domain, type | flags, proto);
#elif defined(__APPLE__)
    int fd = ::socket(domain, type, proto);
    if (fd < 0) return -1;
    set_fd_cloexec(fd);
    if (nonblock) set_fd_nonblock(fd);
    set_sock_nosigpipe(fd);
    return fd;
#endif
}

inline int accept_cloexec(int fd, sockaddr* addr = nullptr, socklen_t* len = nullptr,
                          bool nonblock = false) {
#if defined(__linux__)
    int flags = SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    return ::accept4(fd, addr, len, flags);
#elif defined(__APPLE__)
    int c = ::accept(fd, addr, len);
    if (c < 0) return -1;
    set_fd_cloexec(c);
    if (nonblock) set_fd_nonblock(c);
    set_sock_nosigpipe(c);
    return c;
#endif
}

inline int socketpair_msg(int sv[2], bool nonblock = false) {
#if defined(__linux__)
    int flags = SOCK_SEQPACKET | SOCK_CLOEXEC | (nonblock ? SOCK_NONBLOCK : 0);
    return ::socketpair(AF_UNIX, flags, 0, sv);
#elif defined(__APPLE__)
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    for (int i = 0; i < 2; ++i) {
        set_fd_cloexec(sv[i]);
        if (nonblock) set_fd_nonblock(sv[i]);
        set_sock_nosigpipe(sv[i]);
    }
    return 0;
#endif
}

inline int pipe_cloexec(int fds[2], bool nonblock = false) {
#if defined(__linux__)
    return ::pipe2(fds, O_CLOEXEC | (nonblock ? O_NONBLOCK : 0));
#elif defined(__APPLE__)
    if (::pipe(fds) != 0) return -1;
    for (int i = 0; i < 2; ++i) {
        set_fd_cloexec(fds[i]);
        if (nonblock) set_fd_nonblock(fds[i]);
    }
    return 0;
#endif
}

inline ssize_t send_nosig(int fd, const void* buf, size_t len, int flags = 0) {
#if defined(__linux__)
    return ::send(fd, buf, len, flags | MSG_NOSIGNAL);
#elif defined(__APPLE__)
    return ::send(fd, buf, len, flags);
#endif
}

inline ssize_t sendmsg_nosig(int fd, const msghdr* msg, int flags = 0) {
#if defined(__linux__)
    return ::sendmsg(fd, msg, flags | MSG_NOSIGNAL);
#elif defined(__APPLE__)
    return ::sendmsg(fd, msg, flags);
#endif
}

inline ssize_t recvmsg_cloexec(int fd, msghdr* msg, int flags = 0) {
#if defined(__linux__)
    return ::recvmsg(fd, msg, flags | MSG_CMSG_CLOEXEC);
#elif defined(__APPLE__)
    ssize_t r = ::recvmsg(fd, msg, flags);
    if (r >= 0 && msg && msg->msg_controllen > 0) {
        for (cmsghdr* cm = CMSG_FIRSTHDR(msg); cm != nullptr; cm = CMSG_NXTHDR(msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                const size_t data_len =
                    cm->cmsg_len > CMSG_LEN(0) ? static_cast<size_t>(cm->cmsg_len - CMSG_LEN(0)) : 0;
                const size_t nfds = data_len / sizeof(int);
                const unsigned char* p = CMSG_DATA(cm);
                for (size_t i = 0; i < nfds; ++i) {
                    int rfd = -1;
                    std::memcpy(&rfd, p + i * sizeof(int), sizeof(int));
                    if (rfd >= 0) set_fd_cloexec(rfd);
                }
            }
        }
    }
    return r;
#endif
}

inline bool peer_uid(int fd, uid_t& uid) {
#if defined(__linux__)
    ucred who{};
    socklen_t n = sizeof who;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &n) != 0) return false;
    uid = who.uid;
    return true;
#elif defined(__APPLE__)
    gid_t egid = 0;
    return ::getpeereid(fd, &uid, &egid) == 0;
#endif
}

// =========================================================================
// stat timestamps
// =========================================================================
inline timespec stat_atime(const struct stat& sb) {
#if defined(__APPLE__)
    return sb.st_atimespec;
#else
    return sb.st_atim;
#endif
}

inline timespec stat_mtime(const struct stat& sb) {
#if defined(__APPLE__)
    return sb.st_mtimespec;
#else
    return sb.st_mtim;
#endif
}

inline timespec stat_ctime(const struct stat& sb) {
#if defined(__APPLE__)
    return sb.st_ctimespec;
#else
    return sb.st_ctim;
#endif
}

// =========================================================================
// Extended attributes (xattr)
// =========================================================================
inline bool xattr_is_missing(int err) {
#if defined(__APPLE__)
    return err == ENOATTR || err == ENODATA;
#else
    return err == ENODATA;
#endif
}

inline ssize_t xattr_get(const char* path, const char* name, void* value, size_t size) {
#if defined(__APPLE__)
    return ::getxattr(path, name, value, size, 0, 0);
#else
    return ::getxattr(path, name, value, size);
#endif
}

inline ssize_t xattr_fget(int fd, const char* name, void* value, size_t size) {
#if defined(__APPLE__)
    return ::fgetxattr(fd, name, value, size, 0, 0);
#else
    return ::fgetxattr(fd, name, value, size);
#endif
}

inline int xattr_set(const char* path, const char* name, const void* value, size_t size,
                     int flags = 0) {
#if defined(__APPLE__)
    return ::setxattr(path, name, value, size, 0, flags);
#else
    return ::setxattr(path, name, value, size, flags);
#endif
}

inline int xattr_fset(int fd, const char* name, const void* value, size_t size, int flags = 0) {
#if defined(__APPLE__)
    return ::fsetxattr(fd, name, value, size, 0, flags);
#else
    return ::fsetxattr(fd, name, value, size, flags);
#endif
}

inline int xattr_remove(const char* path, const char* name) {
#if defined(__APPLE__)
    return ::removexattr(path, name, 0);
#else
    return ::removexattr(path, name);
#endif
}

inline int xattr_fremove(int fd, const char* name) {
#if defined(__APPLE__)
    return ::fremovexattr(fd, name, 0);
#else
    return ::fremovexattr(fd, name);
#endif
}

inline ssize_t xattr_list(const char* path, char* list, size_t size) {
#if defined(__APPLE__)
    return ::listxattr(path, list, size, 0);
#else
    return ::listxattr(path, list, size);
#endif
}

inline ssize_t xattr_flist(int fd, char* list, size_t size) {
#if defined(__APPLE__)
    return ::flistxattr(fd, list, size, 0);
#else
    return ::flistxattr(fd, list, size);
#endif
}

// =========================================================================
// Monotonic / boottime clock, string & process/fd introspection helpers
// =========================================================================
inline u64 clock_boottime_100ns() {
    timespec ts{};
#if defined(__APPLE__)
    ::clock_gettime(CLOCK_UPTIME_RAW, &ts);
#else
    ::clock_gettime(CLOCK_BOOTTIME, &ts);
#endif
    return static_cast<u64>(ts.tv_sec) * 10000000ull + static_cast<u64>(ts.tv_nsec) / 100ull;
}

inline const void* memrchr_compat(const void* s, int c, size_t n) {
#if defined(__linux__)
    return ::memrchr(s, c, n);
#else
    const auto* p = static_cast<const unsigned char*>(s);
    const unsigned char target = static_cast<unsigned char>(c);
    while (n > 0) {
        --n;
        if (p[n] == target) return p + n;
    }
    return nullptr;
#endif
}

inline void* memrchr_compat(void* s, int c, size_t n) {
    return const_cast<void*>(memrchr_compat(static_cast<const void*>(s), c, n));
}

inline int mkostemp_cloexec(char* tmpl) {
#if defined(__linux__)
    return ::mkostemp(tmpl, O_CLOEXEC);
#elif defined(__APPLE__)
    int fd = ::mkstemp(tmpl);
    if (fd >= 0) set_fd_cloexec(fd);
    return fd;
#endif
}

inline void set_process_name(const char* name) {
    if (!name) return;
#if defined(__linux__)
    ::prctl(PR_SET_NAME, name, 0, 0, 0);
#elif defined(__APPLE__)
    ::pthread_setname_np(name);
#endif
}

inline std::string self_exe_path() {
#if defined(__linux__)
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
#elif defined(__APPLE__)
    uint32_t sz = 0;
    _NSGetExecutablePath(nullptr, &sz);
    if (sz == 0) return {};
    std::string raw(sz, '\0');
    if (_NSGetExecutablePath(raw.data(), &sz) != 0) return {};
    char resolved[PATH_MAX];
    if (::realpath(raw.c_str(), resolved)) return std::string(resolved);
    return std::string(raw.c_str());
#endif
}

inline std::string fd_to_path(int fd) {
    if (fd < 0) return {};
#if defined(__linux__)
    char link[64], buf[4096];
    std::snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = ::readlink(link, buf, sizeof buf - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, static_cast<size_t>(n));
#elif defined(__APPLE__)
    char buf[PATH_MAX];
    if (::fcntl(fd, F_GETPATH, buf) != 0) return {};
    return std::string(buf);
#endif
}

}  // namespace pn
