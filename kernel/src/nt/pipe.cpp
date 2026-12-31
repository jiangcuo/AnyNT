// Named pipes, anonymous ones included (CreatePipe makes a named pipe with a made-up name).
//
// A pipe is a pair of connected Unix sockets, so an end handed to another process is just a
// descriptor. Names are the host's abstract socket names, which every process of the session sees and
// which go away with the process that holds them. The n-th instance of a pipe has two:
//   pocketnt-pipe.<session>.<hash of the name>.<n>    taken as long as the instance exists
//   the same with "+" at the end                      listened on while a client may connect
// While an end listens, its descriptor is the listening socket. A process that gets it then, by inheritance or by DuplicateHandle, gets a
// channel to the one that it comes from: whoever takes the client sends the others its socket over that.
// A pipe whose type is "message" uses SOCK_SEQPACKET, which keeps messages apart.
//
// Lock order: PipeInstance::mu is a leaf, taken inside the network thread's.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

#include "../file.hpp"
#include "../log.hpp"
#include "../os_compat.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "../vm.hpp"
#include "../win32k/session.hpp"
#include "afd.hpp"
#include "token.hpp"
#include <utility>

namespace pn {

constexpr NTSTATUS PIPE_NOT_AVAILABLE = 0xC00000AC, PIPE_CONNECTED = 0xC00000B2,
                   PIPE_LISTENING = 0xC00000B3, PIPE_DISCONNECTED = 0xC00000B0, PIPE_CLOSING = 0xC00000B1,
                   PIPE_IS_BROKEN = 0xC000014B, INSTANCE_NOT_AVAILABLE = 0xC00000AB, WAIT_TIMED_OUT = 0xC00000B5,
                   MESSAGE_CUT = 0x80000005;

enum class PipeState : u8 { Disconnected = 1, Listening = 2, Connected = 3 };  // as FilePipeLocalInformation has them

struct PipeInstance {
    std::mutex mu;
    PipeState state = PipeState::Listening;
    std::string address;   // of the instance; empty for an anonymous pipe
    int marker = -1;       // holds that address
    int client_fd = -1;    // an anonymous pipe's other end, until it is opened
    bool messages = false;
    u32 max_instances = 0;
    u32 in_quota = 0, out_quota = 0;
    std::vector<int> peers;  // channels to the other processes that have it, while it listens
    int table_slot = -1;     // row in shared PipeTable

    ~PipeInstance();
};

namespace {

constexpr u32 kPipeSlots = 512;
struct PipeSlot {
    i32 owner;
    char name[256];
};
struct PipeTable {
    win32k::ShmLock lock;
    PipeSlot row[kPipeSlots];
};
PipeTable& pipe_table() { return win32k::shared_state<PipeTable>(win32k::SLOT_PIPES); }
bool pipe_owner_lives(i32 host_pid) { return host_pid > 0 && (kill(host_pid, 0) == 0 || errno == EPERM); }

int register_pipe_name(const std::u16string& name) {
    std::string utf8 = narrow(name);
    if (utf8.empty() || utf8.size() >= sizeof(PipeSlot::name)) return -1;
    PipeTable& t = pipe_table();
    std::lock_guard lk(t.lock);
    static u32 next = 0;
    for (u32 i = 0; i < kPipeSlots; ++i, ++next) {
        PipeSlot& s = t.row[next % kPipeSlots];
        if (!s.owner || !pipe_owner_lives(s.owner)) {
            s.owner = getpid();
            std::memcpy(s.name, utf8.data(), utf8.size() + 1);
            return static_cast<int>(next % kPipeSlots);
        }
    }
    return -1;
}

void unregister_pipe_name(int slot) {
    if (slot < 0 || slot >= static_cast<int>(kPipeSlots)) return;
    PipeTable& t = pipe_table();
    std::lock_guard lk(t.lock);
    if (t.row[slot].owner == getpid()) {
        t.row[slot].owner = 0;
        t.row[slot].name[0] = '\0';
    }
}

}  // namespace

PipeInstance::~PipeInstance() {
    unregister_pipe_name(table_slot);
    for (int p : peers) ::close(p);
    if (client_fd >= 0) ::close(client_fd);
    if (marker >= 0) ::close(marker);
    if (!address.empty()) {
        unix_socket_unlink(address);
        unix_socket_unlink(address + "+");
    }
}

namespace {

constexpr const char16_t* kRoot = u"\\Device\\NamedPipe\\";
constexpr u32 kMaxInstances = 254;
std::atomic<u32> g_serial{0};
// Anonymous pipes are opened by the process that made them, by the name we made up.
std::mutex g_anonymous_mu;
std::map<std::u16string, std::weak_ptr<PipeInstance>> g_anonymous;

std::string address_base(const std::u16string& name) {
    static const u64 session = [] {
        struct stat sb;
        return fstat(win32k::kSessionFd, &sb) == 0 ? static_cast<u64>(sb.st_ino) : static_cast<u64>(getpid());
    }();
    std::u16string upper = upcase(name);
    // Other names of the pipe of lsass, as the registry has them for the driver (Services\Npfs\Aliases).
    for (const char16_t* alias : {u"LSARPC", u"SAMR", u"NETLOGON"})
        if (upper == alias) upper = u"LSASS";
    u64 h = 0xCBF29CE484222325;
    for (char16_t ch : upper) h = (h ^ ch) * 0x100000001B3;
    char buf[80];
    std::snprintf(buf, sizeof buf, "pocketnt-pipe.%llx.%016llx.", static_cast<unsigned long long>(session),
                  static_cast<unsigned long long>(h));
    return buf;
}

#ifdef POLLRDHUP
constexpr short kPollRdhup = POLLRDHUP;
#else
constexpr short kPollRdhup = 0;
#endif

int dup3_cloexec(int oldfd, int newfd) {
#if defined(__APPLE__)
    int r = ::dup2(oldfd, newfd);
    if (r >= 0) set_fd_cloexec(newfd);
    return r;
#else
    return ::dup3(oldfd, newfd, O_CLOEXEC);
#endif
}

socklen_t fill_address(sockaddr_un& a, const std::string& name) {
    return unix_socket_addr(a, name);
}

// A socket with that address, or -1 with errno.
int bound_socket(int type, const std::string& name, bool nonblock = false) {
    int s = socket_cloexec(AF_UNIX, type, 0, nonblock);
    if (s < 0) return -1;
    sockaddr_un a;
    socklen_t n = fill_address(a, name);
    if (::bind(s, reinterpret_cast<sockaddr*>(&a), n) == 0) return s;
#if defined(__APPLE__)
    if (errno == EADDRINUSE) {
        // Reclaim stale filesystem socket left behind by an exited process.
        int probe = socket_cloexec(AF_UNIX, type, 0, true);
        bool dead = false;
        if (probe >= 0) {
            if (::connect(probe, reinterpret_cast<sockaddr*>(&a), n) != 0 && errno == ECONNREFUSED) dead = true;
            ::close(probe);
        }
        if (dead) {
            unix_socket_unlink(name);
            if (::bind(s, reinterpret_cast<sockaddr*>(&a), n) == 0) return s;
        }
    }
#endif
    int e = errno;
    ::close(s);
    errno = e;
    return -1;
}
bool address_taken(const std::string& name) {
    int s = bound_socket(SOCK_DGRAM, name);
    if (s >= 0) {
        ::close(s);
        unix_socket_unlink(name);
    }
    return s < 0 && errno == EADDRINUSE;
}

void size_buffers(int fd, bool messages) {
#if defined(__APPLE__)
    // macOS AF_UNIX defaults to an 8 KiB send/recv buffer, causing Chromium/Edge Mojo IPC
    // 64 KiB writes to fragment and stall; bump both byte- and message-mode pipe buffers.
    int n = messages ? (1 << 20) : (256 << 10);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof n);
#else
    if (!messages) return;  // a message has to fit
    int n = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
#endif
}

int listener(const std::string& address, bool messages) {
    // A client that waits for the name may hold it for a moment.
    for (int i = 0; i < 200; ++i) {
        int s = bound_socket(messages ? kSeqPacketType : SOCK_STREAM, address + "+", true);
        if (s >= 0) {
            ::listen(s, 0);
            return s;
        }
        if (errno != EADDRINUSE) return -1;
        ::usleep(500);
    }
    return -1;
}

std::shared_ptr<File> pipe_file(int fd, const std::u16string& name, u32 options, bool messages) {
#if defined(__APPLE__)
    // On macOS XNU, send(..., MSG_DONTWAIT) on AF_UNIX ignores MSG_DONTWAIT unless O_NONBLOCK
    // is set on the fd and blocks forever in __sendto under net().mu! Keep every pipe fd nonblocking.
    if (fd >= 0) set_fd_nonblock(fd);
#endif
    auto f = make_fd_file(-1, false, Device::Pipe);
    attach_endpoint(*f, fd);
    f->nt_path = kRoot + name;
    f->options = options;
    f->messages = messages;
    return f;
}

bool send_fd(int channel, int fd) {
    char ch = 0;
    iovec v{&ch, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &v;
    m.msg_iovlen = 1;
    m.msg_control = control;
    m.msg_controllen = sizeof control;
    cmsghdr* h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg_nosig(channel, &m, MSG_DONTWAIT) == 1;
}

int receive_fd(int channel) {
    char ch;
    iovec v{&ch, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &v;
    m.msg_iovlen = 1;
    m.msg_control = control;
    m.msg_controllen = sizeof control;
    if (recvmsg_cloexec(channel, &m, MSG_DONTWAIT) != 1) return -1;
    cmsghdr* h = CMSG_FIRSTHDR(&m);
    if (!h || h->cmsg_type != SCM_RIGHTS) return -1;
    int fd;
    std::memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

// Takes the client that waits at a listening server end, if there is one, or gets it from another process that has the same end.
bool accept_client(File& f) {
    if (!f.pipe) return true;
    std::lock_guard lk(f.pipe->mu);
    auto& peers = f.pipe->peers;
    if (f.pipe->state != PipeState::Listening) return f.pipe->state == PipeState::Connected;
    int s = -1, from = -1;
    for (int tries = 0;; ++tries) {
        s = accept_cloexec(f.fd, nullptr, nullptr, true);
        if (s >= 0 || peers.empty()) break;
        const bool taken = errno == EINVAL;  // it was shut down: somebody has the client, and is about to send it
        for (int p : peers)
            if (s < 0 && (s = receive_fd(p)) >= 0) from = p;
        if (s >= 0) break;
        if (tries >= (taken ? 1000 : 2)) {
            if (taken) f.pipe->state = PipeState::Disconnected;
            break;
        }
        ::usleep(taken ? 1000 : 100);
    }
    if (s < 0) return false;
    // No other client may come to it, and whoever waits for this one wakes up.
    if (from < 0 && !peers.empty()) ::shutdown(f.fd, SHUT_RDWR);
#if defined(__APPLE__)
    set_fd_nonblock(s);
#else
    fcntl(s, F_SETFL, 0);
#endif
    size_buffers(s, f.messages);
    for (int p : peers) {
        if (p != from) send_fd(p, s);
        ::close(p);
    }
    peers.clear();
    dup3_cloexec(s, f.fd);  // which stops the listening
    ::close(s);
    if (!f.pipe->address.empty()) unix_socket_unlink(f.pipe->address + "+");
    f.pipe->state = PipeState::Connected;
    return true;
}

NTSTATUS not_connected(File& f) {
    if (accept_client(f)) return st::SUCCESS;
    std::lock_guard lk(f.pipe->mu);
    return f.pipe->state == PipeState::Listening ? PIPE_LISTENING : PIPE_DISCONNECTED;
}

// How many bytes the next message has, -1 for none yet, -2 for a broken pipe.
long next_message(int fd) {
    char ch;
    for (;;) {
#if defined(__APPLE__)
        ssize_t n = ::recv(fd, &ch, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n > 0) {
            int avail = 0;
            return (::ioctl(fd, FIONREAD, &avail) == 0 && avail > 0) ? avail : n;
        }
#else
        ssize_t n = ::recv(fd, &ch, 1, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
        if (n > 0) return n;
#endif
        if (n == 0) return -2;
        if (errno != EINTR) return errno == EAGAIN ? -1 : -2;
    }
}

bool read_once(File& f, u64 buf, u32 len, NTSTATUS& s, u64& info) {
    std::lock_guard lk(f.mu);
    s = st::SUCCESS;
    if (!f.rest.empty()) {
        info = std::min<size_t>(len, f.rest.size());
        std::memcpy(gp<void>(buf), f.rest.data(), info);
        f.rest.erase(0, info);
        if (!f.rest.empty() && f.read_messages) s = MESSAGE_CUT;
        return true;
    }
    if (f.messages) {
        long size = next_message(f.fd);
        if (size == -1) return false;
        if (size == -2) return s = PIPE_IS_BROKEN, true;
        if (static_cast<u64>(size) > len) {
            std::string whole(static_cast<size_t>(size), 0);
            ssize_t n = ::recv(f.fd, whole.data(), whole.size(), MSG_DONTWAIT);
            if (n < static_cast<ssize_t>(len)) return n < 0 && errno == EAGAIN ? false : (s = PIPE_IS_BROKEN, true);
            std::memcpy(gp<void>(buf), whole.data(), len);
            f.rest.assign(whole, len, static_cast<size_t>(n) - len);
            info = len;
            if (f.read_messages) s = MESSAGE_CUT;
            return true;
        }
    } else if (!len) {  // asks whether there is anything
        long size = next_message(f.fd);
        if (size == -2) s = PIPE_IS_BROKEN;
        return size != -1;
    }
    for (;;) {
#if defined(POCKETNT_DARWIN_A64JIT)
        if (len && vm_needs_bounce(buf, len, true)) {
            std::vector<u8> tmp(len);
            for (;;) {
                ssize_t n = ::recv(f.fd, tmp.data(), len, MSG_DONTWAIT);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && errno == EAGAIN) return false;
                if (n <= 0) {
                    s = PIPE_IS_BROKEN;
                    return true;
                }
                if (!vm_copy_to_guest(buf, tmp.data(), static_cast<size_t>(n))) {
                    s = st::ACCESS_VIOLATION;
                    return true;
                }
                info = static_cast<u64>(n);
                return true;
            }
        }
#endif
        ssize_t n = ::recv(f.fd, gp<void>(buf), len, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return false;
        if (n <= 0) s = n < 0 && errno == EFAULT ? st::ACCESS_VIOLATION : PIPE_IS_BROKEN;
        else info = static_cast<u64>(n);
        return true;
    }
}

bool write_once(File& f, u64 buf, u32 len, u64& sent, NTSTATUS& s) {
    s = st::SUCCESS;
#if defined(POCKETNT_DARWIN_A64JIT)
    if (sent < len && vm_needs_bounce(buf + sent, len - sent, false)) {
        std::vector<u8> tmp(len - sent);
        if (!vm_copy_from_guest(tmp.data(), buf + sent, tmp.size())) return s = st::ACCESS_VIOLATION, true;
        size_t off = 0;
        while (off < tmp.size()) {
            ssize_t n = send_nosig(f.fd, tmp.data() + off, tmp.size() - off, MSG_DONTWAIT);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno == EAGAIN) return false;
            if (n < 0) return s = errno == EMSGSIZE ? 0xC0000206u : PIPE_CLOSING, true;
            off += static_cast<size_t>(n);
            sent += static_cast<u64>(n);
            if (f.messages) break;
        }
        return true;
    }
#endif
    while (sent < len) {
        ssize_t n = send_nosig(f.fd, gp<void>(buf + sent), len - sent, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return false;
        if (n < 0) return s = errno == EFAULT ? st::ACCESS_VIOLATION : errno == EMSGSIZE ? 0xC0000206u : PIPE_CLOSING, true;
        sent += static_cast<u64>(n);
        if (f.messages) break;
    }
    return true;
}

void wait_ready(int fd, short events) {
    pollfd p{fd, events, 0};
    ::poll(&p, 1, -1);
}

NTSTATUS finish_now(Call& c, const std::shared_ptr<File>& f, NTSTATUS s, u64 info) {
    if (s >= 0xC0000000) return s;
    return submit_io(c, f, 0, [s, info](NTSTATUS& rs, u64& ri, NTSTATUS) { return rs = s, ri = info, true; });
}

}  // namespace

NTSTATUS pipe_open(const std::u16string& name, u32 access, u32 options, std::shared_ptr<File>& out) {
    if (name.empty()) {  // the file system root, which CreatePipe creates its pipe relative to
        out = make_fd_file(-1, false, Device::Pipe);
        out->pipe_dir = true;
        out->nt_path = kRoot;
        out->options = options;
        return st::SUCCESS;
    }
    {
        std::lock_guard lk(g_anonymous_mu);
        if (auto it = g_anonymous.find(name); it != g_anonymous.end()) {
            auto inst = it->second.lock();
            g_anonymous.erase(it);
            if (!inst || inst->client_fd < 0) return PIPE_NOT_AVAILABLE;
            out = pipe_file(std::exchange(inst->client_fd, -1), name, options, inst->messages);
            out->access = access;
            return st::SUCCESS;
        }
    }
    std::string base = address_base(name);
    bool any = false;
    u32 missing = 0;
    for (u32 i = 0; i < kMaxInstances && missing < 4; ++i) {
        std::string address = base + std::to_string(i);
#if defined(__APPLE__)
        const int types[] = {SOCK_STREAM};
#else
        const int types[] = {SOCK_STREAM, SOCK_SEQPACKET};
#endif
        for (int type : types) {
            int s = socket_cloexec(AF_UNIX, type, 0, true);
            if (s < 0) return st::INSUFFICIENT_RESOURCES;
            sockaddr_un a;
            socklen_t n = fill_address(a, address + "+");
            if (::connect(s, reinterpret_cast<sockaddr*>(&a), n) == 0) {
#if defined(__APPLE__)
                set_fd_nonblock(s);
#else
                fcntl(s, F_SETFL, 0);
#endif
#if defined(__linux__)
                const bool is_msg = (type == SOCK_SEQPACKET);
#else
                const bool is_msg = false;
#endif
                size_buffers(s, is_msg);
                out = pipe_file(s, name, options, is_msg);
                out->access = access;
                return st::SUCCESS;
            }
            ::close(s);
        }
        if (address_taken(address)) any = true, missing = 0;
        else ++missing;
    }
    if (!any && upcase(name) == u"WKSSVC" && win32k::want_services()) {  // it starts when it is asked for
        static std::atomic<bool> gave_up{false};
        win32k::want_workstation();
        for (int k = 0; k < 600 && !gave_up; ++k) {
            ::usleep(15000);
            if (address_taken(base + "1") || address_taken(base + "2")) return pipe_open(name, access, options, out);
        }
        gave_up = true;
    }
    return any ? PIPE_NOT_AVAILABLE : st::OBJECT_NAME_NOT_FOUND;  // all busy: WaitNamedPipe, then again
}

// NtCreateNamedPipeFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess,
//   CreateDisposition, CreateOptions, NamedPipeType, ReadMode, CompletionMode, MaximumInstances,
//   InboundQuota, OutboundQuota, DefaultTimeout)
NTSYS(NtCreateNamedPipeFile) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    std::u16string up = upcase(path);
    std::u16string root = upcase(std::u16string(kRoot));
    std::u16string name;
    if (up.compare(0, root.size(), root) == 0) name = path.substr(root.size());
    else if (up.compare(0, 9, u"\\??\\PIPE\\") == 0) name = path.substr(9);
    else return st::OBJECT_NAME_INVALID;

    bool messages = c.arg32(7) & 1;
    auto inst = std::make_shared<PipeInstance>();
    inst->messages = messages;
    inst->max_instances = c.arg32(10);
    inst->in_quota = c.arg32(11);
    inst->out_quota = c.arg32(12);
    int fd = -1;
    if (name.empty()) {  // only who has this handle can open the other end
        char buf[48];
        std::snprintf(buf, sizeof buf, "Anonymous.%d.%u", static_cast<int>(getpid()), ++g_serial);
        name = widen(buf);
        int sv[2];
#if defined(__APPLE__)
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return st::INSUFFICIENT_RESOURCES;
        for (int i = 0; i < 2; ++i) {
            set_fd_cloexec(sv[i]);
            set_fd_nonblock(sv[i]);
            set_sock_nosigpipe(sv[i]);
            size_buffers(sv[i], messages);
        }
#else
        if (socketpair(AF_UNIX, (messages ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0, sv) != 0) return st::INSUFFICIENT_RESOURCES;
#endif
        fd = sv[0];
        inst->client_fd = sv[1];
        inst->state = PipeState::Connected;
        std::lock_guard lk(g_anonymous_mu);
        std::erase_if(g_anonymous, [](auto& e) { return e.second.expired(); });
        g_anonymous[name] = inst;
    } else {
        std::string base = address_base(name);
        bool only = c.arg32(5) == 2;  // FILE_CREATE: the first instance or none
        u32 limit = only ? 1 : std::min(inst->max_instances, kMaxInstances);
        for (u32 i = 0; i < limit && inst->marker < 0; ++i) {
            inst->address = base + std::to_string(i);
            inst->marker = bound_socket(SOCK_DGRAM, inst->address);
            if (inst->marker < 0 && errno != EADDRINUSE) return st::INSUFFICIENT_RESOURCES;
        }
        if (inst->marker < 0) return only ? st::ACCESS_DENIED : INSTANCE_NOT_AVAILABLE;
        // RPC keeps an instance that can neither be read nor written, so that the name stays its own. No client is to get it.
        if (c.arg32(1) & (0xC0000000 | 0x10000000 | 0x02000000 | 0x3)) {
            fd = listener(inst->address, messages);
        } else {
            fd = socket_cloexec(AF_UNIX, SOCK_DGRAM, 0);
            inst->state = PipeState::Disconnected;
        }
        if (fd < 0) return st::INSUFFICIENT_RESOURCES;
        inst->table_slot = register_pipe_name(name);
    }
    auto f = pipe_file(fd, name, c.arg32(6), messages);
    f->read_messages = c.arg32(8) & 1;
    f->pipe = inst;
    f->access = c.arg32(1);
    u64 attrs = c.arg(2);
    put_word(c.arg(0), handles().insert(f, c.arg32(1), attrs ? gp<ObjectAttributes>(attrs)->Attributes : 0));
    put_iosb(c.arg(3), st::SUCCESS, 2 /* FILE_CREATED */);
    PN_TRACE("    pipe %s", narrow(name).c_str());
    return st::SUCCESS;
}

NTSTATUS pipe_read(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len) {
    if (f->pipe)
        if (NTSTATUS s = not_connected(*f)) return s;
    NTSTATUS s = st::SUCCESS;
    u64 info = 0;
    if (f->synchronous()) {
        while (!read_once(*f, buf, len, s, info)) wait_ready(f->fd, POLLIN);
        return finish_now(c, f, s, info);
    }
    return submit_io(c, f, POLLIN, [w = std::weak_ptr<File>(f), buf, len](NTSTATUS& rs, u64& ri, NTSTATUS end) {
        auto file = w.lock();
        if (end || !file) return rs = end ? end : 0xC0000120, true;
        return read_once(*file, buf, len, rs, ri);
    });
}

NTSTATUS pipe_write(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len) {
    if (f->pipe)
        if (NTSTATUS s = not_connected(*f)) return s;
    if (f->synchronous()) {
        NTSTATUS s = st::SUCCESS;
        u64 sent = 0;
        while (!write_once(*f, buf, len, sent, s)) wait_ready(f->fd, POLLOUT);
        return finish_now(c, f, s, sent);
    }
    return submit_io(c, f, POLLOUT, [w = std::weak_ptr<File>(f), buf, len, sent = u64{0}](NTSTATUS& rs, u64& ri, NTSTATUS end) mutable {
        auto file = w.lock();
        bool ok = end || !file ? (rs = end ? end : 0xC0000120, true) : write_once(*file, buf, len, sent, rs);
        ri = sent;
        return ok;
    });
}

std::string pipe_encode(const File& f, int& channel) {
    channel = -1;
    if (!f.sock) return "";
    char head[3] = {'p', static_cast<char>('0' + f.messages), static_cast<char>('0' + f.read_messages)};
    // A server's end: which instance it is, and whether a client is there.
    std::string server = "-";
    if (f.pipe) {
        std::lock_guard lk(f.pipe->mu);
        server = std::string(1, static_cast<char>('0' + static_cast<int>(f.pipe->state))) + f.pipe->address;
        int sv[2];
#if defined(__APPLE__)
        const bool made_pair = f.pipe->state == PipeState::Listening && ::socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0;
        if (made_pair) {
            set_fd_cloexec(sv[0]);
            set_fd_cloexec(sv[1]);
            set_fd_nonblock(sv[0]);
            set_fd_nonblock(sv[1]);
        }
        if (made_pair) {
#else
        if (f.pipe->state == PipeState::Listening && ::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) == 0) {
#endif
            send_fd(sv[0], f.fd);
            f.pipe->peers.push_back(sv[0]);
            channel = sv[1];
        }
    }
    return std::string(head, 3) + server + '\n' + f.rest;
}

void pipe_decode(File& f, const std::string& s) {
    if (s.size() < 3 || s[0] != 'p') return;  // a descriptor of the host's
    size_t end = s.find('\n', 3);
    const bool server = end != std::string::npos && s[3] != '-';
    if (server) {
        f.pipe = std::make_shared<PipeInstance>();
        f.pipe->state = static_cast<PipeState>(s[3] - '0');
        f.pipe->address = s.substr(4, end - 4);
        f.pipe->messages = s[1] == '1';
        // Whoever made it keeps the name taken for as long as they have it. After that, "+" does while it listens.
        if (f.pipe->state == PipeState::Listening) {
            if (int l = receive_fd(f.fd); l >= 0) {
                f.pipe->peers.push_back(fcntl(f.fd, F_DUPFD_CLOEXEC, 3));
                dup3_cloexec(l, f.fd);
                ::close(l);
            }
        }
    }
#if defined(__APPLE__)
    if (f.fd >= 0) {
        set_fd_nonblock(f.fd);
        size_buffers(f.fd, s[1] == '1');
    }
#endif
    attach_endpoint(f, f.fd);
    f.messages = s[1] == '1';
    f.read_messages = s[2] == '1';
    if (end != std::string::npos) f.rest = s.substr(end + 1);
}

bool pipe_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written, NTSTATUS& s) {
    switch (cls) {
        case 23: {  // FilePipeInformation {ReadMode, CompletionMode}
            written = 8;
            if (len < 8) return s = st::INFO_LENGTH_MISMATCH, true;
            gp<u32>(buf)[0] = f->read_messages;
            gp<u32>(buf)[1] = 0;
            return s = st::SUCCESS, true;
        }
        case 24: {  // FilePipeLocalInformation
            written = 40;
            if (len < 40) return s = st::INFO_LENGTH_MISMATCH, true;
            int avail = 0;
            PipeState state = PipeState::Connected;
            if (f->pipe) {
                accept_client(*f);
                std::lock_guard lk(f->pipe->mu);
                state = f->pipe->state;
            }
            u32 np_state = static_cast<u32>(state);
            if (f->fd >= 0 && state == PipeState::Connected) {
                if (ioctl(f->fd, FIONREAD, &avail) != 0) avail = 0;
                pollfd pfd{f->fd, static_cast<short>(POLLIN | kPollRdhup), 0};
                if ((::poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLHUP | kPollRdhup | POLLERR))) ||
                    (f->sock && avail == 0 && next_message(f->fd) == -2))
                    np_state = 4;  // FILE_PIPE_CLOSING_STATE
            }
            auto* p = gp<u32>(buf);
            p[0] = f->messages;                              // NamedPipeType
            p[1] = 2;                                        // NamedPipeConfiguration: full duplex
            p[2] = f->pipe ? f->pipe->max_instances : 1;
            p[3] = 1;                                        // CurrentInstances
            p[4] = f->pipe ? f->pipe->in_quota : 4096;
            p[5] = static_cast<u32>(avail) + static_cast<u32>(f->rest.size());  // ReadDataAvailable
            p[6] = f->pipe ? f->pipe->out_quota : 4096;
            p[7] = 4096;                                     // WriteQuotaAvailable
            p[8] = np_state;                                 // NamedPipeState (1..4)
            p[9] = f->pipe ? 1 : 0;                          // NamedPipeEnd: 0 client, 1 server
            return s = st::SUCCESS, true;
        }
    }
    return false;
}

namespace {

NTSTATUS peek(File& f, u64 out, u32 out_len, u64& info) {
    // -> {NamedPipeState, ReadDataAvailable, NumberOfMessages, MessageLength, Data[]}
    if (out_len < 16) return st::BUFFER_TOO_SMALL;
    std::lock_guard lk(f.mu);
    std::string data = f.rest;
    u32 room = out_len - 16;
    int avail = 0;
    long message = f.rest.empty() ? 0 : static_cast<long>(f.rest.size());
    if (f.fd >= 0) {
        if (ioctl(f.fd, FIONREAD, &avail) != 0) avail = 0;
        if (f.rest.empty() || (!f.messages && data.size() < room)) {
            long n = f.sock ? next_message(f.fd) : avail;
            if (n == -2 && data.empty()) return PIPE_IS_BROKEN;
            if (f.messages && n > 0) message = n;
            if (n > 0 && room > data.size() && f.sock) {
                size_t had = data.size();
                data.resize(room);
                ssize_t got = ::recv(f.fd, data.data() + had, room - had, MSG_PEEK | MSG_DONTWAIT);
                data.resize(had + (got > 0 ? static_cast<size_t>(got) : 0));
            }
        }
    }
    u32 total = static_cast<u32>(avail) + static_cast<u32>(f.rest.size());
    if (f.messages && message > static_cast<long>(total)) total = static_cast<u32>(message);
    u32 copy = std::min<u32>(room, static_cast<u32>(data.size()));
    auto* p = gp<u32>(out);
    p[0] = 3;
    p[1] = total;
    p[2] = f.messages && message ? 1 : 0;
    p[3] = f.messages ? static_cast<u32>(message) : 0;
    std::memcpy(gp<void>(out + 16), data.data(), copy);
    info = 16 + copy;
    u32 whole = f.messages ? static_cast<u32>(message) : total;
    return room && copy < whole ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

// {Timeout, NameLength, TimeoutSpecified, Padding, Name[]}
NTSTATUS wait_for_instance(u64 in, u32 in_len) {
    if (in_len < 14) return st::INVALID_PARAMETER;
    std::u16string name(gp<char16_t>(in + 14), std::min<u32>(*gp<u32>(in + 8), in_len - 14) / 2);
    int64_t timeout = *gp<u8>(in + 12) ? *gp<int64_t>(in) : -500000;  // else the pipe's own: 50 ms
    auto start = std::chrono::steady_clock::now();
    std::string base = address_base(name);
    for (;;) {
        bool any = false;
        for (u32 i = 0, missing = 0; i < kMaxInstances && missing < 4; ++i) {
            std::string address = base + std::to_string(i);
            if (!address_taken(address)) {
                ++missing;
                continue;
            }
            any = true;
            // Not one with somebody at the door already; there is no asking, so the client tries.
            int s = bound_socket(SOCK_STREAM, address + "+");
            if (s < 0 && errno == EADDRINUSE) return st::SUCCESS;
            if (s >= 0) {
                ::close(s);
                unix_socket_unlink(address + "+");
            }
        }
        if (!any) return st::OBJECT_NAME_NOT_FOUND;
        auto passed = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - start).count() / 100;
        if (timeout > -0x7FFFFFFFFFFFFFFF && passed >= -timeout) return WAIT_TIMED_OUT;
        ::usleep(5000);
    }
}

}  // namespace

constexpr u32 FSCTL_PIPE_DISCONNECT = 0x110004, FSCTL_PIPE_LISTEN = 0x110008,
              FSCTL_PIPE_PEEK = 0x11400C, FSCTL_PIPE_TRANSCEIVE = 0x11C017, FSCTL_PIPE_WAIT = 0x110018,
              FSCTL_PIPE_IMPERSONATE = 0x11001C, FSCTL_PIPE_GET_PIPE_ATTRIBUTE = 0x110028,
              FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE = 0x110030;

NTSTATUS pipe_fsctl(Call& c, const std::shared_ptr<File>& file, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info,
                    bool& completed) {
    File& f = *file;
    switch (code) {
        case FSCTL_PIPE_PEEK:
            if (f.pipe)
                if (NTSTATUS s = not_connected(f)) return s;
            return peek(f, out, out_len, info);
        case FSCTL_PIPE_LISTEN: {  // ConnectNamedPipe: wait for a client
            if (!f.pipe) return st::INVALID_DEVICE_REQUEST;
            {
                std::lock_guard lk(f.pipe->mu);
                if (f.pipe->state == PipeState::Disconnected) {
                    int s = listener(f.pipe->address, f.messages);
                    if (s < 0) return st::INSUFFICIENT_RESOURCES;
                    dup3_cloexec(s, f.fd);
                    ::close(s);
                    f.pipe->state = PipeState::Listening;
                } else if (f.pipe->state == PipeState::Connected) {
                    return next_message(f.fd) == -2 ? PIPE_CLOSING : PIPE_CONNECTED;
                }
            }
            if (accept_client(f)) return PIPE_CONNECTED;
            completed = true;
            if (f.synchronous()) {
                while (!accept_client(f)) wait_ready(f.fd, POLLIN);
                return finish_now(c, file, st::SUCCESS, 0);
            }
            return submit_io(c, file, POLLIN, [w = std::weak_ptr<File>(file)](NTSTATUS& rs, u64&, NTSTATUS end) {
                auto p = w.lock();
                if (end || !p) return rs = end ? end : 0xC0000120, true;
                return accept_client(*p);
            });
        }
        case FSCTL_PIPE_DISCONNECT: {
            if (!f.pipe || f.pipe->address.empty()) return st::INVALID_DEVICE_REQUEST;
            std::lock_guard lk(f.pipe->mu);
            if (f.pipe->state == PipeState::Disconnected) return PIPE_DISCONNECTED;
            int s = socket_cloexec(AF_UNIX, SOCK_DGRAM, 0);  // something for the descriptor to be
            if (f.pipe->state == PipeState::Connected) shutdown(f.fd, SHUT_RDWR);
            dup3_cloexec(s, f.fd);
            ::close(s);
            unix_socket_unlink(f.pipe->address + "+");
            f.pipe->state = PipeState::Disconnected;
            f.rest.clear();
            return st::SUCCESS;
        }
        case FSCTL_PIPE_TRANSCEIVE: {  // a message there, one back
            if (f.pipe)
                if (NTSTATUS s = not_connected(f)) return s;
            u64 sent = 0;
            NTSTATUS s;
            while (!write_once(f, in, in_len, sent, s)) wait_ready(f.fd, POLLOUT);
            if (!nt_success(s)) return s;
            completed = true;
            if (f.synchronous()) {
                while (!read_once(f, out, out_len, s, info)) wait_ready(f.fd, POLLIN);
                return finish_now(c, file, s, info);
            }
            return submit_io(c, file, POLLIN, [w = std::weak_ptr<File>(file), out, out_len](NTSTATUS& rs, u64& ri, NTSTATUS end) {
                auto p = w.lock();
                if (end || !p) return rs = end ? end : 0xC0000120, true;
                return read_once(*p, out, out_len, rs, ri);
            });
        }
        case FSCTL_PIPE_WAIT: return wait_for_instance(in, in_len);
        case FSCTL_PIPE_IMPERSONATE: {  // everybody here is the same user
            if (!f.pipe) return st::INVALID_DEVICE_REQUEST;
            auto t = make_token(0);
            t->impersonation = true;
            t->level = 2;
            if (c.th) set_thread_token(*c.th, std::move(t));
            return st::SUCCESS;
        }
        case FSCTL_PIPE_GET_PIPE_ATTRIBUTE:          // "ServerProcessId", "ServerSessionId"
        case FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: {  // "ClientProcessId", "ClientSessionId"
            const std::string what(gp<char>(in), strnlen(gp<char>(in), in_len)), whose = code == FSCTL_PIPE_GET_PIPE_ATTRIBUTE ? "Server" : "Client";
            const bool session = what == whose + "SessionId";
            if (!session && what != whose + "ProcessId") return st::OBJECT_NAME_NOT_FOUND;
            if (out_len < 4) return st::BUFFER_TOO_SMALL;
            u64 pid = process().pid;
            if ((whose == "Server") != !!f.pipe) {  // the other end's
#if defined(__APPLE__)
                pid_t who_pid = 0;
                socklen_t n = sizeof who_pid;
                if (getsockopt(f.fd, SOL_LOCAL, LOCAL_PEERPID, &who_pid, &n) == 0 && who_pid > 0)
                    pid = static_cast<u64>(who_pid) * 8;
#else
                ucred who{};
                socklen_t n = sizeof who;
                getsockopt(f.fd, SOL_SOCKET, SO_PEERCRED, &who, &n);
                pid = static_cast<u64>(who.pid) * 8;
#endif
            }
            if (session) pid = 1;  // there is one session
            info = std::min<u32>(out_len, 8);
            std::memcpy(gp<void>(out), &pid, info);
            return st::SUCCESS;
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}

std::vector<std::string> pipe_list_names(const std::u16string& mask) {
    std::vector<std::string> out;
    auto has_name = [&](const std::string& n) {
        std::u16string un = upcase(widen(n));
        for (const auto& e : out)
            if (upcase(widen(e)) == un) return true;
        return false;
    };
    auto is_live = [&](const std::u16string& wname) {
        std::string base = address_base(wname);
        for (u32 i = 0; i < 4; ++i)
            if (address_taken(base + std::to_string(i))) return true;
        return false;
    };
    {
        PipeTable& t = pipe_table();
        std::lock_guard lk(t.lock);
        for (u32 i = 0; i < kPipeSlots; ++i) {
            PipeSlot& s = t.row[i];
            if (!s.owner) continue;
            if (!pipe_owner_lives(s.owner)) {
                s.owner = 0;
                s.name[0] = '\0';
                continue;
            }
            std::string n(s.name);
            if (!n.empty() && !has_name(n) && is_live(widen(n))) out.push_back(std::move(n));
        }
    }
    // Also probe exact non-wildcard mask directly in case a pipe exceeded PipeTable capacity.
    if (!mask.empty() && mask.find_first_of(u"*?<>\"") == std::u16string::npos) {
        std::string n = narrow(mask);
        if (!has_name(n) && is_live(mask)) out.push_back(std::move(n));
    }
    return out;
}

}  // namespace pn
