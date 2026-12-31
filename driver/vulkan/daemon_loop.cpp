#include "daemon_loop.hpp"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>

namespace pntvk {

namespace {

#if defined(__APPLE__)
constexpr int kSendFlags = 0;
#else
constexpr int kSendFlags = MSG_NOSIGNAL;
#endif

bool send_all(int sock_fd, const void* data, size_t len) {
    const auto* p = static_cast<const char*>(data);
    while (len > 0) {
        ssize_t k = send(sock_fd, p, len, kSendFlags);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p += k;
        len -= static_cast<size_t>(k);
    }
    return true;
}

#if defined(__APPLE__)
bool recv_exact(int sock_fd, void* data, size_t len) {
    auto* p = static_cast<char*>(data);
    while (len > 0) {
        ssize_t k = recv(sock_fd, p, len, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p += k;
        len -= static_cast<size_t>(k);
    }
    return true;
}
#endif

bool send_fd_reply(int sock_fd, u32 id, int fd) {
    iovec iov{&id, sizeof(id)};
    alignas(struct cmsghdr) char ctrl[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof(ctrl);
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
    return sendmsg(sock_fd, &msg, kSendFlags) == static_cast<ssize_t>(sizeof(id));
}

bool send_query_reply(int sock_fd, i32 status, const std::vector<u8>& payload) {
    std::vector<u8> buf(sizeof(ControlReply) + payload.size());
    ControlReply reply{status, static_cast<u32>(payload.size())};
    std::memcpy(buf.data(), &reply, sizeof(reply));
    if (!payload.empty()) std::memcpy(buf.data() + sizeof(reply), payload.data(), payload.size());
    return send_all(sock_fd, buf.data(), buf.size());
}

}  // namespace

int serve_control_once(int sock_fd, ControlHandler& handler) {
    pollfd p{sock_fd, POLLIN, 0};
    const int pr = poll(&p, 1, 0);
    if (pr < 0) return errno == EINTR ? 0 : -1;
    if (pr == 0) return 0;
    if (p.revents & (POLLERR | POLLNVAL)) return -1;
    if (!(p.revents & POLLIN)) return (p.revents & POLLHUP) ? -1 : 0;

    ControlHeader hdr{};
    std::vector<u8> payload;
#if defined(__APPLE__)
    if (!recv_exact(sock_fd, &hdr, sizeof(hdr))) return -1;
    if (hdr.size > kMaxQueryBytes) return -1;
    if (hdr.size > 0) {
        payload.resize(hdr.size);
        if (!recv_exact(sock_fd, payload.data(), hdr.size)) return -1;
    }
#else
    std::vector<u8> buf(sizeof(ControlHeader) + kMaxQueryBytes);
    ssize_t n = -1;
    do {
        n = recv(sock_fd, buf.data(), buf.size(), 0);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;
    if (static_cast<size_t>(n) < sizeof(ControlHeader)) return -1;

    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    const u32 avail = static_cast<u32>(n - static_cast<ssize_t>(sizeof(ControlHeader)));
    if (hdr.size > avail || hdr.size > kMaxQueryBytes) return -1;
    if (hdr.size > 0) {
        payload.assign(buf.data() + sizeof(ControlHeader), buf.data() + sizeof(ControlHeader) + hdr.size);
    }
#endif

    if (hdr.kind == ControlKind::MapMemoryFd) {
        u32 id = 0;
        int fd = -1;
        if (!handler.on_map_memory(hdr.flags, hdr.arg, id, fd) || !id || fd < 0) {
            if (fd >= 0) ::close(fd);
            const u32 zero = 0;
            (void)send_all(sock_fd, &zero, sizeof(zero));
            return 1;
        }
        const bool ok = send_fd_reply(sock_fd, id, fd);
        ::close(fd);
        return ok ? 1 : -1;
    }

    if (hdr.kind == ControlKind::Query) {
        std::vector<u8> out;
        const i32 status = handler.on_query(static_cast<Op>(hdr.op), payload.data(), hdr.size, out);
        if (out.size() > kMaxQueryBytes) {
            out.clear();
            return send_query_reply(sock_fd, -1, out) ? 1 : -1;
        }
        return send_query_reply(sock_fd, status, out) ? 1 : -1;
    }

    return -1;
}

DispatchStatus serve_ring_once(Header& header, const RingView& ring, Backend& backend, u32 max_commands) {
    u32 handled = 0;
    const DispatchStatus st = drain_ring(ring, backend, max_commands, &handled);
    if (st == DispatchStatus::Malformed || st == DispatchStatus::HandlerError) {
        __atomic_store_n(&header.lost, 1u, __ATOMIC_RELEASE);
    }
    return st;
}

}  // namespace pntvk
