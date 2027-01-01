// A name server for the programs in here. Android keeps its name servers to itself and answers
// through its resolver, so the questions Windows' resolver sends are answered with getaddrinfo.
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>

#include "../log.hpp"
#include "../os_compat.hpp"
#include "nsi.hpp"

namespace pn {

namespace {

using Clock = std::chrono::steady_clock;

struct Question {
    int sock;
    sockaddr_in from;
    std::string packet;
    std::string name;
    std::string lower_name;
    u32 type;
    size_t end;
};

struct CacheEntry {
    std::string records;
    u32 count = 0;
    u32 rcode = 0;
    Clock::time_point expires;
};

constexpr size_t kMaxCacheEntries = 1024;
constexpr int kDnsWorkers = 8;

struct DnsState {
    std::mutex cache_mu;
    std::unordered_map<std::string, CacheEntry> cache;

    std::mutex queue_mu;
    std::condition_variable queue_cv;
    std::deque<Question> queue;
};

DnsState& dns_state() {
    static DnsState& s = *new DnsState;
    return s;
}

void put16(std::string& s, u32 v) { s.push_back(static_cast<char>(v >> 8)), s.push_back(static_cast<char>(v)); }

void put_name(std::string& s, const std::string& name) {
    for (size_t i = 0; i < name.size();) {
        size_t j = std::min(name.find('.', i), name.size());
        if (j > i && j - i < 64) {
            s.push_back(static_cast<char>(j - i));
            s.append(name, i, j - i);
        }
        i = j + 1;
    }
    s.push_back(0);
}

std::string to_lower_ascii(const std::string& s) {
    std::string out = s;
    for (char& c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return out;
}

std::string cache_key(const std::string& lower_name, u32 type) {
    std::string k;
    k.reserve(lower_name.size() + 3);
    k.append(lower_name);
    k.push_back('\0');
    k.push_back(static_cast<char>(type >> 8));
    k.push_back(static_cast<char>(type & 0xFF));
    return k;
}

bool parse_question(const std::string& p, std::string& name, u32& type, size_t& end) {
    size_t at = 12;
    name.clear();
    while (at < p.size() && p[at]) {
        u8 n = static_cast<u8>(p[at]);
        if (n > 63 || at + 1 + n >= p.size()) break;
        if (!name.empty()) name += '.';
        name.append(p, at + 1, n);
        at += 1 + n;
    }
    if (at + 5 > p.size()) return false;
    type = static_cast<u8>(p[at + 1]) << 8 | static_cast<u8>(p[at + 2]);
    end = at + 5;
    return true;
}

void send_dns_reply(int sock, const sockaddr_in& from, const std::string& p, size_t end,
                    const std::string& records, u32 count, u32 rcode) {
    std::string r = p.substr(0, 2);
    r.reserve(end + records.size() + 16);
    put16(r, 0x8080 | (static_cast<u8>(p[2]) & 1) << 8 | rcode);
    put16(r, 1);
    put16(r, count);
    put16(r, 0);
    put16(r, 0);
    r.append(p, 12, end - 12);
    r += records;
    sendto(sock, r.data(), r.size(), 0, reinterpret_cast<const sockaddr*>(&from), sizeof from);
}

#if defined(__ANDROID__)
// Hands the packet to Android's resolver as it is: "resnsend <network> <flags> <base64>" on its
// socket, answered by a code (or -errno) and the reply's length, both big-endian, and the reply.
bool ask_android(const std::string& packet, std::string& reply) {
    int s = socket_cloexec(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return false;
    timeval limit{15, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    std::strcpy(to.sun_path, "/dev/socket/dnsproxyd");
    std::string line = "resnsend 0 0 ";
    static const char kDigits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < packet.size(); i += 3) {
        u32 v = 0;
        size_t n = std::min<size_t>(3, packet.size() - i);
        for (size_t k = 0; k < 3; ++k) v = v << 8 | (k < n ? static_cast<u8>(packet[i + k]) : 0);
        for (size_t k = 0; k < 4; ++k) line += k <= n ? kDigits[v >> (18 - 6 * k) & 63] : '=';
    }
    auto read_all = [&](void* at, size_t n) {
        for (size_t got = 0; got < n;) {
            ssize_t k = ::recv(s, static_cast<char*>(at) + got, n - got, 0);
            if (k <= 0 && !(k < 0 && errno == EINTR)) return false;
            if (k > 0) got += static_cast<size_t>(k);
        }
        return true;
    };
    u32 code = 0, size = 0;
    bool ok = ::connect(s, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0 &&
              send_nosig(s, line.c_str(), line.size() + 1, 0) == static_cast<ssize_t>(line.size() + 1) && read_all(&code, 4) &&
              static_cast<i32>(ntohl(code)) >= 0 && read_all(&size, 4) && (size = ntohl(size)) >= 12 && size <= 65535;
    if (ok) {
        reply.resize(size);
        ok = read_all(reply.data(), size);
        if (ok) reply.replace(0, 2, packet, 0, 2);
    }
    ::close(s);
    return ok;
}
#else
// Probe whether the host currently has an IPv6 default route (UDP connect sends no packets), cached for 30s.
bool host_has_ipv6_route() {
    static std::atomic<int64_t> last_ns{0};
    static std::atomic<bool> cached{true};
    const int64_t now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            Clock::now().time_since_epoch())
                            .count();
    const int64_t prev = last_ns.load(std::memory_order_relaxed);
    if (prev != 0 && (now - prev) < 30'000'000'000ll) {
        return cached.load(std::memory_order_relaxed);
    }
    bool ok = false;
    int s = socket_cloexec(AF_INET6, SOCK_DGRAM, 0, true);
    if (s >= 0) {
        sockaddr_in6 dst{};
        dst.sin6_family = AF_INET6;
#if defined(__APPLE__)
        dst.sin6_len = sizeof(dst);
#endif
        dst.sin6_port = htons(53);
        inet_pton(AF_INET6, "2001:4860:4860::8888", &dst.sin6_addr);
        if (::connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
            ok = true;
        } else if (errno != ENETUNREACH && errno != EHOSTUNREACH &&
                   errno != EAFNOSUPPORT && errno != EADDRNOTAVAIL &&
                   errno != ENETDOWN) {
            ok = true;
        }
        ::close(s);
    }
    cached.store(ok, std::memory_order_relaxed);
    last_ns.store(now, std::memory_order_relaxed);
    return ok;
}

bool is_local_v6_name(const std::string& lower_name) {
    return lower_name == "localhost" || lower_name == "ip6-localhost" || lower_name == "ip6-loopback";
}

bool cache_lookup(const std::string& lower_name, u32 type, CacheEntry& out) {
    DnsState& st = dns_state();
    const u32 net_gen = networks_seen();
    static std::atomic<u32> cached_net_gen{0};
    const std::string k = cache_key(lower_name, type);
    const auto now = Clock::now();
    std::lock_guard lk(st.cache_mu);
    if (cached_net_gen.exchange(net_gen, std::memory_order_relaxed) != net_gen) {
        st.cache.clear();
        return false;
    }
    auto it = st.cache.find(k);
    if (it == st.cache.end()) return false;
    if (now >= it->second.expires) {
        st.cache.erase(it);
        return false;
    }
    out = it->second;
    return true;
}

void cache_store(const std::string& lower_name, u32 type, const std::string& records, u32 count, u32 rcode) {
    if (rcode == 2) return;  // never cache SERVFAIL
    DnsState& st = dns_state();
    const auto now = Clock::now();
    const auto ttl = rcode == 3 ? std::chrono::seconds(15) : std::chrono::seconds(60);
    std::lock_guard lk(st.cache_mu);
    if (st.cache.size() >= kMaxCacheEntries) {
        for (auto it = st.cache.begin(); it != st.cache.end();) {
            if (now >= it->second.expires) it = st.cache.erase(it);
            else ++it;
        }
        if (st.cache.size() >= kMaxCacheEntries) st.cache.erase(st.cache.begin());
    }
    st.cache[cache_key(lower_name, type)] = CacheEntry{records, count, rcode, now + ttl};
}
#endif

void answer_question(const Question& q) {
    const std::string& p = q.packet;
    const u32 type = q.type;
#if defined(__ANDROID__)
    std::string whole;
    if (ask_android(p, whole)) {
        PN_TRACE("[net] name %s type %u: %zu bytes, code %u", q.name.c_str(), type, whole.size(), static_cast<u8>(whole[3]) & 15);
        sendto(q.sock, whole.data(), whole.size(), 0, reinterpret_cast<const sockaddr*>(&q.from), sizeof q.from);
        return;
    }
#else
    CacheEntry hit;
    if (cache_lookup(q.lower_name, type, hit)) {
        PN_TRACE("[net] name %s type %u: %u answers, code %u (cache)", q.name.c_str(), type, hit.count, hit.rcode);
        send_dns_reply(q.sock, q.from, p, q.end, hit.records, hit.count, hit.rcode);
        return;
    }
#endif
    std::string records;
    u32 count = 0, rcode = 0;
    auto record = [&](u32 t, const std::string& data) {
        put16(records, 0xC00C);  // the name of the question
        put16(records, t);
        put16(records, 1);
        put16(records, 0);
        put16(records, 60);  // seconds to keep it
        put16(records, static_cast<u32>(data.size()));
        records += data;
        ++count;
    };
    if (type == 1 || type == 28) {
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = type == 1 ? AF_INET : AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        int rc = getaddrinfo(q.name.c_str(), nullptr, &hints, &res);
        if (rc == 0) {
            for (addrinfo* a = res; a && count < 16; a = a->ai_next) {
                if (type == 1) record(1, std::string(reinterpret_cast<char*>(&reinterpret_cast<sockaddr_in*>(a->ai_addr)->sin_addr), 4));
                else record(28, std::string(reinterpret_cast<char*>(&reinterpret_cast<sockaddr_in6*>(a->ai_addr)->sin6_addr), 16));
            }
            freeaddrinfo(res);
        } else if (rc == EAI_NONAME
#ifdef EAI_NODATA
                   || rc == EAI_NODATA
#endif
        ) {
            // Avoid a redundant second blocking getaddrinfo(AF_UNSPEC) round-trip.
            // For AAAA misses (or NODATA), return NOERROR with 0 answers so Windows uses the A result cleanly.
#ifdef EAI_NODATA
            if (type == 1 && rc == EAI_NONAME) rcode = 3;
#else
            if (type == 1) rcode = 3;
#endif
        } else {
            rcode = 2;
        }
    } else if (type == 12) {
        unsigned b[4];
        char host[NI_MAXHOST];
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        if (std::sscanf(q.name.c_str(), "%u.%u.%u.%u.in-addr", &b[3], &b[2], &b[1], &b[0]) == 4) {
            sa.sin_addr.s_addr = htonl(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
            std::string d;
            if (ntohl(sa.sin_addr.s_addr) == kNameServer) put_name(d, "android");
            else if (getnameinfo(reinterpret_cast<sockaddr*>(&sa), sizeof sa, host, sizeof host, nullptr, 0, NI_NAMEREQD) == 0) put_name(d, host);
            if (d.empty()) rcode = 3;
            else record(12, d);
        } else {
            rcode = 3;
        }
    }
#if !defined(__ANDROID__)
    if (type == 1 || type == 28 || type == 12) {
        cache_store(q.lower_name, type, records, count, rcode);
    }
#endif
    PN_TRACE("[net] name %s type %u: %u answers, code %u", q.name.c_str(), type, count, rcode);
    send_dns_reply(q.sock, q.from, p, q.end, records, count, rcode);
}

void* worker_loop(void*) {
    DnsState& st = dns_state();
    for (;;) {
        Question q;
        {
            std::unique_lock lk(st.queue_mu);
            st.queue_cv.wait(lk, [&] { return !st.queue.empty(); });
            q = std::move(st.queue.front());
            st.queue.pop_front();
        }
        answer_question(q);
    }
    return nullptr;
}

void* serve(void* arg) {
    int sock = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < kDnsWorkers; ++i) {
        pthread_t t;
        (void)pthread_create(&t, &attr, worker_loop, nullptr);
    }
    pthread_attr_destroy(&attr);

    DnsState& st = dns_state();
    char buf[1500];
    for (;;) {
        sockaddr_in from{};
        socklen_t len = sizeof from;
        ssize_t n = recvfrom(sock, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &len);
        if (n < 17) continue;
        std::string pkt(buf, static_cast<size_t>(n));
        std::string name;
        u32 type = 0;
        size_t end = 0;
        if (!parse_question(pkt, name, type, end)) continue;
        std::string lower = to_lower_ascii(name);
#if !defined(__ANDROID__)
        // Fast-path on receiver thread (zero worker wakeup):
        // 1. Unsupported record types (e.g. type 65 HTTPS/SVCB, 64 SVCB, 16 TXT) -> empty NOERROR.
        if (type != 1 && type != 28 && type != 12) {
            PN_TRACE("[net] name %s type %u: 0 answers, code 0 (fast)", name.c_str(), type);
            send_dns_reply(sock, from, pkt, end, {}, 0, 0);
            continue;
        }
        // 2. When host has no IPv6 default route, return empty AAAA immediately (except localhost)
        //    so Chromium/Edge never waste RTTs on unreachable IPv6 Happy Eyeballs probes.
        if (type == 28 && !is_local_v6_name(lower) && !host_has_ipv6_route()) {
            PN_TRACE("[net] name %s type 28: 0 answers, code 0 (no-v6)", name.c_str());
            send_dns_reply(sock, from, pkt, end, {}, 0, 0);
            continue;
        }
        // 3. Hot TTL cache hit -> answer directly on receiver thread.
        CacheEntry hit;
        if (cache_lookup(lower, type, hit)) {
            PN_TRACE("[net] name %s type %u: %u answers, code %u (cache)", name.c_str(), type, hit.count, hit.rcode);
            send_dns_reply(sock, from, pkt, end, hit.records, hit.count, hit.rcode);
            continue;
        }
#endif
        {
            std::lock_guard lk(st.queue_mu);
            st.queue.push_back(Question{sock, from, std::move(pkt), std::move(name), std::move(lower), type, end});
        }
        st.queue_cv.notify_one();
    }
    return nullptr;
}

}  // namespace

u16 name_server_port() {
    static const u16 port = [] {
        int s = socket_cloexec(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof a;
        if (s < 0) return u16{53};
        if (::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            ::close(s);
            return u16{53};
        }
        if (getsockname(s, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
            ::close(s);
            return u16{53};
        }
        pthread_t t;
        if (pthread_create(&t, nullptr, serve, reinterpret_cast<void*>(static_cast<intptr_t>(s))) != 0) {
            ::close(s);
            return u16{53};
        }
        pthread_detach(t);
        return ntohs(a.sin_port);
    }();
    return port;
}

}  // namespace pn
