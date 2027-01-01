#include "fs.hpp"
#include "image.hpp"
#include "log.hpp"
#include "os_compat.hpp"

#include <dirent.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/inotify.h>
#include <sys/statfs.h>
#endif
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <shared_mutex>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace pn {

const std::string& host_name() {
    static const std::string name = [] {
        const char* given = getenv("POCKETNT_HOST");  // on a Mac the Linux below is only a part of it (macos/guest/init.c)
#if defined(__APPLE__)
        return std::string(given && *given ? given : "Mac").substr(0, 7);
#else
        return std::string(given && *given ? given : access("/system/build.prop", F_OK) == 0 ? "Android" : "Linux").substr(0, 7);
#endif
    }();
    return name;
}

static std::string g_root;
static std::vector<Volume> g_volumes = {{u'C', 3, "", u"Windows", false, true}, {u'Z', 9, "", u"Android", false, true}};

void fs_reset() {
    g_root.clear();
    g_volumes = {{u'C', 3, "", u"Windows", false, true}, {u'Z', 9, "", u"Android", false, true}};
}

void fs_init(const std::string& root) {
    g_root = root;
    while (g_root.size() > 1 && g_root.back() == '/') g_root.pop_back();
    g_volumes[0].host = g_root;
    g_volumes.back().label = widen(host_name());
    if (!read_case_table(g_root + "/Windows/System32/l_intl.nls")) PN_INFO("[fs] no l_intl.nls: only a to z are the same in any case");
    if (access("/", R_OK) != 0) g_volumes.back().listed = false;  // an app may not look there
}

std::u16string Volume::device() const { return u"\\Device\\HarddiskVolume" + std::u16string(1, static_cast<char16_t>(u'0' + number)); }
std::u16string Volume::name() const {
    return u"Volume{504e5400-0000-0000-0000-00000000000" + std::u16string(1, static_cast<char16_t>(u'0' + number)) + u"}";
}

const std::vector<Volume>& volumes() { return g_volumes; }

bool add_drive(const std::string& spec, bool optical) {
    if (spec.size() < 3 || spec[1] != '=' || spec[0] < 'D' || spec[0] > 'Y' || g_volumes.size() > 6) return false;
    Volume v{static_cast<char16_t>(spec[0]), static_cast<u32>(g_volumes.size() + 2), spec.substr(2), u"", true, true, optical};
    if (const size_t at = v.host.find('='); at != std::string::npos) {
        v.label = widen(v.host.substr(at + 1));
        v.host.resize(at);
    }
    while (v.host.size() > 1 && v.host.back() == '/') v.host.pop_back();
    for (Volume& o : g_volumes) {
        if (o.letter == v.letter) return false;
        if (o.letter == u'Z' && !optical) o.listed = false;
    }
    g_volumes.insert(g_volumes.end() - 1, v);  // Z: has everything, and comes last
    return true;
}

const Volume* volume_of(const std::string& host) {
    for (auto& v : g_volumes)
        if (host.compare(0, v.host.size(), v.host) == 0 && (host.size() == v.host.size() || host[v.host.size()] == '/') &&
            (v.letter == u'Z' || !v.host.empty()))
            return &v;
    return nullptr;
}

std::u16string device_path(const std::u16string& path) {
    const size_t at = path.compare(0, 4, u"\\??\\") == 0 ? 4 : 0;
    if (path.size() < at + 2 || path[at + 1] != u':') return path;
    for (auto& v : g_volumes)
        if ((path[at] & ~0x20) == v.letter) return v.device() + path.substr(at + 2);
    return path;
}

const std::string& fs_root() { return g_root; }

static bool ieq(std::u16string_view a, std::u16string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i] != b[i] && fold(a[i]) != fold(b[i])) return false;
    return true;
}

static bool starts_with_i(std::u16string_view s, std::u16string_view prefix) {
    return s.size() >= prefix.size() && ieq(s.substr(0, prefix.size()), prefix);
}

// A name as the cache has it for finding: the same whatever the case of its letters. Most names are ASCII, and need no detour.
static std::string fold_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (static_cast<unsigned char>(c) >= 0x80) return narrow(fold(widen(out)));
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
    }
    return out;
}

static bool has_invalid_name_char(std::u16string_view s) {
    return std::any_of(s.begin(), s.end(), [](char16_t c) {
        return c < 32 || std::u16string_view(u"\"*<>?|").find(c) != std::u16string_view::npos;
    });
}

static std::string join_path(const std::string& dir, const std::string& name) {
    if (dir.empty() || dir == "/") return "/" + name;
    std::string out;
    out.reserve(dir.size() + 1 + name.size());
    out.append(dir);
    out.push_back('/');
    out.append(name);
    return out;
}

// inotify hears nothing of remote changes behind FUSE or NFS.
static bool on_disk(const char* path) {
#if defined(__linux__)
    struct statfs fs;
    return statfs(path, &fs) == 0 && fs.f_type != 0x65735546 /*FUSE*/ && fs.f_type != 0x6969 /*NFS*/;
#else
    (void)path;
    return false;
#endif
}

#if defined(__APPLE__)
// Per-device cache of macOS volume case-sensitivity (APFS is case-insensitive by default).
// Value encodes: (dev << 2) | state, where state 1 = case-insensitive, 2 = case-sensitive.
constexpr size_t kCaseDevSlots = 16;
static std::atomic<u64> g_case_dev_cache[kCaseDevSlots]{};

static bool is_dev_case_insensitive(const char* path, dev_t dev) {
    const u64 key = static_cast<u64>(dev) << 2;
    for (size_t i = 0; i < kCaseDevSlots; ++i) {
        const u64 v = g_case_dev_cache[i].load(std::memory_order_relaxed);
        if (v == 0) break;
        if ((v & ~3ull) == key) return (v & 3ull) == 1ull;
    }
    const long cs = ::pathconf(path && *path ? path : "/", _PC_CASE_SENSITIVE);
    const u64 state = (cs == 0) ? 1ull : 2ull;
    const u64 entry = key | state;
    for (size_t i = 0; i < kCaseDevSlots; ++i) {
        u64 expected = 0;
        if (g_case_dev_cache[i].compare_exchange_strong(expected, entry, std::memory_order_relaxed)) break;
        if ((expected & ~3ull) == key) return (expected & 3ull) == 1ull;
    }
    return state == 1ull;
}
#endif

// The names in a directory, for as long as its modification time stands. Most lookups are for
// files that are not there, and System32 has thousands that are.
//
// An installer changes a directory with every file it adds or takes away. So a large one is watched, and only
// what changed is brought up to date.
struct Listing {
    timespec changed{};
    dev_t dev = 0;
    ino_t ino = 0;
    bool settled = false;  // read long enough after the last change to have it all
    bool twins = false;    // there are names that differ in case only
    bool pinned = false;   // prewarmed system directories kept across cache trims
    int watch = -1;
    std::unordered_map<std::string, std::string> names;  // ASCII-folded UTF-8 -> real name

    void add(const char* name) {
        auto [it, fresh] = names.emplace(fold_ascii(name), name);
        if (!fresh && it->second != name) twins = true;
    }
    bool read(const char* dir) {
        names.clear();
        twins = false;
        DIR* d = opendir(dir);
        if (!d) return false;
        while (dirent* e = readdir(d)) add(e->d_name);
        closedir(d);
        return true;
    }
    bool valid_for(const struct stat& sb) const {
        if (dev != sb.st_dev || ino != sb.st_ino) return false;
        if (watch >= 0) return true;
        const timespec mt = stat_mtime(sb);
        return settled && changed.tv_sec == mt.tv_sec && changed.tv_nsec == mt.tv_nsec;
    }
};
static std::shared_mutex g_listings_mu;
static std::unordered_map<std::string, Listing> g_listings;
static std::atomic<bool> g_has_listings{false};
static std::unordered_map<int, std::string> g_watched;  // the directory of each watch
static std::unordered_map<std::string, std::string> g_dir_alias;  // folded parent host path -> canonical host dir
static std::atomic<size_t> g_watched_count{0};
static int g_watcher = -1;
constexpr size_t kLarge = 64;  // names, from which on a local directory is watched
constexpr size_t kMaxWatched = 64;
constexpr size_t kMaxListings = 2048;
constexpr size_t kMaxDirAliases = 2048;

static void unwatch(Listing& l) {
    if (l.watch < 0) return;
#if defined(__linux__)
    inotify_rm_watch(g_watcher, l.watch);
#endif
    g_watched.erase(l.watch);
    g_watched_count.store(g_watched.size(), std::memory_order_relaxed);
    l.watch = -1;
    l.settled = false;
}

static void record_dir_alias_locked(const std::string& raw_dir, const std::string& canon_dir) {
    if (raw_dir.empty() || canon_dir.empty()) return;
    if (g_dir_alias.size() >= kMaxDirAliases) g_dir_alias.clear();
    g_dir_alias[fold_ascii(raw_dir)] = canon_dir;
}

static void evict_dir_locked(const std::string& dir) {
    if (auto it = g_listings.find(dir); it != g_listings.end()) {
        unwatch(it->second);
        g_listings.erase(it);
    }
    for (auto it = g_dir_alias.begin(); it != g_dir_alias.end();) {
        const std::string& v = it->second;
        if (v == dir || (v.size() > dir.size() && v.compare(0, dir.size(), dir) == 0 && v[dir.size()] == '/'))
            it = g_dir_alias.erase(it);
        else
            ++it;
    }
}

// Brings the listings of watched directories up to date. The host's kernel queues what happened as it happens.
// Caller must hold unique_lock on g_listings_mu.
static void hear_changes_locked() {
#if defined(__linux__)
    if (g_watched.empty()) return;
    alignas(inotify_event) char buf[16384];
    for (ssize_t n; (n = ::read(g_watcher, buf, sizeof buf)) > 0;) {
        for (char* p = buf; p < buf + n;) {
            auto* e = reinterpret_cast<inotify_event*>(p);
            p += sizeof *e + e->len;
            if (e->mask & IN_Q_OVERFLOW) {
                for (auto& [dir, l] : g_listings) unwatch(l);
                return;
            }
            auto w = g_watched.find(e->wd);
            if (w == g_watched.end()) continue;
            Listing& l = g_listings[w->second];
            if (e->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) {
                unwatch(l);
            } else if (e->mask & (IN_CREATE | IN_MOVED_TO)) {
                l.add(e->name);
            } else if (l.twins) {
                unwatch(l);
            } else {
                l.names.erase(fold_ascii(e->name));
            }
        }
    }
#endif
}

static void maybe_hear_changes() {
    if (g_watched_count.load(std::memory_order_relaxed) == 0) return;
    std::unique_lock lk(g_listings_mu);
    hear_changes_locked();
}

static bool is_settled_mtime(const timespec& mtim) {
    timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    const int64_t age_ns = (now.tv_sec - mtim.tv_sec) * 1000000000ll + (now.tv_nsec - mtim.tv_nsec);
    // Coarse 1-second timestamps need a 1s settle window; sub-second timestamps settle within ~15ms.
    return age_ns > (mtim.tv_nsec == 0 ? 1'000'000'000ll : 15'000'000ll);
}

// Ensures `dir` is loaded and valid for `sb`, then looks up `comp` case-insensitively.
// Crucially, opendir()/readdir() runs WITHOUT holding g_listings_mu so other threads never stall on I/O.
static bool find_entry(const std::string& dir, const struct stat& sb, const std::string& comp, std::string& out) {
    const char* path = dir.empty() ? "/" : dir.c_str();
    std::string want = fold_ascii(comp);
    maybe_hear_changes();
    // Fast shared-lock check if already cached and valid for sb.
    bool want_watch = false;
    {
        std::shared_lock lk(g_listings_mu);
        if (auto it = g_listings.find(dir); it != g_listings.end()) {
            if (it->second.valid_for(sb)) {
                auto nit = it->second.names.find(want);
                if (nit == it->second.names.end()) return false;
                out = nit->second;
                return true;
            }
            want_watch = it->second.watch < 0 && it->second.names.size() >= kLarge && g_watched.size() < kMaxWatched;
        }
    }
    // Cache miss or stale mtime: optionally attach inotify watch BEFORE reading so concurrent
    // mutations during readdir() are queued, then perform opendir/readdir completely unlocked.
    int new_watch = -1;
#if defined(__linux__)
    if (want_watch && on_disk(path)) {
        std::unique_lock lk(g_listings_mu);
        if (g_watcher < 0) g_watcher = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        if (g_watcher >= 0 && g_watched.size() < kMaxWatched) {
            new_watch = inotify_add_watch(g_watcher, path, IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR);
        }
    }
#else
    (void)want_watch;
    (void)g_watcher;
    (void)on_disk(path);
#endif
    Listing fresh;
    fresh.dev = sb.st_dev;
    fresh.ino = sb.st_ino;
    fresh.changed = stat_mtime(sb);
    fresh.settled = is_settled_mtime(fresh.changed);
    if (!fresh.read(path)) {
#if defined(__linux__)
        if (new_watch >= 0) {
            std::unique_lock lk(g_listings_mu);
            inotify_rm_watch(g_watcher, new_watch);
        }
#endif
        return false;
    }
    bool hit = false;
    if (auto nit = fresh.names.find(want); nit != fresh.names.end()) {
        out = nit->second;
        hit = true;
    }
    std::unique_lock lk(g_listings_mu);
    if (g_listings.size() >= kMaxListings) {
        for (auto it = g_listings.begin(); it != g_listings.end();) {
            if (it->second.pinned) {
                ++it;
            } else {
                unwatch(it->second);
                it = g_listings.erase(it);
            }
        }
    }
    Listing& l = g_listings[dir];
    g_has_listings.store(true, std::memory_order_release);
    if (l.watch >= 0 && (l.dev != sb.st_dev || l.ino != sb.st_ino)) unwatch(l);
    const bool keep_pinned = l.pinned;
    if (new_watch >= 0) {
        if (l.watch >= 0 && l.watch != new_watch) unwatch(l);
        l.watch = new_watch;
        std::string& whose = g_watched[l.watch];
        if (auto other = g_listings.find(whose); !whose.empty() && whose != dir && other != g_listings.end())
            other->second.watch = -1, other->second.settled = false;
        whose = dir;
        g_watched_count.store(g_watched.size(), std::memory_order_relaxed);
    }
    l.dev = fresh.dev;
    l.ino = fresh.ino;
    l.changed = fresh.changed;
    l.settled = fresh.settled;
    l.twins = fresh.twins;
    l.pinned = keep_pinned;
    l.names = std::move(fresh.names);
    record_dir_alias_locked(dir, dir);
    return hit;
}

void fs_prewarm_system_dirs() {
    if (g_root.empty()) return;
    const std::string dirs[] = {g_root, g_root + "/Windows", g_root + "/Windows/System32"};
    for (const std::string& dir : dirs) {
        struct stat sb{};
        if (stat(dir.c_str(), &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;
        Listing fresh;
        if (!fresh.read(dir.c_str())) continue;
        fresh.dev = sb.st_dev;
        fresh.ino = sb.st_ino;
        fresh.changed = stat_mtime(sb);
        fresh.settled = is_settled_mtime(fresh.changed);
        fresh.pinned = true;
        std::unique_lock lk(g_listings_mu);
        g_listings[dir] = std::move(fresh);
        g_has_listings.store(true, std::memory_order_release);
        record_dir_alias_locked(dir, dir);
    }
}

void fs_notify_create(const std::string& host_path) {
    if (!g_has_listings.load(std::memory_order_acquire)) return;
    const size_t slash = host_path.rfind('/');
    if (slash == std::string::npos || slash + 1 >= host_path.size()) return;
    const std::string dir = slash == 0 ? "" : host_path.substr(0, slash);
    const char* name = host_path.c_str() + slash + 1;
    std::unique_lock lk(g_listings_mu);
    if (auto it = g_listings.find(dir); it != g_listings.end() && it->second.watch < 0)
        it->second.add(name);
}

void fs_notify_remove(const std::string& host_path, bool is_dir) {
    if (!g_has_listings.load(std::memory_order_acquire)) return;
    const size_t slash = host_path.rfind('/');
    if (slash == std::string::npos || slash + 1 >= host_path.size()) return;
    const std::string dir = slash == 0 ? "" : host_path.substr(0, slash);
    const std::string_view name(host_path.data() + slash + 1, host_path.size() - slash - 1);
    std::unique_lock lk(g_listings_mu);
    if (auto it = g_listings.find(dir); it != g_listings.end() && it->second.watch < 0) {
        if (it->second.twins) it->second.settled = false;
        else it->second.names.erase(fold_ascii(name));
    }
    if (is_dir) evict_dir_locked(host_path);
}

bool fs_find_in_dir(const std::string& dir, const std::string& name, std::string& out_real) {
    const std::string key_dir = dir == "/" ? "" : dir;
    struct stat sb{};
#if defined(__APPLE__)
    if (lstat(join_path(key_dir, name).c_str(), &sb) == 0) {
        out_real = name;
        return true;
    }
    struct stat parent{};
    const char* pdir = key_dir.empty() ? "/" : key_dir.c_str();
    if (stat(pdir, &parent) != 0) return false;
    if (is_dev_case_insensitive(pdir, parent.st_dev)) return false;
    return find_entry(key_dir, parent, name, out_real);
#else
    std::string hint;
    bool cached = false, twins = false;
    maybe_hear_changes();
    {
        std::shared_lock lk(g_listings_mu);
        if (auto it = g_listings.find(key_dir); it != g_listings.end()) {
            cached = true;
            twins = it->second.twins;
            if (auto nit = it->second.names.find(fold_ascii(name)); nit != it->second.names.end()) hint = nit->second;
        }
    }
    if (!hint.empty()) {
        const std::string& cand = (twins && hint != name) ? name : hint;
        if (lstat(join_path(key_dir, cand).c_str(), &sb) == 0) {
            out_real = cand;
            return true;
        }
    }
    if (!cached) {
        if (lstat(join_path(key_dir, name).c_str(), &sb) == 0) {
            out_real = name;
            return true;
        }
    }
    struct stat parent{};
    if (stat(key_dir.empty() ? "/" : key_dir.c_str(), &parent) != 0) return false;
    return find_entry(key_dir, parent, name, out_real);
#endif
}

int fs_dir_has_entry_cached(const std::string& dir, const struct stat& sb, const char* name) {
    const std::string key_dir = dir == "/" ? "" : dir;
    maybe_hear_changes();
    std::shared_lock lk(g_listings_mu);
    auto it = g_listings.find(key_dir);
    if (it == g_listings.end() || !it->second.valid_for(sb)) return -1;
    return it->second.names.count(fold_ascii(name)) ? 1 : 0;
}

bool entry_named(const std::string& dir, const std::string& name, std::vector<std::string>& found) {
    const std::string key_dir = dir == "/" ? "" : dir;
    struct stat sb;
    if (stat(key_dir.empty() ? "/" : key_dir.c_str(), &sb) != 0) return false;
    std::string real;
    const bool there = find_entry(key_dir, sb, name, real);
    {
        std::shared_lock lk(g_listings_mu);
        const auto l = g_listings.find(key_dir);
        if (l == g_listings.end() || l->second.twins || l->second.names.empty()) return false;
    }
    if (there) found.push_back(real);
    return true;
}

static bool device_name(const std::u16string& name, std::u16string& dev) {
    static const char16_t* devs[] = {u"NUL", u"CON", u"CONIN$", u"CONOUT$", u"CONERR$", u"Nsi", u"MountPointManager", u"PntSound", u"PntAndroid", u"FltMgr", u"WFPDev", u"NXTIPSECDevice", u"IPSECDOSPDevice", u"MPSDevice", u"WfpAle"};
    for (auto* d : devs) {
        if (ieq(name, d)) {
            dev = d;
            return true;
        }
    }
    return false;
}

#if defined(__APPLE__)
// Per-drive cache of volume case-insensitivity (0=unknown, 1=CI, 2=CS).
static std::atomic<u8> g_vol_ci_cache[26]{};

static bool is_volume_case_insensitive(const Volume& vol) {
    if (vol.letter < u'A' || vol.letter > u'Z') return false;
    const size_t idx = static_cast<size_t>(vol.letter - u'A');
    const u8 cached = g_vol_ci_cache[idx].load(std::memory_order_relaxed);
    if (cached != 0) return cached == 1;
    struct stat sb{};
    const char* vdir = vol.host.empty() ? "/" : vol.host.c_str();
    const bool ci = (stat(vdir, &sb) == 0) && is_dev_case_insensitive(vdir, sb.st_dev);
    g_vol_ci_cache[idx].store(ci ? 1 : 2, std::memory_order_relaxed);
    return ci;
}

bool fs_fast_ascii_host_path(const std::u16string& nt_in, std::string& out_host, bool* out_ci_non_root) {
    size_t pos = std::u16string::npos;
    if (nt_in.size() >= 8 && nt_in[0] == u'\\' && nt_in[1] == u'?' && nt_in[2] == u'?' &&
        nt_in[3] == u'\\' && nt_in[5] == u':' && (nt_in[6] == u'\\' || nt_in[6] == u'/')) {
        pos = 4;
    } else if (nt_in.size() >= 4 && nt_in[1] == u':' && (nt_in[2] == u'\\' || nt_in[2] == u'/')) {
        pos = 0;
    } else {
        return false;
    }
    char16_t drv = nt_in[pos];
    if (drv >= u'a' && drv <= u'z') drv -= 32;
    if (drv < u'A' || drv > u'Z') return false;
    const Volume* vol = nullptr;
    for (auto& v : g_volumes) {
        if (v.letter == drv) {
            vol = &v;
            break;
        }
    }
    if (!vol) return false;
    // Skip C:\...\*.dll so System32/SysWOW64 DLL redirects always run.
    if (drv == u'C' && nt_in.size() >= 4 &&
        nt_in[nt_in.size() - 4] == u'.' &&
        (nt_in[nt_in.size() - 3] | 0x20) == u'd' &&
        (nt_in[nt_in.size() - 2] | 0x20) == u'l' &&
        (nt_in[nt_in.size() - 1] | 0x20) == u'l') {
        return false;
    }
    const size_t rel_start = pos + 2;
    out_host.clear();
    out_host.reserve(vol->host.size() + (nt_in.size() - rel_start) + 1);
    if (vol->host != "/") out_host.append(vol->host);
    size_t k = rel_start;
    bool has_component = false;
    while (k < nt_in.size()) {
        while (k < nt_in.size() && (nt_in[k] == u'\\' || nt_in[k] == u'/')) ++k;
        if (k >= nt_in.size()) break;
        const size_t seg_start = k;
        while (k < nt_in.size() && nt_in[k] != u'\\' && nt_in[k] != u'/') {
            if (nt_in[k] >= 0x80) return false;
            ++k;
        }
        const size_t seg_len = k - seg_start;
        if ((seg_len == 1 && nt_in[seg_start] == u'.') ||
            (seg_len == 2 && nt_in[seg_start] == u'.' && nt_in[seg_start + 1] == u'.')) {
            return false;
        }
        out_host.push_back('/');
        for (size_t m = seg_start; m < k; ++m) out_host.push_back(static_cast<char>(nt_in[m]));
        has_component = true;
    }
    if (!has_component) return false;
    if (out_ci_non_root) *out_ci_non_root = (vol->letter != u'Z') && is_volume_case_insensitive(*vol);
    return true;
}
#endif

NTSTATUS resolve_nt_path(const std::u16string& nt_in, ResolvedPath& out, struct stat* info) {
    out = {};
#if defined(__APPLE__)
    // Zero-vector ASCII fast-path on macOS APFS for normal "\??\X:\..." or "X:\..." paths
    // (eliminates ~12 std::u16string/std::vector/narrow heap allocations per stat/open).
    {
        size_t pos = 0;
        if (nt_in.size() >= 7 && nt_in[0] == u'\\' && nt_in[1] == u'?' && nt_in[2] == u'?' &&
            nt_in[3] == u'\\' && nt_in[5] == u':' && (nt_in[6] == u'\\' || nt_in[6] == u'/')) {
            pos = 4;
        } else if (nt_in.size() >= 3 && nt_in[1] == u':' && (nt_in[2] == u'\\' || nt_in[2] == u'/')) {
            pos = 0;
        } else {
            pos = std::u16string::npos;
        }
        if (pos != std::u16string::npos) {
            char16_t drv = nt_in[pos];
            if (drv >= u'a' && drv <= u'z') drv -= 32;
            const Volume* vol = nullptr;
            if (drv >= u'A' && drv <= u'Z') {
                for (auto& v : g_volumes)
                    if (v.letter == drv) { vol = &v; break; }
            }
            // Fall through for C:\...\*.dll so System32/SysWOW64 DLL redirects always run.
            const bool maybe_c_dll = (drv == u'C' && nt_in.size() >= 4 &&
                                      nt_in[nt_in.size() - 4] == u'.' &&
                                      (nt_in[nt_in.size() - 3] | 0x20) == u'd' &&
                                      (nt_in[nt_in.size() - 2] | 0x20) == u'l' &&
                                      (nt_in[nt_in.size() - 1] | 0x20) == u'l');
            if (vol && !maybe_c_dll) {
                bool fast_ok = true;
                size_t rel_start = pos + 2;
                std::string host;
                host.reserve(vol->host.size() + (nt_in.size() - rel_start) + 1);
                if (vol->host != "/") host.append(vol->host);
                size_t k = rel_start;
                while (k < nt_in.size()) {
                    while (k < nt_in.size() && (nt_in[k] == u'\\' || nt_in[k] == u'/')) ++k;
                    if (k >= nt_in.size()) break;
                    size_t seg_start = k;
                    while (k < nt_in.size() && nt_in[k] != u'\\' && nt_in[k] != u'/') {
                        if (nt_in[k] >= 0x80 || nt_in[k] < 32 ||
                            std::u16string_view(u"\"*<>?|").find(nt_in[k]) != std::u16string_view::npos) {
                            fast_ok = false;
                            break;
                        }
                        ++k;
                    }
                    if (!fast_ok) break;
                    size_t seg_len = k - seg_start;
                    if ((seg_len == 1 && nt_in[seg_start] == u'.') ||
                        (seg_len == 2 && nt_in[seg_start] == u'.' && nt_in[seg_start + 1] == u'.')) {
                        fast_ok = false;
                        break;
                    }
                    host.push_back('/');
                    for (size_t m = seg_start; m < k; ++m) host.push_back(static_cast<char>(nt_in[m]));
                }
                if (fast_ok) {
                    if (host.empty()) host = "/";
                    struct stat local{};
                    struct stat& sb = info ? *info : local;
                    if (lstat(host.c_str(), &sb) == 0) {
                        out.parent_exists = true;
                        if (S_ISLNK(sb.st_mode)) {
                            Link link;
                            out.link = read_link(host, link);
                            out.exists = stat(host.c_str(), &sb) == 0;
                        } else {
                            out.exists = true;
                        }
                        out.host = std::move(host);
                        return st::SUCCESS;
                    }
                    // Miss fast-path on case-insensitive APFS: 1 parent stat instead of full fallback
                    const size_t sl = host.rfind('/');
                    if (sl != std::string::npos) {
                        std::string pdir = (sl == 0) ? "/" : host.substr(0, sl);
                        struct stat parent{};
                        if (stat(pdir.c_str(), &parent) == 0 && S_ISDIR(parent.st_mode)) {
                            if (is_dev_case_insensitive(pdir.c_str(), parent.st_dev)) {
                                out.host = std::move(host);
                                out.parent_exists = true;
                                return st::SUCCESS;
                            }
                        } else {
                            struct stat vol_sb{};
                            const char* vdir = vol->host.empty() ? "/" : vol->host.c_str();
                            if (stat(vdir, &vol_sb) == 0 && is_dev_case_insensitive(vdir, vol_sb.st_dev)) {
                                out.host = std::move(host);
                                out.parent_exists = false;
                                return st::OBJECT_PATH_NOT_FOUND;
                            }
                        }
                    }
                }
            }
        }
    }
#endif
    std::u16string p = nt_in;
    for (auto& c : p)
        if (c == u'/') c = u'\\';

    std::u16string drive_rel;  // path after "X:"
    char16_t drive = 0;
    auto take_drive = [&](size_t prefix) -> bool {
        if (p.size() < prefix + 2 || p[prefix + 1] != u':') return false;
        drive = p[prefix];
        if (drive >= u'a' && drive <= u'z') drive -= 32;
        drive_rel = p.substr(prefix + 2);
        return true;
    };

    if (starts_with_i(p, u"\\??\\") || starts_with_i(p, u"\\DosDevices\\") || starts_with_i(p, u"\\GLOBAL??\\")) {
        size_t pre = p.find(u'\\', 1) + 1;
        std::u16string rest = p.substr(pre);
        std::u16string dev;
        if (device_name(rest, dev)) {
            out.device = dev;
            return st::SUCCESS;
        }
        if (starts_with_i(rest, u"PIPE\\")) {  // \\.\pipe\name
            out.device = u"NamedPipe\\" + rest.substr(5);
            return st::SUCCESS;
        }
        if (ieq(rest, u"PhysicalDrive0")) {
            p = u"\\??\\C:";
            out.disk = true;
        }
        if (starts_with_i(rest, u"USB#VID_") || starts_with_i(rest, u"HID#VID_")) {  // game controllers (nt/pad.cpp)
            out.device = rest;
            return st::SUCCESS;
        }
        // The names the mount manager gives volumes (nt/mount.cpp).
        if (starts_with_i(rest, u"Volume{"))
            for (auto& v : g_volumes)
                if (const std::u16string name = v.name(); starts_with_i(rest, name)) p = p.substr(0, pre) + v.drive() + rest.substr(name.size());
        if (!take_drive(pre)) {
            if (starts_with_i(rest, u"UNC\\")) return st::OBJECT_PATH_NOT_FOUND;
            return st::OBJECT_NAME_NOT_FOUND;
        }
    } else if (starts_with_i(p, u"\\SystemRoot")) {
        drive = u'C';
        drive_rel = u"\\Windows" + p.substr(11);
    } else if (starts_with_i(p, u"\\OSDataRoot")) {  // the drive with what Windows itself keeps
        drive = u'C';
        drive_rel = p.size() == 11 ? u"\\" : p.substr(11);
    } else if (starts_with_i(p, u"\\Device\\HarddiskVolume")) {
        size_t s = p.find(u'\\', 8);
        drive = u'C';
        for (auto& v : g_volumes)
            if (ieq(p.substr(0, s), v.device())) drive = v.letter;
        drive_rel = s == std::u16string::npos ? u"\\" : p.substr(s);
    } else if (starts_with_i(p, u"\\Device\\Harddisk0\\DR0")) {
        drive = u'C';
        drive_rel.clear();
        out.disk = true;
    } else if (starts_with_i(p, u"\\Device\\")) {
        out.device = p.substr(8);
        return st::SUCCESS;
    } else if (p.size() >= 2 && p[1] == u':') {
        take_drive(0);
    } else {
        return st::OBJECT_PATH_SYNTAX_BAD;
    }

    const Volume* volume = nullptr;
    for (auto& v : g_volumes)
        if (v.letter == drive) volume = &v;
    if (!volume) return st::OBJECT_PATH_NOT_FOUND;

    // Split into components.
    std::vector<std::u16string> comps;
    size_t i = 0;
    while (i < drive_rel.size()) {
        while (i < drive_rel.size() && drive_rel[i] == u'\\') ++i;
        size_t j = drive_rel.find(u'\\', i);
        if (j == std::u16string::npos) j = drive_rel.size();
        if (j > i) {
            std::u16string c = drive_rel.substr(i, j - i);
            if (c == u"..") {
                if (!comps.empty()) comps.pop_back();
            } else if (c != u".") {
                comps.push_back(c);
            }
        }
        i = j;
    }

    // Windows' sxs.dll installs assemblies with a service that is not here: who loads it gets ours (driver/sxs), which
    // passes the rest on to it, by the name pntsxs1.dll. So with winmmbase.dll (driver/audio), by the name pntwinmm1.dll,
    // and wincredui.dll by pntwincredui1.dll.
    const bool system = drive == u'C' && comps.size() == 3 && (ieq(comps[1], u"System32") || ieq(comps[1], u"SysWOW64"));
    const bool own_sxs = system && ieq(comps[2], u"pntsxs1.dll"), own_winmm = system && ieq(comps[2], u"pntwinmm1.dll");
    if (own_sxs) comps[2] = u"sxs.dll";
    if (own_winmm) comps[2] = u"winmmbase.dll";
    const bool sxs = system && !own_sxs && ieq(comps[2], u"sxs.dll");
    const bool audio = system && !own_winmm && (ieq(comps[2], u"MMDevAPI.dll") || ieq(comps[2], u"winmmbase.dll"));
    const bool wincredui_own = system && ieq(comps[2], u"pntwincredui1.dll");
    if (wincredui_own) comps[2] = u"wincredui.dll";
    const bool wincredui = system && !wincredui_own && ieq(comps[2], u"wincredui.dll");

    // Fast path using cached canonical parent directory + optimistic spelling hint.
    std::string cur = volume->host == "/" && !comps.empty() ? "" : volume->host;
    for (const auto& comp : comps) {
        cur += '/';
        cur += narrow(comp);
    }
    if (cur.empty()) cur = "/";
    struct stat local;
    struct stat& sb = info ? *info : local;
    out.parent_exists = true;
    bool found = false;
    if (comps.empty()) {
        found = lstat(cur.c_str(), &sb) == 0;
    } else {
#if defined(__APPLE__)
        // Fast path on macOS case-insensitive APFS: 1 lstat for hits (zero raw_dir/leaf allocs!),
        // 2 stats for ENOENT misses, avoiding g_listings locks and opendir()/readdir() scans.
        if (lstat(cur.c_str(), &sb) == 0) {
            found = true;
        }
#endif
        const size_t slash = found ? std::string::npos : cur.rfind('/');
        const std::string raw_dir = found ? std::string{} : cur.substr(0, slash);
        const std::string leaf = found ? std::string{} : cur.substr(slash + 1);
#if defined(__APPLE__)
        if (!found) {
            struct stat parent{};
            const char* pdir = raw_dir.empty() ? "/" : raw_dir.c_str();
            if (stat(pdir, &parent) == 0 && S_ISDIR(parent.st_mode)) {
                if (is_dev_case_insensitive(pdir, parent.st_dev)) {
                    if (has_invalid_name_char(comps.back())) return st::OBJECT_NAME_INVALID;
                    out.host = std::move(cur);
                    out.parent_exists = true;
                    return st::SUCCESS;
                }
            } else {
                struct stat vol_sb{};
                const char* vdir = volume->host.empty() ? "/" : volume->host.c_str();
                if (stat(vdir, &vol_sb) == 0 && is_dev_case_insensitive(vdir, vol_sb.st_dev)) {
                    bool any_invalid = false;
                    for (const auto& comp : comps) {
                        if (has_invalid_name_char(comp)) {
                            any_invalid = true;
                            break;
                        }
                    }
                    if (!any_invalid) {
                        out.host = std::move(cur);
                        out.parent_exists = false;
                        return st::OBJECT_PATH_NOT_FOUND;
                    }
                }
            }
        }
#endif
        std::string canon_dir = raw_dir;
        std::string hint;
        bool dir_cached = false, dir_twins = false, used_alias = false;
        if (!found) {
            maybe_hear_changes();
            {
                std::shared_lock lk(g_listings_mu);
                auto lit = g_listings.find(raw_dir);
                if (lit == g_listings.end()) {
                    if (auto ait = g_dir_alias.find(fold_ascii(raw_dir)); ait != g_dir_alias.end()) {
                        canon_dir = ait->second;
                        used_alias = true;
                        lit = g_listings.find(canon_dir);
                    }
                }
                if (lit != g_listings.end()) {
                    dir_cached = true;
                    dir_twins = lit->second.twins;
                    if (auto nit = lit->second.names.find(fold_ascii(leaf)); nit != lit->second.names.end())
                        hint = nit->second;
                }
            }
            if (!hint.empty()) {
                const std::string& cand = (dir_twins && hint != leaf) ? leaf : hint;
                std::string probe = join_path(canon_dir, cand);
                if (lstat(probe.c_str(), &sb) == 0) {
                    cur = std::move(probe);
                    found = true;
                }
            } else if (!dir_cached) {
                // Directory not in cache yet: let the host resolve the whole path in one lstat.
                std::string probe = used_alias ? join_path(canon_dir, leaf) : cur;
                if (lstat(probe.c_str(), &sb) == 0) {
                    cur = std::move(probe);
                    found = true;
                }
            }
        }
        if (!found) {
            // Either the leaf is absent / different case, or a cached parent directory went stale.
            std::string dir = canon_dir;
            struct stat parent;
            bool have_parent = stat(dir.empty() ? "/" : dir.c_str(), &parent) == 0 && S_ISDIR(parent.st_mode);
            if (!have_parent && (used_alias || dir_cached)) {
                std::unique_lock lk(g_listings_mu);
                evict_dir_locked(canon_dir);
                if (used_alias) g_dir_alias.erase(fold_ascii(raw_dir));
            }
            if (!have_parent) {
                cur = volume->host;
            } else {
                cur = join_path(dir, leaf);
            }
            for (size_t k = have_parent ? comps.size() - 1 : 0; k < comps.size(); ++k) {
                std::string name = k + 1 == comps.size() ? leaf : narrow(comps[k]);
                if (!have_parent) {
                    dir = cur == "/" ? "" : cur;
                    cur = join_path(dir, name);
                    found = lstat(cur.c_str(), &sb) == 0;
                    if (found) {
                        if (k + 2 == comps.size() && S_ISDIR(sb.st_mode)) {
                            std::unique_lock lk(g_listings_mu);
                            record_dir_alias_locked(raw_dir, cur);
                        }
                        continue;
                    }
                    have_parent = stat(dir.empty() ? "/" : dir.c_str(), &parent) == 0 && S_ISDIR(parent.st_mode);
                }
                std::string real;
                if (!have_parent || !find_entry(dir, parent, name, real)) {
                    out.host = std::move(cur);
                    out.parent_exists = k + 1 == comps.size();
                    // Not "not found": of a name with * cmd's copy looks for the files only after this answer.
                    if (has_invalid_name_char(comps[k])) {
                        out.host.clear();
                        return st::OBJECT_NAME_INVALID;
                    }
                    return out.parent_exists ? st::SUCCESS : st::OBJECT_PATH_NOT_FOUND;
                }
                cur = join_path(dir, real);
                have_parent = false;
                if (k + 2 == comps.size()) {
                    std::unique_lock lk(g_listings_mu);
                    record_dir_alias_locked(raw_dir, cur);
                }
                if (k + 1 == comps.size()) found = lstat(cur.c_str(), &sb) == 0;
            }
        }
    }
    Link link;
    out.link = found && S_ISLNK(sb.st_mode) && read_link(cur, link);
    out.exists = (found && !S_ISLNK(sb.st_mode)) || stat(cur.c_str(), &sb) == 0;
    auto redirect = [&](const std::string& ours) {
        struct stat replacement;
        if (stat(ours.c_str(), &replacement) == 0) {
            cur = ours;
            sb = replacement;
            out.exists = true;
        }
    };
    // Windows' own library for audio devices needs its audio service, and that a sound card's driver:
    // who loads it gets ours (driver/audio).
    // An x64 program gets the x64 ones of our libraries.
    if (audio && ieq(comps[1], u"SysWOW64")) redirect(cur.substr(0, cur.rfind('/') + 1) + "pntaudio.dll");
    if (drive == u'C' && comps.size() == 3 && ieq(comps[1], u"System32")) {
        if (audio) redirect(cur.substr(0, cur.rfind('/') + 1) + (ec_view() ? "pntaudio64.dll" : "pntaudio.dll"));
        else if (ec_view() && starts_with_i(comps[2], u"pnt") && comps[2].size() > 4 && ieq(comps[2].substr(comps[2].size() - 4), u".dll"))
            redirect(cur.substr(0, cur.rfind('.')) + "64.dll");  // if there is one
    }
    if (sxs) redirect(cur.substr(0, cur.rfind('/') + 1) + (ec_view() && ieq(comps[1], u"System32") ? "pntsxs64.dll" : "pntsxs.dll"));
    if (wincredui) redirect(cur.substr(0, cur.rfind('/') + 1) + (ec_view() && ieq(comps[1], u"System32") ? "pntwincredui64.dll" : "pntwincredui.dll"));
    // The Windows Update Agent ends the program that asks it if its other files are missing, as in a root made before 0.2.6:
    // there, there is no such agent, which programs take for an answer.
    struct stat agent;
    if (drive == u'C' && comps.size() == 3 && ieq(comps[2], u"wuapi.dll") && (ieq(comps[1], u"System32") || ieq(comps[1], u"SysWOW64")) &&
        stat((volume->host + "/Windows/UUS/uusp.json").c_str(), &agent) != 0)
        out.exists = false;
    out.host = std::move(cur);
    return st::SUCCESS;
}

void make_folders(const std::u16string& nt) {
    ResolvedPath at;
    do resolve_nt_path(nt, at);  // to the first one that is missing
    while (!at.exists && mkdir(at.host.c_str(), 0755) == 0);
}

bool read_link(const std::string& host, Link& out) {
    char text[4096];
    const ssize_t n = readlink(host.c_str(), text, sizeof text);
    if (n < 3 || n == sizeof text) return false;
    std::string s(text, static_cast<size_t>(n));
    out = {};
    if (s.compare(0, 3, "///") == 0) out.tag = kSymbolicLink, s.erase(0, 2);
    else if (s.compare(0, 2, "//") == 0) out.tag = kJunction, s.erase(0, 1);
    else if (s.compare(0, 2, "./") == 0) out.tag = kSymbolicLink, out.relative = true, s.erase(0, 2);
    else return false;
    out.directory = out.tag == kJunction || s.back() == '/';
    if (s.size() > 1 && s.back() == '/') s.pop_back();
    out.target = std::move(s);
    return true;
}

bool make_link(const std::string& host, const Link& link) {
    std::string text = link.relative ? "./" : link.tag == kJunction ? "/" : "//";
    text += link.target;
    if (link.directory && link.tag == kSymbolicLink) text += '/';
    // First beside it: not every file system has links, and then what is there stays.
    const std::string beside = host + ".pnt-link";
    ::unlink(beside.c_str());
    if (symlink(text.c_str(), beside.c_str()) != 0) return false;
    struct stat sb;
    if (lstat(host.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode) && rmdir(host.c_str()) != 0) {
        const int e = errno;
        ::unlink(beside.c_str());
        errno = e;
        return false;
    }
    return rename(beside.c_str(), host.c_str()) == 0;
}

std::string follow_links(std::string host) {
    const Volume* v = volume_of(host);
    size_t at = v ? v->host.size() + 1 : std::string::npos;
    for (int links = 0; at < host.size();) {
        const size_t end = std::min(host.find('/', at), host.size());
        Link link;
        if (!read_link(host.substr(0, end), link)) {
            at = end + 1;
            continue;
        }
        if (++links > 40) break;
        std::string to = link.target;
        if (link.relative) {
            to = host.substr(0, at - 1);
            for (size_t i = 0; i < link.target.size();) {
                const size_t j = std::min(link.target.find('/', i), link.target.size());
                const std::string part = link.target.substr(i, j - i);
                if (part == "..") to.resize(std::min(to.rfind('/'), to.size()));
                else if (!part.empty() && part != ".") to += "/" + part;
                i = j + 1;
            }
        }
        host = to + host.substr(end);
        v = volume_of(host);
        if (!v) break;
        at = v->host.size() + 1;
    }
    return host;
}

std::u16string host_to_dos(const std::string& host) {
    const Volume* v = volume_of(host);
    if (!v) return {};
    std::string rel = host.substr(v->host.size());
    std::u16string out = v->drive();
    std::u16string w = widen(rel);
    for (auto& c : w)
        if (c == u'/') c = u'\\';
    out += w.empty() ? u"\\" : w;
    return out;
}

}  // namespace pn
