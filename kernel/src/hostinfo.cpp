#include "hostinfo.hpp"
#include "ke.hpp"
#include "os_compat.hpp"

#include <dirent.h>
#include <fcntl.h>
#if defined(__APPLE__)
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/mach_time.h>
#include <sys/sysctl.h>
#endif
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

#include "boot.hpp"
#include "hardware.hpp"

namespace pn {

namespace {

std::string slurp(const char* path) {
    std::string out;
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof buf)) > 0) out.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return out;
}

template <typename... A>
std::string slurpf(const char* format, A... a) {
    char path[160];
    std::snprintf(path, sizeof path, format, a...);
    return slurp(path);
}

// Reads a small /proc file into a caller-supplied stack buffer without heap allocation.
ssize_t slurp_buf(const char* path, char* buf, size_t cap) {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while (static_cast<size_t>(total) + 1 < cap) {
        ssize_t n = ::read(fd, buf + total, cap - 1 - static_cast<size_t>(total));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += n;
        // Linux /proc files smaller than the buffer arrive in a single read(); avoid an extra EOF read().
        if (static_cast<size_t>(total) + 1 < cap) break;
    }
    ::close(fd);
    buf[total] = '\0';
    return total;
}

u64 ticks(u64 n) {
    static const u64 hz = static_cast<u64>(sysconf(_SC_CLK_TCK));
    return n * (10'000'000 / hz);
}

// The numbers of a stat line from the state on, which is field 3.
bool stat_fields(const char* s, size_t len, char& state, u64 (&f)[53]) {
    if (!len) return false;
    const char* p = static_cast<const char*>(memrchr_compat(s, ')', len));
    if (!p || static_cast<size_t>(p - s) + 2 >= len) return false;
    state = p[2];
    const char* at = p + 3;
    for (int i = 4; i < 53; ++i) {
        char* end;
        f[i] = strtoull(at, &end, 10);
        if (end == at) break;
        at = end;
    }
    return true;
}

#if !defined(__APPLE__)
// The time of a process or a thread by its own clock, which has no steps. Linux tells a process' to all, a thread's to its process only.
u64 cpu_time(int id, bool thread, u64 otherwise) {
    timespec t;
    if (clock_gettime(static_cast<clockid_t>(~static_cast<u32>(id) << 3 | (thread ? 6 : 2)), &t) != 0) return otherwise;
    return static_cast<u64>(t.tv_sec) * 10'000'000 + static_cast<u64>(t.tv_nsec) / 100;
}
#endif

u64 number_after(const char* s, const char* name) {
    const char* p = std::strstr(s, name);
    return p ? strtoull(p + std::strlen(name), nullptr, 10) : 0;
}

u64 created_at(u64 start_ticks) {
    return ke::boot_time() + ticks(start_ticks);
}

}  // namespace

// Where Android does not say how busy the processors are: what this app's processes used, which are all that it sees.
// Counted on, so that it does not go back when one ends.
static CpuTimes used_here() {
    static std::mutex mu;
    static std::map<int, std::pair<u64, u64>> before;  // user and kernel time by process
    static CpuTimes sum;
    std::lock_guard lk(mu);
    std::map<int, std::pair<u64, u64>> now;
    if (DIR* d = opendir("/proc")) {
        while (dirent* e = readdir(d)) {
            HostProcess h;
            const int pid = atoi(e->d_name);
            if (!pid || !host_process(pid, h, false, HP_STAT)) continue;
            auto was = before.find(pid);
            const bool same = was != before.end() && h.user >= was->second.first && h.kernel >= was->second.second;
            sum.user += h.user - (same ? was->second.first : 0);
            sum.kernel += h.kernel - (same ? was->second.second : 0);
            now[pid] = {h.user, h.kernel};
        }
        closedir(d);
    }
    before = std::move(now);
    return sum;
}

// How long a processor was idle, out of the time that Windows knows. Linux' own count can hold more than that: on some phones what
// they slept is in it, too. So only its steps count, each no longer than the time that went by.
static u64 idle_within(u32 cpu, u64 idle, u64 up) {
    struct Seen { u64 idle, up, sum; };
    static std::mutex mu;
    static std::map<u32, Seen> seen;
    std::lock_guard lk(mu);
    auto [at, first] = seen.try_emplace(cpu, Seen{idle, up, std::min(idle, up)});
    Seen& s = at->second;
    if (first) return s.sum;
    if (up > s.up) {
        s.sum += std::min(idle > s.idle ? idle - s.idle : 0, up - s.up);
        s.idle = idle;
        s.up = up;
    }
    return s.sum;
}

namespace {

struct FreqPolicy {
    u64 mask = 0;
    std::string dir;
};

u64 parse_cpu_mask(const std::string& text) {
    u64 mask = 0;
    for (size_t at = 0; at < text.size();) {
        char* end = nullptr;
        unsigned long a = std::strtoul(text.c_str() + at, &end, 10);
        if (end == text.c_str() + at) break;
        unsigned long b = a;
        if (*end == '-') b = std::strtoul(end + 1, &end, 10);
        if (a <= 63) {
            b = std::min<unsigned long>(b, 63);
            for (unsigned long i = a; i <= b; ++i) mask |= 1ull << i;
        }
        while (*end == ',' || *end == ' ') ++end;
        at = static_cast<size_t>(end - text.c_str());
    }
    return mask;
}

const std::vector<FreqPolicy>& freq_policies() {
    static const std::vector<FreqPolicy> all = [] {
        std::vector<FreqPolicy> out;
        if (DIR* d = opendir("/sys/devices/system/cpu/cpufreq")) {
            while (dirent* e = readdir(d)) {
                if (std::strncmp(e->d_name, "policy", 6) != 0) continue;
                FreqPolicy p;
                p.dir = std::string("/sys/devices/system/cpu/cpufreq/") + e->d_name + "/";
                for (const char* f : {"related_cpus", "affected_cpus", "cpus"}) {
                    p.mask = parse_cpu_mask(slurp((p.dir + f).c_str()));
                    if (p.mask) break;
                }
                if (p.mask) out.push_back(std::move(p));
            }
            closedir(d);
        }
        return out;
    }();
    return all;
}

std::string cpu_freq_attr(u32 cpu, const char* name) {
    std::string path = "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/cpufreq/" + name;
    std::string v = slurp(path.c_str());
    if (!v.empty()) return v;
    for (const FreqPolicy& p : freq_policies())
        if (cpu < 64 && (p.mask >> cpu & 1)) {
            v = slurp((p.dir + name).c_str());
            if (!v.empty()) return v;
        }
    return {};
}

u32 khz_to_mhz(const std::string& s) {
    return static_cast<u32>(std::strtoul(s.c_str(), nullptr, 10) / 1000);
}

// Android's cpufreq files are cumulative time per clock. Their deltas give the average
// clock of the last interval, which is what a frequency display wants.
u32 current_from_time_in_state(u32 cpu) {
    std::string text = cpu_freq_attr(cpu, "stats/time_in_state");
    if (text.empty()) return 0;
    struct Sample {
        std::vector<std::pair<u32, u64>> states;
    };
    static std::mutex mu;
    static std::map<u32, Sample> last;
    std::vector<std::pair<u32, u64>> states;
    for (size_t at = 0; at < text.size();) {
        size_t end = text.find('\n', at);
        if (end == std::string::npos) end = text.size();
        unsigned long long khz = 0, time = 0;
        if (std::sscanf(text.c_str() + at, "%llu %llu", &khz, &time) == 2 && khz)
            states.emplace_back(static_cast<u32>(khz / 1000), time);
        at = end + 1;
    }
    if (states.empty()) return 0;
    std::lock_guard lk(mu);
    Sample& s = last[cpu];
    u32 result = 0;
    if (!s.states.empty() && s.states.size() == states.size()) {
        u64 total = 0, weighted = 0;
        for (size_t i = 0; i < states.size(); ++i) {
            if (states[i].first != s.states[i].first || states[i].second < s.states[i].second) continue;
            const u64 d = states[i].second - s.states[i].second;
            total += d;
            weighted += d * states[i].first;
        }
        if (total) result = static_cast<u32>((weighted + total / 2) / total);
    }
    s.states = std::move(states);
    return result;
}

}  // namespace

u32 host_cpu_cur_mhz(u32 i) {
#if defined(__APPLE__)
    const auto& m = host_cpu().max_mhz;
    return i < m.size() && m[i] ? m[i] : 3500;
#else
    u32 mhz = khz_to_mhz(cpu_freq_attr(i, "scaling_cur_freq"));
    if (!mhz) mhz = khz_to_mhz(cpu_freq_attr(i, "cpuinfo_cur_freq"));
    if (!mhz) mhz = current_from_time_in_state(i);
    if (mhz) return mhz;
    // x86 Linux often keeps the clock only in /proc/cpuinfo.
    std::string info = slurp("/proc/cpuinfo");
    u32 seen = 0;
    for (size_t at = 0; at < info.size();) {
        size_t end = info.find('\n', at);
        if (end == std::string::npos) end = info.size();
        std::string line = info.substr(at, end - at);
        at = end + 1;
        if (line.rfind("processor", 0) == 0) ++seen;
        auto p = line.find("cpu MHz");
        if (p == std::string::npos) continue;
        auto colon = line.find(':', p);
        if (colon == std::string::npos) continue;
        const double value = std::strtod(line.c_str() + colon + 1, nullptr);
        if (seen - 1 == i && value > 0) return static_cast<u32>(value + 0.5);
    }
    return 0;
#endif
}

u32 host_cpu_max_mhz(u32 i) {
#if defined(__APPLE__)
    const auto& m = host_cpu().max_mhz;
    return i < m.size() && m[i] ? m[i] : 4000;
#else
    u32 mhz = khz_to_mhz(cpu_freq_attr(i, "cpuinfo_max_freq"));
    if (!mhz) mhz = khz_to_mhz(cpu_freq_attr(i, "scaling_max_freq"));
    if (!mhz) {
        // The highest frequency in the driver's state table is the maximum it offers.
        std::string text = cpu_freq_attr(i, "stats/time_in_state");
        for (size_t at = 0; at < text.size();) {
            size_t end = text.find('\n', at);
            if (end == std::string::npos) end = text.size();
            u32 khz = static_cast<u32>(std::strtoul(text.c_str() + at, nullptr, 10));
            if (khz / 1000 > mhz) mhz = khz / 1000;
            at = end + 1;
        }
    }
    if (!mhz) {
        std::string list = cpu_freq_attr(i, "scaling_available_frequencies");
        for (size_t at = 0; at < list.size();) {
            char* end = nullptr;
            u32 khz = static_cast<u32>(std::strtoul(list.c_str() + at, &end, 10));
            if (end == list.c_str() + at) break;
            if (khz / 1000 > mhz) mhz = khz / 1000;
            at = static_cast<size_t>(end - list.c_str());
        }
    }
#ifdef __x86_64__
    // A virtual machine says nothing of that. BogoMIPS are twice the clock that the time is counted with, which is the nominal one.
    if (!mhz) {
        static const u32 nominal = [] {
            const std::string info = slurp("/proc/cpuinfo");
            const size_t at = info.find("bogomips"), colon = at == std::string::npos ? at : info.find(':', at);
            return colon == std::string::npos ? 0u : static_cast<u32>(std::strtod(info.c_str() + colon + 1, nullptr) / 2 + 0.5);
        }();
        mhz = nominal;
    }
#endif
    return mhz;
#endif
}

std::vector<CpuTimes> cpu_times() {
    std::vector<CpuTimes> out(g_config.cpus);
#if defined(__APPLE__)
    natural_t ncpu = 0;
    processor_info_array_t info = nullptr;
    mach_msg_type_number_t info_cnt = 0;
    if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &ncpu, &info, &info_cnt) == KERN_SUCCESS && info) {
        for (u32 i = 0; i < out.size() && i < ncpu; ++i) {
            const integer_t* st = info + i * CPU_STATE_MAX;
            out[i].user = ticks(static_cast<u64>(st[CPU_STATE_USER] + st[CPU_STATE_NICE]));
            out[i].kernel = ticks(static_cast<u64>(st[CPU_STATE_SYSTEM]));
            out[i].idle = ticks(static_cast<u64>(st[CPU_STATE_IDLE]));
            out[i].mhz = host_cpu_cur_mhz(i);
            out[i].max_mhz = host_cpu_max_mhz(i);
        }
        vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(info),
                      static_cast<vm_size_t>(info_cnt) * sizeof(integer_t));
        return out;
    }
    const u64 up = interrupt_time_100ns();
    for (u32 i = 0; i < out.size(); ++i) {
        out[i].idle = up;
        out[i].mhz = host_cpu_cur_mhz(i);
        out[i].max_mhz = host_cpu_max_mhz(i);
    }
    return out;
#else
    std::string stat = slurp("/proc/stat");
    CpuTimes ours;
    bool asked = false;
    u64 up = interrupt_time_100ns();
    for (u32 i = 0; i < out.size(); ++i) {
        CpuTimes& t = out[i];
        char name[16];
        std::snprintf(name, sizeof name, "\ncpu%u ", i);
        size_t p = stat.find(name);
        if (p != std::string::npos) {
            unsigned long long v[7] = {};
            std::sscanf(stat.c_str() + p + std::strlen(name), "%llu %llu %llu %llu %llu %llu %llu", v, v + 1, v + 2, v + 3,
                        v + 4, v + 5, v + 6);
            t.user = ticks(v[0] + v[1]);
            t.kernel = ticks(v[2] + v[5] + v[6]);
            t.idle = ticks(v[3] + v[4]);
        } else {
            for (int k = 0; k < 8; ++k) {
                std::string s = slurpf("/sys/devices/system/cpu/cpu%u/cpuidle/state%d/time", i, k);
                if (s.empty()) break;
                t.idle += strtoull(s.c_str(), nullptr, 10) * 10;
            }
            if (t.idle) {
                t.idle = idle_within(i, t.idle, up);
                t.user = up - t.idle;
            } else {
                if (!asked) ours = used_here();
                asked = true;
                t.user = std::min(ours.user / out.size(), up);
                t.kernel = std::min(ours.kernel / out.size(), up - t.user);
                t.idle = up - t.user - t.kernel;
            }
        }
        t.mhz = host_cpu_cur_mhz(i);
        t.max_mhz = host_cpu_max_mhz(i);
        if (!t.max_mhz) t.max_mhz = 2000;
        if (!t.mhz) t.mhz = t.max_mhz;
    }
    return out;
#endif
}

#if defined(__APPLE__)
static u64 mach_ticks_to_100ns(u64 ticks) {
    static const mach_timebase_info_data_t tb = [] {
        mach_timebase_info_data_t info{1, 1};
        mach_timebase_info(&info);
        return info;
    }();
    return static_cast<u64>((static_cast<unsigned __int128>(ticks) * tb.numer) /
                            (static_cast<unsigned __int128>(tb.denom) * 100u));
}
#endif

bool host_process(int pid, HostProcess& out, bool with_threads, u32 fields) {
#if defined(__APPLE__)
    if (pid <= 0) return false;
    struct proc_taskallinfo tai{};
    if (proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &tai, sizeof(tai)) != static_cast<int>(sizeof(tai))) {
        return false;
    }
    const u64 created = (static_cast<u64>(tai.pbsd.pbi_start_tvsec) * 10000000ull) +
                        (static_cast<u64>(tai.pbsd.pbi_start_tvusec) * 10ull) + 116444736000000000ull;
    if (fields & HP_STAT) {
        out.user = mach_ticks_to_100ns(tai.ptinfo.pti_total_user);
        out.kernel = mach_ticks_to_100ns(tai.ptinfo.pti_total_system);
        out.created = created;
        out.cpu = out.user + out.kernel;
        out.virtual_size = tai.ptinfo.pti_virtual_size;
        out.faults = static_cast<u32>(tai.ptinfo.pti_faults);
    }
    if (fields & HP_STATUS) {
        out.working_set = tai.ptinfo.pti_resident_size;
        out.private_size = tai.ptinfo.pti_resident_size;
    }
    if (fields & HP_IO) {
        ke::process_io(pid, out.read_ops, out.write_ops, out.read_bytes, out.write_bytes);
    }
    if (fields & HP_FDS) {
        out.handles = tai.pbsd.pbi_nfiles;
    }
    if (with_threads && (fields & HP_THREADS)) {
        const size_t cap = std::max<size_t>(
            tai.ptinfo.pti_threadnum > 0 ? static_cast<size_t>(tai.ptinfo.pti_threadnum) + 16 : 64, 64);
        std::vector<uint64_t> tids(cap);
        int nbytes = proc_pidinfo(pid, PROC_PIDLISTTHREADS, 0, tids.data(),
                                  static_cast<int>(tids.size() * sizeof(uint64_t)));
        if (nbytes > 0) {
            const size_t count = static_cast<size_t>(nbytes) / sizeof(uint64_t);
            out.threads.reserve(count);
            const u64 pid_prefix = (static_cast<u64>(pid) & 0xFFFFFu) << 11;
            for (size_t i = 0; i < count; ++i) {
                struct proc_threadinfo ti{};
                const u64 win_tid = (i < 2047 ? (pid_prefix | static_cast<u64>(i + 1))
                                              : ((static_cast<u64>(pid) << 11) + static_cast<u64>(i + 1))) *
                                        8ull +
                                    4ull;
                if (proc_pidinfo(pid, PROC_PIDTHREADINFO, tids[i], &ti, sizeof(ti)) ==
                    static_cast<int>(sizeof(ti))) {
                    const u64 tu = mach_ticks_to_100ns(ti.pth_user_time), tk = mach_ticks_to_100ns(ti.pth_system_time);
                    out.threads.push_back({win_tid, tu, tk, created, ti.pth_run_state == TH_STATE_RUNNING, tu + tk});
                } else {
                    out.threads.push_back({win_tid, 0, 0, created, false, 0});
                }
            }
        }
        if (out.threads.empty()) {
            const u64 win_tid = (((static_cast<u64>(pid) & 0xFFFFFu) << 11) | 1ull) * 8ull + 4ull;
            const u64 tu = mach_ticks_to_100ns(tai.ptinfo.pti_total_user), tk = mach_ticks_to_100ns(tai.ptinfo.pti_total_system);
            out.threads.push_back({win_tid, tu, tk, created, true, tu + tk});
        }
    }
    return true;
#else
    char state;
    char path[64], buf[4096];
    bool any = false;
    if (fields & HP_STAT) {
        u64 f[53] = {};
        std::snprintf(path, sizeof path, "/proc/%d/stat", pid);
        ssize_t n = slurp_buf(path, buf, sizeof buf);
        if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, f)) return false;
        out.user = ticks(f[14]);
        out.kernel = ticks(f[15]);
        out.created = created_at(f[22]);
        out.cpu = cpu_time(pid, false, out.user + out.kernel);
        out.virtual_size = f[23];
        out.faults = static_cast<u32>(f[10] + f[12]);
        any = true;
    }
    if (fields & HP_STATUS) {
        std::snprintf(path, sizeof path, "/proc/%d/status", pid);
        if (slurp_buf(path, buf, sizeof buf) > 0) {
            out.working_set = number_after(buf, "VmRSS:") * 1024;
            out.private_size = number_after(buf, "RssAnon:") * 1024 + number_after(buf, "VmSwap:") * 1024;
            any = true;
        }
    }
    if (fields & HP_IO) {
        std::snprintf(path, sizeof path, "/proc/%d/io", pid);
        if (slurp_buf(path, buf, sizeof buf) > 0) {
            out.read_ops = number_after(buf, "syscr:");
            out.write_ops = number_after(buf, "syscw:");
            out.read_bytes = number_after(buf, "rchar:");
            out.write_bytes = number_after(buf, "wchar:");
            any = true;
        }
    }
    if (fields & HP_FDS) {
        std::snprintf(path, sizeof path, "/proc/%d/fd", pid);
        if (DIR* d = opendir(path)) {
            while (dirent* e = readdir(d)) out.handles += e->d_name[0] != '.';
            closedir(d);
            any = true;
        }
    }
    if (!with_threads || !(fields & HP_THREADS)) return any;
    std::snprintf(path, sizeof path, "/proc/%d/task", pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            int tid = atoi(e->d_name);
            if (!tid) continue;
            u64 g[53] = {};
            std::snprintf(path, sizeof path, "/proc/%d/task/%d/stat", pid, tid);
            ssize_t n = slurp_buf(path, buf, sizeof buf);
            if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, g)) continue;
            out.threads.push_back({static_cast<u64>(tid) * 8 + 4, ticks(g[14]), ticks(g[15]), created_at(g[22]), state == 'R'});
        }
        closedir(d);
        any = true;
    }
    return any;
#endif
}

HostUsage host_usage(int host_pid, u32 fields) {
    HostProcess h;
    host_process(host_pid, h, false, fields);
    return h;
}

bool host_thread(int host_pid, u64 win_tid, HostThread& out) {
#if defined(__APPLE__)
    HostProcess hp{};
    if (!host_process(host_pid, hp, false, HP_STAT)) return false;
    out = {win_tid, hp.user, hp.kernel, hp.created, true, hp.cpu};
    return true;
#else
    char path[64], buf[1024], state;
    const int tid = static_cast<int>(win_tid / 8);
    if (!tid) return false;
    std::snprintf(path, sizeof path, "/proc/%d/task/%d/stat", host_pid, tid);
    ssize_t n = slurp_buf(path, buf, sizeof buf);
    u64 g[53] = {};
    if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, g)) return false;
    out = {win_tid, ticks(g[14]), ticks(g[15]), created_at(g[22]), state == 'R', 0};
    out.cpu = cpu_time(tid, true, out.user + out.kernel);
    return true;
#endif
}

std::vector<int> host_thread_ids(int host_pid) {
    std::vector<int> out;
#if defined(__APPLE__)
    if (host_pid > 0) out.push_back(host_pid);
    return out;
#else
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/task", host_pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            int tid = atoi(e->d_name);
            if (tid) out.push_back(tid);
        }
        closedir(d);
    }
    return out;
#endif
}

static u64 pages_bytes(int key) {
    long pages = sysconf(key), size = sysconf(_SC_PAGESIZE);
    return pages > 0 && size > 0 ? static_cast<u64>(pages) * size : 0;
}

HostMemory host_memory() {
#if defined(__APPLE__)
    u64 total = 0;
    size_t sz = sizeof(total);
    sysctlbyname("hw.memsize", &total, &sz, nullptr, 0);
    if (!total) total = pages_bytes(_SC_PHYS_PAGES);

    u64 available = total / 2, mem_free = 0;
    vm_size_t page_size = 16384;
    host_page_size(mach_host_self(), &page_size);
    vm_statistics64_data_t vmstat{};
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                          reinterpret_cast<host_info64_t>(&vmstat), &count) == KERN_SUCCESS) {
        mem_free = std::min(total, static_cast<u64>(vmstat.free_count) * static_cast<u64>(page_size));
        u64 avail_pages = static_cast<u64>(vmstat.free_count) +
                          static_cast<u64>(vmstat.inactive_count) +
                          static_cast<u64>(vmstat.purgeable_count);
        available = std::min(total, avail_pages * static_cast<u64>(page_size));
    }

    u64 swap = 0, used_swap = 0;
    struct xsw_usage xsu{};
    sz = sizeof(xsu);
    if (sysctlbyname("vm.swapusage", &xsu, &sz, nullptr, 0) == 0) {
        swap = xsu.xsu_total;
        used_swap = xsu.xsu_used;
    }
    return {total, available, total - available + used_swap, total + swap, std::min(available, mem_free), 0};
#else
    u64 total = pages_bytes(_SC_PHYS_PAGES), available = 0, swap = 0, unused = 0, mem_free = 0, dirty = 0;
    bool have_available = false;
    if (FILE* f = std::fopen("/proc/meminfo", "re")) {
        char line[128];
        unsigned long long kb;
        while (std::fgets(line, sizeof line, f)) {
            if (std::sscanf(line, "MemTotal: %llu", &kb) == 1) total = kb * 1024;
            else if (std::sscanf(line, "MemFree: %llu", &kb) == 1) mem_free = kb * 1024;
            else if (std::sscanf(line, "MemAvailable: %llu", &kb) == 1) {
                available = kb * 1024;
                have_available = true;
            } else if (std::sscanf(line, "Dirty: %llu", &kb) == 1) dirty = kb * 1024;
            else if (std::sscanf(line, "SwapTotal: %llu", &kb) == 1) swap = kb * 1024;
            else if (std::sscanf(line, "SwapFree: %llu", &kb) == 1) unused = kb * 1024;
        }
        std::fclose(f);
    }
    if (!have_available) available = pages_bytes(_SC_AVPHYS_PAGES);
    available = std::min(total, available);
    mem_free = std::min(available, mem_free);
    // Approximate Windows commit by memory in use plus occupied swap, not Linux overcommit reservations.
    return {total, available, total - available + (swap - std::min(swap, unused)), total + swap, mem_free, dirty};
#endif
}

u64 available_memory() { return host_memory().available; }

u32 host_gpu_temp_deci_c() {
#if defined(__APPLE__)
    return 0;
#else
    static const std::string zone_temp = [] {
        std::string found;
        if (DIR* d = opendir("/sys/class/thermal")) {
            while (dirent* e = readdir(d)) {
                if (std::strncmp(e->d_name, "thermal_zone", 12) != 0) continue;
                std::string dir = std::string("/sys/class/thermal/") + e->d_name;
                std::string type = slurp((dir + "/type").c_str());
                for (char& ch : type)
                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                if (type.find("gpu") != std::string::npos || type.find("adreno") != std::string::npos ||
                    type.find("mali") != std::string::npos) {
                    std::string p = dir + "/temp";
                    char buf[32];
                    if (slurp_buf(p.c_str(), buf, sizeof buf) > 0) {
                        found = std::move(p);
                        if (type == "gpu\n" || type == "gpu") break;  // prefer exact "gpu" zone over sub-zones
                    }
                }
            }
            closedir(d);
        }
        return found;
    }();
    if (zone_temp.empty()) return 0;
    char buf[32];
    if (slurp_buf(zone_temp.c_str(), buf, sizeof buf) <= 0) return 0;
    long raw = std::strtol(buf, nullptr, 10);
    if (raw <= 0) return 0;
    // Linux thermal_zone temp is in millidegrees Celsius (e.g. 43400 = 43.4 C -> 434 deci-C).
    u32 deci = raw >= 1000 ? static_cast<u32>(raw / 100) : static_cast<u32>(raw * 10);
    return deci < 1500 ? deci : 0;
#endif
}

}  // namespace pn
