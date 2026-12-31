#pragma once
#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "image.hpp"
#include "spawn.hpp"
#if defined(__APPLE__) && defined(__aarch64__)
#include <mach/mach_time.h>
#endif

namespace pn {

struct BootConfig {
    bool console_windows = false;  // console programs without a terminal get a window, from conhost.exe
    std::u16string cwd = u"C:\\Users\\user";
    u32 acp = 936, oemcp = 936;  // code pages of the installed Windows language
    u32 lcid = 0x804;
    u32 build = 26100;
    u32 cpus = 1;
    i32 screen_w = 1280, screen_h = 800;  // the display win32k draws on
    u32 dpi = 96;                         // and its DPI, the same for as long as the session lasts
};
extern BootConfig g_config;

// Maps ntdll and the program, builds the PEB, TEB and parameters, and runs the first thread.
[[noreturn]] void boot(const BootSpec& spec);
// Joins arguments into a command line, quoting as the C runtime parses it.
std::u16string command_line(const std::vector<std::u16string>& argv);

// ACTIVATION_CONTEXT_DATA with the common controls, the assemblies next to the program its manifest names, and
// the shared ones (sxs.cpp).
std::vector<u8> default_activation_context(const std::u16string& program, u64 base);

std::shared_ptr<Section> open_image_section(const std::u16string& nt_path, NTSTATUS& status);
u64 system_time_100ns();
bool deadline_of(u64 timeout_ptr, std::chrono::steady_clock::time_point& out);  // of an NT timeout; false: none
u64 interrupt_time_100ns();
// What QueryPerformanceCounter tells: the processor's counter, which ntdll reads by itself. Where the firmware has not
// said how fast that is, it is a clock of 10 MHz, and a system call.
inline u64 counter_frequency() {
#if defined(__APPLE__) && defined(__aarch64__)
    // Canonical 1 GHz across BOTH exec() (1 GHz on M4) and fork() (24 MHz on M4 XNU / M1-M3),
    // matching anynt-a64jit's runtime-normalized MRS CNTVCT_EL0 / CNTFRQ_EL0 so QpcBypassEnabled=1
    // stays zero-syscall fast with zero cross-process epoch/rate skew!
    return 1'000'000'000ull;
#elif defined(__aarch64__)
    u64 v;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
#else
    return 0;
#endif
}
inline u64 performance_frequency() {
    const u64 v = counter_frequency();
    return v ? v : 10'000'000;
}
inline u64 performance_counter() {
#if defined(__APPLE__) && defined(__aarch64__)
    static const mach_timebase_info_data_t tb = [] {
        mach_timebase_info_data_t info{1, 1};
        mach_timebase_info(&info);
        return info;
    }();
    return static_cast<u64>((static_cast<unsigned __int128>(mach_continuous_time()) * tb.numer) / tb.denom);
#elif defined(__aarch64__)
    if (!counter_frequency()) return interrupt_time_100ns();
    u64 v;
    asm volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    return interrupt_time_100ns();
#endif
}
// In the session's host: keeps the time that programs read from memory. busy: something is going on.
[[noreturn]] void keep_time(const std::atomic<u32>& microseconds);

}  // namespace pn
