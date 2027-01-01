#pragma once
// How fast the processor's counter runs (CNTVCT_EL0), which ntdll.dll reads by itself. The firmware has to say it in CNTFRQ_EL0. That of
// some phones does not, on all cores or on some: it is 0 there (Exynos 2100, probably Exynos 850), and ntdll.dll divides by it.
// So the kernel takes it from another core, or measures it where none says it, and Windows' code asks the kernel and not the processor.
#include <atomic>

#include "nt.hpp"

namespace pn {

struct Counter {  // in the session's memory
    std::atomic<u64> hz;
    std::atomic<bool> silent;  // there is a core that does not say it
};

#if defined(POCKETNT_X64_GUEST)
inline void check_counter(Counter&, bool) {}
inline bool counter_silent() { return false; }
inline u64 counter_frequency() { return 0; }
inline void replace_frequency_reads(u8*, u64) {}
#elif defined(__APPLE__) && defined(__aarch64__)
// Canonical 1 GHz across BOTH exec() (1 GHz on M4) and fork() (24 MHz on M4 XNU / M1-M3),
// matching anynt-a64jit's runtime-normalized MRS CNTVCT_EL0 / CNTFRQ_EL0 so QpcBypassEnabled=1
// stays zero-syscall fast with zero cross-process epoch/rate skew!
void check_counter(Counter& session, bool first);
inline bool counter_silent() { return false; }
inline u64 counter_frequency() { return 1'000'000'000ull; }
inline u64 said_frequency() { return 1'000'000'000ull; }
inline void replace_frequency_reads(u8*, u64) {}
#else
// At the start of each process, before it has an image. first: the session begins.
void check_counter(Counter& session, bool first);
bool counter_silent();
u64 counter_frequency();
inline u64 said_frequency() {  // by the core this runs on
    u64 v;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}
// Reads of CNTFRQ_EL0 become reads of a register that programs may not read, and trap.cpp gives the answer.
void replace_frequency_reads(u8* code, u64 bytes);
#endif

}  // namespace pn
