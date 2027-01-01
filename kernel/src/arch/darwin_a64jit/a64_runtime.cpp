/* =========================================================================
 * Apple Silicon macOS Runtime for anynt-a64jit:
 *   - Direct tpidrro_el0 TSD offset verification & thread management
 *   - Reentrant a64jit_run() / a64jit_exit_run() & C++ trampoline dispatch
 *   - 4 KiB-on-16 KiB Shadow VM Manager with mach_vm_remap RW aliases &
 *     one-shot Windows PAGE_GUARD
 *   - Self-healing hardware-x18 XNU timer-IRQ recovery
 *   - 0x7FFE0000 (KUSER_SHARED_DATA) & split-page ARM64 load/store emulator
 *   - General SIGBUS/SIGSEGV/SIGILL/SIGTRAP exception forwarding
 * ========================================================================= */

#include "a64jit_internal.hpp"

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

/* =========================================================================
 * Shared Runtime Globals (declared in a64jit_internal.hpp)
 * ========================================================================= */

uint32_t           g_ts_tsd_offset     = 0;
uint32_t           g_teb_tsd_offset    = 0;
uint32_t           g_synthetic_ctr_el0 = 0x8444C004u;
uint32_t           g_dczva_block_size  = 64u;
std::atomic<void*>    g_kusd_rw{nullptr};
std::atomic<uint64_t> g_wow32_base{0};
A64JitAtomicStats     g_a64jit_stats;

static bool g_jit_stats_enabled = false;
struct SplitTraceSlot {
    std::atomic<uint64_t> hp{0};
    std::atomic<uint64_t> hits{0};
    std::atomic<uint32_t> prots{0};
    std::atomic<uint32_t> last_insn{0};
};
static SplitTraceSlot g_split_trace[8];
static SplitTraceSlot g_kusd_trace[8];
static void record_kusd_trace(uint64_t ea, uint32_t insn, uint64_t rn_val) noexcept {
    if (!g_jit_stats_enabled) return;
    for (int i = 0; i < 8; ++i) {
        uint32_t cur = g_kusd_trace[i].last_insn.load(std::memory_order_relaxed);
        if (cur == insn && g_kusd_trace[i].hp.load(std::memory_order_relaxed) == ea) {
            g_kusd_trace[i].hits.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (cur == 0 && g_kusd_trace[i].last_insn.compare_exchange_strong(cur, insn, std::memory_order_relaxed)) {
            g_kusd_trace[i].hp.store(ea, std::memory_order_relaxed);
            g_kusd_trace[i].prots.store(static_cast<uint32_t>(rn_val & 0xFFFFu), std::memory_order_relaxed);
            g_kusd_trace[i].hits.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}
static void record_split_trace(uint64_t hp, const uint8_t sub_prot[4], uint32_t insn) noexcept {
    if (!g_jit_stats_enabled) return;
    const uint32_t packed = static_cast<uint32_t>(sub_prot[0]) |
                            (static_cast<uint32_t>(sub_prot[1]) << 8) |
                            (static_cast<uint32_t>(sub_prot[2]) << 16) |
                            (static_cast<uint32_t>(sub_prot[3]) << 24);
    for (int i = 0; i < 8; ++i) {
        uint64_t cur = g_split_trace[i].hp.load(std::memory_order_relaxed);
        if (cur == hp) {
            g_split_trace[i].hits.fetch_add(1, std::memory_order_relaxed);
            g_split_trace[i].prots.store(packed, std::memory_order_relaxed);
            return;
        }
        if (cur == 0 && g_split_trace[i].hp.compare_exchange_strong(cur, hp, std::memory_order_relaxed)) {
            g_split_trace[i].prots.store(packed, std::memory_order_relaxed);
            g_split_trace[i].last_insn.store(insn, std::memory_order_relaxed);
            g_split_trace[i].hits.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}
void a64jit_dump_stats_if_enabled(void) {
    if (!g_jit_stats_enabled) return;
    static std::atomic<bool> dumped{false};
    if (dumped.exchange(true, std::memory_order_acq_rel)) return;
    a64jit_stats_t s{};
    a64jit_get_stats(&s);
    std::fprintf(stderr,
                 "[a64jit-stats pid=%d] blocks=%llu inv=%llu chain=%llu ibtc_miss=%llu svc=%llu kusd=%llu guard=%llu split=%llu x18_irq=%llu cache_ld=%llu(%llums) cache_sv=%llu(%llums)\n",
                 static_cast<int>(getpid()),
                 (unsigned long long)s.blocks_compiled, (unsigned long long)s.blocks_invalidated,
                 (unsigned long long)s.chain_patches, (unsigned long long)s.ibtc_misses,
                 (unsigned long long)s.syscalls, (unsigned long long)s.kusd_faults,
                 (unsigned long long)s.guard_faults, (unsigned long long)s.split_page_emulations,
                 (unsigned long long)s.x18_irq_recoveries,
                 (unsigned long long)g_a64jit_stats.cache_blocks_loaded.load(std::memory_order_relaxed),
                 (unsigned long long)(g_a64jit_stats.cache_load_us.load(std::memory_order_relaxed) / 1000ULL),
                 (unsigned long long)g_a64jit_stats.cache_blocks_saved.load(std::memory_order_relaxed),
                 (unsigned long long)(g_a64jit_stats.cache_save_us.load(std::memory_order_relaxed) / 1000ULL));
    for (int i = 0; i < 8; ++i) {
        uint64_t hp = g_split_trace[i].hp.load(std::memory_order_relaxed);
        if (!hp) continue;
        uint32_t p = g_split_trace[i].prots.load(std::memory_order_relaxed);
        std::fprintf(stderr, "  split[%d] hp=0x%llx hits=%llu sub_prot=[%02x,%02x,%02x,%02x] insn=0x%08x\n",
                     i, (unsigned long long)hp, (unsigned long long)g_split_trace[i].hits.load(std::memory_order_relaxed),
                     p & 0xFFu, (p >> 8) & 0xFFu, (p >> 16) & 0xFFu, (p >> 24) & 0xFFu,
                     g_split_trace[i].last_insn.load(std::memory_order_relaxed));
    }
    for (int i = 0; i < 8; ++i) {
        uint32_t insn = g_kusd_trace[i].last_insn.load(std::memory_order_relaxed);
        if (!insn) continue;
        std::fprintf(stderr, "  kusd[%d] ea=0x%llx hits=%llu rn_lo=0x%04x insn=0x%08x\n",
                     i, (unsigned long long)g_kusd_trace[i].hp.load(std::memory_order_relaxed),
                     (unsigned long long)g_kusd_trace[i].hits.load(std::memory_order_relaxed),
                     g_kusd_trace[i].prots.load(std::memory_order_relaxed), insn);
    }
    std::fflush(stderr);
}

/* Fused fast-path compile + optional chain patch (defined in a64_codecache.cpp) */
BlockEntry* a64jit_codecache_get_or_compile_checked(ThreadState* ts,
                                                    uint64_t guest_pc,
                                                    uint64_t page_end,
                                                    void* caller_patch_site);

namespace {

constexpr uint64_t kGuestPageSize   = 4096ULL;
constexpr uint64_t kGuestPageMask   = ~(kGuestPageSize - 1ULL);
constexpr uint64_t kHostPageSize    = 16384ULL;
constexpr uint64_t kHostPageMask    = ~(kHostPageSize - 1ULL);
constexpr size_t   kSigAltStackSize = 128ULL * 1024ULL;

/* Global initialization & TSD keys */
std::mutex         g_init_mutex;
std::atomic<bool>  g_initialized{false};
pthread_key_t      g_ts_key       = 0;
pthread_key_t      g_teb_key      = 0;
pthread_key_t      g_altstack_key = 0;

/* Global fallback callbacks */
std::atomic<a64jit_syscall_fn>   g_global_syscall_fn{nullptr};
std::atomic<a64jit_exception_fn> g_global_exception_fn{nullptr};

/* Saved prior signal handlers for chaining non-JIT faults */
struct sigaction g_prev_sigbus{};
struct sigaction g_prev_sigsegv{};
struct sigaction g_prev_sigill{};
struct sigaction g_prev_sigtrap{};

/* Active thread registry (for cross-thread IBTC invalidation on SMC) */
std::mutex                g_threads_mutex;
std::vector<ThreadState*> g_threads;

/* Lock-free hot KUSD (0x7FFE0000) load-site table for dynamic re-optimization
 * of loop-carried / cross-block KUSER_SHARED_DATA reads. */
constexpr uint32_t kHotKusdSize = 1024u;
constexpr uint32_t kHotKusdMask = kHotKusdSize - 1u;
struct HotKusdEntry {
    std::atomic<uint64_t> guest_pc{0};
    std::atomic<uint64_t> base_va{0};
    std::atomic<uint32_t> hits{0};
};
HotKusdEntry g_hot_kusd[kHotKusdSize];

inline uint32_t hot_kusd_index(uint64_t guest_pc) noexcept {
    return static_cast<uint32_t>((guest_pc >> 2) ^ (guest_pc >> 12)) & kHotKusdMask;
}

void clear_hot_kusd_table() noexcept {
    for (uint32_t i = 0; i < kHotKusdSize; ++i) {
        g_hot_kusd[i].guest_pc.store(0, std::memory_order_relaxed);
        g_hot_kusd[i].base_va.store(0, std::memory_order_relaxed);
        g_hot_kusd[i].hits.store(0, std::memory_order_release);
    }
}

/* =========================================================================
 * Lightweight Async-Signal-Safe SpinLock (used for 4K-on-16K VM table)
 * Note: C++ callers hold this only with in_guest == 0 and never fault while
 * holding it, so signal handlers running with in_guest == 1 can never deadlock.
 * ========================================================================= */
class SpinLock {
public:
    void lock() noexcept {
        while (flag_.test_and_set(std::memory_order_acquire)) {
            __asm__ volatile("yield" ::: "memory");
        }
    }
    void unlock() noexcept {
        flag_.clear(std::memory_order_release);
    }
private:
    std::atomic_flag flag_ = ATOMIC_FLAG_INIT;
};

class SpinLockGuard {
public:
    explicit SpinLockGuard(SpinLock& l) noexcept : lock_(l) { lock_.lock(); }
    ~SpinLockGuard() noexcept { lock_.unlock(); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;
private:
    SpinLock& lock_;
};

/* =========================================================================
 * 4 KiB-on-16 KiB Shadow Virtual Memory Table
 * ========================================================================= */
struct HostPageEntry {
    uint64_t          host_page_va{0};
    uint8_t           sub_prot[4]{0, 0, 0, 0};
    uint8_t           present_mask{0};   /* bit i = sub-page i registered */
    uint8_t           reserve_relaxed{0}; /* 1 = hot RW+RESERVE page promoted after >=64 valid hits */
    uint16_t          reserve_split_hits{0};
    int               host_prot{PROT_READ | PROT_WRITE};
    mach_vm_address_t alias_va{0};       /* Permanent RW alias for split-page emulation */
};

SpinLock                                    g_vm_lock;
std::atomic<uint64_t>                       g_vm_generation{1};
/* Bumped ONLY when a previously executable/accessible page becomes NONE, RESERVE, GUARD,
 * or unmapped (never on routine RW heap commits), keeping thread-local exec caches warm! */
std::atomic<uint64_t>                       g_vm_exec_generation{1};
std::unordered_map<uint64_t, HostPageEntry> g_vm_pages;
/* Large uniform 16 KiB-aligned regions (>= 256 KiB, non-GUARD) tracked as disjoint intervals
 * so multi-100MB DLLs (libLLVM/rustc_driver/clang) & .NET heaps take O(1) time & memory
 * instead of tens of thousands of per-16K hash entries.
 * Invariant: g_uniform_ranges and g_vm_pages are ALWAYS strictly disjoint at 16 KiB granularity. */
struct UniformRange {
    uint64_t start;
    uint64_t end;
    uint8_t  prot;
    int      host_prot;
};
std::vector<UniformRange> g_uniform_ranges;

inline int uniform_host_prot(uint8_t prot) noexcept {
    if (prot == A64JIT_PROT_NONE || prot == A64JIT_PROT_RESERVE || !(prot & A64JIT_PROT_READ)) {
        return PROT_NONE;
    }
    return (prot & A64JIT_PROT_WRITE) ? (PROT_READ | PROT_WRITE) : PROT_READ;
}

bool find_uniform_range_locked(uint64_t gp, uint8_t* out_prot, int* out_host_prot = nullptr) noexcept {
    for (const auto& r : g_uniform_ranges) {
        if (gp >= r.start && gp < r.end) {
            if (out_prot) *out_prot = r.prot;
            if (out_host_prot) *out_host_prot = r.host_prot;
            return true;
        }
    }
    return false;
}

void remove_uniform_range_locked(uint64_t start, uint64_t end) {
    for (size_t i = 0; i < g_uniform_ranges.size(); ) {
        auto& r = g_uniform_ranges[i];
        if (end <= r.start || start >= r.end) {
            ++i;
            continue;
        }
        if (start <= r.start && end >= r.end) {
            g_uniform_ranges.erase(g_uniform_ranges.begin() + static_cast<ptrdiff_t>(i));
        } else if (start <= r.start) {
            r.start = end;
            ++i;
        } else if (end >= r.end) {
            r.end = start;
            ++i;
        } else {
            UniformRange tail{end, r.end, r.prot, r.host_prot};
            r.end = start;
            g_uniform_ranges.push_back(tail);
            ++i;
        }
    }
}

/* Ensure HostPageEntry exists; if `hp` is covered by a large UniformRange, promote that
 * single 16 KiB host page into g_vm_pages and remove it from g_uniform_ranges (disjoint invariant). */
HostPageEntry& get_or_init_host_page_locked(uint64_t hp, bool* out_existed = nullptr) {
    auto it = g_vm_pages.find(hp);
    if (it != g_vm_pages.end()) {
        if (out_existed) *out_existed = true;
        return it->second;
    }
    HostPageEntry& e = g_vm_pages[hp];
    e.host_page_va = hp;
    int seeded_hprot = -1;
    bool seeded = false;
    for (int i = 0; i < 4; ++i) {
        uint8_t rp = 0;
        int rh = 0;
        if (find_uniform_range_locked(hp + static_cast<uint64_t>(i) * kGuestPageSize, &rp, &rh)) {
            e.present_mask |= static_cast<uint8_t>(1u << i);
            e.sub_prot[i] = rp;
            seeded_hprot = rh;
            seeded = true;
        }
    }
    if (seeded) {
        remove_uniform_range_locked(hp, hp + kHostPageSize);
        e.host_prot = seeded_hprot;
        if (out_existed) *out_existed = (e.present_mask == 0x0Fu);
    } else {
        if (out_existed) *out_existed = false;
    }
    return e;
}

int compute_host_prot(const HostPageEntry& e) noexcept {
    if (e.present_mask == 0) return PROT_READ | PROT_WRITE;

    bool any_committed        = false;
    bool all_committed_read   = true;
    bool all_committed_write  = true;
    bool any_writable         = false;
    bool all_write_or_soft_ro = true;
    bool any_guard            = false;
    bool any_explicit_none    = false;

    for (int i = 0; i < 4; ++i) {
        if (!(e.present_mask & (1u << i))) continue;
        uint8_t p = e.sub_prot[i];
        if (p & A64JIT_PROT_GUARD) {
            any_guard = true;
        } else if (p == A64JIT_PROT_RESERVE) {
            /* Uncommitted MEM_RESERVE/MEM_DECOMMIT sub-pages trap strictly by default (e.g. 40K-in-48K
             * arenas), unless this 16 KiB host page was promoted after >=64 consecutive valid accesses
             * to its committed RW sibling (e.g. ntdll RtlAllocateHeap 8K/12K heap headers). */
            if (!e.reserve_relaxed) any_explicit_none = true;
        } else if (p == A64JIT_PROT_NONE) {
            any_explicit_none = true;
        } else {
            any_committed = true;
            if (!(p & A64JIT_PROT_READ)) all_committed_read = false;
            if (p & A64JIT_PROT_WRITE) {
                any_writable = true;
            } else {
                all_committed_write = false;
                /* PE image read-only / execute-read sub-pages (.rdata/.pdata/.mrdata/headers/.text)
                 * may share a 16 KiB hardware RW page with a writable sibling (.data/.didat/R2R fixups)
                 * to eliminate SIGBUS emulation storms on DLL globals & .NET ReadyToRun fixups.
                 * Strict PAGE_READONLY, PAGE_GUARD, and PAGE_NOACCESS ALWAYS trap. */
                if (!(p & A64JIT_PROT_SOFT_RO)) {
                    all_write_or_soft_ro = false;
                }
            }
        }
    }

    if (any_guard || any_explicit_none || !any_committed || !all_committed_read) {
        return PROT_NONE;
    }
    if (all_committed_write || (any_writable && all_write_or_soft_ro)) {
        return PROT_READ | PROT_WRITE;
    }
    return PROT_READ;
}

bool needs_rw_alias(const HostPageEntry& e, int target_host_prot) noexcept {
    if (target_host_prot == (PROT_READ | PROT_WRITE)) return false;
    for (int i = 0; i < 4; ++i) {
        if (!(e.present_mask & (1u << i))) continue;
        uint8_t p = e.sub_prot[i];
        if ((p & (A64JIT_PROT_READ | A64JIT_PROT_WRITE)) != 0) {
            return true;
        }
    }
    return false;
}

void ensure_rw_alias_locked(HostPageEntry& e) noexcept {
    if (e.alias_va != 0) return;
    mach_vm_address_t alias = 0;
    vm_prot_t cur_prot = 0;
    vm_prot_t max_prot = 0;
    const uint64_t host_va = a64jit_guest_to_host_va(e.host_page_va);
    kern_return_t kr = mach_vm_remap(mach_task_self(),
                                     &alias,
                                     kHostPageSize,
                                     0,
                                     VM_FLAGS_ANYWHERE,
                                     mach_task_self(),
                                     static_cast<mach_vm_address_t>(host_va),
                                     FALSE, /* copy = FALSE -> shared physical pages */
                                     &cur_prot,
                                     &max_prot,
                                     VM_INHERIT_NONE);
    if (kr == KERN_SUCCESS && alias != 0) {
        int want = PROT_READ | ((max_prot & VM_PROT_WRITE) ? PROT_WRITE : 0);
        if (mprotect(reinterpret_cast<void*>(alias), kHostPageSize, want) == 0) {
            e.alias_va = alias;
        } else {
            mach_vm_deallocate(mach_task_self(), alias, kHostPageSize);
        }
    }
}

int sync_host_page_locked(HostPageEntry& e) noexcept {
    g_vm_generation.fetch_add(1, std::memory_order_release);
    int target = compute_host_prot(e);
    if (needs_rw_alias(e, target)) {
        ensure_rw_alias_locked(e);
    }
    const uint64_t host_va = a64jit_guest_to_host_va(e.host_page_va);
    int rc = mprotect(reinterpret_cast<void*>(host_va), kHostPageSize, target);
    if (rc == 0) {
        e.host_prot = target;
    }
    return rc;
}

/* =========================================================================
 * Portable macOS ARM64 mcontext register helpers
 * ========================================================================= */

inline uint64_t mc_get_pc(const mcontext_t mc) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<uint64_t>(mc->__ss.__opaque_pc);
#else
    return mc->__ss.__pc;
#endif
}

inline void mc_set_pc(mcontext_t mc, uint64_t val) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_pc = reinterpret_cast<void*>(val);
#else
    mc->__ss.__pc = val;
#endif
}

inline uint64_t mc_get_sp(const mcontext_t mc) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<uint64_t>(mc->__ss.__opaque_sp);
#else
    return mc->__ss.__sp;
#endif
}

inline void mc_set_sp(mcontext_t mc, uint64_t val) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_sp = reinterpret_cast<void*>(val);
#else
    mc->__ss.__sp = val;
#endif
}

inline uint64_t mc_get_fp(const mcontext_t mc) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<uint64_t>(mc->__ss.__opaque_fp);
#else
    return mc->__ss.__fp;
#endif
}

inline void mc_set_fp(mcontext_t mc, uint64_t val) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_fp = reinterpret_cast<void*>(val);
#else
    mc->__ss.__fp = val;
#endif
}

inline uint64_t mc_get_lr(const mcontext_t mc) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<uint64_t>(mc->__ss.__opaque_lr);
#else
    return mc->__ss.__lr;
#endif
}

inline void mc_set_lr(mcontext_t mc, uint64_t val) noexcept {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_lr = reinterpret_cast<void*>(val);
#else
    mc->__ss.__lr = val;
#endif
}

/* Read GPR where reg 31 == XZR (0) */
inline uint64_t mc_get_gpr_zr(const mcontext_t mc, uint32_t r) noexcept {
    if (r < 29) return mc->__ss.__x[r];
    if (r == 29) return mc_get_fp(mc);
    if (r == 30) return mc_get_lr(mc);
    return 0;
}

/* Read GPR where reg 31 == SP */
inline uint64_t mc_get_gpr_sp(const mcontext_t mc, uint32_t r) noexcept {
    if (r < 29) return mc->__ss.__x[r];
    if (r == 29) return mc_get_fp(mc);
    if (r == 30) return mc_get_lr(mc);
    return mc_get_sp(mc);
}

/* Write GPR where reg 31 == XZR (discard! NEVER write SP!) */
inline void mc_set_gpr_zr(mcontext_t mc, uint32_t r, uint64_t val) noexcept {
    if (r < 29) {
        mc->__ss.__x[r] = val;
    } else if (r == 29) {
        mc_set_fp(mc, val);
    } else if (r == 30) {
        mc_set_lr(mc, val);
    }
    /* r == 31 -> XZR discard */
}

/* Write GPR where reg 31 == SP (used for base register writeback) */
inline void mc_set_gpr_sp(mcontext_t mc, uint32_t r, uint64_t val) noexcept {
    if (r < 29) {
        mc->__ss.__x[r] = val;
    } else if (r == 29) {
        mc_set_fp(mc, val);
    } else if (r == 30) {
        mc_set_lr(mc, val);
    } else if (r == 31) {
        mc_set_sp(mc, val);
    }
}

/* =========================================================================
 * ARM64 Single-Instruction Load/Store Decoder & Emulator
 * Used for BOTH:
 *   1. 0x7FFE0000 (KUSER_SHARED_DATA) read emulation
 *   2. 4 KiB-on-16 KiB split-page read/write emulation
 * ========================================================================= */

template <unsigned Bits>
inline int64_t sign_extend(uint32_t val) noexcept {
    uint64_t m = 1ULL << (Bits - 1);
    return static_cast<int64_t>((static_cast<uint64_t>(val) ^ m) - m);
}

enum class MemOpKind : uint8_t {
    Invalid = 0,
    PrefetchNop,
    SingleLoad,
    SingleStore,
    PairLoad,
    PairStore,
    LseAtomic,
    CasAtomic,
    CaspAtomic,
    DcZva,
    SimdMultiLoad,
    SimdMultiStore,
    SimdSingleLoad,
    SimdSingleStore,
    SimdReplicateLoad,
};

struct DecodedMemOp {
    MemOpKind kind{MemOpKind::Invalid};
    bool      is_simd{false};
    bool      is_write{false};
    bool      sign_extend_load{false};
    bool      dest_is_64{false};   /* For signed GPR loads: true -> 64-bit Xt, false -> 32-bit Wt */
    bool      acquire{false};
    bool      release{false};
    bool      exclusive_store{false};
    bool      has_writeback{false};
    uint32_t  elem_size{0};        /* Bytes per element (1, 2, 4, 8, 16) */
    uint32_t  total_size{0};       /* Total bytes accessed (up to 64 for LD1/ST1 x4) */
    uint32_t  rn{31};
    uint32_t  rt{31};
    uint32_t  rt2{31};
    uint32_t  rs{31};
    uint32_t  lse_opc{0};          /* 0=ADD,1=CLR,2=EOR,3=SET,4=SMAX,5=SMIN,6=UMAX,7=UMIN,8=SWP */
    uint8_t   simd_rpt{0};         /* AdvSIMD multi-struct repeat count (1..4) */
    uint8_t   simd_selem{0};       /* AdvSIMD structure elements (1..4) */
    uint8_t   simd_datasize{0};    /* AdvSIMD register bytes (8 or 16) */
    uint8_t   simd_lane{0};        /* AdvSIMD single-structure lane index (0..15) */
    uint64_t  ea{0};               /* Exact effective virtual address */
    uint64_t  new_rn{0};           /* Updated Rn if has_writeback */
};

bool decode_arm64_memop(uint32_t insn, const mcontext_t mc, DecodedMemOp& op) noexcept {
    op = DecodedMemOp{};

    /* 1. Single-register Load/Store: Unsigned immediate */
    if ((insn & 0x3B000000u) == 0x39000000u) {
        uint32_t size  = (insn >> 30) & 3u;
        uint32_t V     = (insn >> 26) & 1u;
        uint32_t opc   = (insn >> 22) & 3u;
        uint32_t imm12 = (insn >> 10) & 0xFFFu;
        uint32_t rn    = (insn >> 5) & 31u;
        uint32_t rt    = insn & 31u;

        if (V == 0 && size == 3 && opc == 2) {
            op.kind = MemOpKind::PrefetchNop;
            return true;
        }
        uint32_t scale = size;
        if (V == 1) {
            if ((opc & 2u) != 0) {
                if (size != 0) return false;
                scale = 4; /* 128-bit Q */
            }
            op.is_simd  = true;
            op.is_write = ((opc & 1u) == 0);
            op.kind     = op.is_write ? MemOpKind::SingleStore : MemOpKind::SingleLoad;
        } else {
            if (opc == 0) {
                op.is_write = true;
                op.kind     = MemOpKind::SingleStore;
            } else if (opc == 1) {
                op.kind     = MemOpKind::SingleLoad;
            } else if (opc == 2) {
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = true;
            } else { /* opc == 3 */
                if (size >= 2) return false;
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = false;
            }
        }
        op.elem_size  = 1u << scale;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.ea         = mc_get_gpr_sp(mc, rn) + (static_cast<uint64_t>(imm12) << scale);
        return true;
    }

    /* 2. Single-register Load/Store: Unscaled (LDUR/STUR), Pre-index, Post-index, Unpriv */
    if ((insn & 0x3B200000u) == 0x38000000u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t V    = (insn >> 26) & 1u;
        uint32_t opc  = (insn >> 22) & 3u;
        int64_t  imm9 = sign_extend<9>((insn >> 12) & 0x1FFu);
        uint32_t mode = (insn >> 10) & 3u; /* 0=unscaled, 1=post, 2=unpriv, 3=pre */
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        if (V == 0 && size == 3 && opc == 2 && mode == 0) {
            op.kind = MemOpKind::PrefetchNop;
            return true;
        }
        uint32_t scale = size;
        if (V == 1) {
            if ((opc & 2u) != 0) {
                if (size != 0) return false;
                scale = 4; /* 128-bit Q */
            }
            op.is_simd  = true;
            op.is_write = ((opc & 1u) == 0);
            op.kind     = op.is_write ? MemOpKind::SingleStore : MemOpKind::SingleLoad;
        } else {
            if (opc == 0) {
                op.is_write = true;
                op.kind     = MemOpKind::SingleStore;
            } else if (opc == 1) {
                op.kind     = MemOpKind::SingleLoad;
            } else if (opc == 2) {
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = true;
            } else {
                if (size >= 2) return false;
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = false;
            }
        }
        uint64_t base = mc_get_gpr_sp(mc, rn);
        op.elem_size     = 1u << scale;
        op.total_size    = op.elem_size;
        op.rn            = rn;
        op.rt            = rt;
        op.ea            = (mode == 1) ? base : static_cast<uint64_t>(static_cast<int64_t>(base) + imm9);
        op.has_writeback = (mode == 1 || mode == 3);
        op.new_rn        = static_cast<uint64_t>(static_cast<int64_t>(base) + imm9);
        return true;
    }

    /* 3. Single-register Load/Store: Register Offset [Rn, Rm, extend #amount] */
    if ((insn & 0x3B200C00u) == 0x38200800u) {
        uint32_t size   = (insn >> 30) & 3u;
        uint32_t V      = (insn >> 26) & 1u;
        uint32_t opc    = (insn >> 22) & 3u;
        uint32_t rm     = (insn >> 16) & 31u;
        uint32_t option = (insn >> 13) & 7u;
        uint32_t S      = (insn >> 12) & 1u;
        uint32_t rn     = (insn >> 5) & 31u;
        uint32_t rt     = insn & 31u;

        if (V == 0 && size == 3 && opc == 2) {
            op.kind = MemOpKind::PrefetchNop;
            return true;
        }
        uint32_t scale = size;
        if (V == 1) {
            if ((opc & 2u) != 0) {
                if (size != 0) return false;
                scale = 4;
            }
            op.is_simd  = true;
            op.is_write = ((opc & 1u) == 0);
            op.kind     = op.is_write ? MemOpKind::SingleStore : MemOpKind::SingleLoad;
        } else {
            if (opc == 0) {
                op.is_write = true;
                op.kind     = MemOpKind::SingleStore;
            } else if (opc == 1) {
                op.kind     = MemOpKind::SingleLoad;
            } else if (opc == 2) {
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = true;
            } else {
                if (size >= 2) return false;
                op.kind             = MemOpKind::SingleLoad;
                op.sign_extend_load = true;
                op.dest_is_64       = false;
            }
        }
        uint64_t rm_val = mc_get_gpr_zr(mc, rm);
        uint64_t offset = 0;
        switch (option) {
            case 2: offset = static_cast<uint64_t>(static_cast<uint32_t>(rm_val)); break; /* UXTW */
            case 3: offset = rm_val; break;                                                /* LSL  */
            case 6: offset = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(rm_val))); break; /* SXTW */
            case 7: offset = rm_val; break;                                                /* SXTX */
            default: return false;
        }
        if (S) offset <<= scale;

        op.elem_size  = 1u << scale;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.ea         = mc_get_gpr_sp(mc, rn) + offset;
        return true;
    }

    /* 4. Load/Store Register Pair (LDP / STP / LDNP / STNP / LDPSW) */
    if ((insn & 0x3A000000u) == 0x28000000u) {
        uint32_t opc  = (insn >> 30) & 3u;
        uint32_t V    = (insn >> 26) & 1u;
        uint32_t mode = (insn >> 23) & 3u; /* 0=non-temp, 1=post, 2=offset, 3=pre */
        uint32_t L    = (insn >> 22) & 1u;
        int64_t  imm7 = sign_extend<7>((insn >> 15) & 0x7Fu);
        uint32_t rt2  = (insn >> 10) & 31u;
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        uint32_t elem_size = 0;
        if (V == 0) {
            if (opc == 0) {
                elem_size = 4;
            } else if (opc == 1 && L == 1) {
                elem_size           = 4;
                op.sign_extend_load = true;
                op.dest_is_64       = true;
            } else if (opc == 2) {
                elem_size = 8;
            } else {
                return false;
            }
        } else {
            op.is_simd = true;
            if (opc == 0)      elem_size = 4;
            else if (opc == 1) elem_size = 8;
            else if (opc == 2) elem_size = 16;
            else return false;
        }

        int64_t  disp = imm7 * static_cast<int64_t>(elem_size);
        uint64_t base = mc_get_gpr_sp(mc, rn);

        op.is_write      = (L == 0);
        op.kind          = op.is_write ? MemOpKind::PairStore : MemOpKind::PairLoad;
        op.elem_size     = elem_size;
        op.total_size    = elem_size * 2u;
        op.rn            = rn;
        op.rt            = rt;
        op.rt2           = rt2;
        op.ea            = (mode == 1) ? base : static_cast<uint64_t>(static_cast<int64_t>(base) + disp);
        op.has_writeback = (mode == 1 || mode == 3);
        op.new_rn        = static_cast<uint64_t>(static_cast<int64_t>(base) + disp);
        return true;
    }

    /* 5. LDAR / LDARB / LDARH / LDLAR* / STLR / STLRB / STLRH / STLLR* */
    if ((insn & 0x3FBF7C00u) == 0x089F7C00u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t L    = (insn >> 22) & 1u;
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        op.is_write   = (L == 0);
        op.kind       = op.is_write ? MemOpKind::SingleStore : MemOpKind::SingleLoad;
        op.acquire    = (L == 1);
        op.release    = (L == 0);
        op.elem_size  = 1u << size;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.ea         = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 6. LDAPR / LDAPRB / LDAPRH (ARMv8.3-RCPC) */
    if ((insn & 0x3FFFFC00u) == 0x38BFC000u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        op.kind       = MemOpKind::SingleLoad;
        op.acquire    = true;
        op.elem_size  = 1u << size;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.ea         = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 7. LDAPUR / STLUR (ARMv8.4-RCPC2 unscaled offset) */
    if ((insn & 0x3F200C00u) == 0x19000000u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t opc  = (insn >> 22) & 3u;
        int64_t  imm9 = sign_extend<9>((insn >> 12) & 0x1FFu);
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        if (opc == 0) {
            op.is_write = true;
            op.release  = true;
            op.kind     = MemOpKind::SingleStore;
        } else if (opc == 1) {
            op.acquire  = true;
            op.kind     = MemOpKind::SingleLoad;
        } else if (opc == 2 && size < 3) {
            op.acquire          = true;
            op.sign_extend_load = true;
            op.dest_is_64       = true;
            op.kind             = MemOpKind::SingleLoad;
        } else if (opc == 3 && size < 2) {
            op.acquire          = true;
            op.sign_extend_load = true;
            op.dest_is_64       = false;
            op.kind             = MemOpKind::SingleLoad;
        } else {
            return false;
        }
        op.elem_size  = 1u << size;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.ea         = static_cast<uint64_t>(static_cast<int64_t>(mc_get_gpr_sp(mc, rn)) + imm9);
        return true;
    }

    /* 8. LDXR / LDAXR / STXR / STLXR (single exclusive) */
    if ((insn & 0x3FA07C00u) == 0x08007C00u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t L    = (insn >> 22) & 1u;
        uint32_t rs   = (insn >> 16) & 31u;
        uint32_t o0   = (insn >> 15) & 1u;
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        op.is_write        = (L == 0);
        op.kind            = op.is_write ? MemOpKind::SingleStore : MemOpKind::SingleLoad;
        op.exclusive_store = (L == 0);
        op.acquire         = (L == 1 && o0 == 1);
        op.release         = (L == 0 && o0 == 1);
        op.elem_size       = 1u << size;
        op.total_size      = op.elem_size;
        op.rn              = rn;
        op.rt              = rt;
        op.rs              = rs;
        op.ea              = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 9. LDXP / LDAXP / STXP / STLXP (pair exclusive) */
    if ((insn & 0xBFA00000u) == 0x88200000u) {
        uint32_t sz  = (insn >> 30) & 1u;
        uint32_t L   = (insn >> 22) & 1u;
        uint32_t rs  = (insn >> 16) & 31u;
        uint32_t o0  = (insn >> 15) & 1u;
        uint32_t rt2 = (insn >> 10) & 31u;
        uint32_t rn  = (insn >> 5) & 31u;
        uint32_t rt  = insn & 31u;

        op.is_write        = (L == 0);
        op.kind            = op.is_write ? MemOpKind::PairStore : MemOpKind::PairLoad;
        op.exclusive_store = (L == 0);
        op.acquire         = (L == 1 && o0 == 1);
        op.release         = (L == 0 && o0 == 1);
        op.elem_size       = sz ? 8u : 4u;
        op.total_size      = op.elem_size * 2u;
        op.rn              = rn;
        op.rt              = rt;
        op.rt2             = rt2;
        op.rs              = rs;
        op.ea              = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 10. LSE Atomics: LDADD* / LDCLR* / LDEOR* / LDSET* / SWP* */
    if ((insn & 0x3B208C00u) == 0x38200000u || (insn & 0x3B20FC00u) == 0x38208000u) {
        uint32_t size   = (insn >> 30) & 3u;
        uint32_t A      = (insn >> 23) & 1u;
        uint32_t R      = (insn >> 22) & 1u;
        uint32_t rs     = (insn >> 16) & 31u;
        uint32_t is_swp = (insn >> 15) & 1u;
        uint32_t opc    = (insn >> 12) & 7u;
        uint32_t rn     = (insn >> 5) & 31u;
        uint32_t rt     = insn & 31u;

        op.kind       = MemOpKind::LseAtomic;
        op.is_write   = true;
        op.acquire    = (A != 0);
        op.release    = (R != 0);
        op.elem_size  = 1u << size;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.rs         = rs;
        op.lse_opc    = is_swp ? 8u : opc;
        op.ea         = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 11. LSE CAS / CASA / CASL / CASAL */
    if ((insn & 0x3FA07C00u) == 0x08A07C00u) {
        uint32_t size = (insn >> 30) & 3u;
        uint32_t L    = (insn >> 22) & 1u;
        uint32_t rs   = (insn >> 16) & 31u;
        uint32_t o0   = (insn >> 15) & 1u;
        uint32_t rn   = (insn >> 5) & 31u;
        uint32_t rt   = insn & 31u;

        op.kind       = MemOpKind::CasAtomic;
        op.is_write   = true;
        op.acquire    = (L != 0);
        op.release    = (o0 != 0);
        op.elem_size  = 1u << size;
        op.total_size = op.elem_size;
        op.rn         = rn;
        op.rt         = rt;
        op.rs         = rs;
        op.ea         = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 11b. LSE CASP / CASPA / CASPL / CASPAL (32-bit & 64-bit pair compare-and-swap) */
    if ((insn & 0xBFA07C00u) == 0x08207C00u) {
        uint32_t sz = (insn >> 30) & 1u;
        uint32_t L  = (insn >> 22) & 1u;
        uint32_t rs = (insn >> 16) & 31u;
        uint32_t o0 = (insn >> 15) & 1u;
        uint32_t rn = (insn >> 5) & 31u;
        uint32_t rt = insn & 31u;
        if ((rs & 1u) != 0 || (rt & 1u) != 0) return false;

        op.kind       = MemOpKind::CaspAtomic;
        op.is_write   = true;
        op.acquire    = (L != 0);
        op.release    = (o0 != 0);
        op.elem_size  = sz ? 8u : 4u;
        op.total_size = op.elem_size * 2u;
        op.rn         = rn;
        op.rt         = rt;
        op.rs         = rs;
        op.ea         = mc_get_gpr_sp(mc, rn);
        return true;
    }

    /* 12. DC ZVA, Xt (used by Darwin memset/bzero on split 16 KiB pages) */
    if ((insn & 0xFFFFFFE0u) == 0xD50B7420u) {
        uint32_t rt = insn & 31u;
        uint64_t mask = static_cast<uint64_t>(g_dczva_block_size) - 1ULL;
        op.kind       = MemOpKind::DcZva;
        op.is_write   = true;
        op.elem_size  = g_dczva_block_size;
        op.total_size = g_dczva_block_size;
        op.rt         = rt;
        op.ea         = mc_get_gpr_zr(mc, rt) & ~mask;
        return true;
    }

    /* 13. AdvSIMD Load/Store Multiple Structures (LD1..4 / ST1..4, no-offset & post-index)
     *     Heavily used by Windows 11 ntdll!memcpy / RtlCopyMemory / RtlZeroMemory. */
    if ((insn & 0xBFBF0000u) == 0x0C000000u || (insn & 0xBFA00000u) == 0x0C800000u) {
        const bool     post   = ((insn >> 23) & 1u) != 0;
        const uint32_t Q      = (insn >> 30) & 1u;
        const uint32_t L      = (insn >> 22) & 1u;
        const uint32_t rm     = (insn >> 16) & 31u;
        const uint32_t opcode = (insn >> 12) & 15u;
        const uint32_t size   = (insn >> 10) & 3u;
        const uint32_t rn     = (insn >> 5) & 31u;
        const uint32_t rt     = insn & 31u;

        uint8_t rpt = 0, selem = 0;
        switch (opcode) {
            case 0x7: rpt = 1; selem = 1; break; /* LD1/ST1 (1 reg) */
            case 0xA: rpt = 2; selem = 1; break; /* LD1/ST1 (2 regs) */
            case 0x6: rpt = 3; selem = 1; break; /* LD1/ST1 (3 regs) */
            case 0x2: rpt = 4; selem = 1; break; /* LD1/ST1 (4 regs) */
            case 0x8: rpt = 1; selem = 2; break; /* LD2/ST2 */
            case 0x4: rpt = 1; selem = 3; break; /* LD3/ST3 */
            case 0x0: rpt = 1; selem = 4; break; /* LD4/ST4 */
            default: return false;
        }
        if (size == 3 && Q == 0 && selem != 1) return false;

        const uint32_t datasize = Q ? 16u : 8u;
        const uint32_t esize    = 1u << size;
        const uint32_t total    = static_cast<uint32_t>(rpt) * static_cast<uint32_t>(selem) * datasize;
        const uint64_t base     = mc_get_gpr_sp(mc, rn);

        op.is_simd       = true;
        op.is_write      = (L == 0);
        op.kind          = op.is_write ? MemOpKind::SimdMultiStore : MemOpKind::SimdMultiLoad;
        op.elem_size     = esize;
        op.total_size    = total;
        op.rn            = rn;
        op.rt            = rt;
        op.simd_rpt      = rpt;
        op.simd_selem    = selem;
        op.simd_datasize = static_cast<uint8_t>(datasize);
        op.ea            = base;
        if (post) {
            op.has_writeback = true;
            op.new_rn        = base + ((rm == 31u) ? static_cast<uint64_t>(total) : mc_get_gpr_zr(mc, rm));
        }
        return true;
    }

    /* 14. AdvSIMD Load/Store Single Structure & Load-Replicate (LD1..4/ST1..4 lane, LD1R..LD4R) */
    if ((insn & 0xBF9F0000u) == 0x0D000000u || (insn & 0xBF800000u) == 0x0D800000u) {
        const bool     post  = ((insn >> 23) & 1u) != 0;
        const uint32_t Q     = (insn >> 30) & 1u;
        const uint32_t L     = (insn >> 22) & 1u;
        const uint32_t R     = (insn >> 21) & 1u;
        const uint32_t rm    = (insn >> 16) & 31u;
        const uint32_t op3   = (insn >> 13) & 7u;
        const uint32_t S     = (insn >> 12) & 1u;
        const uint32_t size  = (insn >> 10) & 3u;
        const uint32_t rn    = (insn >> 5) & 31u;
        const uint32_t rt    = insn & 31u;
        const uint32_t upper = op3 >> 1;
        const uint8_t  selem = static_cast<uint8_t>((((op3 & 1u) << 1) | R) + 1u);
        const uint64_t base  = mc_get_gpr_sp(mc, rn);

        if (upper == 3) {
            /* LD1R..LD4R (replicate) */
            if (L == 0 || S != 0) return false;
            const uint32_t esize = 1u << size;
            const uint32_t total = static_cast<uint32_t>(selem) * esize;
            op.is_simd       = true;
            op.is_write      = false;
            op.kind          = MemOpKind::SimdReplicateLoad;
            op.elem_size     = esize;
            op.total_size    = total;
            op.rn            = rn;
            op.rt            = rt;
            op.simd_selem    = selem;
            op.simd_datasize = Q ? 16u : 8u;
            op.ea            = base;
            if (post) {
                op.has_writeback = true;
                op.new_rn        = base + ((rm == 31u) ? static_cast<uint64_t>(total) : mc_get_gpr_zr(mc, rm));
            }
            return true;
        }

        uint32_t esize = 0;
        uint32_t lane  = 0;
        if (upper == 0) {
            esize = 1;
            lane  = (Q << 3) | (S << 2) | size;
        } else if (upper == 1) {
            if ((size & 1u) != 0) return false;
            esize = 2;
            lane  = (Q << 2) | (S << 1) | (size >> 1);
        } else if (upper == 2) {
            if (size == 0) {
                esize = 4;
                lane  = (Q << 1) | S;
            } else if (size == 1 && S == 0) {
                esize = 8;
                lane  = Q;
            } else {
                return false;
            }
        } else {
            return false;
        }

        const uint32_t total = static_cast<uint32_t>(selem) * esize;
        op.is_simd    = true;
        op.is_write   = (L == 0);
        op.kind       = op.is_write ? MemOpKind::SimdSingleStore : MemOpKind::SimdSingleLoad;
        op.elem_size  = esize;
        op.total_size = total;
        op.rn         = rn;
        op.rt         = rt;
        op.simd_selem = selem;
        op.simd_lane  = static_cast<uint8_t>(lane);
        op.ea         = base;
        if (post) {
            op.has_writeback = true;
            op.new_rn        = base + ((rm == 31u) ? static_cast<uint64_t>(total) : mc_get_gpr_zr(mc, rm));
        }
        return true;
    }

    return false;
}

uint64_t load_gpr_value_from_bytes(const uint8_t* src,
                                   uint32_t elem_size,
                                   bool sign_ext,
                                   bool dest_is_64) noexcept {
    if (!sign_ext) {
        switch (elem_size) {
            case 1: return *src;
            case 2: { uint16_t v; std::memcpy(&v, src, 2); return v; }
            case 4: { uint32_t v; std::memcpy(&v, src, 4); return v; }
            case 8: { uint64_t v; std::memcpy(&v, src, 8); return v; }
            default: return 0;
        }
    } else {
        int64_t sv = 0;
        switch (elem_size) {
            case 1: { int8_t  v; std::memcpy(&v, src, 1); sv = v; break; }
            case 2: { int16_t v; std::memcpy(&v, src, 2); sv = v; break; }
            case 4: { int32_t v; std::memcpy(&v, src, 4); sv = v; break; }
            default: return 0;
        }
        if (dest_is_64) {
            return static_cast<uint64_t>(sv);
        }
        /* Writing Wt zero-extends upper 32 bits of Xt */
        return static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(sv)));
    }
}

void store_gpr_value_to_bytes(uint8_t* dst, uint32_t elem_size, uint64_t val) noexcept {
    switch (elem_size) {
        case 1: { uint8_t  v = static_cast<uint8_t>(val);  std::memcpy(dst, &v, 1); break; }
        case 2: { uint16_t v = static_cast<uint16_t>(val); std::memcpy(dst, &v, 2); break; }
        case 4: { uint32_t v = static_cast<uint32_t>(val); std::memcpy(dst, &v, 4); break; }
        case 8: { std::memcpy(dst, &val, 8); break; }
        default: break;
    }
}

void load_simd_value_from_bytes(mcontext_t mc, uint32_t rt, const uint8_t* src, uint32_t elem_size) noexcept {
    __uint128_t tmp = 0;
    std::memcpy(&tmp, src, elem_size); /* Zero-extends B/H/S/D into 128-bit V register */
    mc->__ns.__v[rt] = tmp;
}

void store_simd_value_to_bytes(const mcontext_t mc, uint32_t rt, uint8_t* dst, uint32_t elem_size) noexcept {
    __uint128_t tmp = mc->__ns.__v[rt];
    std::memcpy(dst, &tmp, elem_size);
}

/* Execute decoded memory operation against a contiguous host backing buffer `backing`. */
bool execute_memop_on_backing(const DecodedMemOp& op, mcontext_t mc, uint8_t* backing) noexcept {
    if (op.kind == MemOpKind::PrefetchNop) {
        return true;
    }
    if (op.release) {
        std::atomic_thread_fence(std::memory_order_release);
    }

    switch (op.kind) {
        case MemOpKind::SingleLoad: {
            if (op.is_simd) {
                load_simd_value_from_bytes(mc, op.rt, backing, op.elem_size);
            } else {
                uint64_t val = load_gpr_value_from_bytes(backing, op.elem_size,
                                                         op.sign_extend_load, op.dest_is_64);
                mc_set_gpr_zr(mc, op.rt, val);
            }
            if (op.acquire) std::atomic_thread_fence(std::memory_order_acquire);
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::SingleStore: {
            if (op.is_simd) {
                store_simd_value_to_bytes(mc, op.rt, backing, op.elem_size);
            } else {
                store_gpr_value_to_bytes(backing, op.elem_size, mc_get_gpr_zr(mc, op.rt));
            }
            if (op.exclusive_store) {
                mc_set_gpr_zr(mc, op.rs, 0); /* Exclusive store succeeded */
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::PairLoad: {
            if (op.is_simd) {
                __uint128_t v1 = 0, v2 = 0;
                std::memcpy(&v1, backing, op.elem_size);
                std::memcpy(&v2, backing + op.elem_size, op.elem_size);
                mc->__ns.__v[op.rt]  = v1;
                mc->__ns.__v[op.rt2] = v2;
            } else {
                uint64_t v1 = load_gpr_value_from_bytes(backing, op.elem_size,
                                                        op.sign_extend_load, op.dest_is_64);
                uint64_t v2 = load_gpr_value_from_bytes(backing + op.elem_size, op.elem_size,
                                                        op.sign_extend_load, op.dest_is_64);
                mc_set_gpr_zr(mc, op.rt,  v1);
                mc_set_gpr_zr(mc, op.rt2, v2);
            }
            if (op.acquire) std::atomic_thread_fence(std::memory_order_acquire);
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::PairStore: {
            if (op.is_simd) {
                store_simd_value_to_bytes(mc, op.rt,  backing, op.elem_size);
                store_simd_value_to_bytes(mc, op.rt2, backing + op.elem_size, op.elem_size);
            } else {
                store_gpr_value_to_bytes(backing, op.elem_size, mc_get_gpr_zr(mc, op.rt));
                store_gpr_value_to_bytes(backing + op.elem_size, op.elem_size, mc_get_gpr_zr(mc, op.rt2));
            }
            if (op.exclusive_store) {
                mc_set_gpr_zr(mc, op.rs, 0);
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::LseAtomic: {
            auto run_lse = [&]<typename T>() {
                T* ptr = reinterpret_cast<T*>(backing);
                T arg  = static_cast<T>(mc_get_gpr_zr(mc, op.rs));
                T old  = 0;
                switch (op.lse_opc) {
                    case 0: old = __atomic_fetch_add(ptr, arg, __ATOMIC_SEQ_CST); break;
                    case 1: old = __atomic_fetch_and(ptr, static_cast<T>(~arg), __ATOMIC_SEQ_CST); break;
                    case 2: old = __atomic_fetch_xor(ptr, arg, __ATOMIC_SEQ_CST); break;
                    case 3: old = __atomic_fetch_or(ptr, arg, __ATOMIC_SEQ_CST); break;
                    case 8: old = __atomic_exchange_n(ptr, arg, __ATOMIC_SEQ_CST); break;
                    default: {
                        /* SMAX/SMIN/UMAX/UMIN via CAS loop */
                        old = __atomic_load_n(ptr, __ATOMIC_RELAXED);
                        for (;;) {
                            T next = old;
                            using ST = std::make_signed_t<T>;
                            if (op.lse_opc == 4)      next = (static_cast<ST>(old) > static_cast<ST>(arg)) ? old : arg;
                            else if (op.lse_opc == 5) next = (static_cast<ST>(old) < static_cast<ST>(arg)) ? old : arg;
                            else if (op.lse_opc == 6) next = (old > arg) ? old : arg;
                            else if (op.lse_opc == 7) next = (old < arg) ? old : arg;
                            if (__atomic_compare_exchange_n(ptr, &old, next, false,
                                                            __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
                                break;
                            }
                        }
                        break;
                    }
                }
                mc_set_gpr_zr(mc, op.rt, static_cast<uint64_t>(old));
            };
            switch (op.elem_size) {
                case 1: run_lse.template operator()<uint8_t>();  return true;
                case 2: run_lse.template operator()<uint16_t>(); return true;
                case 4: run_lse.template operator()<uint32_t>(); return true;
                case 8: run_lse.template operator()<uint64_t>(); return true;
                default: return false;
            }
        }
        case MemOpKind::CasAtomic: {
            auto run_cas = [&]<typename T>() {
                T* ptr      = reinterpret_cast<T*>(backing);
                T expected  = static_cast<T>(mc_get_gpr_zr(mc, op.rs));
                T desired   = static_cast<T>(mc_get_gpr_zr(mc, op.rt));
                __atomic_compare_exchange_n(ptr, &expected, desired, false,
                                            __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                mc_set_gpr_zr(mc, op.rs, static_cast<uint64_t>(expected));
            };
            switch (op.elem_size) {
                case 1: run_cas.template operator()<uint8_t>();  return true;
                case 2: run_cas.template operator()<uint16_t>(); return true;
                case 4: run_cas.template operator()<uint32_t>(); return true;
                case 8: run_cas.template operator()<uint64_t>(); return true;
                default: return false;
            }
        }
        case MemOpKind::CaspAtomic: {
            if (op.elem_size == 4u) {
                if ((reinterpret_cast<uintptr_t>(backing) & 7u) != 0) return false;
                uint64_t expected =
                    static_cast<uint64_t>(static_cast<uint32_t>(mc_get_gpr_zr(mc, op.rs))) |
                    (static_cast<uint64_t>(static_cast<uint32_t>(mc_get_gpr_zr(mc, op.rs + 1u))) << 32);
                uint64_t desired =
                    static_cast<uint64_t>(static_cast<uint32_t>(mc_get_gpr_zr(mc, op.rt))) |
                    (static_cast<uint64_t>(static_cast<uint32_t>(mc_get_gpr_zr(mc, op.rt + 1u))) << 32);
                __atomic_compare_exchange_n(reinterpret_cast<uint64_t*>(backing), &expected, desired,
                                            false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
                mc_set_gpr_zr(mc, op.rs, static_cast<uint32_t>(expected));
                mc_set_gpr_zr(mc, op.rs + 1u, static_cast<uint32_t>(expected >> 32));
                return true;
            }
            if (op.elem_size == 8u) {
                if ((reinterpret_cast<uintptr_t>(backing) & 15u) != 0) return false;
                register uint64_t r0 __asm__("x0") = mc_get_gpr_zr(mc, op.rs);
                register uint64_t r1 __asm__("x1") = mc_get_gpr_zr(mc, op.rs + 1u);
                register uint64_t r2 __asm__("x2") = mc_get_gpr_zr(mc, op.rt);
                register uint64_t r3 __asm__("x3") = mc_get_gpr_zr(mc, op.rt + 1u);
                register uint64_t r4 __asm__("x4") = reinterpret_cast<uint64_t>(backing);
                __asm__ volatile("caspal x0, x1, x2, x3, [x4]"
                                 : "+r"(r0), "+r"(r1)
                                 : "r"(r2), "r"(r3), "r"(r4)
                                 : "memory");
                mc_set_gpr_zr(mc, op.rs, r0);
                mc_set_gpr_zr(mc, op.rs + 1u, r1);
                return true;
            }
            return false;
        }
        case MemOpKind::DcZva: {
            std::memset(backing, 0, op.total_size);
            return true;
        }
        case MemOpKind::SimdMultiLoad: {
            uint8_t regs_data[4][16]{}; /* Zero-initialized -> auto zero-extends Q==0 (8B) into 128b V */
            const uint32_t elements = op.simd_datasize / op.elem_size;
            uint32_t offs = 0;
            for (uint32_t r = 0; r < op.simd_rpt; ++r) {
                for (uint32_t e = 0; e < elements; ++e) {
                    for (uint32_t s = 0; s < op.simd_selem; ++s) {
                        std::memcpy(&regs_data[r + s][e * op.elem_size], backing + offs, op.elem_size);
                        offs += op.elem_size;
                    }
                }
            }
            const uint32_t nregs = static_cast<uint32_t>(op.simd_rpt) * static_cast<uint32_t>(op.simd_selem);
            for (uint32_t k = 0; k < nregs; ++k) {
                __uint128_t tmp = 0;
                std::memcpy(&tmp, regs_data[k], 16);
                mc->__ns.__v[(op.rt + k) & 31u] = tmp;
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::SimdMultiStore: {
            uint8_t regs_data[4][16]{};
            const uint32_t nregs = static_cast<uint32_t>(op.simd_rpt) * static_cast<uint32_t>(op.simd_selem);
            for (uint32_t k = 0; k < nregs; ++k) {
                __uint128_t tmp = mc->__ns.__v[(op.rt + k) & 31u];
                std::memcpy(regs_data[k], &tmp, 16);
            }
            const uint32_t elements = op.simd_datasize / op.elem_size;
            uint32_t offs = 0;
            for (uint32_t r = 0; r < op.simd_rpt; ++r) {
                for (uint32_t e = 0; e < elements; ++e) {
                    for (uint32_t s = 0; s < op.simd_selem; ++s) {
                        std::memcpy(backing + offs, &regs_data[r + s][e * op.elem_size], op.elem_size);
                        offs += op.elem_size;
                    }
                }
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::SimdSingleLoad: {
            for (uint32_t s = 0; s < op.simd_selem; ++s) {
                uint8_t reg_bytes[16];
                __uint128_t cur = mc->__ns.__v[(op.rt + s) & 31u];
                std::memcpy(reg_bytes, &cur, 16);
                std::memcpy(reg_bytes + static_cast<uint32_t>(op.simd_lane) * op.elem_size,
                            backing + s * op.elem_size, op.elem_size);
                std::memcpy(&cur, reg_bytes, 16);
                mc->__ns.__v[(op.rt + s) & 31u] = cur;
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::SimdSingleStore: {
            for (uint32_t s = 0; s < op.simd_selem; ++s) {
                uint8_t reg_bytes[16];
                __uint128_t cur = mc->__ns.__v[(op.rt + s) & 31u];
                std::memcpy(reg_bytes, &cur, 16);
                std::memcpy(backing + s * op.elem_size,
                            reg_bytes + static_cast<uint32_t>(op.simd_lane) * op.elem_size,
                            op.elem_size);
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        case MemOpKind::SimdReplicateLoad: {
            const uint32_t elements = op.simd_datasize / op.elem_size;
            for (uint32_t s = 0; s < op.simd_selem; ++s) {
                uint8_t reg_bytes[16]{}; /* Zero-initialized -> auto zero-extends Q==0 into 128b V */
                for (uint32_t e = 0; e < elements; ++e) {
                    std::memcpy(reg_bytes + e * op.elem_size, backing + s * op.elem_size, op.elem_size);
                }
                __uint128_t cur = 0;
                std::memcpy(&cur, reg_bytes, 16);
                mc->__ns.__v[(op.rt + s) & 31u] = cur;
            }
            if (op.has_writeback) mc_set_gpr_sp(mc, op.rn, op.new_rn);
            return true;
        }
        default:
            return false;
    }
}

/* =========================================================================
 * Guest Register Snapshot Recovery & Signal Redirect Helpers
 * ========================================================================= */

void extract_guest_regs_from_mc(const mcontext_t mc,
                                const ThreadState* ts,
                                uint64_t guest_pc,
                                const PcMapEntry* pcmap,
                                a64jit_regs_t& regs) noexcept {
    std::memset(&regs, 0, sizeof(regs));
    for (int i = 0; i < 29; ++i) {
        regs.x[i] = mc->__ss.__x[i];
    }
    regs.x[29] = mc_get_fp(mc);
    regs.x[30] = mc_get_lr(mc);
    regs.x[18] = ts->teb; /* Virtual guest Windows TEB */

    /* Restore any scratch register spilled by the translator at this host_pc */
    if (pcmap) {
        if (pcmap->spill_reg0 < 31 && pcmap->spill_reg0 != 18) {
            regs.x[pcmap->spill_reg0] = ts->spill_0;
        }
        if (pcmap->spill_reg1 < 31 && pcmap->spill_reg1 != 18) {
            regs.x[pcmap->spill_reg1] = ts->spill_1;
        }
    }

    regs.sp   = mc_get_sp(mc);
    regs.pc   = guest_pc;
    regs.nzcv = static_cast<uint64_t>(mc->__ss.__cpsr & 0xF0000000u);
    std::memcpy(regs.v, mc->__ns.__v, sizeof(regs.v));
    regs.fpcr = mc->__ns.__fpcr;
    regs.fpsr = mc->__ns.__fpsr;
}

/* Apply (possibly mutated) guest regs to mcontext and redirect sigreturn into
 * _a64jit_ibtc_lookup (which is 100% async-signal-safe and requires zero locks!). */
void apply_regs_and_redirect_ibtc(mcontext_t mc,
                                  ThreadState* ts,
                                  const a64jit_regs_t& regs) noexcept {
    ts->ex_size         = 0; /* Exception dispatch / NtContinue clears exclusive monitor */
    ts->teb             = regs.x[18];
    ts->spill_x16       = regs.x[16];
    ts->spill_x17       = regs.x[17];
    ts->target_guest_pc = regs.pc;

    for (int i = 0; i < 29; ++i) {
        if (i == 16 || i == 17 || i == 18) continue;
        mc->__ss.__x[i] = regs.x[i];
    }
    mc->__ss.__x[16] = reinterpret_cast<uint64_t>(ts);
    mc->__ss.__x[17] = 0;
    mc_set_fp(mc, regs.x[29]);
    mc_set_lr(mc, regs.x[30]);
    mc_set_sp(mc, regs.sp);
    mc->__ss.__cpsr = (mc->__ss.__cpsr & 0x0FFFFFFFu) |
                      static_cast<uint32_t>(regs.nzcv & 0xF0000000u);
    std::memcpy(mc->__ns.__v, regs.v, sizeof(regs.v));
    mc->__ns.__fpcr = regs.fpcr;
    mc->__ns.__fpsr = regs.fpsr;

    mc_set_pc(mc, reinterpret_cast<uint64_t>(&a64jit_ibtc_lookup));
}

void redirect_sigreturn_to_exit(mcontext_t mc,
                                ThreadState* ts,
                                const a64jit_regs_t& regs,
                                int exit_code,
                                bool preserve_existing_code) noexcept {
    if (ts->active_frame) {
        if (ts->active_frame->regs) {
            *ts->active_frame->regs = regs;
        }
        if (!preserve_existing_code || !ts->active_frame->exit_requested) {
            ts->active_frame->exit_requested = 1;
            ts->active_frame->exit_code      = exit_code;
        }
    }
    mc->__ss.__x[16] = reinterpret_cast<uint64_t>(ts);
    mc_set_pc(mc, reinterpret_cast<uint64_t>(&a64jit_exit_asm));
}

/* Forward a guest exception from the signal handler to exception_fn */
void forward_guest_exception(mcontext_t mc,
                             ThreadState* ts,
                             uint32_t exc_code,
                             uint64_t fault_addr,
                             int is_write,
                             int is_exec,
                             uint64_t guest_pc,
                             const PcMapEntry* pcmap) noexcept {
    a64jit_regs_t regs;
    extract_guest_regs_from_mc(mc, ts, guest_pc, pcmap, regs);

    a64jit_exception_fn fn = ts->exception_fn ? ts->exception_fn
                                              : g_global_exception_fn.load(std::memory_order_acquire);
    int res = A64JIT_EXC_UNHANDLED;
    if (fn) {
        /* Note: temporarily clear in_guest while inside user C++ exception callback */
        ts->in_guest = 0;
        res = fn(ts, exc_code, fault_addr, is_write, is_exec, &regs, ts->user_data);
        ts->in_guest = 1;
    }

    if (res == A64JIT_EXC_EXIT_RUN || (ts->active_frame && ts->active_frame->exit_requested)) {
        redirect_sigreturn_to_exit(mc, ts, regs, 0, true);
        return;
    }
    if (res == A64JIT_EXC_CONTINUE) {
        apply_regs_and_redirect_ibtc(mc, ts, regs);
        return;
    }

    /* Unhandled exception: cleanly unwind a64jit_run() with negative error */
    redirect_sigreturn_to_exit(mc, ts, regs, -EFAULT, false);
}

/* =========================================================================
 * Self-Healing Hardware-x18 XNU Timer-IRQ Preemption Recovery
 *
 * Matches the exact 4-insn translator spill sequence:
 *   +0x0: mrs x18, tpidrro_el0              // 0xD53BD072
 *   +0x4: and x18, x18, #~7                 // 0x927DF252
 *   +0x8: ldr x18, [x18, #g_ts_tsd_offset]  // 0xF9400252 | ((ts_off>>3)<<10)
 *   +0xC: str xT,  [x18, #spill_off]        // 0xF9000240 | ((spill_off>>3)<<10) | regT
 *   +0x10: mrs xT, tpidrro_el0              // IRQ-safe from here onward!
 * ========================================================================= */
bool try_recover_x18_timer_irq(mcontext_t mc, ThreadState* ts, uint64_t host_pc) noexcept {
    if (mc->__ss.__x[18] != 0) return false;

    uint32_t insn = *reinterpret_cast<const uint32_t*>(host_pc);
    uint32_t expected_ldr = A64JIT_INSN_LDR_X18_TS_BASE | ((g_ts_tsd_offset >> 3) << 10);

    /* Case 1A: Fault at +0x8 (`ldr x18, [x18, #g_ts_tsd_offset]`) */
    if (insn == expected_ldr) {
        uint32_t next_insn = *reinterpret_cast<const uint32_t*>(host_pc + 4);
        if ((next_insn & A64JIT_INSN_STR_X18_SPILL_MASK) == A64JIT_INSN_STR_X18_SPILL_MATCH) {
            uint32_t rt        = next_insn & 0x1Fu;
            uint32_t spill_off = ((next_insn >> 10) & 0xFFFu) << 3;
            if (spill_off + sizeof(uint64_t) <= sizeof(ThreadState)) {
                uint64_t val = mc_get_gpr_zr(mc, rt);
                std::memcpy(reinterpret_cast<uint8_t*>(ts) + spill_off, &val, sizeof(val));
                mc_set_pc(mc, host_pc + 8);
                g_a64jit_stats.x18_irq_recoveries.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
    }

    /* Case 1B: Fault at +0xC (`str xT, [x18, #spill_off]`) */
    if ((insn & A64JIT_INSN_STR_X18_SPILL_MASK) == A64JIT_INSN_STR_X18_SPILL_MATCH) {
        uint32_t rt        = insn & 0x1Fu;
        uint32_t spill_off = ((insn >> 10) & 0xFFFu) << 3;
        if (spill_off + sizeof(uint64_t) <= sizeof(ThreadState)) {
            uint64_t val = mc_get_gpr_zr(mc, rt);
            std::memcpy(reinterpret_cast<uint8_t*>(ts) + spill_off, &val, sizeof(val));
            mc_set_pc(mc, host_pc + 4);
            g_a64jit_stats.x18_irq_recoveries.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    return false;
}

/* =========================================================================
 * 0x7FFE0000 (KUSER_SHARED_DATA) Fault Emulation
 * ========================================================================= */
bool try_emulate_kusd_fault(mcontext_t mc,
                            ThreadState* ts,
                            uint64_t host_pc,
                            uint64_t far,
                            bool is_write,
                            bool in_jit) noexcept {
    void* kusd = g_kusd_rw.load(std::memory_order_acquire);
    if (!kusd) return false;
    const uint64_t guest_far = a64jit_host_to_guest_va(far);
    if (guest_far < A64JIT_KUSD_GUEST_BASE || guest_far >= A64JIT_KUSD_GUEST_BASE + A64JIT_KUSD_GUEST_SIZE) {
        return false;
    }
    if (is_write) {
        /* KUSER_SHARED_DATA is read-only to user mode on Windows */
        return false;
    }

    uint32_t insn = *reinterpret_cast<const uint32_t*>(host_pc);
    DecodedMemOp op;
    if (!decode_arm64_memop(insn, mc, op)) {
        return false;
    }
    if (op.is_write) {
        return false;
    }
    if (op.kind == MemOpKind::PrefetchNop) {
        mc_set_pc(mc, host_pc + 4);
        g_a64jit_stats.kusd_faults.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    /* Validate entire access lies within [0x7FFE0000, 0x7FFE1000) */
    const uint64_t guest_ea = a64jit_host_to_guest_va(op.ea);
    if (guest_ea < A64JIT_KUSD_GUEST_BASE ||
        guest_ea + op.total_size > A64JIT_KUSD_GUEST_BASE + A64JIT_KUSD_GUEST_SIZE ||
        guest_ea + op.total_size < guest_ea) {
        return false;
    }

    /* Capture base register BEFORE execute_memop_on_backing in case rt == rn */
    const uint64_t rn_val = (op.rn < 31u) ? mc_get_gpr_sp(mc, op.rn) : 0ULL;

    uint8_t* backing = static_cast<uint8_t*>(kusd) + (guest_ea - A64JIT_KUSD_GUEST_BASE);
    if (!execute_memop_on_backing(op, mc, backing)) {
        return false;
    }

    mc_set_pc(mc, host_pc + 4);
    g_a64jit_stats.kusd_faults.fetch_add(1, std::memory_order_relaxed);
    record_kusd_trace(guest_ea, insn, rn_val);

    /* Record dynamic hot KUSD load site for inline fast-path re-optimization
     * (both GPR loads including post/pre-index #0 like ntdll/ucrtbase!wcslen,
     * and SIMD LDR/LDUR/LD1 loads like ntdll!RtlCopyMemory 0x4cdf74a0).
     * Skip when WOW64 redirected op.ea into [g_wow32_base, +4G). */
    const bool kusd_hot_gpr =
        (op.ea == guest_ea && op.kind == MemOpKind::SingleLoad && !op.is_simd &&
         (!op.has_writeback || op.new_rn == rn_val) &&
         op.rn < 31u && op.rn != 18u && op.rt < 31u && op.rt != 18u);
    const bool kusd_hot_simd =
        (op.ea == guest_ea && op.is_simd && op.rn < 31u && op.rn != 18u && op.ea == rn_val &&
         ((op.kind == MemOpKind::SingleLoad && !op.has_writeback) ||
          (op.kind == MemOpKind::SimdMultiLoad && op.simd_selem == 1u)));
    if (in_jit && ts && ts->ibtc_table && (kusd_hot_gpr || kusd_hot_simd) && rn_val != 0ULL) {
        BlockEntry* blk = nullptr;
        uint64_t guest_pc = 0;
        PcMapEntry pcmap{};
        if (a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap) &&
            blk && blk->valid &&
            pcmap.spill_reg0 == 0xFFu && pcmap.spill_reg1 == 0xFFu) {
            /* SIMD/LD1 dynamic fast-path is 4 KiB page-guarded across [0x7FFE0000, 0x7FFE1000),
             * so streaming post-index pointers (0x7FFE0000 -> 0x7FFE0010 -> ...) share one base key. */
            const uint64_t record_base = kusd_hot_simd ? A64JIT_KUSD_GUEST_BASE : rn_val;
            HotKusdEntry& slot = g_hot_kusd[hot_kusd_index(guest_pc)];
            uint64_t prev_gpc = slot.guest_pc.load(std::memory_order_acquire);
            uint32_t new_hits = 0;
            if (prev_gpc == guest_pc) {
                if (slot.base_va.load(std::memory_order_relaxed) == record_base) {
                    new_hits = slot.hits.fetch_add(1, std::memory_order_relaxed) + 1u;
                }
            } else {
                slot.base_va.store(record_base, std::memory_order_relaxed);
                slot.hits.store(1u, std::memory_order_relaxed);
                slot.guest_pc.store(guest_pc, std::memory_order_release);
                new_hits = 1u;
            }

            /* On 2nd hit (all loads in a loop body were recorded on iter 1), schedule
             * host-stack invalidation & re-translation of `blk` via a64jit_slow_dispatch! */
            if (new_hits == 2u && ts->pending_kusd_reopt_pc == 0ULL) {
                const uint64_t next_gpc = guest_pc + 4ULL;
                ts->pending_kusd_reopt_pc = blk->guest_pc;
                uint64_t ibtc_idx = ((next_gpc >> 2) ^ (next_gpc >> 16)) & ts->ibtc_mask;
                std::atomic_ref<uint64_t>(ts->ibtc_table[ibtc_idx].guest_pc)
                    .store(0, std::memory_order_release);
                a64jit_regs_t regs;
                extract_guest_regs_from_mc(mc, ts, next_gpc, &pcmap, regs);
                apply_regs_and_redirect_ibtc(mc, ts, regs);
            }
        }
    }

    return true;
}

/* =========================================================================
 * 4 KiB-on-16 KiB Split-Page & PAGE_GUARD Fault Resolution
 * Returns:
 *   0 -> not a tracked shadow VM page (fall through to general AV)
 *   1 -> emulated in-place and host_pc advanced += 4 (signal handled!)
 *   2 -> PAGE_GUARD triggered (one-shot cleared; caller delivers GUARD_PAGE_VIOLATION)
 *   3 -> 4 KiB sub-page permission denied (caller delivers ACCESS_VIOLATION)
 * ========================================================================= */
int handle_shadow_vm_fault(mcontext_t mc,
                           uint64_t host_pc,
                           uint64_t far,
                           bool is_write,
                           uint64_t* out_fault_addr) noexcept {
    uint32_t insn = *reinterpret_cast<const uint32_t*>(host_pc);
    DecodedMemOp op;
    bool decoded = decode_arm64_memop(insn, mc, op);

    const uint64_t wb               = g_wow32_base.load(std::memory_order_relaxed);
    const uint64_t raw_access_start = decoded ? op.ea : far;
    const uint64_t guest_far        = a64jit_host_to_guest_va(far);
    const uint64_t access_start     = a64jit_host_to_guest_va(raw_access_start);
    const uint32_t access_size      = (decoded && op.total_size > 0) ? op.total_size : 1u;
    const bool     op_is_write      = decoded ? op.is_write : is_write;
    /* Safety net for any unrewritten guest load/store targeting [0x10000, 4 GiB) in WOW64 mode */
    const bool     unrewritten_low32 =
        (wb != 0ULL && decoded && raw_access_start >= 0x10000ULL && raw_access_start < 0x100000000ULL);

    if (decoded && op.kind == MemOpKind::PrefetchNop) {
        mc_set_pc(mc, host_pc + 4);
        return 1;
    }

    uint64_t first_gpage = access_start & kGuestPageMask;
    uint64_t last_gpage  = (access_start + access_size - 1ULL) & kGuestPageMask;

    SpinLockGuard lock(g_vm_lock);

    /* Inspect every 4 KiB guest page overlapped by [access_start, access_start + access_size) */
    bool any_tracked = false;
    bool hit_guard   = false;
    bool denied      = false;
    uint64_t report_addr = guest_far;

    for (uint64_t gp = first_gpage; ; gp += kGuestPageSize) {
        uint64_t hp = gp & kHostPageMask;
        uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);

        auto it = g_vm_pages.find(hp);
        if (it != g_vm_pages.end() && (it->second.present_mask & (1u << sub))) {
            any_tracked = true;
            uint8_t prot = it->second.sub_prot[sub];

            if (prot & A64JIT_PROT_GUARD) {
                /* One-shot PAGE_GUARD: clear GUARD bit and re-sync host 16K mprotect immediately */
                it->second.sub_prot[sub] = static_cast<uint8_t>(prot & ~A64JIT_PROT_GUARD);
                sync_host_page_locked(it->second);
                hit_guard = true;
                report_addr = (gp == first_gpage) ? access_start : gp;
            } else {
                bool allowed = op_is_write ? ((prot & A64JIT_PROT_WRITE) != 0)
                                           : ((prot & A64JIT_PROT_READ) != 0);
                if (!allowed) {
                    denied = true;
                    report_addr = (gp == first_gpage) ? access_start : gp;
                    it->second.reserve_split_hits = 0;
                }
            }
        } else if (uint8_t uprot = 0; find_uniform_range_locked(gp, &uprot)) {
            bool allowed = op_is_write ? ((uprot & A64JIT_PROT_WRITE) != 0)
                                       : ((uprot & A64JIT_PROT_READ) != 0);
            if (!allowed) {
                any_tracked = true;
                denied = true;
                report_addr = (gp == first_gpage) ? access_start : gp;
            } else if (unrewritten_low32) {
                any_tracked = true;
            }
        } else if (unrewritten_low32) {
            /* Unmapped 32-bit guest page -> must report AV, not read host memory */
            denied = true;
            report_addr = (gp == first_gpage) ? access_start : gp;
        }
        if (gp == last_gpage) break;
    }

    if (!any_tracked) {
        return 0;
    }

    if (hit_guard) {
        g_a64jit_stats.guard_faults.fetch_add(1, std::memory_order_relaxed);
        if (out_fault_addr) *out_fault_addr = report_addr;
        return 2;
    }

    if (denied) {
        if (out_fault_addr) *out_fault_addr = report_addr;
        return 3;
    }

    /* Access IS permitted by every overlapped 4 KiB sub-page -> emulate! */
    if (!decoded) {
        if (out_fault_addr) *out_fault_addr = guest_far;
        return 3;
    }

    uint64_t first_hpage = access_start & kHostPageMask;
    uint64_t last_hpage  = (access_start + access_size - 1ULL) & kHostPageMask;

    if (first_hpage == last_hpage) {
        auto it = g_vm_pages.find(first_hpage);
        if (it == g_vm_pages.end()) {
            if (unrewritten_low32) {
                if (!execute_memop_on_backing(op, mc, reinterpret_cast<uint8_t*>(wb + access_start))) {
                    return 3;
                }
            } else {
                return 0;
            }
        } else {
            HostPageEntry& e = it->second;
            record_split_trace(first_hpage, e.sub_prot, insn);
            uint64_t off = access_start - first_hpage;

            if (e.alias_va != 0) {
                uint8_t* backing = reinterpret_cast<uint8_t*>(e.alias_va) + off;
                if (!execute_memop_on_backing(op, mc, backing)) {
                    return 3;
                }
            } else {
                /* Fallback when mach_vm_remap alias wasn't available */
                const uint64_t host_hp = a64jit_guest_to_host_va(first_hpage);
                const uint64_t host_ea = a64jit_guest_to_host_va(access_start);
                int temp_prot = op_is_write ? (PROT_READ | PROT_WRITE) : PROT_READ;
                if (mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, temp_prot) != 0) {
                    return 3;
                }
                bool ok = execute_memop_on_backing(op, mc, reinterpret_cast<uint8_t*>(host_ea));
                mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, e.host_prot);
                if (!ok) return 3;
            }
            /* Adaptive hot-heap promotion: if a PROT_NONE 16 KiB host page contains ONLY
             * committed RW sub-pages + uncommitted RESERVE siblings (no GUARD, no NONE, no RO)
             * and absorbs >=64 consecutive valid accesses (e.g. ntdll _HEAP 8K/12K headers),
             * promote its hardware protection to RW to eliminate SIGBUS emulation storms. */
            if (e.host_prot == PROT_NONE && !e.reserve_relaxed) {
                bool has_res = false, clean_rw_only = true;
                for (int i = 0; i < 4; ++i) {
                    if (!(e.present_mask & (1u << i))) continue;
                    uint8_t sp = e.sub_prot[i];
                    if (sp == A64JIT_PROT_RESERVE) {
                        has_res = true;
                    } else if ((sp & A64JIT_PROT_GUARD) || sp == A64JIT_PROT_NONE ||
                               !(sp & A64JIT_PROT_WRITE)) {
                        clean_rw_only = false;
                        break;
                    }
                }
                if (has_res && clean_rw_only && ++e.reserve_split_hits >= 64u) {
                    e.reserve_relaxed = 1u;
                    int target = compute_host_prot(e);
                    if (target == (PROT_READ | PROT_WRITE) &&
                        mprotect(reinterpret_cast<void*>(a64jit_guest_to_host_va(e.host_page_va)),
                                 kHostPageSize, target) == 0) {
                        e.host_prot = target;
                    }
                }
            }
        }
    } else {
        /* Rare cross-16 KiB host page straddling access: gather/scatter via temporary buffer
         * (up to 64 bytes for LD1/ST1 {v0..v3}). */
        if (op.kind == MemOpKind::LseAtomic || op.kind == MemOpKind::CasAtomic ||
            op.kind == MemOpKind::CaspAtomic || access_size > 64) {
            return 3;
        }
        uint8_t tmp[64]{};
        auto get_page_ptr = [&](uint64_t hp) -> uint8_t* {
            auto it = g_vm_pages.find(hp);
            if (it == g_vm_pages.end()) return reinterpret_cast<uint8_t*>(a64jit_guest_to_host_va(hp));
            if (it->second.alias_va != 0) return reinterpret_cast<uint8_t*>(it->second.alias_va);
            return reinterpret_cast<uint8_t*>(a64jit_guest_to_host_va(hp));
        };
        uint8_t* p0 = get_page_ptr(first_hpage);
        uint8_t* p1 = get_page_ptr(last_hpage);
        uint64_t off0 = access_start - first_hpage;
        uint64_t len0 = kHostPageSize - off0;
        uint64_t len1 = access_size - len0;

        if (!op_is_write) {
            std::memcpy(tmp, p0 + off0, len0);
            std::memcpy(tmp + len0, p1, len1);
            if (!execute_memop_on_backing(op, mc, tmp)) return 3;
        } else {
            if (!execute_memop_on_backing(op, mc, tmp)) return 3;
            std::memcpy(p0 + off0, tmp, len0);
            std::memcpy(p1, tmp + len0, len1);
        }
    }

    mc_set_pc(mc, host_pc + 4);
    g_a64jit_stats.split_page_emulations.fetch_add(1, std::memory_order_relaxed);
    return 1;
}

/* =========================================================================
 * Chaining non-JIT signals back to previous handler / SIG_DFL
 * ========================================================================= */
void chain_previous_signal(int sig, siginfo_t* info, void* uctx) {
    struct sigaction* prev = nullptr;
    switch (sig) {
        case SIGBUS:  prev = &g_prev_sigbus;  break;
        case SIGSEGV: prev = &g_prev_sigsegv; break;
        case SIGILL:  prev = &g_prev_sigill;  break;
        case SIGTRAP: prev = &g_prev_sigtrap; break;
        default: break;
    }
    if (prev) {
        if ((prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) {
            prev->sa_sigaction(sig, info, uctx);
            return;
        }
        if (!(prev->sa_flags & SA_SIGINFO) &&
            prev->sa_handler != SIG_DFL &&
            prev->sa_handler != SIG_IGN) {
            prev->sa_handler(sig);
            return;
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* =========================================================================
 * Master macOS ARM64 Signal Handler (SIGBUS / SIGSEGV / SIGILL / SIGTRAP)
 * ========================================================================= */
void a64jit_signal_handler(int sig, siginfo_t* info, void* uctx) {
    auto* uc = static_cast<ucontext_t*>(uctx);
    if (!uc || !uc->uc_mcontext) {
        chain_previous_signal(sig, info, uctx);
        return;
    }

    mcontext_t mc      = uc->uc_mcontext;
    uint64_t   host_pc = mc_get_pc(mc);
    uint64_t   far     = mc->__es.__far;
    uint32_t   esr     = mc->__es.__esr;
    uint32_t   ec      = (esr >> 26) & 0x3Fu;
    uint32_t   dfsc    = esr & 0x3Fu;

    ThreadState* ts = a64jit_get_current_ts_fast();
    const bool in_jit = (ts != nullptr && ts->in_guest != 0 && a64jit_codecache_is_jit_pc(host_pc));
    if (!in_jit) {
        /* Host C++ kernel code may access guest memory on a 4K-on-16K split host page
         * (e.g. .data sharing a 16 KiB host page with .rdata) or read 0x7FFE0000 KUSD.
         * Transparently emulate allowed split-page / KUSD accesses, leaving real faults
         * and PAGE_GUARD untouched for normal host handling. */
        if ((sig == SIGBUS || sig == SIGSEGV) && (ec == 0x24u || ec == 0x25u) && dfsc != 0x21u) {
            bool is_write = ((esr >> 6) & 1u) != 0;
            if (try_emulate_kusd_fault(mc, ts, host_pc, far, is_write, false)) {
                return;
            }
            /* Only emulate split-page accesses that are strictly allowed (do not consume PAGE_GUARD
             * or swallow real host bugs). Peek shadow VM safely first. */
            uint32_t insn = *reinterpret_cast<const uint32_t*>(host_pc);
            DecodedMemOp op;
            if (decode_arm64_memop(insn, mc, op) && op.kind != MemOpKind::Invalid) {
                uint64_t a0 = a64jit_host_to_guest_va(op.ea);
                uint32_t sz = op.total_size ? op.total_size : 1u;
                uint64_t gp0 = a0 & kGuestPageMask;
                uint64_t gp1 = (a0 + sz - 1ULL) & kGuestPageMask;
                bool tracked = false;
                bool all_allowed = true;
                {
                    SpinLockGuard lock(g_vm_lock);
                    for (uint64_t gp = gp0; ; gp += kGuestPageSize) {
                        auto it = g_vm_pages.find(gp & kHostPageMask);
                        uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);
                        if (it != g_vm_pages.end() && (it->second.present_mask & (1u << sub))) {
                            tracked = true;
                            uint8_t p = it->second.sub_prot[sub];
                            if ((p & A64JIT_PROT_GUARD) ||
                                !(p & (op.is_write ? A64JIT_PROT_WRITE : A64JIT_PROT_READ))) {
                                all_allowed = false;
                                break;
                            }
                        }
                        if (gp == gp1) break;
                    }
                }
                if (tracked && all_allowed &&
                    handle_shadow_vm_fault(mc, host_pc, far, is_write, nullptr) == 1) {
                    return;
                }
            }
        }
        chain_previous_signal(sig, info, uctx);
        return;
    }

    if (sig == SIGBUS || sig == SIGSEGV) {
        /* 1. Highest priority: self-healing hw-x18 XNU timer-IRQ recovery */
        if (try_recover_x18_timer_irq(mc, ts, host_pc)) {
            return;
        }

        bool is_data_abort = (ec == 0x24u || ec == 0x25u);
        bool is_insn_abort = (ec == 0x20u || ec == 0x21u);
        bool is_write      = is_data_abort && (((esr >> 6) & 1u) != 0);

        const uint64_t guest_far = a64jit_host_to_guest_va(far);

        /* 2. 0x7FFE0000 KUSER_SHARED_DATA emulation */
        if (is_data_abort && try_emulate_kusd_fault(mc, ts, host_pc, far, is_write, true)) {
            return;
        }

        /* 3. 4 KiB-on-16 KiB shadow VM (PAGE_GUARD, mixed-perm split pages & WOW64 low-VA safety net) */
        if (is_data_abort && dfsc != 0x21u) {
            uint64_t vm_fault_addr = guest_far;
            int vm_rc = handle_shadow_vm_fault(mc, host_pc, far, is_write, &vm_fault_addr);
            if (vm_rc == 1) {
                return; /* Emulated transparently! */
            }
            if (vm_rc == 2) {
                /* PAGE_GUARD triggered (GUARD bit already cleared!) */
                BlockEntry* blk = nullptr;
                uint64_t guest_pc = 0;
                PcMapEntry pcmap{};
                bool mapped = a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap);
                forward_guest_exception(mc, ts,
                                        A64JIT_STATUS_GUARD_PAGE_VIOLATION,
                                        vm_fault_addr,
                                        is_write ? 1 : 0,
                                        0,
                                        guest_pc,
                                        mapped ? &pcmap : nullptr);
                return;
            }
            if (vm_rc == 3) {
                BlockEntry* blk = nullptr;
                uint64_t guest_pc = 0;
                PcMapEntry pcmap{};
                bool mapped = a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap);
                forward_guest_exception(mc, ts,
                                        A64JIT_STATUS_ACCESS_VIOLATION,
                                        vm_fault_addr,
                                        is_write ? 1 : 0,
                                        0,
                                        guest_pc,
                                        mapped ? &pcmap : nullptr);
                return;
            }
        }

        /* 4. General guest memory / alignment fault forwarding */
        BlockEntry* blk = nullptr;
        uint64_t guest_pc = 0;
        PcMapEntry pcmap{};
        bool mapped = a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap);

        uint32_t exc_code = (dfsc == 0x21u || ec == 0x26u)
                                ? A64JIT_STATUS_DATATYPE_MISALIGNMENT
                                : A64JIT_STATUS_ACCESS_VIOLATION;
        forward_guest_exception(mc, ts,
                                exc_code,
                                guest_far,
                                is_write ? 1 : 0,
                                is_insn_abort ? 1 : 0,
                                guest_pc,
                                mapped ? &pcmap : nullptr);
        return;
    }

    if (sig == SIGILL) {
        BlockEntry* blk = nullptr;
        uint64_t guest_pc = 0;
        PcMapEntry pcmap{};
        bool mapped = a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap);

        uint32_t exc_code = (ec == 0x18u) ? A64JIT_STATUS_PRIVILEGED_INSTRUCTION
                                          : A64JIT_STATUS_ILLEGAL_INSTRUCTION;
        forward_guest_exception(mc, ts,
                                exc_code,
                                guest_pc,
                                0, 0,
                                guest_pc,
                                mapped ? &pcmap : nullptr);
        return;
    }

    if (sig == SIGTRAP) {
        BlockEntry* blk = nullptr;
        uint64_t guest_pc = 0;
        PcMapEntry pcmap{};
        bool mapped = a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap);
        forward_guest_exception(mc, ts,
                                A64JIT_STATUS_BREAKPOINT,
                                guest_pc,
                                0, 0,
                                guest_pc,
                                mapped ? &pcmap : nullptr);
        return;
    }

    chain_previous_signal(sig, info, uctx);
}

/* =========================================================================
 * Helper: Resolve target_pc with exec-permission checks & exception loop
 * ========================================================================= */
BlockEntry* resolve_target_block(ThreadState* ts, uint64_t pc, void* caller_patch_site = nullptr) {
    for (;;) {
        if (ts->active_frame && ts->active_frame->exit_requested) {
            return nullptr;
        }

        uint32_t exc_code = 0;
        uint64_t page_end = (pc & kGuestPageMask) + kGuestPageSize;
        bool exec_ok = true;

        if (pc == 0 || (pc & 3ULL) != 0 || pc < 0x10000ULL) {
            exec_ok  = false;
            exc_code = ((pc & 3ULL) != 0) ? A64JIT_STATUS_DATATYPE_MISALIGNMENT
                                          : A64JIT_STATUS_ACCESS_VIOLATION;
        } else if (!a64jit_vm_check_exec(pc, &page_end, &exc_code)) {
            exec_ok = false;
        }

        if (!exec_ok) {
            caller_patch_site = nullptr; /* Exception redirected PC; never patch stale site */
            a64jit_regs_t* regs = ts->current_regs;
            if (regs) {
                regs->pc    = pc;
                regs->x[18] = ts->teb;
            }
            a64jit_exception_fn fn = ts->exception_fn
                                         ? ts->exception_fn
                                         : g_global_exception_fn.load(std::memory_order_acquire);
            int res = A64JIT_EXC_UNHANDLED;
            if (fn && regs) {
                res = fn(ts, exc_code, pc, 0, 1, regs, ts->user_data);
            }
            if (regs) {
                ts->teb = regs->x[18];
                pthread_setspecific(g_teb_key, reinterpret_cast<void*>(ts->teb));
            }
            if (res == A64JIT_EXC_EXIT_RUN || (ts->active_frame && ts->active_frame->exit_requested)) {
                if (ts->active_frame && !ts->active_frame->exit_requested) {
                    ts->active_frame->exit_requested = 1;
                    ts->active_frame->exit_code      = 0;
                }
                return nullptr;
            }
            if (res == A64JIT_EXC_CONTINUE && regs) {
                pc = regs->pc;
                continue;
            }
            if (ts->active_frame) {
                ts->active_frame->exit_requested = 1;
                ts->active_frame->exit_code      = -EFAULT;
            }
            return nullptr;
        }

        BlockEntry* blk = a64jit_codecache_get_or_compile_checked(ts, pc, page_end, caller_patch_site);
        if (!blk) {
            if (ts->active_frame) {
                ts->active_frame->exit_requested = 1;
                ts->active_frame->exit_code      = -ENOMEM;
            }
            return nullptr;
        }
        return blk;
    }
}

/* Per-OS-thread sigaltstack destructor (invoked automatically on OS thread exit).
 * Note: On Darwin/XNU, sigaltstack(SS_DISABLE) STILL validates ss_size >= MINSIGSTKSZ,
 * so we must preserve cur.ss_sp and cur.ss_size when disabling! */
void altstack_pthread_destructor(void* ptr) {
    if (!ptr) return;
    stack_t cur{};
    if (sigaltstack(nullptr, &cur) == 0 && cur.ss_sp == ptr) {
        stack_t dis = cur;
        dis.ss_flags = SS_DISABLE;
        if (dis.ss_size < MINSIGSTKSZ) {
            dis.ss_size = kSigAltStackSize;
        }
        if (sigaltstack(&dis, nullptr) != 0) {
            /* Never unmap an active sigaltstack */
            return;
        }
    }
    munmap(ptr, kSigAltStackSize);
}

/* Ensure current OS thread has an alternate signal stack >= 64 KiB */
void ensure_thread_sigaltstack(ThreadState* /*ts*/) {
    if (pthread_getspecific(g_altstack_key) != nullptr) {
        return;
    }
    stack_t cur{};
    if (sigaltstack(nullptr, &cur) == 0 &&
        !(cur.ss_flags & SS_DISABLE) &&
        cur.ss_size >= 65536) {
        return;
    }
    void* mem = mmap(nullptr, kSigAltStackSize,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON,
                     -1, 0);
    if (mem == MAP_FAILED) return;

    stack_t ss{};
    ss.ss_sp    = mem;
    ss.ss_size  = kSigAltStackSize;
    ss.ss_flags = 0;
    if (sigaltstack(&ss, nullptr) == 0) {
        pthread_setspecific(g_altstack_key, mem);
    } else {
        munmap(mem, kSigAltStackSize);
    }
}

bool verify_tsd_direct_offset(pthread_key_t key, uint32_t* out_offset) {
    void* sentinel = reinterpret_cast<void*>(0x13579BDF2468ACE0ULL ^ (static_cast<uint64_t>(key) << 4));
    void* prev     = pthread_getspecific(key);
    if (pthread_setspecific(key, sentinel) != 0) {
        return false;
    }

    uint64_t tpidrro = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
    uint64_t base = tpidrro & ~7ULL;

    uint32_t candidate = static_cast<uint32_t>(key) * 8u;
    void* direct_val = *reinterpret_cast<void* const*>(base + candidate);
    bool matched = (direct_val == sentinel);

    if (!matched) {
        /* Defensive fallback scan in case a future macOS changes TSD header offset */
        for (uint32_t slot = 0; slot < 1024; ++slot) {
            if (*reinterpret_cast<void* const*>(base + slot * 8u) == sentinel) {
                candidate = slot * 8u;
                matched   = true;
                break;
            }
        }
    }

    pthread_setspecific(key, prev);
    if (!matched || candidate >= 32760u || (candidate & 7u) != 0) {
        return false;
    }
    *out_offset = candidate;
    return true;
}

} // namespace

/* =========================================================================
 * Runtime Internal Helpers (declared in a64jit_internal.hpp)
 * ========================================================================= */

void a64jit_runtime_register_thread(ThreadState* ts) {
    if (!ts) return;
    std::lock_guard<std::mutex> lock(g_threads_mutex);
    g_threads.push_back(ts);
}

void a64jit_runtime_unregister_thread(ThreadState* ts) {
    if (!ts) return;
    std::lock_guard<std::mutex> lock(g_threads_mutex);
    auto it = std::find(g_threads.begin(), g_threads.end(), ts);
    if (it != g_threads.end()) {
        g_threads.erase(it);
    }
}

void a64jit_runtime_invalidate_ibtc_range_all(uint64_t addr, size_t size) {
    if (size == 0) return;
    uint64_t start = addr;
    uint64_t end   = (addr + size > addr) ? (addr + size) : UINT64_MAX;

    std::lock_guard<std::mutex> lock(g_threads_mutex);
    for (ThreadState* ts : g_threads) {
        if (!ts) continue;
        for (uint32_t i = 0; i < A64JIT_RAS_ENTRIES; ++i) {
            auto gpc_ref = std::atomic_ref<uint64_t>(ts->ras[i].guest_pc);
            uint64_t gpc = gpc_ref.load(std::memory_order_acquire);
            if (gpc >= start && gpc < end) {
                gpc_ref.store(0, std::memory_order_release);
            }
        }
        if (!ts->ibtc_table) continue;
        for (uint32_t i = 0; i < A64JIT_IBTC_ENTRIES; ++i) {
            auto gpc_ref = std::atomic_ref<uint64_t>(ts->ibtc_table[i].guest_pc);
            uint64_t gpc = gpc_ref.load(std::memory_order_acquire);
            if (gpc >= start && gpc < end) {
                /* Only zero guest_pc (leaving host_indirect_entry valid for lock-free readers) */
                gpc_ref.store(0, std::memory_order_release);
            }
        }
    }
}

bool a64jit_signal_try_extract_regs(void* ucontext_ptr, a64jit_regs_t* out_regs, bool allow_mid_insn) noexcept {
    if (!ucontext_ptr || !out_regs) return false;
    auto* uc = static_cast<ucontext_t*>(ucontext_ptr);
    if (!uc->uc_mcontext) return false;
    mcontext_t mc = uc->uc_mcontext;
    const uint64_t host_pc = mc_get_pc(mc);

    ThreadState* ts = a64jit_get_current_ts_fast();
    if (!ts || ts->in_guest == 0 || !a64jit_codecache_is_jit_pc(host_pc)) return false;

    BlockEntry* blk = nullptr;
    uint64_t guest_pc = 0;
    PcMapEntry pcmap{};
    if (!a64jit_codecache_lookup_host_pc(host_pc, &blk, &guest_pc, &pcmap) || !blk) return false;

    if (!allow_mid_insn) {
        const uint32_t host_off = static_cast<uint32_t>(host_pc - reinterpret_cast<uintptr_t>(blk->host_code));
        if (host_off < A64JIT_BLOCK_DIRECT_OFFSET) return false;
        if (pcmap.host_byte_off() != host_off) return false;
        if (pcmap.spill_reg0 != 0xFFu || pcmap.spill_reg1 != 0xFFu) return false;
        /* Accept exact instruction boundaries before any spill/side-effect (normal, x18/LL-SC, PC-rel).
         * Exclude BRANCH_STUB so BL return preludes with live x16/x17 spills are never resumed mid-restore. */
        if (pcmap.flags == A64JIT_PCMAP_BRANCH_STUB) return false;
    }

    extract_guest_regs_from_mc(mc, ts, guest_pc, &pcmap, *out_regs);
    return true;
}

void a64jit_signal_apply_regs(void* ucontext_ptr, const a64jit_regs_t* regs) noexcept {
    if (!ucontext_ptr || !regs) return;
    auto* uc = static_cast<ucontext_t*>(ucontext_ptr);
    if (!uc->uc_mcontext) return;
    ThreadState* ts = a64jit_get_current_ts_fast();
    if (!ts) return;
    apply_regs_and_redirect_ibtc(uc->uc_mcontext, ts, *regs);
}

void a64jit_runtime_invalidate_ibtc_pcs_all(const uint64_t* pcs, size_t count) {
    if (!pcs || count == 0) return;
    if (count > 4096u) {
        a64jit_runtime_flush_ibtc_all();
        return;
    }
    std::lock_guard<std::mutex> lock(g_threads_mutex);
    for (ThreadState* ts : g_threads) {
        if (!ts) continue;
        /* Clear 64-entry shadow RAS (1 KiB) on any SMC invalidation so stale host_ret is never popped */
        for (uint32_t i = 0; i < A64JIT_RAS_ENTRIES; ++i) {
            std::atomic_ref<uint64_t>(ts->ras[i].guest_pc).store(0, std::memory_order_release);
        }
        if (!ts->ibtc_table) continue;
        const uint64_t mask = ts->ibtc_mask;
        for (size_t i = 0; i < count; ++i) {
            const uint64_t gpc = pcs[i];
            const uint64_t idx = ((gpc >> 2) ^ (gpc >> 16)) & mask;
            auto gpc_ref = std::atomic_ref<uint64_t>(ts->ibtc_table[idx].guest_pc);
            if (gpc_ref.load(std::memory_order_acquire) == gpc) {
                gpc_ref.store(0, std::memory_order_release);
            }
        }
    }
}

void a64jit_runtime_flush_ibtc_all(void) {
    std::lock_guard<std::mutex> lock(g_threads_mutex);
    for (ThreadState* ts : g_threads) {
        if (!ts) continue;
        for (uint32_t i = 0; i < A64JIT_RAS_ENTRIES; ++i) {
            std::atomic_ref<uint64_t>(ts->ras[i].guest_pc).store(0, std::memory_order_release);
        }
        if (!ts->ibtc_table) continue;
        for (uint32_t i = 0; i < A64JIT_IBTC_ENTRIES; ++i) {
            std::atomic_ref<uint64_t>(ts->ibtc_table[i].guest_pc)
                .store(0, std::memory_order_release);
        }
    }
}

bool a64jit_vm_check_exec(uint64_t guest_pc,
                          uint64_t* out_page_end,
                          uint32_t* out_exc_code) {
    const uint64_t gpage = guest_pc & kGuestPageMask;
    if (out_page_end) *out_page_end = gpage + kGuestPageSize;
    if (out_exc_code) *out_exc_code = 0;

    /* 512-entry lock-free thread-local exec-page cache (2 MiB coverage, zero g_vm_lock on hit;
     * keyed by g_vm_exec_generation so routine RW heap commits never wipe the exec cache!) */
    struct ExecPageCacheEntry {
        uint64_t gpage{UINT64_MAX};
        uint64_t gen{0};
    };
    static thread_local ExecPageCacheEntry tl_exec_cache[512];
    const uint32_t slot_idx = static_cast<uint32_t>(((gpage >> 12) ^ (gpage >> 21)) & 511u);
    const uint64_t cur_gen  = g_vm_exec_generation.load(std::memory_order_acquire);
    if (tl_exec_cache[slot_idx].gpage == gpage && tl_exec_cache[slot_idx].gen == cur_gen) {
        return true;
    }

    const uint64_t hpage = gpage & kHostPageMask;
    const uint32_t sub   = static_cast<uint32_t>((gpage >> 12) & 3u);

    SpinLockGuard lock(g_vm_lock);
    const uint64_t locked_gen = g_vm_exec_generation.load(std::memory_order_relaxed);
    auto it = g_vm_pages.find(hpage);
    if (it == g_vm_pages.end() || !(it->second.present_mask & (1u << sub))) {
        uint8_t uprot = 0;
        if (find_uniform_range_locked(gpage, &uprot)) {
            if (uprot == A64JIT_PROT_NONE || uprot == A64JIT_PROT_RESERVE) {
                if (out_exc_code) *out_exc_code = A64JIT_STATUS_ACCESS_VIOLATION;
                return false;
            }
            tl_exec_cache[slot_idx].gpage = gpage;
            tl_exec_cache[slot_idx].gen   = locked_gen;
            return true;
        }
        /* Unregistered guest address: never let the translator dereference unmapped memory
         * (e.g. truncated 32-bit PC in __PAGEZERO or wild jump) and crash the host. */
        const uint64_t wb = g_wow32_base.load(std::memory_order_relaxed);
        if (gpage < 0x10000ULL || (wb == 0ULL && gpage < 0x100000000ULL)) {
            if (out_exc_code) *out_exc_code = A64JIT_STATUS_ACCESS_VIOLATION;
            return false;
        }
        const uint64_t host_pg = a64jit_guest_to_host_va(gpage) & kHostPageMask;
        mach_vm_address_t reg_addr = host_pg;
        mach_vm_size_t reg_size = 0;
        vm_region_basic_info_data_64_t info{};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_vm_region(mach_task_self(), &reg_addr, &reg_size,
                                          VM_REGION_BASIC_INFO_64,
                                          reinterpret_cast<vm_region_info_t>(&info), &count, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || reg_addr > host_pg || !(info.protection & VM_PROT_READ)) {
            if (out_exc_code) *out_exc_code = A64JIT_STATUS_ACCESS_VIOLATION;
            return false;
        }
        /* Readable unregistered memory (e.g. standalone unit tests without a64jit_vm_register) */
        tl_exec_cache[slot_idx].gpage = gpage;
        tl_exec_cache[slot_idx].gen   = locked_gen;
        return true;
    }

    uint8_t prot = it->second.sub_prot[sub];
    if (prot & A64JIT_PROT_GUARD) {
        /* One-shot PAGE_GUARD on execute */
        it->second.sub_prot[sub] = static_cast<uint8_t>(prot & ~A64JIT_PROT_GUARD);
        sync_host_page_locked(it->second);
        g_vm_generation.fetch_add(1, std::memory_order_release);
        g_vm_exec_generation.fetch_add(1, std::memory_order_release);
        g_a64jit_stats.guard_faults.fetch_add(1, std::memory_order_relaxed);
        if (out_exc_code) *out_exc_code = A64JIT_STATUS_GUARD_PAGE_VIOLATION;
        return false;
    }
    if (prot == A64JIT_PROT_NONE || prot == A64JIT_PROT_RESERVE) {
        if (out_exc_code) *out_exc_code = A64JIT_STATUS_ACCESS_VIOLATION;
        return false;
    }
    tl_exec_cache[slot_idx].gpage = gpage;
    tl_exec_cache[slot_idx].gen   = locked_gen;
    return true;
}

uint64_t a64jit_lookup_hot_kusd_base(uint64_t guest_pc) {
    if (guest_pc == 0ULL) return 0ULL;
    const HotKusdEntry& slot = g_hot_kusd[hot_kusd_index(guest_pc)];
    if (slot.guest_pc.load(std::memory_order_acquire) != guest_pc) {
        return 0ULL;
    }
    if (slot.hits.load(std::memory_order_relaxed) == 0u) {
        return 0ULL;
    }
    return slot.base_va.load(std::memory_order_relaxed);
}

/* =========================================================================
 * C++ Dispatchers Called from a64_trampoline.S
 * ========================================================================= */

extern "C" {

void* a64jit_slow_dispatch(ThreadState* ts) {
    if (!ts) return nullptr;
    g_a64jit_stats.ibtc_misses.fetch_add(1, std::memory_order_relaxed);

    if (ts->pending_kusd_reopt_pc != 0ULL) {
        uint64_t reopt_pc = ts->pending_kusd_reopt_pc;
        ts->pending_kusd_reopt_pc = 0ULL;
        a64jit_codecache_invalidate_range(reopt_pc, 4u);
    }

    uint64_t target_pc = ts->target_guest_pc;
    BlockEntry* blk = resolve_target_block(ts, target_pc, nullptr);
    if (!blk) return nullptr;

    a64jit_ibtc_insert(ts, blk->guest_pc, blk->host_indirect_entry());
    /* Thread is already in write_protect=1 exec mode (restored by a64jit_run / ~JitWriteGuard) */
    return blk->host_indirect_entry();
}

void* a64jit_resolve_chain(ThreadState* ts) {
    if (!ts) return nullptr;

    void*    patch_site = ts->chain_patch_site;
    uint64_t target_pc  = ts->target_guest_pc;

    /* Fused compile + incoming-chain patch inside ONE JitWriteGuard window! */
    BlockEntry* blk = resolve_target_block(ts, target_pc, patch_site);
    if (!blk) return nullptr;

    return blk->host_indirect_entry();
}

void* a64jit_handle_svc(ThreadState* ts) {
    if (!ts || !ts->current_regs) return nullptr;

    ts->ex_size = 0; /* SVC boundary clears architectural exclusive monitor */
    g_a64jit_stats.syscalls.fetch_add(1, std::memory_order_relaxed);

    uint16_t ssn = static_cast<uint16_t>(ts->svc_ssn & 0xFFFFu);
    a64jit_regs_t* regs = ts->current_regs;
    regs->x[18] = ts->teb;

    a64jit_syscall_fn fn = ts->syscall_fn
                               ? ts->syscall_fn
                               : g_global_syscall_fn.load(std::memory_order_acquire);
    if (fn) {
        fn(ts, ssn, regs, ts->user_data);
    }

    /* Sync TEB in case syscall_fn mutated regs->x[18] (e.g. NtContinue) */
    ts->teb = regs->x[18];
    pthread_setspecific(g_teb_key, reinterpret_cast<void*>(ts->teb));

    if (ts->active_frame && ts->active_frame->exit_requested) {
        return nullptr;
    }

    /* Fast path: check per-thread IBTC to avoid taking any locks on hot syscalls */
    uint64_t next_pc = regs->pc;
    if (ts->ibtc_table && next_pc != 0) {
        uint64_t idx = ((next_pc >> 2) ^ (next_pc >> 16)) & ts->ibtc_mask;
        IbtcEntry& e = ts->ibtc_table[idx];
        uint64_t cached_gpc = std::atomic_ref<uint64_t>(e.guest_pc).load(std::memory_order_acquire);
        if (cached_gpc == next_pc) {
            uint64_t cached_host = std::atomic_ref<uint64_t>(e.host_indirect_entry)
                                       .load(std::memory_order_acquire);
            if (cached_host != 0) {
                return reinterpret_cast<void*>(cached_host);
            }
        }
    }

    BlockEntry* blk = resolve_target_block(ts, next_pc, nullptr);
    if (!blk) return nullptr;

    a64jit_ibtc_insert(ts, blk->guest_pc, blk->host_indirect_entry());
    return blk->host_indirect_entry();
}

void* a64jit_handle_brk(ThreadState* ts) {
    if (!ts || !ts->current_regs) return nullptr;

    ts->ex_size = 0; /* BRK exception clears architectural exclusive monitor */
    uint16_t imm16 = static_cast<uint16_t>(ts->svc_ssn & 0xFFFFu);
    a64jit_regs_t* regs = ts->current_regs;
    regs->x[18] = ts->teb;

    a64jit_exception_fn fn = ts->exception_fn
                                 ? ts->exception_fn
                                 : g_global_exception_fn.load(std::memory_order_acquire);
    int res = A64JIT_EXC_UNHANDLED;
    if (fn) {
        res = fn(ts, A64JIT_STATUS_BREAKPOINT, static_cast<uint64_t>(imm16),
                 0, 0, regs, ts->user_data);
    }

    ts->teb = regs->x[18];
    pthread_setspecific(g_teb_key, reinterpret_cast<void*>(ts->teb));

    if (res == A64JIT_EXC_EXIT_RUN || (ts->active_frame && ts->active_frame->exit_requested)) {
        if (ts->active_frame && !ts->active_frame->exit_requested) {
            ts->active_frame->exit_requested = 1;
            ts->active_frame->exit_code      = 0;
        }
        return nullptr;
    }
    if (res != A64JIT_EXC_CONTINUE) {
        if (ts->active_frame) {
            ts->active_frame->exit_requested = 1;
            ts->active_frame->exit_code      = -EFAULT;
        }
        return nullptr;
    }

    BlockEntry* blk = resolve_target_block(ts, regs->pc, nullptr);
    if (!blk) return nullptr;

    return blk->host_indirect_entry();
}

/* =========================================================================
 * Public C API (declared in a64jit.h)
 * ========================================================================= */

int a64jit_global_init(void) {
    if (g_initialized.load(std::memory_order_acquire)) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(g_init_mutex);
    if (g_initialized.load(std::memory_order_relaxed)) {
        return 0;
    }

    if (pthread_key_create(&g_ts_key, nullptr) != 0) {
        return -EAGAIN;
    }
    if (pthread_key_create(&g_teb_key, nullptr) != 0) {
        return -EAGAIN;
    }
    if (pthread_key_create(&g_altstack_key, altstack_pthread_destructor) != 0) {
        return -EAGAIN;
    }

    if (!verify_tsd_direct_offset(g_ts_key, &g_ts_tsd_offset) ||
        !verify_tsd_direct_offset(g_teb_key, &g_teb_tsd_offset)) {
        return -ENOTSUP;
    }

    /* Query DC ZVA block size via dczid_el0 (readable from EL0 on Apple Silicon) */
    {
        uint64_t dczid = 0;
        __asm__ volatile("mrs %0, dczid_el0" : "=r"(dczid));
        if (((dczid >> 4) & 1u) == 0) {
            uint32_t bs = static_cast<uint32_t>(dczid & 0xFu);
            if (bs <= 9u) {
                g_dczva_block_size = 4u << bs;
            }
        }
    }

    /* Construct architecturally valid synthetic CTR_EL0 from host cachelinesize */
    uint64_t cacheline = 64;
    size_t cl_sz = sizeof(cacheline);
    if (sysctlbyname("hw.cachelinesize", &cacheline, &cl_sz, nullptr, 0) == 0 && cacheline >= 16) {
        uint32_t dmin = 0;
        uint64_t words = cacheline >> 2;
        while ((1ULL << dmin) < words && dmin < 15) ++dmin;
        uint32_t imin = 4u; /* 64B icache line */
        g_synthetic_ctr_el0 = (1u << 31) | (dmin << 24) | (dmin << 20) |
                              (dmin << 16) | (3u << 14) | imin;
    } else {
        g_synthetic_ctr_el0 = 0x8444C004u;
    }

    int cc_rc = a64jit_codecache_init();
    if (cc_rc != 0) {
        return cc_rc;
    }

    /* Install macOS signal handlers with SA_SIGINFO | SA_ONSTACK | SA_NODEFER
     * (SA_NODEFER allows nested split-page emulation if exception_fn touches guest memory) */
    struct sigaction sa{};
    sa.sa_sigaction = a64jit_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;

    if (sigaction(SIGBUS,  &sa, &g_prev_sigbus)  != 0) return -errno;
    if (sigaction(SIGSEGV, &sa, &g_prev_sigsegv) != 0) return -errno;
    if (sigaction(SIGILL,  &sa, &g_prev_sigill)  != 0) return -errno;
    if (sigaction(SIGTRAP, &sa, &g_prev_sigtrap) != 0) return -errno;

    if (const char* env = std::getenv("POCKETNT_JIT_STATS"); env && env[0] && env[0] != '0') {
        g_jit_stats_enabled = true;
        std::atexit(a64jit_dump_stats_if_enabled);
    }

    g_initialized.store(true, std::memory_order_release);
    return 0;
}

void a64jit_set_kusd(void* rw_page_4k) {
    void* prev = g_kusd_rw.exchange(rw_page_4k, std::memory_order_acq_rel);
    if (prev != rw_page_4k) {
        clear_hot_kusd_table();
        if (g_initialized.load(std::memory_order_acquire) &&
            g_a64jit_stats.blocks_compiled.load(std::memory_order_relaxed) > 0) {
            a64jit_codecache_flush_all();
        }
    }
}

void* a64jit_get_kusd(void) {
    return g_kusd_rw.load(std::memory_order_acquire);
}

void a64jit_set_wow32_base(uint64_t host_base) {
    uint64_t prev = g_wow32_base.exchange(host_base, std::memory_order_acq_rel);
    if (prev != host_base) {
        if (g_initialized.load(std::memory_order_acquire) &&
            g_a64jit_stats.blocks_compiled.load(std::memory_order_relaxed) > 0) {
            a64jit_codecache_flush_all();
        }
    }
}

uint64_t a64jit_get_wow32_base(void) {
    return g_wow32_base.load(std::memory_order_acquire);
}

void a64jit_set_global_syscall_handler(a64jit_syscall_fn fn) {
    g_global_syscall_fn.store(fn, std::memory_order_release);
}

void a64jit_set_global_exception_handler(a64jit_exception_fn fn) {
    g_global_exception_fn.store(fn, std::memory_order_release);
}

a64jit_thread_t* a64jit_thread_create(uint64_t teb_va,
                                      a64jit_syscall_fn syscall_fn,
                                      a64jit_exception_fn exception_fn,
                                      void* user_data) {
    if (!g_initialized.load(std::memory_order_acquire)) {
        if (a64jit_global_init() != 0) {
            return nullptr;
        }
    }

    auto* ts = new (std::nothrow) ThreadState();
    if (!ts) return nullptr;
    std::memset(ts, 0, sizeof(ThreadState));

    ts->teb            = teb_va;
    ts->fn_ibtc_lookup = reinterpret_cast<void*>(&a64jit_ibtc_lookup);
    ts->fn_chain_miss  = reinterpret_cast<void*>(&a64jit_chain_miss);
    ts->fn_svc_stub    = reinterpret_cast<void*>(&a64jit_svc_stub);
    ts->fn_brk_stub    = reinterpret_cast<void*>(&a64jit_brk_stub);
    ts->syscall_fn     = syscall_fn;
    ts->exception_fn   = exception_fn;
    ts->user_data      = user_data;

    a64jit_ibtc_init(ts);
    if (!ts->ibtc_table) {
        delete ts;
        return nullptr;
    }

    a64jit_runtime_register_thread(ts);
    return ts;
}

void a64jit_thread_destroy(a64jit_thread_t* thread) {
    if (!thread) return;
    a64jit_runtime_unregister_thread(thread);
    a64jit_ibtc_destroy(thread);
    delete thread;
}

void a64jit_thread_set_teb(a64jit_thread_t* thread, uint64_t teb_va) {
    if (!thread) return;
    thread->teb = teb_va;
    if (thread->current_regs) {
        thread->current_regs->x[18] = teb_va;
    }
    if (g_initialized.load(std::memory_order_acquire) &&
        pthread_getspecific(g_ts_key) == thread) {
        pthread_setspecific(g_teb_key, reinterpret_cast<void*>(teb_va));
    }
}

uint64_t a64jit_thread_get_teb(const a64jit_thread_t* thread) {
    return thread ? thread->teb : 0;
}

void* a64jit_thread_get_user_data(const a64jit_thread_t* thread) {
    return thread ? thread->user_data : nullptr;
}

void a64jit_thread_set_user_data(a64jit_thread_t* thread, void* user_data) {
    if (thread) thread->user_data = user_data;
}

a64jit_thread_t* a64jit_current_thread(void) {
    if (!g_initialized.load(std::memory_order_acquire)) return nullptr;
    return static_cast<a64jit_thread_t*>(pthread_getspecific(g_ts_key));
}

int a64jit_run(a64jit_thread_t* thread, a64jit_regs_t* regs) {
    if (!thread || !regs) return -EINVAL;

    if (!g_initialized.load(std::memory_order_acquire)) {
        int rc = a64jit_global_init();
        if (rc != 0) return rc;
    }

    ensure_thread_sigaltstack(thread);

    /* Save prior OS thread TSD bindings when entering outermost frame */
    bool is_outermost = (thread->nesting_depth == 0);
    void* prev_ts_tsd  = nullptr;
    void* prev_teb_tsd = nullptr;
    if (is_outermost) {
        prev_ts_tsd  = pthread_getspecific(g_ts_key);
        prev_teb_tsd = pthread_getspecific(g_teb_key);
    }

    /* TEB synchronization per a64jit.h contract */
    if (regs->x[18] == 0) {
        regs->x[18] = thread->teb;
    } else {
        thread->teb = regs->x[18];
    }

    pthread_setspecific(g_ts_key, thread);
    pthread_setspecific(g_teb_key, reinterpret_cast<void*>(thread->teb));

    /* Push reentrant RunFrame on host C++ stack */
    RunFrame frame{};
    frame.prev           = thread->active_frame;
    frame.regs           = regs;
    frame.saved_host_sp  = thread->host_sp;
    frame.saved_host_fp  = thread->host_fp;
    frame.exit_requested = 0;
    frame.exit_code      = 0;

    a64jit_regs_t* prev_regs = thread->current_regs;
    thread->active_frame     = &frame;
    thread->current_regs     = regs;
    thread->ex_size          = 0; /* Clean exclusive monitor across run/callback boundary */
    thread->nesting_depth++;

    BlockEntry* entry_blk = resolve_target_block(thread, regs->pc);
    if (entry_blk && !frame.exit_requested) {
        pthread_jit_write_protect_np(1);
        a64jit_enter_asm(thread, entry_blk->host_indirect_entry());
    }

    /* Sync TEB snapshot and unwind RunFrame */
    regs->x[18] = thread->teb;
    int ret_code = frame.exit_code;

    thread->active_frame = frame.prev;
    thread->current_regs = prev_regs;
    thread->host_sp      = frame.saved_host_sp;
    thread->host_fp      = frame.saved_host_fp;
    thread->nesting_depth--;
    thread->in_guest     = 0;

    if (is_outermost) {
        pthread_setspecific(g_ts_key, prev_ts_tsd);
        pthread_setspecific(g_teb_key, prev_teb_tsd);
    } else if (prev_regs) {
        pthread_setspecific(g_teb_key, reinterpret_cast<void*>(thread->teb));
    }

    return ret_code;
}

void a64jit_exit_run(a64jit_thread_t* thread, int exit_code) {
    if (!thread || !thread->active_frame) return;
    thread->active_frame->exit_requested = 1;
    thread->active_frame->exit_code      = exit_code;
}

void a64jit_invalidate_range(uint64_t addr, size_t size) {
    a64jit_codecache_invalidate_range(addr, size);
}

void a64jit_flush_all_blocks(void) {
    a64jit_codecache_flush_all();
}

static int vm_update_prot_impl(uint64_t addr, size_t size, uint32_t prot, bool skip_unchanged_mprotect) {
    if (size == 0) return 0;

    uint64_t start = addr & kGuestPageMask;
    uint64_t end   = (addr + size + kGuestPageSize - 1ULL) & kGuestPageMask;
    if (end <= start) return -EINVAL;

    int rc = 0;
    std::vector<mach_vm_address_t> aliases_to_free;
    {
        SpinLockGuard lock(g_vm_lock);
        g_vm_generation.fetch_add(1, std::memory_order_release);
        if ((prot & A64JIT_PROT_GUARD) || prot == A64JIT_PROT_NONE || prot == A64JIT_PROT_RESERVE) {
            g_vm_exec_generation.fetch_add(1, std::memory_order_release);
        }

        /* Fast O(1) path for large 16 KiB-aligned non-GUARD regions (>= 256 KiB:
         * DLL .text/.rdata/.data sections, large VirtualAlloc heaps, .NET reserves). */
        if ((prot & A64JIT_PROT_GUARD) == 0u &&
            (start & (kHostPageSize - 1ULL)) == 0 &&
            (end & (kHostPageSize - 1ULL)) == 0 &&
            (end - start) >= (256ULL << 10) &&
            (start < 0x100000000ULL) == ((end - 1ULL) < 0x100000000ULL)) {
            const uint8_t uprot = static_cast<uint8_t>(prot & 0xFFu);
            const int target_hprot = uniform_host_prot(uprot);

            bool any_vm_page_removed = false;
            for (auto it = g_vm_pages.begin(); it != g_vm_pages.end(); ) {
                if (it->first >= start && it->first < end) {
                    any_vm_page_removed = true;
                    if (it->second.alias_va != 0) {
                        aliases_to_free.push_back(it->second.alias_va);
                    }
                    it = g_vm_pages.erase(it);
                } else {
                    ++it;
                }
            }

            /* On protect(), skip redundant mprotect() if already covered by uniform range with same host_prot */
            bool can_skip_mprotect = false;
            if (skip_unchanged_mprotect && !any_vm_page_removed) {
                for (const auto& r : g_uniform_ranges) {
                    if (r.start <= start && r.end >= end && r.host_prot == target_hprot) {
                        can_skip_mprotect = true;
                        break;
                    }
                }
            }

            remove_uniform_range_locked(start, end);
            g_uniform_ranges.push_back({start, end, uprot, target_hprot});
            if (!can_skip_mprotect) {
                const uint64_t host_start = a64jit_guest_to_host_va(start);
                if (mprotect(reinterpret_cast<void*>(host_start), static_cast<size_t>(end - start), target_hprot) != 0) {
                    rc = -errno;
                }
            }
        } else {
            uint64_t last_hp = UINT64_MAX;
            HostPageEntry* cur_entry = nullptr;
            bool     cur_existed = false;
            int      cur_old_prot = -1;
            uint64_t batch_start = 0;
            uint64_t batch_end   = 0;
            int      batch_prot  = -1;

            auto flush_batch = [&]() {
                if (batch_end > batch_start && batch_prot >= 0) {
                    const uint64_t host_batch = a64jit_guest_to_host_va(batch_start);
                    if (mprotect(reinterpret_cast<void*>(host_batch),
                                 static_cast<size_t>(batch_end - batch_start),
                                 batch_prot) != 0) {
                        rc = -errno;
                    }
                }
                batch_start = batch_end = 0;
                batch_prot = -1;
            };

            auto finish_entry = [&]() {
                if (!cur_entry) return;
                cur_entry->reserve_relaxed = 0;
                cur_entry->reserve_split_hits = 0;
                int target = compute_host_prot(*cur_entry);
                if (needs_rw_alias(*cur_entry, target)) {
                    ensure_rw_alias_locked(*cur_entry);
                } else if (cur_entry->alias_va != 0) {
                    aliases_to_free.push_back(cur_entry->alias_va);
                    cur_entry->alias_va = 0;
                }
                cur_entry->host_prot = target;
                /* On protect(), skip redundant mprotect() when host 16 KiB prot is unchanged
                 * (e.g. PAGE_READONLY -> PAGE_EXECUTE_READ on 145 MB libLLVM.dll .text!) */
                if (skip_unchanged_mprotect && cur_existed && cur_old_prot == target) {
                    flush_batch();
                    return;
                }
                if (batch_end == cur_entry->host_page_va && batch_prot == target &&
                    batch_end != 0x100000000ULL) {
                    batch_end += kHostPageSize;
                } else {
                    flush_batch();
                    batch_start = cur_entry->host_page_va;
                    batch_end   = cur_entry->host_page_va + kHostPageSize;
                    batch_prot  = target;
                }
            };

            for (uint64_t gp = start; gp < end; gp += kGuestPageSize) {
                uint64_t hp  = gp & kHostPageMask;
                uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);

                if (hp != last_hp) {
                    finish_entry();
                    cur_entry    = &get_or_init_host_page_locked(hp, &cur_existed);
                    cur_old_prot = cur_existed ? cur_entry->host_prot : -1;
                    last_hp      = hp;
                }
                cur_entry->sub_prot[sub] = static_cast<uint8_t>(prot & 0xFFu);
                cur_entry->present_mask |= static_cast<uint8_t>(1u << sub);
            }
            finish_entry();
            flush_batch();
        }
    }
    for (mach_vm_address_t alias : aliases_to_free) {
        mach_vm_deallocate(mach_task_self(), alias, kHostPageSize);
    }
    return rc;
}

int a64jit_vm_register(uint64_t addr, size_t size, uint32_t prot) {
    return vm_update_prot_impl(addr, size, prot, false);
}

int a64jit_vm_protect(uint64_t addr, size_t size, uint32_t prot) {
    if (prot & A64JIT_PROT_WRITE) {
        a64jit_codecache_note_dirty_range(addr, size);
    }
    int rc = vm_update_prot_impl(addr, size, prot, true);
    if ((prot & A64JIT_PROT_GUARD) || prot == A64JIT_PROT_NONE || prot == A64JIT_PROT_RESERVE) {
        a64jit_codecache_invalidate_range(addr, size);
    }
    return rc;
}

int a64jit_vm_unmap(uint64_t addr, size_t size) {
    if (size == 0) return 0;

    a64jit_codecache_invalidate_range(addr, size);
    a64jit_codecache_note_unmap(addr, size);

    uint64_t start = addr & kGuestPageMask;
    uint64_t end   = (addr + size + kGuestPageSize - 1ULL) & kGuestPageMask;
    if (end <= start) return -EINVAL;

    std::vector<mach_vm_address_t> aliases_to_free;
    {
        SpinLockGuard lock(g_vm_lock);
        g_vm_generation.fetch_add(1, std::memory_order_release);
        g_vm_exec_generation.fetch_add(1, std::memory_order_release);
        /* Promote any partially-unmapped 16 KiB boundary page out of g_uniform_ranges first */
        if ((start & (kHostPageSize - 1ULL)) != 0) {
            get_or_init_host_page_locked(start & kHostPageMask);
        }
        if ((end & (kHostPageSize - 1ULL)) != 0) {
            get_or_init_host_page_locked((end - 1ULL) & kHostPageMask);
        }
        remove_uniform_range_locked(start, end);

        const uint64_t num_hpages = (end - start) / kHostPageSize;
        if ((start & (kHostPageSize - 1ULL)) == 0 &&
            (end & (kHostPageSize - 1ULL)) == 0 &&
            num_hpages > g_vm_pages.size() * 2ULL + 64ULL) {
            /* Fast scan for huge VirtualFree ranges (e.g. .NET / Rust multi-100MB reserves) */
            for (auto it = g_vm_pages.begin(); it != g_vm_pages.end(); ) {
                if (it->first >= start && it->first < end) {
                    if (it->second.alias_va != 0) {
                        aliases_to_free.push_back(it->second.alias_va);
                    }
                    it = g_vm_pages.erase(it);
                } else {
                    ++it;
                }
            }
        } else {
            uint64_t last_hp = UINT64_MAX;
            auto cur_it = g_vm_pages.end();

            auto finish_page = [&]() {
                if (cur_it == g_vm_pages.end()) return;
                if (cur_it->second.present_mask == 0) {
                    if (cur_it->second.alias_va != 0) {
                        aliases_to_free.push_back(cur_it->second.alias_va);
                    }
                    g_vm_pages.erase(cur_it);
                } else {
                    sync_host_page_locked(cur_it->second);
                }
                cur_it = g_vm_pages.end();
            };

            for (uint64_t gp = start; gp < end; gp += kGuestPageSize) {
                uint64_t hp  = gp & kHostPageMask;
                uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);

                if (hp != last_hp) {
                    finish_page();
                    cur_it  = g_vm_pages.find(hp);
                    last_hp = hp;
                }
                if (cur_it != g_vm_pages.end()) {
                    cur_it->second.sub_prot[sub] = 0;
                    cur_it->second.present_mask &= static_cast<uint8_t>(~(1u << sub));
                }
            }
            finish_page();
        }
    }

    for (mach_vm_address_t alias : aliases_to_free) {
        mach_vm_deallocate(mach_task_self(), alias, kHostPageSize);
    }
    return 0;
}

int a64jit_vm_query(uint64_t addr, uint32_t* out_prot) {
    if (!out_prot) return -EINVAL;
    uint64_t gp  = addr & kGuestPageMask;
    uint64_t hp  = gp & kHostPageMask;
    uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);

    SpinLockGuard lock(g_vm_lock);
    auto it = g_vm_pages.find(hp);
    if (it == g_vm_pages.end() || !(it->second.present_mask & (1u << sub))) {
        uint8_t uprot = 0;
        if (find_uniform_range_locked(gp, &uprot)) {
            *out_prot = static_cast<uint32_t>(uprot & ~A64JIT_PROT_SOFT_RO);
            return 0;
        }
        return -ENOENT;
    }
    *out_prot = static_cast<uint32_t>(it->second.sub_prot[sub] & ~A64JIT_PROT_SOFT_RO);
    return 0;
}

/* Fast check before Darwin kernel syscalls (read/recv/write/send): returns 1 if any 16 KiB
 * host page overlapped by [va, va+len) cannot be accessed directly by XNU copyin/copyout
 * (e.g. a 4K-on-16K split page with host_prot != RW, a PROT_NONE page, or 0x7FFE0000 KUSD). */
int a64jit_vm_needs_bounce(uint64_t va, size_t len, int for_write) {
    if (len == 0) return 0;
    uint64_t end = va + len;
    if (end < va) return 1;
    if (va < A64JIT_KUSD_GUEST_BASE + A64JIT_KUSD_GUEST_SIZE &&
        end > A64JIT_KUSD_GUEST_BASE) {
        return 1;
    }

    uint64_t first_hp = va & kHostPageMask;
    uint64_t last_hp  = (end - 1ULL) & kHostPageMask;

    SpinLockGuard lock(g_vm_lock);
    /* O(1) fast-path when entire [first_hp, last_hp + 16K) lives inside one UniformRange */
    for (const auto& r : g_uniform_ranges) {
        if (r.start <= first_hp && r.end >= last_hp + kHostPageSize) {
            if (for_write) return (r.host_prot != (PROT_READ | PROT_WRITE)) ? 1 : 0;
            return ((r.host_prot & PROT_READ) == 0) ? 1 : 0;
        }
    }

    for (uint64_t hp = first_hp; ; hp += kHostPageSize) {
        auto it = g_vm_pages.find(hp);
        if (it != g_vm_pages.end()) {
            int hprot = it->second.host_prot;
            if (for_write) {
                if (hprot != (PROT_READ | PROT_WRITE)) return 1;
            } else {
                if ((hprot & PROT_READ) == 0) return 1;
            }
        } else if (!g_uniform_ranges.empty()) {
            int uhprot = 0;
            if (find_uniform_range_locked(hp, nullptr, &uhprot)) {
                if (for_write) {
                    if (uhprot != (PROT_READ | PROT_WRITE)) return 1;
                } else {
                    if ((uhprot & PROT_READ) == 0) return 1;
                }
            }
        }
        if (hp == last_hp) break;
    }
    return 0;
}

/* Zero guest memory directly through split-page RW aliases (used by MEM_DECOMMIT
 * for partial committed 4 KiB sub-pages sharing a 16 KiB host page, zero SIGBUS traps). */
int a64jit_vm_zero(uint64_t dst_va, size_t len) {
    if (len == 0) return 1;
    uint64_t end = dst_va + len;
    if (end < dst_va) return 0;

    SpinLockGuard lock(g_vm_lock);
    uint64_t cur = dst_va;
    size_t rem = len;
    while (rem > 0) {
        uint64_t gp    = cur & kGuestPageMask;
        uint64_t hp    = gp & kHostPageMask;
        size_t   chunk = std::min<size_t>(rem, static_cast<size_t>((gp + kGuestPageSize) - cur));
        auto it = g_vm_pages.find(hp);
        if (it != g_vm_pages.end() && it->second.host_prot != (PROT_READ | PROT_WRITE)) {
            HostPageEntry& e = it->second;
            if (e.alias_va != 0) {
                std::memset(reinterpret_cast<uint8_t*>(e.alias_va) + (cur - hp), 0, chunk);
            } else {
                const uint64_t host_hp  = a64jit_guest_to_host_va(hp);
                const uint64_t host_cur = a64jit_guest_to_host_va(cur);
                if (mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, PROT_READ | PROT_WRITE) != 0) {
                    return 0;
                }
                std::memset(reinterpret_cast<uint8_t*>(host_cur), 0, chunk);
                mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, e.host_prot);
            }
        } else {
            const uint64_t host_hp = a64jit_guest_to_host_va(hp);
            int uhprot = PROT_READ | PROT_WRITE;
            if (it == g_vm_pages.end() && find_uniform_range_locked(gp, nullptr, &uhprot) &&
                uhprot != (PROT_READ | PROT_WRITE)) {
                if (mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, PROT_READ | PROT_WRITE) != 0) {
                    return 0;
                }
                std::memset(reinterpret_cast<uint8_t*>(a64jit_guest_to_host_va(cur)), 0, chunk);
                mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, uhprot);
            } else {
                std::memset(reinterpret_cast<uint8_t*>(a64jit_guest_to_host_va(cur)), 0, chunk);
            }
        }
        cur += chunk;
        rem -= chunk;
    }
    return 1;
}

/* Copy host -> guest respecting 4 KiB sub-page permissions and writing directly through
 * split-page mach_vm_remap RW aliases (zero SIGBUS traps, zero EFAULT). */
int a64jit_vm_copy_to_guest(uint64_t dst_va, const void* src, size_t len) {
    if (len == 0) return 1;
    if (!src) return 0;
    uint64_t end = dst_va + len;
    if (end < dst_va) return 0;
    if (dst_va < A64JIT_KUSD_GUEST_BASE + A64JIT_KUSD_GUEST_SIZE &&
        end > A64JIT_KUSD_GUEST_BASE) {
        return 0; /* KUSER_SHARED_DATA is read-only */
    }

    uint64_t first_gp = dst_va & kGuestPageMask;
    uint64_t last_gp  = (end - 1ULL) & kGuestPageMask;

    SpinLockGuard lock(g_vm_lock);
    /* Pass 1: verify every overlapped 4 KiB page permits write without PAGE_GUARD */
    for (uint64_t gp = first_gp; ; gp += kGuestPageSize) {
        uint64_t hp  = gp & kHostPageMask;
        uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);
        auto it = g_vm_pages.find(hp);
        if (it != g_vm_pages.end() && (it->second.present_mask & (1u << sub))) {
            uint8_t p = it->second.sub_prot[sub];
            if ((p & A64JIT_PROT_GUARD) || !(p & A64JIT_PROT_WRITE)) {
                return 0;
            }
        } else if (uint8_t uprot = 0; find_uniform_range_locked(gp, &uprot)) {
            if (!(uprot & A64JIT_PROT_WRITE)) {
                return 0;
            }
        }
        if (gp == last_gp) break;
    }

    /* Pass 2: copy per 4 KiB page via alias_va or direct VA */
    const auto* src_p = static_cast<const uint8_t*>(src);
    uint64_t cur = dst_va;
    size_t rem = len;
    while (rem > 0) {
        uint64_t gp    = cur & kGuestPageMask;
        uint64_t hp    = gp & kHostPageMask;
        size_t   chunk = std::min<size_t>(rem, static_cast<size_t>((gp + kGuestPageSize) - cur));
        auto it = g_vm_pages.find(hp);
        if (it != g_vm_pages.end() && it->second.host_prot != (PROT_READ | PROT_WRITE)) {
            HostPageEntry& e = it->second;
            if (e.alias_va != 0) {
                std::memcpy(reinterpret_cast<uint8_t*>(e.alias_va) + (cur - hp), src_p, chunk);
            } else {
                const uint64_t host_hp  = a64jit_guest_to_host_va(hp);
                const uint64_t host_cur = a64jit_guest_to_host_va(cur);
                if (mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, PROT_READ | PROT_WRITE) != 0) {
                    return 0;
                }
                std::memcpy(reinterpret_cast<uint8_t*>(host_cur), src_p, chunk);
                mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, e.host_prot);
            }
        } else {
            std::memcpy(reinterpret_cast<uint8_t*>(a64jit_guest_to_host_va(cur)), src_p, chunk);
        }
        cur   += chunk;
        src_p += chunk;
        rem   -= chunk;
    }
    return 1;
}

/* Copy guest -> host respecting 4 KiB sub-page permissions, 0x7FFE0000 KUSD, and split-page aliases. */
int a64jit_vm_copy_from_guest(void* dst, uint64_t src_va, size_t len) {
    if (len == 0) return 1;
    if (!dst) return 0;
    uint64_t end = src_va + len;
    if (end < src_va) return 0;

    void* kusd = g_kusd_rw.load(std::memory_order_acquire);
    uint64_t first_gp = src_va & kGuestPageMask;
    uint64_t last_gp  = (end - 1ULL) & kGuestPageMask;

    SpinLockGuard lock(g_vm_lock);
    /* Pass 1: verify every overlapped 4 KiB page permits read without PAGE_GUARD */
    for (uint64_t gp = first_gp; ; gp += kGuestPageSize) {
        if (gp == A64JIT_KUSD_GUEST_BASE) {
            if (!kusd) return 0;
        } else {
            uint64_t hp  = gp & kHostPageMask;
            uint32_t sub = static_cast<uint32_t>((gp >> 12) & 3u);
            auto it = g_vm_pages.find(hp);
            if (it != g_vm_pages.end() && (it->second.present_mask & (1u << sub))) {
                uint8_t p = it->second.sub_prot[sub];
                if ((p & A64JIT_PROT_GUARD) || !(p & A64JIT_PROT_READ)) {
                    return 0;
                }
            } else if (uint8_t uprot = 0; find_uniform_range_locked(gp, &uprot)) {
                if (!(uprot & A64JIT_PROT_READ)) {
                    return 0;
                }
            }
        }
        if (gp == last_gp) break;
    }

    /* Pass 2: copy per 4 KiB page */
    auto* dst_p = static_cast<uint8_t*>(dst);
    uint64_t cur = src_va;
    size_t rem = len;
    while (rem > 0) {
        uint64_t gp    = cur & kGuestPageMask;
        uint64_t hp    = gp & kHostPageMask;
        size_t   chunk = std::min<size_t>(rem, static_cast<size_t>((gp + kGuestPageSize) - cur));
        if (gp == A64JIT_KUSD_GUEST_BASE) {
            std::memcpy(dst_p, static_cast<const uint8_t*>(kusd) + (cur - A64JIT_KUSD_GUEST_BASE), chunk);
        } else {
            auto it = g_vm_pages.find(hp);
            if (it != g_vm_pages.end() && (it->second.host_prot & PROT_READ) == 0) {
                HostPageEntry& e = it->second;
                if (e.alias_va != 0) {
                    std::memcpy(dst_p, reinterpret_cast<const uint8_t*>(e.alias_va) + (cur - hp), chunk);
                } else {
                    const uint64_t host_hp  = a64jit_guest_to_host_va(hp);
                    const uint64_t host_cur = a64jit_guest_to_host_va(cur);
                    if (mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, PROT_READ) != 0) {
                        return 0;
                    }
                    std::memcpy(dst_p, reinterpret_cast<const uint8_t*>(host_cur), chunk);
                    mprotect(reinterpret_cast<void*>(host_hp), kHostPageSize, e.host_prot);
                }
            } else {
                std::memcpy(dst_p, reinterpret_cast<const uint8_t*>(a64jit_guest_to_host_va(cur)), chunk);
            }
        }
        cur   += chunk;
        dst_p += chunk;
        rem   -= chunk;
    }
    return 1;
}

void a64jit_get_stats(a64jit_stats_t* out_stats) {
    if (!out_stats) return;
    out_stats->blocks_compiled       = g_a64jit_stats.blocks_compiled.load(std::memory_order_relaxed);
    out_stats->blocks_invalidated    = g_a64jit_stats.blocks_invalidated.load(std::memory_order_relaxed);
    out_stats->chain_patches         = g_a64jit_stats.chain_patches.load(std::memory_order_relaxed);
    out_stats->ibtc_misses           = g_a64jit_stats.ibtc_misses.load(std::memory_order_relaxed);
    out_stats->syscalls              = g_a64jit_stats.syscalls.load(std::memory_order_relaxed);
    out_stats->kusd_faults           = g_a64jit_stats.kusd_faults.load(std::memory_order_relaxed);
    out_stats->guard_faults          = g_a64jit_stats.guard_faults.load(std::memory_order_relaxed);
    out_stats->split_page_emulations = g_a64jit_stats.split_page_emulations.load(std::memory_order_relaxed);
    out_stats->x18_irq_recoveries    = g_a64jit_stats.x18_irq_recoveries.load(std::memory_order_relaxed);
}

void a64jit_reset_stats(void) {
    g_a64jit_stats.blocks_compiled.store(0, std::memory_order_relaxed);
    g_a64jit_stats.blocks_invalidated.store(0, std::memory_order_relaxed);
    g_a64jit_stats.chain_patches.store(0, std::memory_order_relaxed);
    g_a64jit_stats.ibtc_misses.store(0, std::memory_order_relaxed);
    g_a64jit_stats.syscalls.store(0, std::memory_order_relaxed);
    g_a64jit_stats.kusd_faults.store(0, std::memory_order_relaxed);
    g_a64jit_stats.guard_faults.store(0, std::memory_order_relaxed);
    g_a64jit_stats.split_page_emulations.store(0, std::memory_order_relaxed);
    g_a64jit_stats.x18_irq_recoveries.store(0, std::memory_order_relaxed);
}

} /* extern "C" */
