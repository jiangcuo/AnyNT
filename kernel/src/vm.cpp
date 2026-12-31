#include "vm.hpp"

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <tuple>

#if defined(POCKETNT_DARWIN_A64JIT)
#include "arch/darwin_a64jit/a64jit.h"
#endif

#include "image.hpp"
#include "log.hpp"
#include "oldcpu.hpp"
#include "oldlinux.hpp"
#include "os_compat.hpp"
#include "thread.hpp"

namespace pn {

#if defined(POCKETNT_DARWIN_A64JIT)
u64 g_wow32_base = 0;
#endif

AddressSpace& AddressSpace::get() {
    static AddressSpace as;
    return as;
}

bool valid_protection(u32 prot) {
    u32 base = prot & 0xFF;
    // Exactly one base protection bit.
    return base && !(base & (base - 1)) && !(prot & ~0x7FFu);
}

// PAGE_TARGETS_INVALID and PAGE_TARGETS_NO_UPDATE, one bit: which addresses of code indirect calls may go to. Programs
// that write code pass it (V8 does); no process here has that guard.
static u32 without_targets(u32 prot) { return prot & 0xF0 ? prot & ~0x40000000u : prot; }

int host_prot(u32 p) {
    if (p & PAGE_GUARD) return PROT_NONE;
#if defined(POCKETNT_DARWIN_A64JIT)
    // Guest memory is ALWAYS kept non-executable on macOS; only MAP_JIT code cache executes.
    switch (p & 0xFF) {
        case PAGE_NOACCESS: return PROT_NONE;
        case PAGE_READONLY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ: return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return PROT_READ | PROT_WRITE;
    }
    return PROT_NONE;
#else
    switch (p & 0xFF) {
        case PAGE_NOACCESS: return PROT_NONE;
        case PAGE_READONLY: return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
        case PAGE_EXECUTE: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READ: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return PROT_EXEC | PROT_READ | PROT_WRITE;
    }
    return PROT_NONE;
#endif
}

void AddressSpace::init() {
#if defined(POCKETNT_DARWIN_A64JIT)
    limit_ = kDarwinVaLimit;
    for (int bits = 46; bits >= 39; --bits) {
        limit_ = 1ull << bits;
        void* p = map_at(limit_ - 0x10000, 0x4000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
        if (p != MAP_FAILED) {
            munmap(p, 0x4000);
            break;
        }
    }
    reload_host_ranges();
    PN_INFO("[vm] user address space limit 0x%llx (darwin arm64)", static_cast<unsigned long long>(limit_));
#else
    // Phones often give user space 39 bits (512 GB); desktops and boards give 47 or 48.
    // The stack is in the upper half of it, whether or not the last page is free.
    const u64 stack = reinterpret_cast<u64>(__builtin_frame_address(0));
    for (int bits = 47; bits >= 36; --bits) {
        limit_ = 1ull << bits;
        if (stack >> (bits - 1)) break;
        void* p = map_at(limit_ - 2 * kPage, kPage, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
        if (p != MAP_FAILED) {
            munmap(p, kPage);
            break;
        }
    }
    reload_host_ranges();
    PN_INFO("[vm] user address space limit 0x%llx", static_cast<unsigned long long>(limit_));
#endif
}

void AddressSpace::reload_host_ranges() {
    host_.clear();
#if defined(__APPLE__)
#if defined(POCKETNT_DARWIN_A64JIT)
    if (g_wow32_base) {
        // Virtualized 4 GiB low-VA window for WOW64: [0x10000, 0x7FFE0000) and [0x7FFF0000, 0xFFFF0000)
        // are free for 32-bit allocations (mapped at g_wow32_base + va), while [0xFFFF0000, kDarwinVaLow)
        // and the 4 GiB backing window [kWow32Base, kWow32Base + 4 GiB) remain excluded from 64-bit VAs.
        host_.emplace_back(0ull, 0x10000ull);
        host_.emplace_back(0x7FFE0000ull, 0x7FFF0000ull);
        host_.emplace_back(0xFFFF0000ull, kDarwinVaLow);
        host_.emplace_back(g_wow32_base, g_wow32_base + 0x100000000ull);
    } else
#endif
    {
        // Block [0, kDarwinVaLow) (4 GiB __PAGEZERO, dyld/host binary/XNU reserved gaps, and Apple GPU
        // carveout [0x10_0000_0000, 0x70_0000_0000)) so find_free() lands cleanly in [kDarwinVaLow, limit_).
        // Explicit fixed-address reservations (base != 0) still probe via map_at() directly.
        host_.emplace_back(0ull, kDarwinVaLow);
    }
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    while (mach_vm_region(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                          reinterpret_cast<vm_region_info_t>(&info), &count, &obj) == KERN_SUCCESS) {
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        obj = MACH_PORT_NULL;
        count = VM_REGION_BASIC_INFO_COUNT_64;
        if (size == 0) break;
        u64 a = static_cast<u64>(addr);
        u64 b = a + static_cast<u64>(size);
        if (b < a) b = ~0ull;
#if defined(POCKETNT_DARWIN_A64JIT)
        if (g_wow32_base) {
            if (b > kDarwinVaLow) {
                host_.emplace_back(std::max(a, kDarwinVaLow), b);
            }
        } else
#endif
        {
            host_.emplace_back(a, b);
        }
        if (b == ~0ull) break;
        addr = b;
    }
#else
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) return;
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        if (std::sscanf(line, "%llx-%llx", &a, &b) == 2) host_.emplace_back(a, b);
    }
    std::fclose(f);
#endif
}

bool AddressSpace::host_overlaps(u64 base, u64 size) const {
    for (auto& [a, b] : host_) {
        if (a < base + size && base < b) return true;
    }
    return false;
}

// The host said no to a place that looked free: something came there since, or it is next to a stack.
void AddressSpace::avoid(u64 base, u64 size) {
    reload_host_ranges();
    if (!host_overlaps(base, size)) host_.emplace_back(base, base + size);
}

bool AddressSpace::range_free(u64 base, u64 size) const {
    auto it = regions_.upper_bound(base);
    if (it != regions_.begin()) {
        auto prev = std::prev(it);
        if (prev->second.end > base) return false;
    }
    return it == regions_.end() || it->first >= base + size;
}

u64 AddressSpace::find_free(u64 size, u64 lowest, u64 limit, u64 align, bool top_down) {
    if (align < kAllocationGranularity) align = kAllocationGranularity;
    lowest = std::max(align_up(lowest, align), kAllocationGranularity);
    // Returns the end of whatever occupies [cand, cand+size), or 0 if it is free.
    auto conflict = [&](u64 cand, u64& lo) -> bool {
        auto it = regions_.upper_bound(cand);
        if (it != regions_.begin()) {
            auto prev = std::prev(it);
            if (prev->second.end > cand) {
                lo = prev->second.alloc_base;
                return true;
            }
        }
        if (it != regions_.end() && it->first < cand + size) {
            lo = it->first;
            return true;
        }
        for (auto& [a, b] : host_) {
            if (a < cand + size && cand < b) {
                lo = a;
                return true;
            }
        }
        return false;
    };
    if (!top_down) {
        // What is there for less than this has no room for this either.
        const u64 whole = align_up(size, kAllocationGranularity);
        u64 from = kAllocationGranularity;
        for (auto& k : known_)
            if (k.size && k.size <= whole) from = std::max(from, k.from);
        const bool all = lowest <= from;  // whether the search says something about everything below
        u64 cand = std::max(lowest, from);
        for (int attempts = 0; attempts < 100000; ++attempts) {
            cand = align_up(cand, align);
            if (cand + size > limit || cand + size < cand) return 0;
            u64 lo;
            if (!conflict(cand, lo)) {
                if (all && align == kAllocationGranularity) {
                    auto k = std::find_if(known_.begin(), known_.end(), [&](const Known& e) { return e.size == whole; });
                    if (k == known_.end()) k = known_.begin() + static_cast<ptrdiff_t>(next_known_++ % known_.size());
                    *k = {whole, cand};
                }
                return cand;
            }
            // Skip past the occupant.
            u64 next = cand;
            auto it = regions_.upper_bound(cand + size - 1);
            if (it != regions_.begin() && std::prev(it)->second.end > cand) next = std::prev(it)->second.end;
            for (auto& [a, b] : host_)
                if (a < cand + size && cand < b) next = std::max(next, b);
            cand = next > cand ? next : cand + align;
        }
        return 0;
    }
    if (limit < size) return 0;
    u64 cand = align_down(limit - size, align);
    for (int attempts = 0; attempts < 100000; ++attempts) {
        if (cand < lowest) return 0;
        u64 lo;
        if (!conflict(cand, lo)) return cand;
        if (lo < size) return 0;
        u64 next = align_down(lo - size, align);
        cand = next < cand ? next : cand - align;
    }
    return 0;
}

void AddressSpace::freed(u64 start) {
    auto it = regions_.upper_bound(start);
    const u64 hole = it == regions_.begin() ? 0 : std::prev(it)->second.end;
    for (auto& k : known_) k.from = std::min(k.from, hole);
}

void AddressSpace::split_at(u64 addr) {
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return;
    --it;
    if (it->first == addr || it->second.end <= addr) return;
    Region tail = it->second;
    it->second.end = addr;
    regions_.emplace(addr, tail);
}

void AddressSpace::drop_clean(u64 start, u64 end) {
    if (clean_.empty() || start >= end) return;
    clean_.erase(clean_.lower_bound(start), clean_.lower_bound(end));
    cleans_.store(clean_.size(), std::memory_order_release);
}

void AddressSpace::apply(u64 start, u64 end, u32 state, u32 prot) {
    split_at(start);
    split_at(end);
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        it->second.state = state;
        it->second.prot = prot;
        it->second.reset_hint = false;
    }
    drop_clean(start, end);
}

#if defined(__APPLE__)
constexpr u64 kHostPage = 16384;
constexpr int kMapNoReserve = 0;
#else
constexpr u64 kHostPage = kPage;
constexpr int kMapNoReserve = MAP_NORESERVE;
#endif

// Hints to Linux/Android that committed private anonymous pages may be reclaimed under memory pressure.
// Uses MADV_FREE (lazy reclaim with no extra page fault unless RAM is actually needed) and falls back
// to MADV_DONTNEED on older kernels that return EINVAL.
static bool reclaim_pages(void* p, u64 len) {
    if (!p || !len) return false;
#ifdef MADV_FREE
    if (madvise(p, static_cast<size_t>(len), MADV_FREE) == 0) return true;
    if (errno != EINVAL) return false;
#endif
    return madvise(p, static_cast<size_t>(len), MADV_DONTNEED) == 0;
}

u64 AddressSpace::discard_range(u64 start, u64 end) {
    if (start >= end) return 0;
    // On hosts with larger hardware pages than Windows' 4 KiB pages (e.g. macOS Apple Silicon
    // 16 KiB pages), madvise(MADV_FREE) rounds start down and end up to the host page boundary,
    // which would silently zero live adjacent 4 KiB sub-pages in PartitionAlloc / V8 heaps.
    // Only advise strictly interior full host pages.
    if constexpr (kHostPage > kPage) {
        start = align_up(start, kHostPage);
        end = align_down(end, kHostPage);
        if (start >= end) return 0;
    }
    split_at(start);
    split_at(end);
    u64 advised = 0;
    // Coalesce contiguous eligible committed private segments so multi-region runs can still
    // reclaim interior full host pages without touching any ineligible neighbor sub-page.
    u64 run_s = 0, run_e = 0;
    auto flush_run = [&]() {
        if (run_e <= run_s) return;
        const u64 hs = (kHostPage > kPage) ? align_up(run_s, kHostPage) : run_s;
        const u64 he = (kHostPage > kPage) ? align_down(run_e, kHostPage) : run_e;
        if (he > hs && reclaim_pages(gp<void>(hs), he - hs)) {
            split_at(hs);
            split_at(he);
            for (auto rit = regions_.lower_bound(hs); rit != regions_.end() && rit->first < he; ++rit) {
                rit->second.reset_hint = true;
            }
            advised += he - hs;
        }
        run_s = run_e = 0;
    };
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        const Region& r = it->second;
        const bool ok = (r.type == MEM_PRIVATE && r.state == MEM_COMMIT &&
                         !(r.prot & PAGE_GUARD) && (r.prot & 0xFF) != PAGE_NOACCESS);
        if (!ok) {
            flush_run();
            continue;
        }
        const u64 seg_start = std::max(it->first, start);
        const u64 seg_end = std::min(r.end, end);
        if (seg_end <= seg_start) continue;
        if (run_e == seg_start) {
            run_e = seg_end;
        } else {
            flush_run();
            run_s = seg_start;
            run_e = seg_end;
        }
    }
    flush_run();
    return advised;
}

bool AddressSpace::undo_reset_range(u64 start, u64 end) {
    if (start >= end) return true;
    auto it = regions_.upper_bound(start);
    if (it != regions_.begin() && std::prev(it)->second.end > start) --it;
    bool preserved = true;
    for (; it != regions_.end() && it->first < end; ++it) {
        if (it->second.reset_hint) {
            it->second.reset_hint = false;
            preserved = false;
        }
    }
    return preserved;
}

static u64 zero_bits_limit(u64 zero_bits, u64 limit) {
    if (!zero_bits) return limit;
    if (zero_bits < 32) return std::min<u64>(limit, (~0ull >> (zero_bits + 32)) + 1);
    // A mask of the bits that may be set.
    u64 l = 1;
    while (l <= zero_bits && l) l <<= 1;
    return std::min<u64>(limit, l);
}

#if defined(POCKETNT_DARWIN_A64JIT)
static u32 darwin_notify_prot(u32 prot, u32 type, bool any_exec = false) {
    const u32 base_prot = prot & 0xFFu;
    const bool soft_ro = !(prot & PAGE_GUARD) &&
                         ((type == MEM_IMAGE && base_prot == PAGE_READONLY && !any_exec) ||
                          base_prot == PAGE_EXECUTE_READ || base_prot == PAGE_EXECUTE);
    return soft_ro ? (prot | 0x80000000u) : prot;
}
#endif

static void* host_map_guest(u64 guest_start, u64 host_len, int prot, int flags, int fd = -1, u64 offset = 0) {
#if defined(POCKETNT_DARWIN_A64JIT)
    if (g_wow32_base && guest_start < 0x100000000ull) {
        if (guest_start < 0x10000ull || guest_start + host_len > 0x100000000ull ||
            guest_start + host_len < guest_start) {
            errno = EINVAL;
            return MAP_FAILED;
        }
        return mmap(reinterpret_cast<void*>(g_wow32_base + guest_start), host_len, prot,
                    flags | MAP_FIXED, fd, static_cast<off_t>(offset));
    }
#endif
    return map_at(guest_start, host_len, prot, flags, fd, offset);
}

#if defined(POCKETNT_DARWIN_A64JIT)
static void host_unmap_guest(u64 guest_start, u64 host_len) {
    if (g_wow32_base && guest_start < 0x100000000ull) {
        // Keep the 4 GiB WOW64 reservation intact as PROT_NONE so host malloc/dyld never steals it.
        mmap(reinterpret_cast<void*>(g_wow32_base + guest_start), host_len, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        return;
    }
    munmap(reinterpret_cast<void*>(guest_start), host_len);
}
#endif

static void* host_reserve(u64 base, u64 size) {
    return host_map_guest(base, align_up(size, kHostPage), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | kMapNoReserve);
}

// The placeholder that is exactly there.
AddressSpace::Alloc* AddressSpace::placeholder_at(u64 base, u64 size) {
    auto a = allocs_.find(base);
    return a != allocs_.end() && a->second.placeholder && a->second.size == size ? &a->second : nullptr;
}

// Whatever is there becomes one, without the address space ever being free.
void AddressSpace::to_placeholder(u64 start, u64 size) {
#if defined(POCKETNT_DARWIN_A64JIT)
    if (((start | size) & (kHostPage - 1)) == 0) {
        vm_notify_unmap(start, size);
        mmap(gp<void>(start), size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        vm_notify_register(start, size, 0);
    } else {
        vm_notify_protect(start, size, 0);
    }
#else
#if defined(POCKETNT_X64_GUEST)
    vm_notify_unmap(start, size);
#endif
    mmap(reinterpret_cast<void*>(start), size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | kMapNoReserve | MAP_FIXED, -1, 0);
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(start, size, PROT_NONE);
#endif
#endif
    regions_.erase(regions_.lower_bound(start), regions_.lower_bound(start + size));
    drop_clean(start, start + size);
    freed(start);
    regions_[start] = Region{start + size, start, PAGE_NOACCESS, MEM_RESERVE, 0, MEM_PRIVATE};
    allocs_[start] = Alloc{size, MEM_PRIVATE, nullptr, 0, true};
}

// [start, start + size) of an allocation becomes a placeholder; what is before and after it stays what it was.
NTSTATUS AddressSpace::cut_placeholder(u64 start, u64 size) {
    auto it = allocs_.upper_bound(start);
    if (it == allocs_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    u64 ab = it->first, end = ab + it->second.size;
    if (start >= end) return st::MEMORY_NOT_ALLOCATED;
    if (!size && start == ab) size = end - ab;
    if (it->second.type != MEM_PRIVATE || !size || ((start | size) & (kPage - 1)) || start + size > end)
        return st::UNABLE_TO_FREE_VM;
    if (it->second.placeholder && start == ab && size == end - ab) return st::CONFLICTING_ADDRESSES;  // nothing to do
    split_at(start);
    split_at(start + size);
    if (start + size < end) {
        Alloc rest = it->second;
        rest.size = end - start - size;
        allocs_[start + size] = rest;
        for (auto r = regions_.lower_bound(start + size); r != regions_.end() && r->first < end; ++r)
            r->second.alloc_base = start + size;
    }
    if (start > ab) it->second.size = start - ab;
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::join_placeholders(u64 start, u64 size) {
    u64 end = start + size;
    int n = 0;
    for (u64 at = start; at < end; ++n) {
        auto a = allocs_.find(at);
        if (a == allocs_.end() || !a->second.placeholder || at + a->second.size > end) return st::CONFLICTING_ADDRESSES;
        at += a->second.size;
    }
    if (n < 2) return st::CONFLICTING_ADDRESSES;
    allocs_.erase(allocs_.lower_bound(start), allocs_.lower_bound(end));
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::allocate(u64& base, u64& size, u32 type, u32 prot, const VmPlacement& where) {
    if (!size) return invalid_param(4);
    if (!(type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_RESET_UNDO))) return invalid_param(5);
    prot = without_targets(prot);
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    if (type & (MEM_RESET | MEM_RESET_UNDO)) {
        if (!base) return invalid_param(2);
        const u64 end = base + size;
        if (end < base) return st::INVALID_PARAMETER;
        // On Windows, MEM_RESET / MEM_RESET_UNDO only affect fully covered interior pages;
        // partial leading or trailing pages are left untouched so neighboring data stays safe.
        const u64 inner_start = align_up(base, kPage);
        const u64 inner_end = align_down(end, kPage);
        std::lock_guard lk(mu_);
        if (inner_start < inner_end) {
            if (type & MEM_RESET) {
                discard_range(inner_start, inner_end);
            } else if (!undo_reset_range(inner_start, inner_end)) {
                return st::NOT_COMMITTED;
            }
        }
        return st::SUCCESS;
    }
    std::lock_guard lk(mu_);
    // Committing with no address picks one, as if MEM_RESERVE were given too.
    if ((type & MEM_COMMIT) && !base) type |= MEM_RESERVE;

    if (type & MEM_REPLACE_PLACEHOLDER) {
        Alloc* there = placeholder_at(base, align_up(size, kPage));
        if (!(type & MEM_RESERVE) || !there) return st::CONFLICTING_ADDRESSES;
        size = there->size;
#if defined(POCKETNT_DARWIN_A64JIT)
        if (type & MEM_COMMIT) vm_notify_protect(base, size, darwin_notify_prot(prot, MEM_PRIVATE));
#else
        if (type & MEM_COMMIT && mprotect(reinterpret_cast<void*>(base), size, host_prot(prot)) != 0) return st::NO_MEMORY;
#if defined(POCKETNT_X64_GUEST)
        if (type & MEM_COMMIT) vm_notify_protect(base, size, host_prot(prot));
#endif
#endif
        there->placeholder = false;
        bool commit = type & MEM_COMMIT;
        regions_[base] = Region{base + size, base, prot, commit ? MEM_COMMIT : MEM_RESERVE, commit ? prot : 0, MEM_PRIVATE};
        drop_clean(base, base + size);
        return st::SUCCESS;
    }
    if (type & MEM_RESERVE_PLACEHOLDER && (type & MEM_COMMIT || !(type & MEM_RESERVE) || prot != PAGE_NOACCESS))
        return invalid_param(5);

    if (type & MEM_RESERVE) {
        u64 start, len;
        if (base) {
            start = align_down(base, kAllocationGranularity);
            len = align_up(base + size, kPage) - start;
            if (start + len > limit_) return st::INVALID_PARAMETER;
            if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
#if defined(POCKETNT_DARWIN_A64JIT)
            if (g_wow32_base && host_overlaps(start, len)) return st::CONFLICTING_ADDRESSES;
#endif
            if (host_reserve(start, len) == MAP_FAILED) return st::CONFLICTING_ADDRESSES;
        } else {
            len = align_up(size, kPage);
            // Browsers keep room for a sandbox, half as much each time that there is not enough. With 39 bits the first that
            // fits is a quarter of everything, and what comes later, such as Edge's PDF viewer with 64 GB, finds none.
            // A garbage collector's memory is another matter: .NET's for servers, with which its compiler runs, wants 256 GB and
            // ends the program without it. That is not reserved as memory without access.
            if (limit_ <= 1ull << 39 && len >= limit_ / 4 && prot == PAGE_NOACCESS) return st::NO_MEMORY;
            u64 lim = zero_bits_limit(where.zero_bits, limit_ - kAllocationGranularity);
            // The translator takes addresses of 32 bits for granted, also where it does not ask for them. What is not for the
            // program goes above the 2 GB that most 32-bit programs can use.
            u64 lowest = where.lowest;
            if (g_wow_up && !where.zero_bits && !where.highest && !lowest) lowest = 1ull << 31, lim = std::min<u64>(lim, 1ull << 32);
            if (where.highest) lim = std::min(lim, where.highest + 1);
            for (int tries = 0;; ++tries) {
                start = find_free(len, lowest, lim, where.alignment, type & MEM_TOP_DOWN);
                if (!start && lowest == 1ull << 31) start = find_free(len, lowest = 1ull << 32, lim = limit_ - kAllocationGranularity, where.alignment, false);
                if (!start) return st::NO_MEMORY;
                if (host_reserve(start, len) != MAP_FAILED) break;
                if (tries > 8) return st::NO_MEMORY;
                avoid(start, len);
            }
        }
        regions_[start] = Region{start + len, start, prot, MEM_RESERVE, 0, MEM_PRIVATE};
        allocs_[start] = Alloc{len, MEM_PRIVATE, nullptr, 0, (type & MEM_RESERVE_PLACEHOLDER) != 0};
        drop_clean(start, start + len);
#if defined(POCKETNT_DARWIN_A64JIT)
        if (type & MEM_COMMIT) {
            vm_notify_register(start, len, darwin_notify_prot(prot, MEM_PRIVATE));
            regions_[start].state = MEM_COMMIT;
            regions_[start].prot = prot;
        } else {
            vm_notify_register(start, len, 0);
        }
#else
        if (type & MEM_COMMIT) {
            if (mprotect(reinterpret_cast<void*>(start), len, host_prot(prot)) != 0) return st::NO_MEMORY;
            regions_[start].state = MEM_COMMIT;
            regions_[start].prot = prot;
#if defined(POCKETNT_X64_GUEST)
            vm_notify_protect(start, len, host_prot(prot));
#endif
        } else {
#if defined(POCKETNT_X64_GUEST)
            vm_notify_protect(start, len, PROT_NONE);
#endif
        }
#endif
        base = start;
        size = len;
        return st::SUCCESS;
    }

    // Commit inside an existing reservation.
    if (!base) return invalid_param(2);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab) return st::CONFLICTING_ADDRESSES;
        if (std::next(j) == regions_.end() || std::next(j)->first < end) {
            if (j->second.end < end && (std::next(j) == regions_.end() || std::next(j)->first != j->second.end))
                return st::CONFLICTING_ADDRESSES;
        }
    }
    if (allocs_.at(ab).placeholder) return st::CONFLICTING_ADDRESSES;
    if (auto& view = allocs_.at(ab); view.section && !view.section->host_path.empty() && !view.section->image) {
        struct stat sb;
        u64 file_end = view.offset + (end - ab);
        if (fstat(view.section->fd, &sb) == 0 && file_end > static_cast<u64>(sb.st_size)) {
            if (ftruncate(view.section->fd, file_end) != 0) return st::SECTION_NOT_EXTENDED;
            view.section->size = std::max(view.section->size, file_end);
        }
    }
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_protect(start, end - start, darwin_notify_prot(prot, it->second.type));
#else
    if (mprotect(reinterpret_cast<void*>(start), end - start, host_prot(prot)) != 0) return st::NO_MEMORY;
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(start, end - start, host_prot(prot));
#endif
#endif
    apply(start, end, MEM_COMMIT, prot);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

NTSTATUS AddressSpace::free(u64& base, u64& size, u32 type) {
    std::lock_guard lk(mu_);
    if (type == (MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) return cut_placeholder(base, size);
    if (type == (MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) return join_placeholders(base, size);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    if (it->second.end <= base) return st::MEMORY_NOT_ALLOCATED;
    u64 ab = it->second.alloc_base;
    auto& alloc = allocs_.at(ab);

    if (type & MEM_RELEASE) {
        if (alloc.type != MEM_PRIVATE) return st::UNABLE_TO_FREE_VM;
        if (base != ab && !size) return st::FREE_VM_NOT_AT_BASE;
        if (const u64 start = align_down(base, kPage), end = align_up(base + size, kPage); size && end - start != alloc.size) {
            // A part of it, as 32-bit heaps do to have an aligned one: what is before and after stays.
            if (end > ab + alloc.size) return st::UNABLE_TO_FREE_VM;
            if (NTSTATUS s = cut_placeholder(start, end - start); !nt_success(s)) return s;
            base = start;
            size = 0;
            return free(base, size, MEM_RELEASE);
        }
#if defined(POCKETNT_DARWIN_A64JIT)
        vm_notify_unmap(ab, alloc.size);
        // Only host-munmap full 16 KiB host pages not shared with a neighboring sub-16K allocation.
        if ((ab & (kHostPage - 1)) == 0) {
            u64 host_end = align_up(ab + alloc.size, kHostPage);
            auto next_a = allocs_.upper_bound(ab);
            if (next_a == allocs_.end() || next_a->first >= host_end) {
                host_unmap_guest(ab, host_end - ab);
            }
        }
#else
#if defined(POCKETNT_X64_GUEST)
        vm_notify_unmap(ab, alloc.size);
#endif
        munmap(reinterpret_cast<void*>(ab), alloc.size);
#endif
        size = alloc.size;
        regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + alloc.size));
        drop_clean(ab, ab + alloc.size);
        freed(ab);
        ec_mark(ab, alloc.size, false);
        allocs_.erase(ab);
        return st::SUCCESS;
    }
    if (type & MEM_DECOMMIT) {
        u64 start = align_down(base, kPage);
        u64 end = size ? align_up(base + size, kPage) : ab + alloc.size;
        if (end > ab + alloc.size) return st::UNABLE_TO_FREE_VM;
#if defined(POCKETNT_DARWIN_A64JIT)
        vm_notify_invalidate(start, end - start);
        // On macOS, MADV_DONTNEED does not zero pages, while Windows heaps/CLR expect
        // freshly recommitted pages to read as zero. Replace full 16 KiB interior pages with
        // fresh PROT_NONE MAP_ANON mappings (O(1), zero physical RAM) and zero any partial
        // committed leading/trailing 4 KiB sub-pages cleanly.
        const u64 hs = align_up(start, kHostPage);
        const u64 he = align_down(end, kHostPage);
        auto zero_committed_partial = [&](u64 ps, u64 pe) {
            if (ps >= pe) return;
            auto rit = regions_.upper_bound(ps);
            if (rit != regions_.begin() && std::prev(rit)->second.end > ps) --rit;
            for (; rit != regions_.end() && rit->first < pe; ++rit) {
                if (rit->second.state != MEM_COMMIT) continue;
                u64 zs = std::max(rit->first, ps);
                u64 ze = std::min(rit->second.end, pe);
                if (zs < ze) {
                    vm_notify_protect(zs, ze - zs, PAGE_READWRITE);
                    std::memset(gp<void>(zs), 0, static_cast<size_t>(ze - zs));
                }
            }
            vm_notify_protect(ps, pe - ps, 0);
        };
        if (hs < he) {
            zero_committed_partial(start, hs);
            vm_notify_unmap(hs, he - hs);
            mmap(gp<void>(hs), static_cast<size_t>(he - hs), PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            vm_notify_register(hs, he - hs, 0);
            zero_committed_partial(he, end);
        } else {
            zero_committed_partial(start, end);
        }
#else
        void* p = reinterpret_cast<void*>(start);
#if defined(POCKETNT_X64_GUEST)
        vm_notify_invalidate(start, end - start);
#endif
        madvise(p, end - start, MADV_DONTNEED);
        mprotect(p, end - start, PROT_NONE);
#if defined(POCKETNT_X64_GUEST)
        vm_notify_protect(start, end - start, PROT_NONE);
#endif
#endif
        apply(start, end, MEM_RESERVE, 0);
        base = start;
        size = end - start;
        return st::SUCCESS;
    }
    return invalid_param(4);
}

#if !defined(POCKETNT_DARWIN_A64JIT)
// Android does not let an app run pages of a file that were changed. They become memory of no file then, in one
// step: other threads may be running there.
static bool detach_from_file(u64 start, u64 end, int prot) {
#if defined(__linux__)
    const u64 size = end - start;
    // With a page before and after, or it may become one with a thread's stack, which must not be run either.
    void* room = mmap(nullptr, size + 2 * kPage, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (room == MAP_FAILED) return false;
    void* p = static_cast<u8*>(room) + kPage;
    iovec to{p, size}, from{reinterpret_cast<void*>(start), size};
    const bool done = mprotect(p, size, PROT_READ | PROT_WRITE) == 0 &&
                      process_vm_readv(getpid(), &to, 1, &from, 1, 0) == static_cast<ssize_t>(size) &&
                      mprotect(p, size, prot) == 0 &&
                      mremap(p, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, reinterpret_cast<void*>(start)) != MAP_FAILED;
    if (done) {
        munmap(room, kPage);
        munmap(static_cast<u8*>(p) + size, kPage);
    } else {
        logf("[vm] changed code at %llx (%llx bytes) cannot run: %s", (unsigned long long)start, (unsigned long long)size,
             strerror(errno));
        munmap(room, size + 2 * kPage);
    }
    return done;
#else
    (void)start;
    (void)end;
    (void)prot;
    return false;
#endif
}
#endif

// Pages of a view are to be copied when they are written to. Windows' database engine changes its files in memory like this, and
// only after its log does it write to them.
bool AddressSpace::make_private(u64 start, u64 end) {
    auto it = std::prev(regions_.upper_bound(start));
    if (it->second.type != MEM_MAPPED) return true;
    const auto a = allocs_.find(it->second.alloc_base);
    if (a == allocs_.end() || !a->second.section || a->second.section->fd < 0) return true;
    split_at(start);
    split_at(end);
    for (it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        if (!it->second.shared) continue;
#if defined(POCKETNT_DARWIN_A64JIT)
        u64 seg_start = align_down(it->first, kHostPage);
        u64 seg_end = align_up(it->second.end, kHostPage);
        vm_notify_unmap(seg_start, seg_end - seg_start);
        if (mmap(gp<void>(seg_start), seg_end - seg_start, host_prot(it->second.prot),
                 MAP_PRIVATE | MAP_FIXED, a->second.section->fd,
                 static_cast<off_t>(a->second.offset + seg_start - a->first)) == MAP_FAILED)
            return false;
        // Re-register every region overlapped by the remapped 16 KiB host range so sibling
        // 4 KiB sub-pages keep their shadow VM permissions and private-mapping state.
        auto rit = regions_.upper_bound(seg_start);
        if (rit != regions_.begin() && std::prev(rit)->second.end > seg_start) --rit;
        for (; rit != regions_.end() && rit->first < seg_end; ++rit) {
            const u64 rs = std::max(rit->first, seg_start);
            const u64 re = std::min(rit->second.end, seg_end);
            if (rs < re) {
                vm_notify_register(rs, re - rs,
                                   rit->second.state == MEM_COMMIT
                                       ? darwin_notify_prot(rit->second.prot, rit->second.type)
                                       : 0u);
                if (rit->first >= seg_start && rit->second.end <= seg_end) {
                    rit->second.shared = false;
                }
            }
        }
#else
        if (mmap(reinterpret_cast<void*>(it->first), it->second.end - it->first, host_prot(it->second.prot), MAP_PRIVATE | MAP_FIXED,
                 a->second.section->fd, static_cast<off_t>(a->second.offset + it->first - a->first)) == MAP_FAILED)
            return false;
#endif
        it->second.shared = false;
    }
    return true;
}

NTSTATUS AddressSpace::protect(u64& base, u64& size, u32 prot, u32& old_prot) {
    prot = without_targets(prot);
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    std::lock_guard lk(mu_);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    old_prot = it->second.prot;
#if defined(POCKETNT_DARWIN_A64JIT)
    bool any_exec = false;
#endif
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab || j->second.state != MEM_COMMIT) return st::NOT_COMMITTED;
#if defined(POCKETNT_DARWIN_A64JIT)
        if (j->second.prot & 0xF0u) any_exec = true;
#endif
    }
    if (prot & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) && !make_private(start, end)) return st::NO_MEMORY;
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_protect(start, end - start, darwin_notify_prot(prot, it->second.type, any_exec));
#else
    const int host = host_prot(prot);
    if (mprotect(reinterpret_cast<void*>(start), end - start, host) != 0 &&
        !(errno == EACCES && host & PROT_EXEC && allocs_.at(ab).type == MEM_IMAGE && detach_from_file(start, end, host)))
        return st::INVALID_PAGE_PROTECTION;
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(start, end - start, host);
#endif
#endif
    apply(start, end, MEM_COMMIT, prot);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

bool AddressSpace::query(u64 addr, MemInfo& out) {
    std::lock_guard lk(mu_);
    std::memset(&out, 0, sizeof(out));
    u64 page = align_down(addr, kPage);
    out.BaseAddress = page;
    auto it = regions_.upper_bound(page);
    if (it != regions_.begin() && std::prev(it)->second.end > page) {
        --it;
        const Region& r = it->second;
        out.AllocationBase = r.alloc_base;
        // Always the same for a program or library. Windows' translator goes by it: only where there may be code does it forget
        // what it translated when that is unmapped.
        out.AllocationProtect = r.type == MEM_IMAGE ? PAGE_EXECUTE_WRITECOPY : r.alloc_prot;
        out.State = r.state;
        out.Protect = r.state == MEM_COMMIT ? r.prot : 0;
        out.Type = r.type;
        u64 end = r.end;
        for (auto j = std::next(it); j != regions_.end() && j->first == end; ++j) {
            if (j->second.alloc_base != r.alloc_base || j->second.state != r.state ||
                (r.state == MEM_COMMIT && j->second.prot != r.prot))
                break;
            end = j->second.end;
        }
        out.RegionSize = end - page;
        return true;
    }
    if (page > kHighestUserAddress) return false;
    u64 last = limit_ - kAllocationGranularity;
    if (page >= last) {  // not free, or programs would try to have it
        out.AllocationBase = last;
        out.AllocationProtect = PAGE_NOACCESS;
        out.State = MEM_RESERVE;
        out.Type = MEM_PRIVATE;
        out.RegionSize = kHighestUserAddress + 1 - page;
        return true;
    }
    u64 next = it == regions_.end() ? last : it->first;
    out.State = MEM_FREE;
    out.Protect = PAGE_NOACCESS;
    out.RegionSize = next > page ? next - page : kPage;
    return true;
}

NTSTATUS AddressSpace::map_view(u64& base, u64 size, u32 type, u32 prot, int fd, u64 offset, bool shared,
                                std::shared_ptr<Section> section, u64 zero_bits, u64 committed, u64 behind) {
    std::lock_guard lk(mu_);
    u64 len = align_up(size, kPage) + behind;
    u64 host_len = align_up(len, kHostPage);
    int flags = (shared ? MAP_SHARED : MAP_PRIVATE) | (fd < 0 ? MAP_ANONYMOUS : 0);
    u64 start = base;
    if (type & MEM_REPLACE_PLACEHOLDER) {
        type &= ~MEM_REPLACE_PLACEHOLDER;
        if (!placeholder_at(start, len)) return st::CONFLICTING_ADDRESSES;
#if defined(POCKETNT_X64_GUEST) || defined(POCKETNT_DARWIN_A64JIT)
        vm_notify_unmap(start, len);
#endif
        if (mmap(gp<void>(start), host_len, host_prot(prot), flags | MAP_FIXED, fd, static_cast<off_t>(offset)) == MAP_FAILED)
            return to_placeholder(start, len), st::NO_MEMORY;
    } else if (start) {
        if (start & (kAllocationGranularity - 1)) return st::MAPPED_ALIGNMENT;
        if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
#if defined(POCKETNT_DARWIN_A64JIT)
        if (g_wow32_base && host_overlaps(start, len)) return st::CONFLICTING_ADDRESSES;
#endif
        if (host_map_guest(start, host_len, host_prot(prot), flags, fd, offset) == MAP_FAILED)
            return st::CONFLICTING_ADDRESSES;
    } else {
        u64 lim = zero_bits_limit(zero_bits, limit_ - kAllocationGranularity);
        // An x64 program has its DLLs far from what it allocates, as on Windows. x64 compilers first try addresses of 32 bits
        // relative to the code. .NET's gives that up for good when it fails once, which is to be early: that it fails first
        // in a dynamic method, late, makes .NET crash when the method is freed.
#if defined(POCKETNT_X64_GUEST)
        const bool x64_high_images = !g_wow;
#else
        const bool x64_high_images = g_ec;
#endif
        u64 low = x64_high_images && type == MEM_IMAGE && !zero_bits ? 0x3000000000 : 0;
        if (g_wow_up && !zero_bits) {  // as in allocate(); the DLLs of ARM64 code are above
            low = type == MEM_IMAGE ? 1ull << 32 : 1ull << 31;
            if (type != MEM_IMAGE) lim = 1ull << 32;
        }
#if defined(POCKETNT_DARWIN_A64JIT)
        if (g_wow32_base && type == MEM_IMAGE && !zero_bits) {
            low = std::max(low, kDarwinVaLow);
        }
#endif
        for (int tries = 0;; ++tries) {
            start = find_free(len, low, lim, 0, false);
            if (!start && low) start = find_free(len, low = 0, lim = std::max(lim, zero_bits_limit(zero_bits, limit_ - kAllocationGranularity)), 0, false);
            if (!start) return st::NO_MEMORY;
            if (host_map_guest(start, host_len, host_prot(prot), flags, fd, offset) != MAP_FAILED) break;
            if (tries > 8) return st::NO_MEMORY;
            avoid(start, len);
        }
    }
    len -= behind;
    regions_[start] = Region{start + len, start, prot, MEM_COMMIT, prot, type, shared && fd >= 0};
    allocs_[start] = Alloc{len, type, std::move(section), offset, false, behind};
    if (behind) regions_[start + len] = Region{start + len + behind, start + len, PAGE_NOACCESS, MEM_RESERVE, 0, MEM_PRIVATE};
    drop_clean(start, start + len + behind);
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_register(start, committed && committed < len ? committed : len, darwin_notify_prot(prot, type));
    if (committed && committed < len) {
        vm_notify_register(start + committed, len - committed, PAGE_NOACCESS);
        apply(start + committed, start + len, MEM_RESERVE, 0);
    }
    if (behind) vm_notify_register(start + len, behind, 0);
#else
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(start, committed && committed < len ? committed : len, host_prot(prot));
#endif
    if (committed && committed < len) {
        mprotect(reinterpret_cast<void*>(start + committed), len - committed, PROT_NONE);
#if defined(POCKETNT_X64_GUEST)
        vm_notify_protect(start + committed, len - committed, PROT_NONE);
#endif
        apply(start + committed, start + len, MEM_RESERVE, 0);
    }
#endif
    base = start;
    return st::SUCCESS;
}

void AddressSpace::drop_behind(u64 end, u64 size) {
    pieces_unmapped(end);
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_unmap(end, size);
    if ((end & (kHostPage - 1)) == 0) {
        host_unmap_guest(end, align_up(size, kHostPage));
    }
#else
    munmap(reinterpret_cast<void*>(end), size);
#endif
    regions_.erase(regions_.lower_bound(end), regions_.lower_bound(end + size));
    drop_clean(end, end + size);
    freed(end);
}

NTSTATUS AddressSpace::unmap_view(u64 base, bool leave_placeholder) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::NOT_MAPPED_VIEW;
    --it;
    if (it->second.end <= base) return st::NOT_MAPPED_VIEW;
    u64 ab = it->second.alloc_base;
    auto a = allocs_.find(ab);
    if (a == allocs_.end() || a->second.type == MEM_PRIVATE) return st::NOT_MAPPED_VIEW;
    if (a->second.behind) drop_behind(ab + a->second.size, a->second.behind);
    if (leave_placeholder) return to_placeholder(ab, a->second.size), st::SUCCESS;
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_unmap(ab, a->second.size);
    host_unmap_guest(ab, align_up(a->second.size, kHostPage));
#else
#if defined(POCKETNT_X64_GUEST)
    vm_notify_unmap(ab, a->second.size);
#endif
    munmap(reinterpret_cast<void*>(ab), a->second.size);
#endif
    regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + a->second.size));
    drop_clean(ab, ab + a->second.size);
    freed(ab);
    ec_mark(ab, a->second.size, false);
    allocs_.erase(a);
    return st::SUCCESS;
}

void AddressSpace::extend_section(const Section& sec, u64 new_size) {
    if (sec.host_path.empty() || sec.image || sec.fd < 0) return;
    struct stat sec_sb{};
    const bool have_stat = fstat(sec.fd, &sec_sb) == 0;
    const u64 file_end = align_up(new_size, kPage);
    std::lock_guard lk(mu_);
    for (auto& [ab, a] : allocs_) {
        if (a.type != MEM_MAPPED || a.placeholder || !a.section || a.section->image || a.section->host_path.empty())
            continue;
        bool same = a.section.get() == &sec;
        if (!same && have_stat && a.section->fd >= 0) {
            struct stat vsb{};
            same = fstat(a.section->fd, &vsb) == 0 && vsb.st_dev == sec_sb.st_dev && vsb.st_ino == sec_sb.st_ino;
        }
        if (!same || file_end <= a.offset) continue;
        a.section->size = std::max(a.section->size, new_size);
        const u64 commit_end = std::min(ab + a.size, ab + (file_end - a.offset));
        std::vector<std::tuple<u64, u64, u32>> to_commit;
        for (auto it = regions_.lower_bound(ab); it != regions_.end() && it->first < commit_end; ++it) {
            if (it->second.alloc_base != ab || it->second.state != MEM_RESERVE) continue;
            const u64 rs = it->first, re = std::min(it->second.end, commit_end);
            if (rs < re) to_commit.emplace_back(rs, re, it->second.alloc_prot);
        }
        for (auto [rs, re, p] : to_commit) {
#if defined(POCKETNT_DARWIN_A64JIT)
            vm_notify_protect(rs, re - rs, p);
#else
            if (mprotect(reinterpret_cast<void*>(rs), re - rs, host_prot(p)) != 0) continue;
#if defined(POCKETNT_X64_GUEST)
            vm_notify_protect(rs, re - rs, host_prot(p));
#endif
#endif
            apply(rs, re, MEM_COMMIT, p);
        }
    }
}

bool AddressSpace::commit_extended_view(u64 addr) {
    const u64 page = align_down(addr, kPage);
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(page);
    if (it == regions_.begin()) return false;
    --it;
    if (it->second.end <= page || it->second.type != MEM_MAPPED || it->second.state != MEM_RESERVE) return false;
    const u64 ab = it->second.alloc_base;
    auto ait = allocs_.find(ab);
    if (ait == allocs_.end() || ait->second.placeholder) return false;
    const Alloc& a = ait->second;
    if (!a.section || a.section->host_path.empty() || a.section->image || a.section->fd < 0) return false;
    struct stat sb{};
    if (fstat(a.section->fd, &sb) != 0) return false;
    const u64 cur_size = std::max<u64>(a.section->size, static_cast<u64>(sb.st_size));
    const u64 file_end = align_up(cur_size, kPage);
    if (a.offset + (page - ab) >= file_end) return false;
    const u64 rs = it->first;
    const u64 re = std::min(it->second.end, ab + (file_end - a.offset));
    const u32 p = it->second.alloc_prot;
    if (rs >= re) return false;
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_protect(rs, re - rs, p);
#else
    if (mprotect(reinterpret_cast<void*>(rs), re - rs, host_prot(p)) != 0) return false;
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(rs, re - rs, host_prot(p));
#endif
#endif
    a.section->size = cur_size;
    apply(rs, re, MEM_COMMIT, p);
    return true;
}

std::shared_ptr<Section> AddressSpace::section_at(u64 addr) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return nullptr;
    --it;
    if (it->second.end <= addr) return nullptr;
    auto a = allocs_.find(it->second.alloc_base);
    return a == allocs_.end() ? nullptr : a->second.section;
}

std::vector<std::shared_ptr<Section>> AddressSpace::sections() {
    std::lock_guard lk(mu_);
    std::vector<std::shared_ptr<Section>> out;
    for (auto& [base, a] : allocs_)
        if (a.section) out.push_back(a.section);
    return out;
}

static bool access_ok(u32 prot, bool write) {
    switch (prot & 0xFF) {
        case PAGE_READONLY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ: return !write;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return true;
    }
    return false;
}


bool AddressSpace::accessible(u64 addr, u64 len, bool write) {
    const u64 end = addr + (len ? len : 1);
    if (end < addr) return false;
    u64 guard = 0;
    {
        std::lock_guard lk(mu_);
        auto it = regions_.upper_bound(addr);
        if (it == regions_.begin()) return false;
        --it;
        for (u64 cur = addr; cur < end && !guard;) {
            if (it == regions_.end() || it->first > cur || it->second.end <= cur) return false;
            if (it->second.state != MEM_COMMIT) return false;
            if (it->second.prot & PAGE_GUARD) guard = cur;
            else if (!access_ok(it->second.prot, write)) return false;
            cur = it->second.end;
            ++it;
        }
    }
    // What a program gives to the kernel can be on a part of its stack that it has not been to yet.
    return !guard || (grow_stack(guard) != StackGrowth::None && accessible(addr, len, write));
}

void AddressSpace::mark(u64 start, u64 size, bool clean) {
    const u64 raw_end = start + size;
    if (!size || raw_end < start) return;
    const u64 end = align_up(raw_end, kPage);
    if (!end || end < start) return;
    std::lock_guard lk(mu_);
    for (u64 page = align_down(start, kPage); page < end; page += kPage) {
        auto it = regions_.upper_bound(page);
        if (it == regions_.begin() || (--it)->second.end <= page || it->second.state != MEM_COMMIT) continue;
#if defined(POCKETNT_DARWIN_A64JIT)
        // On macOS, host_prot() strips PROT_EXEC because guest pages are data-only; inspect
        // the Windows protection directly to match Linux's (PROT_WRITE && PROT_EXEC) filter.
        const u32 wp = it->second.prot;
        const u32 bp = wp & 0xFFu;
        if ((wp & PAGE_GUARD) || (bp != PAGE_EXECUTE_READWRITE && bp != PAGE_EXECUTE_WRITECOPY)) continue;
        if (clean) {
            if (!clean_.insert(page).second) continue;
            // Publish clean state before removing host write permission so a concurrent
            // fault triggered by a64jit_vm_protect always observes the page as clean.
            cleans_.store(clean_.size(), std::memory_order_release);
            // Arm exact 4 KiB write-protection (without A64JIT_PROT_SOFT_RO and without
            // invalidating ARM64 code cache) so writes trap as CleanCode while sibling
            // 4 KiB sub-pages inside the 16 KiB host page remain writable via RW alias.
            if (a64jit_vm_protect(page, kPage, A64JIT_PROT_READ | A64JIT_PROT_EXEC) != 0) {
                clean_.erase(page);
                cleans_.store(clean_.size(), std::memory_order_release);
            }
        } else {
            if (!clean_.count(page)) continue;
            // Restore host write permission before clearing clean state so any thread that
            // observes the page as no longer clean can immediately retry its store.
            if (a64jit_vm_protect(page, kPage, A64JIT_PROT_READ | A64JIT_PROT_WRITE | A64JIT_PROT_EXEC) == 0) {
                clean_.erase(page);
                cleans_.store(clean_.size(), std::memory_order_release);
            }
        }
#else
        const int host = host_prot(it->second.prot);
        if (!(host & PROT_WRITE) || !(host & PROT_EXEC)) continue;
        if (clean) {
            if (!clean_.insert(page).second) continue;
            // Publish clean state before removing host write permission so a concurrent
            // fault triggered by mprotect always observes the page as clean.
            cleans_.store(clean_.size(), std::memory_order_release);
            if (mprotect(reinterpret_cast<void*>(page), kPage, host & ~PROT_WRITE) != 0) {
                clean_.erase(page);
                cleans_.store(clean_.size(), std::memory_order_release);
            }
        } else {
            if (!clean_.count(page)) continue;
            // Restore host write permission before clearing clean state so any thread that
            // observes the page as no longer clean can immediately retry its store.
            if (mprotect(reinterpret_cast<void*>(page), kPage, host) == 0) {
                clean_.erase(page);
                cleans_.store(clean_.size(), std::memory_order_release);
            }
        }
#endif
    }
}

bool AddressSpace::clean(u64 addr) {
    if (!cleans_.load(std::memory_order_acquire)) return false;
    std::lock_guard lk(mu_);
    return clean_.count(align_down(addr, kPage)) != 0;
}

AccessFault AddressSpace::classify_fault(u64 addr, bool write, bool exec) {
    std::lock_guard lk(mu_);
    const u64 page = align_down(addr, kPage);
    auto it = regions_.upper_bound(page);
    if (it == regions_.begin()) return AccessFault::Denied;
    --it;
    const Region& r = it->second;
    if (r.end <= page || r.state != MEM_COMMIT || (r.prot & PAGE_GUARD)) return AccessFault::Denied;
#if defined(POCKETNT_DARWIN_A64JIT)
    const u32 bp = r.prot & 0xFF;
    const bool ok = exec ? (bp == PAGE_EXECUTE || bp == PAGE_EXECUTE_READ ||
                            bp == PAGE_EXECUTE_READWRITE || bp == PAGE_EXECUTE_WRITECOPY)
                         : access_ok(r.prot, write);
#else
    const int host = host_prot(r.prot);
    const bool ok = exec ? (host & PROT_EXEC) != 0 : write ? (host & PROT_WRITE) != 0 : (host & PROT_READ) != 0;
#endif
    if (!ok) return AccessFault::Denied;
    if (write && !clean_.empty() && clean_.count(page)) return AccessFault::CleanCode;
    return AccessFault::Allowed;
}

std::vector<u64> AddressSpace::open_clean(u64 addr, u64 len) {
    std::vector<u64> pages;
    if (!len || !cleans_.load(std::memory_order_acquire)) return pages;
    const u64 end = addr + len;
    if (end < addr) return pages;
    std::lock_guard lk(mu_);
    for (auto it = clean_.lower_bound(align_down(addr, kPage)); it != clean_.end() && *it < end; ++it) pages.push_back(*it);
    for (u64 p : pages) mark(p, kPage, false);
    return pages;
}

bool AddressSpace::clear_guard(u64 addr) {
    std::lock_guard lk(mu_);
    u64 page = align_down(addr, kPage);
    auto it = regions_.upper_bound(page);
    if (it == regions_.begin()) return false;
    --it;
    if (it->second.end <= page || it->second.state != MEM_COMMIT || !(it->second.prot & PAGE_GUARD)) return false;
    u32 prot = it->second.prot & ~PAGE_GUARD;
#if defined(POCKETNT_DARWIN_A64JIT)
    vm_notify_protect(page, kPage, prot);
#else
    mprotect(reinterpret_cast<void*>(page), kPage, host_prot(prot));
#if defined(POCKETNT_X64_GUEST)
    vm_notify_protect(page, kPage, host_prot(prot));
#endif
#endif
    apply(page, page + kPage, MEM_COMMIT, prot);
    return true;
}

#if defined(POCKETNT_DARWIN_A64JIT)
extern "C" {
int a64jit_vm_needs_bounce(uint64_t va, size_t len, int for_write);
int a64jit_vm_copy_to_guest(uint64_t dst_va, const void* src, size_t len);
int a64jit_vm_copy_from_guest(void* dst, uint64_t src_va, size_t len);
}

void AddressSpace::register_virtual_readonly(u64 base, u64 size) {
    std::lock_guard lk(mu_);
    u64 start = align_down(base, kPage);
    u64 len = align_up(size, kPage);
    regions_[start] = Region{start + len, start, PAGE_READONLY, MEM_COMMIT, PAGE_READONLY, MEM_PRIVATE};
    allocs_[start] = Alloc{len, MEM_PRIVATE, nullptr, 0, false, 0};
}

void AddressSpace::enable_wow32_window(int kusd_fd) {
    std::lock_guard lk(mu_);
    if (g_wow32_base != 0) return;
    void* win = map_at(kWow32Base, 0x100000000ull, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
    if (win == MAP_FAILED) {
        fatal("cannot reserve 4 GiB WOW64 low-VA window at 0x%llx: %s",
              static_cast<unsigned long long>(kWow32Base), strerror(errno));
    }
    // Map KUSER_SHARED_DATA (0x7FFE0000, 16 KiB aligned) read-only inside the 4 GiB window
    // so redirected 32-bit reads hit live shared time/KUSD memory with zero faults.
    if (kusd_fd >= 0) {
        void* km = mmap(reinterpret_cast<void*>(kWow32Base + kUserSharedData), kHostPage,
                        PROT_READ, MAP_SHARED | MAP_FIXED, kusd_fd, 0);
        if (km == MAP_FAILED) {
            PN_INFO("[wow] warning: could not map KUSD directly into wow32 window (%s); falling back to SIGBUS",
                    strerror(errno));
        }
    }
    g_wow32_base = kWow32Base;
    vm_notify_set_wow32_base(kWow32Base);
    vm_notify_register(kUserSharedData, kPage, PAGE_READONLY);
    known_.fill({});
    reload_host_ranges();
    PN_INFO("[wow] 4 GiB virtual low-VA window active at host 0x%llx",
            static_cast<unsigned long long>(kWow32Base));
}

bool vm_needs_bounce(u64 va, size_t len, bool for_write) {
    return a64jit_vm_needs_bounce(va, len, for_write ? 1 : 0) != 0;
}

bool vm_copy_to_guest(u64 dst_va, const void* src, size_t len) {
    if (!len) return true;
    if (!AddressSpace::get().writable(dst_va, len)) return false;
    about_to_write(dst_va, len);
    return a64jit_vm_copy_to_guest(dst_va, src, len) != 0;
}

bool vm_copy_from_guest(void* dst, u64 src_va, size_t len) {
    if (!len) return true;
    if (!AddressSpace::get().readable(src_va, len)) return false;
    return a64jit_vm_copy_from_guest(dst, src_va, len) != 0;
}
#endif

}  // namespace pn
