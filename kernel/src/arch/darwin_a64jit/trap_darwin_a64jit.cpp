// Windows ARM64 guest execution, trap, callback, and thread-control backend for
// macOS Apple Silicon (anynt-a64jit: zero-VM same-ISA ARM64->ARM64 dynamic binary rewriter).
#include <os/os_sync_wait_on_address.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "a64jit.h"
#include "a64jit_internal.hpp"

#include "../../boot.hpp"
#include "../../console.hpp"
#include "../../counter.hpp"
#include "../../file.hpp"
#include "../../image.hpp"
#include "../../ke.hpp"
#include "../../log.hpp"
#include "../../nt/power.hpp"
#include "../../oldcpu.hpp"
#include "../../os_compat.hpp"
#include "../../spawn.hpp"
#include "../../syscall.hpp"
#include "../../thread.hpp"
#include "../../trap.hpp"
#include "../../vm.hpp"
#include "../../win32k/session.hpp"

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

// ---- anynt-a64jit VM & code cache synchronization hooks -----------------------------------

static u32 win_prot_to_a64jit(u32 win_prot) {
    if (win_prot == 0u) return A64JIT_PROT_RESERVE;
    u32 p = A64JIT_PROT_NONE;
    switch (win_prot & 0xFFu) {
        case PAGE_NOACCESS:
            p = A64JIT_PROT_NONE;
            break;
        case PAGE_READONLY:
            p = A64JIT_PROT_READ | ((win_prot & 0x80000000u) ? A64JIT_PROT_SOFT_RO : 0u);
            break;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
            p = A64JIT_PROT_READ | A64JIT_PROT_WRITE;
            break;
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
            p = A64JIT_PROT_READ | A64JIT_PROT_EXEC | ((win_prot & 0x80000000u) ? A64JIT_PROT_SOFT_RO : 0u);
            break;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            p = A64JIT_PROT_READ | A64JIT_PROT_WRITE | A64JIT_PROT_EXEC;
            break;
        default:
            p = A64JIT_PROT_NONE;
            break;
    }
    if (win_prot & PAGE_GUARD) p |= A64JIT_PROT_GUARD;
    return p;
}

void vm_notify_register(u64 addr, u64 size, u32 win_prot) {
    if (!size) return;
    a64jit_vm_register(addr, static_cast<size_t>(size), win_prot_to_a64jit(win_prot));
}

void vm_notify_protect(u64 addr, u64 size, u32 win_prot) {
    if (!size) return;
    const u32 p = win_prot_to_a64jit(win_prot);
    a64jit_vm_protect(addr, static_cast<size_t>(size), p);
    // Invalidate translated blocks whenever a range becomes executable (fresh JIT/PE)
    // or inaccessible/guarded so stale translations are never executed.
    if ((p & A64JIT_PROT_EXEC) || (p & A64JIT_PROT_GUARD) ||
        p == A64JIT_PROT_NONE || p == A64JIT_PROT_RESERVE) {
        a64jit_invalidate_range(addr, static_cast<size_t>(size));
    }
}

void vm_notify_unmap(u64 addr, u64 size) {
    if (!size) return;
    a64jit_vm_unmap(addr, static_cast<size_t>(size));
}

void vm_notify_invalidate(u64 addr, u64 size) {
    if (!size) return;
    a64jit_invalidate_range(addr, static_cast<size_t>(size));
}

void vm_notify_zero(u64 addr, u64 size) {
    if (!size) return;
    a64jit_vm_zero(addr, static_cast<size_t>(size));
}

void vm_notify_set_kusd(void* rw) {
    a64jit_set_kusd(rw);
}

void vm_notify_set_wow32_base(u64 base) {
    a64jit_set_wow32_base(base);
}

void vm_notify_image_cache(const std::string& cache_path, u64 base, u64 size, const ImageCacheOrigin& origin) {
    if (cache_path.empty() || !base || !size) return;
    a64jit_image_origin_t o{};
    o.device      = origin.device;
    o.inode       = origin.inode;
    o.file_size   = origin.file_size;
    o.changed_s   = origin.changed_s;
    o.changed_ns  = origin.changed_ns;
    o.modified_s  = origin.modified_s;
    o.modified_ns = origin.modified_ns;
    o.image_size  = origin.image_size;
    a64jit_image_register_and_load(cache_path.c_str(), base, size, &o);
}

// No-op: anynt-a64jit intercepts 100% of guest `svc #imm16` instructions directly
// at translation time (~30 ns/call, zero XNU kernel traps).
void patch_syscall_stubs(u64, const ImageInfo&, const std::u16string&) {}

// ---- register / Windows ARM64 CONTEXT conversion ------------------------------------------

void context_from_uc(const TrapContext* uc, Context& c) {
    std::memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    if (!uc) return;
    c.Cpsr = static_cast<u32>(uc->nzcv & 0xF0000000u);
    for (int i = 0; i < 31; ++i) c.X[i] = uc->x[i];
    c.Sp = uc->sp;
    c.Pc = uc->pc;
    for (int i = 0; i < 32; ++i) {
        c.V[i].lo = uc->v[i].lo;
        c.V[i].hi = uc->v[i].hi;
    }
    c.Fpcr = uc->fpcr;
    c.Fpsr = uc->fpsr;
}

void context_to_uc(const Context& c, TrapContext* uc) {
    if (!uc) return;
    const u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        for (int i = 0; i < 29; ++i) uc->x[i] = c.X[i];
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        uc->x[29] = c.X[29];
        uc->x[30] = c.X[30];
        uc->sp = c.Sp;
        uc->pc = c.Pc;
        uc->nzcv = static_cast<u64>(c.Cpsr & 0xF0000000u);
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        const int n = all ? 32 : 16;
        for (int i = 0; i < n; ++i) {
            uc->v[i].lo = c.V[i].lo;
            uc->v[i].hi = c.V[i].hi;
        }
        uc->fpcr = c.Fpcr;
        uc->fpsr = c.Fpsr;
    }
}

// ---- diagnostics --------------------------------------------------------------------------

void dump_state(TrapContext* uc, u64 addr) {
    if (!uc) return;
    MemInfo mi;
    if (addr && AddressSpace::get().query(addr, mi)) {
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize, mi.State,
             mi.Protect, mi.Type);
    }
    const u64 mask = AddressSpace::get().limit() - 1;
    u64 fp = uc->x[29];
    std::string bt;
    for (int k = 0; k < 32 && fp && AddressSpace::get().readable(fp, 16); ++k) {
        char b[24];
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
        bt += b;
        u64 next_fp = *gp<u64>(fp);
        if (next_fp <= fp) break;
        fp = next_fp;
    }
    logf("  pc=%llx sp=%llx lr=%llx nzcv=%08llx backtrace:%s",
         (unsigned long long)uc->pc, (unsigned long long)uc->sp,
         (unsigned long long)(uc->x[30] & mask), (unsigned long long)uc->nzcv, bt.c_str());
    for (int r = 0; r < 31; r += 4) {
        logf("  x%-2d %016llx %016llx %016llx %016llx", r, (unsigned long long)uc->x[r],
             (unsigned long long)uc->x[r + 1],
             (unsigned long long)(r + 2 < 31 ? uc->x[r + 2] : 0),
             (unsigned long long)(r + 3 < 31 ? uc->x[r + 3] : 0));
    }
}

// ---- exceptions, APCs, stack growth, clean-code notifications -----------------------------

void raise_exception(TrapContext* uc, const ExceptionRecord& rec) {
    Context ctx;
    context_from_uc(uc, ctx);
    const u64 sp = align_down(ctx.Sp - 0x450, 16);
    if (!AddressSpace::get().writable(sp, 0x450)) grow_stack(sp);
    if (!AddressSpace::get().writable(sp, 0x450)) {
        logf("[exception] %08x at %llx: no room on the stack (sp=%llx), terminating",
             rec.ExceptionCode, (unsigned long long)rec.ExceptionAddress,
             (unsigned long long)ctx.Sp);
        dump_state(uc, rec.ExceptionAddress);
        exit_process(rec.ExceptionCode);
    }
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    *gp<u64>(sp + 0x390) = ctx.Sp;  // machine frame
    *gp<u64>(sp + 0x398) = ctx.Pc;
    std::memcpy(gp<void>(sp + 0x3B0), &rec, sizeof(rec));
    uc->sp = sp;
    uc->pc = g_ntdll.KiUserExceptionDispatcher;
}

static void raise_code_written(TrapContext* uc, u64 addr) {
    ExceptionRecord rec{};
    rec.ExceptionCode = 0xC0000006u;  // STATUS_IN_PAGE_ERROR
    rec.ExceptionAddress = uc->pc;
    rec.NumberParameters = 3;
    rec.ExceptionInformation[0] = 1;
    rec.ExceptionInformation[1] = addr;
    rec.ExceptionInformation[2] = 0xFFFFFFFFC0000723ull;  // STATUS_EXECUTABLE_MEMORY_WRITE
    if (g_verbose >= 2) {
        logf("[exception] translated code written at %llx, pc=%llx",
             (unsigned long long)addr, (unsigned long long)rec.ExceptionAddress);
    }
    raise_exception(uc, rec);
}

void about_to_write(u64 addr, u64 len) {
    auto pages = AddressSpace::get().open_clean(addr, len);
    if (t_self) t_self->wrote_code.insert(t_self->wrote_code.end(), pages.begin(), pages.end());
}

static void tell_translator(TrapContext* uc) {
    if (!t_self || t_self->wrote_code.empty()) return;
    const u64 page = t_self->wrote_code.back();
    t_self->wrote_code.pop_back();
    raise_code_written(uc, page);
}

static void to_emulator(TrapContext* uc) {
    if (!g_ec || ec_native(uc->pc) || !g_ntdll.KiUserEmulationDispatcher) return;
    Context ctx;
    context_from_uc(uc, ctx);
    const u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof ctx);
    uc->sp = sp;
    uc->pc = g_ntdll.KiUserEmulationDispatcher;
}

bool deliver_apc(TrapContext* uc, u64 status_for_x0) {
    Thread* th = t_self;
    if (!th || !uc || !g_ntdll.KiUserApcDispatcher) return false;
    Apc apc;
    {
        std::lock_guard lk(wait_mutex());
        if (th->apcs.empty()) return false;
        apc = th->apcs.front();
        th->apcs.pop_front();
    }
    Context ctx;
    context_from_uc(uc, ctx);
    ctx.X[0] = status_for_x0;
    const u64 sp = align_down(ctx.Sp - (0x30 + sizeof(Context)), 16);
    if (!AddressSpace::get().writable(sp, 0x30 + sizeof(Context))) grow_stack(sp);
    std::memset(gp<void>(sp), 0, 0x30);
    *gp<u64>(sp + 0x00) = apc.routine;
    *gp<u64>(sp + 0x08) = apc.arg1;
    *gp<u64>(sp + 0x10) = apc.arg2;
    *gp<u64>(sp + 0x18) = apc.arg3;
    *gp<u32>(sp + 0x20) = 1;  // resume with alerts tested again
    std::memcpy(gp<void>(sp + 0x30), &ctx, sizeof(ctx));
    uc->sp = sp;
    uc->pc = g_ntdll.KiUserApcDispatcher;
    return true;
}

StackGrowth grow_stack(u64 addr) {
    if (!t_self || !t_self->teb) return StackGrowth::None;
    auto& as = AddressSpace::get();
    const u64 page = align_down(addr, kPage);
    for (int wow = 0; wow <= int(g_wow); ++wow) {
        const u64 teb = t_self->teb + (wow ? kWowTeb : 0);
        auto get = [&](u32 at, u32 at32) {
            return wow ? u64(*gp<u32>(teb + at32)) : *gp<u64>(teb + at);
        };
        const u64 base = get(0x08, 0x04), limit = get(0x10, 0x08);
        const u64 guaranteed = wow ? *gp<u32>(teb + 0xF78) : *gp<u64>(teb + 0x1748);
        MemInfo m;
        if (page >= base || limit > base || !as.query(page, m)) continue;
        const u64 lowest = m.AllocationBase;
        const u64 guard = std::max<u64>(3 * kPage, align_up(guaranteed, kPage) + kPage);
        const u64 floor = lowest + kPage;
        if (!as.query(limit, m) || m.AllocationBase != lowest || !as.clear_guard(page)) continue;
        auto commit = [&](u64 from, u64 to, u32 prot) {
            u64 size = to - from;
            return from >= to || nt_success(as.allocate(from, size, MEM_COMMIT, prot));
        };
        auto set_limit = [&](u64 v) {
            if (wow) *gp<u32>(teb + 0x08) = static_cast<u32>(v);
            else *gp<u64>(teb + 0x10) = v;
        };
        if (!commit(page + kPage, limit, PAGE_READWRITE)) return StackGrowth::None;
        if (page < floor + guard) {
            commit(floor, page, PAGE_READWRITE);
            set_limit(std::min(floor, page));
            return StackGrowth::Overflow;
        }
        if (!commit(page - guard, page, PAGE_READWRITE | PAGE_GUARD)) return StackGrowth::None;
        set_limit(page);
        return StackGrowth::Done;
    }
    return StackGrowth::None;
}

static bool run_unaligned(TrapContext* uc) {
    const u64 pc = uc->pc;
    if (!AddressSpace::get().readable(pc, 4)) return false;
    u32 w = 0;
    if (!vm_copy_from_guest(&w, pc, 4)) return false;
    const u32 size = w >> 30, n = (w >> 5) & 31u, t = w & 31u;
    i64 off = 0;
    bool load = false, is_signed = false, wide = true;
    bool is_atomic = false, is_cas = false;
    u32 atomic_op = 0, atomic_s = 0;
    if ((w & 0x3FBFFC00u) == 0x089FFC00u) {  // STLR, LDAR
        load = ((w >> 22) & 1u) != 0;
    } else if ((w & 0x3FFFFC00u) == 0x38BFC000u) {  // LDAPR
        load = true;
    } else if ((w & 0x3F200C00u) == 0x19000000u) {  // STLUR, LDAPUR and sign-extending variants
        const u32 opc = (w >> 22) & 3u;
        if (opc == 3u && size > 1u) return false;
        if (opc == 2u && size == 3u) return false;
        load = opc != 0u;
        is_signed = opc > 1u;
        wide = opc != 3u;
        off = static_cast<i64>(static_cast<u64>((w >> 12) & 0x1FFu) << 55) >> 55;
    } else if ((w & 0x3F207C00u) == 0x08207C00u && ((w >> 23) & 1u)) {  // CAS (not CASP)
        is_atomic = true;
        is_cas = true;
        atomic_s = (w >> 16) & 31u;
    } else if ((w & 0x3F200C00u) == 0x38200000u) {  // LDADD/LDCLR/LDEOR/LDSET/SWP
        atomic_op = (w >> 12) & 0xFu;
        if (atomic_op > 3u && atomic_op != 8u) return false;
        is_atomic = true;
        atomic_s = (w >> 16) & 31u;
    } else {
        return false;
    }

    const u64 base = (n == 31u) ? uc->sp : uc->x[n];
    const u64 at = base + static_cast<u64>(off);
    const u64 bytes = 1ull << size;
    auto& as = AddressSpace::get();
    if (is_atomic) {
        if (!as.writable(at, bytes)) return false;
        const u64 mask = ~0ull >> (64u - 8u * bytes);
        const u64 sv = (atomic_s == 31u) ? 0ull : (uc->x[atomic_s] & mask);
        const u64 tv = (t == 31u) ? 0ull : (uc->x[t] & mask);
        u64 was = 0;
        {
            SplitLock lock;
            if (!vm_copy_from_guest(&was, at, static_cast<size_t>(bytes))) return false;
            was &= mask;
            const u64 now = is_cas
                                ? (was == sv ? tv : was)
                                : (atomic_op == 0u ? (was + sv) & mask
                                   : atomic_op == 1u ? (was & ~sv)
                                   : atomic_op == 2u ? (was ^ sv)
                                   : atomic_op == 3u ? (was | sv)
                                                     : sv);
            if (!vm_copy_to_guest(at, &now, static_cast<size_t>(bytes))) return false;
        }
        const u32 dst = is_cas ? atomic_s : t;
        if (dst != 31u) uc->x[dst] = was;
        uc->pc += 4;
        return true;
    }

    if (load ? !as.readable(at, bytes) : !as.writable(at, bytes)) return false;
    u64 v = 0;
    if (load) {
        if (!vm_copy_from_guest(&v, at, static_cast<size_t>(bytes))) return false;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (is_signed) v = static_cast<u64>(static_cast<i64>(v << (64u - 8u * bytes)) >> (64u - 8u * bytes));
        if (!wide) v = static_cast<u32>(v);
        if (t != 31u) uc->x[t] = v;
    } else {
        if (t != 31u) v = uc->x[t];
        std::atomic_thread_fence(std::memory_order_release);
        if (!vm_copy_to_guest(at, &v, static_cast<size_t>(bytes))) return false;
    }
    uc->pc += 4;
    return true;
}

static bool run_split_lock(TrapContext* uc, u32 size) {
    const u64 at = uc->x[0];
    const u64 bytes = 1ull << size;
    if (!AddressSpace::get().writable(at, bytes)) return false;
    u64 old = 0;
    SplitLock lock;
    if (!vm_copy_from_guest(&old, at, static_cast<size_t>(bytes))) return false;
    const u64 mask = ~0ull >> (64 - 8 * bytes);
    const bool differs = uc->x[1] == 1 && old != (uc->x[3] & mask);
    const u64 now = uc->x[1] == 1 ? uc->x[2] : ((old & ~uc->x[4]) ^ uc->x[3]) + uc->x[2];
    if (!differs && !vm_copy_to_guest(at, &now, static_cast<size_t>(bytes))) return false;
    uc->x[0] = uc->x[1] == 2 ? (now & mask) : old;
    uc->pc += 4;
    return true;
}

static bool emulate_sysreg_fallback(TrapContext* uc) {
    const u64 pc = uc->pc;
    if (!AddressSpace::get().readable(pc, 4)) return false;
    const u32 insn = *gp<u32>(pc);
    const u32 op = insn & 0xFFF00000u;
    const u32 sysreg = (insn >> 5) & 0x7FFFu;
    const u32 rt = insn & 0x1Fu;
    if (op == 0xD5100000u) {
        if ((sysreg & 0x7FE0u) == 0x5CE0u) {  // EL0 PMU writes -> NOP
            uc->pc = pc + 4;
            return true;
        }
        return false;
    }
    if (op != 0xD5300000u) return false;
    u64 value = 0;
    switch (sysreg) {
        case 0x5CE8:  // PMCCNTR_EL0
            value = interrupt_time_100ns() * 200;
            break;
        case 0x5F01:  // CNTPCT_EL0
        case 0x5F02:  // CNTVCT_EL0
            value = performance_counter();
            break;
        case 0x5F00:  // CNTFRQ_EL0
        case 0x4708:  // CNTKCTL_EL1 replacement (counter.hpp)
            value = counter_frequency();
            break;
        case 0x4212:  // CurrentEL (op0=3, op1=0, CRn=4, CRm=2, op2=2)
            value = 0;
            break;
        case 0x5801:  // CTR_EL0
            value = g_synthetic_ctr_el0;
            break;
        default:
            if ((sysreg & 0x7FE0u) == 0x5CE0u) {
                value = 0;
                break;
            }
            return false;
    }
    if (rt != 31u) uc->x[rt] = value;
    uc->pc = pc + 4;
    return true;
}

// ---- user-mode callbacks & guest_call (reentrant a64jit_run) ------------------------------

struct Thread::Callout {
    std::vector<u8> out;
    NTSTATUS status = st::SUCCESS;
};

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    if (!th || !th->jit_thread || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    if (th->callouts.size() >= 64) return st::STACK_OVERFLOW;

    const u64 sp = align_down(c.sp() - 0x100 - align_up(len, 16), 16);
    if (!AddressSpace::get().writable(sp, 0x100 + len)) grow_stack(sp);
    if (!AddressSpace::get().writable(sp, 0x100 + len)) return st::STACK_OVERFLOW;
    const u64 buf = sp + 0x20;
    if (len) std::memcpy(gp<void>(buf), in, len);
    *gp<u64>(sp) = buf;      // InputBuffer
    *gp<u32>(sp + 8) = len;  // InputLength
    *gp<u32>(sp + 12) = api; // ApiNumber

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    a64jit_regs_t cb{};
    cb.x[18] = th->teb;
    cb.x[29] = c.x(29);
    cb.sp = sp;
    cb.pc = g_ntdll.KiUserCallbackDispatcher;

    a64jit_run(th->jit_thread, &cb);

    th->in_call.store(prev_call);
    win32k::user_relock(locked);
    th->callouts.pop_back();
    if (out) *out = std::move(co.out);
    return co.status;
}

// Guest return stub placed in normal PAGE_READWRITE/PAGE_EXECUTE_READ guest memory;
// anynt-a64jit translates and executes it straight from MAP_JIT.
static u64 guest_return_stub() {
    static u64 stub = [] {
        u64 base = 0, size = kPage;
        auto& as = AddressSpace::get();
        if (!nt_success(as.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) {
            fatal("no memory for the guest call stub");
        }
        u32* p = gp<u32>(base);
        p[0] = 0xF81F0FE0u;  // str x0, [sp, #-16]!
        p[1] = 0x910003E0u;  // mov x0, sp
        p[2] = 0xD2800101u;  // mov x1, #8
        p[3] = 0xD2800002u;  // mov x2, #0
        p[4] = 0xD4000001u | (syscall_number("NtCallbackReturn") << 5);  // svc #NtCallbackReturn
        p[5] = 0xD4200000u;  // brk #0
        p[6] = 0xD63F0200u;  // blr x16 (EC return tail)
        p[7] = 0xAA0803E0u;  // mov x0, x8
        p[8] = 0x17FFFFF8u;  // b p[0]
        u32 old = 0;
        as.protect(base, size, PAGE_EXECUTE_READ, old);
        ec_mark(base, size, true);
        vm_notify_invalidate(base, size);
        return base;
    }();
    return stub;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    if (!th || !th->jit_thread || !fn) return 0;
    if (th->callouts.size() >= 64) return 0;

    u64 sp = align_down(c.sp() - 0x100, 16);
    const u64 ret = guest_return_stub();

    a64jit_regs_t gc{};
    int i = 0;
    for (u64 a : args) {
        if (i < 8) gc.x[i++] = a;
    }
    gc.x[18] = th->teb;
    gc.x[29] = c.x(29);
    gc.x[30] = ret;
    gc.sp = sp;
    gc.pc = fn;

    if (!ec_native(fn) && g_ntdll.KiUserEmulationDispatcher) {
        sp -= 0x30;
        *gp<u64>(sp + 8) = ret + 7 * 4;
        Context ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        std::memcpy(ctx.X, gc.x, sizeof(ctx.X));
        ctx.Sp = sp + 8;
        ctx.Pc = fn;
        sp -= sizeof(ctx);
        std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
        gc.sp = sp;
        gc.pc = g_ntdll.KiUserEmulationDispatcher;
    }

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    a64jit_run(th->jit_thread, &gc);

    th->in_call.store(prev_call);
    win32k::user_relock(locked);
    th->callouts.pop_back();

    u64 r = 0;
    if (co.out.size() >= 8) std::memcpy(&r, co.out.data(), 8);
    return r;
}

NTSYS(NtCallbackReturn) {
    Thread* th = c.th;
    if (!th || th->callouts.empty()) return st::NO_CALLBACK_ACTIVE;
    Thread::Callout* co = th->callouts.back();
    const u64 p = c.arg(0);
    const u32 n = c.arg32(1);
    co->status = static_cast<NTSTATUS>(c.arg32(2));
    if (p && n && AddressSpace::get().readable(p, n)) {
        co->out.assign(gp<u8>(p), gp<u8>(p) + n);
    }
    c.replaced = true;
    if (th->jit_thread) a64jit_exit_run(th->jit_thread, 0);
    return st::SUCCESS;
}

// ---- thread registry & process-wide stop --------------------------------------------------

static std::mutex g_threads_mu;
static std::unordered_map<u64, std::weak_ptr<Thread>> g_threads;

void register_thread(const std::shared_ptr<Thread>& th) {
    std::lock_guard lk(g_threads_mu);
    g_threads[th->tid] = th;
}

void unregister_thread(Thread* th) {
    std::lock_guard lk(g_threads_mu);
    auto it = g_threads.find(th->tid);
    if (it != g_threads.end()) {
        auto cur = it->second.lock();
        if (!cur || cur.get() == th) g_threads.erase(it);
    }
}

std::shared_ptr<Thread> find_thread(u64 tid) {
    std::lock_guard lk(g_threads_mu);
    auto it = g_threads.find(tid);
    return it == g_threads.end() ? nullptr : it->second.lock();
}

std::vector<std::shared_ptr<Thread>> live_threads() {
    std::vector<std::shared_ptr<Thread>> out;
    {
        std::lock_guard lk(g_threads_mu);
        for (auto& [tid, w] : g_threads) {
            if (auto t = w.lock()) out.push_back(std::move(t));
        }
    }
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a->tid < b->tid; });
    return out;
}

size_t live_thread_count() {
    std::lock_guard lk(g_threads_mu);
    return g_threads.size();
}

u64 next_client_id() {
    static std::atomic<u64> next{0x100};
    return next.fetch_add(4);
}

static std::atomic<int> g_stop_seen{0};

static bool stopped() {
    const u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}

[[noreturn]] static void park() {
    for (;;) pause();
}

void stop_other_threads() {
    u64 none = 0;
    if (!process().exiting.compare_exchange_strong(none, t_self->tid) && none != t_self->tid) {
        park();
    }
    int asked = 0;
    auto all = live_threads();
    for (auto& th : all) {
        if (th.get() == t_self || th->remote) continue;
        const u32 htid = th->host_tid ? th->host_tid : static_cast<u32>(th->tid / 8);
        if (host_tkill(htid, SIGUSR1) == 0) ++asked;
    }
    for (int i = 0; i < 200 && g_stop_seen.load() < asked; ++i) usleep(500);
    for (auto& th : all) {
        if (th.get() == t_self || th->remote) continue;
        ke::thread_ended(th->tid);
        std::lock_guard lk(wait_mutex());
        th->exit_status = process().exit_status;
        th->exited = true;
        wake_waiters();
    }
}

// ---- suspend / resume / get & set context / terminate -------------------------------------

static void merge_context(const Context& from, Context& to) {
    const u32 fl = from.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        std::memcpy(to.X, from.X, 29 * sizeof(u64));
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        to.X[29] = from.X[29];
        to.X[30] = from.X[30];
        to.Sp = from.Sp;
        to.Pc = from.Pc;
        to.Cpsr = from.Cpsr;
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        std::memcpy(to.V, from.V, all ? sizeof(to.V) : sizeof(to.V) / 2);
        to.Fpcr = from.Fpcr;
        to.Fpsr = from.Fpsr;
    }
}

static void update_control(Thread& th) {
    th.control.store(th.suspend_count > 0 || th.ending || th.set_context ? 1u : 0u,
                     std::memory_order_release);
}

// ---- threads in x64 code (Prism / xtajit64.dll) -------------------------------------------
// While a thread is in translated x64 code or inside xtajit64.dll (where it may hold Prism's
// internal JIT lock), freezing it directly causes an AB-BA deadlock when the suspending thread
// next touches Prism. Writing 1 to CHPEV2_CPUAREA_INFO's doorbell asks Prism to exit cleanly
// to an x64 instruction boundary via NtContinue with zero Prism locks held.
static u32* doorbell(const Thread& th) {
    const u64 area = g_ec && th.teb ? *gp<u64>(th.teb + kTebChpeV2CpuAreaInfo) : 0;
    return area ? *gp<u32*>(area + 0x20) : nullptr;
}

static bool translating(const Thread& th, const TrapContext* uc) {
    if (!uc || !doorbell(th) || !ec_native(uc->pc)) return false;
    auto ours = [](u64 at) { return at >= g_translator && at < g_translator_end; };
    const bool entering = uc->pc - g_ntdll.KiUserEmulationDispatcher < 0x40;
    const u64 area = *gp<u64>(th.teb + kTebChpeV2CpuAreaInfo);
    const bool its_stack = uc->sp >= *gp<u64>(area + 0x10) && uc->sp < *gp<u64>(area + 8);
    return *gp<u8>(area) || entering || its_stack || ours(uc->pc) || ours(uc->x[30]);
}

bool ends_in_call(const Thread& th) {
    return th.ending && !translating(th, th.in_call.load(std::memory_order_acquire));
}

static void obey(Thread* th, TrapContext* uc, bool* modified = nullptr) {
    {
        std::unique_lock lk(wait_mutex());
        if (g_ec && uc->pc == g_ntdll.KiUserEmulationDispatcher) {
            Context ctx;
            std::memcpy(&ctx, gp<void>(uc->sp), sizeof ctx);
            context_to_uc(ctx, uc);
            if (modified) *modified = true;
        }
        if (translating(*th, uc)) {
            const auto now = std::chrono::steady_clock::now();
            if (th->rung == decltype(now){}) th->rung = now;
            if (now - th->rung < std::chrono::milliseconds(500)) {
                __atomic_store_n(doorbell(*th), 1, __ATOMIC_SEQ_CST);
                return;
            }
        }
        th->halted = uc;
        wait_cv().notify_all();
        while (th->suspend_count > 0 && !th->ending) wait_cv().wait(lk);
        th->halted = nullptr;
        if (th->set_context) {
            const u64 x18 = uc->x[18];
            context_to_uc(*th->set_context, uc);
            uc->x[18] = x18;
            th->set_context.reset();
            if (modified) *modified = true;
        }
        if (u32* bell = doorbell(*th); bell && *bell) __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);
        th->rung = {};
        update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
}

static bool stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    for (const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
         std::chrono::steady_clock::now() < end;) {
        const TrapContext* call = th.in_call.load(std::memory_order_acquire);
        if (th.exited || th.halted || (call && !translating(th, call)) || !th.started) return true;
        if (u32* bell = doorbell(th)) __atomic_store_n(bell, 1, __ATOMIC_SEQ_CST);
        const u32 htid = th.host_tid ? th.host_tid : static_cast<u32>(th.tid / 8);
        host_tkill(htid, SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    return th.exited || th.halted || th.in_call.load(std::memory_order_acquire);
}

NTSTATUS suspend_thread(Thread& th, u32& previous) {
    std::unique_lock lk(wait_mutex());
    if (th.exited || th.ending) return st::THREAD_IS_TERMINATING;
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count >= 127) return st::SUSPEND_COUNT_EXCEEDED;
    ++th.suspend_count;
    update_control(th);
    if (&th != t_self && !stop_thread(th, lk, 1000)) {
        PN_INFO("[thread] %llu does not stop", (unsigned long long)th.tid);
    }
    return st::SUCCESS;
}

static void let_go(Thread& th) {
    update_control(th);
    if (u32* bell = doorbell(th); bell && !th.halted) {
        __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);
        th.rung = {};
    }
    wake_waiters();
}

NTSTATUS resume_thread(Thread& th, u32& previous) {
    std::lock_guard lk(wait_mutex());
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count > 0 && --th.suspend_count == 0) let_go(th);
    return st::SUCCESS;
}

static bool current_context(Thread& th, Context& out) {
    const TrapContext* uc = th.halted ? th.halted : th.in_call.load(std::memory_order_acquire);
    if (uc) context_from_uc(uc, out);
    else if (!th.started) out = th.first;
    else return false;
    if (th.set_context) merge_context(*th.set_context, out);
    out.X[18] = th.teb;
    return true;
}

NTSTATUS thread_context(Thread& th, Context& out) {
    std::unique_lock lk(wait_mutex());
    if (th.exited) return st::THREAD_IS_TERMINATING;
    const bool running = th.suspend_count == 0;
    if (running) {
        ++th.suspend_count;
        update_control(th);
    }
    const bool ok = stop_thread(th, lk, 1000) && current_context(th, out);
    if (running && --th.suspend_count == 0) let_go(th);
    return ok ? st::SUCCESS : st::UNSUCCESSFUL;
}

NTSTATUS set_thread_context(Thread& th, const Context& in) {
    Context now;
    if (NTSTATUS s = thread_context(th, now); !nt_success(s)) return s;
    std::lock_guard lk(wait_mutex());
    if (!th.set_context) {
        th.set_context = std::make_unique<Context>();
        std::memset(th.set_context.get(), 0, sizeof(Context));
        th.set_context->ContextFlags = CONTEXT_FULL;
        merge_context(now, *th.set_context);
    }
    merge_context(in, *th.set_context);
    update_control(th);
    return st::SUCCESS;
}

void terminate_thread(const std::shared_ptr<Thread>& th, u32 status) {
    std::unique_lock lk(wait_mutex());
    if (th->exited || th->ending) return;
    th->ending = true;
    th->ending_status = status;
    update_control(*th);
    wake_waiters();
    const auto began = std::chrono::steady_clock::now();
    while (!th->exited) {
        const auto waited = std::chrono::steady_clock::now() - began;
        const TrapContext* call = th->in_call.load(std::memory_order_acquire);
        if (waited >= std::chrono::seconds(1) ||
            (waited >= std::chrono::milliseconds(100) && call && !translating(*th, call)))
            break;
        if (!call) {
            const u32 htid = th->host_tid ? th->host_tid : static_cast<u32>(th->tid / 8);
            host_tkill(htid, SIGUSR1);
        }
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

// ---- anynt-a64jit syscall & exception callbacks -------------------------------------------

static void on_jit_syscall(a64jit_thread_t* jt, uint16_t ssn, a64jit_regs_t* regs, void* user_data) {
    (void)jt;
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    TrapContext* prev_in_call = th ? th->in_call.exchange(regs, std::memory_order_acq_rel) : nullptr;

    Call c{regs, th};
    dispatch_syscall(ssn, c);

    if (stopped()) park();

    if (th) {
        th->in_call.store(prev_in_call, std::memory_order_release);
        if (th->control.load(std::memory_order_acquire)) {
            obey(th, regs);
        }
        if (!th->wrote_code.empty()) {
            tell_translator(regs);
        }
        if (g_ec) {
            to_emulator(regs);
        }
    }
}

static bool allow_stale_fault_retry(u64 pc, u64 addr) {
    struct timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    const u64 now_ns = static_cast<u64>(ts.tv_sec) * 1000000000ull + static_cast<u64>(ts.tv_nsec);
    static thread_local u64 t_pc = 0;
    static thread_local u64 t_addr = 0;
    static thread_local u64 t_ns = 0;
    static thread_local u32 t_count = 0;
    constexpr u64 kWindowNs = 10'000'000ull;  // 10 ms
    constexpr u32 kMaxRetries = 8;
    if (pc == t_pc && addr == t_addr && now_ns - t_ns < kWindowNs) {
        if (++t_count > kMaxRetries) return false;
    } else {
        t_pc = pc;
        t_addr = addr;
        t_ns = now_ns;
        t_count = 1;
    }
    return true;
}

static int on_jit_exception(a64jit_thread_t* jt,
                            uint32_t code,
                            uint64_t fault_addr,
                            int is_write,
                            int is_exec,
                            a64jit_regs_t* regs,
                            void* user_data) {
    (void)jt;
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    const u64 pc = regs->pc;

    if (code == A64JIT_STATUS_GUARD_PAGE_VIOLATION) {
        const StackGrowth grown = grow_stack(fault_addr);
        if (grown == StackGrowth::Done) {
            return A64JIT_EXC_CONTINUE;
        }
        ExceptionRecord rec{};
        rec.ExceptionAddress = pc;
        if (grown == StackGrowth::Overflow) {
            rec.ExceptionCode = st::STACK_OVERFLOW;
        } else {
            AddressSpace::get().clear_guard(fault_addr);
            rec.ExceptionCode = st::GUARD_PAGE_VIOLATION;
        }
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = is_exec ? 8ull : (is_write ? 1ull : 0ull);
        rec.ExceptionInformation[1] = fault_addr;
        if (!g_ntdll.KiUserExceptionDispatcher) {
            logf("[crash] guard/overflow %08x at pc=%llx addr=%llx before ntdll ready",
                 rec.ExceptionCode, (unsigned long long)pc, (unsigned long long)fault_addr);
            dump_state(regs, fault_addr);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(regs, rec);
        return A64JIT_EXC_CONTINUE;
    }

    if (code == A64JIT_STATUS_ACCESS_VIOLATION) {
        const StackGrowth grown = grow_stack(fault_addr);
        if (grown == StackGrowth::Done) return A64JIT_EXC_CONTINUE;
        if (grown == StackGrowth::None && is_write && AddressSpace::get().cow_fault(fault_addr)) {
            return A64JIT_EXC_CONTINUE;
        }
        if (grown == StackGrowth::None && AddressSpace::get().commit_extended_view(fault_addr)) {
            return A64JIT_EXC_CONTINUE;
        }
        if (grown == StackGrowth::None) {
            const AccessFault kind =
                AddressSpace::get().classify_fault(fault_addr, is_write != 0, is_exec != 0);
            if (kind == AccessFault::CleanCode) {
                if (th && th->writes_code) {
                    AddressSpace::get().mark(fault_addr, 1, false);
                    return A64JIT_EXC_CONTINUE;
                }
                raise_code_written(regs, fault_addr);
                return A64JIT_EXC_CONTINUE;
            }
            if (kind == AccessFault::Allowed && allow_stale_fault_retry(pc, fault_addr)) {
                // Concurrent protection upgrade or guard clear by another thread (bounded to avoid SIGBUS loops)
                return A64JIT_EXC_CONTINUE;
            }
        }
        ExceptionRecord rec{};
        rec.ExceptionAddress = pc;
        if (grown == StackGrowth::Overflow) {
            rec.ExceptionCode = st::STACK_OVERFLOW;
        } else if (AddressSpace::get().clear_guard(fault_addr)) {
            rec.ExceptionCode = st::GUARD_PAGE_VIOLATION;
        } else {
            rec.ExceptionCode = st::ACCESS_VIOLATION;
        }
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = is_exec ? 8ull : (is_write ? 1ull : 0ull);
        rec.ExceptionInformation[1] = fault_addr;
        if (g_verbose >= 1) {
            logf("[exception] access violation (%s %llx) at pc=%llx",
                 is_exec ? "execute" : is_write ? "write" : "read",
                 (unsigned long long)fault_addr, (unsigned long long)pc);
        }
        if (g_verbose >= 2) dump_state(regs, fault_addr);
        if (!g_ntdll.KiUserExceptionDispatcher) {
            dump_state(regs, fault_addr);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(regs, rec);
        return A64JIT_EXC_CONTINUE;
    }

    if (code == A64JIT_STATUS_DATATYPE_MISALIGNMENT) {
        if ((g_ec || g_wow) && run_unaligned(regs)) {
            tell_translator(regs);
            return A64JIT_EXC_CONTINUE;
        }
        ExceptionRecord rec{};
        rec.ExceptionCode = st::DATATYPE_MISALIGNMENT;
        rec.ExceptionAddress = pc;
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = is_exec ? 8ull : (is_write ? 1ull : 0ull);
        rec.ExceptionInformation[1] = fault_addr;
        if (!g_ntdll.KiUserExceptionDispatcher) {
            dump_state(regs, fault_addr);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(regs, rec);
        return A64JIT_EXC_CONTINUE;
    }

    if (code == A64JIT_STATUS_BREAKPOINT) {
        const u32 imm = static_cast<u32>(fault_addr & 0xFFFFu);
        if (imm == 0xF003u) {  // __fastfail(code in x0)
            logf("[fastfail] code %llu at pc=%llx on thread %u",
                 (unsigned long long)regs->x[0], (unsigned long long)pc, host_tid());
            dump_state(regs, 0);
            exit_process(0xC0000409u);
        }
        ExceptionRecord rec{};
        rec.ExceptionAddress = pc;
        if (imm == 0xF004u) {
            rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO;
            regs->pc += 4;
        } else if (imm == 0xF002u) {
            rec.ExceptionCode = 0xC0000420u;  // STATUS_ASSERTION_FAILURE
        } else if ((g_ec || g_wow) && imm >= 0xF800u && imm <= 0xF803u) {
            if (run_split_lock(regs, imm & 3u)) {
                tell_translator(regs);
                return A64JIT_EXC_CONTINUE;
            }
            rec.ExceptionCode = st::ACCESS_VIOLATION;
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = 1;
            rec.ExceptionInformation[1] = regs->x[0];
        } else if ((g_ec || g_wow) && imm != 0xF000u) {
            rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
        } else {
            rec.ExceptionCode = st::BREAKPOINT;
            rec.NumberParameters = 1;
        }
        if (g_verbose >= 1) logf("[exception] brk #0x%x at pc=%llx", imm, (unsigned long long)pc);
        if (!g_ntdll.KiUserExceptionDispatcher) {
            dump_state(regs, 0);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(regs, rec);
        return A64JIT_EXC_CONTINUE;
    }

    if (code == A64JIT_STATUS_ILLEGAL_INSTRUCTION || code == A64JIT_STATUS_PRIVILEGED_INSTRUCTION) {
        if (emulate_sysreg_fallback(regs)) return A64JIT_EXC_CONTINUE;
        ExceptionRecord rec{};
        rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
        rec.ExceptionAddress = pc;
        if (g_verbose >= 1 && AddressSpace::get().readable(pc, 4)) {
            logf("[exception] illegal instruction %08x at pc=%llx", *gp<u32>(pc),
                 (unsigned long long)pc);
        }
        if (!g_ntdll.KiUserExceptionDispatcher) {
            dump_state(regs, 0);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(regs, rec);
        return A64JIT_EXC_CONTINUE;
    }

    return A64JIT_EXC_UNHANDLED;
}

// ---- host-side fault handler (chained from a64jit_signal_handler when in_guest == 0) ------

static u64 darwin_mc_get_pc(mcontext_t mc) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<u64>(mc->__ss.__opaque_pc);
#else
    return mc->__ss.__pc;
#endif
}

static void darwin_mc_set_pc(mcontext_t mc, u64 v) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_pc = reinterpret_cast<void*>(v);
#else
    mc->__ss.__pc = v;
#endif
}

static u64 darwin_mc_get_sp(mcontext_t mc) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<u64>(mc->__ss.__opaque_sp);
#else
    return mc->__ss.__sp;
#endif
}

static void darwin_mc_set_sp(mcontext_t mc, u64 v) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    mc->__ss.__opaque_sp = reinterpret_cast<void*>(v);
#else
    mc->__ss.__sp = v;
#endif
}

static u64 darwin_mc_get_lr(mcontext_t mc) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return reinterpret_cast<u64>(mc->__ss.__opaque_lr);
#else
    return mc->__ss.__lr;
#endif
}

static void darwin_mc_set_gpr(mcontext_t mc, u32 r, u64 v) {
    if (r < 29u) mc->__ss.__x[r] = v;
    else if (r == 29u) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
        mc->__ss.__opaque_fp = reinterpret_cast<void*>(v);
#else
        mc->__ss.__fp = v;
#endif
    } else if (r == 30u) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
        mc->__ss.__opaque_lr = reinterpret_cast<void*>(v);
#else
        mc->__ss.__lr = v;
#endif
    }
}

static u64 darwin_mc_get_gpr_sp(mcontext_t mc, u32 r) {
    if (r < 29u) return mc->__ss.__x[r];
    if (r == 29u) {
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
        return reinterpret_cast<u64>(mc->__ss.__opaque_fp);
#else
        return mc->__ss.__fp;
#endif
    }
    if (r == 30u) return darwin_mc_get_lr(mc);
    return darwin_mc_get_sp(mc);
}

static void darwin_mc_set_gpr_sp(mcontext_t mc, u32 r, u64 v) {
    if (r == 31u) darwin_mc_set_sp(mc, v);
    else darwin_mc_set_gpr(mc, r, v);
}

// Passes over a bad user pointer read/written inside a syscall handler (same contract as trap.cpp).
static bool pass_over_host(mcontext_t mc, u64 addr) {
    Thread* th = t_self;
    if (!th || !th->in_call.load(std::memory_order_acquire) || th->bad_pointer >= 100000) {
        return false;
    }
    const u64 pc = darwin_mc_get_pc(mc);
    const u32 w = *reinterpret_cast<const u32*>(pc);
    const u32 size = w >> 30, n = (w >> 5) & 31u, t = w & 31u;
    const bool vector = ((w >> 26) & 1u) != 0;
    i64 step = 0;
    bool load = false;
    u32 t2 = 31u, registers = 1u;
    bool pair = false;

    if ((w & 0xFFFFFFE0u) == 0xD50B7420u) {
        // DC ZVA
    } else if ((w & 0x3A000000u) == 0x28000000u) {
        load = ((w >> 22) & 1u) != 0;
        pair = true;
        t2 = (w >> 10) & 31u;
        const u32 scale = vector ? (2u + size) : (2u + (size >> 1));
        if ((w >> 23) & 1u) {
            step = (static_cast<i64>(static_cast<u64>((w >> 15) & 0x7Fu) << 57) >> 57) *
                   (i64{1} << scale);
        }
    } else if ((w & 0x3B000000u) == 0x39000000u ||
               (w & 0x3B200000u) == 0x38000000u ||
               (w & 0x3B200C00u) == 0x38200800u) {
        const u32 opc = (w >> 22) & 3u;
        load = vector ? ((opc & 1u) != 0) : (opc != 0u);
        if ((w & 0x3B200400u) == 0x38000400u) {
            step = static_cast<i64>(static_cast<u64>((w >> 12) & 0x1FFu) << 55) >> 55;
        }
    } else if ((w & 0x3FBFFC00u) == 0x089FFC00u) {
        load = ((w >> 22) & 1u) != 0;
    } else if ((w & 0xBE000000u) == 0x0C000000u) {  // LD1..LD4 / ST1..ST4
        load = ((w >> 22) & 1u) != 0;
        const u32 op = (w >> 12) & 15u, wide = (w >> 30) & 1u, rm = (w >> 16) & 31u;
        u32 bytes;
        if ((w >> 24) & 1u) {
            const u32 kind = op >> 2, unit = (w >> 10) & 3u;
            registers = (((op >> 1) & 1u) << 1 | ((w >> 21) & 1u)) + 1u;
            bytes = registers << (kind == 3u ? unit : (kind == 2u && (unit & 1u)) ? 3u : kind);
        } else {
            registers = op == 7u ? 1u : (op == 8u || op == 10u) ? 2u : (op == 4u || op == 6u) ? 3u : 4u;
            bytes = registers * (8u << wide);
        }
        if ((w >> 23) & 1u) step = rm == 31u ? static_cast<i64>(bytes) : static_cast<i64>(darwin_mc_get_gpr_sp(mc, rm));
    } else {
        return false;
    }

    if (load && vector) {
        for (u32 i = 0; i < registers; ++i) mc->__ns.__v[(t + i) & 31u] = 0;
        if (pair) mc->__ns.__v[t2] = 0;
    } else if (load) {
        if (t != 31u) darwin_mc_set_gpr(mc, t, 0);
        if (t2 != 31u) darwin_mc_set_gpr(mc, t2, 0);
    }
    if (step) {
        darwin_mc_set_gpr_sp(mc, n, darwin_mc_get_gpr_sp(mc, n) + static_cast<u64>(step));
    }
    if (!th->bad_pointer++) {
        PN_INFO("[syscall] no memory at %llx, which a service was given (pc=%llx lr=%llx)",
                (unsigned long long)addr, (unsigned long long)pc,
                (unsigned long long)darwin_mc_get_lr(mc));
    }
    darwin_mc_set_pc(mc, pc + 4);
    return true;
}

static void on_host_fault(int sig, siginfo_t* si, void* ucv) {
    auto* uc = static_cast<ucontext_t*>(ucv);
    if (uc && uc->uc_mcontext && (sig == SIGBUS || sig == SIGSEGV)) {
        mcontext_t mc = uc->uc_mcontext;
        const u64 raw_far = mc->__es.__far ? mc->__es.__far
                                           : reinterpret_cast<u64>(si ? si->si_addr : nullptr);
        const u64 far = host_to_guest_va(raw_far);
        const StackGrowth grown = grow_stack(far);
        if (grown == StackGrowth::Done || grown == StackGrowth::Overflow) return;
        const bool host_is_write = ((mc->__es.__esr >> 6) & 1u) != 0;
        if (host_is_write && AddressSpace::get().cow_fault(far)) return;
        if (AddressSpace::get().commit_extended_view(far)) return;
        if (AddressSpace::get().classify_fault(far, host_is_write, false) ==
            AccessFault::CleanCode) {
            about_to_write(far, 1);
            return;
        }
        if (pass_over_host(mc, far)) return;
        logf("[crash] host %s: addr=%llx pc=%llx lr=%llx sp=%llx esr=%08x",
             strsignal(sig), (unsigned long long)far, (unsigned long long)darwin_mc_get_pc(mc),
             (unsigned long long)darwin_mc_get_lr(mc), (unsigned long long)darwin_mc_get_sp(mc),
             mc->__es.__esr);
    } else {
        logf("[crash] host %s: addr=%llx", strsignal(sig),
             (unsigned long long)(si ? reinterpret_cast<u64>(si->si_addr) : 0ull));
    }
    _exit(128 + sig);
}

static void on_stop_signal(int, siginfo_t*, void* ucv) {
    if (process().exiting.load(std::memory_order_relaxed)) {
        g_stop_seen.fetch_add(1, std::memory_order_relaxed);
    }
    auto* uc = static_cast<ucontext_t*>(ucv);
    if (!uc || !uc->uc_mcontext) return;
    const u64 pc = darwin_mc_get_pc(uc->uc_mcontext);
    if (!a64jit_codecache_is_jit_pc(pc)) return;
    if (stopped()) park();

    Thread* th = t_self;
    if (!th || !th->control.load(std::memory_order_acquire)) return;

    const bool ending = th->ending;
    a64jit_regs_t regs{};
    if (!a64jit_signal_try_extract_regs(ucv, &regs, ending)) return;

    bool modified = false;
    a64jit_thread_t* jt = th->jit_thread;
    if (jt) jt->in_guest = 0;
    obey(th, &regs, ending ? nullptr : &modified);
    if (jt) jt->in_guest = 1;
    if (modified && !ending) {
        a64jit_signal_apply_regs(ucv, &regs);
    }
}

// ---- initialization & reporting -----------------------------------------------------------

void trap_report_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = [](int, siginfo_t*, void* ucv) {
        int saved = errno;
        auto* uc = static_cast<ucontext_t*>(ucv);
        const u64 pc = (uc && uc->uc_mcontext) ? darwin_mc_get_pc(uc->uc_mcontext) : 0;
        const u64 lr = (uc && uc->uc_mcontext) ? darwin_mc_get_lr(uc->uc_mcontext) : 0;
        a64jit_thread_t* jt = a64jit_current_thread();
        logf("[session] thread %u host pc=%llx lr=%llx in_jit=%d",
             host_tid(), (unsigned long long)pc, (unsigned long long)lr,
             (jt && a64jit_codecache_is_jit_pc(pc)) ? 1 : 0);
        errno = saved;
    };
    sigaction(SIGUSR2, &sa, nullptr);
}

void trap_init() {
    ::signal(SIGPIPE, SIG_IGN);

    // Install host fault fallback BEFORE a64jit_global_init() so a64jit_signal_handler
    // chains non-JIT faults cleanly into on_host_fault().
    struct sigaction hsa{};
    hsa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&hsa.sa_mask);
    hsa.sa_sigaction = on_host_fault;
    sigaction(SIGBUS, &hsa, nullptr);
    sigaction(SIGSEGV, &hsa, nullptr);

    if (a64jit_global_init() != 0) {
        fatal("a64jit_global_init failed");
    }
    a64jit_set_global_syscall_handler(on_jit_syscall);
    a64jit_set_global_exception_handler(on_jit_exception);

    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_stop_signal;
    sigaction(SIGUSR1, &sa, nullptr);

    trap_report_init();
    PN_INFO("[trap-a64jit] macOS Apple Silicon ARM64->ARM64 JIT active (tpidrro tsd_off=0x%x)",
            g_ts_tsd_offset);
}

void trap_thread_init(Thread* th) {
    th->host_tid = host_tid();
    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);
}

// ---- thread execution & creation ----------------------------------------------------------

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    trap_thread_init(th);

    // The thread starts in LdrInitializeThunk with a CONTEXT on its stack that NtContinue
    // later resumes at RtlUserThreadStart.
    const u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof(Context));

    a64jit_thread_t* jt = a64jit_thread_create(th->teb, on_jit_syscall, on_jit_exception, th);
    if (!jt) fatal("a64jit_thread_create failed for thread %llu", (unsigned long long)th->tid);

    {
        std::lock_guard lk(wait_mutex());
        th->jit_thread = jt;
    }

    a64jit_regs_t init{};
    init.x[0] = sp;
    init.x[1] = g_ntdll.base;  // LdrInitializeThunk(Context, NtdllBase)
    init.x[18] = th->teb;
    init.sp = sp;
    init.pc = g_ntdll.LdrInitializeThunk;

    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        if (th->ending) exit_current_thread(th->ending_status);
        a64jit_run(jt, &init);
    }

    // NtTerminateThread or clean run exit landed here.
    {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->ending; });
        th->ending = true;
        th->jit_thread = nullptr;
        th->in_call.store(nullptr, std::memory_order_release);
        th->halted = nullptr;
    }

    const bool main_thread = (pthread_main_np() != 0);
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    a64jit_thread_destroy(jt);

    if (th->win32) win32k::thread_gone(static_cast<u32>(th->tid));
    power_thread_gone(*th);
    unregister_thread(th);
    ke::thread_ended(th->tid);
    HostThread used;
    host_thread(getpid(), th->tid, used);
    free_thread_memory(th);
    {
        std::lock_guard lk(wait_mutex());
        th->used = used;
        th->ended = std::max(shown_time_100ns(), used.created);
        th->exited = true;
        wake_waiters();
    }

    while (main_thread) pause();
    t_self = nullptr;
    pthread_exit(nullptr);
}

[[noreturn]] void exit_current_thread(u32 status) {
    Thread* th = t_self;
    if (!th) exit_process(status);
    th->exit_status = status;
    if (th->jit_thread) a64jit_exit_run(th->jit_thread, 0);
    siglongjmp(th->exit_jmp, 1);
}

[[noreturn]] void exit_process(u32 status) {
    if (t_self) stop_other_threads();
    {
        std::lock_guard lk(wait_mutex());
        process().exit_status = status;
        wake_waiters();
    }
    PN_INFO("[process] exit status 0x%x", status);
    win32k::leaving();
    win32k::process_gone(static_cast<u32>(getpid()) * 8);
    release_files();
    if (status < 0xC0000000u) a64jit_image_cache_save_all();
    ke::detach(status);
    console_shutdown();
    child_report_exit(status);
    win32k::last_thread();
    a64jit_dump_stats_if_enabled();
    _exit(static_cast<int>(status & 0xFF ? status & 0xFF : (status ? 1 : 0)));
}

namespace {
struct StartInfo {
    std::shared_ptr<Thread> th;
    Context ctx;
    std::atomic<uint32_t> ready{0};
    bool suspended = false;
};
}  // namespace

static void* host_thread_main(void* p) {
    std::unique_ptr<std::shared_ptr<StartInfo>> holder(static_cast<std::shared_ptr<StartInfo>*>(p));
    std::shared_ptr<StartInfo> si = std::move(*holder);
    holder.reset();
    std::shared_ptr<Thread> th = si->th;
    Context ctx = si->ctx;
    const bool suspended = si->suspended;

    th->host_tid = host_tid();
    th->tid = static_cast<u64>(th->host_tid) * 8 + 4;
    *gp<u64>(th->teb + 0x48) = th->tid;   // ClientId.UniqueThread
    *gp<u64>(th->teb + 0x7E0) = th->tid;  // RealClientId.UniqueThread
    if (g_wow) {
        for (u32 at : {0x24u, 0x6B8u}) {
            *gp<u32>(th->teb + kWowTeb + at) = static_cast<u32>(th->tid);
        }
    }
    register_thread(th);

    si->ready.store(1u, std::memory_order_release);
    os_sync_wake_by_address_all(&si->ready, sizeof(uint32_t), OS_SYNC_WAKE_BY_ADDRESS_NONE);
    si.reset();

    if (suspended) {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->exited || th->ending; });
    }
    {
        std::lock_guard lk(wait_mutex());
        if (th->set_context) {
            merge_context(*th->set_context, ctx);
            th->set_context.reset();
        }
        th->started = true;
        update_control(*th);
    }
    run_initial_thread(th.get(), ctx);
}

NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 reserve, u64 commit,
                       std::shared_ptr<Thread>& out, u32 create_flags) {
    auto th = std::make_shared<Thread>();
    th->start = start;
    th->param = param;
    th->suspend_count = suspended ? 1 : 0;
    th->create_flags = create_flags;
    if (NTSTATUS s = setup_thread_memory(th.get(), reserve, commit); !nt_success(s)) {
        free_thread_memory(th.get());
        return s;
    }

    auto si = std::make_shared<StartInfo>();
    si->th = th;
    update_control(*th);
    std::memset(&si->ctx, 0, sizeof(Context));
    si->ctx.ContextFlags = CONTEXT_FULL;
    si->ctx.Pc = g_ntdll.RtlUserThreadStart;
    si->ctx.X[0] = start;
    si->ctx.X[1] = param;
    si->ctx.X[18] = th->teb;
    si->ctx.Sp = th->stack_base;
    si->ctx.Fpcr = 0;
    si->suspended = suspended;
    th->first = si->ctx;
    th->started = false;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 1024 * 1024);  // 1 MiB host stack for JIT + nested callbacks
    auto* arg = new std::shared_ptr<StartInfo>(si);
    pthread_t t;
    const int rc = pthread_create(&t, &attr, host_thread_main, arg);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        delete arg;
        free_thread_memory(th.get());
        return st::INSUFFICIENT_RESOURCES;
    }

    while (si->ready.load(std::memory_order_acquire) == 0u) {
        os_sync_wait_on_address(&si->ready, 0u, sizeof(uint32_t), OS_SYNC_WAIT_ON_ADDRESS_NONE);
    }
    out = th;
    return st::SUCCESS;
}

}  // namespace pn
