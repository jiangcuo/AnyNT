#include <algorithm>
#include <asm/sigcontext.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <cstdio>
#include <cstddef>
#include <mutex>
#include <string>
#include <string_view>
#include <semaphore.h>
#include <vector>
#include <unordered_map>

#include "boot.hpp"
#include "counter.hpp"
#include "debug.hpp"
#include "console.hpp"
#include "image.hpp"
#include "spawn.hpp"
#include "nt/power.hpp"
#include "ke.hpp"
#include "linux.hpp"
#include "log.hpp"
#include "oldcpu.hpp"
#include "oldlinux.hpp"
#include "trap.hpp"
#include "unaligned.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "win32k/session.hpp"

extern "C" [[noreturn]] void pn_enter(const uint64_t* regs);
extern "C" void anynt_arm64_fast_syscall();

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;
extern std::atomic<u32> g_faults[3];

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

static std::vector<std::pair<u64, u64>> g_host_text;  // executable host ranges
static constexpr size_t kMaxTrampolines = 16;
static std::atomic<u64> g_trampolines[kMaxTrampolines];

static bool in_fast_syscall();

static void register_trampoline(u64 addr) {
    for (auto& t : g_trampolines) {
        u64 expected = 0;
        if (t.compare_exchange_strong(expected, addr, std::memory_order_release, std::memory_order_relaxed))
            return;
    }
}

static bool host_pc(u64 pc) {
    for (auto& [a, b] : g_host_text)
        if (pc >= a && pc < b) return true;
    for (auto& t : g_trampolines) {
        const u64 base = t.load(std::memory_order_acquire);
        if (!base) break;
        if (pc >= base && pc < base + kPage) return true;
    }
    return false;
}

// ---- register state -------------------------------------------------------------------

static fpsimd_context* fpsimd_of(ucontext_t* uc) {
    auto* p = reinterpret_cast<u8*>(uc->uc_mcontext.__reserved);
    auto* end = p + sizeof(uc->uc_mcontext.__reserved);
    while (p + sizeof(_aarch64_ctx) <= end) {
        auto* h = reinterpret_cast<_aarch64_ctx*>(p);
        if (!h->magic || !h->size) return nullptr;
        if (h->magic == FPSIMD_MAGIC) return reinterpret_cast<fpsimd_context*>(h);
        p += h->size;
    }
    return nullptr;
}

static u64 fault_esr(ucontext_t* uc) {
    auto* p = reinterpret_cast<u8*>(uc->uc_mcontext.__reserved);
    auto* end = p + sizeof(uc->uc_mcontext.__reserved);
    while (p + sizeof(_aarch64_ctx) <= end) {
        auto* h = reinterpret_cast<_aarch64_ctx*>(p);
        if (!h->magic || !h->size) return 0;
        if (h->magic == ESR_MAGIC) return reinterpret_cast<esr_context*>(h)->esr;
        p += h->size;
    }
    return 0;
}

void context_from_uc(const ucontext_t* ucc, Context& c) {
    auto* uc = const_cast<ucontext_t*>(ucc);
    std::memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    c.Cpsr = static_cast<u32>(uc->uc_mcontext.pstate);
    for (int i = 0; i < 31; ++i) c.X[i] = uc->uc_mcontext.regs[i];
    c.Sp = uc->uc_mcontext.sp;
    c.Pc = uc->uc_mcontext.pc;
    if (auto* f = fpsimd_of(uc)) {
        std::memcpy(c.V, f->vregs, sizeof(c.V));
        c.Fpcr = f->fpcr;
        c.Fpsr = f->fpsr;
    }
}

void context_to_uc(const Context& c, ucontext_t* uc) {
    u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER)
        for (int i = 0; i < 29; ++i)
            if (i != 18) uc->uc_mcontext.regs[i] = c.X[i];  // x18 is the TEB and belongs to the kernel
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        uc->uc_mcontext.regs[29] = c.X[29];
        uc->uc_mcontext.regs[30] = c.X[30];
        uc->uc_mcontext.sp = c.Sp;
        uc->uc_mcontext.pc = c.Pc;
        // Only the condition flags come from user mode.
        uc->uc_mcontext.pstate = (uc->uc_mcontext.pstate & ~0xF0000000ull) | (c.Cpsr & 0xF0000000u);
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        if (auto* f = fpsimd_of(uc)) {
            std::memcpy(f->vregs, c.V, all ? sizeof(c.V) : sizeof(c.V) / 2);
            f->fpcr = c.Fpcr;
            f->fpsr = c.Fpsr;
        }
    }
}

// ---- host x18 -----------------------------------------------------------------------------

// Windows keeps the TEB in x18. The kernel is built with x18 reserved, but libc may be
// built with a shadow call stack that uses it, so host code entered from Windows code
// gets its own x18 area. The signal return restores the Windows value.
static thread_local u64 t_fallback_scs[256];
#define ENTER_HOST()                                                          \
    do {                                                                      \
        u64* scs_ = t_self ? t_self->host_scs : t_fallback_scs;               \
        asm volatile("mov x18, %0" ::"r"(scs_) : "memory");                   \
    } while (0)

// ---- exceptions ---------------------------------------------------------------------------

void raise_exception(ucontext_t* uc, const ExceptionRecord& rec) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = align_down(ctx.Sp - 0x450, 16);
    if (!AddressSpace::get().writable(sp, 0x450)) {
        logf("[exception] %08x at %llx: no room on the stack, terminating", rec.ExceptionCode,
             (unsigned long long)rec.ExceptionAddress);
        dump_state(uc, 0);
        exit_process(rec.ExceptionCode);
    }
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    *gp<u64>(sp + 0x390) = ctx.Sp;  // machine frame
    *gp<u64>(sp + 0x398) = ctx.Pc;
    std::memcpy(gp<void>(sp + 0x3B0), &rec, sizeof(rec));
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserExceptionDispatcher;
}

// The translator keeps x64's memory order with ARM64's ordered loads and stores, and does x64's exchanges with ARM64's atomic
// instructions. Both need aligned addresses where x64 does not. Done here, such an access costs one signal, and not a round
// through the program's exception handling.
static bool run_unaligned(ucontext_t* uc) {
    g_faults[0].fetch_add(1, std::memory_order_relaxed);
    auto& m = uc->uc_mcontext;
    const u32 w = *gp<u32>(m.pc), size = w >> 30, n = w >> 5 & 31, t = w & 31;
    i64 off = 0;
    bool load, is_signed = false, wide = true;
    if ((w & 0x3FBFFC00) == 0x089FFC00) {  // STLR, LDAR
        load = w >> 22 & 1;
    } else if ((w & 0x3FFFFC00) == 0x38BFC000) {  // LDAPR
        load = true;
    } else if ((w & 0x3F200C00) == 0x19000000) {  // STLUR, LDAPUR and the ones that extend the sign
        const u32 opc = w >> 22 & 3;
        if (opc == 3 && size > 1) return false;
        if (opc == 2 && size == 3) return false;
        load = opc != 0, is_signed = opc > 1, wide = opc != 3;
        off = static_cast<i64>(static_cast<u64>(w >> 12 & 0x1FF) << 55) >> 55;
    } else {
        return has_detour(m.pc) || run_stopped_store(uc) || run_unaligned_exclusive(uc) || run_unaligned_atomic(uc);
    }
    const u64 at = (n == 31 ? m.sp : m.regs[n]) + static_cast<u64>(off), bytes = 1ull << size;
    auto& as = AddressSpace::get();
    if (load ? !as.readable(at, bytes) : !as.writable(at, bytes)) return false;
    u64 v = 0;
    if (load) {
        std::memcpy(&v, gp<void>(at), bytes);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (is_signed) v = static_cast<u64>(static_cast<i64>(v << (64 - 8 * bytes)) >> (64 - 8 * bytes));
        if (!wide) v = static_cast<u32>(v);
        if (t != 31) m.regs[t] = v;
    } else {
        if (t != 31) v = m.regs[t];
        std::atomic_thread_fence(std::memory_order_release);
        std::memcpy(gp<void>(at), &v, bytes);
    }
    if (g_ec || g_wow) unaligned_again(m.pc);
    m.pc += 4;
    return true;
}

// x64's locked instructions work at any address, ARM64's atomic ones only within 16 bytes. Where one would reach beyond, the
// translator asks the kernel, with brk #0xF800 + log2 of the size: x0 is the address, and the new value is
// ((old & ~x4) ^ x3) + x2, or with x1 = 1, x2 if the old one is x3. The old value goes back in x0, or the new one with
// x1 = 2. (Seen by running each of them.)
static bool run_split_lock(ucontext_t* uc, u32 size) {
    auto& r = uc->uc_mcontext.regs;
    const u64 at = r[0], bytes = 1ull << size;
    if (!AddressSpace::get().writable(at, bytes)) return false;
    u64 old = 0;
    SplitLock lock;
    std::memcpy(&old, gp<void>(at), bytes);
    const u64 mask = ~0ull >> (64 - 8 * bytes);
    const bool differs = r[1] == 1 && old != (r[3] & mask);
    const u64 now = r[1] == 1 ? r[2] : ((old & ~r[4]) ^ r[3]) + r[2];
    if (!differs) std::memcpy(gp<void>(at), &now, bytes);
    r[0] = r[1] == 2 ? now & mask : old;
    uc->uc_mcontext.pc += 4;
    return true;
}

// In an x64 program: when the thread is to go on in x64 code, the translator takes it there.
static void to_emulator(ucontext_t* uc) {
    if (!g_ec || ec_native(uc->uc_mcontext.pc) || !g_ntdll.KiUserEmulationDispatcher) return;
    Context ctx;
    context_from_uc(uc, ctx);
    const u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof ctx);
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserEmulationDispatcher;
}

bool deliver_apc(ucontext_t* uc, u64 status_for_x0) {
    Thread* th = t_self;
    if (!th) return false;
    Apc apc;
    {
        std::lock_guard lk(wait_mutex());
        if (th->apcs.empty()) return false;
        apc = th->apcs.front();
        th->apcs.pop_front();
    }
    if (in_fast_syscall()) {
        u64 fpcr = 0, fpsr = 0, nzcv = 0;
        asm volatile("mrs %0, fpcr" : "=r"(fpcr));
        asm volatile("mrs %0, fpsr" : "=r"(fpsr));
        asm volatile("mrs %0, nzcv" : "=r"(nzcv));
        if (auto* f = fpsimd_of(uc)) {
            f->fpcr = static_cast<u32>(fpcr);
            f->fpsr = static_cast<u32>(fpsr);
        }
        uc->uc_mcontext.pstate = nzcv;
    }
    Context ctx;
    context_from_uc(uc, ctx);
    ctx.X[0] = status_for_x0;
    u64 sp = align_down(ctx.Sp - (0x30 + sizeof(Context)), 16);
    std::memset(gp<void>(sp), 0, 0x30);
    *gp<u64>(sp + 0x00) = apc.routine;
    *gp<u64>(sp + 0x08) = apc.arg1;
    *gp<u64>(sp + 0x10) = apc.arg2;
    *gp<u64>(sp + 0x18) = apc.arg3;
    *gp<u32>(sp + 0x20) = 1;  // the context resumes with alerts tested again
    std::memcpy(gp<void>(sp + 0x30), &ctx, sizeof(ctx));
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserApcDispatcher;
    return true;
}

static void dump_and_die(const char* what, siginfo_t* si, ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    logf("[crash] %s in %s code: addr=%llx pc=%llx lr=%llx sp=%llx x18=%llx", what,
         host_pc(m.pc) ? "kernel" : "Windows", (unsigned long long)si->si_addr, (unsigned long long)m.pc,
         (unsigned long long)m.regs[30], (unsigned long long)m.sp, (unsigned long long)m.regs[18]);
    for (int i = 0; i < 30; i += 4)
        logf("  x%-2d %016llx %016llx %016llx %016llx", i, (unsigned long long)m.regs[i],
             (unsigned long long)m.regs[i + 1], (unsigned long long)(i + 2 < 31 ? m.regs[i + 2] : 0),
             (unsigned long long)(i + 3 < 31 ? m.regs[i + 3] : 0));
    _exit(128 + si->si_signo);
}

void dump_state(ucontext_t* uc, u64 addr) {
    MemInfo mi;
    if (addr && AddressSpace::get().query(addr, mi))
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize, mi.State,
             mi.Protect, mi.Type);
    auto& m = uc->uc_mcontext;
    u64 mask = AddressSpace::get().limit() - 1;
    u64 fp = m.regs[29];
    std::string bt;
    for (int k = 0; k < 32 && fp && AddressSpace::get().readable(fp, 16); ++k) {
        char b[24];
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
        bt += b;
        fp = *gp<u64>(fp);
    }
    logf("  backtrace: lr=%llx%s", (unsigned long long)(m.regs[30] & mask), bt.c_str());
    for (int r = 0; r < 31; r += 4)
        logf("  x%-2d %016llx %016llx %016llx %016llx", r, (unsigned long long)m.regs[r],
             (unsigned long long)m.regs[r + 1], (unsigned long long)(r + 2 < 31 ? m.regs[r + 2] : 0),
             (unsigned long long)(r + 3 < 31 ? m.regs[r + 3] : 0));
    if (g_wow) {
        u64 esp = m.regs[28];  // xtajit.dll has ESP there; in a system call it is in what wow64.dll keeps
        if (const u64 cpu = t_self && t_self->teb ? *gp<u64>(t_self->teb + 0x1488) : 0; (esp < 0x10000 || esp >> 32 || !AddressSpace::get().readable(esp, 0x800)) && cpu)
            esp = *gp<u32>(cpu + 4 + 0xC4);
        std::string calls;  // what may be return addresses
        for (u32 i = 0, n = 0; i < 0x400 && n < 48; ++i) {
            if (!(i & 0x3F) && !AddressSpace::get().readable(esp + i * 4, 0x100)) break;
            const u32 v = gp<u32>(esp)[i];
            MemInfo at;
            if (v < 0x10000 || !AddressSpace::get().query(v, at) || !(at.Protect & 0xF0)) continue;
            char one[16];
            std::snprintf(one, sizeof one, " %x", v);
            calls += one, ++n;
        }
        logf("  32-bit: esp=%llx, calls%s", (unsigned long long)esp, calls.c_str());
    }
    // At -vv, the memory x0, x1, x19 and x20 point at (often the object being worked on).
    if (g_verbose >= 2)
        for (int n : {0, 1, 19, 20}) {
            if (!AddressSpace::get().readable(m.regs[n], 0x100)) continue;
            for (u64 o = 0; o < (n == 19 ? 0x100 : 0x40); o += 0x20) {
                const u32* q = gp<u32>(m.regs[n] + o);
                logf("  [x%d+%02llx] %08x %08x %08x %08x %08x %08x %08x %08x", n, (unsigned long long)o, q[0], q[1], q[2],
                     q[3], q[4], q[5], q[6], q[7]);
            }
        }
}

// ntdll.dll waits a random time between two looks at a lock, and takes the cycle counter's last bits for it: (cycles & (n - 1)) + n. That
// counter is a signal here, and threads that want the same locks come to it 30,000 times a second. The last bits of the timer's
// counter, which can be read, are as good; whoever wants to know the cycles goes on getting them.
static void random_from_timer(u64 pc, u32 mrs) {
    static std::atomic<u32> seen{0};
    if (seen.fetch_add(1, std::memory_order_relaxed) % 16 != 15 || !AddressSpace::get().readable(pc, 12)) return;
    const u32 less = *gp<u32>(pc + 4), both = *gp<u32>(pc + 8), n = less & 31, rt = mrs & 31;
    if ((less & 0xFFFFFC00) != 0x51000400) return;                                      // sub wN, w?, #1
    if (both != (0x0A000000 | rt << 16 | n << 5 | n) && both != (0x0A000000 | n << 16 | rt << 5 | n)) return;  // and wN, wN, wT
    change_code(pc, 0xD53BE040 | rt);                                                     // mrs xT, CNTVCT_EL0
}

// Windows lets user mode read (and a few runtimes write/probe) several ARM64 system registers
// that Linux traps with SIGILL. MRS is 1101 0101 0011 op0(1) op1(3) CRn(4) CRm(4) op2(3) Rt(5)
// and MSR is 1101 0101 0001 op0(1) op1(3) CRn(4) CRm(4) op2(3) Rt(5).
static bool emulate_sysreg(ucontext_t* uc) {
    u64 pc = uc->uc_mcontext.pc;
    if (!AddressSpace::get().readable(pc, 4)) return false;
    u32 insn = *gp<u32>(pc);
    if (on_linux()) {
        const u32 real = linux_counter(insn);
        if (real == insn && (insn & 0xFFDFF000) == 0xD51B9000 && linux_no_counter())
            fatal("[trap] the instruction %08x at %llx was not replaced", insn, (unsigned long long)pc);
        insn = real;
    }
    const u32 op = insn & 0xFFF00000;
    const u32 sysreg = (insn >> 5) & 0x7FFF;  // o0:op1:CRn:CRm:op2
    const u32 rt = insn & 0x1F;
    if (op == 0xD5100000) {  // MSR: ignore writes to EL0 PMU registers instead of faulting
        switch (sysreg) {
            case 0x5CE0:  // PMCR_EL0
            case 0x5CE1:  // PMCNTENSET_EL0
            case 0x5CE2:  // PMCNTENCLR_EL0
            case 0x5CE3:  // PMOVSCLR_EL0
            case 0x5CE4:  // PMSWINC_EL0
            case 0x5CE5:  // PMSELR_EL0
            case 0x5CE8:  // PMCCNTR_EL0
            case 0x5CE9:  // PMXEVTYPER_EL0
            case 0x5CEA:  // PMXEVCNTR_EL0
            case 0x5CF0:  // PMUSERENR_EL0
            case 0x5CF3:  // PMOVSSET_EL0
                uc->uc_mcontext.pc = pc + 4;
                return true;
            default:
                return false;
        }
    }
    if (op != 0xD5300000) return false;  // MRS
    u64 value;
    switch (sysreg) {
        case 0x5CE8:  // PMCCNTR_EL0 (S3_3_C9_C13_0), the cycle counter: 2 GHz, as the cycles of threads and processes are
            value = interrupt_time_100ns() * 200;
            random_from_timer(pc, insn);
            break;
        case 0x5F01:  // CNTPCT_EL0 (S3_3_C14_C0_1): some kernels restrict physical counter access
        case 0x5F02:  // CNTVCT_EL0 (S3_3_C14_C0_2)
            asm volatile("mrs %0, cntvct_el0" : "=r"(value));
            break;
        case 0x5F00:  // CNTFRQ_EL0 (S3_3_C14_C0_0)
        case 0x4708:  // CNTKCTL_EL1 (S3_0_C14_C1_0), which stands in its place where a core does not say it (counter.hpp)
            value = counter_frequency();
            break;
        case 0x5CE0:  // PMCR_EL0 (S3_3_C9_C12_0)
        case 0x5CE1:  // PMCNTENSET_EL0 (S3_3_C9_C12_1)
        case 0x5CE2:  // PMCNTENCLR_EL0 (S3_3_C9_C12_2)
        case 0x5CE3:  // PMOVSCLR_EL0 (S3_3_C9_C12_3)
        case 0x5CE5:  // PMSELR_EL0 (S3_3_C9_C12_5)
        case 0x5CE6:  // PMCEID0_EL0 (S3_3_C9_C12_6)
        case 0x5CE7:  // PMCEID1_EL0 (S3_3_C9_C12_7)
        case 0x5CE9:  // PMXEVTYPER_EL0 (S3_3_C9_C13_1)
        case 0x5CEA:  // PMXEVCNTR_EL0 (S3_3_C9_C13_2)
        case 0x5CF0:  // PMUSERENR_EL0 (S3_3_C9_C14_0)
        case 0x5CF3:  // PMOVSSET_EL0 (S3_3_C9_C14_3)
            value = 0;
            break;
        default:
            return false;
    }
    if (rt != 31) uc->uc_mcontext.regs[rt] = value;
    uc->uc_mcontext.pc = pc + 4;
    return true;
}

// The kernel does the work of an instruction this processor does not have (oldcpu.hpp). A fault meanwhile is the program's.
struct Stand {
    sigjmp_buf back;
    int sig = 0, code = 0;
    u64 addr = 0;
};
static thread_local Stand* t_stand = nullptr;

// A write to a page whose code Windows' translator has translated. It handles this exception, and the write is done again.
static void raise_code_written(ucontext_t* uc, u64 addr) {
    ExceptionRecord rec{};
    rec.ExceptionCode = 0xC0000006;  // STATUS_IN_PAGE_ERROR
    rec.ExceptionAddress = uc->uc_mcontext.pc;
    rec.NumberParameters = 3;
    rec.ExceptionInformation[0] = 1;
    rec.ExceptionInformation[1] = addr;
    rec.ExceptionInformation[2] = 0xFFFFFFFFC0000723ull;  // STATUS_EXECUTABLE_MEMORY_WRITE, a signed number
    if (g_verbose >= 2) logf("[exception] translated code written at %llx, pc=%llx", (unsigned long long)addr, (unsigned long long)rec.ExceptionAddress);
    raise_exception(uc, rec);
}

void about_to_write(u64 addr, u64 len) {
    auto pages = AddressSpace::get().open_clean(addr, len);
    if (t_self) t_self->wrote_code.insert(t_self->wrote_code.end(), pages.begin(), pages.end());
}

// Of what the kernel wrote to for the program the translator hears afterwards, one page after the other.
static void tell_translator(ucontext_t* uc) {
    if (!t_self || t_self->wrote_code.empty()) return;
    const u64 page = t_self->wrote_code.back();
    t_self->wrote_code.pop_back();
    raise_code_written(uc, page);
}

StackGrowth grow_stack(u64 addr) {
    if (!t_self || !t_self->teb) return StackGrowth::None;
    auto& as = AddressSpace::get();
    const u64 page = align_down(addr, kPage);
    for (int wow = 0; wow <= int(g_wow); ++wow) {  // a 32-bit thread has two stacks
        const u64 teb = t_self->teb + (wow ? 0x2000 : 0);
        auto get = [&](u32 at, u32 at32) { return wow ? u64(*gp<u32>(teb + at32)) : *gp<u64>(teb + at); };
        const u64 base = get(0x08, 0x04), limit = get(0x10, 0x08);
        const u64 guaranteed = wow ? *gp<u32>(teb + 0xF78) : *gp<u32>(teb + 0x1748);  // SetThreadStackGuarantee
        MemInfo m;
        if (page >= base || limit > base || !as.query(page, m)) continue;
        const u64 lowest = m.AllocationBase;  // the TEB's DeallocationStack is 0 in a fiber
        const u64 guard = std::max<u64>(3 * kPage, align_up(guaranteed, kPage) + kPage), floor = lowest + kPage;
        // Above the limit it is a page that the program protected itself, and the stack grows from there again (_resetstkoflw, Java).
        if (!as.query(limit, m) || m.AllocationBase != lowest || !as.clear_guard(page)) continue;
        auto commit = [&](u64 from, u64 to, u32 prot) {
            u64 size = to - from;
            return from >= to || nt_success(as.allocate(from, size, MEM_COMMIT, prot));
        };
        auto set_limit = [&](u64 v) { wow ? void(*gp<u32>(teb + 0x08) = u32(v)) : void(*gp<u64>(teb + 0x10) = v); };
        if (!commit(page + kPage, limit, PAGE_READWRITE)) return StackGrowth::None;  // guard pages that it jumped over
        if (page < floor + guard) {  // the rest is for the program to handle that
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

// A program may hand a service an address where it has no memory. Windows answers with STATUS_ACCESS_VIOLATION, and the
// program goes on. The services here read and write such addresses directly, with locks held and objects half made, so
// they cannot be left in the middle: the access is passed over instead, as if there were zeros, the service comes to its
// end, and dispatch_syscall gives the answer. Exclusive and atomic accesses are not passed over.
static bool pass_over(ucontext_t* uc, u64 addr) {
    Thread* th = t_self;
    if (!th || !th->in_call.load() || th->bad_pointer >= 100000) return false;  // a service that does not end by itself
    auto& m = uc->uc_mcontext;
    const u32 w = *gp<u32>(m.pc), size = w >> 30, n = w >> 5 & 31, t = w & 31;
    const bool vector = w >> 26 & 1;
    i64 step = 0;  // what the address register moves by
    bool load = false;
    u32 t2 = 31, registers = 1;
    bool pair = false;
    if ((w & 0xFFFFFFE0) == 0xD50B7420) {  // DC ZVA, of memset
    } else if ((w & 0x3A000000) == 0x28000000) {  // LDP, STP
        load = w >> 22 & 1, pair = true, t2 = w >> 10 & 31;
        const u32 scale = vector ? 2 + size : 2 + (size >> 1);
        if (w >> 23 & 1) step = (static_cast<i64>(static_cast<u64>(w >> 15 & 0x7F) << 57) >> 57) * (i64{1} << scale);
    } else if ((w & 0x3B000000) == 0x39000000 || (w & 0x3B200000) == 0x38000000 || (w & 0x3B200C00) == 0x38200800) {
        const u32 opc = w >> 22 & 3;
        load = vector ? opc & 1 : opc != 0;
        if ((w & 0x3B200400) == 0x38000400) step = static_cast<i64>(static_cast<u64>(w >> 12 & 0x1FF) << 55) >> 55;
    } else if ((w & 0x3FBFFC00) == 0x089FFC00) {  // STLR, LDAR
        load = w >> 22 & 1;
    } else if ((w & 0xBE000000) == 0x0C000000) {  // LD1 to LD4 and ST1 to ST4, of loops over pixels
        load = w >> 22 & 1;
        const u32 op = w >> 12 & 15, wide = w >> 30 & 1, rm = w >> 16 & 31;
        u32 bytes;
        if (w >> 24 & 1) {  // one element of each register, or one for all of it
            const u32 kind = op >> 2, unit = w >> 10 & 3;
            registers = ((op >> 1 & 1) << 1 | (w >> 21 & 1)) + 1;
            bytes = registers << (kind == 3 ? unit : kind == 2 && unit & 1 ? 3 : kind);
        } else {
            registers = op == 7 ? 1 : op == 8 || op == 10 ? 2 : op == 4 || op == 6 ? 3 : 4;
            bytes = registers * (8u << wide);
        }
        if (w >> 23 & 1) step = rm == 31 ? bytes : static_cast<i64>(m.regs[rm]);
    } else {
        return false;
    }
    if (load && vector) {
        auto* f = fpsimd_of(uc);
        if (!f) return false;
        for (u32 i = 0; i < registers; ++i) f->vregs[(t + i) & 31] = 0;
        if (pair) f->vregs[t2] = 0;
    } else if (load) {
        if (t != 31) m.regs[t] = 0;
        if (t2 != 31) m.regs[t2] = 0;
    }
    if (step) (n == 31 ? m.sp : m.regs[n]) += static_cast<u64>(step);
    if (!th->bad_pointer++)
        PN_INFO("[syscall] no memory at %llx, which a service was given (pc=%llx lr=%llx)", (unsigned long long)addr, (unsigned long long)m.pc, (unsigned long long)m.regs[30]);
    m.pc += 4;
    return true;
}

// Bounded retry guard for stale SIGSEGV faults whose page became accessible concurrently
// (e.g., another thread already dirtied a clean Prism RWX page or upgraded page protection).
static bool allow_stale_fault_retry(u64 pc, u64 addr) {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const u64 now_ns = static_cast<u64>(ts.tv_sec) * 1000000000ull + static_cast<u64>(ts.tv_nsec);
    static thread_local u64 t_pc = 0;
    static thread_local u64 t_addr = 0;
    static thread_local u64 t_ns = 0;
    static thread_local u32 t_count = 0;
    constexpr u64 kWindowNs = 10'000'000ull;  // 10ms
    constexpr u32 kMaxRetries = 8;
    if (pc == t_pc && addr == t_addr && now_ns - t_ns < kWindowNs) {
        if (++t_count > kMaxRetries) return false;
    } else {
        t_pc = pc;
        t_addr = addr;
        t_ns = now_ns;
        t_count = 1;
    }
    if (g_verbose >= 2)
        logf("[exception] retrying stale fault at %llx, pc=%llx (attempt %u)",
             (unsigned long long)addr, (unsigned long long)pc, t_count);
    return true;
}

static void on_sigsys(int, siginfo_t* si, void* ucv);

static void on_fault(int sig, siginfo_t* si, void* ucv) {
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    u64 pc = uc->uc_mcontext.pc;
    if (g_untrapped && sig == SIGILL && !host_pc(pc) && is_service_call(*gp<u32>(pc))) {
        uc->uc_mcontext.pc += 4;
        return on_sigsys(sig, si, ucv);
    }
    if (sig != SIGBUS) g_faults[sig == SIGSEGV ? 1 : 2].fetch_add(1, std::memory_order_relaxed);
    const u64 at = reinterpret_cast<u64>(si->si_addr);
    const StackGrowth grown = sig == SIGSEGV ? grow_stack(at) : StackGrowth::None;
    if (grown == StackGrowth::Done || (grown == StackGrowth::Overflow && host_pc(pc))) return;
    bool guarded = false;
    if (grown == StackGrowth::None && sig == SIGSEGV) {
        const u64 esr = fault_esr(uc);
        const bool is_write = (esr >> 6) & 1;
        const bool is_exec = at == pc;
        if (is_write && AddressSpace::get().clean(at)) {
            if (host_pc(pc)) return about_to_write(at, 1);
            if (t_self && t_self->writes_code) return AddressSpace::get().mark(at, 1, false);
            leave_piece(uc);
            leave_detour(uc, true);
            return raise_code_written(uc, at);
        }
        // The guard goes first: of several threads that come to such a page at once one gets the exception, and for the others it is open then.
        guarded = !t_stand && !host_pc(pc) && AddressSpace::get().clear_guard(at);
        if (!guarded) {
            if (AddressSpace::get().commit_extended_view(at)) return;
            if (AddressSpace::get().allowed_since(at, is_write ? PROT_WRITE : is_exec ? PROT_EXEC : PROT_READ)) return;
            const AccessFault kind = AddressSpace::get().classify_fault(at, is_write, is_exec);
            if (kind == AccessFault::Allowed && allow_stale_fault_retry(pc, at)) return;
        }
    }
    if (Stand* s = t_stand; s && (sig == SIGSEGV || sig == SIGBUS)) {
        s->sig = sig, s->code = si->si_code, s->addr = at;
        siglongjmp(s->back, 1);
    }
    if (sig == SIGSEGV && host_pc(pc) && pass_over(uc, at)) return;
    if (host_pc(pc) || !g_ntdll.KiUserExceptionDispatcher) dump_and_die(strsignal(sig), si, uc);
    leave_piece(uc);
    leave_detour(uc, true);
    pc = uc->uc_mcontext.pc;
    u64 addr = at;
    int code = si->si_code;
    bool stood = false;
    if ((g_ec || g_wow) && sig == SIGBUS && code == BUS_ADRALN && run_unaligned(uc)) return tell_translator(uc);
    if (sig == SIGILL) {
        Stand s;
        if (sigsetjmp(s.back, 0) == 0) {
            t_stand = &s;
            const u32 raw = *gp<u32>(pc);
            const bool done = run_atomic(uc);
            t_stand = nullptr;
            if (done) {
                if (uc->uc_mcontext.pc == pc + 4) patch_atomic_site(pc, raw);
                if (g_verbose >= 3) logf("[trap] an atomic instruction at %llx, from %llx", (unsigned long long)pc, (unsigned long long)uc->uc_mcontext.regs[30]);
                return tell_translator(uc);
            }
            if (emulate_sysreg(uc)) return tell_translator(uc);
        } else {
            t_stand = nullptr;
            sig = s.sig, code = s.code, addr = s.addr, stood = true;
            guarded = sig == SIGSEGV && AddressSpace::get().clear_guard(addr);
        }
    }

    ExceptionRecord rec{};
    rec.ExceptionAddress = pc;
    switch (sig) {
        case SIGSEGV:
        case SIGBUS: {
            if (grown == StackGrowth::Overflow) {
                rec.ExceptionCode = st::STACK_OVERFLOW;
            } else if (guarded) {
                rec.ExceptionCode = st::GUARD_PAGE_VIOLATION;
            } else if (sig == SIGBUS && code == BUS_ADRALN) {
                rec.ExceptionCode = st::DATATYPE_MISALIGNMENT;
            } else {
                rec.ExceptionCode = st::ACCESS_VIOLATION;
            }
            u64 esr = fault_esr(uc);
            u64 kind = addr == pc ? 8 : ((esr >> 6) & 1);  // execute, write, read
            if (stood) kind = !atomic_only_reads(*gp<u32>(pc));
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = kind;
            rec.ExceptionInformation[1] = addr;
            if (g_verbose >= 1)
                logf("[exception] %s (%s %llx) at pc=%llx",
                     rec.ExceptionCode == st::DATATYPE_MISALIGNMENT ? "unaligned" : "access violation",
                     kind == 1 ? "write" : kind == 8 ? "execute" : "read", (unsigned long long)addr, (unsigned long long)pc);
            if (g_verbose >= 1) {
                MemInfo m;
                if (kind != 8 && AddressSpace::get().query(addr & ~0xFFFull, m))
                    logf("[exception]   there: %s from %llx, %llx bytes, protection %x, of %llx", m.State == MEM_COMMIT ? "memory" : m.State == MEM_RESERVE ? "reserved" : "nothing",
                         (unsigned long long)m.BaseAddress, (unsigned long long)m.RegionSize, m.Protect, (unsigned long long)m.AllocationBase);
            }
            if (g_verbose >= 2) dump_state(uc, addr);
            break;
        }
        case SIGILL:
            // mrs xN, CurrentEL: Windows answers 0. Its own libraries ask as they start, and would handle the exception, but
            // a program that hears of every exception first, such as Java, takes it for its end.
            if (AddressSpace::get().readable(pc, 4) && (*gp<u32>(pc) & ~31u) == 0xD5384240) {
                if (const u32 r = *gp<u32>(pc) & 31; r != 31) uc->uc_mcontext.regs[r] = 0;
                uc->uc_mcontext.pc += 4;
                return;
            }
            rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            if (g_verbose >= 2 && AddressSpace::get().readable(pc, 4))
                logf("[exception] illegal instruction %08x at pc=%llx", *gp<u32>(pc), (unsigned long long)pc);
            break;
        case SIGFPE:
            rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO;
            break;
        case SIGTRAP: {
            if ((g_ec || g_wow) && run_stopped_store(uc)) return tell_translator(uc);
            if (debug_breakpoint(uc)) return;
            u32 insn = *gp<u32>(pc);
            u32 imm = (insn & 0xFFE0001F) == 0xD4200000 ? (insn >> 5) & 0xFFFF : 0;
            if (imm == 0xF003) {  // __fastfail(code in x0)
                logf("[fastfail] code %llu at pc=%llx on thread %d", (unsigned long long)uc->uc_mcontext.regs[0],
                     (unsigned long long)pc, (int)gettid());
                dump_state(uc, 0);
                exit_process(0xC0000409);
            }
            if (imm == 0xF004) {
                rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO;
                uc->uc_mcontext.pc += 4;
                // Windows' own libraries divide by what they learn of the processor (#461).
                PN_INFO("[exception] divided by zero on processor %d, whose counter has %llu Hz", sched_getcpu(), (unsigned long long)said_frequency());
            } else if (imm == 0xF002) {
                rec.ExceptionCode = 0xC0000420;  // STATUS_ASSERTION_FAILURE
            } else if ((g_ec || g_wow) && imm >= 0xF800 && imm <= 0xF803) {
                if (run_split_lock(uc, imm & 3)) return tell_translator(uc);
                rec.ExceptionCode = st::ACCESS_VIOLATION;
                rec.NumberParameters = 2;
                rec.ExceptionInformation[0] = 1;
                rec.ExceptionInformation[1] = uc->uc_mcontext.regs[0];
            } else if ((g_ec || g_wow) && imm != 0xF000) {  // the translator has some of its own, which are no breakpoints
                rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            } else {
                rec.ExceptionCode = st::BREAKPOINT;
                rec.NumberParameters = 1;
            }
            if ((g_ec || g_wow) && (imm == 0xF00E || imm == 0xF00F) && g_verbose >= 1 && g_verbose < 2) {
                // Programs that the translator runs have these by the thousand, which pushed all else out of the log.
                static std::atomic<u32> told;
                const u32 k = told.fetch_add(1, std::memory_order_relaxed);
                if (k < 8) logf("[exception] brk #0x%x at pc=%llx%s", imm, (unsigned long long)pc, k == 7 ? ", more of the translator's are not logged" : "");
            } else if (g_verbose >= 1) {
                logf("[exception] brk #0x%x at pc=%llx", imm, (unsigned long long)pc);
            }
            break;
        }
    }
    raise_exception(uc, rec);
}

// ---- user-mode callbacks ------------------------------------------------------------------

struct Thread::Callout {
    sigjmp_buf back;
    std::vector<u8> out;
    NTSTATUS status = 0;
};

constexpr size_t kAltStack = 512 * 1024;

#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

static void set_signal_stack(void* p) {
    stack_t ss{};
    ss.ss_sp = p;
    ss.ss_size = kAltStack;
    ss.ss_flags = SS_AUTODISARM;
    if (sigaltstack(&ss, nullptr) != 0) fatal("sigaltstack: %s", strerror(errno));
}

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    if (!th || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    size_t depth = th->callouts.size();
    if (depth >= 64) return st::STACK_OVERFLOW;
    // Signals land on the stack for the next depth while the callback runs. The handler
    // that is running now was entered with its stack disarmed (SS_AUTODISARM), which is
    // what lets us register another; its sigreturn brings its own back.
    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return st::NO_MEMORY;
        th->callout_stacks.push_back(p);
    }
    u64 sp = align_down(c.sp() - 0x100 - align_up(len, 16), 16);
    if (!AddressSpace::get().writable(sp, 0x100 + len)) return st::STACK_OVERFLOW;
    u64 buf = sp + 0x20;
    if (len) std::memcpy(gp<void>(buf), in, len);
    *gp<u64>(sp) = buf;      // KiUserCallbackDispatcher reads InputBuffer, InputLength, ApiNumber
    *gp<u32>(sp + 8) = len;
    *gp<u32>(sp + 12) = api;

    Thread::Callout co;
    th->callouts.push_back(&co);
    u32 locked = win32k::user_unlock_all();  // user code runs without the user lock
    ucontext_t* call = th->in_call.exchange(nullptr);  // it is in its program for as long
    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        u64 regs[33] = {};
        regs[18] = th->teb;
        regs[29] = c.x(29);
        regs[31] = sp;
        regs[32] = g_ntdll.KiUserCallbackDispatcher;
        pn_enter(regs);
    }
    ENTER_HOST();
    if (in_fast_syscall()) {
        if (void* prev = depth == 0 ? th->altstack : th->callout_stacks[depth - 1]) set_signal_stack(prev);
    }
    th->in_call.store(call);
    win32k::user_relock(locked);
    th->callouts.pop_back();
    if (out) *out = std::move(co.out);
    return co.status;
}

// The return address of a guest_call: hands x0 back through NtCallbackReturn.
static u64 guest_return_stub() {
    static u64 stub = [] {
        u64 base = 0, size = kPage;
        auto& as = AddressSpace::get();
        if (!nt_success(as.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)))
            fatal("no memory for the guest call stub");
        u32* p = gp<u32>(base);
        p[0] = 0xF81F0FE0;  // str x0, [sp, #-16]!
        p[1] = 0x910003E0;  // mov x0, sp
        p[2] = 0xD2800101;  // mov x1, #8
        p[3] = 0xD2800002;  // mov x2, #0
        p[4] = (g_untrapped ? kHvc : kSvc) | syscall_number("NtCallbackReturn") << 5;  // svc. Not read from ntdll: programs put hooks there
        p[5] = 0xD4200000;  // brk #0
        // An x64 function returns to p[7], with its result in rax. The translator only goes back to what follows a call.
        p[6] = 0xD63F0200;  // blr x16
        p[7] = 0xAA0803E0;  // mov x0, x8
        p[8] = 0x17FFFFF8;  // b to the first
        u32 old = 0;
        as.protect(base, size, PAGE_EXECUTE_READ, old);
        ec_mark(base, size, true);
        __builtin___clear_cache(gp<char>(base), gp<char>(base + 36));
        return base;
    }();
    return stub;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    if (!th || !fn) return 0;
    size_t depth = th->callouts.size();
    if (depth >= 64) return 0;
    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 0;
        th->callout_stacks.push_back(p);
    }
    u64 sp = align_down(c.sp() - 0x100, 16);
    u64 ret = guest_return_stub();
    Thread::Callout co;
    th->callouts.push_back(&co);
    u32 locked = win32k::user_unlock_all();  // user code runs without the user lock
    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        u64 regs[33] = {};
        int i = 0;
        for (u64 a : args) if (i < 8) regs[i++] = a;
        regs[18] = th->teb;
        regs[29] = c.x(29);
        regs[30] = ret;
        regs[31] = sp;
        regs[32] = fn;
        if (!ec_native(fn)) {  // the translator goes there, with the first four arguments in the same registers
            sp -= 0x30;        // room for them on the stack, and the return address
            *gp<u64>(sp + 8) = ret + 7 * 4;
            Context ctx;
            std::memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_FULL;
            std::memcpy(ctx.X, regs, sizeof ctx.X);
            ctx.Sp = sp + 8;
            ctx.Pc = fn;
            sp -= sizeof ctx;
            std::memcpy(gp<void>(sp), &ctx, sizeof ctx);
            regs[31] = sp;
            regs[32] = g_ntdll.KiUserEmulationDispatcher;
        }
        pn_enter(regs);
    }
    ENTER_HOST();
    if (in_fast_syscall()) {
        if (void* prev = depth == 0 ? th->altstack : th->callout_stacks[depth - 1]) set_signal_stack(prev);
    }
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
    u64 p = c.arg(0);
    u32 n = c.arg32(1);
    co->status = static_cast<NTSTATUS>(c.arg32(2));
    if (p && n && AddressSpace::get().readable(p, n)) co->out.assign(gp<u8>(p), gp<u8>(p) + n);
    siglongjmp(co->back, 1);
}

extern "C" char __executable_start;

// Where this thread is in the kernel's own code, as offsets for llvm-symbolizer. Sent by a
// thread that waits too long for a lock this one holds.
// Runs in a signal handler, on a thread that may hold any lock: it takes none and allocates nothing.
void log_own_stack(ucontext_t* uc) {
    char out[26 * 18];
    int n = 0;
    auto add = [&](u64 a) {
        a = (a & 0xFFFFFFFFFFull) - (reinterpret_cast<u64>(&__executable_start) & 0xFFFFFFFFFFull);
        n += std::snprintf(out + n, sizeof out - n, " %llx", static_cast<unsigned long long>(a));
    };
    add(uc->uc_mcontext.pc);
    add(uc->uc_mcontext.regs[30]);
    u64 fp = uc->uc_mcontext.regs[29];
    for (int i = 0; i < 24 && fp && !(fp & 7); ++i) {
        u64 frame[2];
        iovec to{frame, sizeof frame}, from{reinterpret_cast<void*>(fp), sizeof frame};
        if (process_vm_readv(getpid(), &to, 1, &from, 1, 0) != static_cast<ssize_t>(sizeof frame)) break;
        add(frame[1]);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
    logf("[session] thread %d is at%s", gettid(), out);
}

// ---- the end of the process ---------------------------------------------------------------

static std::atomic<int> g_stop_seen{0};
static bool stopped() {
    u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}
[[noreturn]] static void park() {
    for (;;) pause();
}

void stop_other_threads() {
    u64 none = 0;
    if (!process().exiting.compare_exchange_strong(none, t_self->tid) && none != t_self->tid) park();
    int asked = 0;
    auto all = live_threads();
    for (auto& th : all)
        if (th.get() != t_self && !th->remote && syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1) == 0) ++asked;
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

// ---- threads that others suspend, look at and terminate --------------------------------------

static void merge_context(const Context& from, Context& to) {
    u32 fl = from.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) std::memcpy(to.X, from.X, 29 * sizeof(u64));
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        to.X[29] = from.X[29];
        to.X[30] = from.X[30];
        to.Sp = from.Sp;
        to.Pc = from.Pc;
        to.Cpsr = from.Cpsr;
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        std::memcpy(to.V, from.V, all ? sizeof to.V : sizeof to.V / 2);
        to.Fpcr = from.Fpcr;
        to.Fpsr = from.Fpsr;
    }
}

// wait_mutex() held.
static void update_control(Thread& th) { th.control.store(th.suspend_count > 0 || th.ending || th.set_context ? 1 : 0); }

// ---- threads in x64 code ------------------------------------------------------------------
// While a thread is in translated code, only the translator knows its x64 registers. Windows' interface for this is in the
// thread's CHPEV2_CPUAREA_INFO (ntdll's public type information): who wants to stop such a thread writes 1 to its doorbell.
// The translator then goes on to an x64 instruction it can stop at, and asks the kernel with NtContinue to go on there.
static u32* doorbell(const Thread& th) {
    const u64 area = g_ec && th.teb ? *gp<u64>(th.teb + kTebChpeV2CpuAreaInfo) : 0;
    return area ? *gp<u32*>(area + 0x20) : nullptr;
}

// The thread is in translated code, or in the translator, where it may hold locks: not a place to stop it.
static bool translating(const Thread& th, const ucontext_t* uc) {
    if (!uc || !doorbell(th) || !ec_native(uc->uc_mcontext.pc)) return false;
    auto ours = [](u64 at) { return at >= g_translator && at < g_translator_end; };
    const bool entering = uc->uc_mcontext.pc - g_ntdll.KiUserEmulationDispatcher < 0x40;
    const u64 area = *gp<u64>(th.teb + kTebChpeV2CpuAreaInfo), sp = uc->uc_mcontext.sp;
    const bool its_stack = sp >= *gp<u64>(area + 0x10) && sp < *gp<u64>(area + 8);  // in what it calls, too, such as a wait for a lock
    return *gp<u8>(area) || entering || its_stack || ours(uc->uc_mcontext.pc) || ours(uc->uc_mcontext.regs[30]);
}

bool ends_in_call(const Thread& th) { return th.ending && !translating(th, th.in_call.load()); }

// This thread is about to run its program again at uc: what others asked for happens first.
static void obey(Thread* th, ucontext_t* uc, bool* ctx_modified = nullptr) {
    {
        std::unique_lock lk(wait_mutex());
        if (g_ec && uc->uc_mcontext.pc == g_ntdll.KiUserEmulationDispatcher) {  // on its way there: still where it was
            Context ctx;
            std::memcpy(&ctx, gp<void>(uc->uc_mcontext.sp), sizeof ctx);
            context_to_uc(ctx, uc);
            if (ctx_modified) *ctx_modified = true;
        }
        if (translating(*th, uc)) {
            const auto now = std::chrono::steady_clock::now();
            if (th->rung == decltype(now){}) th->rung = now;
            if (now - th->rung < std::chrono::milliseconds(500)) {  // who wants it to stop asks again soon
                __atomic_store_n(doorbell(*th), 1, __ATOMIC_SEQ_CST);
                return;
            }
        }
        th->halted = uc;
        wait_cv().notify_all();
        while (th->suspend_count > 0 && !th->ending) wait_cv().wait(lk);
        th->halted = nullptr;
        if (th->set_context) {
            u64 x18 = uc->uc_mcontext.regs[18];
            context_to_uc(*th->set_context, uc);
            uc->uc_mcontext.regs[18] = x18;
            th->set_context.reset();
            if (ctx_modified) *ctx_modified = true;
        }
        if (u32* bell = doorbell(*th); bell && *bell) __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);
        th->rung = {};
        update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
}

// Until the thread is where it cannot run its program any more. wait_mutex() held; false if it did not get there.
static bool stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    // By the clock: others that wake the waiters make each wait shorter.
    for (const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms); std::chrono::steady_clock::now() < end;) {
        // A thread that is suspended from the start has not registered a context yet.
        const ucontext_t* call = th.in_call.load();
        if (th.exited || th.halted || (call && !translating(th, call)) || !th.started) return true;
        // Between two system calls: the signal finds it in its program, or misses and is sent again.
        syscall(SYS_tkill, static_cast<pid_t>(th.tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    return th.exited || th.halted || th.in_call.load();
}

NTSTATUS suspend_thread(Thread& th, u32& previous) {
    std::unique_lock lk(wait_mutex());
    if (th.exited || th.ending) return st::THREAD_IS_TERMINATING;
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count >= 127) return st::SUSPEND_COUNT_EXCEEDED;
    ++th.suspend_count;
    update_control(th);
    // The caller itself stops at the end of this call.
    if (&th != t_self && !stop_thread(th, lk, 1000)) PN_INFO("[thread] %llu does not stop", (unsigned long long)th.tid);
    return st::SUCCESS;
}

// Nobody suspends it any more. wait_mutex() held.
static void let_go(Thread& th) {
    update_control(th);
    if (u32* bell = doorbell(th); bell && !th.halted) {  // it did not get there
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
    const ucontext_t* uc = th.halted ? th.halted : th.in_call.load();
    if (uc) context_from_uc(uc, out);
    else if (!th.started) out = th.first;
    else return false;
    if (th.set_context) merge_context(*th.set_context, out);
    out.X[18] = th.teb;
    return true;
}

// The registers of a thread that runs are what they were at some moment, as on Windows.
NTSTATUS thread_context(Thread& th, Context& out) {
    std::unique_lock lk(wait_mutex());
    if (th.exited) return st::THREAD_IS_TERMINATING;
    bool running = th.suspend_count == 0;
    if (running) ++th.suspend_count, update_control(th);
    bool ok = stop_thread(th, lk, 1000) && current_context(th, out);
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
        ucontext_t* call = th->in_call.load();
        if (waited >= std::chrono::seconds(1) || (waited >= std::chrono::milliseconds(100) && call && !translating(*th, call))) break;
        if (!call) syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    // It is in a system call that nothing ends. It stays there and never returns to its program.
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

static void on_sigsys(int, siginfo_t* si, void* ucv) {
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    if (t_self) t_self->in_call.store(uc);
    u64 pc = uc->uc_mcontext.pc;
    u32 insn = *gp<u32>(pc - 4);
    if (!is_service_call(insn)) dump_and_die("unexpected system call", si, uc);
    Call c{uc, t_self};
    dispatch_syscall((insn >> 5) & 0xFFFF, c);
    if (stopped()) park();
    if (Thread* th = t_self) {
        // Whoever suspends it takes in_call for a sign that it will look here.
        th->in_call.store(nullptr);
        if (th->control.load()) obey(th, uc);
        tell_translator(uc);
        to_emulator(uc);
    }
}

static void on_stop(int, siginfo_t*, void* ucv) {
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    bool in_program = !host_pc(uc->uc_mcontext.pc);
    if (process().exiting.load(std::memory_order_relaxed)) g_stop_seen.fetch_add(1);
    if (!in_program) return;
    leave_piece(uc);
    leave_detour(uc, false);
    if (stopped()) park();
    if (t_self && t_self->control.load()) obey(t_self, uc), to_emulator(uc);
}

// ---- seccomp ------------------------------------------------------------------------------

static void install_seccomp() {
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) fatal("cannot read /proc/self/maps");
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        char perms[8] = {};
        if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) == 3 && perms[2] == 'x') g_host_text.emplace_back(a, b);
    }
    std::fclose(f);

    // Merge adjacent executable mappings and check the range containing pocketnt itself first,
    // since the vast majority of host Linux syscalls originate from our own binary or libc.
    std::sort(g_host_text.begin(), g_host_text.end());
    std::vector<std::pair<u64, u64>> merged;
    for (auto [a, b] : g_host_text) {
        if (!merged.empty() && merged.back().second >= a) merged.back().second = std::max(merged.back().second, b);
        else merged.emplace_back(a, b);
    }
    const u64 self_ip = reinterpret_cast<u64>(&install_seccomp);
    auto self_it = std::find_if(merged.begin(), merged.end(), [&](auto& r) { return self_ip >= r.first && self_ip < r.second; });
    if (self_it != merged.end() && self_it != merged.begin()) std::rotate(merged.begin(), self_it, self_it + 1);

    // Split ranges so each lies within one 4 GiB window; BPF compares 32 bits at a time.
    std::vector<std::pair<u64, u64>> parts;
    for (auto [a, b] : merged) {
        while (a < b) {
            u64 win_end = (a | 0xFFFFFFFFull) + 1;
            u64 e = std::min(b, win_end);
            parts.emplace_back(a, e);
            a = e;
        }
    }
    constexpr u32 kIpLo = offsetof(seccomp_data, instruction_pointer);
    constexpr u32 kIpHi = kIpLo + 4;
    std::vector<sock_filter> prog;
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    for (auto [a, e] : parts) {
        u32 hi = static_cast<u32>(a >> 32);
        u32 lo = static_cast<u32>(a);
        u32 last = static_cast<u32>(e - 1);
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 0, 5));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpLo));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, last, 1, 0));
        prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    }
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    sock_fprog fp{static_cast<unsigned short>(prog.size()), prog.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fatal("PR_SET_NO_NEW_PRIVS failed");
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fp) != 0) fatal("seccomp filter rejected: %s", strerror(errno));
    PN_INFO("[trap] seccomp active: %zu host code ranges pass, every other svc traps", g_host_text.size());
    if (std::getenv("POCKETNT_UNTRAPPED")) g_untrapped = true;  // for tests
}

// Without the handler the question where a thread is would end its process.
void trap_report_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = [](int, siginfo_t*, void* uc) {
        int e = errno;
        log_own_stack(static_cast<ucontext_t*>(uc));
        errno = e;
    };
    sigaction(SIGUSR2, &sa, nullptr);
}

void trap_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_sigsys;
    sigaction(SIGSYS, &sa, nullptr);
    trap_report_init();
    sa.sa_sigaction = on_stop;
    sa.sa_flags |= SA_RESTART;
    sigaction(SIGUSR1, &sa, nullptr);
    sa.sa_flags &= ~SA_RESTART;
    sa.sa_sigaction = on_fault;
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}) sigaction(s, &sa, nullptr);
    install_seccomp();
}

void trap_thread_init(Thread* th) {
    void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) fatal("no memory for a signal stack");
    set_signal_stack(p);
    th->altstack = p;
    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);
}

// ---- threads -----------------------------------------------------------------------------

static std::mutex g_threads_mu;
static std::unordered_map<u64, std::weak_ptr<Thread>> g_threads;

void register_thread(const std::shared_ptr<Thread>& th) {
    std::lock_guard lk(g_threads_mu);
    g_threads[th->tid] = th;
}

void unregister_thread(Thread* th) {
    std::lock_guard lk(g_threads_mu);
    g_threads.erase(th->tid);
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
        for (auto& [tid, w] : g_threads)
            if (auto t = w.lock()) out.push_back(std::move(t));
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

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    if (!th->altstack) trap_thread_init(th);
    // The thread starts in LdrInitializeThunk with a CONTEXT on its stack that NtContinue
    // later resumes at RtlUserThreadStart.
    u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof(Context));
    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        if (th->ending) exit_current_thread(th->ending_status);  // it never began: none of its code runs, which could take locks
        u64 regs[33] = {};
        regs[0] = sp;
        regs[1] = g_ntdll.base;  // LdrInitializeThunk(Context, NtdllBase)
        regs[18] = th->teb;
        regs[31] = sp;
        regs[32] = g_ntdll.LdrInitializeThunk;
        pn_enter(regs);
    }
    // NtTerminateThread jumped back here.
    {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->ending; });  // who suspended it may be looking at its stack
        th->ending = true;
    }
    if (th->win32) win32k::thread_gone(static_cast<u32>(th->tid));
    power_thread_gone(*th);
    unregister_thread(th);
    ke::thread_ended(th->tid);
    HostThread used;
    host_thread(getpid(), th->tid, used);
    free_thread_memory(th);  // before anybody hears of the end: who waited for it may need the room for the next one
    {
        std::lock_guard lk(wait_mutex());
        th->used = used;
        th->ended = std::max(shown_time_100ns(), used.created);  // a short one may begin after the time that is shown
        th->exited = true;
        wake_waiters();
    }
    // Linux shows a process whose main thread has ended as dead, though the rest of it lives on:
    // that thread stays, asleep.
    bool main_thread = gettid() == getpid();
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    stack_t ss{};
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, nullptr);
    munmap(th->altstack, kAltStack);
    for (void* s : th->callout_stacks) munmap(s, kAltStack);
    while (main_thread) pause();
    t_self = nullptr;
    ENTER_HOST();
    pthread_exit(nullptr);
}

void exit_current_thread(u32 status) {
    Thread* th = t_self;
    if (!th) exit_process(status);
    th->exit_status = status;
    siglongjmp(th->exit_jmp, 1);
}

void exit_process(u32 status) {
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
    ke::detach(status);
    console_shutdown();
    child_report_exit(status);
    win32k::last_thread();
    _exit(static_cast<int>(status & 0xFF ? status & 0xFF : (status ? 1 : 0)));
}

namespace {
struct StartInfo {
    std::shared_ptr<Thread> th;
    Context ctx;
    sem_t started;
    bool suspended;
};
}  // namespace

static void* host_thread_main(void* p) {
    auto* si = static_cast<StartInfo*>(p);
    std::shared_ptr<Thread> th = si->th;
    Context ctx = si->ctx;
    bool suspended = si->suspended;
    // Thread ids come from the host thread id, so they are unique across processes.
    th->tid = static_cast<u64>(gettid()) * 8 + 4;
    *gp<u64>(th->teb + 0x48) = th->tid;   // ClientId.UniqueThread
    *gp<u64>(th->teb + 0x7E0) = th->tid;  // RealClientId.UniqueThread
    if (g_wow) for (u32 at : {0x24, 0x6B8}) *gp<u32>(th->teb + kWowTeb + at) = static_cast<u32>(th->tid);  // the same two
    // Before anybody can find it: who stops it sends signal after signal, and Android's own stack for them has room for six.
    t_self = th.get();
    trap_thread_init(th.get());
    register_thread(th);
    sem_post(&si->started);
    if (suspended) {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->exited || th->ending; });
    }
    {
        std::lock_guard lk(wait_mutex());
        if (th->set_context) merge_context(*th->set_context, ctx), th->set_context.reset();
        th->started = true;
        update_control(*th);
    }
    run_initial_thread(th.get(), ctx);
}

NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 reserve, u64 commit, std::shared_ptr<Thread>& out, u32 create_flags) {
    auto th = std::make_shared<Thread>();
    th->start = start;
    th->param = param;
    th->suspend_count = suspended ? 1 : 0;
    th->create_flags = create_flags;
    if (NTSTATUS s = setup_thread_memory(th.get(), reserve, commit); !nt_success(s)) {
        free_thread_memory(th.get());
        return s;
    }
    StartInfo si;
    si.th = th;
    update_control(*th);
    std::memset(&si.ctx, 0, sizeof(Context));
    si.ctx.ContextFlags = CONTEXT_FULL;
    si.ctx.Pc = g_ntdll.RtlUserThreadStart;
    si.ctx.X[0] = start;
    si.ctx.X[1] = param;
    si.ctx.X[18] = th->teb;
    si.ctx.Sp = th->stack_base;
    si.ctx.Fpcr = 0;
    si.suspended = suspended;
    th->first = si.ctx;
    th->started = false;
    sem_init(&si.started, 0, 0);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_t t;
    int rc = pthread_create(&t, &attr, host_thread_main, &si);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free_thread_memory(th.get());
        return st::INSUFFICIENT_RESOURCES;
    }
    sem_wait(&si.started);
    sem_destroy(&si.started);
    out = th;
    return st::SUCCESS;
}

// ---- ARM64 fast syscall stub hotpatching -------------------------------------------------
// Replaces exported Nt*/Zw* `svc #ssn; ret` stubs in ntdll.dll / win32u.dll with:
//   movz x16, #ssn
//   b    <trampoline_page>
// bypassing seccomp + SIGSYS + rt_sigreturn while keeping seccomp as a 100% fallback for
// excluded context-mutating/alertable/callback syscalls and any inline `svc`.

namespace {

constexpr size_t kFastStackSize = 256 * 1024;

struct FastRegSave {
    u64 x[31];         // 0..247 (x[16] = ssn, x[17] = original guest sp)
    u64 pad;           // 248..255
    __uint128_t q[8];  // 256..383 (q8..q15)
};

static_assert(sizeof(FastRegSave) == 384);
static_assert(offsetof(FastRegSave, x) == 0);
static_assert(offsetof(FastRegSave, q) == 256);
static_assert(offsetof(mcontext_t, regs) == 8);
static_assert(offsetof(mcontext_t, sp) == 256);
static_assert(offsetof(mcontext_t, pc) == 264);
static_assert(offsetof(mcontext_t, pstate) == 272);
static_assert(offsetof(mcontext_t, __reserved) == 288);
static_assert(offsetof(fpsimd_context, fpsr) == 8);
static_assert(offsetof(fpsimd_context, fpcr) == 12);
static_assert(offsetof(fpsimd_context, vregs) == 16);

struct FastFrame {
    ucontext_t uc;
    u32 ssn = 0;
    void* stack = nullptr;
    fpsimd_context* fpsimd() { return reinterpret_cast<fpsimd_context*>(uc.uc_mcontext.__reserved); }
};

thread_local FastFrame* t_fast_f0 = nullptr;
thread_local size_t t_fast_depth = 0;

struct FastThreadState {
    std::vector<FastFrame*> frames;
    ~FastThreadState() {
        t_fast_f0 = nullptr;
        t_fast_depth = 0;
        for (FastFrame* f : frames) {
            if (!f) continue;
            if (f->stack) munmap(f->stack, kFastStackSize);
            delete f;
        }
    }
};

struct FastEnterResult {
    void* host_sp;
    FastFrame* frame;
};

struct FastDispatchResult {
    mcontext_t* mc;
    u64 slow;
};

FastThreadState& fast_state() {
    static thread_local FastThreadState state;
    return state;
}

__attribute__((noinline)) FastFrame* fast_alloc_frame(size_t d) {
    auto& st = fast_state();
    if (st.frames.size() <= d) st.frames.resize(d + 1, nullptr);
    FastFrame* f = st.frames[d];
    if (!f) {
        f = new FastFrame{};
        std::memset(&f->uc, 0, sizeof(f->uc));
        auto* fp = f->fpsimd();
        fp->head.magic = FPSIMD_MAGIC;
        fp->head.size = sizeof(fpsimd_context);
        auto* end = reinterpret_cast<_aarch64_ctx*>(reinterpret_cast<u8*>(fp) + sizeof(fpsimd_context));
        end->magic = 0;
        end->size = 0;
        u64 fpcr = 0, fpsr = 0;
        asm volatile("mrs %0, fpcr" : "=r"(fpcr));
        asm volatile("mrs %0, fpsr" : "=r"(fpsr));
        fp->fpcr = static_cast<u32>(fpcr);
        fp->fpsr = static_cast<u32>(fpsr);
        f->stack = mmap(nullptr, kFastStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (f->stack == MAP_FAILED) fatal("no memory for fast syscall stack");
        st.frames[d] = f;
    }
    if (d == 0) t_fast_f0 = f;
    return f;
}

__attribute__((noinline)) FastEnterResult fast_enter_impl(const FastRegSave* save) {
    const size_t d = t_fast_depth++;
    FastFrame* f = (d == 0 && t_fast_f0) ? t_fast_f0 : fast_alloc_frame(d);
    std::memcpy(f->uc.uc_mcontext.regs, save->x, sizeof(save->x));
    f->uc.uc_mcontext.sp = save->x[17];
    f->uc.uc_mcontext.pc = save->x[30];
    f->uc.uc_mcontext.pstate = 0;
    std::memcpy(&f->fpsimd()->vregs[8], save->q, sizeof(save->q));
    f->ssn = static_cast<u32>(save->x[16] & 0xFFFFu);
    return {static_cast<u8*>(f->stack) + kFastStackSize, f};
}

void snapshot_fp_flags(FastFrame* f) {
    u64 fpcr = 0, fpsr = 0, nzcv = 0;
    asm volatile("mrs %0, fpcr" : "=r"(fpcr));
    asm volatile("mrs %0, fpsr" : "=r"(fpsr));
    asm volatile("mrs %0, nzcv" : "=r"(nzcv));
    f->fpsimd()->fpcr = static_cast<u32>(fpcr);
    f->fpsimd()->fpsr = static_cast<u32>(fpsr);
    f->uc.uc_mcontext.pstate = nzcv;
}

bool ends_with_ci(const std::u16string& path, std::u16string_view suffix) {
    if (path.size() < suffix.size()) return false;
    const size_t off = path.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        char16_t c = path[off + i];
        if (c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - u'a' + u'A');
        if (c != suffix[i]) return false;
    }
    return true;
}

bool fast_syscall_excluded(std::string_view suffix) {
    if (suffix.empty()) return false;
    switch (suffix[0]) {
        case 'A':
            return suffix == "AlertThread";
        case 'C':
            return suffix == "Continue" || suffix == "ContinueEx" || suffix == "CallbackReturn";
        case 'G':
            return suffix == "GetContextThread";
        case 'R':
            return suffix == "RaiseException" || suffix == "RaiseHardError";
        case 'S':
            return suffix == "SetContextThread" || suffix == "SuspendThread";
        case 'T':
            return suffix == "TerminateThread" || suffix == "TerminateProcess" ||
                   suffix == "TerminateJobObject" || suffix == "TestAlert";
        case 'U':
            return suffix == "UserMsgWaitForMultipleObjectsEx" || suffix == "UserWaitMessage" ||
                   suffix == "UserGetMessage" || suffix == "UserPeekMessage" ||
                   suffix == "UserDispatchMessage" || suffix == "UserMessageCall" ||
                   suffix == "UserCreateWindowEx" || suffix == "UserDestroyWindow" ||
                   suffix == "UserEnumDisplayMonitors" || suffix == "UserLoadUserApiHook" ||
                   suffix == "UserDoUninitMessagePumpHook";
        default:
            return false;
    }
}

void* alloc_trampoline_near(u64 base, u32 image_size, u64 min_va, u64 max_va) {
    constexpr i64 kMaxBranchRange = (1ll << 27) - static_cast<i64>(kPage);
    auto in_range = [&](u64 tramp) {
        const i64 d1 = static_cast<i64>(tramp) - static_cast<i64>(min_va + 4);
        const i64 d2 = static_cast<i64>(tramp) - static_cast<i64>(max_va + 4);
        return d1 >= -kMaxBranchRange && d1 <= kMaxBranchRange &&
               d2 >= -kMaxBranchRange && d2 <= kMaxBranchRange;
    };
    auto try_cand = [&](u64 cand) -> void* {
        if (!in_range(cand)) return nullptr;
        MemInfo mi{};
        if (AddressSpace::get().query(cand, mi) && mi.State != MEM_FREE) return nullptr;
        void* p = map_at(cand, kPage, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        if (p == MAP_FAILED) return nullptr;
        u32* code = static_cast<u32*>(p);
        code[0] = 0x58000051u;  // ldr x17, [pc, #8]
        code[1] = 0xD61F0220u;  // br  x17
        const u64 target = reinterpret_cast<u64>(&anynt_arm64_fast_syscall);
        std::memcpy(&code[2], &target, sizeof(target));
        __builtin___clear_cache(static_cast<char*>(p), static_cast<char*>(p) + 16);
        if (mprotect(p, kPage, PROT_READ | PROT_EXEC) != 0) {
            munmap(p, kPage);
            return nullptr;
        }
        return p;
    };
    const u64 up_start = align_up(base + image_size, kAllocationGranularity);
    for (u64 k = 0; k < 1920; ++k) {
        if (void* p = try_cand(up_start + k * kAllocationGranularity)) return p;
    }
    const u64 dn_start = align_down(base, kAllocationGranularity);
    for (u64 k = 1; k <= 1920; ++k) {
        const u64 off = k * kAllocationGranularity;
        if (dn_start <= off + 0x100000) break;
        if (void* p = try_cand(dn_start - off)) return p;
    }
    return nullptr;
}

}  // namespace

static bool in_fast_syscall() { return t_fast_depth > 0; }

extern "C" __attribute__((used, noinline)) FastEnterResult anynt_arm64_fast_enter(const FastRegSave* save) {
    ENTER_HOST();
    return fast_enter_impl(save);
}

extern "C" __attribute__((used, noinline)) FastDispatchResult anynt_arm64_fast_dispatch(FastFrame* f) {
    Thread* th = t_self;
    ucontext_t* uc = &f->uc;
    ucontext_t* prev_in_call = th ? th->in_call.load(std::memory_order_relaxed) : nullptr;
    if (th) th->in_call.store(uc, std::memory_order_release);
    Call c{uc, th};
    dispatch_syscall(f->ssn, c);
    if (stopped()) park();
    bool slow = c.replaced;
    if (th) {
        th->in_call.store(prev_in_call, std::memory_order_seq_cst);
        if (th->control.load(std::memory_order_seq_cst)) {
            snapshot_fp_flags(f);
            bool modified = false;
            obey(th, uc, &modified);
            if (modified) slow = true;
        }
        if (!th->wrote_code.empty()) {
            if (!slow) snapshot_fp_flags(f);
            tell_translator(uc);
            slow = true;
        }
        if (g_ec) {
            to_emulator(uc);
            slow = true;
        }
    }
    --t_fast_depth;
    return {&uc->uc_mcontext, slow ? 1ull : 0ull};
}

void patch_syscall_stubs(u64 base, const ImageInfo& img, const std::u16string& nt_path) {
    if (g_ec || img.machine != IMAGE_FILE_MACHINE_ARM64 || !base || !img.size_of_image) return;
    const bool is_ntdll = ends_with_ci(nt_path, u"\\NTDLL.DLL");
    const bool is_win32u = !is_ntdll && ends_with_ci(nt_path, u"\\WIN32U.DLL");
    if (!is_ntdll && !is_win32u) return;

    static std::mutex g_patch_mu;
    std::lock_guard lk(g_patch_mu);

    const char* dll_name = is_ntdll ? "ntdll.dll" : "win32u.dll";
    // Bind SSNs before overwriting `svc #imm16` instructions!
    bind_syscalls(base, dll_name);

    std::vector<std::pair<u64, u64>> exec_ranges;
    exec_ranges.reserve(4);
    for (const auto& sc : img.sections) {
        if (sc.chars & 0x20000000u) {
            const u64 lo = base + sc.va;
            const u64 hi = std::min(base + img.size_of_image, base + sc.va + std::max(sc.vsize, sc.raw_size));
            if (lo < hi) exec_ranges.emplace_back(lo, hi);
        }
    }
    auto in_exec = [&](u64 va, u64 len) {
        for (const auto& [lo, hi] : exec_ranges)
            if (va >= lo && va + len <= hi) return true;
        return false;
    };

    struct RawStub {
        u64 va;
        u32 ssn;
        bool excluded;
    };
    std::vector<RawStub> raw;
    raw.reserve(is_ntdll ? 1024 : 1600);
    pe_exports(base, [&](const char* name, u64 va) {
        if (!name || !((name[0] == 'N' && name[1] == 't') || (name[0] == 'Z' && name[1] == 'w'))) return;
        if ((va & 3) != 0 || !in_exec(va, 8)) return;
        const u32 w0 = *gp<u32>(va);
        const u32 w1 = *gp<u32>(va + 4);
        u64 patch_va = 0;
        u32 ssn = 0;
        if (is_service_call(w0) && w1 == 0xD65F03C0u) {
            patch_va = va;
            ssn = (w0 >> 5) & 0xFFFFu;
        } else if ((w0 & 0xFFFFFF3Fu) == 0xD503241Fu && in_exec(va, 12) &&
                   is_service_call(w1) && *gp<u32>(va + 8) == 0xD65F03C0u) {
            patch_va = va + 4;
            ssn = (w1 >> 5) & 0xFFFFu;
        } else {
            return;
        }
        raw.push_back({patch_va, ssn, fast_syscall_excluded(name + 2)});
    });
    if (raw.empty()) return;

    std::sort(raw.begin(), raw.end(), [](const RawStub& a, const RawStub& b) { return a.va < b.va; });
    std::vector<std::pair<u64, u32>> to_patch;
    to_patch.reserve(raw.size());
    size_t unique_stubs = 0, excluded_count = 0;
    for (size_t i = 0; i < raw.size();) {
        const u64 va = raw[i].va;
        const u32 ssn = raw[i].ssn;
        bool excl = raw[i].excluded;
        size_t j = i + 1;
        while (j < raw.size() && raw[j].va == va) {
            excl |= raw[j].excluded;
            ++j;
        }
        ++unique_stubs;
        if (excl) ++excluded_count;
        else to_patch.emplace_back(va, ssn);
        i = j;
    }
    if (to_patch.empty()) return;

    const u64 min_va = to_patch.front().first;
    const u64 max_va = to_patch.back().first;
    void* tramp_ptr = alloc_trampoline_near(base, img.size_of_image, min_va, max_va);
    if (!tramp_ptr) {
        PN_INFO("[fast-syscall] %s: no trampoline page within +-128 MiB of %llx, keeping seccomp",
                dll_name, static_cast<unsigned long long>(base));
        return;
    }
    const u64 tramp = reinterpret_cast<u64>(tramp_ptr);

    // Coalesce touched 4 KiB pages into contiguous spans (1 span for ntdll.dll and win32u.dll).
    struct PageSpan {
        u64 addr;
        u64 size;
        u32 old_prot;
    };
    std::vector<PageSpan> spans;
    spans.reserve(4);
    for (const auto& [va, _] : to_patch) {
        const u64 lo = align_down(va, kPage);
        const u64 hi = align_up(va + 8, kPage);
        if (!spans.empty() && lo <= spans.back().addr + spans.back().size) {
            spans.back().size = std::max(spans.back().addr + spans.back().size, hi) - spans.back().addr;
        } else {
            spans.push_back({lo, hi - lo, 0});
        }
    }

    auto& as = AddressSpace::get();
    for (size_t i = 0; i < spans.size(); ++i) {
        u64 b = spans[i].addr, sz = spans[i].size;
        u32 old = 0;
        if (!nt_success(as.protect(b, sz, PAGE_READWRITE, old))) {
            for (size_t k = 0; k < i; ++k) {
                u64 rb = spans[k].addr, rsz = spans[k].size;
                u32 dummy = 0;
                as.protect(rb, rsz, spans[k].old_prot, dummy);
            }
            munmap(tramp_ptr, kPage);
            PN_INFO("[fast-syscall] %s: failed to make span %llx writable, keeping seccomp",
                    dll_name, static_cast<unsigned long long>(spans[i].addr));
            return;
        }
        spans[i].old_prot = old;
    }

    register_trampoline(tramp);

    size_t patched = 0;
    for (const auto& [va, ssn] : to_patch) {
        const i64 delta = static_cast<i64>(tramp) - static_cast<i64>(va + 4);
        if ((delta & 3) != 0 || delta < -(1ll << 27) || delta >= (1ll << 27)) continue;
        u32* p = gp<u32>(va);
        p[0] = 0xD2800010u | ((ssn & 0xFFFFu) << 5);                        // movz x16, #ssn
        p[1] = 0x14000000u | (static_cast<u32>(delta >> 2) & 0x03FFFFFFu);  // b trampoline
        ++patched;
    }

    for (const auto& sp : spans) {
        __builtin___clear_cache(gp<char>(sp.addr), gp<char>(sp.addr + sp.size));
        u64 rb = sp.addr, rsz = sp.size;
        u32 dummy = 0;
        as.protect(rb, rsz, sp.old_prot, dummy);
    }

    PN_INFO("[fast-syscall] %s: patched %zu/%zu stubs (excluded %zu) via trampoline %llx",
            dll_name, patched, unique_stubs, excluded_count, static_cast<unsigned long long>(tramp));
}

}  // namespace pn

asm(
    ".text\n"
    ".global anynt_arm64_fast_syscall\n"
    ".type anynt_arm64_fast_syscall, %function\n"
    ".p2align 4\n"
    "anynt_arm64_fast_syscall:\n"
    "    mov     x17, sp\n"
    "    sub     sp, sp, #384\n"
    "    stp     x0,  x1,  [sp, #0]\n"
    "    stp     x2,  x3,  [sp, #16]\n"
    "    stp     x4,  x5,  [sp, #32]\n"
    "    stp     x6,  x7,  [sp, #48]\n"
    "    stp     x8,  x9,  [sp, #64]\n"
    "    stp     x10, x11, [sp, #80]\n"
    "    stp     x12, x13, [sp, #96]\n"
    "    stp     x14, x15, [sp, #112]\n"
    "    stp     x16, x17, [sp, #128]\n"
    "    stp     x18, x19, [sp, #144]\n"
    "    stp     x20, x21, [sp, #160]\n"
    "    stp     x22, x23, [sp, #176]\n"
    "    stp     x24, x25, [sp, #192]\n"
    "    stp     x26, x27, [sp, #208]\n"
    "    stp     x28, x29, [sp, #224]\n"
    "    str     x30,      [sp, #240]\n"
    "    stp     q8,  q9,  [sp, #256]\n"
    "    stp     q10, q11, [sp, #288]\n"
    "    stp     q12, q13, [sp, #320]\n"
    "    stp     q14, q15, [sp, #352]\n"
    "    mov     x0, sp\n"
    "    bl      anynt_arm64_fast_enter\n"
    "    mov     sp, x0\n"
    "    mov     x0, x1\n"
    "    bl      anynt_arm64_fast_dispatch\n"
    "    mov     x16, x0\n"
    "    cbnz    x1, .Lanynt_fast_slow\n"
    "    ldr     x17, [x16, #256]\n"
    "    mov     sp,  x17\n"
    "    add     x17, x16, #432\n"
    "    ldp     q8,  q9,  [x17, #0]\n"
    "    ldp     q10, q11, [x17, #32]\n"
    "    ldp     q12, q13, [x17, #64]\n"
    "    ldp     q14, q15, [x17, #96]\n"
    "    ldr     x0,       [x16, #8]\n"
    "    ldp     x18, x19, [x16, #152]\n"
    "    ldp     x20, x21, [x16, #168]\n"
    "    ldp     x22, x23, [x16, #184]\n"
    "    ldp     x24, x25, [x16, #200]\n"
    "    ldp     x26, x27, [x16, #216]\n"
    "    ldp     x28, x29, [x16, #232]\n"
    "    ldr     x30,      [x16, #248]\n"
    "    ret\n"
    ".Lanynt_fast_slow:\n"
    "    add     x17, x16, #288\n"
    "    ldp     w0,  w1,  [x17, #8]\n"
    "    msr     fpsr, x0\n"
    "    msr     fpcr, x1\n"
    "    add     x17, x17, #16\n"
    "    ldp     q0,  q1,  [x17, #0]\n"
    "    ldp     q2,  q3,  [x17, #32]\n"
    "    ldp     q4,  q5,  [x17, #64]\n"
    "    ldp     q6,  q7,  [x17, #96]\n"
    "    ldp     q8,  q9,  [x17, #128]\n"
    "    ldp     q10, q11, [x17, #160]\n"
    "    ldp     q12, q13, [x17, #192]\n"
    "    ldp     q14, q15, [x17, #224]\n"
    "    ldp     q16, q17, [x17, #256]\n"
    "    ldp     q18, q19, [x17, #288]\n"
    "    ldp     q20, q21, [x17, #320]\n"
    "    ldp     q22, q23, [x17, #352]\n"
    "    ldp     q24, q25, [x17, #384]\n"
    "    ldp     q26, q27, [x17, #416]\n"
    "    ldp     q28, q29, [x17, #448]\n"
    "    ldp     q30, q31, [x17, #480]\n"
    "    ldr     x17, [x16, #272]\n"
    "    and     x17, x17, #0xF0000000\n"
    "    msr     nzcv, x17\n"
    "    ldr     x17, [x16, #256]\n"
    "    mov     sp,  x17\n"
    "    ldp     x0,  x1,  [x16, #8]\n"
    "    ldp     x2,  x3,  [x16, #24]\n"
    "    ldp     x4,  x5,  [x16, #40]\n"
    "    ldp     x6,  x7,  [x16, #56]\n"
    "    ldp     x8,  x9,  [x16, #72]\n"
    "    ldp     x10, x11, [x16, #88]\n"
    "    ldp     x12, x13, [x16, #104]\n"
    "    ldp     x14, x15, [x16, #120]\n"
    "    ldp     x18, x19, [x16, #152]\n"
    "    ldp     x20, x21, [x16, #168]\n"
    "    ldp     x22, x23, [x16, #184]\n"
    "    ldp     x24, x25, [x16, #200]\n"
    "    ldp     x26, x27, [x16, #216]\n"
    "    ldp     x28, x29, [x16, #232]\n"
    "    ldr     x30,      [x16, #248]\n"
    "    ldr     x17,      [x16, #264]\n"
    "    br      x17\n"
    ".size anynt_arm64_fast_syscall, .-anynt_arm64_fast_syscall\n"
    ".previous\n"
);
