// Native x86_64 Linux execution & trap engine for AnyNT using PR_SET_SYSCALL_USER_DISPATCH (SUD).
//
// Windows x64 binaries execute natively on x86_64 Linux CPUs at full hardware speed with zero
// binary translation:
// - Windows TEB lives in the `%gs` segment base (`arch_prctl(ARCH_SET_GS, th->teb)`), while
//   Linux glibc TLS uses `%fs`, keeping host and guest thread state completely isolated.
// - Windows `syscall` instructions (`0F 05`) are intercepted per-thread via Linux's
//   `PR_SET_SYSCALL_USER_DISPATCH` with a thread-local 1-byte selector (`ALLOW=0` in host code,
//   `BLOCK=1` in Windows guest code).
// - All signal handlers are installed via raw `SYS_rt_sigaction` with a custom `SA_RESTORER`
//   (`anynt_rt_sigreturn` in `enter_x64.S`) located inside the SUD always-allowed code window,
//   allowing atomic return to guest code with `t_sud_selector == BLOCK` without re-trapping.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <asm/prctl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "boot.hpp"
#include "console.hpp"
#include "debug.hpp"
#include "image.hpp"
#include "ke.hpp"
#include "log.hpp"
#include "nt/power.hpp"
#include "spawn.hpp"
#include "syscall.hpp"
#include "thread.hpp"
#include "vm.hpp"
#include "win32k/session.hpp"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif
#ifndef PR_SYS_DISPATCH_ON
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYSCALL_DISPATCH_FILTER_ALLOW
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#endif
#ifndef SYSCALL_DISPATCH_FILTER_BLOCK
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif
#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

namespace pn {

struct EnterX64 {
    u64 rax, rbx, rcx, rdx;
    u64 rsi, rdi, rbp, rsp;
    u64 r8, r9, r10, r11;
    u64 r12, r13, r14, r15;
    u64 rip;
    u8* selector_ptr;
    u32 mxcsr;
    u32 pad;
};
static_assert(offsetof(EnterX64, rax) == 0x00);
static_assert(offsetof(EnterX64, rsp) == 0x38);
static_assert(offsetof(EnterX64, r8) == 0x40);
static_assert(offsetof(EnterX64, rip) == 0x80);
static_assert(offsetof(EnterX64, selector_ptr) == 0x88);
static_assert(offsetof(EnterX64, mxcsr) == 0x90);

}  // namespace pn

extern "C" {
extern char anynt_sud_allow_start;
extern char anynt_sud_allow_end;
extern char __executable_start;
void anynt_rt_sigreturn(void);
[[noreturn]] void anynt_enter_x64(const pn::EnterX64* regs);
}

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;

// Initial-exec TLS compiles every read/write of t_sud_selector to a single `%fs:offset`
// memory instruction, guaranteeing zero calls/syscalls inside signal entry/exit wrappers.
static __thread u8 t_sud_selector __attribute__((tls_model("initial-exec"))) = SYSCALL_DISPATCH_FILTER_ALLOW;

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

static std::vector<std::pair<u64, u64>> g_host_text;

static bool host_pc(u64 pc) {
    if (pc >= reinterpret_cast<u64>(&anynt_sud_allow_start) &&
        pc < reinterpret_cast<u64>(&anynt_sud_allow_end))
        return true;
    for (const auto& [a, b] : g_host_text)
        if (pc >= a && pc < b) return true;
    return false;
}

static bool in_guest_code(u64 rip, u8 prev_sel) {
    return prev_sel == SYSCALL_DISPATCH_FILTER_BLOCK && !host_pc(rip);
}

// Verified Windows 11 x64 (Build 28000 / 26H1) ntdll dispatcher frame layouts.
namespace x64abi {
constexpr u16 kSegCs = 0x0033;
constexpr u16 kSegDs = 0x002B;
constexpr u16 kSegEs = 0x002B;
constexpr u16 kSegFs = 0x0053;
constexpr u16 kSegGs = 0x002B;
constexpr u16 kSegSs = 0x002B;
constexpr u32 kDefaultEFlags = 0x00000202u;
constexpr u32 kUserEFlagsMask = 0x00240DD5u;  // CF, PF, AF, ZF, SF, TF, DF, OF, AC, ID
constexpr u32 kDefaultMxCsr = 0x1F80u;
constexpr u16 kDefaultFpCw = 0x027Fu;

// KiUserExceptionDispatcher: RSP%16==0, CONTEXT @ +0x000 (0x4D0), EXCEPTION_RECORD @ +0x4F0 (0x98).
constexpr u64 kExcRecordOffset = 0x4F0;
constexpr u64 kExcFrameSize = 0x600;

// KiUserApcDispatcher: RSP%16==0, CONTEXT @ +0x000 (P1..P4Home = args/routine),
// KCONTINUE_ARGUMENT {Type=1, Flags=1, 0, 0} @ +0x4F0 -> ZwContinueEx(RSP, RSP + 0x4F0).
constexpr u64 kApcContinueArgOffset = 0x4F0;
constexpr u64 kApcFrameSize = 0x540;

// KiUserCallbackDispatcher: RSP%16==0, [RSP+0x20]=InputBuffer, [RSP+0x28]=InputLength, [RSP+0x2C]=ApiNumber.
constexpr u64 kCbInputBufferOffset = 0x20;
constexpr u64 kCbInputLengthOffset = 0x28;
constexpr u64 kCbApiNumberOffset = 0x2C;
constexpr u64 kCbPayloadOffset = 0x40;
}  // namespace x64abi

// ---- VM notification hooks (no-ops on native x86_64: no JIT translation cache) --------------

void vm_notify_protect(u64, u64, int) {}
void vm_notify_unmap(u64, u64) {}
void vm_notify_invalidate(u64, u64) {}
void about_to_write(u64, u64) {}

// ---- Call accessors (Windows x64 syscall ABI via Linux ucontext_t) --------------------------

u64 Call::sp() const {
    return static_cast<u64>(uc->uc_mcontext.gregs[REG_RSP]);
}

u64 Call::arg(int i) const {
    switch (i) {
        case 0: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R10]);  // mov r10, rcx in ntdll stub
        case 1: return static_cast<u64>(uc->uc_mcontext.gregs[REG_RDX]);
        case 2: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R8]);
        case 3: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R9]);
        default: {
            const u64 slot = sp() + 0x28 + static_cast<u64>(i - 4) * 8;
            return *gp<u64>(slot);
        }
    }
}

u64 Call::arg_safe(int i) const {
    if (i < 4) return arg(i);
    const u64 slot = sp() + 0x28 + static_cast<u64>(i - 4) * 8;
    return AddressSpace::get().readable(slot, 8) ? *gp<u64>(slot) : 0;
}

void Call::set_return(u64 val) {
    uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(val);
}

u64 Call::frame_pointer() const {
    return static_cast<u64>(uc->uc_mcontext.gregs[REG_RBP]);
}

u64 Call::return_address() const {
    const u64 s = sp();
    return AddressSpace::get().readable(s, 8) ? *gp<u64>(s) : 0;
}

// ---- register / CONTEXT conversion ----------------------------------------------------------

static void init_default_context(Context& c) {
    std::memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    c.MxCsr = x64abi::kDefaultMxCsr;
    c.FltMxCsr = x64abi::kDefaultMxCsr;
    c.ControlWord = x64abi::kDefaultFpCw;
    c.MxCsr_Mask = 0xFFFF;
    c.EFlags = x64abi::kDefaultEFlags;
    c.SegCs = x64abi::kSegCs;
    c.SegDs = x64abi::kSegDs;
    c.SegEs = x64abi::kSegEs;
    c.SegFs = x64abi::kSegFs;
    c.SegGs = x64abi::kSegGs;
    c.SegSs = x64abi::kSegSs;
}

void context_from_uc(const TrapContext* ucc, Context& c) {
    init_default_context(c);
    if (!ucc) return;
    const auto* g = ucc->uc_mcontext.gregs;
    c.Rax = static_cast<u64>(g[REG_RAX]);
    c.Rcx = static_cast<u64>(g[REG_RCX]);
    c.Rdx = static_cast<u64>(g[REG_RDX]);
    c.Rbx = static_cast<u64>(g[REG_RBX]);
    c.Rsp = static_cast<u64>(g[REG_RSP]);
    c.Rbp = static_cast<u64>(g[REG_RBP]);
    c.Rsi = static_cast<u64>(g[REG_RSI]);
    c.Rdi = static_cast<u64>(g[REG_RDI]);
    c.R8  = static_cast<u64>(g[REG_R8]);
    c.R9  = static_cast<u64>(g[REG_R9]);
    c.R10 = static_cast<u64>(g[REG_R10]);
    c.R11 = static_cast<u64>(g[REG_R11]);
    c.R12 = static_cast<u64>(g[REG_R12]);
    c.R13 = static_cast<u64>(g[REG_R13]);
    c.R14 = static_cast<u64>(g[REG_R14]);
    c.R15 = static_cast<u64>(g[REG_R15]);
    c.Rip = static_cast<u64>(g[REG_RIP]);
    c.EFlags = static_cast<u32>((static_cast<u64>(g[REG_EFL]) & x64abi::kUserEFlagsMask) | x64abi::kDefaultEFlags);

    if (const auto* f = ucc->uc_mcontext.fpregs) {
        static_assert(sizeof(f->_st) == sizeof(c.FloatRegisters));
        static_assert(sizeof(f->_xmm) == sizeof(c.Xmm));
        c.ControlWord = f->cwd;
        c.StatusWord = f->swd;
        c.TagWord = static_cast<u8>(f->ftw);
        c.ErrorOpcode = f->fop;
        c.MxCsr = f->mxcsr ? f->mxcsr : x64abi::kDefaultMxCsr;
        c.FltMxCsr = c.MxCsr;
        c.MxCsr_Mask = f->mxcr_mask ? f->mxcr_mask : 0xFFFFu;
        std::memcpy(c.FloatRegisters, f->_st, sizeof(c.FloatRegisters));
        std::memcpy(c.Xmm, f->_xmm, sizeof(c.Xmm));
    }

    // Keep valid Windows ring-3 64-bit selectors (matches Linux x86_64 __USER_CS=0x33, __USER_DS=0x2B).
    c.SegCs = x64abi::kSegCs;
    c.SegDs = x64abi::kSegDs;
    c.SegEs = x64abi::kSegEs;
    c.SegFs = x64abi::kSegFs;
    c.SegGs = x64abi::kSegGs;
    c.SegSs = x64abi::kSegSs;
}

void context_to_uc(const Context& c, TrapContext* uc) {
    if (!uc) return;
    auto* g = uc->uc_mcontext.gregs;
    const u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        g[REG_RAX] = static_cast<greg_t>(c.Rax);
        g[REG_RCX] = static_cast<greg_t>(c.Rcx);
        g[REG_RDX] = static_cast<greg_t>(c.Rdx);
        g[REG_RBX] = static_cast<greg_t>(c.Rbx);
        g[REG_RBP] = static_cast<greg_t>(c.Rbp);
        g[REG_RSI] = static_cast<greg_t>(c.Rsi);
        g[REG_RDI] = static_cast<greg_t>(c.Rdi);
        g[REG_R8]  = static_cast<greg_t>(c.R8);
        g[REG_R9]  = static_cast<greg_t>(c.R9);
        g[REG_R10] = static_cast<greg_t>(c.R10);
        g[REG_R11] = static_cast<greg_t>(c.R11);
        g[REG_R12] = static_cast<greg_t>(c.R12);
        g[REG_R13] = static_cast<greg_t>(c.R13);
        g[REG_R14] = static_cast<greg_t>(c.R14);
        g[REG_R15] = static_cast<greg_t>(c.R15);
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        g[REG_RSP] = static_cast<greg_t>(c.Rsp);
        g[REG_RIP] = static_cast<greg_t>(c.Rip);
        const u64 cur_efl = static_cast<u64>(g[REG_EFL]);
        g[REG_EFL] = static_cast<greg_t>(
            (cur_efl & ~u64{x64abi::kUserEFlagsMask}) |
            (c.EFlags & x64abi::kUserEFlagsMask) |
            x64abi::kDefaultEFlags);
    }
    if ((fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
        if (auto* f = uc->uc_mcontext.fpregs) {
            std::memcpy(f->_xmm, c.Xmm, sizeof(c.Xmm));
            std::memcpy(f->_st, c.FloatRegisters, sizeof(c.FloatRegisters));
            const u32 mask = f->mxcr_mask ? f->mxcr_mask : 0xFFFFu;
            const u32 mx = c.MxCsr ? c.MxCsr : (c.FltMxCsr ? c.FltMxCsr : x64abi::kDefaultMxCsr);
            f->mxcsr = mx & mask;  // reserved MXCSR bits must stay 0 or rt_sigreturn xrstor faults
            f->cwd = c.ControlWord ? c.ControlWord : x64abi::kDefaultFpCw;
            f->swd = c.StatusWord;
            f->ftw = c.TagWord;
        }
    }
    // Never touch REG_CSGSFS: Linux keeps valid user CS=0x33/SS=0x2B and preserves %gs base (TEB).
}

static void merge_context(const Context& from, Context& to) {
    const u32 fl = from.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        to.Rax = from.Rax; to.Rcx = from.Rcx; to.Rdx = from.Rdx; to.Rbx = from.Rbx;
        to.Rbp = from.Rbp; to.Rsi = from.Rsi; to.Rdi = from.Rdi;
        to.R8  = from.R8;  to.R9  = from.R9;  to.R10 = from.R10; to.R11 = from.R11;
        to.R12 = from.R12; to.R13 = from.R13; to.R14 = from.R14; to.R15 = from.R15;
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        to.Rsp = from.Rsp;
        to.Rip = from.Rip;
        to.EFlags = (from.EFlags & x64abi::kUserEFlagsMask) | x64abi::kDefaultEFlags;
    }
    if ((fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
        std::memcpy(to.Xmm, from.Xmm, sizeof(to.Xmm));
        std::memcpy(to.FloatRegisters, from.FloatRegisters, sizeof(to.FloatRegisters));
        to.MxCsr = from.MxCsr;
        to.FltMxCsr = from.FltMxCsr;
        to.ControlWord = from.ControlWord;
        to.StatusWord = from.StatusWord;
        to.TagWord = from.TagWord;
    }
    if ((fl & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS) {
        to.Dr0 = from.Dr0; to.Dr1 = from.Dr1; to.Dr2 = from.Dr2;
        to.Dr3 = from.Dr3; to.Dr6 = from.Dr6; to.Dr7 = from.Dr7;
    }
}

// ---- diagnostics ----------------------------------------------------------------------------

void dump_state(TrapContext* uc, u64 addr) {
    MemInfo mi;
    if (addr && AddressSpace::get().query(addr, mi)) {
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize,
             mi.State, mi.Protect, mi.Type);
    }
    if (!uc) return;
    const auto* g = uc->uc_mcontext.gregs;
    const u64 rip = static_cast<u64>(g[REG_RIP]);
    const u64 rsp = static_cast<u64>(g[REG_RSP]);
    const u64 rbp = static_cast<u64>(g[REG_RBP]);
    logf("  rip=%016llx (%s) rsp=%016llx rflags=%08llx teb=%016llx",
         (unsigned long long)rip, debug_format_address(rip).c_str(),
         (unsigned long long)rsp, static_cast<unsigned long long>(g[REG_EFL]),
         (unsigned long long)(t_self ? t_self->teb : 0));
    logf("  rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx",
         (unsigned long long)g[REG_RAX], (unsigned long long)g[REG_RBX],
         (unsigned long long)g[REG_RCX], (unsigned long long)g[REG_RDX]);
    logf("  rsi=%016llx rdi=%016llx rbp=%016llx r8 =%016llx",
         (unsigned long long)g[REG_RSI], (unsigned long long)g[REG_RDI],
         (unsigned long long)rbp, (unsigned long long)g[REG_R8]);
    logf("  r9 =%016llx r10=%016llx r11=%016llx r12=%016llx",
         (unsigned long long)g[REG_R9],  (unsigned long long)g[REG_R10],
         (unsigned long long)g[REG_R11], (unsigned long long)g[REG_R12]);
    logf("  r13=%016llx r14=%016llx r15=%016llx",
         (unsigned long long)g[REG_R13], (unsigned long long)g[REG_R14],
         (unsigned long long)g[REG_R15]);

    u64 fp = rbp;
    std::string bt;
    for (int k = 0; k < 24 && fp && !(fp & 7) && AddressSpace::get().readable(fp, 16); ++k) {
        u64 ret = *gp<u64>(fp + 8);
        bt += " " + debug_format_address(ret);
        u64 next = *gp<u64>(fp);
        if (next <= fp) break;
        fp = next;
    }
    if (!bt.empty()) logf("  rbp chain:%s", bt.c_str());

    if (AddressSpace::get().readable(rsp, 0x40)) {
        const u64* stk = gp<u64>(rsp);
        logf("  [rsp+00] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[0], (unsigned long long)stk[1],
             (unsigned long long)stk[2], (unsigned long long)stk[3]);
        logf("  [rsp+20] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[4], (unsigned long long)stk[5],
             (unsigned long long)stk[6], (unsigned long long)stk[7]);
    }
}

static void log_own_stack(ucontext_t* uc) {
    char out[26 * 18];
    int n = 0;
    const u64 base = reinterpret_cast<u64>(&__executable_start);
    auto add = [&](u64 a) {
        n += std::snprintf(out + n, sizeof out - n, " %llx",
                           static_cast<unsigned long long>(a >= base ? a - base : a));
    };
    const auto* g = uc->uc_mcontext.gregs;
    add(static_cast<u64>(g[REG_RIP]));
    u64 fp = static_cast<u64>(g[REG_RBP]);
    for (int i = 0; i < 24 && fp && !(fp & 7); ++i) {
        u64 frame[2];
        iovec to{frame, sizeof frame}, from{reinterpret_cast<void*>(fp), sizeof frame};
        if (process_vm_readv(getpid(), &to, 1, &from, 1, 0) != static_cast<ssize_t>(sizeof frame)) break;
        add(frame[1]);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
    logf("[session] thread %d host rip=%llx off:%s", static_cast<int>(gettid()),
         static_cast<unsigned long long>(g[REG_RIP]), out);
}

// ---- exceptions & APCs ----------------------------------------------------------------------

void raise_exception(TrapContext* uc, const ExceptionRecord& rec) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = align_down(ctx.Rsp - x64abi::kExcFrameSize, 16);
    if (!AddressSpace::get().writable(sp, x64abi::kExcFrameSize)) {
        logf("[exception] %08x at %s: no room on the stack (rsp=%llx), terminating",
             rec.ExceptionCode, debug_format_address(rec.ExceptionAddress).c_str(),
             (unsigned long long)ctx.Rsp);
        dump_state(uc, rec.ExceptionAddress);
        exit_process(rec.ExceptionCode);
    }
    std::memset(gp<void>(sp), 0, x64abi::kExcFrameSize);
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    std::memcpy(gp<void>(sp + x64abi::kExcRecordOffset), &rec, sizeof(rec));
    uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp);
    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_ntdll.KiUserExceptionDispatcher);
    // Clear Direction Flag (DF) and Trap Flag (TF) when entering KiUserExceptionDispatcher.
    uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x500ull);
}

bool deliver_apc(TrapContext* uc, u32 status_for_rax) {
    Thread* th = t_self;
    if (!th || !g_ntdll.KiUserApcDispatcher) return false;
    Apc apc;
    {
        std::lock_guard lk(wait_mutex());
        if (th->apcs.empty()) return false;
        apc = th->apcs.front();
        th->apcs.pop_front();
    }
    Context ctx;
    context_from_uc(uc, ctx);
    ctx.Rax = status_for_rax;
    // KiUserApcDispatcher reads NormalContext=P1Home, SysArg1=P2Home, SysArg2=P3Home, NormalRoutine=P4Home.
    ctx.P1Home = apc.arg1;
    ctx.P2Home = apc.arg2;
    ctx.P3Home = apc.arg3;
    ctx.P4Home = apc.routine;
    u64 sp = align_down(ctx.Rsp - x64abi::kApcFrameSize, 16);
    if (!AddressSpace::get().writable(sp, x64abi::kApcFrameSize)) {
        logf("[apc] no room on stack (rsp=%llx), dropping APC to %llx",
             (unsigned long long)ctx.Rsp, (unsigned long long)apc.routine);
        return false;
    }
    std::memset(gp<void>(sp), 0, x64abi::kApcFrameSize);
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    // KCONTINUE_ARGUMENT at [RSP + 0x4F0] passed to ZwContinueEx(RSP, RSP + 0x4F0).
    *gp<u32>(sp + x64abi::kApcContinueArgOffset + 0) = 1;  // KCONTINUE_RESUME
    *gp<u32>(sp + x64abi::kApcContinueArgOffset + 4) = 1;  // KCONTINUE_FLAG_TEST_ALERT
    uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp);
    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_ntdll.KiUserApcDispatcher);
    uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x500ull);
    return true;
}

// ---- stack growth (PAGE_GUARD) --------------------------------------------------------------

StackGrowth grow_stack(u64 addr) {
    if (!t_self || !t_self->teb) return StackGrowth::None;
    auto& as = AddressSpace::get();
    const u64 page = align_down(addr, kPage);
    const u64 teb = t_self->teb;
    const u64 base = *gp<u64>(teb + 0x08);
    const u64 limit = *gp<u64>(teb + 0x10);
    const u64 guaranteed = *gp<u32>(teb + 0x1748);  // SetThreadStackGuarantee
    MemInfo m;
    if (page >= limit || limit > base || !as.query(page, m)) return StackGrowth::None;
    const u64 lowest = m.AllocationBase;  // DeallocationStack is 0 in a fiber
    if (!as.query(limit, m) || m.AllocationBase != lowest || !as.clear_guard(page)) return StackGrowth::None;
    auto commit = [&](u64 from, u64 to, u32 prot) {
        u64 size = to - from;
        return from >= to || nt_success(as.allocate(from, size, MEM_COMMIT, prot));
    };
    auto set_limit = [&](u64 v) { *gp<u64>(teb + 0x10) = v; };
    if (!commit(page + kPage, limit, PAGE_READWRITE)) return StackGrowth::None;
    const u64 guard = std::max<u64>(3 * kPage, align_up(guaranteed, kPage) + kPage);
    const u64 floor = lowest + kPage;
    if (page < floor + guard) {
        commit(floor, page, PAGE_READWRITE);
        set_limit(std::min(floor, page));
        return StackGrowth::Overflow;
    }
    if (!commit(page - guard, page, PAGE_READWRITE | PAGE_GUARD)) return StackGrowth::None;
    set_limit(page);
    return StackGrowth::Done;
}

// ---- signal stack helpers & user-mode callbacks ---------------------------------------------

constexpr size_t kAltStack = 512 * 1024;

static void set_signal_stack(void* p) {
    stack_t ss{};
    ss.ss_sp = p;
    ss.ss_size = kAltStack;
    ss.ss_flags = SS_AUTODISARM;
    if (sigaltstack(&ss, nullptr) != 0) fatal("sigaltstack: %s", strerror(errno));
}

struct Thread::Callout {
    sigjmp_buf back;
    std::vector<u8> out;
    NTSTATUS status = st::SUCCESS;
};

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    if (!th || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    const size_t depth = th->callouts.size();
    if (depth >= 64) return st::STACK_OVERFLOW;

    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return st::NO_MEMORY;
        th->callout_stacks.push_back(p);
    }

    const u64 need = 0x100 + align_up(len, 16);
    const u64 sp = align_down(c.sp() - need, 16);
    if (!AddressSpace::get().writable(sp, need)) return st::STACK_OVERFLOW;

    std::memset(gp<void>(sp), 0, x64abi::kCbPayloadOffset);
    const u64 buf = sp + x64abi::kCbPayloadOffset;
    if (len && in) std::memcpy(gp<void>(buf), in, len);
    *gp<u64>(sp + x64abi::kCbInputBufferOffset) = len ? buf : 0;
    *gp<u32>(sp + x64abi::kCbInputLengthOffset) = len;
    *gp<u32>(sp + x64abi::kCbApiNumberOffset) = api;

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        EnterX64 enter{};
        enter.rbp = c.frame_pointer();
        enter.rsp = sp;
        enter.rip = g_ntdll.KiUserCallbackDispatcher;
        enter.selector_ptr = &t_sud_selector;
        enter.mxcsr = x64abi::kDefaultMxCsr;
        anynt_enter_x64(&enter);
    }
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    th->in_call.store(prev_call);
    win32k::user_relock(locked);
    th->callouts.pop_back();

    if (out) *out = std::move(co.out);
    return co.status;
}

// x64 return trampoline for guest_call: forwards RAX back via NtCallbackReturn(&rax, 8, 0).
static u64 guest_return_stub() {
    static u64 stub = [] {
        u64 base = 0, size = kPage;
        auto& as = AddressSpace::get();
        if (!nt_success(as.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)))
            fatal("no memory for the x64 guest call stub");
        const u32 ssn = syscall_number("NtCallbackReturn");
        u8* p = gp<u8>(base);
        size_t i = 0;
        p[i++] = 0x50;                                      // push rax
        p[i++] = 0x49; p[i++] = 0x89; p[i++] = 0xE2;        // mov r10, rsp
        p[i++] = 0xBA; p[i++] = 0x08; p[i++] = 0x00; p[i++] = 0x00; p[i++] = 0x00;  // mov edx, 8
        p[i++] = 0x45; p[i++] = 0x31; p[i++] = 0xC0;        // xor r8d, r8d
        p[i++] = 0xB8;                                      // mov eax, ssn
        std::memcpy(p + i, &ssn, 4);
        i += 4;
        p[i++] = 0x0F; p[i++] = 0x05;                       // syscall
        p[i++] = 0xCC;                                      // int3
        u32 old = 0;
        as.protect(base, size, PAGE_EXECUTE_READ, old);
        return base;
    }();
    return stub;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    if (!th || !fn) return 0;
    const size_t depth = th->callouts.size();
    if (depth >= 64) return 0;

    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 0;
        th->callout_stacks.push_back(p);
    }

    const size_t nargs = args.size();
    const size_t stack_args = nargs > 4 ? nargs - 4 : 0;
    const u64 need = align_up(0x100 + stack_args * 8, 16);
    // Microsoft x64 ABI: at function entry RSP % 16 == 8 ([RSP+0] = return address).
    const u64 sp = align_down(c.sp() - need, 16) - 8;
    if (!AddressSpace::get().writable(sp, need)) return 0;

    std::memset(gp<void>(sp), 0, 0x28 + stack_args * 8);
    *gp<u64>(sp) = guest_return_stub();

    EnterX64 enter{};
    enter.rbp = c.frame_pointer();
    enter.rsp = sp;
    enter.rip = fn;
    enter.selector_ptr = &t_sud_selector;
    enter.mxcsr = x64abi::kDefaultMxCsr;

    size_t idx = 0;
    for (u64 a : args) {
        if (idx == 0) enter.rcx = a;
        else if (idx == 1) enter.rdx = a;
        else if (idx == 2) enter.r8 = a;
        else if (idx == 3) enter.r9 = a;
        else *gp<u64>(sp + 0x28 + (idx - 4) * 8) = a;
        ++idx;
    }

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        anynt_enter_x64(&enter);
    }
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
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
    if (p && n && AddressSpace::get().readable(p, n))
        co->out.assign(gp<u8>(p), gp<u8>(p) + n);
    siglongjmp(co->back, 1);
}

// ---- process exit & thread control ----------------------------------------------------------

static std::atomic<int> g_stop_seen{0};

static bool stopped() {
    const u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}

[[noreturn]] static void park() {
    for (;;) pause();
}

static void update_control(Thread& th) {
    th.control.store((th.suspend_count > 0 || th.ending || th.set_context != nullptr) ? 1u : 0u,
                     std::memory_order_release);
}

static void obey(Thread* th, TrapContext* uc) {
    if (stopped()) park();
    {
        std::unique_lock lk(wait_mutex());
        th->halted = uc;
        wait_cv().notify_all();
        while (th->suspend_count > 0 && !th->ending) {
            if (stopped()) {
                th->halted = nullptr;
                lk.unlock();
                park();
            }
            wait_cv().wait(lk);
        }
        th->halted = nullptr;
        if (th->set_context) {
            context_to_uc(*th->set_context, uc);
            th->set_context.reset();
        }
        update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
}

static bool stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    for (int i = 0; i < ms; ++i) {
        if (th.exited || th.halted || th.in_call.load() || !th.started) return true;
        syscall(SYS_tkill, static_cast<pid_t>(th.tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    return th.exited || th.halted || th.in_call.load() != nullptr;
}

void stop_other_threads() {
    u64 none = 0;
    if (!process().exiting.compare_exchange_strong(none, t_self->tid) && none != t_self->tid) park();
    int asked = 0;
    auto all = live_threads();
    for (auto& th : all) {
        if (th.get() == t_self || th->remote) continue;
        th->control.store(1, std::memory_order_release);
        if (syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1) == 0) ++asked;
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

NTSTATUS suspend_thread(Thread& th, u32& previous) {
    std::unique_lock lk(wait_mutex());
    if (th.exited || th.ending) return st::THREAD_IS_TERMINATING;
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count >= 127) return st::SUSPEND_COUNT_EXCEEDED;
    ++th.suspend_count;
    update_control(th);
    if (&th != t_self && !stop_thread(th, lk, 1000))
        PN_INFO("[thread] %llu does not stop", (unsigned long long)th.tid);
    return st::SUCCESS;
}

NTSTATUS resume_thread(Thread& th, u32& previous) {
    std::lock_guard lk(wait_mutex());
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count > 0 && --th.suspend_count == 0) {
        update_control(th);
        wake_waiters();
    }
    return st::SUCCESS;
}

static bool current_context(Thread& th, Context& out) {
    const TrapContext* uc = th.halted ? th.halted : th.in_call.load();
    if (uc) context_from_uc(uc, out);
    else if (!th.started) out = th.first;
    else return false;
    if (th.set_context) merge_context(*th.set_context, out);
    return true;
}

NTSTATUS thread_context(Thread& th, Context& out) {
    std::unique_lock lk(wait_mutex());
    if (th.exited) return st::THREAD_IS_TERMINATING;
    const bool running = th.suspend_count == 0;
    if (running) ++th.suspend_count, update_control(th);
    const bool ok = stop_thread(th, lk, 1000) && current_context(th, out);
    if (running && --th.suspend_count == 0) {
        update_control(th);
        wake_waiters();
    }
    return ok ? st::SUCCESS : st::UNSUCCESSFUL;
}

NTSTATUS set_thread_context(Thread& th, const Context& in) {
    Context now;
    if (NTSTATUS s = thread_context(th, now); !nt_success(s)) return s;
    std::lock_guard lk(wait_mutex());
    if (!th.set_context) {
        th.set_context = std::make_unique<Context>();
        init_default_context(*th.set_context);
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
    for (int i = 0; i < 100 && !th->exited; ++i) {
        if (!th->in_call.load()) syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

// ---- signal handlers (thin wrappers ensure no host syscalls fire while selector == BLOCK) ---

__attribute__((noinline)) static void handle_sigsys(siginfo_t* si, ucontext_t* uc) {
    Thread* th = t_self;
    if (th) th->in_call.store(uc);
    const u32 ssn = static_cast<u32>(si && si->si_code == SYS_USER_DISPATCH
                                         ? si->si_syscall
                                         : uc->uc_mcontext.gregs[REG_RAX]);
    Call c{uc, th};
    dispatch_syscall(ssn, c);
    if (stopped()) park();
    if (th) {
        th->in_call.store(nullptr);
        if (th->control.load(std::memory_order_acquire)) obey(th, uc);
    }
}

static void on_sigsys(int, siginfo_t* si, void* ucv) {
    const u8 prev_sel = t_sud_selector;
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    asm volatile("" ::: "memory");
    handle_sigsys(si, static_cast<ucontext_t*>(ucv));
    asm volatile("" ::: "memory");
    t_sud_selector = prev_sel;
    asm volatile("" ::: "memory");
}

__attribute__((noinline)) static void handle_fault(int sig, siginfo_t* si, ucontext_t* uc, u8 prev_sel) {
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    const u64 fault_addr = reinterpret_cast<u64>(si ? si->si_addr : nullptr);
    const u64 err = static_cast<u64>(uc->uc_mcontext.gregs[REG_ERR]);
    const u64 trapno = static_cast<u64>(uc->uc_mcontext.gregs[REG_TRAPNO]);

    // Fault in host kernel/libc code (e.g. syscall touching an unexpanded guest PAGE_GUARD stack).
    if (!in_guest_code(rip, prev_sel)) {
        if (sig == SIGSEGV) {
            const StackGrowth grown = grow_stack(fault_addr);
            if (grown == StackGrowth::Done || grown == StackGrowth::Overflow) return;
        }
        const u64 base = reinterpret_cast<u64>(&__executable_start);
        logf("[crash] host %s (si_code=%d trap=%llu err=%llx) addr=%llx rip=%llx (off %llx) rsp=%llx on thread %d",
             strsignal(sig), si ? si->si_code : 0, (unsigned long long)trapno,
             (unsigned long long)err, (unsigned long long)fault_addr,
             (unsigned long long)rip, (unsigned long long)(rip >= base ? rip - base : rip),
             (unsigned long long)uc->uc_mcontext.gregs[REG_RSP], static_cast<int>(gettid()));
        log_own_stack(uc);
        _exit(128 + sig);
    }

    // Windows software interrupts (INT 0x29 __fastfail, 0x2C assertion, 0x2D debug service)
    // trigger #GP (trapno 13) -> SIGSEGV with SI_KERNEL on Linux x86_64.
    if (sig == SIGSEGV && ((si && si->si_code == SI_KERNEL) || trapno == 13)) {
        if (AddressSpace::get().readable(rip, 2)) {
            const u8* insn = gp<const u8>(rip);
            if (insn[0] == 0xCD && (insn[1] == 0x29 || insn[1] == 0x2C || insn[1] == 0x2D)) {
                const u8 vec = insn[1];
                if (vec == 0x29) {
                    const u64 code = static_cast<u64>(uc->uc_mcontext.gregs[REG_RCX]);
                    logf("[fastfail] code %llu at rip=%s on thread %d",
                         (unsigned long long)code, debug_format_address(rip).c_str(), static_cast<int>(gettid()));
                    dump_state(uc, 0);
                    exit_process(0xC0000409u);  // STATUS_STACK_BUFFER_OVERRUN
                }
                ExceptionRecord rec{};
                rec.ExceptionAddress = rip;
                if (vec == 0x2C) {
                    rec.ExceptionCode = 0xC0000420u;  // STATUS_ASSERTION_FAILURE
                } else {
                    // INT 0x2D (DebugService): advance past 0xCD 0x2D and raise BREAKPOINT.
                    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + 2);
                    rec.ExceptionCode = st::BREAKPOINT;
                    rec.NumberParameters = 1;
                    rec.ExceptionInformation[0] = static_cast<u64>(uc->uc_mcontext.gregs[REG_RAX]);
                }
                if (!g_ntdll.KiUserExceptionDispatcher) {
                    logf("[crash] software int 0x%x at %s before ntdll ready", vec, debug_format_address(rip).c_str());
                    dump_state(uc, 0);
                    exit_process(rec.ExceptionCode);
                }
                raise_exception(uc, rec);
                return;
            }
        }
    }

    // Stack PAGE_GUARD expansion on SIGSEGV.
    const StackGrowth grown = (sig == SIGSEGV && si && si->si_code == SEGV_ACCERR)
                                  ? grow_stack(fault_addr)
                                  : StackGrowth::None;
    if (grown == StackGrowth::Done) return;

    ExceptionRecord rec{};
    rec.ExceptionAddress = rip;
    switch (sig) {
        case SIGSEGV:
        case SIGBUS: {
            if (grown == StackGrowth::Overflow) {
                rec.ExceptionCode = st::STACK_OVERFLOW;
            } else if (sig == SIGSEGV && AddressSpace::get().clear_guard(fault_addr)) {
                rec.ExceptionCode = st::GUARD_PAGE_VIOLATION;
            } else if (sig == SIGBUS && si && si->si_code == BUS_ADRALN) {
                rec.ExceptionCode = st::DATATYPE_MISALIGNMENT;
            } else {
                rec.ExceptionCode = st::ACCESS_VIOLATION;
            }
            // x86_64 page fault error code: bit 4 = instruction fetch (DEP/exec=8), bit 1 = write (1), else read (0).
            const u64 kind = (err & 0x10) ? 8ull : ((err & 0x02) ? 1ull : 0ull);
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = kind;
            rec.ExceptionInformation[1] = fault_addr;
            if (g_verbose >= 1) {
                logf("[exception] %s (%s %llx) at rip=%s",
                     rec.ExceptionCode == st::STACK_OVERFLOW ? "stack overflow"
                     : rec.ExceptionCode == st::GUARD_PAGE_VIOLATION ? "guard page"
                     : rec.ExceptionCode == st::DATATYPE_MISALIGNMENT ? "unaligned"
                     : "access violation",
                     kind == 1 ? "write" : kind == 8 ? "execute" : "read",
                     (unsigned long long)fault_addr, debug_format_address(rip).c_str());
                MemInfo m;
                if (kind != 8 && AddressSpace::get().query(fault_addr & ~0xFFFull, m)) {
                    logf("[exception]   there: %s from %llx, %llx bytes, protection %x, of %llx",
                         m.State == MEM_COMMIT ? "memory" : m.State == MEM_RESERVE ? "reserved" : "nothing",
                         (unsigned long long)m.BaseAddress, (unsigned long long)m.RegionSize,
                         m.Protect, (unsigned long long)m.AllocationBase);
                }
            }
            if (g_verbose >= 2) dump_state(uc, fault_addr);
            break;
        }
        case SIGILL:
            rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            if (g_verbose >= 1) {
                logf("[exception] illegal instruction at rip=%s", debug_format_address(rip).c_str());
                dump_state(uc, 0);
            }
            break;
        case SIGFPE:
            rec.ExceptionCode = (si && si->si_code == FPE_INTOVF) ? 0xC0000095u : st::INTEGER_DIVIDE_BY_ZERO;
            if (g_verbose >= 1)
                logf("[exception] SIGFPE (code %d) at rip=%s", si ? si->si_code : 0, debug_format_address(rip).c_str());
            break;
        case SIGTRAP:
            rec.ExceptionCode = (si && si->si_code == TRAP_TRACE) ? st::SINGLE_STEP : st::BREAKPOINT;
            if (rec.ExceptionCode == st::SINGLE_STEP) {
                // Windows clears TF in Context.EFlags on single-step delivery.
                uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x100ull);
            } else if (rip > 0 && AddressSpace::get().readable(rip - 1, 1) && *gp<u8>(rip - 1) == 0xCC) {
                // On Windows x64, INT3 (0xCC) delivers RIP pointing AT the 0xCC byte; Linux advances past it.
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip - 1);
                rec.ExceptionAddress = rip - 1;
            }
            rec.NumberParameters = 1;
            if (g_verbose >= 1)
                logf("[exception] trap (%08x) at rip=%s", rec.ExceptionCode,
                     debug_format_address(rec.ExceptionAddress).c_str());
            break;
        default:
            _exit(128 + sig);
    }

    if (!g_ntdll.KiUserExceptionDispatcher) {
        logf("[crash] %08x at %s before KiUserExceptionDispatcher is ready",
             rec.ExceptionCode, debug_format_address(rip).c_str());
        dump_state(uc, fault_addr);
        exit_process(rec.ExceptionCode);
    }
    raise_exception(uc, rec);
}

static void on_fault(int sig, siginfo_t* si, void* ucv) {
    const u8 prev_sel = t_sud_selector;
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    asm volatile("" ::: "memory");
    handle_fault(sig, si, static_cast<ucontext_t*>(ucv), prev_sel);
    asm volatile("" ::: "memory");
    t_sud_selector = prev_sel;
    asm volatile("" ::: "memory");
}

__attribute__((noinline)) static void handle_stop(ucontext_t* uc, u8 prev_sel) {
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    const bool in_program = in_guest_code(rip, prev_sel);
    if (process().exiting.load(std::memory_order_relaxed)) g_stop_seen.fetch_add(1);
    if (!in_program) return;
    if (stopped()) park();
    if (t_self && t_self->control.load(std::memory_order_acquire)) obey(t_self, uc);
}

static void on_stop(int, siginfo_t*, void* ucv) {
    const u8 prev_sel = t_sud_selector;
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    asm volatile("" ::: "memory");
    handle_stop(static_cast<ucontext_t*>(ucv), prev_sel);
    asm volatile("" ::: "memory");
    t_sud_selector = prev_sel;
    asm volatile("" ::: "memory");
}

__attribute__((noinline)) static void handle_report(ucontext_t* uc, u8 prev_sel) {
    const int e = errno;
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    if (in_guest_code(rip, prev_sel)) {
        logf("[session] thread %d in guest rip=%s rsp=%llx", static_cast<int>(gettid()),
             debug_format_address(rip).c_str(),
             static_cast<unsigned long long>(uc->uc_mcontext.gregs[REG_RSP]));
    } else {
        log_own_stack(uc);
    }
    errno = e;
}

static void on_report(int, siginfo_t*, void* ucv) {
    const u8 prev_sel = t_sud_selector;
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    asm volatile("" ::: "memory");
    handle_report(static_cast<ucontext_t*>(ucv), prev_sel);
    asm volatile("" ::: "memory");
    t_sud_selector = prev_sel;
    asm volatile("" ::: "memory");
}

// ---- raw rt_sigaction installer (preserves custom SA_RESTORER = anynt_rt_sigreturn) ---------

struct KernelSigaction {
    void (*sa_sigaction_fn)(int, siginfo_t*, void*);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    u64 sa_mask;
};

static void install_signal(int sig, void (*fn)(int, siginfo_t*, void*), unsigned long extra_flags = 0) {
    KernelSigaction ksa{};
    ksa.sa_sigaction_fn = fn;
    ksa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESTORER | extra_flags;
    ksa.sa_restorer = anynt_rt_sigreturn;
    ksa.sa_mask = 0;
    if (syscall(SYS_rt_sigaction, sig, &ksa, nullptr, sizeof(u64)) != 0)
        fatal("rt_sigaction(%d) failed: %s", sig, strerror(errno));
}

void trap_report_init() {
    install_signal(SIGUSR2, on_report, SA_RESTART);
}

void trap_init() {
    g_host_text.clear();
    if (FILE* f = std::fopen("/proc/self/maps", "re")) {
        char line[512];
        while (std::fgets(line, sizeof(line), f)) {
            unsigned long long a = 0, b = 0;
            char perms[8] = {};
            if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) == 3 && perms[2] == 'x')
                g_host_text.emplace_back(a, b);
        }
        std::fclose(f);
    }

    install_signal(SIGSYS, on_sigsys);
    trap_report_init();
    install_signal(SIGUSR1, on_stop, SA_RESTART);
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE})
        install_signal(s, on_fault);

    const u64 allow_start = reinterpret_cast<u64>(&anynt_sud_allow_start);
    const u64 allow_len = reinterpret_cast<u64>(&anynt_sud_allow_end) - allow_start;
    PN_INFO("[trap-x64-sud] native x86_64 SUD ready: %zu host code ranges, allow window [%llx, +%llx)",
            g_host_text.size(), (unsigned long long)allow_start, (unsigned long long)allow_len);
}

void trap_thread_init(Thread* th) {
    void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) fatal("no memory for a signal stack");
    set_signal_stack(p);
    th->altstack = p;

    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);

    // Point %gs base at this thread's Windows TEB; Linux glibc keeps its TLS in %fs.
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, th->teb) != 0)
        fatal("arch_prctl(ARCH_SET_GS, %llx) failed: %s", (unsigned long long)th->teb, strerror(errno));

    // Enable per-thread Syscall User Dispatch; starts in ALLOW mode until anynt_enter_x64 runs.
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    const u64 allow_start = reinterpret_cast<u64>(&anynt_sud_allow_start);
    const u64 allow_len = reinterpret_cast<u64>(&anynt_sud_allow_end) - allow_start;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, allow_start, allow_len, &t_sud_selector) != 0)
        fatal("PR_SET_SYSCALL_USER_DISPATCH failed: %s (requires Linux >= 5.11)", strerror(errno));
}

// ---- thread registry ------------------------------------------------------------------------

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

// ---- thread execution & creation ------------------------------------------------------------

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    trap_thread_init(th);

    // Place initial CONTEXT 16-byte aligned on guest stack for LdrInitializeThunk(PCONTEXT, NtdllBase).
    // LdrInitializeThunk expects RSP % 16 == 8.
    const u64 ctx_addr = align_down(ctx.Rsp - sizeof(Context) - 0x40, 16);
    const u64 entry_rsp = ctx_addr - 0x28;
    std::memset(gp<void>(entry_rsp), 0, 0x28);
    std::memcpy(gp<void>(ctx_addr), &ctx, sizeof(Context));

    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        EnterX64 enter{};
        enter.rcx = ctx_addr;
        enter.rdx = g_ntdll.base;
        enter.r8 = 0;
        enter.rsp = entry_rsp;
        enter.rip = g_ntdll.LdrInitializeThunk;
        enter.selector_ptr = &t_sud_selector;
        enter.mxcsr = x64abi::kDefaultMxCsr;
        anynt_enter_x64(&enter);
    }

    // Disarm SUD before TLS / altstack teardown (glibc unmaps TLS before SYS_exit).
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);

    {
        std::lock_guard lk(wait_mutex());
        th->in_call.store(nullptr);
        th->halted = nullptr;
    }

    if (th->win32) win32k::thread_gone(static_cast<u32>(th->tid));
    power_thread_gone(*th);
    unregister_thread(th);
    ke::thread_ended(th->tid);
    {
        std::lock_guard lk(wait_mutex());
        th->exited = true;
        wake_waiters();
    }

    const bool main_thread = gettid() == getpid();
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    stack_t ss{};
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, nullptr);
    if (th->altstack) munmap(th->altstack, kAltStack);
    for (void* s : th->callout_stacks) munmap(s, kAltStack);
    u64 b = th->stack_alloc, z = 0;
    if (b) AddressSpace::get().free(b, z, MEM_RELEASE);
    while (main_thread) pause();
    pthread_exit(nullptr);
}

void exit_current_thread(u32 status) {
    Thread* th = t_self;
    if (!th) exit_process(status);
    th->exit_status = status;
    siglongjmp(th->exit_jmp, 1);
}

void exit_process(u32 status) {
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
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
    const bool suspended = si->suspended;
    th->tid = static_cast<u64>(gettid()) * 8 + 4;
    *gp<u64>(th->teb + 0x48) = th->tid;   // ClientId.UniqueThread
    *gp<u64>(th->teb + 0x7E0) = th->tid;  // RealClientId.UniqueThread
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

NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 reserve, u64 commit, std::shared_ptr<Thread>& out) {
    auto th = std::make_shared<Thread>();
    th->start = start;
    th->param = param;
    th->suspend_count = suspended ? 1 : 0;
    NTSTATUS s = setup_thread_memory(th.get(), reserve, commit);
    if (!nt_success(s)) return s;

    StartInfo si;
    si.th = th;
    update_control(*th);
    init_default_context(si.ctx);
    si.ctx.Rip = g_ntdll.RtlUserThreadStart;
    si.ctx.Rcx = start;
    si.ctx.Rdx = param;
    si.ctx.Rsp = th->stack_base - 0x28;  // RSP % 16 == 8 for RtlUserThreadStart
    si.suspended = suspended;
    th->first = si.ctx;
    th->started = false;

    sem_init(&si.started, 0, 0);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    pthread_t t;
    int rc = pthread_create(&t, &attr, host_thread_main, &si);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        sem_destroy(&si.started);
        return st::INSUFFICIENT_RESOURCES;
    }
    sem_wait(&si.started);
    sem_destroy(&si.started);
    out = th;
    return st::SUCCESS;
}

}  // namespace pn
