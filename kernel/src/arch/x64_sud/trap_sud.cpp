// Native x86_64 Linux execution & trap backend using PR_SET_SYSCALL_USER_DISPATCH (SUD)
// and native hardware 32-bit compatibility mode (CS=0x23) + FSGSBASE for WOW64.
//
// Shared Windows x64 ABI, dual-stack growth, thread registry, and thread control live in
// arch/x64_common.{hpp,cpp}.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../x64_common.hpp"

#include <asm/prctl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <bitset>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <utility>
#include <vector>

#include "../../boot.hpp"
#include "../../debug.hpp"
#include "../../image.hpp"
#include "../../ke.hpp"
#include "../../log.hpp"
#include "../../syscall.hpp"
#include "../../trap.hpp"
#include "../../vm.hpp"
#include "../../win32k/session.hpp"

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
#ifndef HWCAP2_FSGSBASE
#define HWCAP2_FSGSBASE (1UL << 1)
#endif

namespace pn {

// Stashed at the very end of the 8 KiB TEB64 allocation (well past sizeof(TEB) ~0x1850) so
// anynt_sud_fast_syscall locates SignalTls* via %gs even in WOW64 where %fs holds TEB32.
constexpr u32 kTebSignalTlsOffset = 0x1FF8;

struct SignalTls {
    u64 host_fsbase;
    u64 teb64;
    u64 teb32;
    u8* sud_selector;
    u32 is_wow;
    u32 pad;
    u64 fast_sp;
};
static_assert(offsetof(SignalTls, host_fsbase) == 0x00);
static_assert(offsetof(SignalTls, teb64) == 0x08);
static_assert(offsetof(SignalTls, teb32) == 0x10);
static_assert(offsetof(SignalTls, sud_selector) == 0x18);
static_assert(offsetof(SignalTls, is_wow) == 0x20);
static_assert(offsetof(SignalTls, fast_sp) == 0x28);

struct EnterX64 {
    u64 rax, rbx, rcx, rdx;
    u64 rsi, rdi, rbp, rsp;
    u64 r8, r9, r10, r11;
    u64 r12, r13, r14, r15;
    u64 rip;
    u8* selector_ptr;
    u32 mxcsr;
    u32 is_wow;
    u64 teb64;
    u64 teb32;
    u64* fast_sp_slot;
    const void* xmm_ptr;
    u64 rflags;
    u16 fcw;
    u16 pad_fcw[3];
};
static_assert(offsetof(EnterX64, rax) == 0x00);
static_assert(offsetof(EnterX64, rsp) == 0x38);
static_assert(offsetof(EnterX64, r8) == 0x40);
static_assert(offsetof(EnterX64, rip) == 0x80);
static_assert(offsetof(EnterX64, selector_ptr) == 0x88);
static_assert(offsetof(EnterX64, mxcsr) == 0x90);
static_assert(offsetof(EnterX64, is_wow) == 0x94);
static_assert(offsetof(EnterX64, teb64) == 0x98);
static_assert(offsetof(EnterX64, teb32) == 0xA0);
static_assert(offsetof(EnterX64, fast_sp_slot) == 0xA8);
static_assert(offsetof(EnterX64, xmm_ptr) == 0xB0);
static_assert(offsetof(EnterX64, rflags) == 0xB8);
static_assert(offsetof(EnterX64, fcw) == 0xC0);

struct FastFrame {
    u64 r10, rdx, r8, r9;
    u64 rsp, rbp, rbx, rsi, rdi;
    u64 r12, r13, r14, r15;
    u64 rax;
    u64 pad0, pad1;
    alignas(16) _libc_fpstate fp;  // saved directly by asm (cwd @ +0x00, mxcsr @ +0x18, _xmm[6..15] @ +0x100)
};
static_assert(offsetof(FastFrame, r10) == 0x00);
static_assert(offsetof(FastFrame, rdx) == 0x08);
static_assert(offsetof(FastFrame, r8) == 0x10);
static_assert(offsetof(FastFrame, r9) == 0x18);
static_assert(offsetof(FastFrame, rsp) == 0x20);
static_assert(offsetof(FastFrame, rbp) == 0x28);
static_assert(offsetof(FastFrame, rbx) == 0x30);
static_assert(offsetof(FastFrame, rsi) == 0x38);
static_assert(offsetof(FastFrame, rdi) == 0x40);
static_assert(offsetof(FastFrame, r12) == 0x48);
static_assert(offsetof(FastFrame, r13) == 0x50);
static_assert(offsetof(FastFrame, r14) == 0x58);
static_assert(offsetof(FastFrame, r15) == 0x60);
static_assert(offsetof(FastFrame, rax) == 0x68);
static_assert(offsetof(FastFrame, fp) == 0x80);
static_assert(offsetof(_libc_fpstate, cwd) == 0x00);
static_assert(offsetof(_libc_fpstate, mxcsr) == 0x18);
static_assert(offsetof(_libc_fpstate, _xmm) == 0xA0);
static_assert(sizeof(_libc_fpstate) == 0x200);
static_assert(sizeof(FastFrame) == 0x280);

}  // namespace pn

extern "C" {
extern char anynt_sud_allow_start;
extern char anynt_sud_allow_end;
extern char __executable_start;
void anynt_rt_sigreturn(void);
[[noreturn]] void anynt_enter_x64(const pn::EnterX64* regs);
void anynt_sud_fast_syscall(void);
void anynt_sig_sigsys(int, siginfo_t*, void*);
void anynt_sig_fault(int, siginfo_t*, void*);
void anynt_sig_stop(int, siginfo_t*, void*);
void anynt_sig_report(int, siginfo_t*, void*);

pn::u64 anynt_stack_pool_base = 0;
pn::u64 anynt_stack_pool_end = 0;

void anynt_cpp_fast_syscall(pn::u32 ssn, pn::FastFrame* frame, pn::SignalTls* tls);
void anynt_cpp_sigsys(int sig, siginfo_t* si, ucontext_t* uc, pn::u64 prev_sel);
void anynt_cpp_fault(int sig, siginfo_t* si, ucontext_t* uc, pn::u64 prev_sel);
void anynt_cpp_stop(int sig, siginfo_t* si, ucontext_t* uc, pn::u64 prev_sel);
void anynt_cpp_report(int sig, siginfo_t* si, ucontext_t* uc, pn::u64 prev_sel);
}

namespace pn {

// Initial-exec TLS compiles every access to a single `%fs:offset` instruction.
static __thread u8 t_sud_selector __attribute__((tls_model("initial-exec"))) = SYSCALL_DISPATCH_FILTER_ALLOW;
static __thread u64 t_host_fsbase __attribute__((tls_model("initial-exec"))) = 0;

static std::vector<std::pair<u64, u64>> g_host_text;
// Address of the trailing `ret` (0xC3) byte inside each patched ntdll.dll/win32u.dll stub,
// indexed by SSN, so fast-syscall ucontext_t carries an authentic ntdll/win32u leaf-stub RIP.
static std::atomic<u64> g_stub_ret_rip[0x10000];

static u64 read_fsbase() {
    u64 v = 0;
    asm volatile("rdfsbase %0" : "=r"(v));
    return v;
}

static bool host_pc(u64 pc) {
    if (pc >= reinterpret_cast<u64>(&anynt_sud_allow_start) &&
        pc < reinterpret_cast<u64>(&anynt_sud_allow_end))
        return true;
    for (const auto& [a, b] : g_host_text)
        if (pc >= a && pc < b) return true;
    return false;
}

static bool in_guest_code(u64 rip, u64 prev_sel) {
    return prev_sel == SYSCALL_DISPATCH_FILTER_BLOCK && !host_pc(rip);
}

// ---- 1 MiB-aligned Signal Altstack Pool -----------------------------------------------------

constexpr size_t kSlotSize = 1u << 20;      // 1 MiB per signal stack slot
constexpr size_t kSlotGuardEnd = 0x2000;    // [0..4K)=SignalTls, [4K..8K)=guard, [8K..1M)=stack
constexpr size_t kAltStackUsable = kSlotSize - kSlotGuardEnd;
constexpr size_t kMaxSlots = 512;           // 512 MiB virtual reservation (0 RSS until used)

static std::mutex g_pool_mu;
static std::bitset<kMaxSlots> g_pool_used;

static void init_stack_pool() {
    if (anynt_stack_pool_base) return;
    const size_t total = kMaxSlots * kSlotSize + kSlotSize;
    void* raw = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) fatal("cannot reserve signal stack pool: %s", strerror(errno));
    const u64 base = align_up(reinterpret_cast<u64>(raw), kSlotSize);
    anynt_stack_pool_base = base;
    anynt_stack_pool_end = base + kMaxSlots * kSlotSize;
}

static void* alloc_signal_slot(Thread* th) {
    std::lock_guard lk(g_pool_mu);
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (g_pool_used.test(i)) continue;
        g_pool_used.set(i);
        u8* slot = reinterpret_cast<u8*>(anynt_stack_pool_base + i * kSlotSize);
        if (mprotect(slot, kPage, PROT_READ | PROT_WRITE) != 0 ||
            mprotect(slot + kSlotGuardEnd, kAltStackUsable, PROT_READ | PROT_WRITE) != 0) {
            g_pool_used.reset(i);
            return nullptr;
        }
        auto* tls = reinterpret_cast<SignalTls*>(slot);
        tls->host_fsbase = t_host_fsbase;
        tls->teb64 = th->teb;
        tls->teb32 = g_wow ? (th->teb + kWowTeb) : 0;
        tls->sud_selector = &t_sud_selector;
        tls->is_wow = g_wow ? 1u : 0u;
        tls->pad = 0;
        tls->fast_sp = 0;
        return slot;
    }
    return nullptr;
}

static void free_signal_slot(void* slot_v) {
    if (!slot_v) return;
    const u64 addr = reinterpret_cast<u64>(slot_v);
    if (addr < anynt_stack_pool_base || addr >= anynt_stack_pool_end) return;
    const size_t idx = static_cast<size_t>((addr - anynt_stack_pool_base) / kSlotSize);
    madvise(slot_v, kSlotSize, MADV_DONTNEED);
    mprotect(slot_v, kSlotSize, PROT_NONE);
    std::lock_guard lk(g_pool_mu);
    g_pool_used.reset(idx);
}

static void set_signal_stack(void* slot_v) {
    stack_t ss{};
    ss.ss_sp = static_cast<u8*>(slot_v) + kSlotGuardEnd;
    ss.ss_size = kAltStackUsable;
    ss.ss_flags = SS_AUTODISARM;
    if (sigaltstack(&ss, nullptr) != 0) fatal("sigaltstack: %s", strerror(errno));
}

// ---- VM notification hooks (no-ops on native x86_64) ----------------------------------------

void vm_notify_protect(u64, u64, int) {}
void vm_notify_unmap(u64, u64) {}
void vm_notify_invalidate(u64, u64) {}
void about_to_write(u64, u64) {}

// ---- Backend hooks called by x64_common.cpp -------------------------------------------------

bool x64_backend_request_stop(Thread& th) {
    return syscall(SYS_tkill, static_cast<pid_t>(th.tid / 8), SIGUSR1) == 0;
}

void x64_backend_prepare_exit() {
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
}

void x64_backend_on_thread_start(Thread*) {}

size_t x64_backend_host_stack_size() {
    return 1024 * 1024;
}

// ---- Call accessors (Windows x64 syscall ABI via Linux ucontext_t) --------------------------

u64 Call::sp() const {
    return static_cast<u64>(uc->uc_mcontext.gregs[REG_RSP]);
}

u64 Call::arg(int i) const {
    switch (i) {
        case 0: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R10]);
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

static u16 uc_cs(const ucontext_t* uc) {
    return static_cast<u16>(static_cast<u64>(uc->uc_mcontext.gregs[REG_CSGSFS]) & 0xFFFFu);
}

static void set_uc_cs(ucontext_t* uc, u16 cs) {
    const u64 cur = static_cast<u64>(uc->uc_mcontext.gregs[REG_CSGSFS]);
    uc->uc_mcontext.gregs[REG_CSGSFS] = static_cast<greg_t>((cur & ~0xFFFFull) | u64{cs});
}

void context_from_uc(const TrapContext* ucc, Context& c) {
    x64_init_default_context(c);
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

    // Preserve real CS (0x23 in 32-bit WOW64 compat mode vs 0x33 in 64-bit mode):
    // wow64cpu!CpuResetToConsistentState inspects Context.SegCs == 0x23.
    const u16 cs = uc_cs(ucc);
    c.SegCs = (cs == x64abi::kSegCs32) ? x64abi::kSegCs32 : x64abi::kSegCs;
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
        if (g_wow && c.SegCs == x64abi::kSegCs32) set_uc_cs(uc, x64abi::kSegCs32);
        else if (c.SegCs == x64abi::kSegCs) set_uc_cs(uc, x64abi::kSegCs);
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
}

void dump_state(TrapContext* uc, u64 addr) {
    if (!uc) return;
    Context ctx;
    context_from_uc(uc, ctx);
    x64_dump_context(ctx, addr, t_self ? t_self->teb : 0);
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

    // Push the KiUserExceptionDispatcher frame directly onto the faulting stack (even when CS=0x23):
    // ntdll!KiUserExceptionDispatcher calls wow64!Wow64PrepareForException, which computes
    // (ContextRecord->Rsp - current_rsp) and copies the frame onto R14 (the 64-bit stack) itself.
    u64 sp = 0;
    if (!x64_write_exception_frame(ctx, rec, sp)) {
        logf("[exception] %08x at %s: no room on the stack (rsp=%llx), terminating",
             rec.ExceptionCode, debug_format_address(rec.ExceptionAddress).c_str(),
             (unsigned long long)ctx.Rsp);
        dump_state(uc, rec.ExceptionAddress);
        exit_process(rec.ExceptionCode);
    }
    set_uc_cs(uc, x64abi::kSegCs);  // KiUserExceptionDispatcher always runs in 64-bit mode
    uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp);
    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_ntdll.KiUserExceptionDispatcher);
    uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x500ull);
}

bool deliver_apc(TrapContext* uc, u64 status_for_rax) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = 0;
    if (!x64_prepare_apc_frame(ctx, status_for_rax, sp)) return false;
    set_uc_cs(uc, x64abi::kSegCs);
    uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(sp);
    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_ntdll.KiUserApcDispatcher);
    uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x500ull);
    return true;
}

// ---- user-mode callbacks & guest_call -------------------------------------------------------

struct Thread::Callout {
    sigjmp_buf back;
    std::vector<u8> out;
    NTSTATUS status = st::SUCCESS;
    u64 prev_fast_sp = 0;
};

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    if (!th || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    const size_t depth = th->callouts.size();
    if (depth >= 64) return st::STACK_OVERFLOW;

    while (th->callout_stacks.size() <= depth) {
        void* slot = alloc_signal_slot(th);
        if (!slot) return st::NO_MEMORY;
        th->callout_stacks.push_back(slot);
    }

    const u64 cur_rip = c.uc ? static_cast<u64>(c.uc->uc_mcontext.gregs[REG_RIP]) : 0;
    const u16 cur_cs = c.uc ? uc_cs(c.uc) : x64abi::kSegCs;
    const u64 cur_rflags = c.uc ? static_cast<u64>(c.uc->uc_mcontext.gregs[REG_EFL]) : x64abi::kDefaultEFlags;
    u64 sp = 0;
    NTSTATUS s = x64_write_callback_frame(cur_rip, cur_cs, cur_rflags, c.sp(), x64abi::kSegSs,
                                          api, in, len, sp);
    if (!nt_success(s)) return s;

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);
    auto* tls = static_cast<SignalTls*>(th->altstack);
    co.prev_fast_sp = tls ? tls->fast_sp : 0;

    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        EnterX64 enter{};
        enter.rbp = c.frame_pointer();
        enter.rsp = sp;
        enter.rip = g_ntdll.KiUserCallbackDispatcher;
        enter.selector_ptr = &t_sud_selector;
        enter.mxcsr = x64abi::kDefaultMxCsr;
        enter.is_wow = g_wow ? 1u : 0u;
        enter.teb64 = th->teb;
        enter.teb32 = g_wow ? (th->teb + kWowTeb) : 0;
        enter.fast_sp_slot = tls ? &tls->fast_sp : nullptr;
        anynt_enter_x64(&enter);
    }
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (auto* t = static_cast<SignalTls*>(th->altstack)) t->fast_sp = co.prev_fast_sp;
    set_signal_stack(depth == 0 ? th->altstack : th->callout_stacks[depth - 1]);
    th->in_call.store(prev_call);
    win32k::user_relock(locked);
    th->callouts.pop_back();

    if (out) *out = std::move(co.out);
    return co.status;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    if (!th || !fn) return 0;
    const size_t depth = th->callouts.size();
    if (depth >= 64) return 0;

    while (th->callout_stacks.size() <= depth) {
        void* slot = alloc_signal_slot(th);
        if (!slot) return 0;
        th->callout_stacks.push_back(slot);
    }

    const size_t nargs = args.size();
    const size_t stack_args = nargs > 4 ? nargs - 4 : 0;
    const u64 need = align_up(0x100 + stack_args * 8, 16);
    const u64 sp = align_down(c.sp() - need, 16) - 8;
    if (!AddressSpace::get().writable(sp, need)) return 0;

    std::memset(gp<void>(sp), 0, 0x28 + stack_args * 8);
    *gp<u64>(sp) = x64_guest_return_stub();

    EnterX64 enter{};
    enter.rbp = c.frame_pointer();
    enter.rsp = sp;
    enter.rip = fn;
    enter.selector_ptr = &t_sud_selector;
    enter.mxcsr = x64abi::kDefaultMxCsr;
    enter.is_wow = g_wow ? 1u : 0u;
    enter.teb64 = th->teb;
    enter.teb32 = g_wow ? (th->teb + kWowTeb) : 0;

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
    auto* tls = static_cast<SignalTls*>(th->altstack);
    co.prev_fast_sp = tls ? tls->fast_sp : 0;
    enter.fast_sp_slot = tls ? &tls->fast_sp : nullptr;

    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        anynt_enter_x64(&enter);
    }
    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (auto* t = static_cast<SignalTls*>(th->altstack)) t->fast_sp = co.prev_fast_sp;
    set_signal_stack(depth == 0 ? th->altstack : th->callout_stacks[depth - 1]);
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

// ---- C++ signal handler bodies (invoked by enter_sud.S wrappers) ----------------------------

// Checks if `rip` is a `mov fs, <reg>` (e.g. wow64cpu.dll `41 8E E0` = `mov fs, r8d` with 0x53),
// which faults on Linux because Windows' GDT selector 0x53 does not exist. Skipping it lets
// enter_sud.S restore FS=0x2B + wrfsbase(TEB32) + wrgsbase(TEB64) seamlessly on rt_sigreturn.
static u32 match_mov_fs_insn(u64 rip) {
    if (!AddressSpace::get().readable(rip, 4)) return 0;
    const u8* p = gp<const u8>(rip);
    u32 len = 0;
    while (len < 2 && (p[len] == 0x66 || (p[len] >= 0x40 && p[len] <= 0x4F))) ++len;
    if (p[len] == 0x8E && (p[len + 1] & 0xF8) == 0xE0) return len + 2;  // mov fs, r16/r32/r64
    return 0;
}

// ---- x86_64 ntdll.dll / win32u.dll syscall stub hotpatching ---------------------------------

// Syscalls kept unpatched on kernel SUD SIGSYS (full ucontext_t / longjmp / thread-or-process
// termination / alert control). Stripping the 2-char "Nt"/"Zw" prefix ensures Nt* and Zw*
// aliases are excluded identically.
static bool is_excluded_fast_syscall(const char* name) {
    if (!((name[0] == 'N' && name[1] == 't') || (name[0] == 'Z' && name[1] == 'w')))
        return true;
    const char* stem = name + 2;
    static constexpr const char* kExcluded[] = {
        "Continue",
        "ContinueEx",
        "CallbackReturn",
        "RaiseException",
        "RaiseHardError",
        "TerminateThread",
        "TerminateProcess",
        "TerminateJobObject",
        "GetContextThread",
        "SetContextThread",
        "TestAlert",
        "AlertThread",
        "AlertResumeThread",
    };
    for (const char* e : kExcluded)
        if (std::strcmp(stem, e) == 0) return true;
    return false;
}

static bool path_ends_with_ci(const std::u16string& path, std::u16string_view suffix) {
    if (path.size() < suffix.size()) return false;
    const size_t off = path.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        char16_t c = path[off + i];
        if (c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - u'a' + u'A');
        if (c != suffix[i]) return false;
    }
    return true;
}

static int win_to_host_prot(u32 prot) {
    switch (prot & 0xFFu) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ: return PROT_READ | PROT_EXEC;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return PROT_READ | PROT_WRITE | PROT_EXEC;
        case PAGE_READONLY: return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
        default: return PROT_READ | PROT_EXEC;
    }
}

void patch_syscall_stubs(u64 base, const ImageInfo& img, const std::u16string& nt_path) {
    static const bool enabled = [] {
        const char* v = std::getenv("POCKETNT_FAST_SYSCALL");
        return !(v && std::strcmp(v, "0") == 0);
    }();
    if (!enabled) return;
    // Patch only 64-bit AMD64 ntdll.dll / win32u.dll (32-bit WOW64 also enters 64-bit ntdll.dll).
    if (img.machine != IMAGE_FILE_MACHINE_AMD64) return;
    if (!path_ends_with_ci(nt_path, u"\\NTDLL.DLL") && !path_ends_with_ci(nt_path, u"\\WIN32U.DLL"))
        return;

    // Exact Windows 11 x64 24-byte syscall stub:
    //   +00: 4C 8B D1                   mov r10, rcx
    //   +03: B8 <u32 ssn>               mov eax, ssn
    //   +08: F6 04 25 08 03 FE 7F 01    test byte ptr [0x7FFE0308], 1
    //   +16: 75 03                      jne +3
    //   +18: 0F 05                      syscall
    //   +20: C3                         ret
    //   +21: CD 2E                      int 0x2E
    //   +23: C3                         ret
    static constexpr u8 kStubTail[16] = {
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
        0x75, 0x03,
        0x0F, 0x05,
        0xC3,
        0xCD, 0x2E,
        0xC3,
    };

    struct StubInfo {
        u32 ssn = 0;
        bool excluded = false;
    };
    std::map<u64, StubInfo> stubs;
    const u64 img_end = base + img.size_of_image;
    auto& as = AddressSpace::get();

    pe_exports(base, [&](const char* name, u64 va) {
        if (!name || !((name[0] == 'N' && name[1] == 't') || (name[0] == 'Z' && name[1] == 'w')))
            return;
        if (va < base || va + 24 > img_end || !as.readable(va, 24)) return;
        const u8* p = gp<const u8>(va);
        if (p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1 || p[3] != 0xB8) return;
        if (std::memcmp(p + 8, kStubTail, sizeof(kStubTail)) != 0) return;
        u32 ssn = 0;
        std::memcpy(&ssn, p + 4, 4);
        if (ssn >= 0x10000) return;
        auto [it, inserted] = stubs.emplace(va, StubInfo{ssn, false});
        if (is_excluded_fast_syscall(name)) it->second.excluded = true;
    });

    if (stubs.empty()) return;

    // Collect the exact set of pages touched by non-excluded stubs (typically 4 pages for ntdll,
    // 12 pages for win32u) and record each page's original protection before toggling RW.
    std::map<u64, int> page_prots;
    int excluded_cnt = 0;
    for (const auto& [va, info] : stubs) {
        if (info.excluded) {
            ++excluded_cnt;
            continue;
        }
        const u64 p0 = align_down(va + 8, kPage);
        const u64 p1 = align_down(va + 22, kPage);
        for (u64 pg : {p0, p1}) {
            if (page_prots.find(pg) != page_prots.end()) continue;
            MemInfo mi{};
            const int orig = as.query(pg, mi) ? win_to_host_prot(mi.Protect) : (PROT_READ | PROT_EXEC);
            page_prots.emplace(pg, orig);
        }
    }
    if (page_prots.empty()) return;

    // Coalesce contiguous pages for mprotect(RW) and track which ranges succeeded.
    std::set<u64> writable_pages;
    for (auto it = page_prots.begin(); it != page_prots.end();) {
        const u64 run_start = it->first;
        u64 run_end = run_start + kPage;
        auto next = std::next(it);
        while (next != page_prots.end() && next->first == run_end) {
            run_end += kPage;
            ++next;
        }
        if (mprotect(gp<void>(run_start), run_end - run_start, PROT_READ | PROT_WRITE) == 0) {
            for (u64 p = run_start; p < run_end; p += kPage) writable_pages.insert(p);
        }
        it = next;
    }

    // Patch bytes [8..23) in place:
    //   +00..+07: 4C 8B D1 B8 <u32 ssn>   (unchanged -> bind_syscalls() & stub readers keep working!)
    //   +08..+17: 49 BB <u64 trampoline>  (movabs r11, &anynt_sud_fast_syscall)
    //   +18..+20: 41 FF E3                (jmp r11)
    //   +21..+22: 90 90                   (nop; nop)
    //   +23:      C3                      (original ret -> used as g_stub_ret_rip[ssn])
    const u64 tramp = reinterpret_cast<u64>(&anynt_sud_fast_syscall);
    u8 patch[15];
    patch[0] = 0x49;
    patch[1] = 0xBB;
    std::memcpy(patch + 2, &tramp, 8);
    patch[10] = 0x41;
    patch[11] = 0xFF;
    patch[12] = 0xE3;
    patch[13] = 0x90;
    patch[14] = 0x90;

    int patched = 0;
    for (const auto& [va, info] : stubs) {
        if (info.excluded) continue;
        const u64 p0 = align_down(va + 8, kPage);
        const u64 p1 = align_down(va + 22, kPage);
        if (!writable_pages.count(p0) || !writable_pages.count(p1)) continue;
        std::memcpy(gp<u8>(va + 8), patch, sizeof(patch));
        u64 expected = 0;
        g_stub_ret_rip[info.ssn].compare_exchange_strong(expected, va + 23, std::memory_order_release);
        ++patched;
    }

    // Restore original page protections (RX).
    for (auto it = page_prots.begin(); it != page_prots.end();) {
        if (!writable_pages.count(it->first)) {
            ++it;
            continue;
        }
        const u64 run_start = it->first;
        const int prot = it->second;
        u64 run_end = run_start + kPage;
        auto next = std::next(it);
        while (next != page_prots.end() && next->first == run_end && next->second == prot &&
               writable_pages.count(next->first)) {
            run_end += kPage;
            ++next;
        }
        mprotect(gp<void>(run_start), run_end - run_start, prot);
        it = next;
    }

    PN_INFO("[trap-x64-sud] hotpatched %d/%zu x64 syscall stubs in %s (%d excluded, %zu pages)",
            patched, stubs.size(), narrow(nt_path).c_str(), excluded_cnt, writable_pages.size());
}

}  // namespace pn

extern "C" void anynt_cpp_fast_syscall(pn::u32 ssn, pn::FastFrame* f, pn::SignalTls* tls) {
    using namespace pn;
    ucontext_t uc;

    auto* g = uc.uc_mcontext.gregs;
    g[REG_R8]      = static_cast<greg_t>(f->r8);
    g[REG_R9]      = static_cast<greg_t>(f->r9);
    g[REG_R10]     = static_cast<greg_t>(f->r10);
    g[REG_R11]     = 0;
    g[REG_R12]     = static_cast<greg_t>(f->r12);
    g[REG_R13]     = static_cast<greg_t>(f->r13);
    g[REG_R14]     = static_cast<greg_t>(f->r14);
    g[REG_R15]     = static_cast<greg_t>(f->r15);
    g[REG_RDI]     = static_cast<greg_t>(f->rdi);
    g[REG_RSI]     = static_cast<greg_t>(f->rsi);
    g[REG_RBP]     = static_cast<greg_t>(f->rbp);
    g[REG_RBX]     = static_cast<greg_t>(f->rbx);
    g[REG_RDX]     = static_cast<greg_t>(f->rdx);
    g[REG_RAX]     = static_cast<greg_t>(ssn);
    g[REG_RCX]     = static_cast<greg_t>(f->r10);
    g[REG_RSP]     = static_cast<greg_t>(f->rsp);
    g[REG_RIP]     = static_cast<greg_t>(g_stub_ret_rip[ssn & 0xFFFFu].load(std::memory_order_relaxed));
    g[REG_EFL]     = static_cast<greg_t>(x64abi::kDefaultEFlags);
    g[REG_CSGSFS]  = static_cast<greg_t>(x64abi::kSegCs);
    g[REG_ERR]     = 0;
    g[REG_TRAPNO]  = 0;
    g[REG_OLDMASK] = 0;
    g[REG_CR2]     = 0;

    // Assembly saved cwd, mxcsr, and xmm6..xmm15 directly into f->fp (FXSAVE ABI layout).
    f->fp.swd = 0;
    f->fp.ftw = 0;
    f->fp.fop = 0;
    f->fp.mxcr_mask = 0xFFFFu;
    uc.uc_mcontext.fpregs = &f->fp;

    Thread* th = t_self;
    if (th) th->in_call.store(&uc, std::memory_order_release);
    Call c{&uc, th};
    dispatch_syscall(ssn, c);
    if (x64_stopped()) x64_park();
    bool redirected = c.replaced;
    if (th) {
        th->in_call.store(nullptr);
        if (th->control.load(std::memory_order_acquire)) {
            if (x64_obey(th, &uc)) redirected = true;
        }
    }
    if (__builtin_expect(redirected, 0)) {
        // Execution was redirected (deliver_apc / SetThreadContext while suspended in syscall).
        // Keep tls->fast_sp unchanged so this host stack frame is reclaimed on the next fast call.
        EnterX64 enter{};
        enter.rax = static_cast<u64>(g[REG_RAX]);
        enter.rbx = static_cast<u64>(g[REG_RBX]);
        enter.rcx = static_cast<u64>(g[REG_RCX]);
        enter.rdx = static_cast<u64>(g[REG_RDX]);
        enter.rsi = static_cast<u64>(g[REG_RSI]);
        enter.rdi = static_cast<u64>(g[REG_RDI]);
        enter.rbp = static_cast<u64>(g[REG_RBP]);
        enter.rsp = static_cast<u64>(g[REG_RSP]);
        enter.r8  = static_cast<u64>(g[REG_R8]);
        enter.r9  = static_cast<u64>(g[REG_R9]);
        enter.r10 = static_cast<u64>(g[REG_R10]);
        enter.r11 = static_cast<u64>(g[REG_R11]);
        enter.r12 = static_cast<u64>(g[REG_R12]);
        enter.r13 = static_cast<u64>(g[REG_R13]);
        enter.r14 = static_cast<u64>(g[REG_R14]);
        enter.r15 = static_cast<u64>(g[REG_R15]);
        enter.rip = static_cast<u64>(g[REG_RIP]);
        enter.selector_ptr = tls->sud_selector;
        enter.mxcsr = f->fp.mxcsr ? f->fp.mxcsr : x64abi::kDefaultMxCsr;
        enter.is_wow = tls->is_wow;
        enter.teb64 = tls->teb64;
        enter.teb32 = tls->teb32;
        enter.fast_sp_slot = nullptr;
        enter.xmm_ptr = f->fp._xmm;
        // Mask out TF (0x100) so popfq inside anynt_enter_x64 cannot trigger a host SIGTRAP.
        enter.rflags = (static_cast<u64>(g[REG_EFL]) & (x64abi::kUserEFlagsMask & ~0x100u)) |
                       x64abi::kDefaultEFlags;
        enter.fcw = f->fp.cwd ? f->fp.cwd : x64abi::kDefaultFpCw;
        anynt_enter_x64(&enter);
    }
    f->rax = static_cast<u64>(g[REG_RAX]);
}

extern "C" void anynt_cpp_sigsys(int, siginfo_t* si, ucontext_t* uc, pn::u64) {
    using namespace pn;
    Thread* th = t_self;
    if (th) th->in_call.store(uc);
    const u32 ssn = static_cast<u32>(si && si->si_code == SYS_USER_DISPATCH
                                         ? si->si_syscall
                                         : uc->uc_mcontext.gregs[REG_RAX]);
    Call c{uc, th};
    dispatch_syscall(ssn, c);
    if (x64_stopped()) x64_park();
    if (th) {
        th->in_call.store(nullptr);
        if (th->control.load(std::memory_order_acquire)) x64_obey(th, uc);
    }
}

extern "C" void anynt_cpp_fault(int sig, siginfo_t* si, ucontext_t* uc, pn::u64 prev_sel) {
    using namespace pn;
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    const u64 fault_addr = reinterpret_cast<u64>(si ? si->si_addr : nullptr);
    const u64 err = static_cast<u64>(uc->uc_mcontext.gregs[REG_ERR]);
    const u64 trapno = static_cast<u64>(uc->uc_mcontext.gregs[REG_TRAPNO]);

    if (!in_guest_code(rip, prev_sel)) {
        if (sig == SIGSEGV) {
            const StackGrowth grown = grow_stack(fault_addr);
            if (grown == StackGrowth::Done || grown == StackGrowth::Overflow) return;
            if (AddressSpace::get().commit_extended_view(fault_addr)) return;
        }
        const u64 base = reinterpret_cast<u64>(&__executable_start);
        logf("[crash] host %s (si_code=%d trap=%llu err=%llx) addr=%llx rip=%llx (off %llx) rsp=%llx cs=%x on thread %d",
             strsignal(sig), si ? si->si_code : 0, (unsigned long long)trapno,
             (unsigned long long)err, (unsigned long long)fault_addr,
             (unsigned long long)rip, (unsigned long long)(rip >= base ? rip - base : rip),
             (unsigned long long)uc->uc_mcontext.gregs[REG_RSP], uc_cs(uc), static_cast<int>(gettid()));
        log_own_stack(uc);
        _exit(128 + sig);
    }

    // #GP faults in guest code: wow64cpu.dll `mov fs, 0x53` or software INT 0x29 / 0x2C / 0x2D.
    if (sig == SIGSEGV && ((si && si->si_code == SI_KERNEL) || trapno == 13)) {
        if (g_wow) {
            if (const u32 skip = match_mov_fs_insn(rip)) {
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip + skip);
                return;
            }
        }
        if (AddressSpace::get().readable(rip, 2)) {
            const u8* insn = gp<const u8>(rip);
            if (insn[0] == 0xCD && (insn[1] == 0x29 || insn[1] == 0x2C || insn[1] == 0x2D)) {
                const u8 vec = insn[1];
                if (vec == 0x29) {
                    const u64 code = static_cast<u64>(uc->uc_mcontext.gregs[REG_RCX]);
                    logf("[fastfail] code %llu at rip=%s on thread %d",
                         (unsigned long long)code, debug_format_address(rip).c_str(), static_cast<int>(gettid()));
                    dump_state(uc, 0);
                    exit_process(0xC0000409u);
                }
                ExceptionRecord rec{};
                rec.ExceptionAddress = rip;
                if (vec == 0x2C) {
                    rec.ExceptionCode = 0xC0000420u;
                } else {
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

    const StackGrowth grown = (sig == SIGSEGV && si && si->si_code == SEGV_ACCERR)
                                  ? grow_stack(fault_addr)
                                  : StackGrowth::None;
    if (grown == StackGrowth::Done) return;
    if (sig == SIGSEGV && grown == StackGrowth::None && AddressSpace::get().commit_extended_view(fault_addr))
        return;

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
            const u64 kind = (err & 0x10) ? 8ull : ((err & 0x02) ? 1ull : 0ull);
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = kind;
            rec.ExceptionInformation[1] = fault_addr;
            if (g_verbose >= 1) {
                logf("[exception] %s (%s %llx) at rip=%s (cs=%x)",
                     rec.ExceptionCode == st::STACK_OVERFLOW ? "stack overflow"
                     : rec.ExceptionCode == st::GUARD_PAGE_VIOLATION ? "guard page"
                     : rec.ExceptionCode == st::DATATYPE_MISALIGNMENT ? "unaligned"
                     : "access violation",
                     kind == 1 ? "write" : kind == 8 ? "execute" : "read",
                     (unsigned long long)fault_addr, debug_format_address(rip).c_str(), uc_cs(uc));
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
                logf("[exception] illegal instruction at rip=%s (cs=%x)",
                     debug_format_address(rip).c_str(), uc_cs(uc));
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
                uc->uc_mcontext.gregs[REG_EFL] &= ~static_cast<greg_t>(0x100ull);
            } else if (rip > 0 && AddressSpace::get().readable(rip - 1, 1) && *gp<u8>(rip - 1) == 0xCC) {
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(rip - 1);
                rec.ExceptionAddress = rip - 1;
            }
            rec.NumberParameters = 1;
            if (g_verbose >= 1)
                logf("[exception] trap (%08x) at rip=%s (cs=%x)", rec.ExceptionCode,
                     debug_format_address(rec.ExceptionAddress).c_str(), uc_cs(uc));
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

extern "C" void anynt_cpp_stop(int, siginfo_t*, ucontext_t* uc, pn::u64 prev_sel) {
    using namespace pn;
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    const bool in_program = in_guest_code(rip, prev_sel);
    if (process().exiting.load(std::memory_order_relaxed)) g_x64_stop_seen.fetch_add(1);
    if (!in_program) return;
    if (x64_stopped()) x64_park();
    if (t_self && t_self->control.load(std::memory_order_acquire)) x64_obey(t_self, uc);
}

extern "C" void anynt_cpp_report(int, siginfo_t*, ucontext_t* uc, pn::u64 prev_sel) {
    using namespace pn;
    const int e = errno;
    const u64 rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    if (in_guest_code(rip, prev_sel)) {
        logf("[session] thread %d in guest rip=%s rsp=%llx cs=%x", static_cast<int>(gettid()),
             debug_format_address(rip).c_str(),
             static_cast<unsigned long long>(uc->uc_mcontext.gregs[REG_RSP]), uc_cs(uc));
    } else {
        log_own_stack(uc);
    }
    errno = e;
}

namespace pn {

// ---- raw rt_sigaction installer -------------------------------------------------------------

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
    install_signal(SIGUSR2, anynt_sig_report, SA_RESTART);
}

void trap_init() {
    if (!(getauxval(AT_HWCAP2) & HWCAP2_FSGSBASE))
        fatal("native x86_64 AnyNT requires CPU/kernel FSGSBASE support (Linux >= 5.9 on Ivy Bridge+ / Zen+)");

    init_stack_pool();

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

    install_signal(SIGSYS, anynt_sig_sigsys);
    trap_report_init();
    install_signal(SIGUSR1, anynt_sig_stop, SA_RESTART);
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE})
        install_signal(s, anynt_sig_fault);

    const u64 allow_start = reinterpret_cast<u64>(&anynt_sud_allow_start);
    const u64 allow_len = reinterpret_cast<u64>(&anynt_sud_allow_end) - allow_start;
    PN_INFO("[trap-x64-sud] native x86_64 SUD+FSGSBASE ready: %zu host code ranges, allow [%llx, +%llx), stack pool [%llx..%llx)",
            g_host_text.size(), (unsigned long long)allow_start, (unsigned long long)allow_len,
            (unsigned long long)anynt_stack_pool_base, (unsigned long long)anynt_stack_pool_end);
}

void trap_thread_init(Thread* th) {
    t_host_fsbase = read_fsbase();
    void* slot = alloc_signal_slot(th);
    if (!slot) fatal("signal stack pool exhausted");
    set_signal_stack(slot);
    th->altstack = slot;
    *gp<u64>(th->teb + kTebSignalTlsOffset) = reinterpret_cast<u64>(slot);

    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, th->teb) != 0)
        fatal("arch_prctl(ARCH_SET_GS, %llx) failed: %s", (unsigned long long)th->teb, strerror(errno));

    t_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    const u64 allow_start = reinterpret_cast<u64>(&anynt_sud_allow_start);
    const u64 allow_len = reinterpret_cast<u64>(&anynt_sud_allow_end) - allow_start;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, allow_start, allow_len, &t_sud_selector) != 0)
        fatal("PR_SET_SYSCALL_USER_DISPATCH failed: %s (requires Linux >= 5.11)", strerror(errno));
}

// ---- thread execution -----------------------------------------------------------------------

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    trap_thread_init(th);

    u64 ctx_addr = 0, entry_rsp = 0;
    x64_write_initial_context(ctx, ctx_addr, entry_rsp);

    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        auto* tls = static_cast<SignalTls*>(th->altstack);
        EnterX64 enter{};
        enter.rcx = ctx_addr;
        enter.rdx = g_ntdll.base;
        enter.r8 = 0;
        enter.rsp = entry_rsp;
        enter.rip = g_ntdll.LdrInitializeThunk;
        enter.selector_ptr = &t_sud_selector;
        enter.mxcsr = x64abi::kDefaultMxCsr;
        enter.is_wow = g_wow ? 1u : 0u;
        enter.teb64 = th->teb;
        enter.teb32 = g_wow ? (th->teb + kWowTeb) : 0;
        enter.fast_sp_slot = tls ? &tls->fast_sp : nullptr;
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

    x64_cleanup_thread_common(th);

    const bool main_thread = gettid() == getpid();
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    stack_t ss{};
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, nullptr);
    free_signal_slot(th->altstack);
    th->altstack = nullptr;
    for (void* s : th->callout_stacks) free_signal_slot(s);
    th->callout_stacks.clear();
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

}  // namespace pn
