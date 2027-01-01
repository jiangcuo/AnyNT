// Windows x64 guest execution & trap backend for LoongArch64 + embedded Box64 (LBT).
//
// Shared x64 ABI, WOW64 dual-stack growth, thread registry, and thread-control logic live in
// arch/x64_common.{hpp,cpp}. This file contains ONLY the Box64-specific execution engine hooks.
#include "../x64_common.hpp"

#include <pthread.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "box64_cpu.h"

#include "../../boot.hpp"
#include "../../debug.hpp"
#include "../../ke.hpp"
#include "../../log.hpp"
#include "../../syscall.hpp"
#include "../../trap.hpp"
#include "../../vm.hpp"
#include "../../win32k/session.hpp"

namespace pn {

static std::atomic<bool> g_box64_ready{false};

// ---- Box64 VM synchronization hooks ---------------------------------------------------------

void vm_notify_protect(u64 addr, u64 size, int host_prot) {
    if (!g_box64_ready.load(std::memory_order_acquire) || !size) return;
    box64_cpu_mem_protect(addr, size, host_prot);
}

void vm_notify_unmap(u64 addr, u64 size) {
    if (!g_box64_ready.load(std::memory_order_acquire) || !size) return;
    box64_cpu_mem_unmap(addr, size);
}

void vm_notify_invalidate(u64 addr, u64 size) {
    if (!g_box64_ready.load(std::memory_order_acquire) || !size) return;
    box64_cpu_invalidate_range(addr, size);
}

void about_to_write(u64 addr, u64 len) {
    if (!g_box64_ready.load(std::memory_order_acquire) || !len) return;
    box64_cpu_prepare_host_write(addr, len);
}

void patch_syscall_stubs(u64, const ImageInfo&, const std::u16string&) {}

// ---- Backend hooks called by x64_common.cpp -------------------------------------------------

bool x64_backend_request_stop(Thread& th) {
    if (!th.emu) return false;
    box64_cpu_request_stop(th.emu, th.host_tid);
    return true;
}

void x64_backend_prepare_exit() {}

void x64_backend_on_thread_start(Thread* th) {
    th->host_tid = static_cast<int>(gettid());
}

size_t x64_backend_host_stack_size() {
    return 2 * 1024 * 1024;  // generous host stack for Box64 DynaRec + nested callbacks
}

// ---- Call accessors (Windows x64 syscall ABI via Box64) -------------------------------------

u64 Call::sp() const {
    return box64_cpu_get_reg(uc, BOX64_REG_RSP);
}

u64 Call::arg(int i) const {
    switch (i) {
        case 0: return box64_cpu_get_reg(uc, BOX64_REG_R10);
        case 1: return box64_cpu_get_reg(uc, BOX64_REG_RDX);
        case 2: return box64_cpu_get_reg(uc, BOX64_REG_R8);
        case 3: return box64_cpu_get_reg(uc, BOX64_REG_R9);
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
    box64_cpu_set_reg(uc, BOX64_REG_RAX, val);
}

u64 Call::frame_pointer() const {
    return box64_cpu_get_reg(uc, BOX64_REG_RBP);
}

u64 Call::return_address() const {
    const u64 s = sp();
    return AddressSpace::get().readable(s, 8) ? *gp<u64>(s) : 0;
}

// ---- register / CONTEXT conversion ----------------------------------------------------------

void context_from_uc(const TrapContext* ucc, Context& c) {
    x64_init_default_context(c);
    if (!ucc) return;
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(const_cast<TrapContext*>(ucc), &r);
    c.Rax = r.gpr[BOX64_REG_RAX];
    c.Rcx = r.gpr[BOX64_REG_RCX];
    c.Rdx = r.gpr[BOX64_REG_RDX];
    c.Rbx = r.gpr[BOX64_REG_RBX];
    c.Rsp = r.gpr[BOX64_REG_RSP];
    c.Rbp = r.gpr[BOX64_REG_RBP];
    c.Rsi = r.gpr[BOX64_REG_RSI];
    c.Rdi = r.gpr[BOX64_REG_RDI];
    c.R8  = r.gpr[BOX64_REG_R8];
    c.R9  = r.gpr[BOX64_REG_R9];
    c.R10 = r.gpr[BOX64_REG_R10];
    c.R11 = r.gpr[BOX64_REG_R11];
    c.R12 = r.gpr[BOX64_REG_R12];
    c.R13 = r.gpr[BOX64_REG_R13];
    c.R14 = r.gpr[BOX64_REG_R14];
    c.R15 = r.gpr[BOX64_REG_R15];
    c.Rip = r.rip;
    c.EFlags = static_cast<u32>((r.rflags & x64abi::kUserEFlagsMask) | x64abi::kDefaultEFlags);
    c.MxCsr = r.mxcsr ? r.mxcsr : x64abi::kDefaultMxCsr;
    c.FltMxCsr = c.MxCsr;
    c.ControlWord = r.fp_cw ? r.fp_cw : x64abi::kDefaultFpCw;
    c.StatusWord = r.fp_sw;
    c.TagWord = static_cast<u8>(r.fp_tw);
    for (int i = 0; i < 16; ++i) {
        c.Xmm[i].lo = r.xmm[i].lo;
        c.Xmm[i].hi = r.xmm[i].hi;
    }
    c.SegCs = (r.seg_cs == x64abi::kSegCs32) ? x64abi::kSegCs32 : x64abi::kSegCs;
    c.SegDs = x64abi::kSegDs;
    c.SegEs = x64abi::kSegEs;
    c.SegFs = x64abi::kSegFs;
    c.SegGs = x64abi::kSegGs;
    c.SegSs = x64abi::kSegSs;
}

void context_to_uc(const Context& c, TrapContext* uc) {
    if (!uc) return;
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(uc, &r);
    const u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        r.gpr[BOX64_REG_RAX] = c.Rax;
        r.gpr[BOX64_REG_RCX] = c.Rcx;
        r.gpr[BOX64_REG_RDX] = c.Rdx;
        r.gpr[BOX64_REG_RBX] = c.Rbx;
        r.gpr[BOX64_REG_RBP] = c.Rbp;
        r.gpr[BOX64_REG_RSI] = c.Rsi;
        r.gpr[BOX64_REG_RDI] = c.Rdi;
        r.gpr[BOX64_REG_R8]  = c.R8;
        r.gpr[BOX64_REG_R9]  = c.R9;
        r.gpr[BOX64_REG_R10] = c.R10;
        r.gpr[BOX64_REG_R11] = c.R11;
        r.gpr[BOX64_REG_R12] = c.R12;
        r.gpr[BOX64_REG_R13] = c.R13;
        r.gpr[BOX64_REG_R14] = c.R14;
        r.gpr[BOX64_REG_R15] = c.R15;
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        r.gpr[BOX64_REG_RSP] = c.Rsp;
        r.rip = c.Rip;
        r.rflags = (r.rflags & ~u64{x64abi::kUserEFlagsMask}) |
                   (c.EFlags & x64abi::kUserEFlagsMask) | x64abi::kDefaultEFlags;
        r.seg_cs = (g_wow && c.SegCs == x64abi::kSegCs32) ? x64abi::kSegCs32 : x64abi::kSegCs;
    } else {
        r.seg_cs = (g_wow && r.seg_cs == x64abi::kSegCs32) ? x64abi::kSegCs32 : x64abi::kSegCs;
    }
    if ((fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
        for (int i = 0; i < 16; ++i) {
            r.xmm[i].lo = c.Xmm[i].lo;
            r.xmm[i].hi = c.Xmm[i].hi;
        }
        r.mxcsr = c.MxCsr ? c.MxCsr : (c.FltMxCsr ? c.FltMxCsr : x64abi::kDefaultMxCsr);
        r.fp_cw = c.ControlWord ? c.ControlWord : x64abi::kDefaultFpCw;
        r.fp_sw = c.StatusWord;
    }
    r.seg_ds = x64abi::kSegDs;
    r.seg_es = x64abi::kSegEs;
    r.seg_fs = x64abi::kSegFs;
    r.seg_gs = x64abi::kSegGs;
    r.seg_ss = x64abi::kSegSs;
    box64_cpu_set_regs(uc, &r);
}

void dump_state(TrapContext* uc, u64 addr) {
    if (!uc) return;
    Context ctx;
    context_from_uc(uc, ctx);
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(uc, &r);
    x64_dump_context(ctx, addr, r.gs_base);
}

// ---- exceptions & APCs ----------------------------------------------------------------------

void raise_exception(TrapContext* uc, const ExceptionRecord& rec) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = 0;
    if (!x64_write_exception_frame(ctx, rec, sp)) {
        logf("[exception] %08x at %s: no room on the stack (rsp=%llx), terminating",
             rec.ExceptionCode, debug_format_address(rec.ExceptionAddress).c_str(),
             (unsigned long long)ctx.Rsp);
        dump_state(uc, rec.ExceptionAddress);
        exit_process(rec.ExceptionCode);
    }
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(uc, &r);
    r.seg_cs = x64abi::kSegCs;  // KiUserExceptionDispatcher always runs in 64-bit mode
    r.gpr[BOX64_REG_RSP] = sp;
    r.rip = g_ntdll.KiUserExceptionDispatcher;
    r.rflags &= ~0x500ull;
    box64_cpu_set_regs(uc, &r);
}

bool deliver_apc(TrapContext* uc, u64 status_for_rax) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = 0;
    if (!x64_prepare_apc_frame(ctx, status_for_rax, sp)) return false;
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(uc, &r);
    r.seg_cs = x64abi::kSegCs;
    r.gpr[BOX64_REG_RSP] = sp;
    r.rip = g_ntdll.KiUserApcDispatcher;
    r.rflags &= ~0x500ull;
    box64_cpu_set_regs(uc, &r);
    return true;
}

// ---- user-mode callbacks & guest_call -------------------------------------------------------

struct Thread::Callout {
    std::vector<u8> out;
    NTSTATUS status = st::SUCCESS;
};

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    TrapContext* emu = c.uc;
    if (!th || !emu || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    if (th->callouts.size() >= 64) return st::STACK_OVERFLOW;

    box64_cpu_regs_t saved{};
    box64_cpu_get_regs(emu, &saved);

    u64 sp = 0;
    NTSTATUS s = x64_write_callback_frame(saved.rip, saved.seg_cs, saved.rflags,
                                          saved.gpr[BOX64_REG_RSP], saved.seg_ss,
                                          api, in, len, sp);
    if (!nt_success(s)) return s;

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    box64_cpu_regs_t cb = saved;
    cb.gpr[BOX64_REG_RSP] = sp;
    cb.rip = g_ntdll.KiUserCallbackDispatcher;
    cb.rflags = (cb.rflags & ~0x400ull) | x64abi::kDefaultEFlags;
    cb.seg_cs = x64abi::kSegCs;
    box64_cpu_set_regs(emu, &cb);

    box64_cpu_run(emu);

    box64_cpu_set_regs(emu, &saved);
    th->in_call.store(prev_call);
    win32k::user_relock(locked);
    th->callouts.pop_back();

    if (out) *out = std::move(co.out);
    return co.status;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    TrapContext* emu = c.uc;
    if (!th || !emu || !fn) return 0;
    if (th->callouts.size() >= 64) return 0;

    box64_cpu_regs_t saved{};
    box64_cpu_get_regs(emu, &saved);

    const size_t nargs = args.size();
    const size_t stack_args = nargs > 4 ? nargs - 4 : 0;
    const u64 need = align_up(0x100 + stack_args * 8, 16);
    const u64 sp = align_down(saved.gpr[BOX64_REG_RSP] - need, 16) - 8;
    if (!AddressSpace::get().writable(sp, need)) return 0;

    std::memset(gp<void>(sp), 0, 0x28 + stack_args * 8);
    *gp<u64>(sp) = x64_guest_return_stub();

    box64_cpu_regs_t gc = saved;
    gc.gpr[BOX64_REG_RSP] = sp;
    gc.rip = fn;
    gc.rflags = (gc.rflags & ~0x400ull) | x64abi::kDefaultEFlags;
    gc.seg_cs = x64abi::kSegCs;

    size_t idx = 0;
    for (u64 a : args) {
        if (idx == 0) gc.gpr[BOX64_REG_RCX] = a;
        else if (idx == 1) gc.gpr[BOX64_REG_RDX] = a;
        else if (idx == 2) gc.gpr[BOX64_REG_R8] = a;
        else if (idx == 3) gc.gpr[BOX64_REG_R9] = a;
        else *gp<u64>(sp + 0x28 + (idx - 4) * 8) = a;
        ++idx;
    }

    Thread::Callout co;
    th->callouts.push_back(&co);
    const u32 locked = win32k::user_unlock_all();
    TrapContext* prev_call = th->in_call.exchange(nullptr);

    box64_cpu_set_regs(emu, &gc);
    box64_cpu_run(emu);

    box64_cpu_set_regs(emu, &saved);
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
    c.replaced = true;
    box64_cpu_set_quit(c.uc, 1);
    return st::SUCCESS;
}

// ---- Box64 callbacks ------------------------------------------------------------------------

static void on_box64_syscall(void* emu, void* user_data) {
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    if (th) th->in_call.store(emu);
    const u32 ssn = static_cast<u32>(box64_cpu_get_reg(emu, BOX64_REG_RAX));
    Call c{emu, th};
    dispatch_syscall(ssn, c);
    if (x64_stopped()) x64_park();
    if (th) {
        th->in_call.store(nullptr);
        if (th->control.load(std::memory_order_acquire)) x64_obey(th, emu);
    }
}

static void on_box64_stop(void* emu, void* user_data) {
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    if (x64_stopped()) x64_park();
    if (th && th->control.load(std::memory_order_acquire)) x64_obey(th, emu);
}

static int on_box64_fault(void* emu, int sig, void* siginfo_v, void* ucontext,
                          uint64_t fault_addr, void* user_data) {
    (void)user_data;
    auto* si = static_cast<siginfo_t*>(siginfo_v);

    if (!emu || !box64_cpu_in_guest(emu)) {
        if (sig == SIGSEGV) {
            const StackGrowth grown = grow_stack(fault_addr);
            if (grown == StackGrowth::Done || grown == StackGrowth::Overflow)
                return BOX64_FAULT_RETRY;
            if (AddressSpace::get().commit_extended_view(fault_addr))
                return BOX64_FAULT_RETRY;
        }
        logf("[crash] host %s at addr=%llx on thread %d",
             strsignal(sig), (unsigned long long)fault_addr, static_cast<int>(gettid()));
        return BOX64_FAULT_UNHANDLED;
    }

    const u64 rip = box64_cpu_get_rip(emu);

    if (sig == SIGSEGV && !ucontext && si && si->si_errno == BOX64_FAULT_INT_ERRNO) {
        const int vec = si->si_code;
        if (vec == 0x29) {
            const u64 code = box64_cpu_get_reg(emu, BOX64_REG_RCX);
            logf("[fastfail] code %llu at rip=%s on thread %d",
                 (unsigned long long)code, debug_format_address(rip).c_str(), static_cast<int>(gettid()));
            dump_state(emu, 0);
            exit_process(0xC0000409u);
        }
        ExceptionRecord rec{};
        rec.ExceptionAddress = rip;
        if (vec == 0x2C) {
            rec.ExceptionCode = 0xC0000420u;
        } else if (vec == 0x2D) {
            rec.ExceptionCode = st::BREAKPOINT;
            rec.NumberParameters = 1;
        } else {
            rec.ExceptionCode = st::ACCESS_VIOLATION;
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = 0;
            rec.ExceptionInformation[1] = fault_addr;
        }
        if (!g_ntdll.KiUserExceptionDispatcher) {
            logf("[crash] software int 0x%x at %s before ntdll ready", vec, debug_format_address(rip).c_str());
            dump_state(emu, 0);
            exit_process(rec.ExceptionCode);
        }
        raise_exception(emu, rec);
        return BOX64_FAULT_REDIRECT;
    }

    const StackGrowth grown = (sig == SIGSEGV) ? grow_stack(fault_addr) : StackGrowth::None;
    if (grown == StackGrowth::Done) return BOX64_FAULT_RETRY;
    if (sig == SIGSEGV && grown == StackGrowth::None && AddressSpace::get().commit_extended_view(fault_addr))
        return BOX64_FAULT_RETRY;

    // Multi-threaded Box64 PROT_DYNAREC write-fault race for .NET/PowerShell.
    if (sig == SIGSEGV && grown == StackGrowth::None &&
        box64_cpu_fault_access_type(emu, sig, siginfo_v, ucontext, fault_addr) == BOX64_ACCESS_WRITE &&
        AddressSpace::get().writable(fault_addr, 1)) {
        static thread_local u64 t_retry_rip = 0, t_retry_addr = 0;
        static thread_local int t_retry_count = 0;
        if (t_retry_rip == rip && t_retry_addr == fault_addr) {
            ++t_retry_count;
        } else {
            t_retry_rip = rip;
            t_retry_addr = fault_addr;
            t_retry_count = 1;
        }
        if (t_retry_count <= 4) {
            box64_cpu_prepare_host_write(fault_addr, 1);
            return BOX64_FAULT_RETRY;
        }
    }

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
            const int kind = box64_cpu_fault_access_type(emu, sig, siginfo_v, ucontext, fault_addr);
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = static_cast<u64>(kind);
            rec.ExceptionInformation[1] = fault_addr;
            if (g_verbose >= 1) {
                logf("[exception] %s (%s %llx) at rip=%s",
                     rec.ExceptionCode == st::STACK_OVERFLOW ? "stack overflow"
                     : rec.ExceptionCode == st::GUARD_PAGE_VIOLATION ? "guard page"
                     : rec.ExceptionCode == st::DATATYPE_MISALIGNMENT ? "unaligned"
                     : "access violation",
                     kind == BOX64_ACCESS_WRITE ? "write" : kind == BOX64_ACCESS_EXEC ? "execute" : "read",
                     (unsigned long long)fault_addr, debug_format_address(rip).c_str());
            }
            if (g_verbose >= 2) dump_state(emu, fault_addr);
            break;
        }
        case SIGILL:
            rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            if (g_verbose >= 1) {
                logf("[exception] illegal instruction at rip=%s", debug_format_address(rip).c_str());
                dump_state(emu, 0);
            }
            break;
        case SIGFPE:
            rec.ExceptionCode = (si && si->si_code == FPE_INTOVF) ? 0xC0000095u : st::INTEGER_DIVIDE_BY_ZERO;
            if (g_verbose >= 1)
                logf("[exception] SIGFPE (code %d) at rip=%s", si ? si->si_code : 0, debug_format_address(rip).c_str());
            break;
        case SIGTRAP:
            rec.ExceptionCode = (si && si->si_code == TRAP_TRACE) ? st::SINGLE_STEP : st::BREAKPOINT;
            if (rec.ExceptionCode == st::BREAKPOINT && rip > 0 &&
                AddressSpace::get().readable(rip - 1, 1) && *gp<u8>(rip - 1) == 0xCC) {
                box64_cpu_set_rip(emu, rip - 1);
                rec.ExceptionAddress = rip - 1;
            }
            rec.NumberParameters = 1;
            break;
        default:
            return BOX64_FAULT_UNHANDLED;
    }

    if (!g_ntdll.KiUserExceptionDispatcher) {
        logf("[crash] %08x at %s before KiUserExceptionDispatcher is ready",
             rec.ExceptionCode, debug_format_address(rip).c_str());
        dump_state(emu, fault_addr);
        exit_process(rec.ExceptionCode);
    }
    raise_exception(emu, rec);
    return BOX64_FAULT_REDIRECT;
}

// ---- initialization & reporting -------------------------------------------------------------

extern "C" char __executable_start;

void trap_report_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = [](int, siginfo_t*, void* ucv) {
        int e = errno;
        auto* uc = static_cast<ucontext_t*>(ucv);
        const u64 base = reinterpret_cast<u64>(&__executable_start);
        const u64 pc = uc ? static_cast<u64>(uc->uc_mcontext.__pc) : 0;
        const u64 ra = uc ? static_cast<u64>(uc->uc_mcontext.__gregs[1]) : 0;
        void* emu = box64_cpu_current_emu();
        if (emu) {
            u64 rip = box64_cpu_get_rip(emu);
            logf("[session] thread %d host pc=%llx (off %llx) ra=%llx (off %llx) in_guest=%d guest rip=%llx",
                 static_cast<int>(gettid()), (unsigned long long)pc, (unsigned long long)(pc - base),
                 (unsigned long long)ra, (unsigned long long)(ra - base), box64_cpu_in_guest(emu),
                 (unsigned long long)rip);
        } else {
            logf("[session] thread %d in kernel host pc=%llx (off %llx) ra=%llx (off %llx)",
                 static_cast<int>(gettid()), (unsigned long long)pc, (unsigned long long)(pc - base),
                 (unsigned long long)ra, (unsigned long long)(ra - base));
        }
        errno = e;
    };
    sigaction(SIGUSR2, &sa, nullptr);
}

void trap_init() {
    int use_dynarec = 1;
    if (const char* env = std::getenv("POCKETNT_BOX64_DYNAREC"))
        use_dynarec = std::atoi(env) != 0 ? 1 : 0;
    int strongmem = 1;
    if (const char* env = std::getenv("POCKETNT_BOX64_STRONGMEM"))
        strongmem = std::atoi(env);
    int log_level = 0;
    if (const char* env = std::getenv("POCKETNT_BOX64_LOG"))
        log_level = std::atoi(env);

    setenv("BOX64_DYNAREC_FASTNAN", "0", 0);
    if (box64_cpu_init(use_dynarec, strongmem, log_level) != 0)
        fatal("box64_cpu_init failed (dynarec=%d, strongmem=%d)", use_dynarec, strongmem);

    box64_cpu_set_syscall_handler(on_box64_syscall);
    box64_cpu_set_fault_handler(on_box64_fault);
    box64_cpu_set_stop_handler(on_box64_stop);
    g_box64_ready.store(true, std::memory_order_release);

    trap_report_init();
    PN_INFO("[trap-box64] Box64 ready: dynarec=%d (requested=%d), lbt=%d, strongmem=%d",
            box64_cpu_get_dynarec_enabled(), use_dynarec, box64_cpu_has_lbt(), strongmem);
}

void trap_thread_init(Thread* th) {
    th->host_tid = static_cast<int>(gettid());
    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);
}

// ---- thread execution -----------------------------------------------------------------------

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    trap_thread_init(th);

    u64 ctx_addr = 0, entry_rsp = 0;
    x64_write_initial_context(ctx, ctx_addr, entry_rsp);

    void* emu = box64_cpu_create_thread(entry_rsp, th->teb, th);
    if (!emu) fatal("box64_cpu_create_thread failed for thread %llu", (unsigned long long)th->tid);

    {
        std::lock_guard lk(wait_mutex());
        th->emu = emu;
    }

    box64_cpu_regs_t init{};
    box64_cpu_get_regs(emu, &init);
    init.gpr[BOX64_REG_RCX] = ctx_addr;
    init.gpr[BOX64_REG_RDX] = g_ntdll.base;
    init.gpr[BOX64_REG_R8] = 0;
    init.gpr[BOX64_REG_RSP] = entry_rsp;
    init.rip = g_ntdll.LdrInitializeThunk;
    init.rflags = x64abi::kDefaultEFlags;
    init.mxcsr = x64abi::kDefaultMxCsr;
    init.fp_cw = x64abi::kDefaultFpCw;
    init.seg_cs = x64abi::kSegCs;
    init.seg_ds = x64abi::kSegDs;
    init.seg_es = x64abi::kSegEs;
    init.seg_fs = x64abi::kSegFs;
    init.seg_gs = x64abi::kSegGs;
    init.seg_ss = x64abi::kSegSs;
    init.gs_base = th->teb;
    init.fs_base = g_wow ? (th->teb + kWowTeb) : 0;
    box64_cpu_set_regs(emu, &init);
    box64_cpu_set_gs_base(emu, th->teb);
    if (g_wow) box64_cpu_set_fs_base(emu, th->teb + kWowTeb);

    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        box64_cpu_run(emu);
    }

    {
        std::lock_guard lk(wait_mutex());
        th->emu = nullptr;
        th->in_call.store(nullptr);
        th->halted = nullptr;
    }
    box64_cpu_destroy_thread(emu);
    x64_cleanup_thread_common(th);

    const bool main_thread = gettid() == getpid();
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    u64 b = th->stack_alloc, z = 0;
    if (b) AddressSpace::get().free(b, z, MEM_RELEASE);
    while (main_thread) pause();
    pthread_exit(nullptr);
}

void exit_current_thread(u32 status) {
    Thread* th = t_self;
    if (!th) exit_process(status);
    th->exit_status = status;
    if (th->emu) box64_cpu_set_quit(th->emu, 2);
    siglongjmp(th->exit_jmp, 1);
}

}  // namespace pn
