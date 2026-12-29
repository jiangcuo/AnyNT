// Windows x64 guest execution & trap engine backed by embedded Box64 (LoongArch64 + LBT).
//
// Replaces the ARM64 seccomp/SIGSYS trap engine (trap.cpp) when building on LoongArch64.
// Guest x64 code runs via libbox64_cpu.a (interpreter or LA64+LBT DynaRec, selectable via
// POCKETNT_BOX64_DYNAREC=0|1). Syscalls (0F 05), hardware/software faults, and async thread
// suspension callbacks route cleanly through box64_cpu.h.
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "box64_cpu.h"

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

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

static std::atomic<bool> g_box64_ready{false};

// Verified Windows 11 x64 (Build 28000 / 26H1) ntdll dispatcher frame layouts
// (see /root/pocketnt-la64/docs/x64_abi_verified.md).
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

// ---- Call accessors (Windows x64 syscall ABI) -----------------------------------------------

u64 Call::sp() const {
    return box64_cpu_get_reg(uc, BOX64_REG_RSP);
}

u64 Call::arg(int i) const {
    switch (i) {
        case 0: return box64_cpu_get_reg(uc, BOX64_REG_R10);  // mov r10, rcx in ntdll stub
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
    // Always keep valid ring-3 64-bit Windows selectors so RtlRestoreContext iretq never GPFs.
    c.SegCs = x64abi::kSegCs;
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
        r.rflags = (r.rflags & ~u64{x64abi::kUserEFlagsMask}) | (c.EFlags & x64abi::kUserEFlagsMask) | x64abi::kDefaultEFlags;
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
    // Preserve kernel-owned selectors & TEB gs_base.
    r.seg_cs = x64abi::kSegCs;
    r.seg_ds = x64abi::kSegDs;
    r.seg_es = x64abi::kSegEs;
    r.seg_fs = x64abi::kSegFs;
    r.seg_gs = x64abi::kSegGs;
    r.seg_ss = x64abi::kSegSs;
    box64_cpu_set_regs(uc, &r);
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
    box64_cpu_regs_t r{};
    box64_cpu_get_regs(uc, &r);
    logf("  rip=%016llx (%s) rsp=%016llx rflags=%08llx gs=%016llx",
         (unsigned long long)r.rip, debug_format_address(r.rip).c_str(),
         (unsigned long long)r.gpr[BOX64_REG_RSP],
         (unsigned long long)r.rflags, (unsigned long long)r.gs_base);
    logf("  rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx",
         (unsigned long long)r.gpr[BOX64_REG_RAX], (unsigned long long)r.gpr[BOX64_REG_RBX],
         (unsigned long long)r.gpr[BOX64_REG_RCX], (unsigned long long)r.gpr[BOX64_REG_RDX]);
    logf("  rsi=%016llx rdi=%016llx rbp=%016llx r8 =%016llx",
         (unsigned long long)r.gpr[BOX64_REG_RSI], (unsigned long long)r.gpr[BOX64_REG_RDI],
         (unsigned long long)r.gpr[BOX64_REG_RBP], (unsigned long long)r.gpr[BOX64_REG_R8]);
    logf("  r9 =%016llx r10=%016llx r11=%016llx r12=%016llx",
         (unsigned long long)r.gpr[BOX64_REG_R9],  (unsigned long long)r.gpr[BOX64_REG_R10],
         (unsigned long long)r.gpr[BOX64_REG_R11], (unsigned long long)r.gpr[BOX64_REG_R12]);
    logf("  r13=%016llx r14=%016llx r15=%016llx",
         (unsigned long long)r.gpr[BOX64_REG_R13], (unsigned long long)r.gpr[BOX64_REG_R14],
         (unsigned long long)r.gpr[BOX64_REG_R15]);

    // Walk RBP chain if readable, plus top of stack return candidates.
    u64 fp = r.gpr[BOX64_REG_RBP];
    std::string bt;
    for (int k = 0; k < 24 && fp && !(fp & 7) && AddressSpace::get().readable(fp, 16); ++k) {
        u64 ret = *gp<u64>(fp + 8);
        bt += " " + debug_format_address(ret);
        u64 next = *gp<u64>(fp);
        if (next <= fp) break;
        fp = next;
    }
    if (!bt.empty()) logf("  rbp chain:%s", bt.c_str());

    if (AddressSpace::get().readable(r.gpr[BOX64_REG_RSP], 0x40)) {
        const u64* stk = gp<u64>(r.gpr[BOX64_REG_RSP]);
        logf("  [rsp+00] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[0], (unsigned long long)stk[1],
             (unsigned long long)stk[2], (unsigned long long)stk[3]);
        logf("  [rsp+20] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[4], (unsigned long long)stk[5],
             (unsigned long long)stk[6], (unsigned long long)stk[7]);
    }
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
    box64_cpu_set_reg(uc, BOX64_REG_RSP, sp);
    box64_cpu_set_rip(uc, g_ntdll.KiUserExceptionDispatcher);
    // Clear Direction Flag per Windows x64 ABI (KiUserExceptionDispatcher also executes cld).
    box64_cpu_set_rflags(uc, box64_cpu_get_rflags(uc) & ~0x400ull);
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
    box64_cpu_set_reg(uc, BOX64_REG_RSP, sp);
    box64_cpu_set_rip(uc, g_ntdll.KiUserApcDispatcher);
    box64_cpu_set_rflags(uc, box64_cpu_get_rflags(uc) & ~0x400ull);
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

    const u64 need = 0x100 + align_up(len, 16);
    const u64 sp = align_down(saved.gpr[BOX64_REG_RSP] - need, 16);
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

    box64_cpu_regs_t cb = saved;
    cb.gpr[BOX64_REG_RSP] = sp;
    cb.rip = g_ntdll.KiUserCallbackDispatcher;
    cb.rflags = (cb.rflags & ~0x400ull) | x64abi::kDefaultEFlags;
    box64_cpu_set_regs(emu, &cb);

    // Reentrant box64_cpu_run: runs until NtCallbackReturn calls box64_cpu_set_quit(emu, 1).
    box64_cpu_run(emu);

    box64_cpu_set_regs(emu, &saved);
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
        vm_notify_invalidate(base, size);
        return base;
    }();
    return stub;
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
    // Microsoft x64 ABI: at function entry RSP % 16 == 8 ([RSP+0] = return address).
    const u64 sp = align_down(saved.gpr[BOX64_REG_RSP] - need, 16) - 8;
    if (!AddressSpace::get().writable(sp, need)) return 0;

    std::memset(gp<void>(sp), 0, 0x28 + stack_args * 8);
    *gp<u64>(sp) = guest_return_stub();

    box64_cpu_regs_t gc = saved;
    gc.gpr[BOX64_REG_RSP] = sp;
    gc.rip = fn;
    gc.rflags = (gc.rflags & ~0x400ull) | x64abi::kDefaultEFlags;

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

// ---- process exit & thread control ----------------------------------------------------------

static std::atomic<int> g_stop_seen{0};

static bool stopped() {
    const u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}

[[noreturn]] static void park() {
    g_stop_seen.fetch_add(1, std::memory_order_relaxed);
    for (;;) pause();
}

static void update_control(Thread& th) {
    th.control.store((th.suspend_count > 0 || th.ending || th.set_context != nullptr) ? 1u : 0u,
                     std::memory_order_release);
}

static void obey(Thread* th, TrapContext* emu) {
    if (stopped()) park();
    {
        std::unique_lock lk(wait_mutex());
        th->halted = emu;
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
            context_to_uc(*th->set_context, emu);
            th->set_context.reset();
        }
        update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
}

static bool stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    for (int i = 0; i < ms; ++i) {
        if (th.exited || th.halted || th.in_call.load() || !th.started) return true;
        if (th.emu) box64_cpu_request_stop(th.emu, th.host_tid);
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
        {
            std::lock_guard lk(wait_mutex());
            th->control.store(1, std::memory_order_release);
            if (th->emu) {
                box64_cpu_request_stop(th->emu, th->host_tid);
                ++asked;
            }
        }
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
        if (!th->in_call.load() && th->emu) box64_cpu_request_stop(th->emu, th->host_tid);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

// ---- Box64 callbacks ------------------------------------------------------------------------

static void on_box64_syscall(void* emu, void* user_data) {
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    if (th) th->in_call.store(emu);
    const u32 ssn = static_cast<u32>(box64_cpu_get_reg(emu, BOX64_REG_RAX));
    Call c{emu, th};
    dispatch_syscall(ssn, c);
    if (stopped()) park();
    if (th) {
        th->in_call.store(nullptr);
        if (th->control.load(std::memory_order_acquire)) obey(th, emu);
    }
}

static void on_box64_stop(void* emu, void* user_data) {
    Thread* th = user_data ? static_cast<Thread*>(user_data) : t_self;
    if (stopped()) park();
    if (th && th->control.load(std::memory_order_acquire)) obey(th, emu);
}

static int on_box64_fault(void* emu, int sig, void* siginfo_v, void* ucontext,
                          uint64_t fault_addr, void* user_data) {
    (void)user_data;
    auto* si = static_cast<siginfo_t*>(siginfo_v);

    // Fault while host C code accessed guest memory (e.g. syscall touching PAGE_GUARD stack).
    if (!emu || !box64_cpu_in_guest(emu)) {
        if (sig == SIGSEGV) {
            const StackGrowth grown = grow_stack(fault_addr);
            if (grown == StackGrowth::Done || grown == StackGrowth::Overflow)
                return BOX64_FAULT_RETRY;
        }
        logf("[crash] host %s at addr=%llx on thread %d",
             strsignal(sig), (unsigned long long)fault_addr, static_cast<int>(gettid()));
        return BOX64_FAULT_UNHANDLED;
    }

    const u64 rip = box64_cpu_get_rip(emu);

    // Software interrupts emitted by Box64 (INT 0x29 __fastfail, 0x2C assertion, 0x2D debug).
    if (sig == SIGSEGV && !ucontext && si && si->si_errno == BOX64_FAULT_INT_ERRNO) {
        const int vec = si->si_code;
        if (vec == 0x29) {
            const u64 code = box64_cpu_get_reg(emu, BOX64_REG_RCX);
            logf("[fastfail] code %llu at rip=%s on thread %d",
                 (unsigned long long)code, debug_format_address(rip).c_str(), static_cast<int>(gettid()));
            dump_state(emu, 0);
            exit_process(0xC0000409u);  // STATUS_STACK_BUFFER_OVERRUN
        }
        ExceptionRecord rec{};
        rec.ExceptionAddress = rip;
        if (vec == 0x2C) {
            rec.ExceptionCode = 0xC0000420u;  // STATUS_ASSERTION_FAILURE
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

    // Stack PAGE_GUARD expansion on SIGSEGV.
    const StackGrowth grown = (sig == SIGSEGV) ? grow_stack(fault_addr) : StackGrowth::None;
    if (grown == StackGrowth::Done) return BOX64_FAULT_RETRY;

    // Multi-threaded Box64 PROT_DYNAREC race: two threads can fault simultaneously on an RWX
    // code page; thread 1 clears PROT_DYNAREC via unprotectDB before thread 2 reads getProtection(),
    // causing thread 2 to reach here even though the guest page is genuinely writable.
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
                MemInfo m;
                if (kind != BOX64_ACCESS_EXEC && AddressSpace::get().query(fault_addr & ~0xFFFull, m)) {
                    logf("[exception]   there: %s from %llx, %llx bytes, protection %x, of %llx",
                         m.State == MEM_COMMIT ? "memory" : m.State == MEM_RESERVE ? "reserved" : "nothing",
                         (unsigned long long)m.BaseAddress, (unsigned long long)m.RegionSize,
                         m.Protect, (unsigned long long)m.AllocationBase);
                }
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
            // On Windows x64, INT3 (0xCC) delivers RIP pointing AT the 0xCC byte, whereas Linux/Box64 advances RIP past it.
            if (rec.ExceptionCode == st::BREAKPOINT && rip > 0 &&
                AddressSpace::get().readable(rip - 1, 1) && *gp<u8>(rip - 1) == 0xCC) {
                box64_cpu_set_rip(emu, rip - 1);
                rec.ExceptionAddress = rip - 1;
            }
            rec.NumberParameters = 1;
            if (g_verbose >= 1)
                logf("[exception] trap (%08x) at rip=%s", rec.ExceptionCode, debug_format_address(rec.ExceptionAddress).c_str());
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

    // Windows D3D/WARP/Direct2D/DirectWrite depend on exact x86 SSE min/max NaN semantics.
    setenv("BOX64_DYNAREC_FASTNAN", "0", 0);
    if (box64_cpu_init(use_dynarec, strongmem, log_level) != 0)
        fatal("box64_cpu_init failed (dynarec=%d, strongmem=%d)", use_dynarec, strongmem);

    box64_cpu_set_syscall_handler(on_box64_syscall);
    box64_cpu_set_fault_handler(on_box64_fault);
    box64_cpu_set_stop_handler(on_box64_stop);
    g_box64_ready.store(true, std::memory_order_release);

    trap_report_init();
    PN_INFO("[trap-x64] Box64 ready: dynarec=%d (requested=%d), lbt=%d, strongmem=%d",
            box64_cpu_get_dynarec_enabled(), use_dynarec, box64_cpu_has_lbt(), strongmem);
}

void trap_thread_init(Thread* th) {
    th->host_tid = static_cast<int>(gettid());
    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);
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
    // LdrInitializeThunk expects RSP % 16 == 8 (push rbx + sub rsp, 0x20 -> 16-byte aligned before call).
    const u64 ctx_addr = align_down(ctx.Rsp - sizeof(Context) - 0x40, 16);
    const u64 entry_rsp = ctx_addr - 0x28;
    std::memset(gp<void>(entry_rsp), 0, 0x28);
    std::memcpy(gp<void>(ctx_addr), &ctx, sizeof(Context));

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
    box64_cpu_set_regs(emu, &init);
    box64_cpu_set_gs_base(emu, th->teb);

    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        box64_cpu_run(emu);
    }

    // Thread terminated via exit_current_thread or returned from box64_cpu_run.
    {
        std::lock_guard lk(wait_mutex());
        th->emu = nullptr;
        th->in_call.store(nullptr);
        th->halted = nullptr;
    }
    box64_cpu_destroy_thread(emu);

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
    const bool suspended = si->suspended;
    th->host_tid = static_cast<int>(gettid());
    th->tid = static_cast<u64>(th->host_tid) * 8 + 4;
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
    pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);  // generous host stack for Box64 DynaRec + nested callbacks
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
