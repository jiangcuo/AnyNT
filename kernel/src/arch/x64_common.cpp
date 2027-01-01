// Shared Windows x64 guest ABI, dual-stack WOW64 support, thread registry, and thread control.
// Compiled on both x86_64 (SUD) and LoongArch64 (Box64) hosts.
#include "x64_common.hpp"

#include <pthread.h>
#include <semaphore.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <vector>

#include "../boot.hpp"
#include "../console.hpp"
#include "../debug.hpp"
#include "../hostinfo.hpp"
#include "../image.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../nt/power.hpp"
#include "../spawn.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../win32k/session.hpp"

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

std::atomic<int> g_x64_stop_seen{0};

// ---- Context helpers ------------------------------------------------------------------------

void x64_init_default_context(Context& c) {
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

void x64_merge_context(const Context& from, Context& to) {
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
        if (from.SegCs == x64abi::kSegCs32 || from.SegCs == x64abi::kSegCs)
            to.SegCs = from.SegCs;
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

// ---- Stack frame builders -------------------------------------------------------------------

static void write_machine_frame(u64 at, u64 rip, u16 cs, u64 rflags, u64 rsp, u16 ss) {
    u64* mf = gp<u64>(at);
    mf[0] = rip;
    mf[1] = cs;
    mf[2] = rflags;
    mf[3] = rsp;
    mf[4] = ss;
}

bool x64_write_exception_frame(const Context& ctx, const ExceptionRecord& rec, u64& out_sp) {
    const u64 sp = align_down(ctx.Rsp - x64abi::kExcFrameSize, 16);
    if (!AddressSpace::get().writable(sp, x64abi::kExcFrameSize)) return false;
    std::memset(gp<void>(sp), 0, x64abi::kExcFrameSize);
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    std::memcpy(gp<void>(sp + x64abi::kExcRecordOffset), &rec, sizeof(rec));
    write_machine_frame(sp + x64abi::kExcMachineFrameOffset, ctx.Rip, ctx.SegCs, ctx.EFlags, ctx.Rsp, ctx.SegSs);
    out_sp = sp;
    return true;
}

bool x64_prepare_apc_frame(Context& ctx, u64 status_for_rax, u64& out_sp) {
    Thread* th = t_self;
    if (!th || !g_ntdll.KiUserApcDispatcher) return false;
    Apc apc;
    {
        std::lock_guard lk(wait_mutex());
        if (th->apcs.empty()) return false;
        apc = th->apcs.front();
        th->apcs.pop_front();
    }
    ctx.Rax = status_for_rax;
    ctx.P1Home = apc.arg1;
    ctx.P2Home = apc.arg2;
    ctx.P3Home = apc.arg3;
    ctx.P4Home = apc.routine;
    const u64 sp = align_down(ctx.Rsp - x64abi::kApcFrameSize, 16);
    if (!AddressSpace::get().writable(sp, x64abi::kApcFrameSize)) {
        logf("[apc] no room on stack (rsp=%llx), dropping APC to %llx",
             (unsigned long long)ctx.Rsp, (unsigned long long)apc.routine);
        return false;
    }
    std::memset(gp<void>(sp), 0, x64abi::kApcFrameSize);
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    *gp<u32>(sp + x64abi::kApcContinueArgOffset + 0) = 1;  // KCONTINUE_RESUME
    *gp<u32>(sp + x64abi::kApcContinueArgOffset + 4) = 1;  // KCONTINUE_FLAG_TEST_ALERT
    write_machine_frame(sp + x64abi::kApcMachineFrameOffset, ctx.Rip, ctx.SegCs, ctx.EFlags, ctx.Rsp, ctx.SegSs);
    out_sp = sp;
    return true;
}

NTSTATUS x64_write_callback_frame(u64 cur_rip, u16 cur_cs, u64 cur_rflags, u64 cur_rsp, u16 cur_ss,
                                  u32 api, const void* in, u32 len, u64& out_sp) {
    const u64 need = 0x100 + align_up(len, 16);
    const u64 sp = align_down(cur_rsp - need, 16);
    if (!AddressSpace::get().writable(sp, need)) return st::STACK_OVERFLOW;
    std::memset(gp<void>(sp), 0, x64abi::kCbPayloadOffset);
    const u64 buf = sp + x64abi::kCbPayloadOffset;
    if (len && in) std::memcpy(gp<void>(buf), in, len);
    *gp<u64>(sp + x64abi::kCbInputBufferOffset) = len ? buf : 0;
    *gp<u32>(sp + x64abi::kCbInputLengthOffset) = len;
    *gp<u32>(sp + x64abi::kCbApiNumberOffset) = api;
    write_machine_frame(sp + x64abi::kCbMachineFrameOffset, cur_rip,
                        cur_cs ? cur_cs : x64abi::kSegCs, cur_rflags, cur_rsp,
                        cur_ss ? cur_ss : x64abi::kSegSs);
    out_sp = sp;
    return st::SUCCESS;
}

void x64_write_initial_context(const Context& ctx, u64& out_ctx_addr, u64& out_entry_rsp) {
    const u64 ctx_addr = align_down(ctx.Rsp - sizeof(Context) - 0x40, 16);
    const u64 entry_rsp = ctx_addr - 0x28;  // RSP % 16 == 8 for LdrInitializeThunk
    std::memset(gp<void>(entry_rsp), 0, 0x28);
    std::memcpy(gp<void>(ctx_addr), &ctx, sizeof(Context));
    out_ctx_addr = ctx_addr;
    out_entry_rsp = entry_rsp;
}

u64 x64_guest_return_stub() {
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

void x64_write_thread_tid(Thread* th) {
    *gp<u64>(th->teb + 0x48) = th->tid;   // ClientId.UniqueThread
    *gp<u64>(th->teb + 0x7E0) = th->tid;  // RealClientId.UniqueThread
    if (g_wow) {
        for (u32 at : {0x24u, 0x6B8u})
            *gp<u32>(th->teb + kWowTeb + at) = static_cast<u32>(th->tid);
    }
}

void x64_dump_context(const Context& c, u64 fault_addr, u64 gs_base) {
    MemInfo mi;
    if (fault_addr && AddressSpace::get().query(fault_addr, mi)) {
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)fault_addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize,
             mi.State, mi.Protect, mi.Type);
    }
    logf("  rip=%016llx (%s) rsp=%016llx rflags=%08x cs=%02x gs=%016llx",
         (unsigned long long)c.Rip, debug_format_address(c.Rip).c_str(),
         (unsigned long long)c.Rsp, c.EFlags, c.SegCs, (unsigned long long)gs_base);
    logf("  rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx",
         (unsigned long long)c.Rax, (unsigned long long)c.Rbx,
         (unsigned long long)c.Rcx, (unsigned long long)c.Rdx);
    logf("  rsi=%016llx rdi=%016llx rbp=%016llx r8 =%016llx",
         (unsigned long long)c.Rsi, (unsigned long long)c.Rdi,
         (unsigned long long)c.Rbp, (unsigned long long)c.R8);
    logf("  r9 =%016llx r10=%016llx r11=%016llx r12=%016llx",
         (unsigned long long)c.R9,  (unsigned long long)c.R10,
         (unsigned long long)c.R11, (unsigned long long)c.R12);
    logf("  r13=%016llx r14=%016llx r15=%016llx",
         (unsigned long long)c.R13, (unsigned long long)c.R14,
         (unsigned long long)c.R15);

    u64 fp = c.Rbp;
    std::string bt;
    for (int k = 0; k < 24 && fp && !(fp & 7) && AddressSpace::get().readable(fp, 16); ++k) {
        u64 ret = *gp<u64>(fp + 8);
        bt += " " + debug_format_address(ret);
        u64 next = *gp<u64>(fp);
        if (next <= fp) break;
        fp = next;
    }
    if (!bt.empty()) logf("  rbp chain:%s", bt.c_str());

    if (AddressSpace::get().readable(c.Rsp, 0x40)) {
        const u64* stk = gp<u64>(c.Rsp);
        logf("  [rsp+00] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[0], (unsigned long long)stk[1],
             (unsigned long long)stk[2], (unsigned long long)stk[3]);
        logf("  [rsp+20] %016llx %016llx %016llx %016llx",
             (unsigned long long)stk[4], (unsigned long long)stk[5],
             (unsigned long long)stk[6], (unsigned long long)stk[7]);
    }
    if (g_wow && t_self && t_self->teb && AddressSpace::get().readable(t_self->teb + 0x1488, 8)) {
        const u64 cpu = *gp<u64>(t_self->teb + 0x1488);
        if (cpu && AddressSpace::get().readable(cpu, 0x100)) {
            const u32 eip32 = *gp<u32>(cpu + 4 + 0xB8);
            const u32 esp32 = *gp<u32>(cpu + 4 + 0xC4);
            logf("  wow64 saved: eip=%08x (%s) esp=%08x flags=%04x",
                 eip32, debug_format_address(eip32).c_str(), esp32, *gp<u16>(cpu));
        }
    }
}

// ---- Dual-stack PAGE_GUARD growth (64-bit stack + 32-bit WOW64 stack) -----------------------

StackGrowth grow_stack(u64 addr) {
    if (!t_self || !t_self->teb) return StackGrowth::None;
    auto& as = AddressSpace::get();
    const u64 page = align_down(addr, kPage);
    for (int wow = 0; wow <= int(g_wow); ++wow) {
        const u64 teb = t_self->teb + (wow ? kWowTeb : 0);
        auto get = [&](u32 at64, u32 at32) { return wow ? u64(*gp<u32>(teb + at32)) : *gp<u64>(teb + at64); };
        const u64 base = get(0x08, 0x04);
        const u64 limit = get(0x10, 0x08);
        const u64 guaranteed = wow ? *gp<u32>(teb + 0xF78) : *gp<u32>(teb + 0x1748);
        MemInfo m;
        if (page >= limit || limit > base || !as.query(page, m)) continue;
        const u64 lowest = m.AllocationBase;  // DeallocationStack is 0 in a fiber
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
    return StackGrowth::None;
}

// ---- Thread registry ------------------------------------------------------------------------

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

// ---- Process exit & thread control ----------------------------------------------------------

bool x64_stopped() {
    const u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}

[[noreturn]] void x64_park() {
    g_x64_stop_seen.fetch_add(1, std::memory_order_relaxed);
    for (;;) pause();
}

void x64_update_control(Thread& th) {
    th.control.store((th.suspend_count > 0 || th.ending || th.set_context != nullptr) ? 1u : 0u,
                     std::memory_order_release);
}

bool x64_obey(Thread* th, TrapContext* uc) {
    if (x64_stopped()) x64_park();
    bool applied_context = false;
    {
        std::unique_lock lk(wait_mutex());
        th->halted = uc;
        wait_cv().notify_all();
        while (th->suspend_count > 0 && !th->ending) {
            if (x64_stopped()) {
                th->halted = nullptr;
                lk.unlock();
                x64_park();
            }
            wait_cv().wait(lk);
        }
        th->halted = nullptr;
        if (th->set_context) {
            context_to_uc(*th->set_context, uc);
            th->set_context.reset();
            applied_context = true;
        }
        x64_update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
    return applied_context;
}

bool x64_stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    for (int i = 0; i < ms; ++i) {
        if (th.exited || th.halted || th.in_call.load() || !th.started) return true;
        x64_backend_request_stop(th);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    return th.exited || th.halted || th.in_call.load() != nullptr;
}

void stop_other_threads() {
    u64 none = 0;
    if (!process().exiting.compare_exchange_strong(none, t_self->tid) && none != t_self->tid) x64_park();
    int asked = 0;
    auto all = live_threads();
    for (auto& th : all) {
        if (th.get() == t_self || th->remote) continue;
        {
            std::lock_guard lk(wait_mutex());
            th->control.store(1, std::memory_order_release);
            if (x64_backend_request_stop(*th)) ++asked;
        }
    }
    for (int i = 0; i < 200 && g_x64_stop_seen.load() < asked; ++i) usleep(500);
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
    x64_update_control(th);
    if (&th != t_self && !x64_stop_thread(th, lk, 1000))
        PN_INFO("[thread] %llu does not stop", (unsigned long long)th.tid);
    return st::SUCCESS;
}

NTSTATUS resume_thread(Thread& th, u32& previous) {
    std::lock_guard lk(wait_mutex());
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count > 0 && --th.suspend_count == 0) {
        x64_update_control(th);
        wake_waiters();
    }
    return st::SUCCESS;
}

static bool current_context(Thread& th, Context& out) {
    const TrapContext* uc = th.halted ? th.halted : th.in_call.load();
    if (uc) context_from_uc(uc, out);
    else if (!th.started) out = th.first;
    else return false;
    if (th.set_context) x64_merge_context(*th.set_context, out);
    return true;
}

NTSTATUS thread_context(Thread& th, Context& out) {
    std::unique_lock lk(wait_mutex());
    if (th.exited) return st::THREAD_IS_TERMINATING;
    const bool running = th.suspend_count == 0;
    if (running) ++th.suspend_count, x64_update_control(th);
    const bool ok = x64_stop_thread(th, lk, 1000) && current_context(th, out);
    if (running && --th.suspend_count == 0) {
        x64_update_control(th);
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
        x64_init_default_context(*th.set_context);
        x64_merge_context(now, *th.set_context);
    }
    x64_merge_context(in, *th.set_context);
    x64_update_control(th);
    return st::SUCCESS;
}

void terminate_thread(const std::shared_ptr<Thread>& th, u32 status) {
    std::unique_lock lk(wait_mutex());
    if (th->exited || th->ending) return;
    th->ending = true;
    th->ending_status = status;
    x64_update_control(*th);
    wake_waiters();
    for (int i = 0; i < 100 && !th->exited; ++i) {
        if (!th->in_call.load()) x64_backend_request_stop(*th);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

void x64_cleanup_thread_common(Thread* th) {
    {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->ending; });
        th->ending = true;
    }
    if (th->win32) win32k::thread_gone(static_cast<u32>(th->tid));
    power_thread_gone(*th);
    unregister_thread(th);
    ke::thread_ended(th->tid);
    HostThread used;
    host_thread(getpid(), th->tid, used);
    // Free the current DeallocationStack (not stale th->stack_alloc, which Cygwin/MSYS2 may have
    // already VirtualFree'd and another thread's TEB may now occupy) plus TEB and WOW64 stack
    // BEFORE waking waiters.
    free_thread_memory(th);
    {
        std::lock_guard lk(wait_mutex());
        th->used = used;
        th->ended = std::max(shown_time_100ns(), used.created);
        th->exited = true;
        wake_waiters();
    }
}

void exit_process(u32 status) {
    x64_backend_prepare_exit();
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

// ---- Thread creation ------------------------------------------------------------------------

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
    x64_backend_on_thread_start(th.get());
    th->tid = static_cast<u64>(gettid()) * 8 + 4;
    x64_write_thread_tid(th.get());
    register_thread(th);
    sem_post(&si->started);
    if (suspended) {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->exited || th->ending; });
    }
    {
        std::lock_guard lk(wait_mutex());
        if (th->set_context) x64_merge_context(*th->set_context, ctx), th->set_context.reset();
        th->started = true;
        x64_update_control(*th);
    }
    run_initial_thread(th.get(), ctx);
}

NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 reserve, u64 commit, std::shared_ptr<Thread>& out, u32 create_flags) {
    auto th = std::make_shared<Thread>();
    th->start = start;
    th->param = param;
    th->suspend_count = suspended ? 1 : 0;
    th->create_flags = create_flags;
    NTSTATUS s = setup_thread_memory(th.get(), reserve, commit);
    if (!nt_success(s)) {
        free_thread_memory(th.get());
        return s;
    }

    StartInfo si;
    si.th = th;
    x64_update_control(*th);
    x64_init_default_context(si.ctx);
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
    pthread_attr_setstacksize(&attr, x64_backend_host_stack_size());
    pthread_t t;
    int rc = pthread_create(&t, &attr, host_thread_main, &si);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        sem_destroy(&si.started);
        free_thread_memory(th.get());
        return st::INSUFFICIENT_RESOURCES;
    }
    sem_wait(&si.started);
    sem_destroy(&si.started);
    out = th;
    return st::SUCCESS;
}

}  // namespace pn
