// Processes, threads and the trap engine.
//
// Windows code runs natively on host threads. A seccomp filter lets system calls from the
// kernel's own code through and turns every other `svc` into SIGSYS. The SIGSYS handler
// reads the Windows system service number from the `svc` immediate and dispatches it.
#pragma once
#include <setjmp.h>
#include <signal.h>
#if defined(POCKETNT_DARWIN_A64JIT)
#include "arch/darwin_a64jit/a64jit.h"
#else
#include <ucontext.h>
#endif

#include <atomic>
#include <chrono>
#include <deque>
#include <initializer_list>
#include <memory>
#include <vector>
#include <string>

#include "hostinfo.hpp"
#include "image.hpp"
#include "object.hpp"

namespace pn {

struct Process : Object {
    Process() : Object(ObjType::Process) {}
    u64 pid = 0;
    u64 peb = 0;
    u8 protection = 0;  // PS_PROTECTION
    std::atomic<u32> error_mode{1};  // ProcessDefaultHardErrorMode; bit 0: NtRaiseHardError tells the user
    u64 image_base = 0;
    std::u16string image_path;  // NT path of the main image
    u64 image_dev = 0, image_ino = 0;  // which file of the host's that is, whatever it is called by now
    std::atomic<u64> exiting{0};  // the thread that ends the process; the others are stopped
    u32 exit_status = st::PENDING;
    // A child process: another host process running its own kernel (see spawn.hpp).
    bool remote = false;
    bool remote_started = false;
    bool stand_in = false;  // see ke::stand_ins()
    bool wow = false;       // runs 32-bit code under WOW64
    u32 session = 1;
    int host_pid = 0;
    int ctl = -1;  // control socket
    u64 params = 0;
    u64 main_tid = 0;
    SectionImageInformation image{};
    std::u16string command_line;
    bool waitable() const override { return true; }
    u32 status() const;  // PENDING while it runs
    bool signaled(Thread*) const override { return status() != st::PENDING; }
};

#if defined(__loongarch64)
using TrapContext = void;  // Box64 x64emu_t*
#elif defined(POCKETNT_DARWIN_A64JIT)
using TrapContext = a64jit_regs_t;  // anynt-a64jit ARM64->ARM64 rewriter state
#else
using TrapContext = ucontext_t;  // Native ARM64 seccomp or Native x86_64 SUD
#endif

struct Apc {
    u64 routine, arg1, arg2, arg3;
};

struct Thread : Object {
    Thread() : Object(ObjType::Thread) {}
    u64 tid = 0;
    u64 teb = 0;          // 0 once it has ended: others read it, and what it points to, with wait_mutex() held
    u64 first_teb = 0;    // the same, and stays
    u64 stack_base = 0;   // high end
    u64 stack_alloc = 0;  // allocation base
    u64 start = 0, param = 0;
    u32 exit_status = st::PENDING;
    bool exited = false;
    u64 ended = 0;    // when, and
    HostThread used;  // what it had used by then
    std::atomic<bool> hidden{false};  // ThreadHideFromDebugger: once set, it stays
    bool alerted = false;        // NtAlertThread
    u32 execution_state = 0;     // SetThreadExecutionState's flags that last
    bool id_alert = false;       // NtAlertThreadByThreadId
    std::u16string name;         // ThreadNameInformation (Set/GetThreadDescription), guarded by wait_mutex()
    std::deque<Apc> apcs;  // user APCs, guarded by wait_mutex()
    // Control by other threads (trap.cpp). `control` is not zero while there is something to look at
    // before the thread goes back to its program; the rest is under wait_mutex().
    std::atomic<u32> control{0};
    int suspend_count = 0;
    bool ending = false;                        // another thread terminated it
    u32 ending_status = 0;
    bool terminates = false, doomed = false;    // it is about to terminate another one, or to be terminated (NtTerminateThread, 32-bit programs)
    std::atomic<TrapContext*> in_call{nullptr};  // of the system call it is in
    TrapContext* halted = nullptr;               // of where it is suspended
#if defined(__loongarch64)
    void* emu = nullptr;                         // Box64 x64emu_t* owned by this thread
    int host_tid = 0;
#elif defined(POCKETNT_DARWIN_A64JIT)
    a64jit_thread_t* jit_thread = nullptr;       // anynt-a64jit thread context
    u32 host_tid = 0;
#endif
    std::unique_ptr<Context> set_context;       // to go on with instead
    int rings = 0;                              // how often it was asked to come out of x64 code (trap.cpp)
    std::chrono::steady_clock::time_point rung{};  // since when it is asked to come out of x64 code (trap.cpp)
    bool started = true;                        // false until a thread created here first runs
    u32 create_flags = 0;                       // NtCreateThreadEx CreateFlags
    Context first{};                            // what it starts with
    sigjmp_buf exit_jmp;
    void* altstack = nullptr;
    u64 host_scs[512] = {};  // x18 target for host code (shadow call stack, if used)
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return exited || (remote && remote->signaled(nullptr)); }
    bool shared() const override { return remote != nullptr; }
    // User-mode callbacks in progress (KeUserModeCallback), innermost last, and a signal
    // stack for each depth: the handler of a system call made by the callback must not
    // land on the stack of the handler that is waiting for it.
    struct Callout;
    std::vector<Callout*> callouts;
    std::vector<void*> callout_stacks;
    void* win32 = nullptr;  // win32k's per-thread state
    // For Windows' translator: this thread may write to translated code, and what the kernel wrote to for it (trap.cpp).
    bool writes_code = false;
    std::vector<u64> wrote_code;
    // How often the system call it is in read or wrote where the program has no memory (see pass_over in trap.cpp).
    u32 bad_pointer = 0;
    std::shared_ptr<Object> token;  // set while it impersonates
    std::shared_ptr<Process> remote;  // the initial thread of a child process
    bool remote_started = false;
    std::shared_ptr<Semaphore> frame_slot;  // DXGI's, that this thread took last: its next present gives it back
    std::weak_ptr<Semaphore> chain_slot;    // DXGI's for a swap chain that this thread is making (NtCreateCompositionSurfaceHandle)
    std::weak_ptr<Object> message_ports[2];  // CoreMessaging's (nt/iocp.cpp)
};

Process& process();
// Before the kernel writes into the program's memory in a way that must not fault.
void about_to_write(u64 addr, u64 len);
std::shared_ptr<Process> process_ref();
extern thread_local Thread* t_self;

// A Windows system call in progress.
struct Call {
    TrapContext* uc;
    Thread* th;
    bool replaced = false;  // handler loaded a new context; return register must not be overwritten

#if defined(POCKETNT_X64_GUEST)
    u64 sp() const;
    u64 arg(int i) const;
    u64 arg_safe(int i) const;
    u32 arg32(int i) const { return static_cast<u32>(arg(i)); }
    bool flag(int i) const { return static_cast<u8>(arg(i)) != 0; }
    void set_return(u64 val);
    u64 frame_pointer() const;
    u64 return_address() const;
#elif defined(POCKETNT_DARWIN_A64JIT)
    u64& x(int i) { return uc->x[i]; }
    u64& result() { return x(0); }
    u64 sp() const { return uc->sp; }
    u64 arg(int i) {
        return i < 8 ? x(i) : *gp<u64>(uc->sp + static_cast<u64>(i - 8) * 8 + (g_ec ? 16 : 0));
    }
    u64 arg_safe(int i) { return i < 8 ? x(i) : arg(i); }
    u32 arg32(int i) { return static_cast<u32>(arg(i)); }
    // A BOOLEAN: only its low byte is defined, the rest of the register or stack slot is garbage.
    bool flag(int i) { return static_cast<u8>(arg(i)) != 0; }
    void set_return(u64 val) { x(0) = val; }
#else
    u64& x(int i) { return reinterpret_cast<u64*>(uc->uc_mcontext.regs)[i]; }
    u64& result() { return x(0); }
    u64 sp() const { return uc->uc_mcontext.sp; }
    u64 arg(int i) {
        return i < 8 ? x(i) : *reinterpret_cast<u64*>(uc->uc_mcontext.sp + static_cast<u64>(i - 8) * 8 + (g_ec ? 16 : 0));
    }
    u64 arg_safe(int i) { return i < 8 ? x(i) : arg(i); }
    u32 arg32(int i) { return static_cast<u32>(arg(i)); }
    // A BOOLEAN: only its low byte is defined, the rest of the register or stack slot is garbage.
    bool flag(int i) { return static_cast<u8>(arg(i)) != 0; }
    void set_return(u64 val) { x(0) = val; }
#endif
};

void context_from_uc(const TrapContext* uc, Context& c);
void context_to_uc(const Context& c, TrapContext* uc);

#if defined(POCKETNT_X64_GUEST)
inline u64& ctx_pc(Context& c) { return c.Rip; }
inline u64& ctx_sp(Context& c) { return c.Rsp; }
inline u64& ctx_result(Context& c) { return c.Rax; }
#else
inline u64& ctx_pc(Context& c) { return c.Pc; }
inline u64& ctx_sp(Context& c) { return c.Sp; }
inline u64& ctx_result(Context& c) { return c.X[0]; }
#endif

inline u64 uc_result(const TrapContext* uc) {
#if defined(POCKETNT_DARWIN_A64JIT)
    return uc->x[0];
#elif defined(POCKETNT_X64_GUEST)
    Context cur;
    context_from_uc(uc, cur);
    return cur.Rax;
#else
    return reinterpret_cast<const u64*>(uc->uc_mcontext.regs)[0];
#endif
}

inline void read_context(TrapContext* uc, u64 from) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(from), sizeof ctx);
    context_to_uc(ctx, uc);
}

inline void write_context(TrapContext* uc, u64 to, u32 flags, u64 result) {
    Context cur;
    context_from_uc(uc, cur);
    ctx_result(cur) = result;
    cur.ContextFlags = flags;
    std::memcpy(gp<void>(to), &cur, sizeof cur);
}

inline bool cpu_x86_context(Thread&, u8*) { return false; }
inline bool cpu_set_x86_context(Thread&, const u8*) { return false; }

// Installs signal handlers and the seccomp filter. Call before mapping any Windows code.
void trap_init();
void trap_report_init();  // SIGUSR2 makes a thread log where it is
// Per-thread setup: alternate signal stack and host x18 area.
void trap_thread_init(Thread* th);

// Starts a Windows thread at ntdll!LdrInitializeThunk; never returns.
[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx);
// Creates a host thread for a Windows thread.
NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 stack_reserve, u64 stack_commit,
                       std::shared_ptr<Thread>& out, u32 create_flags = 0);
// Ends the calling Windows thread. Called from a system call.
[[noreturn]] void exit_current_thread(u32 status);
// Threads of this process, by another one of its threads. A suspended thread stops in its program, or
// on the way back there from a system call; thread_context() gives its registers as the program sees them.
NTSTATUS suspend_thread(Thread& th, u32& previous);
NTSTATUS resume_thread(Thread& th, u32& previous);
NTSTATUS thread_context(Thread& th, Context& out);
NTSTATUS set_thread_context(Thread& th, const Context& in);
void terminate_thread(const std::shared_ptr<Thread>& th, u32 status);
// Another thread terminated it: its wait ends, unless it is the translator's, which must not keep its locks. wait_mutex() held.
#if defined(POCKETNT_X64_GUEST)
inline bool ends_in_call(const Thread& th) { return th.ending; }
#else
bool ends_in_call(const Thread& th);
#endif
[[noreturn]] void exit_process(u32 status);
// Child processes (nt/spawn.cpp): a handle's remote process, or null; starts a child's thread.
std::shared_ptr<Process> remote_process(u64 handle);
std::shared_ptr<Thread> remote_thread(const std::shared_ptr<Process>& p, u64 tid);
std::shared_ptr<Thread> open_thread(u64 pid, u64 tid);  // of any process; pid may be 0. Null if there is none
bool resume_remote(Process& p);
void resume_remote(Thread& th);
void impersonate_as(Thread& th, std::shared_ptr<Object> token);  // null: as itself again
// Logs a backtrace and the general registers of a trapped context (addr: a fault address to describe, or 0).
void dump_state(TrapContext* uc, u64 addr);

// Raises a Windows exception in the current thread by redirecting the context to
// KiUserExceptionDispatcher.
void raise_exception(TrapContext* uc, const ExceptionRecord& rec);
// Calls user mode from a system call: ntdll!KiUserCallbackDispatcher runs the entry `api`
// of PEB->KernelCallbackTable with a copy of `in`, and this returns when that calls
// NtCallbackReturn, with its output copied to `out`. Callbacks nest.
NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out = nullptr);

// Runs a guest function from a system call, on the caller's stack below its frame, and
// returns its x0. Up to 8 arguments.
u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args);

// Delivers one pending user APC if any. Returns true when the context was redirected.
bool deliver_apc(TrapContext* uc, u64 status_for_x0);

#if defined(POCKETNT_X64_GUEST)
// Synchronize AddressSpace changes into Box64 custommem/DynaRec.
void vm_notify_protect(u64 addr, u64 size, int host_prot);
void vm_notify_unmap(u64 addr, u64 size);
void vm_notify_invalidate(u64 addr, u64 size);
void vm_notify_zero(u64 addr, u64 size);
#elif defined(POCKETNT_DARWIN_A64JIT)
// Synchronize 4 KiB AddressSpace changes into anynt-a64jit shadow VM & MAP_JIT code cache.
void vm_notify_register(u64 addr, u64 size, u32 win_prot);
void vm_notify_protect(u64 addr, u64 size, u32 win_prot);
void vm_notify_unmap(u64 addr, u64 size);
void vm_notify_invalidate(u64 addr, u64 size);
void vm_notify_zero(u64 addr, u64 size);
void vm_notify_set_kusd(void* rw);
void vm_notify_set_wow32_base(u64 base);
struct ImageCacheOrigin {
    u64 device, inode, file_size;
    i64 changed_s, changed_ns, modified_s, modified_ns;
    u32 image_size;
};
void vm_notify_image_cache(const std::string& cache_path, u64 base, u64 size, const ImageCacheOrigin& origin);
#endif

struct NtdllEntry {
    u64 base = 0;
    u64 LdrInitializeThunk = 0, RtlUserThreadStart = 0, KiUserExceptionDispatcher = 0,
        KiUserApcDispatcher = 0, KiUserCallbackDispatcher = 0, KiUserEmulationDispatcher = 0, LdrSystemDllInitBlock = 0;
};
extern NtdllEntry g_ntdll;

// Allocates a TEB and stack for a new thread.
NTSTATUS setup_thread_memory(Thread* th, u64 stack_reserve, u64 stack_commit);
void free_thread_memory(Thread* th);  // when it runs no more, or never did
u64 next_client_id();

// Live threads of this process, by thread id.
void register_thread(const std::shared_ptr<Thread>& th);
void unregister_thread(Thread* th);
std::shared_ptr<Thread> find_thread(u64 tid);
size_t live_thread_count();
// The process is about to end: every other thread runs no more of the program's code, and counts
// as ended. Does not return when another thread is already at it.
void stop_other_threads();
std::vector<std::shared_ptr<Thread>> live_threads();  // ordered by thread id

}  // namespace pn
