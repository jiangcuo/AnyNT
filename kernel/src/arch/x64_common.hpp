// Shared Windows x64 guest ABI, WOW64 helpers, and thread-control layer.
// Used identically by both the native x86_64 SUD backend (arch/x64_sud) and the
// LoongArch64 Box64 backend (arch/la64_box64).
#pragma once

#include "../nt.hpp"
#include "../thread.hpp"

#include <atomic>
#include <mutex>

namespace pn {

// Verified Windows 11 x64 (Build 28000 / 26H1) ntdll & WOW64 ABI constants.
namespace x64abi {
constexpr u16 kSegCs = 0x0033;
constexpr u16 kSegCs32 = 0x0023;
constexpr u16 kSegDs = 0x002B;
constexpr u16 kSegEs = 0x002B;
constexpr u16 kSegFs = 0x0053;
constexpr u16 kSegGs = 0x002B;
constexpr u16 kSegSs = 0x002B;
constexpr u32 kDefaultEFlags = 0x00000202u;
constexpr u32 kUserEFlagsMask = 0x00240DD5u;  // CF, PF, AF, ZF, SF, TF, DF, OF, AC, ID
constexpr u32 kDefaultMxCsr = 0x1F80u;
constexpr u16 kDefaultFpCw = 0x027Fu;

// KiUserExceptionDispatcher: RSP%16==0, CONTEXT @ +0x000 (0x4D0), EXCEPTION_RECORD @ +0x4F0 (0x98),
// MACHINE_FRAME {Rip, SegCs, EFlags, Rsp, SegSs} @ +0x590 (per ntdll UNWIND_INFO alloc 0x590 + UWOP_PUSH_MACHFRAME).
constexpr u64 kExcRecordOffset = 0x4F0;
constexpr u64 kExcMachineFrameOffset = 0x590;
constexpr u64 kExcFrameSize = 0x600;

// KiUserApcDispatcher: RSP%16==0, CONTEXT @ +0x000 (P1..P4Home = args/routine),
// KCONTINUE_ARGUMENT {Type=1, Flags=1, 0, 0} @ +0x4F0, MACHINE_FRAME @ +0x530 (per ntdll UNWIND_INFO).
constexpr u64 kApcContinueArgOffset = 0x4F0;
constexpr u64 kApcMachineFrameOffset = 0x530;
constexpr u64 kApcFrameSize = 0x580;

// KiUserCallbackDispatcher: RSP%16==0, [RSP+0x20]=InputBuffer, [RSP+0x28]=InputLength, [RSP+0x2C]=ApiNumber,
// MACHINE_FRAME @ +0x30 (per ntdll UNWIND_INFO alloc 0x30 + UWOP_PUSH_MACHFRAME); payload starts at +0x60.
constexpr u64 kCbInputBufferOffset = 0x20;
constexpr u64 kCbInputLengthOffset = 0x28;
constexpr u64 kCbApiNumberOffset = 0x2C;
constexpr u64 kCbMachineFrameOffset = 0x30;
constexpr u64 kCbPayloadOffset = 0x60;
}  // namespace x64abi

// ---- Shared context & stack frame builders --------------------------------------------------

void x64_init_default_context(Context& c);
void x64_merge_context(const Context& from, Context& to);

// Prepares a KiUserExceptionDispatcher stack frame; returns false if stack is not writable.
bool x64_write_exception_frame(const Context& ctx, const ExceptionRecord& rec, u64& out_sp);

// Prepares a KiUserApcDispatcher stack frame; returns false if no pending APC or stack unwritable.
bool x64_prepare_apc_frame(Context& ctx, u32 status_for_rax, u64& out_sp);

// Prepares a KiUserCallbackDispatcher stack frame (including MACHINE_FRAME at +0x30);
// returns st::SUCCESS or st::STACK_OVERFLOW.
NTSTATUS x64_write_callback_frame(u64 cur_rip, u16 cur_cs, u64 cur_rflags, u64 cur_rsp, u16 cur_ss,
                                  u32 api, const void* in, u32 len, u64& out_sp);

// Places initial CONTEXT on guest stack for LdrInitializeThunk(PCONTEXT, NtdllBase).
void x64_write_initial_context(const Context& ctx, u64& out_ctx_addr, u64& out_entry_rsp);

// Emits / returns the cached x64 guest_call return trampoline (calls NtCallbackReturn).
u64 x64_guest_return_stub();

// Writes th->tid into 64-bit TEB and (when g_wow) 32-bit TEB.
void x64_write_thread_tid(Thread* th);

// Logs x64 GPRs, module+offset RIP, RBP chain, stack words, and (when g_wow) WOW64 context summary.
void x64_dump_context(const Context& c, u64 fault_addr, u64 gs_base);

// ---- Shared thread lifecycle & control ------------------------------------------------------

extern std::atomic<int> g_x64_stop_seen;

bool x64_stopped();
[[noreturn]] void x64_park();
void x64_update_control(Thread& th);
void x64_obey(Thread* th, TrapContext* uc);
bool x64_stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms);
void x64_cleanup_thread_common(Thread* th);

// ---- Hooks implemented by each host execution backend (arch/x64_sud or arch/la64_box64) -----

// Asynchronously interrupts a running guest thread so it enters x64_obey() or x64_park().
// Returns true if a stop signal/request was successfully dispatched.
bool x64_backend_request_stop(Thread& th);

// Called at the start of exit_process() to ensure host syscalls are allowed (e.g. SUD ALLOW).
void x64_backend_prepare_exit();

// Called in host_thread_main() right before register_thread() to capture host_tid if needed.
void x64_backend_on_thread_start(Thread* th);

// Preferred pthread stack size for new Windows threads on this backend.
size_t x64_backend_host_stack_size();

}  // namespace pn
