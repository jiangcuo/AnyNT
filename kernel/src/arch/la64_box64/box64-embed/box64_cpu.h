#ifndef BOX64_CPU_H
#define BOX64_CPU_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* x86-64 GPR register indices (matches x86 ModRM / Box64 internal order) */
enum {
    BOX64_REG_RAX = 0,
    BOX64_REG_RCX = 1,
    BOX64_REG_RDX = 2,
    BOX64_REG_RBX = 3,
    BOX64_REG_RSP = 4,
    BOX64_REG_RBP = 5,
    BOX64_REG_RSI = 6,
    BOX64_REG_RDI = 7,
    BOX64_REG_R8  = 8,
    BOX64_REG_R9  = 9,
    BOX64_REG_R10 = 10,
    BOX64_REG_R11 = 11,
    BOX64_REG_R12 = 12,
    BOX64_REG_R13 = 13,
    BOX64_REG_R14 = 14,
    BOX64_REG_R15 = 15,
    BOX64_REG_COUNT = 16
};

/* Return values for box64_fault_fn */
enum {
    BOX64_FAULT_UNHANDLED = 0, /* Not handled: re-raise / terminate */
    BOX64_FAULT_RETRY     = 1, /* Fault resolved (e.g. PAGE_GUARD); retry faulting instruction */
    BOX64_FAULT_REDIRECT  = 2  /* Handler updated emu regs/RIP/quit; resume from updated emu state */
};

/* Access classification returned by box64_cpu_fault_access_type() */
enum {
    BOX64_ACCESS_READ    = 0,
    BOX64_ACCESS_WRITE   = 1,
    BOX64_ACCESS_EXEC    = 8  /* Matches Windows EXCEPTION_ACCESS_VIOLATION ExceptionInformation[0] */
};

/* Synthetic si_errno marker for guest software interrupts (INT 0x29/__fastfail, 0x2C, 0x2D)
 * when box64_fault_fn is invoked with sig==SIGSEGV, ucontext==NULL, si_code==int_vector. */
#define BOX64_FAULT_INT_ERRNO 0xdead

typedef struct box64_cpu_xmm_s {
    uint64_t lo;
    uint64_t hi;
} box64_cpu_xmm_t;

typedef struct box64_cpu_regs_s {
    uint64_t gpr[16];     /* Indexed by BOX64_REG_RAX .. BOX64_REG_R15 */
    uint64_t rip;
    uint64_t rflags;
    box64_cpu_xmm_t xmm[16];
    uint32_t mxcsr;
    uint16_t fp_cw;
    uint16_t fp_sw;
    uint16_t fp_tw;
    uint16_t seg_cs;
    uint16_t seg_ds;
    uint16_t seg_es;
    uint16_t seg_fs;
    uint16_t seg_gs;
    uint16_t seg_ss;
    uint16_t _pad;
    uint64_t fs_base;
    uint64_t gs_base;
} box64_cpu_regs_t;

/* Syscall callback invoked on guest x64 `syscall` (0F 05).
 * On entry, emu holds full flushed guest state (GPRs, RIP = next instruction after 0F 05,
 * RFLAGS, XMM0..15, MXCSR). Handler may modify any register, RIP (e.g. NtContinue / APC),
 * call box64_cpu_run(emu) reentrantly (e.g. KiUserCallbackDispatcher), or call
 * box64_cpu_set_quit(emu, 1) to unwind the current box64_cpu_run() invocation. */
typedef void (*box64_syscall_fn)(void* emu, void* user_data);

/* Fault callback invoked on guest faults (SIGSEGV/SIGBUS/SIGFPE/SIGILL/SIGTRAP) after
 * Box64 internal SMC write-protection and callret checks have been processed.
 * For hardware signals inside DynaBlocks, emu already holds exact recovered guest RIP,
 * GPRs, XMM0..15, and LBT RFLAGS before this callback runs.
 * For software traps (INT3, UD2, DIV0, INT 0x29/2C/2D), ucontext is NULL.
 * May also be invoked when host C code faults on guest memory (box64_cpu_in_guest(emu)==0).
 * Return BOX64_FAULT_UNHANDLED (0), BOX64_FAULT_RETRY (1), or BOX64_FAULT_REDIRECT (2). */
typedef int (*box64_fault_fn)(void* emu, int sig, void* siginfo, void* ucontext,
                              uint64_t fault_addr, void* user_data);

/* Safepoint callback invoked in normal (non-signal) thread context when another thread
 * calls box64_cpu_request_stop(). Safe to take mutexes, wait for NtResumeThread,
 * inspect/modify emu registers, deliver APCs, or set quit. */
typedef void (*box64_stop_fn)(void* emu, void* user_data);

/* Engine lifecycle & configuration */
int  box64_cpu_init(int use_dynarec, int strongmem, int log_level);
int  box64_cpu_has_lbt(void);
int  box64_cpu_get_dynarec_enabled(void);

void box64_cpu_set_syscall_handler(box64_syscall_fn fn);
void box64_cpu_set_fault_handler(box64_fault_fn fn);
void box64_cpu_set_stop_handler(box64_stop_fn fn);

/* Thread / CPU context management */
void* box64_cpu_create_thread(uint64_t stack_top, uint64_t teb_gs_base, void* user_data);
void  box64_cpu_destroy_thread(void* emu);
void  box64_cpu_set_gs_base(void* emu, uint64_t base);
uint64_t box64_cpu_get_gs_base(void* emu);
void  box64_cpu_set_fs_base(void* emu, uint64_t base);
uint64_t box64_cpu_get_fs_base(void* emu);
void* box64_cpu_get_user_data(void* emu);
void  box64_cpu_set_user_data(void* emu, void* user_data);
void* box64_cpu_current_emu(void);
int   box64_cpu_in_guest(void* emu);

/* Execution (supports reentrant nested calls inside box64_syscall_fn for user callbacks).
 * Resets quit flag on entry, runs until box64_cpu_set_quit(emu, non-zero) is set,
 * and restores outer quit state on return. Returns the quit code set by caller (or 0). */
int  box64_cpu_run(void* emu);
void box64_cpu_set_quit(void* emu, int val);
int  box64_cpu_get_quit(void* emu);

/* Async thread suspension / safepoint trigger (safe to call from another thread).
 * Pass host_tid = syscall(SYS_gettid) of the target thread (or 0 to only set the flag). */
int  box64_cpu_request_stop(void* emu, int host_tid);
int  box64_cpu_stop_signal_number(void);

/* Register & state accessors */
void     box64_cpu_get_regs(void* emu, box64_cpu_regs_t* out);
void     box64_cpu_set_regs(void* emu, const box64_cpu_regs_t* in);
uint64_t box64_cpu_get_reg(void* emu, int idx);
void     box64_cpu_set_reg(void* emu, int idx, uint64_t val);
uint64_t box64_cpu_get_rip(void* emu);
void     box64_cpu_set_rip(void* emu, uint64_t rip);
uint64_t box64_cpu_get_rflags(void* emu);
void     box64_cpu_set_rflags(void* emu, uint64_t rflags);
uint32_t box64_cpu_get_mxcsr(void* emu);
void     box64_cpu_set_mxcsr(void* emu, uint32_t mxcsr);
void     box64_cpu_get_xmm(void* emu, int idx, void* out16);
void     box64_cpu_set_xmm(void* emu, int idx, const void* in16);

/* Fault helper: classify a SIGSEGV as BOX64_ACCESS_READ (0), WRITE (1), or EXEC (8) */
int box64_cpu_fault_access_type(void* emu, int sig, void* siginfo, void* ucontext, uint64_t fault_addr);

/* Memory & SMC synchronization hooks (prot uses Linux PROT_NONE/PROT_READ/PROT_WRITE/PROT_EXEC) */
void box64_cpu_mem_protect(uint64_t addr, uint64_t size, int prot);
void box64_cpu_mem_unmap(uint64_t addr, uint64_t size);
void box64_cpu_invalidate_range(uint64_t addr, uint64_t size);
void box64_cpu_prepare_host_write(uint64_t addr, uint64_t size);

#ifdef __cplusplus
}
#endif

#endif /* BOX64_CPU_H */
