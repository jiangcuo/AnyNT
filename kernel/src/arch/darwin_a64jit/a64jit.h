#ifndef A64JIT_H
#define A64JIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Windows NTSTATUS exception codes delivered to a64jit_exception_fn
 * ========================================================================= */
#define A64JIT_STATUS_GUARD_PAGE_VIOLATION   0x80000001u
#define A64JIT_STATUS_DATATYPE_MISALIGNMENT  0x80000002u
#define A64JIT_STATUS_BREAKPOINT             0x80000003u
#define A64JIT_STATUS_SINGLE_STEP            0x80000004u
#define A64JIT_STATUS_ACCESS_VIOLATION       0xC0000005u
#define A64JIT_STATUS_ILLEGAL_INSTRUCTION    0xC000001Du
#define A64JIT_STATUS_PRIVILEGED_INSTRUCTION 0xC0000096u

/* =========================================================================
 * Return values for a64jit_exception_fn
 * ========================================================================= */
enum {
    A64JIT_EXC_UNHANDLED = 0, /* Unhandled exception: abort / unwind run with error */
    A64JIT_EXC_CONTINUE  = 1, /* Resume execution using (possibly mutated) regs */
    A64JIT_EXC_EXIT_RUN  = 2  /* Cleanly unwind the current a64jit_run() invocation */
};

/* =========================================================================
 * 4 KiB virtual memory protection bitmask (for 4K-on-16K shadow VM)
 * ========================================================================= */
#define A64JIT_PROT_NONE    0x00u /* Explicit PAGE_NOACCESS */
#define A64JIT_PROT_READ    0x01u
#define A64JIT_PROT_WRITE   0x02u
#define A64JIT_PROT_EXEC    0x04u
#define A64JIT_PROT_GUARD   0x10u /* One-shot Windows PAGE_GUARD */
#define A64JIT_PROT_RESERVE 0x20u /* Uncommitted MEM_RESERVE / MEM_DECOMMIT */
#define A64JIT_PROT_SOFT_RO 0x40u /* PE image non-exec read-only section: may share 16 KiB RW page with writable sibling */

/* =========================================================================
 * Guest ARM64 architectural state
 *
 * Note on x[18]:
 *   On macOS Apple Silicon, XNU zeroes hardware x18 on syscalls, timer IRQ
 *   preemptions, and sigreturn. anynt-a64jit virtualizes Windows guest x18
 *   (TEB pointer) completely in thread-local state; regs->x[18] ALWAYS holds
 *   the exact guest Windows TEB value on syscall/exception callbacks and
 *   a64jit_run() entry/exit.
 * ========================================================================= */
typedef struct a64jit_vreg_s {
    uint64_t lo;
    uint64_t hi;
} a64jit_vreg_t;

typedef struct a64jit_regs_s {
    uint64_t      x[31];     /* Offset 0x000: x0..x30 (x[18] = virtual Windows TEB) */
    uint64_t      sp;        /* Offset 0x0F8: Guest SP */
    uint64_t      pc;        /* Offset 0x100: Guest PC */
    uint64_t      nzcv;      /* Offset 0x108: NZCV flags in bits [31:28] (ARM64 PSTATE format) */
    a64jit_vreg_t v[32];     /* Offset 0x110: NEON/FP v0..v31 (16-byte aligned, 512 bytes) */
    uint32_t      fpcr;      /* Offset 0x310: Floating-point Control Register */
    uint32_t      fpsr;      /* Offset 0x314: Floating-point Status Register */
    uint64_t      _reserved; /* Offset 0x318: Padding to 16-byte multiple (total 0x320 = 800 B) */
} a64jit_regs_t;

/* Opaque per-thread JIT execution context */
typedef struct a64jit_thread_s a64jit_thread_t;

/* =========================================================================
 * Callbacks
 * ========================================================================= */

/* Invoked whenever translated guest code executes `svc #imm16`.
 * - `ssn` is the exact 16-bit immediate from `svc #imm16`.
 * - `regs` holds full flushed guest state, with `regs->pc` set to the next
 *   guest instruction (`svc_pc + 4`) and `regs->x[18]` equal to virtual TEB.
 * - The callback may mutate ANY field of `*regs` (including `pc`, `sp`,
 *   `x[0..30]`, `nzcv`, `v[0..31]`, `fpcr`, `fpsr` — e.g. `NtContinue`),
 *   invoke a nested reentrant `a64jit_run(thread, &nested_regs)` (e.g.
 *   `KiUserCallbackDispatcher`), or call `a64jit_exit_run(thread, code)`
 *   (e.g. `NtCallbackReturn` / `NtTerminateThread`). */
typedef void (*a64jit_syscall_fn)(a64jit_thread_t* thread,
                                  uint16_t ssn,
                                  a64jit_regs_t* regs,
                                  void* user_data);

/* Invoked on guest synchronous exceptions and translated traps:
 * - `code`: A64JIT_STATUS_* Windows NTSTATUS code.
 * - `fault_addr`:
 *     * For ACCESS_VIOLATION / GUARD_PAGE_VIOLATION / DATATYPE_MISALIGNMENT:
 *       faulting virtual address (`FAR_EL1`).
 *     * For BREAKPOINT (`brk #imm16`): the 16-bit immediate `imm16` (e.g. 0xF000).
 *     * For ILLEGAL_INSTRUCTION: faulting guest PC.
 * - `is_write`: non-zero for a memory write fault.
 * - `is_exec`:  non-zero for an instruction fetch / execute fault.
 * - `regs`: full recovered guest state, with `regs->pc` pointing at the EXACT
 *   faulting guest instruction.
 * - Return A64JIT_EXC_CONTINUE to resume from (possibly updated) `*regs`,
 *   A64JIT_EXC_EXIT_RUN to cleanly unwind the active `a64jit_run()`, or
 *   A64JIT_EXC_UNHANDLED to terminate/fail the run.
 *   Note: for A64JIT_STATUS_BREAKPOINT, if resuming past `brk`, the callback
 *   should advance `regs->pc += 4` (or redirect to a handler) before returning
 *   A64JIT_EXC_CONTINUE. For A64JIT_STATUS_GUARD_PAGE_VIOLATION, the one-shot
 *   GUARD bit has ALREADY been cleared before invoking this callback; returning
 *   A64JIT_EXC_CONTINUE without changing `regs->pc` retries the instruction. */
typedef int (*a64jit_exception_fn)(a64jit_thread_t* thread,
                                   uint32_t code,
                                   uint64_t fault_addr,
                                   int is_write,
                                   int is_exec,
                                   a64jit_regs_t* regs,
                                   void* user_data);

/* =========================================================================
 * Engine lifecycle & global configuration
 * ========================================================================= */

/* Initialize the global JIT runtime (idempotent, thread-safe):
 * - Allocates TSD keys and verifies direct `(tpidrro_el0 & ~7) + key*8` access.
 * - Initializes the MAP_JIT code cache and block table.
 * - Installs macOS SIGBUS/SIGSEGV/SIGILL/SIGTRAP handlers with SA_ONSTACK.
 * Returns 0 on success, negative errno on failure. */
int a64jit_global_init(void);

/* Register a host 4 KiB RW page backing Windows KUSER_SHARED_DATA at guest VA
 * 0x7FFE0000 (which lies inside macOS mandatory 4 GiB __PAGEZERO).
 * Pass NULL to disable KUSER_SHARED_DATA emulation. */
void  a64jit_set_kusd(void* rw_page_4k);
void* a64jit_get_kusd(void);

/* Configure the 4 GiB host backing window base used for virtualized <4 GiB guest VAs
 * in 32-bit WOW64 processes (0 = disabled for 64-bit processes; 0x8000000000ULL for WOW64). */
void     a64jit_set_wow32_base(uint64_t host_base);
uint64_t a64jit_get_wow32_base(void);

/* Optional global fallback callbacks used when a thread's own callback is NULL. */
void a64jit_set_global_syscall_handler(a64jit_syscall_fn fn);
void a64jit_set_global_exception_handler(a64jit_exception_fn fn);

/* =========================================================================
 * Thread context lifecycle & execution
 * ========================================================================= */

/* Create a JIT thread context with initial virtual x18 (`teb_va`) and callbacks.
 * May be created on any thread; TSD binding occurs automatically on a64jit_run(). */
a64jit_thread_t* a64jit_thread_create(uint64_t teb_va,
                                      a64jit_syscall_fn syscall_fn,
                                      a64jit_exception_fn exception_fn,
                                      void* user_data);

/* Destroy a JIT thread context (must not be currently executing a64jit_run). */
void a64jit_thread_destroy(a64jit_thread_t* thread);

void     a64jit_thread_set_teb(a64jit_thread_t* thread, uint64_t teb_va);
uint64_t a64jit_thread_get_teb(const a64jit_thread_t* thread);
void*    a64jit_thread_get_user_data(const a64jit_thread_t* thread);
void     a64jit_thread_set_user_data(a64jit_thread_t* thread, void* user_data);
a64jit_thread_t* a64jit_current_thread(void);

/* Execute guest ARM64 code beginning at `regs->pc` on the current OS thread.
 * - On entry, if `regs->x[18] == 0`, inherits `thread`'s current TEB into
 *   `regs->x[18]`; otherwise updates `thread`'s TEB to `regs->x[18]`.
 * - Fully reentrant: may be called nested from inside `syscall_fn` or
 *   `exception_fn` (e.g. `KiUserCallbackDispatcher` / `guest_call`), preserving
 *   outer frames cleanly on the host stack.
 * - Runs until `a64jit_exit_run(thread, code)` is invoked (or an unhandled
 *   exception occurs).
 * - On return, `*regs` contains the guest register snapshot at exit, and the
 *   return value is the `exit_code` passed to `a64jit_exit_run()` (or a
 *   negative error code on fatal internal/unhandled failure). */
int  a64jit_run(a64jit_thread_t* thread, a64jit_regs_t* regs);

/* Request clean unwind of the innermost active `a64jit_run()` on `thread`.
 * Safe to call from `syscall_fn` (e.g. `NtCallbackReturn`) or `exception_fn`. */
void a64jit_exit_run(a64jit_thread_t* thread, int exit_code);

/* =========================================================================
 * Code cache invalidation (SMC / dynamic JIT / unmap)
 * ========================================================================= */

/* Invalidate all translated blocks overlapping `[addr, addr + size)`.
 * Unlinks incoming direct branch chains and flushes matching IBTC entries
 * across all threads so subsequent execution re-translates fresh guest bytes. */
void a64jit_invalidate_range(uint64_t addr, size_t size);

/* Invalidate the entire translated code cache across all threads. */
void a64jit_flush_all_blocks(void);

/* =========================================================================
 * 4 KiB shadow virtual memory & PAGE_GUARD helpers (4K-on-16K)
 *
 * Note: These functions manage shadow 4 KiB protection metadata and host
 * 16 KiB `mprotect()` synchronization; they do NOT call `mmap()` or `munmap()`.
 * `a64jit_vm_unmap()` removes shadow tracking and invalidates code cache for
 * the range before the caller performs `munmap()`.
 * ========================================================================= */
int a64jit_vm_register(uint64_t addr, size_t size, uint32_t prot);
int a64jit_vm_protect(uint64_t addr, size_t size, uint32_t prot);
int a64jit_vm_unmap(uint64_t addr, size_t size);
int a64jit_vm_query(uint64_t addr, uint32_t* out_prot);
int a64jit_vm_zero(uint64_t dst_va, size_t len);

/* =========================================================================
 * Runtime telemetry / benchmark counters
 * ========================================================================= */
typedef struct a64jit_stats_s {
    uint64_t blocks_compiled;
    uint64_t blocks_invalidated;
    uint64_t chain_patches;
    uint64_t ibtc_misses;
    uint64_t syscalls;
    uint64_t kusd_faults;
    uint64_t guard_faults;
    uint64_t split_page_emulations;
    uint64_t x18_irq_recoveries;
} a64jit_stats_t;

void a64jit_get_stats(a64jit_stats_t* out_stats);
void a64jit_reset_stats(void);

/* =========================================================================
 * Stage 3: Cross-process persistent per-image .jitcache (MEM_IMAGE RO .text)
 * ========================================================================= */
typedef struct a64jit_image_origin_s {
    uint64_t device;
    uint64_t inode;
    uint64_t file_size;
    int64_t  changed_s;
    int64_t  changed_ns;
    int64_t  modified_s;
    int64_t  modified_ns;
    uint32_t image_size;
    uint32_t reserved;
} a64jit_image_origin_t;

/* Register a canonically-mapped read-only PE image for persistent .jitcache
 * and immediately bulk-load any matching .jitcache into MAP_JIT.
 * Returns number of parent blocks loaded (>= 0), or < 0 if disabled/skipped. */
int a64jit_image_register_and_load(const char* cache_path,
                                   uint64_t base_va,
                                   uint64_t size,
                                   const a64jit_image_origin_t* origin);

/* Persist monotonically grown .jitcache files atomically for all registered
 * images. Safe to call at clean process exit after peer threads stop. */
void a64jit_image_cache_save_all(void);

#ifdef __cplusplus
}
#endif

#endif /* A64JIT_H */
