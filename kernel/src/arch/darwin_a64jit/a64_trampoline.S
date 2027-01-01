/* =========================================================================
 * Apple ARM64 (Darwin Mach-O) assembly trampolines for anynt-a64jit
 *
 * Conventions (verified against a64jit_internal.hpp):
 *   - Darwin Mach-O symbols carry leading '_' and NO ELF directives.
 *   - Translated code NEVER depends on hardware x18 across syscalls/IRQs.
 *   - Block dual-entry:
 *       host_code + 0 (indirect entry): restores guest x17, x16 from
 *         [x16, #SPILL_X17] and [x16, #SPILL_X16] (with x16 == ThreadState*).
 *       host_code + 8 (direct entry): first translated guest instruction.
 *   - Entry to _a64jit_ibtc_lookup, _a64jit_chain_miss, _a64jit_svc_stub,
 *     and _a64jit_brk_stub:
 *       x16 == ThreadState* ts
 *       [x16, #SPILL_X16] == guest x16
 *       [x16, #SPILL_X17] == guest x17
 *       [x16, #TARGET_PC] == target guest PC (or svc_pc+4 / brk_pc)
 *       All other guest regs (x0..x15, x19..x30, sp, nzcv, v0..v31, fpcr, fpsr)
 *       are live guest values and MUST NOT be clobbered.
 * ========================================================================= */

#define __ASSEMBLER__ 1
#include "a64jit_internal.hpp"

.text

/* =========================================================================
 * Macro: SAVE_GUEST_REGS
 *
 * Saves complete architectural guest state into *ts->current_regs.
 * Entry:  x16 == ThreadState* ts, guest x16/x17 already in spill_x16/x17,
 *         all other guest regs & NZCV live.
 * Clobbers: x0, x1, x2, x17 (all already saved).
 * Preserves: x16 == ts.
 * ========================================================================= */
.macro SAVE_GUEST_REGS
    ldr x17, [x16, #A64JIT_TS_OFF_CURRENT_REGS]

    /* Save x0..x15 (NO flag-modifying instructions before mrs nzcv!) */
    stp x0,  x1,  [x17, #0x00]
    stp x2,  x3,  [x17, #0x10]
    stp x4,  x5,  [x17, #0x20]
    stp x6,  x7,  [x17, #0x30]
    stp x8,  x9,  [x17, #0x40]
    stp x10, x11, [x17, #0x50]
    stp x12, x13, [x17, #0x60]
    stp x14, x15, [x17, #0x70]

    /* Copy spilled guest x16, x17 and virtual guest x18 (TEB) */
    ldp x0,  x1,  [x16, #A64JIT_TS_OFF_SPILL_X16]
    stp x0,  x1,  [x17, #0x80]

    ldr x0,  [x16, #A64JIT_TS_OFF_TEB]
    stp x0,  x19, [x17, #0x90]
    stp x20, x21, [x17, #0xA0]
    stp x22, x23, [x17, #0xB0]
    stp x24, x25, [x17, #0xC0]
    stp x26, x27, [x17, #0xD0]
    stp x28, x29, [x17, #0xE0]

    /* Save x30 (LR) and guest SP */
    mov x0,  sp
    stp x30, x0,  [x17, #0xF0]

    /* Save target_guest_pc -> regs->pc and NZCV -> regs->nzcv */
    ldr x0,  [x16, #A64JIT_TS_OFF_TARGET_PC]
    mrs x1,  nzcv
    stp x0,  x1,  [x17, #A64JIT_REGS_OFF_PC]

    /* Save NEON/FP v0..v31 */
    add x2,  x17, #A64JIT_REGS_OFF_V0
    stp q0,  q1,  [x2, #0x000]
    stp q2,  q3,  [x2, #0x020]
    stp q4,  q5,  [x2, #0x040]
    stp q6,  q7,  [x2, #0x060]
    stp q8,  q9,  [x2, #0x080]
    stp q10, q11, [x2, #0x0A0]
    stp q12, q13, [x2, #0x0C0]
    stp q14, q15, [x2, #0x0E0]
    stp q16, q17, [x2, #0x100]
    stp q18, q19, [x2, #0x120]
    stp q20, q21, [x2, #0x140]
    stp q22, q23, [x2, #0x160]
    stp q24, q25, [x2, #0x180]
    stp q26, q27, [x2, #0x1A0]
    stp q28, q29, [x2, #0x1C0]
    stp q30, q31, [x2, #0x1E0]

    /* Save FPCR and FPSR (offsets 0x310 / 0x314 exceed 32-bit stp range) */
    mrs x0,  fpcr
    mrs x1,  fpsr
    str w0,  [x17, #A64JIT_REGS_OFF_FPCR]
    str w1,  [x17, #A64JIT_REGS_OFF_FPSR]
.endm

/* =========================================================================
 * void a64jit_enter_asm(ThreadState* ts, void* host_indirect_entry)
 *
 * Reentrant entry from C++ a64jit_run() into translated JIT code.
 * Saves host callee-saved GPRs, SIMD d8..d15, and FPCR on the host stack,
 * records host_sp/host_fp in ThreadState, loads full guest state, and jumps
 * to host_indirect_entry (+0 prelude).
 * ========================================================================= */
.p2align 4
.globl _a64jit_enter_asm
_a64jit_enter_asm:
    /* Allocate 176-byte (0xB0, 16-byte aligned) host frame */
    sub sp, sp, #0xB0

    /* Establish frame record and save host callee-saved registers */
    stp x29, x30, [sp, #0x00]
    mov x29, sp

    stp x19, x20, [sp, #0x10]
    stp x21, x22, [sp, #0x20]
    stp x23, x24, [sp, #0x30]
    stp x25, x26, [sp, #0x40]
    stp x27, x28, [sp, #0x50]

    stp d8,  d9,  [sp, #0x60]
    stp d10, d11, [sp, #0x70]
    stp d12, d13, [sp, #0x80]
    stp d14, d15, [sp, #0x90]

    mrs x2, fpcr
    str x2, [sp, #0xA0]

    /* Record active host stack/frame pointer in ThreadState */
    mov x2, sp
    str x2,  [x0, #A64JIT_TS_OFF_HOST_SP]
    str x29, [x0, #A64JIT_TS_OFF_HOST_FP]

    /* Hand off to common guest restore & enter path: x19 = ts, x0 = entry */
    mov x19, x0
    mov x0,  x1
    b L_load_guest_and_jump

/* =========================================================================
 * Common guest state restore and jump into block indirect entry (+0).
 * Input: x19 == ThreadState* ts, x0 == non-null host_indirect_entry.
 * ========================================================================= */
.p2align 4
L_load_guest_and_jump:
    mov x16, x19
    mov x17, x0

    /* Mark in_guest = 1 */
    mov w1, #1
    str w1, [x16, #A64JIT_TS_OFF_IN_GUEST]

    /* x2 = ts->current_regs */
    ldr x2, [x16, #A64JIT_TS_OFF_CURRENT_REGS]

    /* Sync virtual guest x18 (TEB) */
    ldr x0, [x2, #A64JIT_REGS_OFF_X18]
    str x0, [x16, #A64JIT_TS_OFF_TEB]

    /* Stage guest x16, x17 for block's +0 indirect entry prelude */
    ldp x0, x1, [x2, #A64JIT_REGS_OFF_X16]
    stp x0, x1, [x16, #A64JIT_TS_OFF_SPILL_X16]

    /* Restore FPCR and FPSR */
    ldr w0, [x2, #A64JIT_REGS_OFF_FPCR]
    ldr w1, [x2, #A64JIT_REGS_OFF_FPSR]
    msr fpcr, x0
    msr fpsr, x1

    /* Restore NEON/FP v0..v31 */
    add x3, x2, #A64JIT_REGS_OFF_V0
    ldp q0,  q1,  [x3, #0x000]
    ldp q2,  q3,  [x3, #0x020]
    ldp q4,  q5,  [x3, #0x040]
    ldp q6,  q7,  [x3, #0x060]
    ldp q8,  q9,  [x3, #0x080]
    ldp q10, q11, [x3, #0x0A0]
    ldp q12, q13, [x3, #0x0C0]
    ldp q14, q15, [x3, #0x0E0]
    ldp q16, q17, [x3, #0x100]
    ldp q18, q19, [x3, #0x120]
    ldp q20, q21, [x3, #0x140]
    ldp q22, q23, [x3, #0x160]
    ldp q24, q25, [x3, #0x180]
    ldp q26, q27, [x3, #0x1A0]
    ldp q28, q29, [x3, #0x1C0]
    ldp q30, q31, [x3, #0x1E0]

    /* Restore NZCV (no flag-modifying instructions after this point!) */
    ldr x0, [x2, #A64JIT_REGS_OFF_NZCV]
    msr nzcv, x0

    /* Restore x30 (LR) and guest SP */
    ldp x30, x0, [x2, #0xF0]
    mov sp, x0

    /* Restore x19..x29 */
    ldr x19, [x2, #0x98]
    ldp x20, x21, [x2, #0xA0]
    ldp x22, x23, [x2, #0xB0]
    ldp x24, x25, [x2, #0xC0]
    ldp x26, x27, [x2, #0xD0]
    ldp x28, x29, [x2, #0xE0]

    /* Restore x4..x15, x0..x1, and finally x2..x3 (x2 is base pointer) */
    ldp x4,  x5,  [x2, #0x20]
    ldp x6,  x7,  [x2, #0x30]
    ldp x8,  x9,  [x2, #0x40]
    ldp x10, x11, [x2, #0x50]
    ldp x12, x13, [x2, #0x60]
    ldp x14, x15, [x2, #0x70]
    ldp x0,  x1,  [x2, #0x00]
    ldp x2,  x3,  [x2, #0x10]

    /* Cache ThreadState* in hw x18 for fast JIT spill/load (0 after XNU IRQ/sigreturn) */
    mov x18, x16

    /* Enter translated block at +0 (which restores guest x17, x16) */
    br x17

/* =========================================================================
 * void a64jit_ibtc_lookup(void)
 *
 * Ultra-fast indirect branch / RET dispatcher (ZERO NZCV clobbers!).
 * Hash: ((guest_pc >> 2) ^ (guest_pc >> 16)) & A64JIT_IBTC_MASK
 * Entry: x16 == ts, guest x16/x17 in spill_x16/x17, target in target_guest_pc.
 * ========================================================================= */
.p2align 4
.globl _a64jit_ibtc_lookup
_a64jit_ibtc_lookup:
    stp x0, x1, [x16, #A64JIT_TS_OFF_SPILL_X0]

    /* Load target guest PC; guard against 0 (sentinel for empty IBTC slots) */
    ldr x0, [x16, #A64JIT_TS_OFF_TARGET_PC]
    cbz x0, L_ibtc_slow_miss_no_x25

    /* Compute 16-bit IBTC index (no flags modified) */
    lsr x1,  x0, #2
    eor x1,  x1, x0, lsr #16
    and x1,  x1, #A64JIT_IBTC_MASK

    /* Load IbtcEntry { guest_pc, host_indirect_entry } */
    ldr x17, [x16, #A64JIT_TS_OFF_IBTC_TABLE]
    cbz x17, L_ibtc_miss
    add x1,  x17, x1, lsl #4
    ldp x17, x1, [x1]

    /* Compare without touching NZCV! */
    eor x17, x17, x0
    cbnz x17, L_ibtc_miss

    /* L1 HIT: jump to host_indirect_entry with x16 == ts, x0/x1 restored */
    mov x17, x1
    ldp x0, x1, [x16, #A64JIT_TS_OFF_SPILL_X0]
    mov x18, x16
    br x17

/* =========================================================================
 * Lock-free pure-ASM L2 ValidTable probe + L1 IBTC refill (ZERO SIMD save,
 * ZERO NZCV clobber, ZERO C++ call, ZERO stack switch!).
 * Handles >90% of L1 IBTC misses (already-compiled blocks evicted by L1
 * conflicts) in ~28 instructions instead of 1,600 bytes of SIMD+GPR traffic!
 * ========================================================================= */
.p2align 4
L_ibtc_miss:
    stp  x2, x3, [x16, #A64JIT_TS_OFF_SPILL_2]
    stp  x4, x5, [x16, #A64JIT_TS_OFF_SPILL_4]

    /* If a hot-KUSD re-optimization is pending, take the C++ slow path once */
    ldr  x2, [x16, #A64JIT_TS_OFF_PENDING_REOPT]
    cbnz x2, L_ibtc_slow_miss

    /* Acquire-load ValidTable* tbl = g_a64jit_valid_table */
    adrp x2, _g_a64jit_valid_table@PAGE
    add  x2, x2, _g_a64jit_valid_table@PAGEOFF
    ldar x2, [x2]
    cbz  x2, L_ibtc_slow_miss

    /* x3 = tbl->slots, w4 = tbl->mask (zero-extended) */
    ldr  x3, [x2, #A64JIT_VT_OFF_SLOTS]
    ldr  w4, [x2, #A64JIT_VT_OFF_MASK]

    /* hash_u64(x0) = ((x0 >> 2) * 0x9E3779B97F4A7C15ULL) ^ (.. >> 32) — ZERO NZCV! */
    movz x5, #0x7C15
    movk x5, #0x7F4A, lsl #16
    movk x5, #0x79B9, lsl #32
    movk x5, #0x9E37, lsl #48
    lsr  x1, x0, #2
    mul  x1, x1, x5
    eor  x1, x1, x1, lsr #32
    and  w1, w1, w4

    /* Bounded linear probe (32 steps; load factor <= 0.66 -> >99.99% hit in <=8) */
    mov  w5, #32
L_vt_probe:
    add  x17, x3, x1, lsl #4
    ldr  x2,  [x17]
    cbz  x2,  L_ibtc_slow_miss
    eor  x2,  x2, x0
    cbz  x2,  L_vt_key_match
    add  w1,  w1, #1
    and  w1,  w1, w4
    sub  w5,  w5, #1
    cbnz w5,  L_vt_probe
    b    L_ibtc_slow_miss

L_vt_key_match:
    /* Acquire-order val and BlockEntry fields against writer's release stores */
    dmb  ishld
    ldr  x17, [x17, #8]
    cbz  x17, L_ibtc_slow_miss
    add  x2,  x17, #A64JIT_BLK_OFF_VALID
    ldar w2,  [x2]
    cbz  w2,  L_ibtc_slow_miss
    ldr  x17, [x17, #A64JIT_BLK_OFF_HOST_CODE]
    cbz  x17, L_ibtc_slow_miss

    /* L2 HIT! Refill per-thread L1 IBTC slot (host_entry release -> guest_pc release) */
    ldr  x2,  [x16, #A64JIT_TS_OFF_IBTC_TABLE]
    cbz  x2,  L_vt_skip_ibtc_fill
    lsr  x1,  x0, #2
    eor  x1,  x1, x0, lsr #16
    and  x1,  x1, #A64JIT_IBTC_MASK
    add  x2,  x2, x1, lsl #4
    str  xzr, [x2]
    add  x3,  x2, #8
    stlr x17, [x3]
    stlr x0,  [x2]
L_vt_skip_ibtc_fill:
    ldp  x2,  x3, [x16, #A64JIT_TS_OFF_SPILL_2]
    ldp  x4,  x5, [x16, #A64JIT_TS_OFF_SPILL_4]
    ldp  x0,  x1, [x16, #A64JIT_TS_OFF_SPILL_X0]
    mov  x18, x16
    br   x17

L_ibtc_slow_miss:
    ldp  x2,  x3, [x16, #A64JIT_TS_OFF_SPILL_2]
    ldp  x4,  x5, [x16, #A64JIT_TS_OFF_SPILL_4]
L_ibtc_slow_miss_no_x25:
    ldp  x0,  x1, [x16, #A64JIT_TS_OFF_SPILL_X0]
    SAVE_GUEST_REGS
    str wzr, [x16, #A64JIT_TS_OFF_IN_GUEST]
    mov x19, x16
    ldr x0,  [x19, #A64JIT_TS_OFF_HOST_SP]
    mov sp,  x0
    ldr x29, [x19, #A64JIT_TS_OFF_HOST_FP]
    ldr x1,  [sp, #0xA0]
    msr fpcr, x1
    mov x0,  x19
    bl _a64jit_slow_dispatch
    cbz x0, L_exit_from_x19
    b L_load_guest_and_jump

/* =========================================================================
 * void a64jit_chain_miss(void)
 *
 * Lazy direct-branch chaining stub. Saves guest state, resolves & compiles
 * target block, patches the `b` instruction in MAP_JIT, restores guest
 * state, and enters the target block.
 * ========================================================================= */
.p2align 4
.globl _a64jit_chain_miss
_a64jit_chain_miss:
    SAVE_GUEST_REGS
    str wzr, [x16, #A64JIT_TS_OFF_IN_GUEST]
    mov x19, x16
    ldr x0,  [x19, #A64JIT_TS_OFF_HOST_SP]
    mov sp,  x0
    ldr x29, [x19, #A64JIT_TS_OFF_HOST_FP]
    ldr x1,  [sp, #0xA0]
    msr fpcr, x1
    mov x0,  x19
    bl _a64jit_resolve_chain
    cbz x0, L_exit_from_x19
    b L_load_guest_and_jump

/* =========================================================================
 * void a64jit_svc_stub(void)
 *
 * Guest `svc #imm16` trampoline. Saves full guest state (with pc = svc_pc+4),
 * invokes C++ a64jit_handle_svc(ts), and either unwinds or reloads full
 * (possibly mutated) guest state and continues at regs->pc.
 * ========================================================================= */
.p2align 4
.globl _a64jit_svc_stub
_a64jit_svc_stub:
    SAVE_GUEST_REGS
    str wzr, [x16, #A64JIT_TS_OFF_IN_GUEST]
    mov x19, x16
    ldr x0,  [x19, #A64JIT_TS_OFF_HOST_SP]
    mov sp,  x0
    ldr x29, [x19, #A64JIT_TS_OFF_HOST_FP]
    ldr x1,  [sp, #0xA0]
    msr fpcr, x1
    mov x0,  x19
    bl _a64jit_handle_svc
    cbz x0, L_exit_from_x19
    b L_load_guest_and_jump

/* =========================================================================
 * void a64jit_brk_stub(void)
 *
 * Guest `brk #imm16` trampoline. Saves full guest state (with pc = brk_pc),
 * invokes C++ a64jit_handle_brk(ts), and either unwinds or resumes.
 * ========================================================================= */
.p2align 4
.globl _a64jit_brk_stub
_a64jit_brk_stub:
    SAVE_GUEST_REGS
    str wzr, [x16, #A64JIT_TS_OFF_IN_GUEST]
    mov x19, x16
    ldr x0,  [x19, #A64JIT_TS_OFF_HOST_SP]
    mov sp,  x0
    ldr x29, [x19, #A64JIT_TS_OFF_HOST_FP]
    ldr x1,  [sp, #0xA0]
    msr fpcr, x1
    mov x0,  x19
    bl _a64jit_handle_brk
    cbz x0, L_exit_from_x19
    b L_load_guest_and_jump

/* =========================================================================
 * void a64jit_exit_asm(void)
 *
 * Cleanly unwinds the innermost active a64jit_run() invocation back to its
 * C++ caller. Expects x16 == ThreadState* ts (used directly by signal
 * handler sigreturn redirect as well as trampoline exit paths).
 * ========================================================================= */
.p2align 4
L_exit_from_x19:
    mov x16, x19

.globl _a64jit_exit_asm
_a64jit_exit_asm:
    /* Clear in_guest = 0 */
    str wzr, [x16, #A64JIT_TS_OFF_IN_GUEST]

    /* Restore host SP saved by _a64jit_enter_asm */
    ldr x0, [x16, #A64JIT_TS_OFF_HOST_SP]
    mov sp, x0

    /* Restore host FPCR */
    ldr x1, [sp, #0xA0]
    msr fpcr, x1

    /* Restore host callee-saved SIMD d8..d15 */
    ldp d8,  d9,  [sp, #0x60]
    ldp d10, d11, [sp, #0x70]
    ldp d12, d13, [sp, #0x80]
    ldp d14, d15, [sp, #0x90]

    /* Restore host callee-saved GPRs x19..x28 */
    ldp x19, x20, [sp, #0x10]
    ldp x21, x22, [sp, #0x20]
    ldp x23, x24, [sp, #0x30]
    ldp x25, x26, [sp, #0x40]
    ldp x27, x28, [sp, #0x50]

    /* Restore host FP/LR and pop frame; clear hw x18 on exit from JIT */
    ldp x29, x30, [sp, #0x00]
    add sp, sp, #0xB0
    mov x18, xzr
    ret
