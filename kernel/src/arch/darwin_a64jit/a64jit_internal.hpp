#ifndef A64JIT_INTERNAL_HPP
#define A64JIT_INTERNAL_HPP

/* =========================================================================
 * Assembly-shared offsets & constants (includable from both .S and .cpp!)
 * ========================================================================= */

/* ThreadState (struct a64jit_thread_s) field byte offsets */
#define A64JIT_TS_OFF_TEB                0x000
#define A64JIT_TS_OFF_IBTC_TABLE         0x008
#define A64JIT_TS_OFF_IBTC_MASK          0x010
#define A64JIT_TS_OFF_SPILL_0            0x018 /* Translator spill slot 0 (base xT) */
#define A64JIT_TS_OFF_SPILL_1            0x020 /* Translator spill slot 1 (val xS)  */
#define A64JIT_TS_OFF_SPILL_X16          0x028 /* Trampoline/IBTC spill for x16     */
#define A64JIT_TS_OFF_SPILL_X17          0x030 /* Trampoline/IBTC spill for x17     */
#define A64JIT_TS_OFF_SPILL_X0           0x038 /* IBTC lookup scratch save for x0   */
#define A64JIT_TS_OFF_SPILL_X1           0x040 /* IBTC lookup scratch save for x1   */
#define A64JIT_TS_OFF_TARGET_PC          0x048 /* Target guest PC (IBTC/chain/svc/brk) */
#define A64JIT_TS_OFF_CHAIN_PATCH_SITE   0x050 /* Host `b` instruction addr to patch   */
#define A64JIT_TS_OFF_SVC_SSN            0x058 /* uint32_t imm16 for svc/brk (8B slot) */
#define A64JIT_TS_OFF_HOST_SP            0x060 /* Active RunFrame host SP              */
#define A64JIT_TS_OFF_HOST_FP            0x068 /* Active RunFrame host FP (x29)        */
#define A64JIT_TS_OFF_CURRENT_REGS       0x070 /* Active a64jit_regs_t*                */
#define A64JIT_TS_OFF_FN_IBTC_LOOKUP     0x078 /* &_a64jit_ibtc_lookup                 */
#define A64JIT_TS_OFF_FN_CHAIN_MISS      0x080 /* &_a64jit_chain_miss                  */
#define A64JIT_TS_OFF_FN_SVC_STUB        0x088 /* &_a64jit_svc_stub                    */
#define A64JIT_TS_OFF_FN_BRK_STUB        0x090 /* &_a64jit_brk_stub                    */
#define A64JIT_TS_OFF_IN_GUEST           0x098 /* uint32_t: 1 while inside JIT code    */
#define A64JIT_TS_OFF_NESTING_DEPTH      0x09C /* uint32_t: active a64jit_run() depth  */
/* Software LL/SC exclusive monitor (survives SIGBUS/SIGSEGV/timer-IRQ CLREX!) */
#define A64JIT_TS_OFF_EX_ADDR            0x0A0 /* uint64_t: monitored guest VA         */
#define A64JIT_TS_OFF_EX_LO              0x0A8 /* uint64_t: expected value / pair lo   */
#define A64JIT_TS_OFF_EX_HI              0x0B0 /* uint64_t: expected pair hi (LDXP)    */
#define A64JIT_TS_OFF_EX_SIZE            0x0B8 /* uint32_t: 0,1,2,4,8,0x14(WP),0x18(XP)*/
#define A64JIT_TS_OFF_SPILL_2            0x0C0 /* Translator extra spill slot 2        */
#define A64JIT_TS_OFF_SPILL_3            0x0C8 /* Translator extra spill slot 3        */
#define A64JIT_TS_OFF_SPILL_4            0x0D0 /* Translator extra spill slot 4        */
#define A64JIT_TS_OFF_SPILL_5            0x0D8 /* Translator extra spill slot 5        */
#define A64JIT_TS_OFF_RAS_IDX            0x0E0 /* uint32_t: Shadow RAS byte offset     */
#define A64JIT_TS_OFF_RAS_TABLE          0x0E8 /* IbtcEntry[64]: inline 1 KiB L1 RAS   */
#define A64JIT_TS_OFF_PENDING_REOPT      0x4E8 /* uint64_t: pending hot-KUSD reopt PC  */
#define A64JIT_RAS_ENTRIES               64u
#define A64JIT_RAS_BYTE_MASK             0x3F0u

/* ValidTable & BlockEntry offsets for lock-free ASM L2 IBTC refill */
#define A64JIT_VT_OFF_SLOTS              0x00
#define A64JIT_VT_OFF_MASK               0x0C
#define A64JIT_BLK_OFF_HOST_CODE         0x08
#define A64JIT_BLK_OFF_VALID             0x10

/* a64jit_regs_t field byte offsets */
#define A64JIT_REGS_OFF_X0               0x000
#define A64JIT_REGS_OFF_X16              0x080
#define A64JIT_REGS_OFF_X17              0x088
#define A64JIT_REGS_OFF_X18              0x090
#define A64JIT_REGS_OFF_X30              0x0F0
#define A64JIT_REGS_OFF_SP               0x0F8
#define A64JIT_REGS_OFF_PC               0x100
#define A64JIT_REGS_OFF_NZCV             0x108
#define A64JIT_REGS_OFF_V0               0x110
#define A64JIT_REGS_OFF_FPCR             0x310
#define A64JIT_REGS_OFF_FPSR             0x314
#define A64JIT_REGS_SIZE                 0x320

/* Per-thread IBTC geometry: 4,096 entries x 16 bytes = 64 KiB (fits M4 128 KiB L1D!)
 * Hash: ((guest_pc >> 2) ^ (guest_pc >> 16)) & A64JIT_IBTC_MASK */
#define A64JIT_IBTC_BITS                 12
#define A64JIT_IBTC_ENTRIES              (1u << A64JIT_IBTC_BITS)
#define A64JIT_IBTC_MASK                 (A64JIT_IBTC_ENTRIES - 1u)

/* =========================================================================
 * Self-healing hardware-x18 spill prologue contract (Translator <-> Runtime)
 *
 * Whenever translated code needs to spill a scratch register xT to ThreadState
 * without clobbering any guest register or NZCV, it emits this EXACT 4-insn
 * sequence (the ONLY place in the entire MAP_JIT code cache that touches hw x18):
 *
 *   +0x0: mrs x18, tpidrro_el0              // 0xD53BD072
 *   +0x4: and x18, x18, #~7                 // 0x927DF252
 *   +0x8: ldr x18, [x18, #g_ts_tsd_offset]  // 0xF9400252 | ((ts_off >> 3) << 10)
 *   +0xC: str xT,  [x18, #spill_off]        // 0xF9000240 | ((spill_off >> 3) << 10) | regT
 *   +0x10: mrs xT, tpidrro_el0              // (100% IRQ-safe from here onward!)
 *
 * If an XNU timer IRQ preempts the thread between +0x0 and +0xC and zeroes hw x18:
 *   - Fault at +0x8: uc->__ss.__x[18] == 0 and insn == (0xF9400252 | ((ts_off>>3)<<10))
 *     and next_insn (+0xC) matches (next_insn & 0xFFC003E0) == 0xF9000240.
 *     Signal handler stores uc->__ss.__x[rt] into *(uint64_t*)((uint8_t*)ts + off)
 *     and advances uc->__ss.__pc += 8 (landing directly on +0x10, no hw x18 use!).
 *   - Fault at +0xC: uc->__ss.__x[18] == 0 and (insn & 0xFFC003E0) == 0xF9000240.
 *     Signal handler stores uc->__ss.__x[rt] into *(uint64_t*)((uint8_t*)ts + off)
 *     and advances uc->__ss.__pc += 4 (landing directly on +0x10!).
 *
 * Because NO guest instruction referencing x18 is ever emitted verbatim, zero
 * false positives are possible, and forward progress is 100% guaranteed even
 * though XNU sigreturn also zeroes hw x18.
 *
 * Block dual-entry convention:
 *   Every translated BlockEntry starts at `host_code` (offset +0) with an
 *   8-byte indirect entry prelude:
 *     +0x0: ldr x17, [x16, #A64JIT_TS_OFF_SPILL_X17]
 *     +0x4: ldr x16, [x16, #A64JIT_TS_OFF_SPILL_X16]
 *     +0x8: <first translated guest instruction>   (= host_direct_entry)
 *   - IBTC entries and all asm trampolines enter at `host_code + 0` with
 *     x16 = ThreadState*, x17 = host_code, and guest x16/x17 in spill_x16/x17.
 *   - Direct branch chains (`b target`) patch directly to `host_code + 8`
 *     with zero prelude overhead!
 * ========================================================================= */
#define A64JIT_INSN_MRS_X18_TPIDRRO      0xD53BD072u
#define A64JIT_INSN_AND_X18_ALIGN        0x927DF252u
#define A64JIT_INSN_LDR_X18_TS_BASE      0xF9400252u
#define A64JIT_INSN_STR_X18_SPILL_MASK   0xFFC003E0u
#define A64JIT_INSN_STR_X18_SPILL_MATCH  0xF9000240u
#define A64JIT_BLOCK_DIRECT_OFFSET       8u

/* KUSER_SHARED_DATA guest VA range (Windows ARM64) */
#define A64JIT_KUSD_GUEST_BASE           0x7FFE0000ULL
#define A64JIT_KUSD_GUEST_SIZE           0x1000ULL

#ifndef __ASSEMBLER__

#include "a64jit.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

/* =========================================================================
 * IBTC entry (16 bytes)
 * ========================================================================= */
struct IbtcEntry {
    uint64_t guest_pc;
    uint64_t host_indirect_entry;
};
static_assert(sizeof(IbtcEntry) == 16, "IbtcEntry must be 16 bytes");

/* =========================================================================
 * Reentrant a64jit_run() activation frame (allocated on host C++ stack)
 * ========================================================================= */
struct RunFrame {
    RunFrame*      prev;
    a64jit_regs_t* regs;
    uint64_t       saved_host_sp;
    uint64_t       saved_host_fp;
    int32_t        exit_requested;
    int32_t        exit_code;
};

/* =========================================================================
 * Per-thread state (backing opaque `a64jit_thread_t`)
 * ========================================================================= */
struct a64jit_thread_s {
    /* ---- Assembly-accessed hot prefix (offsets static_assert'd below) ---- */
    uint64_t        teb;               /* 0x000: Virtual guest x18 (Windows TEB) */
    IbtcEntry*      ibtc_table;        /* 0x008: Per-thread 64 KiB IBTC array */
    uint64_t        ibtc_mask;         /* 0x010: A64JIT_IBTC_MASK (0xFFF) */
    uint64_t        spill_0;           /* 0x018: Translator spill slot 0 (xT) */
    uint64_t        spill_1;           /* 0x020: Translator spill slot 1 (xS) */
    uint64_t        spill_x16;         /* 0x028: Trampoline/IBTC spill for x16 */
    uint64_t        spill_x17;         /* 0x030: Trampoline/IBTC spill for x17 */
    uint64_t        spill_x0;          /* 0x038: IBTC scratch save for x0 */
    uint64_t        spill_x1;          /* 0x040: IBTC scratch save for x1 */
    uint64_t        target_guest_pc;   /* 0x048: Target guest PC */
    void*           chain_patch_site;  /* 0x050: Host `b` site for lazy chaining */
    uint32_t        svc_ssn;           /* 0x058: imm16 for svc or brk */
    uint32_t        _pad_svc;          /* 0x05C */
    uint64_t        host_sp;           /* 0x060: Active RunFrame host SP */
    uint64_t        host_fp;           /* 0x068: Active RunFrame host FP */
    a64jit_regs_t*  current_regs;      /* 0x070: Active guest register snapshot */
    void*           fn_ibtc_lookup;    /* 0x078: &_a64jit_ibtc_lookup */
    void*           fn_chain_miss;     /* 0x080: &_a64jit_chain_miss */
    void*           fn_svc_stub;       /* 0x088: &_a64jit_svc_stub */
    void*           fn_brk_stub;       /* 0x090: &_a64jit_brk_stub */
    uint32_t        in_guest;          /* 0x098: 1 while running translated code */
    uint32_t        nesting_depth;     /* 0x09C: Active a64jit_run() nesting depth */
    uint64_t        ex_addr;           /* 0x0A0: SW exclusive monitor guest VA */
    uint64_t        ex_lo;             /* 0x0A8: SW exclusive expected lo */
    uint64_t        ex_hi;             /* 0x0B0: SW exclusive expected hi */
    uint32_t        ex_size;           /* 0x0B8: SW exclusive access kind */
    uint32_t        _pad_ex;           /* 0x0BC */
    uint64_t        spill_2;           /* 0x0C0: Translator extra spill slot 2 */
    uint64_t        spill_3;           /* 0x0C8: Translator extra spill slot 3 */
    uint64_t        spill_4;           /* 0x0D0: Translator extra spill slot 4 */
    uint64_t        spill_5;           /* 0x0D8: Translator extra spill slot 5 */
    uint32_t        ras_idx;           /* 0x0E0: Shadow RAS ring byte offset   */
    uint32_t        _pad_ras;          /* 0x0E4 */
    IbtcEntry       ras[A64JIT_RAS_ENTRIES]; /* 0x0E8: Inline 64-entry shadow RAS */
    uint64_t        pending_kusd_reopt_pc;   /* 0x4E8: Block guest_pc to re-translate with hot KUSD fast-path */

    /* ---- C++-only runtime metadata ---- */
    RunFrame*           active_frame;
    a64jit_syscall_fn   syscall_fn;
    a64jit_exception_fn exception_fn;
    void*               user_data;
    void*               sigalt_stack;
    size_t              sigalt_stack_size;
    bool                sigalt_installed;
};

using ThreadState = struct a64jit_thread_s;

/* Compile-time verification of ALL assembly offsets */
static_assert(offsetof(ThreadState, teb)              == A64JIT_TS_OFF_TEB,              "offset mismatch: teb");
static_assert(offsetof(ThreadState, ibtc_table)       == A64JIT_TS_OFF_IBTC_TABLE,       "offset mismatch: ibtc_table");
static_assert(offsetof(ThreadState, ibtc_mask)        == A64JIT_TS_OFF_IBTC_MASK,        "offset mismatch: ibtc_mask");
static_assert(offsetof(ThreadState, spill_0)          == A64JIT_TS_OFF_SPILL_0,          "offset mismatch: spill_0");
static_assert(offsetof(ThreadState, spill_1)          == A64JIT_TS_OFF_SPILL_1,          "offset mismatch: spill_1");
static_assert(offsetof(ThreadState, spill_x16)        == A64JIT_TS_OFF_SPILL_X16,        "offset mismatch: spill_x16");
static_assert(offsetof(ThreadState, spill_x17)        == A64JIT_TS_OFF_SPILL_X17,        "offset mismatch: spill_x17");
static_assert(offsetof(ThreadState, spill_x0)         == A64JIT_TS_OFF_SPILL_X0,         "offset mismatch: spill_x0");
static_assert(offsetof(ThreadState, spill_x1)         == A64JIT_TS_OFF_SPILL_X1,         "offset mismatch: spill_x1");
static_assert(offsetof(ThreadState, target_guest_pc)  == A64JIT_TS_OFF_TARGET_PC,        "offset mismatch: target_guest_pc");
static_assert(offsetof(ThreadState, chain_patch_site) == A64JIT_TS_OFF_CHAIN_PATCH_SITE, "offset mismatch: chain_patch_site");
static_assert(offsetof(ThreadState, svc_ssn)          == A64JIT_TS_OFF_SVC_SSN,          "offset mismatch: svc_ssn");
static_assert(offsetof(ThreadState, host_sp)          == A64JIT_TS_OFF_HOST_SP,          "offset mismatch: host_sp");
static_assert(offsetof(ThreadState, host_fp)          == A64JIT_TS_OFF_HOST_FP,          "offset mismatch: host_fp");
static_assert(offsetof(ThreadState, current_regs)     == A64JIT_TS_OFF_CURRENT_REGS,     "offset mismatch: current_regs");
static_assert(offsetof(ThreadState, fn_ibtc_lookup)   == A64JIT_TS_OFF_FN_IBTC_LOOKUP,   "offset mismatch: fn_ibtc_lookup");
static_assert(offsetof(ThreadState, fn_chain_miss)    == A64JIT_TS_OFF_FN_CHAIN_MISS,    "offset mismatch: fn_chain_miss");
static_assert(offsetof(ThreadState, fn_svc_stub)      == A64JIT_TS_OFF_FN_SVC_STUB,      "offset mismatch: fn_svc_stub");
static_assert(offsetof(ThreadState, fn_brk_stub)      == A64JIT_TS_OFF_FN_BRK_STUB,      "offset mismatch: fn_brk_stub");
static_assert(offsetof(ThreadState, in_guest)         == A64JIT_TS_OFF_IN_GUEST,         "offset mismatch: in_guest");
static_assert(offsetof(ThreadState, nesting_depth)    == A64JIT_TS_OFF_NESTING_DEPTH,    "offset mismatch: nesting_depth");
static_assert(offsetof(ThreadState, ex_addr)          == A64JIT_TS_OFF_EX_ADDR,          "offset mismatch: ex_addr");
static_assert(offsetof(ThreadState, ex_lo)            == A64JIT_TS_OFF_EX_LO,            "offset mismatch: ex_lo");
static_assert(offsetof(ThreadState, ex_hi)            == A64JIT_TS_OFF_EX_HI,            "offset mismatch: ex_hi");
static_assert(offsetof(ThreadState, ex_size)          == A64JIT_TS_OFF_EX_SIZE,          "offset mismatch: ex_size");
static_assert(offsetof(ThreadState, spill_2)          == A64JIT_TS_OFF_SPILL_2,          "offset mismatch: spill_2");
static_assert(offsetof(ThreadState, spill_3)          == A64JIT_TS_OFF_SPILL_3,          "offset mismatch: spill_3");
static_assert(offsetof(ThreadState, spill_4)          == A64JIT_TS_OFF_SPILL_4,          "offset mismatch: spill_4");
static_assert(offsetof(ThreadState, spill_5)          == A64JIT_TS_OFF_SPILL_5,          "offset mismatch: spill_5");
static_assert(offsetof(ThreadState, ras_idx)          == A64JIT_TS_OFF_RAS_IDX,          "offset mismatch: ras_idx");
static_assert(offsetof(ThreadState, ras)              == A64JIT_TS_OFF_RAS_TABLE,        "offset mismatch: ras");
static_assert(offsetof(ThreadState, pending_kusd_reopt_pc) == A64JIT_TS_OFF_PENDING_REOPT, "offset mismatch: pending_kusd_reopt_pc");

static_assert(offsetof(a64jit_regs_t, x)    == A64JIT_REGS_OFF_X0,   "offset mismatch: regs.x");
static_assert(offsetof(a64jit_regs_t, sp)   == A64JIT_REGS_OFF_SP,   "offset mismatch: regs.sp");
static_assert(offsetof(a64jit_regs_t, pc)   == A64JIT_REGS_OFF_PC,   "offset mismatch: regs.pc");
static_assert(offsetof(a64jit_regs_t, nzcv) == A64JIT_REGS_OFF_NZCV, "offset mismatch: regs.nzcv");
static_assert(offsetof(a64jit_regs_t, v)    == A64JIT_REGS_OFF_V0,   "offset mismatch: regs.v");
static_assert(offsetof(a64jit_regs_t, fpcr) == A64JIT_REGS_OFF_FPCR, "offset mismatch: regs.fpcr");
static_assert(offsetof(a64jit_regs_t, fpsr) == A64JIT_REGS_OFF_FPSR, "offset mismatch: regs.fpsr");
static_assert(sizeof(a64jit_regs_t)         == A64JIT_REGS_SIZE,     "size mismatch: a64jit_regs_t");

/* =========================================================================
 * PC Map, Direct Branch Chaining & Basic Block descriptors
 * ========================================================================= */
enum : uint16_t {
    A64JIT_PCMAP_NONE          = 0,
    A64JIT_PCMAP_X18_REWRITE   = 1u << 0,
    A64JIT_PCMAP_PCREL_REWRITE = 1u << 1,
    A64JIT_PCMAP_BRANCH_STUB   = 1u << 2,
};

struct PcMapEntry {
    uint16_t host_word_off; /* Byte offset >> 2 from BlockEntry::host_code (up to 256 KiB) */
    int16_t  guest_off;     /* Signed byte offset from BlockEntry::guest_pc (within 4 KiB page) */
    uint8_t  spill_reg0;    /* Guest GPR (0..30) spilled in ts->spill_0, or 0xFF */
    uint8_t  spill_reg1;    /* Guest GPR (0..30) spilled in ts->spill_1, or 0xFF */
    uint16_t flags;         /* A64JIT_PCMAP_* */

    uint32_t host_byte_off() const noexcept {
        return static_cast<uint32_t>(host_word_off) << 2;
    }
};
static_assert(sizeof(PcMapEntry) == 8, "PcMapEntry must be 8 bytes");

struct ChainPatchSite {
    uint32_t host_off;        /* Byte offset of the `b L_stub` insn from host_code */
    uint64_t target_guest_pc; /* Target guest PC for this exit */
};

/* Intra-superblock secondary entry point (e.g. BL return continuation or branch target).
 * `host_off` MUST point to an 8-byte indirect entry prelude (+0 indirect, +8 direct). */
struct SubEntry {
    uint32_t guest_off;       /* Signed int32_t byte offset from TranslateInput::guest_pc */
    uint32_t host_off;        /* Byte offset from host_buf (+0 indirect, +8 direct) */
};

struct BlockEntry {
    uint64_t    guest_pc;     /* 0x00 (shared prefix with 24-byte SubBlockEntry!) */
    uint8_t*    host_code;    /* 0x08: In MAP_JIT: +0 = indirect entry, +8 = direct entry */
    uint32_t    valid;        /* 0x10: 1 = valid, 0 = invalidated */
    uint32_t    host_size;    /* 0x14 */
    PcMapEntry* pc_map;       /* 0x18: Sorted ascending by host_word_off (parent only) */
    uint32_t    pc_map_count; /* 0x20 */
    uint32_t    guest_size;   /* 0x24 */

    void* host_indirect_entry() const { return host_code; }
    void* host_direct_entry()   const { return host_code + A64JIT_BLOCK_DIRECT_OFFSET; }
};
static_assert(offsetof(BlockEntry, host_code) == A64JIT_BLK_OFF_HOST_CODE, "offset mismatch: BlockEntry::host_code");
static_assert(offsetof(BlockEntry, valid)     == A64JIT_BLK_OFF_VALID,     "offset mismatch: BlockEntry::valid");

/* =========================================================================
 * Translator Interface (implemented in a64_translate.cpp)
 * ========================================================================= */
struct TranslateInput {
    uint64_t guest_pc;        /* 4-byte aligned starting guest PC */
    uint64_t guest_end_va;    /* Exclusive stop VA (0 = auto-stop at next 4 KiB page boundary) */
    uint32_t max_guest_insns; /* Maximum guest insns per block (0 = default 128) */
    uint32_t max_host_bytes;  /* Capacity of host_buf in bytes */
    uint32_t ts_tsd_offset;   /* Verified byte offset from (tpidrro_el0 & ~7) to ThreadState* */
    uint32_t ctr_el0_value;   /* Synthetic CTR_EL0 returned for `mrs Rt, ctr_el0` (0 = default) */
    uint64_t kusd_host_va;    /* Optional host VA for 0x7FFE0000 fast-path (0 = handle in SIGBUS) */
    uint64_t wow32_base;      /* Optional 4 GiB host window for <4 GiB guest VAs (0 = 64-bit, 0x80_0000_0000 = WOW64) */
};

struct TranslateOutput {
    uint64_t                    min_guest_pc;
    uint64_t                    max_guest_pc_end;
    uint32_t                    guest_size;
    uint32_t                    host_size;
    std::vector<PcMapEntry>     pc_map;
    std::vector<ChainPatchSite> chain_sites;
    std::vector<SubEntry>       sub_entries;
    bool                        ok;
};

/* Translates one basic block starting at `in.guest_pc` into position-independent
 * host ARM64 instructions in `host_buf`. CodeCache may pass a normal RW staging
 * buffer and memcpy `out.host_size` bytes into MAP_JIT afterwards. */
bool a64jit_translate_block(const TranslateInput& in,
                            uint32_t* host_buf,
                            TranslateOutput& out);

/* =========================================================================
 * Assembly Trampolines (implemented in a64_trampoline.S)
 * and C++ Callbacks invoked by them (implemented in a64_runtime.cpp)
 * ========================================================================= */
extern "C" {

void  a64jit_enter_asm(ThreadState* ts, void* host_indirect_entry);
void  a64jit_ibtc_lookup(void);
void  a64jit_chain_miss(void);
void  a64jit_svc_stub(void);
void  a64jit_brk_stub(void);
void  a64jit_exit_asm(void);

/* C++ dispatchers invoked from a64_trampoline.S (return host_indirect_entry or NULL to exit) */
void* a64jit_slow_dispatch(ThreadState* ts);
void* a64jit_resolve_chain(ThreadState* ts);
void* a64jit_handle_svc(ThreadState* ts);
void* a64jit_handle_brk(ThreadState* ts);

} /* extern "C" */

/* =========================================================================
 * CodeCache Internal API (implemented in a64_codecache.cpp)
 * ========================================================================= */
int         a64jit_codecache_init(void);
bool        a64jit_codecache_has_block(uint64_t guest_pc);
BlockEntry* a64jit_codecache_get_or_compile(ThreadState* ts, uint64_t guest_pc);
void        a64jit_codecache_patch_chain(void* patch_site, BlockEntry* target);
void        a64jit_codecache_invalidate_range(uint64_t addr, size_t size);
void        a64jit_codecache_note_dirty_range(uint64_t addr, size_t size);
void        a64jit_codecache_note_unmap(uint64_t addr, size_t size);
void        a64jit_codecache_flush_all(void);
bool        a64jit_codecache_is_jit_pc(uint64_t host_pc);
bool        a64jit_codecache_lookup_host_pc(uint64_t host_pc,
                                            BlockEntry** out_block,
                                            uint64_t* out_guest_pc,
                                            PcMapEntry* out_pcmap);

void        a64jit_ibtc_init(ThreadState* ts);
void        a64jit_ibtc_destroy(ThreadState* ts);
void        a64jit_ibtc_insert(ThreadState* ts, uint64_t guest_pc, void* host_indirect_entry);

/* =========================================================================
 * Runtime Shared Globals & Helpers (defined in a64_runtime.cpp)
 * ========================================================================= */
extern uint32_t              g_ts_tsd_offset;
extern uint32_t              g_teb_tsd_offset;
extern uint32_t              g_synthetic_ctr_el0;
extern std::atomic<void*>    g_kusd_rw;
extern std::atomic<uint64_t> g_wow32_base;

inline uint64_t a64jit_guest_to_host_va(uint64_t guest_va) noexcept {
    const uint64_t wb = g_wow32_base.load(std::memory_order_relaxed);
    return (wb != 0ULL && guest_va != 0ULL && guest_va < 0x100000000ULL) ? (wb + guest_va) : guest_va;
}

inline uint64_t a64jit_host_to_guest_va(uint64_t host_va) noexcept {
    const uint64_t wb = g_wow32_base.load(std::memory_order_relaxed);
    return (wb != 0ULL && host_va >= wb && host_va < wb + 0x100000000ULL) ? (host_va - wb) : host_va;
}

struct A64JitAtomicStats {
    std::atomic<uint64_t> blocks_compiled{0};
    std::atomic<uint64_t> blocks_invalidated{0};
    std::atomic<uint64_t> chain_patches{0};
    std::atomic<uint64_t> ibtc_misses{0};
    std::atomic<uint64_t> syscalls{0};
    std::atomic<uint64_t> kusd_faults{0};
    std::atomic<uint64_t> guard_faults{0};
    std::atomic<uint64_t> split_page_emulations{0};
    std::atomic<uint64_t> x18_irq_recoveries{0};
    std::atomic<uint64_t> cache_blocks_loaded{0};
    std::atomic<uint64_t> cache_blocks_saved{0};
    std::atomic<uint64_t> cache_load_us{0};
    std::atomic<uint64_t> cache_save_us{0};
};
extern A64JitAtomicStats g_a64jit_stats;

/* Thread registration for cross-thread IBTC invalidation on SMC */
void a64jit_runtime_register_thread(ThreadState* ts);
void a64jit_runtime_unregister_thread(ThreadState* ts);
void a64jit_runtime_invalidate_ibtc_range_all(uint64_t addr, size_t size);
void a64jit_runtime_invalidate_ibtc_pcs_all(const uint64_t* pcs, size_t count);
void a64jit_runtime_flush_ibtc_all(void);
void a64jit_dump_stats_if_enabled(void);

/* Async-signal-safe helpers for SIGUSR1 thread suspend/context inspection/termination */
bool a64jit_signal_try_extract_regs(void* ucontext_ptr, a64jit_regs_t* out_regs, bool allow_mid_insn = false) noexcept;
void a64jit_signal_apply_regs(void* ucontext_ptr, const a64jit_regs_t* regs) noexcept;

/* Check 4 KiB shadow VM permissions before translating code at guest_pc.
 * Unregistered guest memory is permitted (returns true with 4 KiB page end).
 * Registered pages with GUARD or NONE return false (and out_exc_code receives
 * A64JIT_STATUS_GUARD_PAGE_VIOLATION or A64JIT_STATUS_ACCESS_VIOLATION). */
bool a64jit_vm_check_exec(uint64_t guest_pc,
                          uint64_t* out_page_end,
                          uint32_t* out_exc_code);

/* Dynamic hot KUSD load-site lookup (implemented in a64_runtime.cpp):
 * Returns observed guest base VA (e.g. 0x7FFE0000) if `guest_pc` has hit KUSD faults,
 * or 0 if not a known hot KUSD site. */
uint64_t a64jit_lookup_hot_kusd_base(uint64_t guest_pc);

/* Async-signal-safe fast ThreadState* lookup via tpidrro_el0 */
inline ThreadState* a64jit_get_current_ts_fast(void) {
    uint64_t tpidrro = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
    uint64_t base = tpidrro & ~7ULL;
    return *reinterpret_cast<ThreadState* const*>(base + g_ts_tsd_offset);
}

#endif /* !__ASSEMBLER__ */

#endif /* A64JIT_INTERNAL_HPP */
