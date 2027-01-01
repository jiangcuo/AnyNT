#include "a64_emitter.hpp"
#include "a64jit_internal.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace a64jit {

namespace {

/* Default Apple Silicon CTR_EL0: DminLine=5 (128B), IminLine=4 (64B), L1Ip=PIPT(3), ERG=4, CWG=4 */
constexpr uint32_t kDefaultCtrEl0 = 0x8445C004u;

/* Pick a scratch GPR (0..30) not in `avoid_mask` and never 18 or 31.
 * Prefer x16, x17, x15..x9, then any remaining GPR. */
uint32_t pick_scratch_reg(uint32_t avoid_mask) {
    static constexpr uint8_t kPrefOrder[] = {
        16, 17, 15, 14, 13, 12, 11, 10, 9,
        8, 7, 6, 5, 4, 3, 2, 1, 0,
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
    };
    for (uint8_t r : kPrefOrder) {
        if ((avoid_mask & (1u << r)) == 0u) {
            return r;
        }
    }
    return 16u; /* Unreachable: an ARM64 insn touches at most 4 GPRs */
}

/* Pick an even GPR pair (r, r+1) disjoint from `avoid_mask` and never 18 or 30. */
uint32_t pick_even_scratch_pair(uint32_t avoid_mask) {
    static constexpr uint8_t kEvenOrder[] = {
        16, 14, 12, 10, 8, 6, 4, 2, 0, 20, 22, 24, 26, 28
    };
    for (uint8_t r : kEvenOrder) {
        if ((avoid_mask & ((1u << r) | (1u << (r + 1u)))) == 0u) {
            return r;
        }
    }
    return 14u;
}

struct PendingChainStub {
    uint32_t patch_word_idx;  /* Word offset of the `b L_stub` instruction */
    uint64_t target_guest_pc; /* Target guest PC */
    uint32_t guest_off;       /* Guest instruction offset for PcMap */
};

struct LocalBranchFixup {
    uint32_t word_idx;        /* Host word index of placeholder branch insn */
    uint32_t target_slot;     /* In-region slot [0..1023], or 0xFFFFFFFFu if external */
    uint64_t target_guest_pc; /* Exact guest target PC */
    uint32_t guest_off;       /* Guest byte offset of the branch insn */
    uint32_t raw_insn;        /* Original branch insn (cond/rt/bit/is64/is_nz) */
    uint8_t  kind;            /* 0=B, 1=B.cond, 2=CBZ/CBNZ, 3=TBZ/TBNZ */
};

struct PendingIbtcMiss {
    uint32_t br_zero_word;    /* Host word of `cbz target_reg, L_miss` */
    uint32_t br_tag_word;     /* Host word of `cbnz scratch_tag_reg, L_miss` */
    uint32_t guest_off;       /* Guest byte offset for PcMap */
    uint8_t  target_reg;      /* Register holding target_guest_pc */
    uint8_t  scratch_tag_reg; /* Register tested by cbnz */
    bool     two_reg_spill;   /* false: spilled x0 only; true: spilled (x0, x1) */
    uint64_t set_lr_pc;       /* Non-zero: materialize exact guest LR into x30 on miss */
};

struct PendingRasCall {
    uint32_t bl_word;         /* Host word of `bl L_call_tramp` */
    uint64_t ret_guest_pc;    /* Exact Windows guest return PC (cur_pc + 4) */
    uint64_t target_guest_pc; /* BL target PC (0 for BLR) */
    uint32_t target_slot;     /* Intra-superblock target slot, or 0xFFFFFFFFu */
    uint32_t guest_off;       /* Guest byte offset of BL/BLR */
    uint8_t  target_rn;       /* For BLR: register 0..30 (incl. Dart AOT's x30); 0xFF for BL */
    bool     is_blr;          /* false = BL, true = BLR */
};

struct TailChainEntry {
    uint64_t target_guest_pc;
    uint32_t chain_word;      /* Host word of deduplicated `b L_stub` */
};

/* Generation-stamped thread-local superblock scratch: O(1) reset, zero heap allocs per compile! */
struct SuperblockScratch {
    uint32_t gen = 0;
    uint32_t slot_gen[1024]{};       /* == gen if guest slot translated */
    uint32_t slot_host_word[1024]{}; /* Host word index where guest slot starts */
    uint32_t slot_kusd_dep[1024]{};  /* == gen if slot was translated with live static KUSD */
    uint32_t queued_gen[1024]{};     /* == gen if slot already enqueued */
    uint32_t target_gen[1024]{};     /* == gen if slot is targeted by an intra-region branch */
    uint32_t sub_reg_gen[1024]{};    /* == gen if slot already has a registered SubEntry */
    uint16_t worklist[1024]{};
    std::vector<LocalBranchFixup> fixups;
    std::vector<PendingChainStub> pending_stubs;
    std::vector<TailChainEntry>   tail_chains;
    std::vector<PendingIbtcMiss>  ibtc_misses;
    std::vector<PendingRasCall>   ras_calls;
    std::vector<PendingTsReload>  ts_reloads;

    SuperblockScratch() {
        fixups.reserve(128);
        pending_stubs.reserve(64);
        tail_chains.reserve(64);
        ibtc_misses.reserve(32);
        ras_calls.reserve(32);
        ts_reloads.reserve(64);
    }

    void reset() {
        ++gen;
        if (gen == 0u) {
            std::memset(slot_gen, 0, sizeof(slot_gen));
            std::memset(slot_kusd_dep, 0, sizeof(slot_kusd_dep));
            std::memset(queued_gen, 0, sizeof(queued_gen));
            std::memset(target_gen, 0, sizeof(target_gen));
            std::memset(sub_reg_gen, 0, sizeof(sub_reg_gen));
            gen = 1u;
        }
        fixups.clear();
        pending_stubs.clear();
        tail_chains.clear();
        ibtc_misses.clear();
        ras_calls.clear();
        ts_reloads.clear();
    }
};

/* Process-wide bounded pool of SuperblockScratch (~42 KiB each; max 4 retained)
 * so 100+ idle Windows worker threads never pin megabytes of thread-local MALLOC_MEDIUM! */
struct SuperblockScratchPool {
    static constexpr size_t kMaxPooled = 4;
    std::mutex         mu;
    SuperblockScratch* free_list[kMaxPooled]{};
    size_t             count{0};

    SuperblockScratch* acquire() {
        {
            std::lock_guard<std::mutex> g(mu);
            if (count > 0) {
                return free_list[--count];
            }
        }
        return new SuperblockScratch();
    }

    void release(SuperblockScratch* sc) {
        if (!sc) return;
        {
            std::lock_guard<std::mutex> g(mu);
            if (count < kMaxPooled) {
                free_list[count++] = sc;
                return;
            }
        }
        delete sc;
    }
};

SuperblockScratchPool g_superblock_scratch_pool;

struct ScopedSuperblockScratch {
    SuperblockScratch* ptr;
    ScopedSuperblockScratch() : ptr(g_superblock_scratch_pool.acquire()) {}
    ~ScopedSuperblockScratch() { g_superblock_scratch_pool.release(ptr); }
    ScopedSuperblockScratch(const ScopedSuperblockScratch&) = delete;
    ScopedSuperblockScratch& operator=(const ScopedSuperblockScratch&) = delete;
};

/* Filter out obvious dead/padding words after noreturn calls before speculative continuation enqueue */
inline bool is_plausible_continuation(uint32_t insn) noexcept {
    if (insn == 0x00000000u || insn == 0xCCCCCCCCu || insn == 0xFFFFFFFFu) {
        return false;
    }
    /* Skip BRK #imm16 (noreturn trap / alignment padding) */
    if ((insn & 0xFFE0001Fu) == 0xD4200000u) {
        return false;
    }
    return true;
}

inline bool branch_delta_fits(uint8_t kind, int32_t byte_delta) {
    if ((byte_delta & 3) != 0) return false;
    switch (kind) {
        case 0u: return byte_delta >= -(1 << 27) && byte_delta <= ((1 << 27) - 4);
        case 1u:
        case 2u: return byte_delta >= -(1 << 20) && byte_delta <= ((1 << 20) - 4);
        case 3u: return byte_delta >= -32768 && byte_delta <= 32764;
        default: return false;
    }
}

inline uint32_t patch_branch_insn(uint8_t kind, uint32_t raw_insn, int32_t byte_delta) {
    switch (kind) {
        case 0u:
            return enc::b(byte_delta);
        case 1u:
        case 2u:
            return (raw_insn & 0xFF00001Fu) | ((static_cast<uint32_t>(byte_delta >> 2) & 0x7FFFFu) << 5);
        case 3u:
            return (raw_insn & 0xFFF8001Fu) | ((static_cast<uint32_t>(byte_delta >> 2) & 0x3FFFu) << 5);
        default:
            return enc::nop();
    }
}

inline void record_pcmap(std::vector<PcMapEntry>& pc_map,
                         uint32_t host_off,
                         uint32_t guest_off,
                         uint8_t spill0 = 0xFFu,
                         uint8_t spill1 = 0xFFu,
                         uint16_t flags = A64JIT_PCMAP_NONE) {
    const uint16_t hw = static_cast<uint16_t>(host_off >> 2);
    const int16_t  go = static_cast<int16_t>(static_cast<int32_t>(guest_off));
    if (!pc_map.empty()) {
        const PcMapEntry& back = pc_map.back();
        if (back.host_word_off == hw) {
            pc_map.back() = PcMapEntry{hw, go, spill0, spill1, flags};
            return;
        }
        /* RLE-compress contiguous 1:1 native passthrough runs (4B host == 4B guest):
         * cuts PcMapEntry count while keeping exact O(log N) reverse lookup! */
        if (flags == A64JIT_PCMAP_NONE && spill0 == 0xFFu && spill1 == 0xFFu &&
            back.flags == A64JIT_PCMAP_NONE && back.spill_reg0 == 0xFFu && back.spill_reg1 == 0xFFu &&
            hw > back.host_word_off) {
            const int64_t dh = static_cast<int64_t>(hw - back.host_word_off) * 4LL;
            const int64_t dg = static_cast<int64_t>(go) - static_cast<int64_t>(back.guest_off);
            if (dh == dg) {
                return;
            }
        }
    }
    pc_map.push_back(PcMapEntry{hw, go, spill0, spill1, flags});
}

/* Emit a chainable exit slot (`b L_stub`, patched later to `b target_direct`). */
inline uint32_t emit_chain_slot(Emitter& em,
                                std::vector<PendingChainStub>& stubs,
                                uint64_t target_guest_pc,
                                uint32_t guest_off) {
    const uint32_t word_idx = em.cur_word();
    em.emit(enc::b(0)); /* Patched once L_stub is emitted at block tail */
    stubs.push_back(PendingChainStub{word_idx, target_guest_pc, guest_off});
    return word_idx;
}

/* Emit deferred Hardware-RAS-paired BL / BLR trampolines in the superblock tail.
 * Each `bl L_tramp` in the hot body pushed `&L_ret_prelude` (registered as a SubEntry
 * for `ret_guest_pc`) onto Apple Silicon's hardware Return Address Stack! Here we set
 * the exact Windows guest return PC into x30 (preserving SEH/.pdata unwinding) with
 * ZERO spills / ZERO memory ops on direct `BL` and jump to the callee! */
void emit_pending_ras_calls(Emitter& em,
                            const std::vector<PendingRasCall>& calls,
                            const uint32_t* slot_gen,
                            const uint32_t* slot_host_word,
                            const uint32_t* slot_kusd_dep,
                            uint32_t gen,
                            std::vector<PendingChainStub>& pending_stubs,
                            std::vector<PendingIbtcMiss>& ibtc_misses,
                            std::vector<PcMapEntry>& /*pc_map*/,
                            uint32_t ts_tsd_off) {
    static_assert(A64JIT_TS_OFF_SPILL_X0 == A64JIT_TS_OFF_SPILL_X17 + 8,
                  "SPILL_X0 must immediately follow SPILL_X17 for STP");
    for (const auto& c : calls) {
        const uint32_t tramp_word = em.cur_word();
        const int32_t bl_delta = static_cast<int32_t>(tramp_word - c.bl_word) * 4;
        em.patch_word(c.bl_word, enc::bl(bl_delta));

        em.cur_guest_off = c.guest_off;

        if (!c.is_blr) {
            /* Zero spills, zero memory ops! `bl L_tramp` already primed M4 HW RAS with &L_ret_prelude;
             * materialize exact Windows guest LR in x30 and branch directly to callee. */
            em.emit_mov_imm64(30u, c.ret_guest_pc);
            if (c.target_slot != 0xFFFFFFFFu &&
                slot_gen[c.target_slot] == gen &&
                slot_kusd_dep[c.target_slot] != gen) {
                const int32_t d = static_cast<int32_t>(slot_host_word[c.target_slot] - em.cur_word()) * 4;
                em.emit(enc::b(d));
            } else {
                emit_chain_slot(em, pending_stubs, c.target_guest_pc, c.guest_off);
            }
            continue;
        }

        /* BLR Xn (all 31 GPRs incl. Dart AOT's `blr x30`!): `bl L_tramp` primed HW RAS; probe IBTC!
         * Zero SPILL_X1: non-direct regs (`rn in {0,16,17,18,30,31}`) hold target_guest_pc in x30
         * during the IBTC probe, then materialize ret_guest_pc into x30 right before br/L_miss! */
        const uint32_t rn = c.target_rn;
        const bool direct_reg = (rn != 0u && rn != 16u && rn != 17u && rn != 18u && rn != 30u && rn != 31u);
        if (rn != 30u) {
            /* Separate 8-byte STRs match the 8-byte LDR restores (avoids M4 16B->8B STLF replay!) */
            em.emit_spill_and_load_ts(16u, ts_tsd_off, A64JIT_TS_OFF_SPILL_X16);
            em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
            em.emit(enc::str_uoff_x(0u,  16u, A64JIT_TS_OFF_SPILL_X0));
        }

        if (direct_reg) {
            em.emit_mov_imm64(30u, c.ret_guest_pc);
            const uint32_t br_zero = em.cur_word();
            em.emit(enc::cbz(true, false, rn, 0));
            em.emit(enc::lsr_imm_x(0u, rn, 2u));
            em.emit(enc::eor_lsr_x(0u, 0u, rn, 16u));
            em.emit(enc::and_imm_ibtc_mask(0u, 0u));
            em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_IBTC_TABLE));
            em.emit(enc::add_lsl_x(0u, 17u, 0u, 4u));
            em.emit(enc::ldp_0(true, 0u, 17u, 0u));
            em.emit(enc::eor_x(0u, 0u, rn));
            const uint32_t br_tag = em.cur_word();
            em.emit(enc::cbz(true, true, 0u, 0));
            em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
            em.emit(enc::br(17u));
            ibtc_misses.push_back(PendingIbtcMiss{
                br_zero, br_tag, c.guest_off, static_cast<uint8_t>(rn), 0u, false, 0ULL
            });
        } else {
            /* `rn == 30`: x16==ts & (x17,x0) already spilled before `bl`; guest target is in x17! */
            if (rn == 30u) {
                em.emit(enc::mov_x(30u, 17u)); /* 0-cycle rename! */
            } else if (rn == 0u) {
                em.emit(enc::mov_x(30u, 0u));  /* 0-cycle rename! */
            } else if (rn == 16u) {
                em.emit(enc::ldr_uoff_x(30u, 16u, A64JIT_TS_OFF_SPILL_X16));
            } else if (rn == 17u) {
                em.emit(enc::ldr_uoff_x(30u, 16u, A64JIT_TS_OFF_SPILL_X17));
            } else if (rn == 18u) {
                em.emit(enc::ldr_uoff_x(30u, 16u, A64JIT_TS_OFF_TEB));
            } else {
                em.emit(enc::movz_x(30u, 0u, 0u));
            }
            const uint32_t br_zero = em.cur_word();
            em.emit(enc::cbz(true, false, 30u, 0));
            em.emit(enc::lsr_imm_x(0u, 30u, 2u));
            em.emit(enc::eor_lsr_x(0u, 0u, 30u, 16u));
            em.emit(enc::and_imm_ibtc_mask(0u, 0u));
            em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_IBTC_TABLE));
            em.emit(enc::add_lsl_x(0u, 17u, 0u, 4u));
            em.emit(enc::ldp_0(true, 0u, 17u, 0u));
            em.emit(enc::eor_x(0u, 0u, 30u));
            const uint32_t br_tag = em.cur_word();
            em.emit(enc::cbz(true, true, 0u, 0));
            em.emit_mov_imm64(30u, c.ret_guest_pc);
            em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
            em.emit(enc::br(17u));
            ibtc_misses.push_back(PendingIbtcMiss{
                br_zero, br_tag, c.guest_off, 30u, 0u, false, c.ret_guest_pc
            });
        }
    }
}

/* Emit deferred cold ThreadState* reload stubs for fast hw-x18 spill/load paths.
 * Only ever executed once right after an XNU timer IRQ or sigreturn (0 SIGSEGV!). */
void emit_pending_ts_reloads(Emitter& em,
                             const std::vector<PendingTsReload>& reloads,
                             std::vector<PcMapEntry>& /*pc_map*/,
                             uint32_t ts_tsd_off) {
    for (const auto& r : reloads) {
        if (r.cbz_before_word != 0xFFFFFFFFu) {
            const uint32_t before_word = em.cur_word();
            em.patch_word(r.cbz_before_word,
                          enc::cbz(true, false, 18u, static_cast<int32_t>(before_word - r.cbz_before_word) * 4));
            /* Exact 4-insn self-healing Case 1A/1B sequence (falls straight into L_after!) */
            em.emit(A64JIT_INSN_MRS_X18_TPIDRRO);
            em.emit(A64JIT_INSN_AND_X18_ALIGN);
            em.emit(enc::ldr_uoff_x(18u, 18u, ts_tsd_off));
            em.emit(enc::str_uoff_x(r.reg_t, 18u, r.spill_off));
        }
        const uint32_t after_word = em.cur_word();
        em.patch_word(r.cbz_after_word,
                      enc::cbz(true, false, r.reg_t, static_cast<int32_t>(after_word - r.cbz_after_word) * 4));
        em.emit(enc::mrs_tpidrro_el0(r.reg_t));
        em.emit(enc::and_imm_align8(r.reg_t, r.reg_t));
        em.emit(enc::ldr_uoff_x(r.reg_t, r.reg_t, ts_tsd_off));
        em.emit(enc::mov_x(18u, r.reg_t));
        const int32_t back_delta = static_cast<int32_t>(r.resume_word - em.cur_word()) * 4;
        em.emit(enc::b(back_delta));
    }
}

/* Emit deferred lazy IBTC-miss stubs at the tail of the superblock (keeps hot path compact!). */
void emit_pending_ibtc_misses(Emitter& em,
                              const std::vector<PendingIbtcMiss>& misses,
                              std::vector<PcMapEntry>& /*pc_map*/) {
    for (const auto& m : misses) {
        const uint32_t miss_word = em.cur_word();
        const int32_t d_zero = static_cast<int32_t>(miss_word - m.br_zero_word) * 4;
        const int32_t d_tag  = static_cast<int32_t>(miss_word - m.br_tag_word) * 4;
        em.patch_word(m.br_zero_word, enc::cbz(true, false, m.target_reg, d_zero));
        em.patch_word(m.br_tag_word,  enc::cbz(true, true, m.scratch_tag_reg, d_tag));

        em.emit(enc::str_uoff_x(m.target_reg, 16u, A64JIT_TS_OFF_TARGET_PC));
        if (m.set_lr_pc != 0ULL) {
            em.emit_mov_imm64(30u, m.set_lr_pc);
        }
        if (m.two_reg_spill) {
            em.emit(enc::ldp_x_off(0u, 1u, 16u, A64JIT_TS_OFF_SPILL_X0));
        } else {
            em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
        }
        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_FN_IBTC_LOOKUP));
        em.emit(enc::br(17u));
    }
}

/* Emit deferred lazy chain-resolution stubs at the tail of the block and
 * patch each `patch_word_idx` to branch to its stub.
 * For blocks with >=2 exits, emit ONE shared 14-insn (56 B) L_chain_common tail
 * plus ultra-compact 24-byte per-exit stubs (3 insns + 12 B PIC literal) using
 * Case 1B self-healing `str x16/x17, [x18]` — cutting chain-stub MAP_JIT code ~2.5x! */
void emit_pending_chain_stubs(Emitter& em,
                              const std::vector<PendingChainStub>& stubs,
                              std::vector<ChainPatchSite>& chain_sites,
                              std::vector<PcMapEntry>& /*pc_map*/,
                              uint32_t ts_tsd_off) {
    if (stubs.empty()) return;

    auto* const saved_reloads = em.ts_reloads;
    em.ts_reloads = nullptr;

    if (stubs.size() == 1u) {
        const auto& s = stubs[0];
        const uint32_t stub_word = em.cur_word();
        const int32_t fwd_delta = static_cast<int32_t>(stub_word - s.patch_word_idx) * 4;
        em.patch_word(s.patch_word_idx, enc::b(fwd_delta));
        chain_sites.push_back(ChainPatchSite{s.patch_word_idx * 4u, s.target_guest_pc});

        /* Compact 13-insn single-exit stub (Case 1B self-healing spill of x16) */
        em.emit(enc::str_uoff_x(16u, 18u, A64JIT_TS_OFF_SPILL_X16));
        em.emit(enc::mrs_tpidrro_el0(16u));
        em.emit(enc::and_imm_align8(16u, 16u));
        em.emit(enc::ldr_uoff_x(16u, 16u, ts_tsd_off));
        em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
        const int32_t adr_delta = static_cast<int32_t>(s.patch_word_idx - em.cur_word()) * 4;
        em.emit(enc::adr(17u, adr_delta));
        em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_CHAIN_PATCH_SITE));
        em.emit_mov_imm64(17u, s.target_guest_pc);
        em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_TARGET_PC));
        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_FN_CHAIN_MISS));
        em.emit(enc::br(17u));
        em.ts_reloads = saved_reloads;
        return;
    }

    /* Shared 14-insn (56 B) L_chain_common for all >=2 exits in this block.
     * Entry: guest x16 already in ts->spill_x16; x16 == &L_stub_lit[k] {target_pc, patch_delta};
     * all other GPRs & NZCV live! */
    const uint32_t common_word = em.cur_word();
    em.emit(enc::str_uoff_x(17u, 18u, A64JIT_TS_OFF_SPILL_X17));  /* Case 1B self-healing! */
    em.emit(enc::mrs_tpidrro_el0(17u));
    em.emit(enc::and_imm_align8(17u, 17u));
    em.emit(enc::ldr_uoff_x(17u, 17u, ts_tsd_off));               /* x17 = ts */
    em.emit(enc::str_uoff_x(0u, 17u, A64JIT_TS_OFF_SPILL_X0));    /* spill guest x0 */
    em.emit(enc::ldr_uoff_x(0u, 16u, 0u));                        /* x0 = target_guest_pc */
    em.emit(enc::str_uoff_x(0u, 17u, A64JIT_TS_OFF_TARGET_PC));
    em.emit(enc::ldrsw_uoff(0u, 16u, 8u));                        /* x0 = sign_extend(patch_delta) */
    em.emit(enc::add_lsl_x(16u, 16u, 0u, 0u));                    /* x16 = exact host patch_site */
    em.emit(enc::str_uoff_x(16u, 17u, A64JIT_TS_OFF_CHAIN_PATCH_SITE));
    em.emit(enc::ldr_uoff_x(0u, 17u, A64JIT_TS_OFF_SPILL_X0));    /* restore guest x0 */
    em.emit(enc::mov_x(16u, 17u));                                /* x16 = ts */
    em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_FN_CHAIN_MISS));
    em.emit(enc::br(17u));

    /* Per-exit 24-byte (6-word) stubs */
    for (const auto& s : stubs) {
        const uint32_t stub_word = em.cur_word();
        const int32_t fwd_delta = static_cast<int32_t>(stub_word - s.patch_word_idx) * 4;
        em.patch_word(s.patch_word_idx, enc::b(fwd_delta));
        chain_sites.push_back(ChainPatchSite{s.patch_word_idx * 4u, s.target_guest_pc});

        em.emit(enc::str_uoff_x(16u, 18u, A64JIT_TS_OFF_SPILL_X16)); /* +0x00: Case 1B self-healing! */
        em.emit(enc::adr(16u, 8));                                   /* +0x04: x16 = PC + 8 = &lit (+0x0C) */
        const int32_t back_delta = static_cast<int32_t>(common_word - em.cur_word()) * 4;
        em.emit(enc::b(back_delta));                                 /* +0x08: jump to L_chain_common */
        const uint32_t lit_word = em.cur_word();                     /* +0x0C: 12-byte PIC literal */
        em.emit(static_cast<uint32_t>(s.target_guest_pc & 0xFFFFFFFFULL));
        em.emit(static_cast<uint32_t>(s.target_guest_pc >> 32));
        const int32_t patch_delta = static_cast<int32_t>(s.patch_word_idx - lit_word) * 4;
        em.emit(static_cast<uint32_t>(patch_delta));
    }
    em.ts_reloads = saved_reloads;
}

/* Emit an inline 16-bit IBTC return (`ret x17` = 0xD65F0220, pops Apple Silicon HW RAS!)
 * paired with `bl L_call_tramp` + `&L_ret_prelude` SubEntry continuations. */
void emit_ret_hw_ras(Emitter& em,
                     uint32_t ts_tsd_off,
                     uint32_t guest_off,
                     std::vector<PendingIbtcMiss>& ibtc_misses) {
    em.emit_spill_and_load_ts(16u, ts_tsd_off, A64JIT_TS_OFF_SPILL_X16);
    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
    em.emit(enc::str_uoff_x(0u,  16u, A64JIT_TS_OFF_SPILL_X0));

    const uint32_t br_zero = em.cur_word();
    em.emit(enc::cbz(true, false, 30u, 0));
    em.emit(enc::lsr_imm_x(0u, 30u, 2u));
    em.emit(enc::eor_lsr_x(0u, 0u, 30u, 16u));
    em.emit(enc::and_imm_ibtc_mask(0u, 0u));
    em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_IBTC_TABLE));
    em.emit(enc::add_lsl_x(0u, 17u, 0u, 4u));
    em.emit(enc::ldp_0(true, 0u, 17u, 0u));
    em.emit(enc::eor_x(0u, 0u, 30u));
    const uint32_t br_tag = em.cur_word();
    em.emit(enc::cbz(true, true, 0u, 0));
    em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
    em.emit(enc::ret(17u));

    ibtc_misses.push_back(PendingIbtcMiss{br_zero, br_tag, guest_off, 30u, 0u, false, 0ULL});
}

/* Emit an inline 16-bit IBTC lookup for `BR` / `BLR` / `RET`, preserving ALL 31 GPRs and NZCV.
 * Uses a 13-insn direct-register fast path for RET (x30) and most BR/BLR (spilling only x0
 * alongside x17 via a single `stp x17, x0`), with cold miss stubs deferred to superblock tail! */
void emit_ibtc_dispatch(Emitter& em,
                        uint32_t target_rn,
                        bool is_link,
                        uint64_t next_guest_pc,
                        uint32_t ts_tsd_off,
                        uint32_t guest_off,
                        std::vector<PendingIbtcMiss>& ibtc_misses) {
    static_assert(A64JIT_TS_OFF_SPILL_X0 == A64JIT_TS_OFF_SPILL_X17 + 8,
                  "SPILL_X0 must immediately follow SPILL_X17 for STP");

    /* 1. Spill x16 via self-healing hw x18 & load ThreadState* into x16 */
    em.emit_spill_and_load_ts(16u, ts_tsd_off, A64JIT_TS_OFF_SPILL_X16);

    const bool direct_reg = (target_rn != 0u && target_rn != 16u && target_rn != 17u &&
                             target_rn != 18u && target_rn != 31u &&
                             !(is_link && target_rn == 30u));

    if (direct_reg) {
        /* Fast path (100% of RETs + most BR/BLRs): separate 8-byte STRs match 8-byte LDR restores
         * (avoids Apple M4 16B->8B STLF replay stall: -0.64 ns/call on fib(32)!) */
        em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
        em.emit(enc::str_uoff_x(0u,  16u, A64JIT_TS_OFF_SPILL_X0));
        if (is_link) {
            em.emit_mov_imm64(30u, next_guest_pc);
        }
        const uint32_t br_miss_zero = em.cur_word();
        em.emit(enc::cbz(true, false, target_rn, 0));       /* cbz target_rn, L_miss */
        em.emit(enc::lsr_imm_x(0u, target_rn, 2u));         /* x0 = target >> 2 */
        em.emit(enc::eor_lsr_x(0u, 0u, target_rn, 16u));    /* x0 ^= target >> 16 */
        em.emit(enc::and_imm_ibtc_mask(0u, 0u));            /* x0 &= 0xFFFF */
        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_IBTC_TABLE));
        em.emit(enc::add_lsl_x(0u, 17u, 0u, 4u));           /* x0 = &ibtc[idx] */
        em.emit(enc::ldp_0(true, 0u, 17u, 0u));             /* x0 = tag, x17 = host_indirect */
        em.emit(enc::eor_x(0u, 0u, target_rn));             /* tag == target? (NO NZCV!) */
        const uint32_t br_miss_tag = em.cur_word();
        em.emit(enc::cbz(true, true, 0u, 0));               /* cbnz x0, L_miss */

        /* HIT: restore x0 and branch straight into block +0 prelude (which restores x17, x16) */
        em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
        em.emit(enc::br(17u));

        ibtc_misses.push_back(PendingIbtcMiss{
            br_miss_zero, br_miss_tag, guest_off,
            static_cast<uint8_t>(target_rn), 0u, false, 0ULL
        });
        return;
    }

    /* General path (target_rn in {0, 16, 17, 18, 31} or `blr x30`) */
    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
    em.emit(enc::stp_x_off(0u, 1u, 16u, A64JIT_TS_OFF_SPILL_X0));

    if (target_rn == 0u) {
        /* x0 already holds target_guest_pc */
    } else if (target_rn == 16u) {
        em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X16));
    } else if (target_rn == 18u) {
        em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_TEB));
    } else if (target_rn == 31u) {
        em.emit(enc::movz_x(0u, 0u, 0u));
    } else {
        em.emit(enc::mov_x(0u, target_rn));
    }

    if (is_link) {
        em.emit_mov_imm64(30u, next_guest_pc);
    }

    const uint32_t br_miss_zero = em.cur_word();
    em.emit(enc::cbz(true, false, 0u, 0));                  /* cbz x0, L_miss */
    em.emit(enc::lsr_imm_x(1u, 0u, 2u));                    /* x1 = x0 >> 2 */
    em.emit(enc::eor_lsr_x(1u, 1u, 0u, 16u));               /* x1 ^= x0 >> 16 */
    em.emit(enc::and_imm_ibtc_mask(1u, 1u));                /* x1 &= 0xFFFF */
    em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_IBTC_TABLE));
    em.emit(enc::add_lsl_x(1u, 17u, 1u, 4u));               /* x1 = &ibtc[idx] */
    em.emit(enc::ldp_0(true, 1u, 17u, 1u));                 /* x1 = tag, x17 = host_indirect */
    em.emit(enc::eor_x(1u, 1u, 0u));                        /* tag == target? (NO NZCV!) */
    const uint32_t br_miss_tag = em.cur_word();
    em.emit(enc::cbz(true, true, 1u, 0));                   /* cbnz x1, L_miss */

    em.emit(enc::ldp_x_off(0u, 1u, 16u, A64JIT_TS_OFF_SPILL_X0));
    em.emit(enc::br(17u));

    ibtc_misses.push_back(PendingIbtcMiss{
        br_miss_zero, br_miss_tag, guest_off,
        0u, 1u, true, 0ULL
    });
}

/* Load guest base register `rn` (where 31 = SP, 18 = ts->teb) into scratch `dst`. */
void emit_load_guest_base(Emitter& em, uint32_t dst, uint32_t rn, uint32_t xT) {
    if (rn == 18u) {
        em.emit(enc::ldr_uoff_x(dst, xT, A64JIT_TS_OFF_TEB));
    } else if (rn == 31u) {
        em.emit(enc::mov_from_sp(dst));
    } else {
        em.emit(enc::mov_x(dst, rn));
    }
}

/* Load guest value register `reg` (where 31 = XZR(0), 18 = ts->teb) into scratch `dst`. */
void emit_load_guest_val(Emitter& em, uint32_t dst, uint32_t reg, uint32_t xT) {
    if (reg == 18u) {
        em.emit(enc::ldr_uoff_x(dst, xT, A64JIT_TS_OFF_TEB));
    } else if (reg == 31u) {
        em.emit(enc::movz_x(dst, 0u, 0u));
    } else {
        em.emit(enc::mov_x(dst, reg));
    }
}

/* Store scratch `src` into guest dest register `reg` (where 31 = XZR discard, 18 = ts->teb). */
void emit_store_guest_dst(Emitter& em, uint32_t reg, uint32_t src, uint32_t xT) {
    if (reg == 18u) {
        em.emit(enc::str_uoff_x(src, xT, A64JIT_TS_OFF_TEB));
    } else if (reg != 31u) {
        em.emit(enc::mov_x(reg, src));
    }
}

/* Flag-preserving 3-instruction WOW64 low-4GiB address redirect:
 *   if (xAddr < 4 GiB) xAddr |= wow32_base;  (zero NZCV modification!) */
void emit_wow32_redirect(Emitter& em, uint32_t xAddr, uint32_t xTmp, uint64_t wow32_base) {
    em.emit(enc::lsr_imm_x(xTmp, xAddr, 32u));
    if ((wow32_base & (wow32_base - 1ULL)) == 0ULL && wow32_base >= (1ULL << 32)) {
        const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(wow32_base));
        em.emit(enc::cbz(true, true, xTmp, 8));              /* cbnz xTmp, +8 (skip ORR) */
        em.emit(enc::orr_imm_single_bit(xAddr, xAddr, bit)); /* xAddr |= wow32_base */
    } else {
        const uint32_t br_skip = em.cur_word();
        em.emit(enc::cbz(true, true, xTmp, 0));
        em.emit_mov_imm64(xTmp, wow32_base);
        em.emit(enc::add_x(xAddr, xAddr, xTmp));
        const uint32_t done_word = em.cur_word();
        em.patch_word(br_skip, enc::cbz(true, true, xTmp,
                                        static_cast<int32_t>(done_word - br_skip) * 4));
    }
}

/* Flag-preserving `rd = rn + off` for signed immediate off in [-4096, +4096] */
void emit_add_signed_imm(Emitter& em, uint32_t rd, uint32_t rn, int64_t off) {
    if (off == 0) {
        if (rd != rn) {
            em.emit((rn == 31u) ? enc::mov_from_sp(rd) : enc::mov_x(rd, rn));
        }
        return;
    }
    if (off > 0) {
        if (off < 4096) {
            em.emit(enc::add_imm_x(rd, rn, static_cast<uint32_t>(off)));
        } else {
            /* off == 4096 -> ADD Xd, Xn, #1, LSL #12 */
            em.emit(0x91400400u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
        }
    } else {
        const int64_t neg = -off;
        if (neg < 4096) {
            em.emit(enc::sub_imm_x(rd, rn, static_cast<uint32_t>(neg)));
        } else {
            /* off == -4096 -> SUB Xd, Xn, #1, LSL #12 */
            em.emit(0xD1400400u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu));
        }
    }
}

/* Compute immediate post-index byte increment for AdvSIMD LD1..4 / ST1..4 (Rm == 31). */
uint32_t advsimd_struct_post_inc(uint32_t insn) noexcept {
    const bool is_single = ((insn >> 24) & 1u) != 0;
    if (!is_single) {
        /* Multiple structures: LD1..4 / ST1..4 */
        const uint32_t elem_reg_bytes = ((insn >> 30) & 1u) ? 16u : 8u;
        const uint32_t opcode = (insn >> 12) & 0xFu;
        uint32_t nregs = 0u;
        switch (opcode) {
            case 0x0u: case 0x2u: nregs = 4u; break;
            case 0x4u: case 0x6u: nregs = 3u; break;
            case 0x8u: case 0xAu: nregs = 2u; break;
            case 0x7u:            nregs = 1u; break;
            default:              return 0u;
        }
        return nregs * elem_reg_bytes;
    }
    /* Single structure or LD*R replicate */
    const uint32_t R      = (insn >> 21) & 1u;
    const uint32_t opcode = (insn >> 13) & 7u;
    const uint32_t size   = (insn >> 10) & 3u;
    const uint32_t nregs  = (((opcode & 1u) << 1) | R) + 1u;
    const uint32_t op_hi  = (opcode >> 1) & 3u;
    uint32_t elem_bytes   = 0u;
    if (op_hi == 0u)      elem_bytes = 1u;
    else if (op_hi == 1u) elem_bytes = 2u;
    else if (op_hi == 2u) elem_bytes = (size & 1u) ? 8u : 4u;
    else                  elem_bytes = 1u << size; /* LD*R */
    return nregs * elem_bytes;
}

/* Check if a WOW64 Group-3 memory instruction with a provably >= 4 GiB base register `Rn`
 * (tracked via high64_mask from ADRP/ADR >= 0x1_0010_0000) is safe for 1:1 native passthrough.
 * Strictly requires base-only or small bounded immediate offset (never register-offset or PAC!). */
inline bool is_wow32_high64_passthrough(uint32_t insn, uint32_t high64_mask) noexcept {
    if (high64_mask == 0u) return false;
    const uint32_t op0 = (insn >> 25) & 0xFu;
    if ((op0 & 0x5u) != 0x4u) return false;
    if ((insn & 0x3B000000u) == 0x18000000u) return false; /* LdrLiteral */
    const uint32_t rn = (insn >> 5) & 0x1Fu;
    if (rn >= 31u || (high64_mask & (1u << rn)) == 0u) return false;

    if ((insn & 0x3F000000u) == 0x08000000u) return true;  /* LDAR/STLR/CAS/CASP */
    if ((insn & 0xBE000000u) == 0x0C000000u) {             /* AdvSIMD struct */
        const bool post_idx = ((insn >> 23) & 1u) != 0;
        const uint32_t rm   = (insn >> 16) & 0x1Fu;
        return !post_idx || rm == 31u;
    }
    if ((insn & 0x3F200C00u) == 0x19000000u) return true;  /* LDAPUR / STLUR */
    if ((insn & 0x3A000000u) == 0x28000000u) return true;  /* STP/LDP/STNP/LDNP/LDPSW */
    if ((insn & 0x3A000000u) == 0x38000000u) {
        const bool is_uimm = ((insn >> 24) & 1u) != 0;
        if (is_uimm) return true;
        const bool b21     = ((insn >> 21) & 1u) != 0;
        if (!b21) return true;                             /* unscaled/pre/post/unpriv */
        const uint32_t sub = (insn >> 10) & 3u;
        const bool is_simd = ((insn >> 26) & 1u) != 0;
        return (sub == 0u && !is_simd);                    /* LSE atomics + LDAPR */
    }
    return false;
}

/* Update intra-block provably >= 4 GiB base tracking (WOW64 high64_mask).
 * Propagates ONLY through 64-bit `ADD Xd, Xn, #imm12[, lsl #12]` and 64-bit `MOV Xd, Xm`;
 * clears on ANY other write (including 32-bit ops that zero upper 32 bits!). */
inline void update_high64_mask(uint32_t insn, uint32_t write_gpr_mask, uint32_t& high64_mask) noexcept {
    if (high64_mask == 0u) return;
    /* 64-bit ADD Xd, Xn, #imm12[, lsl #12] (no flags) */
    if ((insn & 0xFF800000u) == 0x91000000u) {
        const uint32_t rd = insn & 0x1Fu;
        const uint32_t rn = (insn >> 5) & 0x1Fu;
        if (rd < 31u && rd != 18u) {
            if (rn < 31u && (high64_mask & (1u << rn)) != 0u) {
                high64_mask |= (1u << rd);
            } else {
                high64_mask &= ~(1u << rd);
            }
        }
        return;
    }
    /* 64-bit MOV Xd, Xm (ORR Xd, XZR, Xm) */
    if ((insn & 0xFFE0FFE0u) == 0xAA0003E0u) {
        const uint32_t rd = insn & 0x1Fu;
        const uint32_t rm = (insn >> 16) & 0x1Fu;
        if (rd < 31u && rd != 18u) {
            if (rm < 31u && (high64_mask & (1u << rm)) != 0u) {
                high64_mask |= (1u << rd);
            } else {
                high64_mask &= ~(1u << rd);
            }
        }
        return;
    }
    high64_mask &= ~(write_gpr_mask & 0x7FFFFFFFu);
}

/* Check whether `insn` is a simple non-writeback, non-x18 BaseOnly WOW64 memory op
 * eligible for same-base run fusion (sharing one spill + redirect across 2..16 ops). */
inline bool is_wow32_fusible_mem(uint32_t insn,
                                 const DecodedInsn& d,
                                 uint32_t& out_rn,
                                 bool& out_writes_rn) noexcept {
    if (d.kind != InsnKind::Normal || d.uses_x18) return false;
    const uint32_t op0 = (insn >> 25) & 0xFu;
    if ((op0 & 0x5u) != 0x4u) return false;
    const uint32_t rn = (insn >> 5) & 0x1Fu;
    if (rn == 18u) return false;

    /* 1. Unsigned immediate offset LDR/STR (GPR & SIMD, excluding PRFM) */
    if ((insn & 0x3B000000u) == 0x39000000u) {
        const bool is_simd = ((insn >> 26) & 1u) != 0;
        const uint32_t sz  = (insn >> 30) & 3u;
        const uint32_t opc = (insn >> 22) & 3u;
        if (!is_simd && sz == 3u && opc == 2u) return false; /* PRFM */
        out_rn        = rn;
        out_writes_rn = (!is_simd && opc != 0u && (insn & 0x1Fu) == rn);
        return true;
    }
    /* 2. Unscaled immediate LDUR/STUR (GPR & SIMD, excluding PRFUM) */
    if ((insn & 0x3B200C00u) == 0x38000000u) {
        const bool is_simd = ((insn >> 26) & 1u) != 0;
        const uint32_t sz  = (insn >> 30) & 3u;
        const uint32_t opc = (insn >> 22) & 3u;
        if (!is_simd && sz == 3u && opc == 2u) return false; /* PRFUM */
        out_rn        = rn;
        out_writes_rn = (!is_simd && opc != 0u && (insn & 0x1Fu) == rn);
        return true;
    }
    /* 3. Signed-offset / non-temporal LDP/STP/LDNP/STNP/LDPSW (pmode 0 or 2, no writeback) */
    if ((insn & 0x3A000000u) == 0x28000000u) {
        const uint32_t pmode = (insn >> 23) & 3u;
        if (pmode != 0u && pmode != 2u) return false;
        const bool is_simd = ((insn >> 26) & 1u) != 0;
        const bool is_load = ((insn >> 22) & 1u) != 0;
        const uint32_t rt  = insn & 0x1Fu;
        const uint32_t rt2 = (insn >> 10) & 0x1Fu;
        out_rn        = rn;
        out_writes_rn = (!is_simd && is_load && (rt == rn || rt2 == rn));
        return true;
    }
    return false;
}

/* Check whether `insn` is a pure non-memory, non-branch, non-x18 ALU/SIMD instruction
 * that does not modify `base_rn` (safe to execute between fused `[base_rn]` memory ops). */
inline bool is_wow32_fusible_alu(uint32_t insn,
                                 const DecodedInsn& d,
                                 uint32_t base_rn) noexcept {
    if (d.kind != InsnKind::Normal || d.uses_x18) return false;
    const uint32_t op0 = (insn >> 25) & 0xFu;
    const bool is_dp_reg  = ((op0 & 0x7u) == 0x5u);
    const bool is_dp_imm  = ((op0 & 0xEu) == 0x8u && (((insn >> 23) & 0x7u) >= 2u));
    const bool is_fp_simd = ((op0 & 0x7u) == 0x7u);
    if (!is_dp_reg && !is_dp_imm && !is_fp_simd) return false;
    if (base_rn < 31u) {
        if ((d.write_gpr_mask & (1u << base_rn)) != 0u) return false;
    } else {
        /* base_rn == 31 (SP): reject any instruction that could write SP (rd == 31 without S-bit) */
        const uint32_t rd = insn & 0x1Fu;
        if (rd == 31u && !is_fp_simd && ((insn & 0x20000000u) == 0u)) return false;
    }
    return true;
}

/* Rewrite ANY Group 3 Load/Store/Atomic/SIMD memory instruction (other than
 * LdrLiteral, LoadExclusive, StoreExclusive, and provably >=4 GiB high64 bases)
 * to redirect guest addresses < 4 GiB into `[wow32_base, wow32_base + 4 GiB)`.
 * Uses a 2-spill fast-path (reusing xT as redirect scratch, reloading ts via 0-cycle
 * hw x18 after exec_insn, and restoring (xT, xAddr) in 1 LDP!) — zero SPILL_2!
 * Preserves ALL 31 GPRs, NZCV, and exact PcMap(xT, xAddr) at the faulting op! */
bool emit_wow32_mem_insn(Emitter& em,
                         uint32_t insn,
                         const DecodedInsn& d,
                         uint32_t guest_off,
                         std::vector<PcMapEntry>& pc_map,
                         uint32_t ts_tsd_off,
                         uint64_t wow32_base) {
    const uint32_t op0 = (insn >> 25) & 0xFu;
    if ((op0 & 0x5u) != 0x4u) {
        return false;
    }
    /* Skip PC-relative literals (always 64-bit) */
    if ((insn & 0x3B000000u) == 0x18000000u) {
        return false;
    }
    const uint32_t rn = (insn >> 5) & 0x1Fu;
    /* Redirect ALL registers including SP (WOW64 allocates 64-bit stack < 2 GiB for wow64win.dll!)
     * and X18 (WOW64 allocates TEB64+TEB32 < 2 GiB!). */

    enum class AddrMode : uint8_t {
        BaseOnly,     /* Redirect Rn -> xAddr; replace Rn field with xAddr */
        PreIdxImm,    /* xAddr = Rn + imm -> redirect; exec non-wb [xAddr]; then Rn += imm */
        PostIdxImm,   /* xAddr = Rn -> redirect; exec non-wb [xAddr]; then Rn += imm */
        PostIdxReg,   /* xAddr = Rn -> redirect; exec non-wb [xAddr]; then Rn += Rm */
        RegOffset,    /* xAddr = Rn + ext(Rm)<<sh -> redirect; exec uimm0 [xAddr] */
        PacLoad,      /* xAddr = aut(Rn) + imm10 -> redirect; exec ldr [xAddr, #0]; opt wb */
    };

    AddrMode mode = AddrMode::BaseOnly;
    uint32_t mem_insn_template = insn; /* Rn will be replaced with xAddr */
    int64_t  wb_imm   = 0;
    uint32_t reg_rm   = 31u;
    uint32_t reg_opt  = 3u;
    uint32_t reg_sh   = 0u;
    bool     pac_bkey = false;
    bool     pac_wb   = false;

    if ((insn & 0x3F000000u) == 0x08000000u) {
        /* 3.2 LDAR / STLR / LDLAR / STLLR / CAS / CASP (Load/StoreExclusive handled separately) */
        mode = AddrMode::BaseOnly;
    } else if ((insn & 0xBE000000u) == 0x0C000000u) {
        /* 3.3 AdvSIMD Load/Store multiple & single structures */
        const bool post_idx = ((insn >> 23) & 1u) != 0;
        if (post_idx) {
            const uint32_t rm = (insn >> 16) & 0x1Fu;
            mem_insn_template = insn & ~0x009F03E0u; /* Clear post-idx, Rm, Rn */
            if (rm == 31u) {
                const uint32_t inc = advsimd_struct_post_inc(insn);
                if (inc == 0u) return false;
                mode   = AddrMode::PostIdxImm;
                wb_imm = static_cast<int64_t>(inc);
            } else {
                mode   = AddrMode::PostIdxReg;
                reg_rm = rm;
            }
        } else {
            mode = AddrMode::BaseOnly;
        }
    } else if ((insn & 0x3F200C00u) == 0x19000000u) {
        /* 3.4 ARMv8.4 RCPC2 LDAPUR* / STLUR* */
        mode = AddrMode::BaseOnly;
    } else if ((insn & 0x3A000000u) == 0x28000000u) {
        /* 3.5 Load/Store Register Pair: STP/LDP/STNP/LDNP/LDPSW (GPR & SIMD) */
        const uint32_t pmode = (insn >> 23) & 3u;
        if (pmode == 1u || pmode == 3u) {
            const bool is_simd = ((insn >> 26) & 1u) != 0;
            const uint32_t opc = (insn >> 30) & 3u;
            const int64_t scale = is_simd ? (4LL << opc) : (((opc & 2u) != 0u) ? 8LL : 4LL);
            wb_imm = sign_extend<7>((insn >> 15) & 0x7Fu) * scale;
            mem_insn_template = (insn & 0xFE407C1Fu) | 0x01000000u; /* signed-offset #0 */
            mode = (pmode == 1u) ? AddrMode::PostIdxImm : AddrMode::PreIdxImm;
        } else {
            mode = AddrMode::BaseOnly;
        }
    } else if ((insn & 0x3A000000u) == 0x38000000u) {
        /* 3.6 Load/Store Register (uimm, unscaled, pre/post, unpriv, reg-off, LSE atomics, PAC) */
        const uint32_t size = (insn >> 30) & 3u;
        const bool is_simd  = ((insn >> 26) & 1u) != 0;
        const bool is_uimm  = ((insn >> 24) & 1u) != 0;
        const uint32_t opc  = (insn >> 22) & 3u;
        const bool is_prfm  = (!is_simd && size == 3u && opc == 2u);

        if (is_uimm) {
            if (is_prfm) {
                record_pcmap(pc_map, em.cur_byte(), guest_off);
                em.emit(enc::nop());
                return true;
            }
            mode = AddrMode::BaseOnly;
        } else {
            const bool b21     = ((insn >> 21) & 1u) != 0;
            const uint32_t sub = (insn >> 10) & 3u;
            if (!b21) {
                if (sub == 0u && is_prfm) {
                    record_pcmap(pc_map, em.cur_byte(), guest_off);
                    em.emit(enc::nop());
                    return true;
                }
                if (sub == 1u || sub == 3u) {
                    wb_imm = sign_extend<9>((insn >> 12) & 0x1FFu);
                    mem_insn_template = insn & 0xFFE0001Fu; /* LDUR/STUR [xAddr, #0] */
                    mode = (sub == 1u) ? AddrMode::PostIdxImm : AddrMode::PreIdxImm;
                } else {
                    mode = AddrMode::BaseOnly;
                }
            } else if (sub == 2u) {
                if (is_prfm) {
                    record_pcmap(pc_map, em.cur_byte(), guest_off);
                    em.emit(enc::nop());
                    return true;
                }
                reg_rm  = (insn >> 16) & 0x1Fu;
                reg_opt = (insn >> 13) & 7u;
                const bool s_bit = ((insn >> 12) & 1u) != 0;
                const uint32_t scale = (is_simd && opc >= 2u) ? 4u : size;
                reg_sh  = s_bit ? scale : 0u;
                mem_insn_template = (insn & 0xFFC0001Fu) | 0x01000000u; /* uimm #0 */
                mode = AddrMode::RegOffset;
            } else if (sub == 0u && !is_simd) {
                /* LSE Atomics + LDAPR */
                mode = AddrMode::BaseOnly;
            } else if ((sub == 1u || sub == 3u) && !is_simd) {
                /* ARMv8.3 PAC LDRAA / LDRAB */
                pac_bkey = ((insn >> 23) & 1u) != 0;
                pac_wb   = (sub == 3u);
                const uint32_t s_hi = (insn >> 22) & 1u;
                const uint32_t imm9 = (insn >> 12) & 0x1FFu;
                wb_imm   = sign_extend<10>((s_hi << 9) | imm9) * 8LL;
                mode     = AddrMode::PacLoad;
            } else {
                return false;
            }
        }
    } else {
        return false;
    }

    const bool rn_is_x18 = (rn == 18u);
    const bool has_wb    = (mode == AddrMode::PreIdxImm || mode == AddrMode::PostIdxImm ||
                            mode == AddrMode::PostIdxReg || (mode == AddrMode::PacLoad && pac_wb));
    bool other_uses_x18 = false;
    bool x18_pair       = false;
    if (d.uses_x18) {
        for (uint8_t i = 0; i < d.num_fields; ++i) {
            if (d.fields[i].reg == 18u) {
                if (d.fields[i].shift != 5u) other_uses_x18 = true;
                if (d.fields[i].is_pair_even) x18_pair = true;
            }
        }
    }
    const bool need_xS = other_uses_x18 || (rn_is_x18 && has_wb);

    /* Allocate scratch registers disjoint from all guest operands and virtual x18 */
    uint32_t avoid = d.used_gpr_mask | (1u << 18u);
    uint32_t xS = 31u;
    if (need_xS) {
        if (x18_pair) {
            avoid |= (1u << 19u);
            xS = pick_even_scratch_pair(avoid);
            avoid |= (1u << xS) | (1u << (xS + 1u));
        } else {
            xS = pick_scratch_reg(avoid);
            avoid |= (1u << xS);
        }
    }
    const uint32_t xT    = pick_scratch_reg(avoid);
    const uint32_t xAddr = pick_scratch_reg(avoid | (1u << xT));

    /* 1. Spill xT (SPILL_0), xAddr (SPILL_1), and optional xS (SPILL_3/4) — zero SPILL_2! */
    record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit(enc::str_uoff_x(xAddr, xT, A64JIT_TS_OFF_SPILL_1));
    if (need_xS) {
        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_3));
        if (x18_pair) {
            em.emit(enc::str_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_4));
            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
            em.emit(enc::mov_x(xS + 1u, 19u));
        } else if (d.reads_x18 || rn_is_x18) {
            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
        }
    }

    /* 2. Compute unredirected guest address into xAddr */
    const uint32_t eff_rn = rn_is_x18 ? xS : rn;
    const uint32_t eff_rm = (reg_rm == 18u) ? xS : reg_rm;
    switch (mode) {
        case AddrMode::BaseOnly:
        case AddrMode::PostIdxImm:
        case AddrMode::PostIdxReg:
            if (rn_is_x18 && !need_xS) {
                em.emit(enc::ldr_uoff_x(xAddr, xT, A64JIT_TS_OFF_TEB));
            } else if (eff_rn == 31u) {
                em.emit(enc::mov_from_sp(xAddr));
            } else {
                em.emit(enc::mov_x(xAddr, eff_rn));
            }
            break;
        case AddrMode::PreIdxImm:
            emit_add_signed_imm(em, xAddr, eff_rn, wb_imm);
            break;
        case AddrMode::RegOffset:
            if (rn_is_x18 && !need_xS) {
                em.emit(enc::ldr_uoff_x(xAddr, xT, A64JIT_TS_OFF_TEB));
                em.emit(enc::add_ext_x(xAddr, xAddr, eff_rm, reg_opt, reg_sh));
            } else {
                em.emit(enc::add_ext_x(xAddr, eff_rn, eff_rm, reg_opt, reg_sh));
            }
            break;
        case AddrMode::PacLoad:
            if (rn_is_x18 && !need_xS) {
                em.emit(enc::ldr_uoff_x(xAddr, xT, A64JIT_TS_OFF_TEB));
            } else if (eff_rn == 31u) {
                em.emit(enc::mov_from_sp(xAddr));
            } else {
                em.emit(enc::mov_x(xAddr, eff_rn));
            }
            em.emit(pac_bkey ? enc::autdzb(xAddr) : enc::autdza(xAddr));
            emit_add_signed_imm(em, xAddr, xAddr, wb_imm);
            break;
    }

    /* 3. Redirect xAddr (< 4 GiB -> |= wow32_base) reusing xT as scratch!
     *    If exec_insn faults, extract_guest_regs_from_mc() fetches ts from TLS and
     *    restores xT from SPILL_0 and xAddr from SPILL_1 (100% exception-exact!). */
    record_pcmap(pc_map, em.cur_byte(), guest_off,
                 static_cast<uint8_t>(xT), static_cast<uint8_t>(xAddr), A64JIT_PCMAP_X18_REWRITE);
    emit_wow32_redirect(em, xAddr, xT, wow32_base);

    /* 4. Execute rewritten memory instruction using [xAddr, ...] */
    uint32_t exec_insn = 0u;
    if (mode == AddrMode::PacLoad) {
        const uint32_t rt = insn & 0x1Fu;
        const uint32_t eff_rt = (rt == 18u) ? xS : rt;
        exec_insn = enc::ldr_uoff_x(eff_rt, xAddr, 0u);
    } else {
        exec_insn = replace_reg(mem_insn_template, 5u, xAddr);
        if (other_uses_x18) {
            for (uint8_t i = 0; i < d.num_fields; ++i) {
                if (d.fields[i].reg == 18u && d.fields[i].shift != 5u &&
                    !(mode == AddrMode::RegOffset && d.fields[i].shift == 16u) &&
                    !(mode == AddrMode::PostIdxReg && d.fields[i].shift == 16u)) {
                    exec_insn = replace_reg(exec_insn, d.fields[i].shift, xS);
                }
            }
        }
    }
    em.emit(exec_insn);

    /* 4.5 Reload ThreadState* into xT via 0-cycle hw x18 (`mov xT, x18; cbz xT, L_rel`) */
    em.emit_load_ts_no_spill(xT, ts_tsd_off);

    /* 5. Commit virtual x18 writes & rn==18 writeback ONLY AFTER memory op succeeded! */
    if (need_xS) {
        if (rn_is_x18 && has_wb) {
            if (mode == AddrMode::PreIdxImm || mode == AddrMode::PostIdxImm) {
                emit_add_signed_imm(em, xS, xS, wb_imm);
            } else if (mode == AddrMode::PostIdxReg) {
                em.emit(enc::add_x(xS, xS, eff_rm));
            } else if (mode == AddrMode::PacLoad && pac_wb) {
                em.emit(pac_bkey ? enc::autdzb(xS) : enc::autdza(xS));
                emit_add_signed_imm(em, xS, xS, wb_imm);
            }
            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
        } else if (d.writes_x18) {
            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
            if (x18_pair) {
                em.emit(enc::mov_x(19u, xS + 1u));
            }
        }
        if (!rn_is_x18 && mode == AddrMode::PostIdxReg && reg_rm == 18u) {
            if (rn == 31u) em.emit(enc::add_ext_x(31u, 31u, xS, 3u, 0u));
            else           em.emit(enc::add_x(rn, rn, xS));
        }
        if (x18_pair) {
            em.emit(enc::ldr_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_4));
        }
        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_3));
    }

    /* 6. Restore xAddr and xT with matching 8-byte LDRs (avoids M4 8B+8B->16B LDP STLF replay!) */
    em.emit(enc::ldr_uoff_x(xAddr, xT, A64JIT_TS_OFF_SPILL_1));
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));

    /* 7. Apply pure-guest-VA writeback to non-x18 Rn (NEVER leaks wow32_base into Rn!) */
    if (!rn_is_x18) {
        if (mode == AddrMode::PreIdxImm || mode == AddrMode::PostIdxImm) {
            emit_add_signed_imm(em, rn, rn, wb_imm);
        } else if (mode == AddrMode::PostIdxReg && reg_rm != 18u) {
            if (rn == 31u) em.emit(enc::add_ext_x(31u, 31u, reg_rm, 3u, 0u));
            else           em.emit(enc::add_x(rn, rn, reg_rm));
        } else if (mode == AddrMode::PacLoad && pac_wb) {
            if (rn != 31u) {
                em.emit(pac_bkey ? enc::autdzb(rn) : enc::autdza(rn));
            }
            emit_add_signed_imm(em, rn, rn, wb_imm);
        }
    }
    return true;
}

/* Software Exclusive Monitor: LDXR / LDAXR / LDXRB / LDXRH / LDXP / LDAXP
 * Survives basic-block splits, SIGBUS split-page emulation, KUSD faults, and XNU timer IRQs!
 * Preserves ALL guest registers and NZCV 100%. */
void emit_load_exclusive(Emitter& em,
                         uint32_t insn,
                         const DecodedInsn& d,
                         uint32_t guest_off,
                         std::vector<PcMapEntry>& pc_map,
                         uint32_t ts_tsd_off,
                         uint64_t wow32_base) {
    const uint32_t sz_code = (insn >> 30) & 3u;
    const bool is_pair     = ((insn >> 21) & 1u) != 0;
    const bool is_acquire  = ((insn >> 15) & 1u) != 0;
    const uint32_t rn      = (insn >> 5) & 0x1Fu;
    const uint32_t rt      = insn & 0x1Fu;
    const uint32_t rt2     = (insn >> 10) & 0x1Fu;

    const uint32_t avoid = d.used_gpr_mask | (1u << 18u);
    const uint32_t xT    = pick_scratch_reg(avoid);
    const uint32_t xA    = pick_scratch_reg(avoid | (1u << xT));

    if (!is_pair) {
        const uint16_t ex_kind = static_cast<uint16_t>(1u << sz_code); /* 1, 2, 4, 8 */

        record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        emit_load_guest_base(em, xA, rn, xT);
        if (wow32_base != 0u) {
            const uint32_t xTmp = pick_scratch_reg(avoid | (1u << xT) | (1u << xA));
            em.emit(enc::str_uoff_x(xTmp, xT, A64JIT_TS_OFF_SPILL_2));
            emit_wow32_redirect(em, xA, xTmp, wow32_base);
            em.emit(enc::ldr_uoff_x(xTmp, xT, A64JIT_TS_OFF_SPILL_2));
        }
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xA), A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_EX_ADDR));
        /* Atomic load (LDAR* if acquire, else LDR*). If it faults, PcMap(xT, xA) is 100% exact! */
        em.emit(is_acquire ? enc::ldar_sz(sz_code, xA, xA) : enc::ldr_sz0(sz_code, xA, xA));
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_EX_LO));
        emit_store_guest_dst(em, rt, xA, xT);
        em.emit(enc::movz_x(xA, ex_kind, 0u));
        em.emit(enc::str_uoff_w(xA, xT, A64JIT_TS_OFF_EX_SIZE));
        em.emit(enc::ldr_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
    } else {
        const bool is64        = (sz_code == 3u);
        const uint16_t ex_kind = is64 ? 0x18u : 0x14u;
        const uint32_t xB      = pick_scratch_reg(avoid | (1u << xT) | (1u << xA));

        record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        em.emit(enc::str_uoff_x(xB, xT, A64JIT_TS_OFF_SPILL_2));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xA), A64JIT_PCMAP_X18_REWRITE);
        emit_load_guest_base(em, xA, rn, xT);
        if (wow32_base != 0u) {
            emit_wow32_redirect(em, xA, xB, wow32_base);
        }
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_EX_ADDR));
        /* Single-copy atomic pair load on Apple M4 FEAT_LSE2 (xB is unmodified if LDP faults!) */
        em.emit(enc::ldp_0(is64, xA, xB, xA));
        if (is_acquire) {
            em.emit(enc::dmb_ishld());
        }
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_EX_LO));
        em.emit(enc::str_uoff_x(xB, xT, A64JIT_TS_OFF_EX_HI));
        emit_store_guest_dst(em, rt, xA, xT);
        emit_store_guest_dst(em, rt2, xB, xT);
        em.emit(enc::movz_x(xA, ex_kind, 0u));
        em.emit(enc::str_uoff_w(xA, xT, A64JIT_TS_OFF_EX_SIZE));
        em.emit(enc::ldr_uoff_x(xB, xT, A64JIT_TS_OFF_SPILL_2));
        em.emit(enc::ldr_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
    }
}

/* Software Exclusive Monitor: STXR / STLXR / STXRB / STXRH / STXP / STLXP -> LSE CAS / CASP
 * Preserves ALL guest registers and NZCV 100% (uses SUB imm + EOR + ORR + CBNZ, zero flag writes!). */
void emit_store_exclusive(Emitter& em,
                          uint32_t insn,
                          const DecodedInsn& d,
                          uint32_t guest_off,
                          std::vector<PcMapEntry>& pc_map,
                          uint32_t ts_tsd_off,
                          uint64_t wow32_base) {
    const uint32_t sz_code = (insn >> 30) & 3u;
    const bool is_pair     = ((insn >> 21) & 1u) != 0;
    const bool is_release  = ((insn >> 15) & 1u) != 0;
    const uint32_t rs      = (insn >> 16) & 0x1Fu;
    const uint32_t rn      = (insn >> 5) & 0x1Fu;
    const uint32_t rt      = insn & 0x1Fu;
    const uint32_t rt2     = (insn >> 10) & 0x1Fu;

    const uint32_t avoid = d.used_gpr_mask | (1u << 18u);

    if (!is_pair) {
        const uint32_t ex_kind = 1u << sz_code; /* 1, 2, 4, 8 */
        const uint32_t xT = pick_scratch_reg(avoid);
        const uint32_t xA = pick_scratch_reg(avoid | (1u << xT));
        const uint32_t xE = pick_scratch_reg(avoid | (1u << xT) | (1u << xA));
        const uint32_t xN = pick_scratch_reg(avoid | (1u << xT) | (1u << xA) | (1u << xE));

        record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::str_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        em.emit(enc::str_uoff_x(xE, xT, A64JIT_TS_OFF_SPILL_2));
        em.emit(enc::str_uoff_x(xN, xT, A64JIT_TS_OFF_SPILL_3));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xA), A64JIT_PCMAP_X18_REWRITE);

        emit_load_guest_base(em, xA, rn, xT);
        if (wow32_base != 0u) {
            emit_wow32_redirect(em, xA, xE, wow32_base);
        }
        emit_load_guest_val(em, xN, rt, xT);

        /* Validate & consume monitor without touching NZCV */
        em.emit(enc::ldr_uoff_w(xE, xT, A64JIT_TS_OFF_EX_SIZE));
        em.emit(enc::str_uoff_w(31u, xT, A64JIT_TS_OFF_EX_SIZE)); /* always clear monitor */
        em.emit(enc::sub_imm_x(xE, xE, ex_kind));
        const uint32_t br_fail_1 = em.cur_word();
        em.emit(enc::cbz(true, true, xE, 0)); /* cbnz xE, L_fail */

        em.emit(enc::ldr_uoff_x(xE, xT, A64JIT_TS_OFF_EX_ADDR));
        em.emit(enc::eor_x(xE, xE, xA));
        const uint32_t br_fail_2 = em.cur_word();
        em.emit(enc::cbz(true, true, xE, 0)); /* cbnz xE, L_fail */

        /* Perform hardware LSE CAS[L] (also emulated by a64_runtime.cpp on split 4K pages!) */
        em.emit(enc::ldr_uoff_x(xE, xT, A64JIT_TS_OFF_EX_LO));
        em.emit(enc::cas_sz(sz_code, is_release, xE, xN, xA));

        /* Compare returned old value xE against original expected value (no NZCV touch!) */
        em.emit(enc::ldr_uoff_x(xA, xT, A64JIT_TS_OFF_EX_LO));
        em.emit(enc::eor_x(xE, xE, xA));
        const uint32_t br_fail_3 = em.cur_word();
        em.emit(enc::cbz(true, true, xE, 0)); /* cbnz xE, L_fail */

        /* Success: status = 0 */
        em.emit(enc::movz_x(xE, 0u, 0u));
        const uint32_t br_done = em.cur_word();
        em.emit(enc::b(0));

        /* L_fail: status = 1 */
        const uint32_t fail_word = em.cur_word();
        em.emit(enc::movz_x(xE, 1u, 0u));

        /* L_done: store status to Rs & restore scratch regs */
        const uint32_t done_word = em.cur_word();
        em.patch_word(br_fail_1, enc::cbz(true, true, xE, static_cast<int32_t>(fail_word - br_fail_1) * 4));
        em.patch_word(br_fail_2, enc::cbz(true, true, xE, static_cast<int32_t>(fail_word - br_fail_2) * 4));
        em.patch_word(br_fail_3, enc::cbz(true, true, xE, static_cast<int32_t>(fail_word - br_fail_3) * 4));
        em.patch_word(br_done,   enc::b(static_cast<int32_t>(done_word - br_done) * 4));

        emit_store_guest_dst(em, rs, xE, xT);
        em.emit(enc::ldr_uoff_x(xN, xT, A64JIT_TS_OFF_SPILL_3));
        em.emit(enc::ldr_uoff_x(xE, xT, A64JIT_TS_OFF_SPILL_2));
        em.emit(enc::ldr_uoff_x(xA, xT, A64JIT_TS_OFF_SPILL_1));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
    } else {
        /* STXP / STLXP -> LSE CASP / CASPL using two disjoint even scratch pairs (xS, xS+1) & (xN, xN+1) */
        const bool is64        = (sz_code == 3u);
        const uint32_t ex_kind = is64 ? 0x18u : 0x14u;
        const uint32_t xS = pick_even_scratch_pair(avoid);
        const uint32_t m1 = avoid | (1u << xS) | (1u << (xS + 1u));
        const uint32_t xN = pick_even_scratch_pair(m1);
        const uint32_t m2 = m1 | (1u << xN) | (1u << (xN + 1u));
        const uint32_t xT = pick_scratch_reg(m2);
        const uint32_t xA = pick_scratch_reg(m2 | (1u << xT));

        record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::str_uoff_x(xA,      xT, A64JIT_TS_OFF_SPILL_1));
        em.emit(enc::str_uoff_x(xS,      xT, A64JIT_TS_OFF_SPILL_2));
        em.emit(enc::str_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_3));
        em.emit(enc::str_uoff_x(xN,      xT, A64JIT_TS_OFF_SPILL_4));
        em.emit(enc::str_uoff_x(xN + 1u, xT, A64JIT_TS_OFF_SPILL_5));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xA), A64JIT_PCMAP_X18_REWRITE);

        emit_load_guest_base(em, xA, rn, xT);
        if (wow32_base != 0u) {
            emit_wow32_redirect(em, xA, xS, wow32_base);
        }
        emit_load_guest_val(em, xN,      rt,  xT);
        emit_load_guest_val(em, xN + 1u, rt2, xT);

        /* Validate & consume monitor without touching NZCV */
        em.emit(enc::ldr_uoff_w(xS, xT, A64JIT_TS_OFF_EX_SIZE));
        em.emit(enc::str_uoff_w(31u, xT, A64JIT_TS_OFF_EX_SIZE));
        em.emit(enc::sub_imm_x(xS, xS, ex_kind));
        const uint32_t br_fail_1 = em.cur_word();
        em.emit(enc::cbz(true, true, xS, 0));

        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_EX_ADDR));
        em.emit(enc::eor_x(xS, xS, xA));
        const uint32_t br_fail_2 = em.cur_word();
        em.emit(enc::cbz(true, true, xS, 0));

        /* Perform hardware LSE CASP[L] (xS, xS+1 = expected->old; xN, xN+1 = new; [xA]) */
        em.emit(enc::ldr_uoff_x(xS,      xT, A64JIT_TS_OFF_EX_LO));
        em.emit(enc::ldr_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_EX_HI));
        em.emit(enc::casp(is64, is_release, xS, xN, xA));

        /* Compare both halves against original expected (xN/xN+1 are now free) */
        em.emit(enc::ldr_uoff_x(xN,      xT, A64JIT_TS_OFF_EX_LO));
        em.emit(enc::ldr_uoff_x(xN + 1u, xT, A64JIT_TS_OFF_EX_HI));
        em.emit(enc::eor_x(xS,      xS,      xN));
        em.emit(enc::eor_x(xS + 1u, xS + 1u, xN + 1u));
        em.emit(enc::orr_x(xS,      xS,      xS + 1u));
        const uint32_t br_fail_3 = em.cur_word();
        em.emit(enc::cbz(true, true, xS, 0));

        /* Success: status = 0 */
        em.emit(enc::movz_x(xS, 0u, 0u));
        const uint32_t br_done = em.cur_word();
        em.emit(enc::b(0));

        /* L_fail: status = 1 */
        const uint32_t fail_word = em.cur_word();
        em.emit(enc::movz_x(xS, 1u, 0u));

        /* L_done: store status to Rs & restore all 6 scratch regs */
        const uint32_t done_word = em.cur_word();
        em.patch_word(br_fail_1, enc::cbz(true, true, xS, static_cast<int32_t>(fail_word - br_fail_1) * 4));
        em.patch_word(br_fail_2, enc::cbz(true, true, xS, static_cast<int32_t>(fail_word - br_fail_2) * 4));
        em.patch_word(br_fail_3, enc::cbz(true, true, xS, static_cast<int32_t>(fail_word - br_fail_3) * 4));
        em.patch_word(br_done,   enc::b(static_cast<int32_t>(done_word - br_done) * 4));

        emit_store_guest_dst(em, rs, xS, xT);
        em.emit(enc::ldr_uoff_x(xN + 1u, xT, A64JIT_TS_OFF_SPILL_5));
        em.emit(enc::ldr_uoff_x(xN,      xT, A64JIT_TS_OFF_SPILL_4));
        em.emit(enc::ldr_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_3));
        em.emit(enc::ldr_uoff_x(xS,      xT, A64JIT_TS_OFF_SPILL_2));
        em.emit(enc::ldr_uoff_x(xA,      xT, A64JIT_TS_OFF_SPILL_1));
        record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit(enc::ldr_uoff_x(xT,      xT, A64JIT_TS_OFF_SPILL_0));
    }
}

/* Software Exclusive Monitor: CLREX -> clear ts->ex_size */
void emit_clrex(Emitter& em,
                uint32_t guest_off,
                std::vector<PcMapEntry>& pc_map,
                uint32_t ts_tsd_off) {
    const uint32_t xT = 16u;
    record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit(enc::str_uoff_w(31u, xT, A64JIT_TS_OFF_EX_SIZE));
    em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
}

/* Emit a stub jumping to `_a64jit_svc_stub` or `_a64jit_brk_stub`. */
void emit_trap_stub(Emitter& em,
                    uint16_t imm16,
                    uint64_t record_pc,
                    uint32_t fn_ts_off,
                    uint32_t ts_tsd_off) {
    em.emit_spill_and_load_ts(16u, ts_tsd_off, A64JIT_TS_OFF_SPILL_X16);
    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
    em.emit(enc::movz_x(17u, imm16, 0u));
    em.emit(enc::str_uoff_w(17u, 16u, A64JIT_TS_OFF_SVC_SSN));
    em.emit_mov_imm64(17u, record_pc);
    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_TARGET_PC));
    em.emit(enc::ldr_uoff_x(17u, 16u, fn_ts_off));
    em.emit(enc::br(17u));
}

/* Write a constant 64-bit value directly into virtual x18 (ts->teb) without clobbering any reg/NZCV. */
void emit_write_const_to_x18(Emitter& em,
                             uint64_t val,
                             uint32_t guest_off,
                             std::vector<PcMapEntry>& pc_map,
                             uint32_t ts_tsd_off,
                             uint16_t flags) {
    const uint32_t xT = 16u;
    const uint32_t xS = 17u;
    record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, flags);
    em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, flags);
    em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), flags);
    em.emit_mov_imm64(xS, val);
    em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
    em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, flags);
    em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
}

/* Rewrite any Normal instruction referencing virtual GPR x18 (w18/x18). */
void emit_virtualized_x18_insn(Emitter& em,
                               uint32_t insn,
                               const DecodedInsn& d,
                               uint32_t guest_off,
                               std::vector<PcMapEntry>& pc_map,
                               uint32_t ts_tsd_off) {
    /* Fast path 1: pure `mov Xd, x18` (ORR Xd, XZR, x18) where Xd != 18, 31 */
    if ((insn & 0xFFFFFFE0u) == 0xAA1203E0u) {
        const uint32_t rd = insn & 0x1Fu;
        if (rd != 18u && rd != 31u) {
            record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
            em.emit_load_ts_no_spill(rd, ts_tsd_off);
            em.emit(enc::ldr_uoff_x(rd, rd, A64JIT_TS_OFF_TEB));
            return;
        }
    }

    /* Fast path 2: Dead-destination single-write read-only x18 instruction
     * (e.g., `ldr x0, [x18, #0x30]`, `ldar x0, [x18]`, `add x0, x18, #0x10`, `sub x0, x1, x18`):
     * Zero spills, zero mrs, zero tpidrro load, zero NZCV touch, only 4 insns! */
    if (d.reads_x18 && !d.writes_x18 &&
        !d.no_dead_rd && !d.has_pair_even &&
        d.write_count == 1u &&
        d.single_dest != 18u && d.single_dest != 31u &&
        (d.read_gpr_mask & (1u << d.single_dest)) == 0u) {
        const uint32_t rd = d.single_dest;
        uint32_t rewritten = insn;
        for (uint8_t i = 0; i < d.num_fields; ++i) {
            if (d.fields[i].reg == 18u) {
                rewritten = replace_reg(rewritten, d.fields[i].shift, rd);
            }
        }
        record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
        em.emit_load_ts_no_spill(rd, ts_tsd_off);
        em.emit(enc::ldr_uoff_x(rd, rd, A64JIT_TS_OFF_TEB));
        em.emit(rewritten);
        return;
    }

    /* Special case: CASP with Rs==18 or Rt==18 (uses even pair x18:x19) */
    if (d.has_pair_even) {
        bool pair_touches_18 = false;
        for (uint8_t i = 0; i < d.num_fields; ++i) {
            if (d.fields[i].is_pair_even && d.fields[i].reg == 18u) {
                pair_touches_18 = true;
            }
        }
        if (pair_touches_18) {
            const uint32_t avoid = d.used_gpr_mask | (1u << 18u) | (1u << 19u);
            const uint32_t xS = pick_even_scratch_pair(avoid);
            const uint32_t xT = pick_scratch_reg(avoid | (1u << xS) | (1u << (xS + 1u)));

            record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
            em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
            record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
            em.emit(enc::str_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_X0));
            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
            em.emit(enc::mov_x(xS + 1u, 19u));

            uint32_t rewritten = insn;
            for (uint8_t i = 0; i < d.num_fields; ++i) {
                if (d.fields[i].reg == 18u) {
                    rewritten = replace_reg(rewritten, d.fields[i].shift, xS);
                }
            }
            record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_X18_REWRITE);
            em.emit(rewritten);
            if (d.writes_x18) {
                em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
                em.emit(enc::mov_x(19u, xS + 1u));
            }
            em.emit(enc::ldr_uoff_x(xS + 1u, xT, A64JIT_TS_OFF_SPILL_X0));
            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
            record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
            em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
            return;
        }
    }

    /* General spill path: handles ALL remaining instructions (stores, writeback,
     * ldp/stp, atomics, multi-x18, reads+writes x18, flags-preserving cmp, etc.)
     * with 100% exact guest register and NZCV preservation! */
    const uint32_t avoid = d.used_gpr_mask | (1u << 18u);
    const uint32_t xT = pick_scratch_reg(avoid);
    const uint32_t xS = pick_scratch_reg(avoid | (1u << xT));

    uint32_t rewritten = insn;
    for (uint8_t i = 0; i < d.num_fields; ++i) {
        if (d.fields[i].reg == 18u) {
            rewritten = replace_reg(rewritten, d.fields[i].shift, xS);
        }
    }

    /* 1. Self-healing spill of xT + IRQ-safe load of ThreadState* into xT */
    record_pcmap(pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit_spill_and_load_ts(xT, ts_tsd_off, A64JIT_TS_OFF_SPILL_0);
    /* 2. Spill xS into ts->spill_1 */
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
    /* 3. Load virtual x18 into xS if instruction reads x18 */
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_X18_REWRITE);
    if (d.reads_x18) {
        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
    }
    /* 4. Execute the rewritten guest instruction (may fault -> exact spill_reg0/1 in PcMap!) */
    em.emit(rewritten);
    /* 5. Write updated xS back to ts->teb if instruction writes x18 */
    if (d.writes_x18) {
        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
    }
    /* 6. Restore xS and xT (never touches NZCV, never touches hw x18!) */
    em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
    record_pcmap(pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
    em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
}

/* Translate ARMv8.3 PAC indirect branches (RETAA, RETAB, BRAA*, BRAB*, BLRAA*, BLRAB*) */
void emit_pac_branch(Emitter& em,
                     uint32_t insn,
                     uint64_t next_guest_pc,
                     uint32_t ts_tsd_off,
                     uint32_t guest_off,
                     std::vector<PendingIbtcMiss>& ibtc_misses) {
    if (insn == 0xD65F0BFFu || insn == 0xD65F0FFFu) {
        /* RETAA / RETAB: authenticate x30 with sp in-place, then HW-RAS `ret x17`! */
        em.emit((insn == 0xD65F0BFFu) ? enc::autiasp() : enc::autibsp());
        emit_ret_hw_ras(em, ts_tsd_off, guest_off, ibtc_misses);
        return;
    }

    const bool has_rm = ((insn >> 24) & 1u) != 0;
    const bool is_link = ((insn >> 21) & 1u) != 0;
    const bool is_bkey = ((insn >> 10) & 1u) != 0;
    const uint32_t rn = (insn >> 5) & 0x1Fu;
    const uint32_t rm = insn & 0x1Fu;

    /* Spill x16, load ts -> x16, spill x17 -> authenticate target in x17 */
    em.emit_spill_and_load_ts(16u, ts_tsd_off, A64JIT_TS_OFF_SPILL_X16);
    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));

    /* Load target pointer into x17 */
    if (rn == 16u) {
        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X16));
    } else if (rn == 18u) {
        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_TEB));
    } else if (rn != 17u) {
        em.emit(enc::mov_x(17u, rn));
    }

    if (!has_rm) {
        em.emit(is_bkey ? enc::autizb(17u) : enc::autiza(17u));
    } else if (rm == 16u || rm == 17u || rm == 18u) {
        /* Rare: modifier is x16/x17/x18 — borrow x0 temporarily via spill_x0 */
        em.emit(enc::str_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
        const uint32_t mod_off = (rm == 16u) ? A64JIT_TS_OFF_SPILL_X16
                               : (rm == 17u) ? A64JIT_TS_OFF_SPILL_X17
                                             : A64JIT_TS_OFF_TEB;
        em.emit(enc::ldr_uoff_x(0u, 16u, mod_off));
        em.emit(is_bkey ? enc::autib(17u, 0u) : enc::autia(17u, 0u));
        em.emit(enc::ldr_uoff_x(0u, 16u, A64JIT_TS_OFF_SPILL_X0));
    } else {
        em.emit(is_bkey ? enc::autib(17u, rm) : enc::autia(17u, rm));
    }

    em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_TARGET_PC));
    if (is_link) {
        em.emit_mov_imm64(30u, next_guest_pc);
    }
    em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_FN_IBTC_LOOKUP));
    em.emit(enc::br(17u));
}

/* Decode non-writeback GPR loads eligible for inline 0x7FFE0000 KUSD fast-path
 * (LDRB/LDRH/LDR W/X, LDRSB/LDRSH/LDRSW, LDUR*, LDAR*, LDAPR*, LDAPUR*). */
struct KusdLoadInfo {
    uint32_t rt;
    uint32_t rn;
    int64_t  offset;
    uint32_t access_size;
    uint32_t zero_off_insn_base; /* Exact load with rn=0, rt=0, imm=0 */
};

bool decode_kusd_eligible_load(uint32_t insn, KusdLoadInfo& out) {
    /* 1. Unsigned immediate offset GPR load (V=0 enforced by bit 26 in 0x3F) */
    if ((insn & 0x3F000000u) == 0x39000000u) {
        const uint32_t size = (insn >> 30) & 3u;
        const uint32_t opc  = (insn >> 22) & 3u;
        if (opc == 0u) return false;                     /* STR* */
        if (size == 3u && opc >= 2u) return false;       /* PRFM / unalloc */
        if (size == 2u && opc == 3u) return false;       /* unalloc */
        out.rt          = insn & 0x1Fu;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = static_cast<int64_t>((insn >> 10) & 0xFFFu) << size;
        out.access_size = 1u << size;
        out.zero_off_insn_base = (size << 30) | 0x39000000u | (opc << 22);
        return true;
    }
    /* 2. Unscaled immediate GPR load (LDUR*) AND zero-offset post/pre-index GPR load
     *    (e.g. ntdll!wcslen / ucrtbase!wcslen `0x78400402: ldrh w2, [x0], #0` where imm9 == 0!) */
    if ((insn & 0x3F200C00u) == 0x38000000u || (insn & 0x3F3FF400u) == 0x38000400u) {
        const uint32_t size = (insn >> 30) & 3u;
        const uint32_t opc  = (insn >> 22) & 3u;
        if (opc == 0u) return false;                     /* STUR* / STR* */
        if (size == 3u && opc >= 2u) return false;       /* PRFUM / unalloc */
        if (size == 2u && opc == 3u) return false;       /* unalloc */
        out.rt          = insn & 0x1Fu;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = sign_extend<9>((insn >> 12) & 0x1FFu);
        out.access_size = 1u << size;
        out.zero_off_insn_base = (size << 30) | 0x39000000u | (opc << 22);
        return true;
    }
    /* 3. LDAR / LDARB / LDARH */
    if ((insn & 0x3FFFFC00u) == 0x08DFFC00u) {
        const uint32_t size = (insn >> 30) & 3u;
        out.rt          = insn & 0x1Fu;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = 0;
        out.access_size = 1u << size;
        out.zero_off_insn_base = (size << 30) | 0x08DFFC00u;
        return true;
    }
    /* 4. LDAPR / LDAPRB / LDAPRH */
    if ((insn & 0x3FFFFC00u) == 0x38BFC000u) {
        const uint32_t size = (insn >> 30) & 3u;
        out.rt          = insn & 0x1Fu;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = 0;
        out.access_size = 1u << size;
        out.zero_off_insn_base = (size << 30) | 0x38BFC000u;
        return true;
    }
    /* 5. LDAPUR* (unscaled acquire-PC load) */
    if ((insn & 0x3F200C00u) == 0x19000000u) {
        const uint32_t size = (insn >> 30) & 3u;
        const uint32_t opc  = (insn >> 22) & 3u;
        if (opc == 0u) return false;                     /* STLUR* */
        if (size == 3u && opc >= 2u) return false;
        if (size == 2u && opc == 3u) return false;
        out.rt          = insn & 0x1Fu;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = sign_extend<9>((insn >> 12) & 0x1FFu);
        out.access_size = 1u << size;
        out.zero_off_insn_base = (size << 30) | 0x19000000u | (opc << 22);
        return true;
    }
    return false;
}

/* Decode SIMD/NEON loads eligible for inline 0x7FFE0000 KUSD fast-path:
 *   - LDR/LDUR B/H/S/D/Q [Rn, #off]
 *   - LD1 {Vt..}, [Rn] and post-index LD1 {Vt..}, [Rn], #imm (e.g. 0x4cdf74a0 in RtlCopyMemory) */
struct KusdSimdLoadInfo {
    uint32_t rn;
    int64_t  offset;
    uint32_t access_size;
    uint32_t post_inc;
    uint32_t zero_off_insn_base; /* Exact non-post-index load with rn=0, imm=0 */
};

bool decode_kusd_eligible_simd_load(uint32_t insn, KusdSimdLoadInfo& out) {
    /* 1. Unsigned immediate offset SIMD load (LDR B/H/S/D/Q, V=1) */
    if ((insn & 0x3F000000u) == 0x3D000000u) {
        const uint32_t size_bits = (insn >> 30) & 3u;
        const uint32_t opc       = (insn >> 22) & 3u;
        if (!(opc == 1u || (opc == 3u && size_bits == 0u))) return false;
        const uint32_t scale = (opc == 3u) ? 4u : size_bits;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = static_cast<int64_t>((insn >> 10) & 0xFFFu) << scale;
        out.access_size = 1u << scale;
        out.post_inc    = 0u;
        out.zero_off_insn_base = insn & 0xFFC0001Fu;
        return true;
    }
    /* 2. Unscaled immediate SIMD load (LDUR B/H/S/D/Q, V=1) */
    if ((insn & 0x3F200C00u) == 0x3C000000u) {
        const uint32_t size_bits = (insn >> 30) & 3u;
        const uint32_t opc       = (insn >> 22) & 3u;
        if (!(opc == 1u || (opc == 3u && size_bits == 0u))) return false;
        const uint32_t scale = (opc == 3u) ? 4u : size_bits;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = sign_extend<9>((insn >> 12) & 0x1FFu);
        out.access_size = 1u << scale;
        out.post_inc    = 0u;
        out.zero_off_insn_base = (size_bits << 30) | 0x3D000000u | (opc << 22) | (insn & 0x1Fu);
        return true;
    }
    /* 3. AdvSIMD LD1 (multiple structures, 1..4 regs, no post-index or immediate post-index) */
    const bool is_ld1_no_wb  = ((insn & 0xBFFF0000u) == 0x0C400000u);
    const bool is_ld1_imm_wb = ((insn & 0xBFFF0000u) == 0x0CDF0000u);
    if (is_ld1_no_wb || is_ld1_imm_wb) {
        const uint32_t opcode = (insn >> 12) & 0xFu;
        uint32_t nregs = 0u;
        if (opcode == 7u)       nregs = 1u;
        else if (opcode == 10u) nregs = 2u;
        else if (opcode == 6u)  nregs = 3u;
        else if (opcode == 2u)  nregs = 4u;
        else return false;
        const uint32_t elem_bytes = ((insn >> 30) & 1u) ? 16u : 8u;
        out.rn          = (insn >> 5) & 0x1Fu;
        out.offset      = 0;
        out.access_size = nregs * elem_bytes;
        out.post_inc    = is_ld1_imm_wb ? out.access_size : 0u;
        out.zero_off_insn_base = insn & ~0x009F03E0u;
        return true;
    }
    return false;
}

/* Update intra-block KUSD pointer tracking using live bitmasks (zero array init on block entry!).
 * Covers both 64-bit and MSVC ARM64's 32-bit zero-extending idioms:
 *   - `movz Wd/Xd, #0x7FFE, lsl #16` [+ `movk Wd/Xd, #low12`]
 *   - `movz Wd/Xd, #low12` + `movk Wd/Xd, #0x7FFE, lsl #16` (MSVC ARM64 primary idiom!)
 *   - `add/sub Wd/Xd, Wn/Xn, #imm12` and `mov Wd/Xd, Wm/Xm`
 * Never alters guest pointer values — only redirects eligible loads to host KUSD VA. */
void update_kusd_tracking_masked(uint32_t insn,
                                 uint32_t write_gpr_mask,
                                 int32_t kusd_off[31],
                                 int32_t low12_imm[31],
                                 uint32_t& kusd_live_mask,
                                 uint32_t& low12_live_mask) {
    /* movz Wd/Xd, #0x7FFE, lsl #16 -> 0x000000007FFE0000 */
    if ((insn & 0x7FFFFFE0u) == 0x52AFFFC0u) {
        const uint32_t rd = insn & 0x1Fu;
        if (rd < 31u) {
            kusd_off[rd] = 0;
            kusd_live_mask  |=  (1u << rd);
            low12_live_mask &= ~(1u << rd);
        }
        return;
    }
    /* movz Wd/Xd, #imm16, lsl #0 -> zero-extended 16-bit constant */
    if ((insn & 0x7FE00000u) == 0x52800000u) {
        const uint32_t rd    = insn & 0x1Fu;
        const uint32_t imm16 = (insn >> 5) & 0xFFFFu;
        if (rd < 31u) {
            kusd_live_mask &= ~(1u << rd);
            if (imm16 < 0x1000u) {
                low12_imm[rd] = static_cast<int32_t>(imm16);
                low12_live_mask |= (1u << rd);
            } else {
                low12_live_mask &= ~(1u << rd);
            }
        }
        return;
    }
    if ((kusd_live_mask | low12_live_mask) == 0u) {
        return;
    }
    /* movk Wd/Xd, #0x7FFE, lsl #16 after `movz Wd/Xd, #low12` -> 0x7FFE0000 | low12 */
    if ((insn & 0x7FFFFFE0u) == 0x72AFFFC0u) {
        const uint32_t rd = insn & 0x1Fu;
        if (rd < 31u) {
            const uint32_t bit = 1u << rd;
            if ((low12_live_mask & bit) != 0u) {
                kusd_off[rd] = low12_imm[rd];
                kusd_live_mask |= bit;
            } else if ((kusd_live_mask & bit) != 0u) {
                /* Already 0x7FFE0xxx, upper half unchanged */
            } else {
                kusd_live_mask &= ~bit;
            }
            low12_live_mask &= ~bit;
        }
        return;
    }
    /* movk Wd/Xd, #imm16, lsl #0 when Wd/Xd == 0x7FFE0000 and imm16 < 0x1000 */
    if ((insn & 0x7FE00000u) == 0x72800000u) {
        const uint32_t rd    = insn & 0x1Fu;
        const uint32_t imm16 = (insn >> 5) & 0xFFFFu;
        if (rd < 31u) {
            const uint32_t bit = 1u << rd;
            if ((kusd_live_mask & bit) != 0u && kusd_off[rd] == 0 && imm16 < 0x1000u) {
                kusd_off[rd] = static_cast<int32_t>(imm16);
            } else {
                kusd_live_mask &= ~bit;
            }
            low12_live_mask &= ~bit;
        }
        return;
    }
    /* add Wd/Xd, Wn/Xn, #imm12 (sh=0, no S) */
    if ((insn & 0x7FC00000u) == 0x11000000u) {
        const uint32_t rd   = insn & 0x1Fu;
        const uint32_t rn   = (insn >> 5) & 0x1Fu;
        const int32_t imm12 = static_cast<int32_t>((insn >> 10) & 0xFFFu);
        if (rd < 31u) {
            const uint32_t bit = 1u << rd;
            if (rn < 31u && (kusd_live_mask & (1u << rn)) != 0u && (kusd_off[rn] + imm12) < 0x1000) {
                kusd_off[rd] = kusd_off[rn] + imm12;
                kusd_live_mask |= bit;
            } else {
                kusd_live_mask &= ~bit;
            }
            low12_live_mask &= ~bit;
        }
        return;
    }
    /* sub Wd/Xd, Wn/Xn, #imm12 (sh=0, no S) */
    if ((insn & 0x7FC00000u) == 0x51000000u) {
        const uint32_t rd   = insn & 0x1Fu;
        const uint32_t rn   = (insn >> 5) & 0x1Fu;
        const int32_t imm12 = static_cast<int32_t>((insn >> 10) & 0xFFFu);
        if (rd < 31u) {
            const uint32_t bit = 1u << rd;
            if (rn < 31u && (kusd_live_mask & (1u << rn)) != 0u && kusd_off[rn] >= imm12) {
                kusd_off[rd] = kusd_off[rn] - imm12;
                kusd_live_mask |= bit;
            } else {
                kusd_live_mask &= ~bit;
            }
            low12_live_mask &= ~bit;
        }
        return;
    }
    /* mov Wd/Xd, Wm/Xm (ORR Wd/Xd, WZR/XZR, Wm/Xm) */
    if ((insn & 0x7FE0FFE0u) == 0x2A0003E0u) {
        const uint32_t rd = insn & 0x1Fu;
        const uint32_t rm = (insn >> 16) & 0x1Fu;
        if (rd < 31u) {
            const uint32_t bit = 1u << rd;
            if (rm < 31u && (kusd_live_mask & (1u << rm)) != 0u) {
                kusd_off[rd] = kusd_off[rm];
                kusd_live_mask |= bit;
            } else {
                kusd_live_mask &= ~bit;
            }
            if (rm < 31u && (low12_live_mask & (1u << rm)) != 0u) {
                low12_imm[rd] = low12_imm[rm];
                low12_live_mask |= bit;
            } else {
                low12_live_mask &= ~bit;
            }
        }
        return;
    }
    /* Any other write to GPRs clears both KUSD and low12 tracking */
    const uint32_t clear = write_gpr_mask & 0x7FFFFFFFu;
    kusd_live_mask  &= ~clear;
    low12_live_mask &= ~clear;
}

} /* namespace */

} /* namespace a64jit */

bool a64jit_translate_block(const TranslateInput& in,
                            uint32_t* host_buf,
                            TranslateOutput& out) {
    using namespace a64jit;

    out.min_guest_pc     = in.guest_pc;
    out.max_guest_pc_end = in.guest_pc;
    out.guest_size       = 0;
    out.host_size        = 0;
    out.pc_map.clear();
    out.chain_sites.clear();
    out.sub_entries.clear();
    out.ok = false;

    if (!host_buf || in.max_host_bytes < 128u || (in.guest_pc & 3u) != 0u) {
        return false;
    }

    const uint32_t max_insns    = in.max_guest_insns ? in.max_guest_insns : 256u;
    const uint64_t page_base    = in.guest_pc & ~0xFFFULL;
    const uint64_t next_4k      = page_base + 0x1000ULL;
    const uint64_t stop_va      = (in.guest_end_va != 0u && in.guest_end_va < next_4k)
                                      ? in.guest_end_va
                                      : next_4k;
    if (stop_va <= in.guest_pc + 3u) {
        return false;
    }
    const uint32_t region_words = static_cast<uint32_t>((stop_va - page_base) >> 2);
    const uint32_t entry_slot   = static_cast<uint32_t>((in.guest_pc - page_base) >> 2);
    const uint32_t ts_off       = in.ts_tsd_offset;
    const uint32_t ctr_val      = in.ctr_el0_value ? in.ctr_el0_value : kDefaultCtrEl0;
    const bool     has_kusd     = (in.kusd_host_va != 0u);
    const uint64_t wow32_base   = in.wow32_base;
    const bool     has_wow32    = (wow32_base != 0ULL);
    auto guest_to_host = [&](uint64_t va) noexcept -> uint64_t {
        return (has_wow32 && va < 0x100000000ULL) ? (va + wow32_base) : va;
    };

    /* Cap hot superblock body at 5120 words (20 KiB) so EVERY TBZ/TBNZ (±8192 words)
     * is guaranteed to reach both all intra-superblock targets AND all compact tail chain slots! */
    constexpr uint32_t kMaxBodyWords      = 5120u;
    constexpr uint32_t kMaxFixupsAndStubs = 384u;

    ScopedSuperblockScratch sc_guard;
    SuperblockScratch& sc = *sc_guard.ptr;
    sc.reset();
    const uint32_t gen = sc.gen;

    Emitter em(host_buf, in.max_host_bytes, &sc.ts_reloads);

    /* =====================================================================
     * Dual-entry block prelude (8 bytes = A64JIT_BLOCK_DIRECT_OFFSET):
     *   +0x0: host_indirect_entry — restores guest x17, x16 from [x16]
     *   +0x8: host_direct_entry   — first translated guest instruction
     * Explicitly mark +0..+7 BRANCH_STUB so async SIGUSR1 never mistakes
     * the indirect prelude (with live x16==ts) for a clean A64JIT_PCMAP_NONE!
     * ===================================================================== */
    record_pcmap(out.pc_map, 0u, 0u, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
    em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
    em.emit(enc::ldr_uoff_x(16u, 16u, A64JIT_TS_OFF_SPILL_X16));

    uint32_t* const slot_gen       = sc.slot_gen;
    uint32_t* const slot_host_word = sc.slot_host_word;
    uint32_t* const slot_kusd_dep  = sc.slot_kusd_dep;
    uint32_t* const target_gen     = sc.target_gen;
    uint32_t* const sub_reg_gen    = sc.sub_reg_gen;

    uint32_t work_head = 0u;
    uint32_t work_tail = 0u;
    constexpr uint32_t kMaxLocalWorklist    = 48u;
    constexpr int32_t  kMaxShortBranchSlots = 128;
    constexpr uint32_t kMaxBlCont           = 64u;
    auto enqueue_slot = [&](uint32_t s, bool need_sub = false) {
        if (s < region_words && slot_gen[s] != gen && sc.queued_gen[s] != gen &&
            work_tail < kMaxLocalWorklist) {
            sc.queued_gen[s] = gen;
            sc.worklist[work_tail++] = static_cast<uint16_t>(s | (need_sub ? 0x8000u : 0u));
        }
    };

    auto maybe_enqueue_short_branch = [&](uint32_t from_slot, uint32_t t_slot) {
        const int32_t diff = static_cast<int32_t>(t_slot) - static_cast<int32_t>(from_slot);
        if (diff >= -kMaxShortBranchSlots && diff <= kMaxShortBranchSlots) {
            enqueue_slot(t_slot, false); /* Internal CFG target: zero global SubEntry overhead! */
        }
    };

    auto maybe_enqueue_continuation = [&](uint32_t ret_slot) {
        if (ret_slot < region_words && slot_gen[ret_slot] != gen && sc.queued_gen[ret_slot] != gen) {
            const uint64_t ret_pc = page_base + (static_cast<uint64_t>(ret_slot) << 2);
            const uint32_t ret_insn = *reinterpret_cast<const uint32_t*>(guest_to_host(ret_pc));
            if (is_plausible_continuation(ret_insn)) {
                enqueue_slot(ret_slot, true); /* BLR/SVC return continuation: register SubEntry! */
            }
        }
    };

    auto mark_target = [&](uint32_t s) {
        target_gen[s] = gen;
    };

    uint64_t min_guest_pc  = in.guest_pc;
    uint64_t max_guest_end = in.guest_pc;
    uint32_t total_insns   = 0u;
    uint32_t exit_count    = 0u;
    uint32_t bl_cont_count = 0u;
    uint32_t tail_reserve  = 220u;
    uint32_t body_limit    = (em.cap_words > tail_reserve)
                                 ? std::min<uint32_t>(kMaxBodyWords, em.cap_words - tail_reserve)
                                 : 0u;

    auto update_budget = [&]() {
        tail_reserve = (exit_count + 2u) * 8u + 16u
                     + static_cast<uint32_t>(sc.ras_calls.size() + 1u) * 34u
                     + static_cast<uint32_t>(sc.ibtc_misses.size() + 1u) * 9u
                     + static_cast<uint32_t>(sc.ts_reloads.size() + 2u) * 9u
                     + 180u;
        body_limit = (exit_count < kMaxFixupsAndStubs && em.cap_words > tail_reserve)
                         ? std::min<uint32_t>(kMaxBodyWords, em.cap_words - tail_reserve)
                         : 0u;
    };

    auto has_budget = [&]() -> bool {
        return total_insns < max_insns && em.count < body_limit;
    };

    enqueue_slot(entry_slot, false);

    /* =====================================================================
     * Stage 2C Intra-page Multi-Entry Superblock Worklist Loop:
     * Translates connected forward & backward CFGs + BL/BLR/SVC continuations
     * inside [page_base, stop_va), stops cleanly on already-compiled blocks
     * via lock-free a64jit_codecache_has_block(), and registers ONLY return
     * continuations in out.sub_entries (keeping ValidTable & sub_arena lean!).
     * ===================================================================== */
    while (work_head < work_tail) {
        if (total_insns > 0u && (total_insns >= max_insns || em.count + 2u >= body_limit)) {
            break;
        }
        const uint16_t wl_item = sc.worklist[work_head++];
        uint32_t cur_slot      = wl_item & 0x7FFFu;
        const bool need_sub    = (wl_item & 0x8000u) != 0u;
        if (slot_gen[cur_slot] == gen) {
            continue;
        }
        const uint64_t head_pc = page_base + (static_cast<uint64_t>(cur_slot) << 2);
        if (cur_slot != entry_slot && a64jit_codecache_has_block(head_pc)) {
            continue;
        }

        const uint32_t head_guest_off = static_cast<uint32_t>(
            static_cast<int32_t>(static_cast<int64_t>(head_pc) - static_cast<int64_t>(in.guest_pc)));
        if (cur_slot != entry_slot && need_sub) {
            /* Inline 8-byte (+0 indirect / +8 direct) prelude for BLR/SVC return continuation */
            const uint32_t sub_host_off = em.cur_byte();
            record_pcmap(out.pc_map, sub_host_off, head_guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
            em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
            em.emit(enc::ldr_uoff_x(16u, 16u, A64JIT_TS_OFF_SPILL_X16));
            out.sub_entries.push_back(SubEntry{head_guest_off, sub_host_off});
            sub_reg_gen[cur_slot] = gen;
        }

        uint32_t kusd_live_mask  = 0u;
        uint32_t low12_live_mask = 0u;
        uint32_t high64_mask     = 0u; /* WOW64: GPRs provably >= 0x1_0010_0000 (ADRP/ADR) */
        int32_t  kusd_off[31];
        int32_t  low12_imm[31];
        bool     sub_ended       = false;
        bool     is_sub_head     = true;
        uint32_t last_guest_off  = head_guest_off;

        while (!sub_ended && cur_slot < region_words) {
            if (!is_sub_head && total_insns > 0u && (total_insns >= max_insns || em.count >= body_limit)) {
                break;
            }
            if (slot_gen[cur_slot] == gen) {
                /* Reached an already-translated sub-block inside this superblock */
                break;
            }
            const uint64_t cur_pc = page_base + (static_cast<uint64_t>(cur_slot) << 2);
            if (!is_sub_head && target_gen[cur_slot] == gen && a64jit_codecache_has_block(cur_pc)) {
                /* Stop cleanly if a merge target is already compiled in ValidTable! */
                break;
            }
            is_sub_head = false;

            /* Merge target inside this superblock: discard incoming static KUSD/high64 tracking */
            if (target_gen[cur_slot] == gen) {
                kusd_live_mask  = 0u;
                low12_live_mask = 0u;
                high64_mask     = 0u;
            }

            const uint32_t guest_off = static_cast<uint32_t>(
                static_cast<int32_t>(static_cast<int64_t>(cur_pc) - static_cast<int64_t>(in.guest_pc)));
            last_guest_off           = guest_off;
            em.cur_guest_off         = guest_off;

            slot_gen[cur_slot]       = gen;
            slot_host_word[cur_slot] = em.count;
            if ((kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                slot_kusd_dep[cur_slot] = gen;
            }
            if (cur_pc < min_guest_pc) {
                min_guest_pc = cur_pc;
            }
            if (cur_pc + 4u > max_guest_end) {
                max_guest_end = cur_pc + 4u;
            }

            const uint32_t insn = *reinterpret_cast<const uint32_t*>(guest_to_host(cur_pc));
            ++total_insns;

            /* -------------------------------------------------------------
             * Ultra-fast 1:1 passthrough path (~80% of all ARM64 insns):
             * If none of bit-fields [4:0],[9:5],[14:10],[20:16] equals 18,
             * the instruction CANNOT touch virtual x18! Skip full decode_insn
             * for guaranteed non-branch / non-PC-rel / non-load-KUSD classes.
             * ------------------------------------------------------------- */
            const uint32_t op0 = (insn >> 25) & 0xFu;
            const bool maybe_x18 =
                ((insn & 0x1Fu) == 18u) ||
                (((insn >> 5) & 0x1Fu) == 18u) ||
                (((insn >> 10) & 0x1Fu) == 18u) ||
                (((insn >> 16) & 0x1Fu) == 18u);

            if (!maybe_x18) {
                /* Class 1: Data-Processing Register (op0 = x101) */
                if ((op0 & 0x7u) == 0x5u) {
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                    em.emit(insn);
                    if ((kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                        const uint32_t op1 = (insn >> 28) & 1u;
                        const uint32_t op2 = (insn >> 21) & 0xFu;
                        const uint32_t rd  = insn & 0x1Fu;
                        const bool writes_rd = (rd < 31u) &&
                            !(op1 == 1u && (op2 == 2u || (op2 == 0u && ((insn >> 10) & 3u) != 0u)));
                        const uint32_t wmask = writes_rd ? (1u << rd) : 0u;
                        if ((kusd_live_mask | low12_live_mask) != 0u) {
                            update_kusd_tracking_masked(insn, wmask, kusd_off, low12_imm,
                                                        kusd_live_mask, low12_live_mask);
                        }
                        if (high64_mask != 0u) {
                            update_high64_mask(insn, wmask, high64_mask);
                        }
                    }
                    ++cur_slot;
                    continue;
                }
                /* Class 2: Data-Processing Immediate (op0 = 100x), excluding ADR/ADRP (op1 < 2) */
                if ((op0 & 0xEu) == 0x8u && (((insn >> 23) & 0x7u) >= 2u)) {
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                    em.emit(insn);
                    const uint32_t rd = insn & 0x1Fu;
                    const uint32_t wmask = (rd < 31u) ? (1u << rd) : 0u;
                    if (has_kusd &&
                        ((kusd_live_mask | low12_live_mask) != 0u ||
                         (insn & 0x7F800000u) == 0x52800000u)) {
                        update_kusd_tracking_masked(insn, wmask, kusd_off, low12_imm,
                                                    kusd_live_mask, low12_live_mask);
                    }
                    if (high64_mask != 0u) {
                        update_high64_mask(insn, wmask, high64_mask);
                    }
                    ++cur_slot;
                    continue;
                }
                /* Class 3: Scalar FP & AdvSIMD (op0 = x111) */
                if ((op0 & 0x7u) == 0x7u) {
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                    em.emit(insn);
                    if ((kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                        const uint32_t rd = insn & 0x1Fu;
                        if (rd < 31u &&
                            ((insn & 0xBFE0FC00u) == 0x0E002C00u ||
                             (insn & 0xBFE0FC00u) == 0x0E003C00u ||
                             (insn & 0x7F000000u) == 0x1E000000u)) {
                            const uint32_t bit = 1u << rd;
                            kusd_live_mask  &= ~bit;
                            low12_live_mask &= ~bit;
                            high64_mask     &= ~bit;
                        }
                    }
                    ++cur_slot;
                    continue;
                }
                /* Class 4: Load/Store Register Pair (STP/LDP/STNP/LDNP/LDPSW)
                 * Under WOW64 (has_wow32), pass through 1:1 ONLY when base is provably >= 4 GiB! */
                if ((insn & 0x3A000000u) == 0x28000000u) {
                    const uint32_t rn = (insn >> 5) & 0x1Fu;
                    if (!has_wow32 || (rn < 31u && (high64_mask & (1u << rn)) != 0u)) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(insn);
                        if ((kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                            const bool is_simd = ((insn >> 26) & 1u) != 0u;
                            const uint32_t mode = (insn >> 23) & 3u;
                            const bool is_load = ((insn >> 22) & 1u) != 0u;
                            uint32_t clear = 0u;
                            if ((mode == 1u || mode == 3u) && rn < 31u) {
                                clear |= (1u << rn);
                            }
                            if (!is_simd && is_load) {
                                const uint32_t rt  = insn & 0x1Fu;
                                const uint32_t rt2 = (insn >> 10) & 0x1Fu;
                                if (rt  < 31u) clear |= (1u << rt);
                                if (rt2 < 31u) clear |= (1u << rt2);
                            }
                            kusd_live_mask  &= ~clear;
                            low12_live_mask &= ~clear;
                            high64_mask     &= ~clear;
                        }
                        ++cur_slot;
                        continue;
                    }
                }
                /* Class 5: Regular Store Register (STR/STRB/STRH/STUR/STTR, GPR & SIMD)
                 * Under WOW64, pass through 1:1 ONLY for non-reg-offset stores with provably >= 4 GiB base! */
                if ((insn & 0x3A000000u) == 0x38000000u && ((insn >> 22) & 3u) == 0u) {
                    const bool is_uimm = ((insn >> 24) & 1u) != 0u;
                    const bool b21     = ((insn >> 21) & 1u) != 0u;
                    const uint32_t sub = (insn >> 10) & 3u;
                    const uint32_t rn  = (insn >> 5) & 0x1Fu;
                    const bool ok_non_wow = (!has_wow32 && (is_uimm || !b21 || sub == 2u));
                    const bool ok_wow_h64 = (has_wow32 && (is_uimm || !b21) &&
                                             rn < 31u && (high64_mask & (1u << rn)) != 0u);
                    if (ok_non_wow || ok_wow_h64) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(insn);
                        if (!is_uimm && !b21 && (sub == 1u || sub == 3u) &&
                            (kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                            if (rn < 31u) {
                                const uint32_t bit = 1u << rn;
                                kusd_live_mask  &= ~bit;
                                low12_live_mask &= ~bit;
                                high64_mask     &= ~bit;
                            }
                        }
                        ++cur_slot;
                        continue;
                    }
                }
                /* Class 6: Regular Unsigned-Offset / Unscaled Loads & 128-bit STR Q (GPR & SIMD)
                 * Skips full decode_insn() + KUSD decoding on ~20% of all ARM64 instructions!
                 * Under WOW64, also passes through 1:1 when base is provably >= 4 GiB (ADRP/ADR)! */
                if (((insn & 0x3B000000u) == 0x39000000u) ||
                    ((insn & 0x3B200C00u) == 0x38000000u)) {
                    const uint32_t rn = (insn >> 5) & 0x1Fu;
                    const bool is_str_q = ((insn & 0xFFC00000u) == 0x3D800000u) ||
                                          ((insn & 0xFFE00C00u) == 0x3C800000u);
                    if (!has_wow32 && (kusd_live_mask | low12_live_mask) == 0u &&
                        (rn == 31u || is_str_q || !has_kusd || a64jit_lookup_hot_kusd_base(cur_pc) == 0u)) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(insn);
                        ++cur_slot;
                        continue;
                    }
                    if (has_wow32 && rn < 31u && (high64_mask & (1u << rn)) != 0u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(insn);
                        const bool is_simd = ((insn >> 26) & 1u) != 0u;
                        const uint32_t opc = (insn >> 22) & 3u;
                        if (!is_simd && opc != 0u) {
                            const uint32_t rt = insn & 0x1Fu;
                            if (rt < 31u) {
                                const uint32_t bit = 1u << rt;
                                kusd_live_mask  &= ~bit;
                                low12_live_mask &= ~bit;
                                high64_mask     &= ~bit;
                            }
                        }
                        ++cur_slot;
                        continue;
                    }
                }
            }

            const size_t ts_reloads_before = sc.ts_reloads.size();
            const DecodedInsn d = decode_insn(insn);

            switch (d.kind) {
                case InsnKind::Normal: {
                    if (!d.uses_x18) {
                        /* Zero-trap inline KUSD (0x7FFE0000) fast-path (only on loads!) */
                        bool kusd_emitted = false;
                        if (has_kusd && ((op0 & 0x5u) == 0x4u)) {
                            KusdLoadInfo kl{};
                            if (decode_kusd_eligible_load(insn, kl) &&
                                kl.rn < 31u && kl.rn != 18u &&
                                kl.rt < 31u && kl.rt != 18u) {
                                if ((kusd_live_mask & (1u << kl.rn)) != 0u) {
                                    /* Static intra-block KUSD fast-path: exact known offset! */
                                    const int64_t ea_off = static_cast<int64_t>(kusd_off[kl.rn]) + kl.offset;
                                    if (ea_off >= 0 && ea_off + static_cast<int64_t>(kl.access_size) <=
                                                           static_cast<int64_t>(A64JIT_KUSD_GUEST_SIZE)) {
                                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                        em.emit_mov_imm64(kl.rt, in.kusd_host_va + static_cast<uint64_t>(ea_off));
                                        em.emit(kl.zero_off_insn_base | (kl.rt << 5) | kl.rt);
                                        kusd_emitted = true;
                                    }
                                } else if (!has_wow32) {
                                    /* Dynamic hot-site guarded inline KUSD fast-path (handles both Rt!=Rn and Rt==Rn!) */
                                    const uint64_t exp_base = a64jit_lookup_hot_kusd_base(cur_pc);
                                    if (exp_base != 0u) {
                                        const int64_t ea = static_cast<int64_t>(exp_base) + kl.offset;
                                        const int64_t lo = static_cast<int64_t>(A64JIT_KUSD_GUEST_BASE);
                                        const int64_t hi = lo + static_cast<int64_t>(A64JIT_KUSD_GUEST_SIZE);
                                        if (ea >= lo && ea + static_cast<int64_t>(kl.access_size) <= hi) {
                                            const uint64_t host_va = in.kusd_host_va + static_cast<uint64_t>(ea - lo);
                                            if (kl.rt != kl.rn) {
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit_mov_imm64(kl.rt, exp_base);
                                                em.emit(enc::eor_x(kl.rt, kl.rt, kl.rn));
                                                const uint32_t br_slow = em.cur_word();
                                                em.emit(enc::cbz(true, true, kl.rt, 0)); /* cbnz rt, L_slow */
                                                em.emit_mov_imm64(kl.rt, host_va);
                                                em.emit(kl.zero_off_insn_base | (kl.rt << 5) | kl.rt);
                                                const uint32_t br_done = em.cur_word();
                                                em.emit(enc::b(0));
                                                const uint32_t slow_word = em.cur_word();
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                                                em.emit(insn); /* 100% exact fallback if Rn != exp_base */
                                                const uint32_t done_word = em.cur_word();
                                                em.patch_word(br_slow, enc::cbz(true, true, kl.rt,
                                                    static_cast<int32_t>(slow_word - br_slow) * 4));
                                                em.patch_word(br_done, enc::b(
                                                    static_cast<int32_t>(done_word - br_done) * 4));
                                            } else {
                                                /* Rt == Rn (e.g. `ldr w8, [x8]`, `ldrb w8, [x8]`): 2-scratch fast-path */
                                                const uint32_t avoid = (1u << kl.rn) | (1u << 18u);
                                                const uint32_t xT = pick_scratch_reg(avoid);
                                                const uint32_t xS = pick_scratch_reg(avoid | (1u << xT));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit_mov_imm64(xS, exp_base);
                                                em.emit(enc::eor_x(xS, xS, kl.rn));
                                                const uint32_t br_slow = em.cur_word();
                                                em.emit(enc::cbz(true, true, xS, 0));
                                                em.emit_mov_imm64(xS, host_va);
                                                em.emit(kl.zero_off_insn_base | (xS << 5) | kl.rt);
                                                em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                const uint32_t br_done = em.cur_word();
                                                em.emit(enc::b(0));
                                                const uint32_t slow_word = em.cur_word();
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                                                em.emit(insn);
                                                const uint32_t done_word = em.cur_word();
                                                em.patch_word(br_slow, enc::cbz(true, true, xS,
                                                    static_cast<int32_t>(slow_word - br_slow) * 4));
                                                em.patch_word(br_done, enc::b(
                                                    static_cast<int32_t>(done_word - br_done) * 4));
                                            }
                                            kusd_emitted = true;
                                        }
                                    }
                                }
                            } else {
                                KusdSimdLoadInfo sl{};
                                if (decode_kusd_eligible_simd_load(insn, sl) &&
                                    sl.rn < 31u && sl.rn != 18u) {
                                    if ((kusd_live_mask & (1u << sl.rn)) != 0u) {
                                        /* Static intra-block KUSD SIMD/LD1 fast-path (0 SIGSEGV!) */
                                        const int64_t ea_off = static_cast<int64_t>(kusd_off[sl.rn]) + sl.offset;
                                        if (ea_off >= 0 && ea_off + static_cast<int64_t>(sl.access_size) <=
                                                               static_cast<int64_t>(A64JIT_KUSD_GUEST_SIZE)) {
                                            const uint32_t avoid = (1u << sl.rn) | (1u << 18u);
                                            const uint32_t xT = pick_scratch_reg(avoid);
                                            const uint32_t xS = pick_scratch_reg(avoid | (1u << xT));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit_mov_imm64(xS, in.kusd_host_va + static_cast<uint64_t>(ea_off));
                                            em.emit(sl.zero_off_insn_base | (xS << 5));
                                            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            if (sl.post_inc != 0u) {
                                                em.emit(enc::add_imm_x(sl.rn, sl.rn, sl.post_inc));
                                            }
                                            kusd_emitted = true;
                                        }
                                    } else if (!has_wow32) {
                                        const uint64_t exp_base = a64jit_lookup_hot_kusd_base(cur_pc);
                                        if (exp_base != 0u && sl.offset == 0) {
                                            /* Dynamic hot-site 4 KiB page-guarded KUSD SIMD/LD1 fast-path
                                             * (handles RtlCopyMemory 0x4cdf74a0 across 0x7FFE0030+ with 0 SIGSEGV!) */
                                            const uint32_t avoid = (1u << sl.rn) | (1u << 18u);
                                            const uint32_t xT = pick_scratch_reg(avoid);
                                            const uint32_t xS = pick_scratch_reg(avoid | (1u << xT));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::movz_x(xS, 0x7FFEu, 1u));
                                            em.emit(enc::sub_x(xS, sl.rn, xS));
                                            em.emit(enc::lsr_imm_x(xS, xS, 12u));
                                            const uint32_t br_slow1 = em.cur_word();
                                            em.emit(enc::cbz(true, true, xS, 0));
                                            uint32_t br_slow2 = 0xFFFFFFFFu;
                                            if (sl.access_size > 1u) {
                                                em.emit(enc::and_imm_0xfff(xS, sl.rn));
                                                em.emit(enc::add_imm_x(xS, xS, sl.access_size - 1u));
                                                br_slow2 = em.cur_word();
                                                em.emit(enc::tbz(true, 12u, xS, 0));
                                            }
                                            em.emit_mov_imm64(xS, in.kusd_host_va - A64JIT_KUSD_GUEST_BASE);
                                            em.emit(enc::add_x(xS, sl.rn, xS));
                                            em.emit(sl.zero_off_insn_base | (xS << 5));
                                            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            if (sl.post_inc != 0u) {
                                                em.emit(enc::add_imm_x(sl.rn, sl.rn, sl.post_inc));
                                            }
                                            const uint32_t br_done = em.cur_word();
                                            em.emit(enc::b(0));
                                            const uint32_t slow_word = em.cur_word();
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                            em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                            record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                                            em.emit(insn);
                                            const uint32_t done_word = em.cur_word();
                                            em.patch_word(br_slow1, enc::cbz(true, true, xS,
                                                static_cast<int32_t>(slow_word - br_slow1) * 4));
                                            if (br_slow2 != 0xFFFFFFFFu) {
                                                em.patch_word(br_slow2, enc::tbz(true, 12u, xS,
                                                    static_cast<int32_t>(slow_word - br_slow2) * 4));
                                            }
                                            em.patch_word(br_done, enc::b(
                                                static_cast<int32_t>(done_word - br_done) * 4));
                                            kusd_emitted = true;
                                        } else if (exp_base != 0u && sl.post_inc == 0u) {
                                            /* Dynamic hot-site exact-base SIMD load (e.g. LDR Q0, [Rn, #0x30]) */
                                            const int64_t ea = static_cast<int64_t>(exp_base) + sl.offset;
                                            const int64_t lo = static_cast<int64_t>(A64JIT_KUSD_GUEST_BASE);
                                            const int64_t hi = lo + static_cast<int64_t>(A64JIT_KUSD_GUEST_SIZE);
                                            if (ea >= lo && ea + static_cast<int64_t>(sl.access_size) <= hi) {
                                                const uint64_t host_va = in.kusd_host_va + static_cast<uint64_t>(ea - lo);
                                                const uint32_t avoid = (1u << sl.rn) | (1u << 18u);
                                                const uint32_t xT = pick_scratch_reg(avoid);
                                                const uint32_t xS = pick_scratch_reg(avoid | (1u << xT));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit_mov_imm64(xS, exp_base);
                                                em.emit(enc::eor_x(xS, xS, sl.rn));
                                                const uint32_t br_slow = em.cur_word();
                                                em.emit(enc::cbz(true, true, xS, 0));
                                                em.emit_mov_imm64(xS, host_va);
                                                em.emit(sl.zero_off_insn_base | (xS << 5));
                                                em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                const uint32_t br_done = em.cur_word();
                                                em.emit(enc::b(0));
                                                const uint32_t slow_word = em.cur_word();
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                                                em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                                                record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                                                em.emit(insn);
                                                const uint32_t done_word = em.cur_word();
                                                em.patch_word(br_slow, enc::cbz(true, true, xS,
                                                    static_cast<int32_t>(slow_word - br_slow) * 4));
                                                em.patch_word(br_done, enc::b(
                                                    static_cast<int32_t>(done_word - br_done) * 4));
                                                kusd_emitted = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (!kusd_emitted) {
                            /* WOW64 Same-Base Run Fusion: share 1 spill + 1 redirect across 2..16
                             * BaseOnly `[Rn, #imm]` memory ops (and up to 4 intervening pure ALU/SIMD
                             * ops that don't modify Rn) — cuts spill/redirect traffic 2x-4x on
                             * xtajit/wow64/ntdll prologues, epilogues, and x86 stack/array loops! */
                            bool fused_emitted = false;
                            if (has_wow32 && !is_wow32_high64_passthrough(insn, high64_mask)) {
                                uint32_t base_rn = 0u;
                                bool writes_rn0  = false;
                                if (is_wow32_fusible_mem(insn, d, base_rn, writes_rn0) &&
                                    !writes_rn0 && (em.count + 32u) < body_limit) {
                                    constexpr uint32_t kMaxRunLen  = 16u;
                                    constexpr uint32_t kMaxAluGap  = 4u;
                                    struct RunOp {
                                        uint32_t insn;
                                        uint32_t write_mask;
                                        bool     is_mem;
                                    };
                                    RunOp ops[kMaxRunLen];
                                    ops[0] = RunOp{insn, d.write_gpr_mask, true};
                                    uint32_t union_mask = d.used_gpr_mask & 0x7FFFFFFFu;
                                    uint32_t run_len    = 1u;
                                    uint32_t last_mem   = 0u;
                                    uint32_t mem_cnt    = 1u;
                                    uint32_t alu_gap    = 0u;

                                    for (uint32_t k = 1u; k < kMaxRunLen; ++k) {
                                        const uint32_t s = cur_slot + k;
                                        if (s >= region_words || total_insns + k >= max_insns) break;
                                        if (slot_gen[s] == gen || target_gen[s] == gen) break;
                                        const uint64_t pc_s = page_base + (static_cast<uint64_t>(s) << 2);
                                        if (a64jit_codecache_has_block(pc_s)) break;
                                        const uint32_t insn_k = *reinterpret_cast<const uint32_t*>(guest_to_host(pc_s));
                                        const DecodedInsn dk  = decode_insn(insn_k);
                                        uint32_t rn_k = 0u;
                                        bool wr_rn_k  = false;
                                        if (is_wow32_fusible_mem(insn_k, dk, rn_k, wr_rn_k) && rn_k == base_rn) {
                                            const uint32_t next_mask = union_mask | (dk.used_gpr_mask & 0x7FFFFFFFu);
                                            if (__builtin_popcount((next_mask | (1u << 18u)) & 0x7FFFFFFFu) > 28) break;
                                            union_mask = next_mask;
                                            ops[run_len++] = RunOp{insn_k, dk.write_gpr_mask, true};
                                            last_mem = run_len - 1u;
                                            ++mem_cnt;
                                            alu_gap = 0u;
                                            if (wr_rn_k) break;
                                        } else if (alu_gap < kMaxAluGap && is_wow32_fusible_alu(insn_k, dk, base_rn)) {
                                            const uint32_t next_mask = union_mask | (dk.used_gpr_mask & 0x7FFFFFFFu);
                                            if (__builtin_popcount((next_mask | (1u << 18u)) & 0x7FFFFFFFu) > 28) break;
                                            union_mask = next_mask;
                                            ops[run_len++] = RunOp{insn_k, dk.write_gpr_mask, false};
                                            ++alu_gap;
                                        } else {
                                            break;
                                        }
                                    }

                                    const uint32_t emit_len = last_mem + 1u;
                                    if (mem_cnt >= 2u && (em.count + 16u + emit_len) < body_limit) {
                                        /* Recompute exact union_mask over [0..emit_len-1] excluding trimmed trailing ALUs */
                                        uint32_t avoid = (1u << 18u);
                                        if (base_rn < 31u) avoid |= (1u << base_rn);
                                        for (uint32_t j = 0u; j < emit_len; ++j) {
                                            avoid |= (decode_insn(ops[j].insn).used_gpr_mask & 0x7FFFFFFFu);
                                        }
                                        const uint32_t xT    = pick_scratch_reg(avoid);
                                        const uint32_t xAddr = pick_scratch_reg(avoid | (1u << xT));

                                        /* Prologue ONCE for the whole run */
                                        em.cur_guest_off = guest_off;
                                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                                        em.emit(enc::str_uoff_x(xAddr, xT, A64JIT_TS_OFF_SPILL_1));
                                        em.emit((base_rn == 31u) ? enc::mov_from_sp(xAddr) : enc::mov_x(xAddr, base_rn));
                                        record_pcmap(out.pc_map, em.cur_byte(), guest_off,
                                                     static_cast<uint8_t>(xT), static_cast<uint8_t>(xAddr), A64JIT_PCMAP_X18_REWRITE);
                                        emit_wow32_redirect(em, xAddr, xT, wow32_base);

                                        /* Emit all fused ops with exact per-insn PcMap(xT, xAddr)! */
                                        uint32_t last_goff = guest_off;
                                        for (uint32_t j = 0u; j < emit_len; ++j) {
                                            const uint32_t s_j    = cur_slot + j;
                                            const uint64_t pc_j   = page_base + (static_cast<uint64_t>(s_j) << 2);
                                            const uint32_t goff_j = static_cast<uint32_t>(
                                                static_cast<int32_t>(static_cast<int64_t>(pc_j) - static_cast<int64_t>(in.guest_pc)));
                                            last_goff = goff_j;
                                            if (j > 0u) {
                                                slot_gen[s_j]       = gen;
                                                slot_host_word[s_j] = em.count;
                                                slot_kusd_dep[s_j]  = gen; /* Forbid direct branch mid-run! */
                                                if (pc_j + 4u > max_guest_end) max_guest_end = pc_j + 4u;
                                                ++total_insns;
                                            }
                                            record_pcmap(out.pc_map, em.cur_byte(), goff_j,
                                                         static_cast<uint8_t>(xT), static_cast<uint8_t>(xAddr), A64JIT_PCMAP_X18_REWRITE);
                                            em.emit(ops[j].is_mem ? replace_reg(ops[j].insn, 5u, xAddr) : ops[j].insn);
                                            if (has_kusd &&
                                                ((kusd_live_mask | low12_live_mask) != 0u ||
                                                 (ops[j].insn & 0x7F800000u) == 0x52800000u)) {
                                                update_kusd_tracking_masked(ops[j].insn, ops[j].write_mask,
                                                                            kusd_off, low12_imm,
                                                                            kusd_live_mask, low12_live_mask);
                                            }
                                            if (high64_mask != 0u) {
                                                update_high64_mask(ops[j].insn, ops[j].write_mask, high64_mask);
                                            }
                                        }

                                        /* Epilogue ONCE for the whole run (matching 8-byte LDRs!) */
                                        em.cur_guest_off = last_goff;
                                        last_guest_off   = last_goff;
                                        em.emit_load_ts_no_spill(xT, ts_off);
                                        em.emit(enc::ldr_uoff_x(xAddr, xT, A64JIT_TS_OFF_SPILL_1));
                                        record_pcmap(out.pc_map, em.cur_byte(), last_goff,
                                                     static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));

                                        cur_slot += (emit_len - 1u); /* loop tail does ++cur_slot */
                                        fused_emitted = true;
                                    }
                                }
                            }
                            if (fused_emitted) {
                                break;
                            }
                            if (!has_wow32 || is_wow32_high64_passthrough(insn, high64_mask) ||
                                !emit_wow32_mem_insn(em, insn, d, guest_off, out.pc_map, ts_off, wow32_base)) {
                                record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                                em.emit(insn);
                            }
                        }
                        /* Keep post-index LD1 KUSD tracking live across consecutive loads */
                        if (kusd_emitted && (insn & 0xBFFF0000u) == 0x0CDF0000u) {
                            KusdSimdLoadInfo sl_upd{};
                            if (decode_kusd_eligible_simd_load(insn, sl_upd) &&
                                sl_upd.rn < 31u && (kusd_live_mask & (1u << sl_upd.rn)) != 0u) {
                                const int32_t next_off = kusd_off[sl_upd.rn] + static_cast<int32_t>(sl_upd.post_inc);
                                if (next_off >= 0 && next_off < static_cast<int32_t>(A64JIT_KUSD_GUEST_SIZE)) {
                                    kusd_off[sl_upd.rn] = next_off;
                                    if (high64_mask != 0u) {
                                        high64_mask &= ~(1u << sl_upd.rn);
                                    }
                                    break;
                                }
                            }
                        }
                        if (has_kusd &&
                            ((kusd_live_mask | low12_live_mask) != 0u ||
                             (insn & 0x7F800000u) == 0x52800000u)) {
                            update_kusd_tracking_masked(insn, d.write_gpr_mask,
                                                        kusd_off, low12_imm,
                                                        kusd_live_mask, low12_live_mask);
                        }
                        if (high64_mask != 0u) {
                            update_high64_mask(insn, d.write_gpr_mask, high64_mask);
                        }
                    } else {
                        if (!has_wow32 || !emit_wow32_mem_insn(em, insn, d, guest_off, out.pc_map, ts_off, wow32_base)) {
                            emit_virtualized_x18_insn(em, insn, d, guest_off, out.pc_map, ts_off);
                        }
                        if (has_kusd &&
                            ((kusd_live_mask | low12_live_mask) != 0u ||
                             (insn & 0x7F800000u) == 0x52800000u)) {
                            update_kusd_tracking_masked(insn, d.write_gpr_mask,
                                                        kusd_off, low12_imm,
                                                        kusd_live_mask, low12_live_mask);
                        }
                        if (high64_mask != 0u) {
                            update_high64_mask(insn, d.write_gpr_mask, high64_mask);
                        }
                    }
                    break;
                }

                case InsnKind::Adr:
                case InsnKind::Adrp: {
                    const uint32_t rd    = insn & 0x1Fu;
                    const uint32_t immlo = (insn >> 29) & 3u;
                    const uint32_t immhi = (insn >> 5) & 0x7FFFFu;
                    const int64_t  imm21 = sign_extend<21>((immhi << 2) | immlo);
                    const uint64_t target = (d.kind == InsnKind::Adrp)
                        ? ((cur_pc & ~0xFFFULL) + static_cast<uint64_t>(imm21 << 12))
                        : (cur_pc + static_cast<uint64_t>(imm21));

                    if (rd == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::nop());
                    } else if (rd == 18u) {
                        emit_write_const_to_x18(em, target, guest_off, out.pc_map, ts_off, A64JIT_PCMAP_PCREL_REWRITE);
                    } else {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_mov_imm64(rd, target);
                        if (has_wow32) {
                            if (target >= 0x100100000ULL && target < 0x0000FFFFFFFF0000ULL) {
                                high64_mask |= (1u << rd);
                            } else {
                                high64_mask &= ~(1u << rd);
                            }
                        }
                    }
                    break;
                }

                case InsnKind::LdrLiteral: {
                    const bool is_simd   = ((insn >> 26) & 1u) != 0;
                    const uint32_t opc   = (insn >> 30) & 3u;
                    const uint32_t rt    = insn & 0x1Fu;
                    const int64_t  imm19 = sign_extend<19>((insn >> 5) & 0x7FFFFu) << 2;
                    const uint64_t target = cur_pc + static_cast<uint64_t>(imm19);
                    const uint64_t load_target = guest_to_host(target);

                    if (!is_simd && opc == 3u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::nop());
                        break;
                    }

                    if (!is_simd) {
                        auto emit_gpr_load = [&](uint32_t dst, uint32_t base) {
                            if (opc == 0u)      em.emit(enc::ldr_uoff_w(dst, base, 0u));
                            else if (opc == 1u) em.emit(enc::ldr_uoff_x(dst, base, 0u));
                            else                em.emit(enc::ldrsw_uoff(dst, base, 0u));
                        };

                        if (rt != 18u && rt != 31u) {
                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                            em.emit_mov_imm64(rt, load_target);
                            emit_gpr_load(rt, rt);
                        } else {
                            const uint32_t xT = 16u;
                            const uint32_t xS = 17u;
                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                            em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                            em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                            em.emit_mov_imm64(xS, load_target);
                            emit_gpr_load(rt == 18u ? xS : 31u, xS);
                            if (rt == 18u) {
                                em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
                            }
                            em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                            record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                            em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                        }
                    } else {
                        const uint32_t xT = 16u;
                        const uint32_t xS = 17u;
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_mov_imm64(xS, load_target);
                        if (opc == 0u)      em.emit(enc::ldr_uoff_s(rt, xS, 0u));
                        else if (opc == 1u) em.emit(enc::ldr_uoff_d(rt, xS, 0u));
                        else                em.emit(enc::ldr_uoff_q(rt, xS, 0u));
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                    }
                    break;
                }

                case InsnKind::BranchImm: {
                    const bool is_bl = ((insn >> 31) & 1u) != 0;
                    const int64_t imm26 = sign_extend<26>(insn & 0x03FFFFFFu) << 2;
                    const uint64_t target = cur_pc + static_cast<uint64_t>(imm26);

                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu,
                                 is_bl ? A64JIT_PCMAP_BRANCH_STUB : A64JIT_PCMAP_NONE);
                    if (is_bl) {
                        const uint64_t ret_pc   = cur_pc + 4u;
                        const uint32_t ret_slot = cur_slot + 1u;
                        const bool ret_in_page  = (ret_slot < region_words);
                        const bool ret_plausible = !ret_in_page ||
                            is_plausible_continuation(*reinterpret_cast<const uint32_t*>(guest_to_host(ret_pc)));
                        const uint32_t target_slot =
                            (target >= page_base && target < stop_va && (target & 3u) == 0u)
                                ? static_cast<uint32_t>((target - page_base) >> 2)
                                : 0xFFFFFFFFu;
                        /* Zero-spill HW-RAS BL: ONLY push M4 HW RAS (`bl L_call_tramp`) when
                         * `ret_pc` IS registered at `&L_ret_prelude` (Case A or unregistered Case B)!
                         * Never push a mismatched `&L_ret_prelude` on Case C (would desync HW RAS!). */
                        const bool can_case_a = ret_in_page && ret_plausible &&
                            slot_gen[ret_slot] != gen &&
                            bl_cont_count < kMaxBlCont &&
                            total_insns < max_insns &&
                            (em.count + 4u) < body_limit &&
                            !a64jit_codecache_has_block(ret_pc);
                        const bool can_case_b = !can_case_a && ret_in_page && ret_plausible &&
                            slot_gen[ret_slot] == gen &&
                            slot_kusd_dep[ret_slot] != gen &&
                            sub_reg_gen[ret_slot] != gen &&
                            !a64jit_codecache_has_block(ret_pc);
                        if (!can_case_a && !can_case_b) {
                            /* Case C / noreturn: compact 4-insn direct BL without polluting M4 HW RAS */
                            em.emit_mov_imm64(30u, ret_pc);
                            if (target_slot != 0xFFFFFFFFu &&
                                slot_gen[target_slot] == gen &&
                                slot_kusd_dep[target_slot] != gen) {
                                const int32_t d = static_cast<int32_t>(slot_host_word[target_slot] - em.cur_word()) * 4;
                                em.emit(enc::b(d));
                            } else {
                                emit_chain_slot(em, sc.pending_stubs, target, guest_off);
                                ++exit_count;
                            }
                            update_budget();
                            sub_ended = true;
                            break;
                        }
                        const uint32_t ret_guest_off = static_cast<uint32_t>(
                            static_cast<int32_t>(static_cast<int64_t>(ret_pc) - static_cast<int64_t>(in.guest_pc)));
                        const uint32_t bl_word = em.cur_word();
                        em.emit(enc::bl(0)); /* Patched in Tail Step 1.7 to 4-insn `L_call_tramp` */
                        const uint32_t ret_prelude_byte = em.cur_byte();
                        record_pcmap(out.pc_map, ret_prelude_byte, ret_guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                        em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
                        em.emit(enc::ldr_uoff_x(16u, 16u, A64JIT_TS_OFF_SPILL_X16));
                        sc.ras_calls.push_back(PendingRasCall{
                            bl_word, ret_pc, target, target_slot, guest_off, 0xFFu, false
                        });
                        out.sub_entries.push_back(SubEntry{ret_guest_off, ret_prelude_byte});
                        sub_reg_gen[ret_slot] = gen;
                        update_budget();
                        if (can_case_a) {
                            kusd_live_mask  = 0u;
                            low12_live_mask = 0u;
                            high64_mask     = 0u;
                            is_sub_head     = true;
                            ++bl_cont_count;
                        } else {
                            const int32_t d_ret = static_cast<int32_t>(slot_host_word[ret_slot] - em.cur_word()) * 4;
                            em.emit(enc::b(d_ret));
                            sub_ended = true;
                        }
                        break;
                    }
                    /* Unconditional B: follow intra-page targets directly (forward & backward)! */
                    if (target >= page_base && target < stop_va && (target & 3u) == 0u) {
                        const uint32_t t_slot = static_cast<uint32_t>((target - page_base) >> 2);
                        mark_target(t_slot);
                        if (slot_gen[t_slot] == gen && slot_kusd_dep[t_slot] != gen) {
                            const int32_t delta =
                                static_cast<int32_t>(slot_host_word[t_slot] - em.cur_word()) * 4;
                            em.emit(enc::b(delta));
                            sub_ended = true;
                            break;
                        }
                        if (slot_gen[t_slot] != gen && has_budget() &&
                            !a64jit_codecache_has_block(target)) {
                            kusd_live_mask  = 0u;
                            low12_live_mask = 0u;
                            high64_mask     = 0u;
                            cur_slot        = t_slot;
                            is_sub_head     = true;
                            update_budget();
                            continue;
                        }
                    }
                    emit_chain_slot(em, sc.pending_stubs, target, guest_off);
                    ++exit_count;
                    update_budget();
                    sub_ended = true;
                    break;
                }

                case InsnKind::BranchCond: {
                    const uint32_t cond = insn & 0xFu;
                    const int64_t imm19 = sign_extend<19>((insn >> 5) & 0x7FFFFu) << 2;
                    const uint64_t taken = cur_pc + static_cast<uint64_t>(imm19);

                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_NONE);
                    if (cond == 0xEu || cond == 0xFu) {
                        /* B.AL / B.NV are always-taken */
                        if (taken >= page_base && taken < stop_va && (taken & 3u) == 0u) {
                            const uint32_t t_slot = static_cast<uint32_t>((taken - page_base) >> 2);
                            mark_target(t_slot);
                            if (slot_gen[t_slot] == gen && slot_kusd_dep[t_slot] != gen) {
                                const int32_t delta =
                                    static_cast<int32_t>(slot_host_word[t_slot] - em.cur_word()) * 4;
                                em.emit(enc::b(delta));
                                sub_ended = true;
                                break;
                            }
                            if (slot_gen[t_slot] != gen && has_budget() &&
                                !a64jit_codecache_has_block(taken)) {
                                kusd_live_mask  = 0u;
                                low12_live_mask = 0u;
                                high64_mask     = 0u;
                                cur_slot        = t_slot;
                                is_sub_head     = true;
                                update_budget();
                                continue;
                            }
                        }
                        emit_chain_slot(em, sc.pending_stubs, taken, guest_off);
                        ++exit_count;
                        update_budget();
                        sub_ended = true;
                        break;
                    }
                    /* Conditional B.<cond>: 1-insn native branch (forward & backward intra-page!),
                     * fallthrough continues straight-line inside superblock! */
                    if (taken != cur_pc + 4u) {
                        const bool in_region = (taken >= page_base && taken < stop_va && (taken & 3u) == 0u);
                        const uint32_t t_slot = in_region
                            ? static_cast<uint32_t>((taken - page_base) >> 2)
                            : 0xFFFFFFFFu;
                        if (in_region) {
                            mark_target(t_slot);
                            maybe_enqueue_short_branch(cur_slot, t_slot);
                        }
                        const uint32_t br_word = em.cur_word();
                        em.emit(enc::b_cond(cond, 0));
                        sc.fixups.push_back(LocalBranchFixup{br_word, t_slot, taken, guest_off, insn, 1u});
                        ++exit_count;
                        update_budget();
                    }
                    break;
                }

                case InsnKind::BranchCbz:
                case InsnKind::BranchTbz: {
                    const uint32_t rt = insn & 0x1Fu;
                    const bool is_cbz = (d.kind == InsnKind::BranchCbz);
                    const bool is_nz  = ((insn >> 24) & 1u) != 0;
                    const bool is64   = ((insn >> 31) & 1u) != 0;
                    const uint32_t bit = (((insn >> 31) & 1u) << 5) | ((insn >> 19) & 0x1Fu);
                    const int64_t disp = is_cbz
                        ? (sign_extend<19>((insn >> 5) & 0x7FFFFu) << 2)
                        : (sign_extend<14>((insn >> 5) & 0x3FFFu) << 2);
                    const uint64_t taken = cur_pc + static_cast<uint64_t>(disp);
                    const uint64_t fall  = cur_pc + 4u;

                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu,
                                 (rt != 18u) ? A64JIT_PCMAP_NONE : A64JIT_PCMAP_BRANCH_STUB);
                    if (rt != 18u) {
                        if (taken != fall) {
                            const bool in_region = (taken >= page_base && taken < stop_va && (taken & 3u) == 0u);
                            const uint32_t t_slot = in_region
                                ? static_cast<uint32_t>((taken - page_base) >> 2)
                                : 0xFFFFFFFFu;
                            if (in_region) {
                                mark_target(t_slot);
                                maybe_enqueue_short_branch(cur_slot, t_slot);
                            }
                            const uint32_t br_word = em.cur_word();
                            if (is_cbz) em.emit(enc::cbz(is64, is_nz, rt, 0));
                            else        em.emit(enc::tbz(is_nz, bit, rt, 0));
                            sc.fixups.push_back(LocalBranchFixup{
                                br_word, t_slot, taken, guest_off, insn,
                                static_cast<uint8_t>(is_cbz ? 2u : 3u)
                            });
                            ++exit_count;
                            update_budget();
                        }
                    } else {
                        /* Testing virtual x18: load into xS, branch to restore-then-chain */
                        const uint32_t xT = 16u;
                        const uint32_t xS = 17u;
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
                        if (is_cbz) em.emit(enc::cbz(is64, is_nz, xS, 16));
                        else        em.emit(enc::tbz(is_nz, bit, xS, 16));
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                        emit_chain_slot(em, sc.pending_stubs, fall, guest_off);
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                        emit_chain_slot(em, sc.pending_stubs, taken, guest_off);
                        exit_count += 2u;
                        update_budget();
                        sub_ended = true;
                    }
                    break;
                }

                case InsnKind::BranchReg: {
                    const uint32_t rn  = (insn >> 5) & 0x1Fu;
                    const bool is_blr  = (insn & 0xFFFFFC1Fu) == 0xD63F0000u;
                    const bool is_ret  = (insn & 0xFFFFFC1Fu) == 0xD65F0000u;

                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                    if (is_ret && rn == 30u) {
                        /* RET (x30): inline 16-bit IBTC + `ret x17` (pops Apple Silicon HW RAS!) */
                        emit_ret_hw_ras(em, ts_off, guest_off, sc.ibtc_misses);
                        update_budget();
                        sub_ended = true;
                        break;
                    }
                    if (is_blr) {
                        /* BLR Xn (ALL regs incl. Dart AOT's `blr x30`!):
                         * ONLY push M4 HW RAS when ret_pc IS registered at &L_ret_prelude! */
                        const uint64_t ret_pc   = cur_pc + 4u;
                        const uint32_t ret_slot = cur_slot + 1u;
                        const bool ret_in_page  = (ret_slot < region_words);
                        const bool ret_plausible = !ret_in_page ||
                            is_plausible_continuation(*reinterpret_cast<const uint32_t*>(guest_to_host(ret_pc)));
                        const bool can_case_a = ret_in_page && ret_plausible &&
                            slot_gen[ret_slot] != gen &&
                            bl_cont_count < kMaxBlCont &&
                            total_insns < max_insns &&
                            (em.count + 10u) < body_limit &&
                            !a64jit_codecache_has_block(ret_pc);
                        const bool can_case_b = !can_case_a && ret_in_page && ret_plausible &&
                            slot_gen[ret_slot] == gen &&
                            slot_kusd_dep[ret_slot] != gen &&
                            sub_reg_gen[ret_slot] != gen &&
                            !a64jit_codecache_has_block(ret_pc);
                        if (can_case_a || can_case_b) {
                            const uint32_t ret_guest_off = static_cast<uint32_t>(
                                static_cast<int32_t>(static_cast<int64_t>(ret_pc) - static_cast<int64_t>(in.guest_pc)));
                            if (rn == 30u) {
                                /* Separate 8-byte STRs match 8-byte LDR restores (no M4 STLF stall!);
                                 * keep guest x30 target in x17 BEFORE `bl` overwrites x30! */
                                em.emit_spill_and_load_ts(16u, ts_off, A64JIT_TS_OFF_SPILL_X16);
                                em.emit(enc::str_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
                                em.emit(enc::str_uoff_x(0u,  16u, A64JIT_TS_OFF_SPILL_X0));
                                em.emit(enc::mov_x(17u, 30u));
                            }
                            const uint32_t bl_word = em.cur_word();
                            em.emit(enc::bl(0));
                            const uint32_t ret_prelude_byte = em.cur_byte();
                            record_pcmap(out.pc_map, ret_prelude_byte, ret_guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                            em.emit(enc::ldr_uoff_x(17u, 16u, A64JIT_TS_OFF_SPILL_X17));
                            em.emit(enc::ldr_uoff_x(16u, 16u, A64JIT_TS_OFF_SPILL_X16));
                            sc.ras_calls.push_back(PendingRasCall{
                                bl_word, ret_pc, 0ULL, 0xFFFFFFFFu, guest_off, static_cast<uint8_t>(rn), true
                            });
                            out.sub_entries.push_back(SubEntry{ret_guest_off, ret_prelude_byte});
                            sub_reg_gen[ret_slot] = gen;
                            update_budget();
                            if (can_case_a) {
                                kusd_live_mask  = 0u;
                                low12_live_mask = 0u;
                                high64_mask     = 0u;
                                is_sub_head     = true;
                                ++bl_cont_count;
                            } else {
                                const int32_t d_ret = static_cast<int32_t>(slot_host_word[ret_slot] - em.cur_word()) * 4;
                                em.emit(enc::b(d_ret));
                                sub_ended = true;
                            }
                            break;
                        }
                        emit_ibtc_dispatch(em, rn, true, ret_pc, ts_off, guest_off, sc.ibtc_misses);
                        update_budget();
                        sub_ended = true;
                        break;
                    }
                    emit_ibtc_dispatch(em, rn, false, cur_pc + 4u, ts_off, guest_off, sc.ibtc_misses);
                    update_budget();
                    sub_ended = true;
                    break;
                }

                case InsnKind::BranchPac: {
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                    emit_pac_branch(em, insn, cur_pc + 4u, ts_off, guest_off, sc.ibtc_misses);
                    update_budget();
                    sub_ended = true;
                    break;
                }

                case InsnKind::Svc: {
                    const uint16_t imm16 = static_cast<uint16_t>((insn >> 5) & 0xFFFFu);
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                    /* NEVER emit native svc! Hand off to _a64jit_svc_stub with next_guest_pc = cur_pc + 4 */
                    emit_trap_stub(em, imm16, cur_pc + 4u, A64JIT_TS_OFF_FN_SVC_STUB, ts_off);
                    maybe_enqueue_continuation(cur_slot + 1u);
                    sub_ended = true;
                    break;
                }

                case InsnKind::Brk: {
                    const uint16_t imm16 = static_cast<uint16_t>((insn >> 5) & 0xFFFFu);
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
                    /* Hand off to _a64jit_brk_stub with exact guest_pc = cur_pc */
                    emit_trap_stub(em, imm16, cur_pc, A64JIT_TS_OFF_FN_BRK_STUB, ts_off);
                    sub_ended = true;
                    break;
                }

                case InsnKind::MrsCtrEl0: {
                    const uint32_t rt = insn & 0x1Fu;
                    if (rt == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::nop());
                    } else if (rt == 18u) {
                        emit_write_const_to_x18(em, ctr_val, guest_off, out.pc_map, ts_off, A64JIT_PCMAP_X18_REWRITE);
                    } else {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_mov_imm64(rt, ctr_val);
                    }
                    break;
                }

                case InsnKind::MrsCntvctEl0: {
                    /* Normalize CNTVCT_EL0 / CNTVCTSS_EL0 / CNTPCT_EL0 to canonical 1 GHz across BOTH
                     * exec()'d (1 GHz on M4) and fork()'d (24 MHz on M4 XNU / M1-M3) processes!
                     * Checks CNTFRQ_EL0 bit 29 at runtime (1 GHz = 0x3B9ACA00 has bit 29 = 1;
                     * 24 MHz = 0x016E3600 has bit 29 = 0), so code is 100% .jitcache-portable,
                     * zero-syscall, and preserves ALL guest regs & NZCV! */
                    const uint32_t rt = insn & 0x1Fu;
                    if (rt == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::nop());
                    } else if (rt == 18u) {
                        const uint32_t xT = 16u;
                        const uint32_t xS = 17u;
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::mrs_cntvct_el0(xS));
                        em.emit(enc::mrs_cntfrq_el0(xT));
                        em.emit(enc::tbz(true, 29u, xT, 20));       /* tbnz wT, #29, +20 (already 1 GHz) */
                        em.emit(enc::movz_x(xT, 125u, 0u));
                        em.emit(enc::mul_x(xS, xS, xT));
                        em.emit(enc::movz_x(xT, 3u, 0u));
                        em.emit(enc::udiv_x(xS, xS, xT));
                        em.emit_load_ts_no_spill(xT, ts_off);
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                    } else {
                        const uint32_t xT = (rt == 16u) ? 17u : 16u;
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::mrs_cntvct_el0(rt));
                        em.emit(enc::mrs_cntfrq_el0(xT));
                        em.emit(enc::tbz(true, 29u, xT, 20));       /* tbnz wT, #29, +20 (already 1 GHz) */
                        em.emit(enc::movz_x(xT, 125u, 0u));
                        em.emit(enc::mul_x(rt, rt, xT));
                        em.emit(enc::movz_x(xT, 3u, 0u));
                        em.emit(enc::udiv_x(rt, rt, xT));
                        em.emit_load_ts_no_spill(xT, ts_off);
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                    }
                    break;
                }

                case InsnKind::MrsCntfrqEl0: {
                    /* Canonical 1,000,000,000 Hz (matches normalized MrsCntvctEl0 & QpcFrequency!) */
                    constexpr uint64_t kCanonicalCntfrqHz = 1000000000ULL;
                    const uint32_t rt = insn & 0x1Fu;
                    if (rt == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::nop());
                    } else if (rt == 18u) {
                        emit_write_const_to_x18(em, kCanonicalCntfrqHz, guest_off, out.pc_map, ts_off, A64JIT_PCMAP_X18_REWRITE);
                    } else {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_mov_imm64(rt, kCanonicalCntfrqHz);
                    }
                    break;
                }

                case InsnKind::MrsPmccntrEl0: {
                    /* Scale CNTVCT_EL0 to ~4.00 GHz at runtime (100% .jitcache-safe across M4 fork/exec!):
                     *   - CNTFRQ_EL0 bit 29 == 1 (1 GHz):   CNTVCT * 4   = 4000 MHz
                     *   - CNTFRQ_EL0 bit 29 == 0 (24 MHz):  CNTVCT * 165 = 3960 MHz */
                    const uint32_t rt = insn & 0x1Fu;
                    if (rt == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::nop());
                    } else if (rt == 18u) {
                        const uint32_t xT = 16u;
                        const uint32_t xS = 17u;
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), static_cast<uint8_t>(xS), A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::mrs_cntvct_el0(xS));
                        em.emit(enc::mrs_cntfrq_el0(xT));
                        em.emit(enc::tbz(true, 29u, xT, 16));       /* tbnz wT, #29, +16 (L_1g) */
                        em.emit(enc::add_lsl_x(xS, xS, xS, 2u));    /* * 5 */
                        em.emit(enc::add_lsl_x(xS, xS, xS, 5u));    /* * 33 -> * 165 */
                        em.emit(enc::b(8));                         /* b L_done */
                        em.emit(enc::lsl_imm_x(xS, xS, 2u));        /* L_1g: * 4 */
                        em.emit_load_ts_no_spill(xT, ts_off);       /* L_done */
                        em.emit(enc::str_uoff_x(xS, xT, A64JIT_TS_OFF_TEB));
                        em.emit(enc::ldr_uoff_x(xS, xT, A64JIT_TS_OFF_SPILL_1));
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_X18_REWRITE);
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                    } else {
                        const uint32_t xT = (rt == 16u) ? 17u : 16u;
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit_spill_and_load_ts(xT, ts_off, A64JIT_TS_OFF_SPILL_0);
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off, static_cast<uint8_t>(xT), 0xFFu, A64JIT_PCMAP_PCREL_REWRITE);
                        em.emit(enc::mrs_cntvct_el0(rt));
                        em.emit(enc::mrs_cntfrq_el0(xT));
                        em.emit(enc::tbz(true, 29u, xT, 16));       /* tbnz wT, #29, +16 (L_1g) */
                        em.emit(enc::add_lsl_x(rt, rt, rt, 2u));
                        em.emit(enc::add_lsl_x(rt, rt, rt, 5u));
                        em.emit(enc::b(8));                         /* b L_done */
                        em.emit(enc::lsl_imm_x(rt, rt, 2u));        /* L_1g */
                        em.emit_load_ts_no_spill(xT, ts_off);       /* L_done */
                        em.emit(enc::ldr_uoff_x(xT, xT, A64JIT_TS_OFF_SPILL_0));
                    }
                    break;
                }

                case InsnKind::MrsCurrentEl:
                case InsnKind::MrsPmuZero: {
                    const uint32_t rt = insn & 0x1Fu;
                    if (rt == 31u) {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::nop());
                    } else if (rt == 18u) {
                        emit_write_const_to_x18(em, 0u, guest_off, out.pc_map, ts_off, A64JIT_PCMAP_X18_REWRITE);
                    } else {
                        record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                        em.emit(enc::movz_x(rt, 0u, 0u));
                    }
                    break;
                }

                case InsnKind::MsrPmuNop: {
                    record_pcmap(out.pc_map, em.cur_byte(), guest_off);
                    em.emit(enc::nop());
                    break;
                }

                case InsnKind::LoadExclusive: {
                    emit_load_exclusive(em, insn, d, guest_off, out.pc_map, ts_off, wow32_base);
                    break;
                }

                case InsnKind::StoreExclusive: {
                    emit_store_exclusive(em, insn, d, guest_off, out.pc_map, ts_off, wow32_base);
                    break;
                }

                case InsnKind::Clrex: {
                    emit_clrex(em, guest_off, out.pc_map, ts_off);
                    break;
                }
            }

            /* Clear KUSD/low12/high64 masks for any non-Normal instruction that wrote a GPR */
            if (d.kind != InsnKind::Normal && (kusd_live_mask | low12_live_mask | high64_mask) != 0u) {
                const uint32_t clear = d.write_gpr_mask & 0x7FFFFFFFu;
                kusd_live_mask  &= ~clear;
                low12_live_mask &= ~clear;
                if (d.kind != InsnKind::Adr && d.kind != InsnKind::Adrp) {
                    high64_mask &= ~clear;
                }
            }
            if (sc.ts_reloads.size() != ts_reloads_before) {
                update_budget();
            }
            ++cur_slot;
        }

        /* Sub-block fell through (budget, 4K page boundary, or hit an already-translated slot) */
        if (!sub_ended) {
            const uint64_t fall_pc = page_base + (static_cast<uint64_t>(cur_slot) << 2);
            record_pcmap(out.pc_map, em.cur_byte(), last_guest_off, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
            if (cur_slot < region_words &&
                slot_gen[cur_slot] == gen &&
                slot_kusd_dep[cur_slot] != gen) {
                const int32_t delta =
                    static_cast<int32_t>(slot_host_word[cur_slot] - em.cur_word()) * 4;
                em.emit(enc::b(delta));
            } else {
                emit_chain_slot(em, sc.pending_stubs, fall_pc, last_guest_off);
                ++exit_count;
                update_budget();
            }
        }
    }

    if (total_insns == 0u) {
        return false;
    }

    /* Single PcMap sentinel covers ALL tail stubs (tail_chains, ras_calls, ibtc_misses,
     * ts_reloads, chain_stubs) — none access guest memory, and SIGUSR1 cleanly sees
     * A64JIT_PCMAP_BRANCH_STUB for the entire tail with O(1) metadata cost! */
    const uint32_t tail_sentinel_byte = em.cur_byte();
    bool tail_sentinel_emitted = false;
    auto ensure_tail_sentinel = [&]() {
        if (!tail_sentinel_emitted) {
            record_pcmap(out.pc_map, tail_sentinel_byte, 0u, 0xFFu, 0xFFu, A64JIT_PCMAP_BRANCH_STUB);
            tail_sentinel_emitted = true;
        }
    };

    /* =====================================================================
     * Tail Step 1: Resolve all conditional/local branch fixups!
     * Intra-superblock targets patch to 1-insn native branches; external or
     * out-of-budget targets share a deduplicated 1-word compact tail chain slot
     * emitted RIGHT HERE (well within TBZ/TBNZ ±32 KiB range!).
     * ===================================================================== */
    auto find_or_emit_tail_chain = [&](uint64_t target_pc, uint32_t g_off) -> uint32_t {
        for (const auto& tc : sc.tail_chains) {
            if (tc.target_guest_pc == target_pc) {
                return tc.chain_word;
            }
        }
        ensure_tail_sentinel();
        const uint32_t cw = emit_chain_slot(em, sc.pending_stubs, target_pc, g_off);
        sc.tail_chains.push_back(TailChainEntry{target_pc, cw});
        return cw;
    };

    for (const auto& fix : sc.fixups) {
        bool resolved_local = false;
        if (fix.target_slot != 0xFFFFFFFFu &&
            sc.slot_gen[fix.target_slot] == gen &&
            sc.slot_kusd_dep[fix.target_slot] != gen) {
            const int32_t delta =
                static_cast<int32_t>(sc.slot_host_word[fix.target_slot] - fix.word_idx) * 4;
            if (branch_delta_fits(fix.kind, delta)) {
                em.patch_word(fix.word_idx, patch_branch_insn(fix.kind, fix.raw_insn, delta));
                resolved_local = true;
            }
        }
        if (!resolved_local) {
            const uint32_t cw = find_or_emit_tail_chain(fix.target_guest_pc, fix.guest_off);
            const int32_t delta = static_cast<int32_t>(cw - fix.word_idx) * 4;
            if (!branch_delta_fits(fix.kind, delta)) {
                return false;
            }
            em.patch_word(fix.word_idx, patch_branch_insn(fix.kind, fix.raw_insn, delta));
        }
    }

    if (!sc.ras_calls.empty() || !sc.ibtc_misses.empty() ||
        !sc.ts_reloads.empty() || !sc.pending_stubs.empty()) {
        ensure_tail_sentinel();
    }

    /* Tail Step 1.7: Hardware-RAS-paired BL / BLR call trampolines */
    emit_pending_ras_calls(em, sc.ras_calls, slot_gen, slot_host_word, slot_kusd_dep, gen,
                           sc.pending_stubs, sc.ibtc_misses, out.pc_map, ts_off);

    /* Tail Step 2: Deferred cold IBTC miss stubs (4-5 insns each, ±1 MiB CBZ range) */
    emit_pending_ibtc_misses(em, sc.ibtc_misses, out.pc_map);

    /* Tail Step 2.5: Deferred cold ThreadState* reload stubs for fast hw-x18 spill/load */
    emit_pending_ts_reloads(em, sc.ts_reloads, out.pc_map, ts_off);

    /* Tail Step 3: Deferred compact chain-resolution stubs (shared L_chain_common + 24 B/exit!) */
    emit_pending_chain_stubs(em, sc.pending_stubs, out.chain_sites, out.pc_map, ts_off);

    if (em.overflow) {
        return false;
    }

    out.min_guest_pc     = min_guest_pc;
    out.max_guest_pc_end = max_guest_end;
    out.guest_size       = static_cast<uint32_t>(max_guest_end - in.guest_pc);
    out.host_size        = em.cur_byte();
    out.ok               = true;
    return true;
}
