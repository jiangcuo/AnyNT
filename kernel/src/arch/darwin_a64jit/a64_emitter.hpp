#ifndef A64_EMITTER_HPP
#define A64_EMITTER_HPP

#include "a64jit_internal.hpp"

#include <cstdint>

namespace a64jit {

/* =========================================================================
 * Bitfield & sign-extension helpers
 * ========================================================================= */
template <unsigned Bits>
inline int64_t sign_extend(uint32_t val) {
    static_assert(Bits > 0 && Bits <= 32, "invalid bit width");
    const uint64_t shift = 64u - Bits;
    return static_cast<int64_t>(static_cast<uint64_t>(val) << shift) >> shift;
}

inline uint32_t extract_reg(uint32_t insn, uint8_t shift) {
    return (insn >> shift) & 0x1Fu;
}

inline uint32_t replace_reg(uint32_t insn, uint8_t shift, uint32_t new_reg) {
    return (insn & ~(0x1Fu << shift)) | ((new_reg & 0x1Fu) << shift);
}

/* =========================================================================
 * Low-level ARM64 instruction encoders (A64)
 * ========================================================================= */
namespace enc {

inline uint32_t nop() {
    return 0xD503201Fu;
}

/* MRS Xt, TPIDRRO_EL0 */
inline uint32_t mrs_tpidrro_el0(uint32_t rd) {
    return 0xD53BD060u | (rd & 0x1Fu);
}

/* MRS Xt, CNTVCT_EL0 */
inline uint32_t mrs_cntvct_el0(uint32_t rd) {
    return 0xD53BE040u | (rd & 0x1Fu);
}

/* MRS Xt, CNTFRQ_EL0 */
inline uint32_t mrs_cntfrq_el0(uint32_t rd) {
    return 0xD53BE000u | (rd & 0x1Fu);
}

/* MUL Xd, Xn, Xm (MADD Xd, Xn, Xm, XZR — no flags!) */
inline uint32_t mul_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9B007C00u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* UDIV Xd, Xn, Xm (no flags!) */
inline uint32_t udiv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9AC00800u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* AND Xd, Xn, #0xFFFFFFFFFFFFFFF8 (align down to 8 bytes, does NOT touch NZCV) */
inline uint32_t and_imm_align8(uint32_t rd, uint32_t rn) {
    return 0x927DF000u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* LDR Xt, [Xn, #byte_off] (64-bit unsigned offset, byte_off multiple of 8, < 32768) */
inline uint32_t ldr_uoff_x(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xF9400000u | (((byte_off >> 3) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* STR Xt, [Xn, #byte_off] (64-bit unsigned offset, byte_off multiple of 8, < 32768) */
inline uint32_t str_uoff_x(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xF9000000u | (((byte_off >> 3) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LDR Wt, [Xn, #byte_off] (32-bit unsigned offset, byte_off multiple of 4, < 16384) */
inline uint32_t ldr_uoff_w(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xB9400000u | (((byte_off >> 2) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* STR Wt, [Xn, #byte_off] (32-bit unsigned offset, byte_off multiple of 4, < 16384) */
inline uint32_t str_uoff_w(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xB9000000u | (((byte_off >> 2) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LDRSW Xt, [Xn, #byte_off] (32-bit signed load to 64-bit, multiple of 4) */
inline uint32_t ldrsw_uoff(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xB9800000u | (((byte_off >> 2) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* SIMD/FP unsigned-offset loads: S (32b), D (64b), Q (128b) */
inline uint32_t ldr_uoff_s(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0xBD400000u | (((byte_off >> 2) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (vt & 0x1Fu);
}

inline uint32_t ldr_uoff_d(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0xFD400000u | (((byte_off >> 3) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (vt & 0x1Fu);
}

inline uint32_t ldr_uoff_q(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0x3DC00000u | (((byte_off >> 4) & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (vt & 0x1Fu);
}

/* MOVZ / MOVN / MOVK (64-bit) — never touch NZCV */
inline uint32_t movz_x(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0xD2800000u | ((hw & 3u) << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 0x1Fu);
}

inline uint32_t movn_x(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0x92800000u | ((hw & 3u) << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 0x1Fu);
}

inline uint32_t movk_x(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0xF2800000u | ((hw & 3u) << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 0x1Fu);
}

/* MOV Xd, Xm (ORR Xd, XZR, Xm) — never touches NZCV */
inline uint32_t mov_x(uint32_t rd, uint32_t rm) {
    return 0xAA0003E0u | ((rm & 0x1Fu) << 16) | (rd & 0x1Fu);
}

/* MOV Xd, SP (ADD Xd, SP, #0) — never touches NZCV */
inline uint32_t mov_from_sp(uint32_t rd) {
    return 0x910003E0u | (rd & 0x1Fu);
}

/* ADD Wd, Wn, #imm12 (32-bit, no flags!) */
inline uint32_t add_imm_w(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x11000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* SUB Wd, Wn, #imm12 (32-bit, no flags!) */
inline uint32_t sub_imm_w(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x51000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* AND Xd, Xn, #A64JIT_RAS_BYTE_MASK (0x3F0, 6 ones rotated left by 4 -> N=1, immr=60, imms=5, no flags!) */
inline uint32_t and_imm_x_ras_mask(uint32_t rd, uint32_t rn) {
    static_assert(A64JIT_RAS_BYTE_MASK == 0x3F0u, "RAS byte mask must be 0x3F0");
    return 0x927C1400u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ADD Xd, Xn, #imm12 (no flags!) */
inline uint32_t add_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ADD Xd, Xn, Xm (no flags!) */
inline uint32_t add_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x8B000000u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ADD Xd, Xn, Rm, <option> #<shift> (extended reg, shift in 0..4, no flags!) */
inline uint32_t add_ext_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t option, uint32_t shift) {
    return 0x8B200000u | ((rm & 0x1Fu) << 16) | ((option & 7u) << 13)
         | ((shift & 7u) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ORR Xd, Xn, #(1ULL << bit) (single-bit 64-bit logical immediate, bit in 0..63, no flags!) */
inline uint32_t orr_imm_single_bit(uint32_t rd, uint32_t rn, uint32_t bit) {
    const uint32_t immr = (64u - bit) & 63u;
    return 0xB2400000u | (immr << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* AUTDZA / AUTDZB Xd (ARMv8.3 PAC data authenticate with zero modifier) */
inline uint32_t autdza(uint32_t rd) { return 0xDAC13BE0u | (rd & 0x1Fu); }
inline uint32_t autdzb(uint32_t rd) { return 0xDAC13FE0u | (rd & 0x1Fu); }

/* SUB Xd, Xn, #imm12 (no flags!) */
inline uint32_t sub_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0xD1000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* SUB Xd, Xn, Xm (no flags!) */
inline uint32_t sub_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xCB000000u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* AND Xd, Xn, #0xFFF (12-bit page offset mask, no flags!) */
inline uint32_t and_imm_0xfff(uint32_t rd, uint32_t rn) {
    return 0x92402C00u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* EOR Xd, Xn, Xm (no flags!) */
inline uint32_t eor_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xCA000000u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ORR Xd, Xn, Xm (no flags!) */
inline uint32_t orr_x(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xAA000000u | ((rm & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* Unsigned-offset load [Xn, #0] by size code: 0=B, 1=H, 2=W, 3=X */
inline uint32_t ldr_sz0(uint32_t sz_code, uint32_t rt, uint32_t rn) {
    return ((sz_code & 3u) << 30) | 0x39400000u | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LDARB/LDARH/LDAR W/LDAR X [Xn] by size code: 0=B, 1=H, 2=W, 3=X */
inline uint32_t ldar_sz(uint32_t sz_code, uint32_t rt, uint32_t rn) {
    return ((sz_code & 3u) << 30) | 0x08DFFC00u | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LDP Wt/Xt, Wt2/Xt2, [Xn, #0] (no writeback; single-copy atomic on M4 FEAT_LSE2) */
inline uint32_t ldp_0(bool is64, uint32_t rt, uint32_t rt2, uint32_t rn) {
    return (is64 ? 0xA9400000u : 0x29400000u) | ((rt2 & 0x1Fu) << 10) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* STP Xt, Xt2, [Xn, #byte_off] (64-bit signed offset, byte_off multiple of 8, < 512) */
inline uint32_t stp_x_off(uint32_t rt, uint32_t rt2, uint32_t rn, uint32_t byte_off) {
    return 0xA9000000u | (((byte_off >> 3) & 0x7Fu) << 15) | ((rt2 & 0x1Fu) << 10)
         | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LDP Xt, Xt2, [Xn, #byte_off] (64-bit signed offset, byte_off multiple of 8, < 512) */
inline uint32_t ldp_x_off(uint32_t rt, uint32_t rt2, uint32_t rn, uint32_t byte_off) {
    return 0xA9400000u | (((byte_off >> 3) & 0x7Fu) << 15) | ((rt2 & 0x1Fu) << 10)
         | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* LSL Xd, Xn, #shift (UBFM Xd, Xn, #(64-shift), #(63-shift) — no flags!, shift in 1..63) */
inline uint32_t lsl_imm_x(uint32_t rd, uint32_t rn, uint32_t shift) {
    const uint32_t immr = (64u - shift) & 63u;
    const uint32_t imms = (63u - shift) & 63u;
    return 0xD3400000u | (immr << 16) | (imms << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* LSR Xd, Xn, #shift (UBFM Xd, Xn, #shift, #63 — no flags!) */
inline uint32_t lsr_imm_x(uint32_t rd, uint32_t rn, uint32_t shift) {
    return 0xD340FC00u | ((shift & 63u) << 16) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* EOR Xd, Xn, Xm, LSR #shift (no flags!) */
inline uint32_t eor_lsr_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift) {
    return 0xCA400000u | ((rm & 0x1Fu) << 16) | ((shift & 63u) << 10)
         | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* AND Xd, Xn, #A64JIT_IBTC_MASK (contiguous N-bit IBTC mask, no flags!) */
inline uint32_t and_imm_ibtc_mask(uint32_t rd, uint32_t rn) {
    static_assert(A64JIT_IBTC_BITS >= 8 && A64JIT_IBTC_BITS <= 20,
                  "A64JIT_IBTC_BITS must be in [8, 20]");
    static_assert(A64JIT_IBTC_MASK == ((1u << A64JIT_IBTC_BITS) - 1u),
                  "A64JIT_IBTC_MASK mismatch");
    constexpr uint32_t kImms = (A64JIT_IBTC_BITS - 1u) & 0x3Fu;
    return 0x92400000u | (kImms << 10) | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* ADD Xd, Xn, Xm, LSL #shift (no flags!) */
inline uint32_t add_lsl_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift) {
    return 0x8B000000u | ((rm & 0x1Fu) << 16) | ((shift & 63u) << 10)
         | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}

/* DMB ISHLD (load-acquire barrier for LDAXP) */
inline uint32_t dmb_ishld() {
    return 0xD50339BFu;
}

/* ARMv8.1 LSE CAS[L] (sz_code: 0=B, 1=H, 2=W, 3=X) */
inline uint32_t cas_sz(uint32_t sz_code, bool release, uint32_t rs, uint32_t rt, uint32_t rn) {
    return ((sz_code & 3u) << 30) | 0x08A07C00u | (release ? 0x8000u : 0u)
         | ((rs & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* ARMv8.1 LSE CASP[L] (is64: false=32-bit pair, true=64-bit pair; rs & rt must be even!) */
inline uint32_t casp(bool is64, bool release, uint32_t rs, uint32_t rt, uint32_t rn) {
    return (is64 ? 0x48207C00u : 0x08207C00u) | (release ? 0x8000u : 0u)
         | ((rs & 0x1Fu) << 16) | ((rn & 0x1Fu) << 5) | (rt & 0x1Fu);
}

/* ADR Xd, #byte_delta (range +/-1 MiB) */
inline uint32_t adr(uint32_t rd, int32_t byte_delta) {
    const uint32_t u = static_cast<uint32_t>(byte_delta) & 0x1FFFFFu;
    const uint32_t immlo = u & 3u;
    const uint32_t immhi = (u >> 2) & 0x7FFFFu;
    return 0x10000000u | (immlo << 29) | (immhi << 5) | (rd & 0x1Fu);
}

/* B #byte_delta (range +/-128 MiB, 4-byte aligned) */
inline uint32_t b(int32_t byte_delta) {
    const uint32_t imm26 = static_cast<uint32_t>(byte_delta >> 2) & 0x03FFFFFFu;
    return 0x14000000u | imm26;
}

/* BL #byte_delta (range +/-128 MiB, 4-byte aligned; pushes HW RAS!) */
inline uint32_t bl(int32_t byte_delta) {
    const uint32_t imm26 = static_cast<uint32_t>(byte_delta >> 2) & 0x03FFFFFFu;
    return 0x94000000u | imm26;
}

/* B.<cond> #byte_delta (range +/-1 MiB, 4-byte aligned) */
inline uint32_t b_cond(uint32_t cond, int32_t byte_delta) {
    const uint32_t imm19 = static_cast<uint32_t>(byte_delta >> 2) & 0x7FFFFu;
    return 0x54000000u | (imm19 << 5) | (cond & 0xFu);
}

/* CBZ / CBNZ (range +/-1 MiB, 4-byte aligned) */
inline uint32_t cbz(bool is64, bool is_nz, uint32_t rt, int32_t byte_delta) {
    const uint32_t imm19 = static_cast<uint32_t>(byte_delta >> 2) & 0x7FFFFu;
    return (is64 ? 0xB4000000u : 0x34000000u)
         | (is_nz ? 0x01000000u : 0u)
         | (imm19 << 5)
         | (rt & 0x1Fu);
}

/* TBZ / TBNZ (range +/-32 KiB, 4-byte aligned) */
inline uint32_t tbz(bool is_nz, uint32_t bit, uint32_t rt, int32_t byte_delta) {
    const uint32_t imm14 = static_cast<uint32_t>(byte_delta >> 2) & 0x3FFFu;
    return (((bit >> 5) & 1u) << 31)
         | 0x36000000u
         | (is_nz ? 0x01000000u : 0u)
         | ((bit & 0x1Fu) << 19)
         | (imm14 << 5)
         | (rt & 0x1Fu);
}

/* BR Xn */
inline uint32_t br(uint32_t rn) {
    return 0xD61F0000u | ((rn & 0x1Fu) << 5);
}

/* RET Xn (pops Apple Silicon hardware Return Address Stack!) */
inline uint32_t ret(uint32_t rn) {
    return 0xD65F0000u | ((rn & 0x1Fu) << 5);
}

/* ARMv8.3 Pointer Authentication helpers */
inline uint32_t autiasp() { return 0xD50323BFu; }
inline uint32_t autibsp() { return 0xD50323FFu; }
inline uint32_t autia(uint32_t rd, uint32_t rn) {
    return 0xDAC11000u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}
inline uint32_t autib(uint32_t rd, uint32_t rn) {
    return 0xDAC11400u | ((rn & 0x1Fu) << 5) | (rd & 0x1Fu);
}
inline uint32_t autiza(uint32_t rd) { return 0xDAC133E0u | (rd & 0x1Fu); }
inline uint32_t autizb(uint32_t rd) { return 0xDAC137E0u | (rd & 0x1Fu); }

} /* namespace enc */

/* Deferred cold ThreadState* reload stub emitted at superblock tail when hw x18
 * was zeroed by an XNU timer IRQ or sigreturn (zero SIGSEGV on sigreturn!). */
struct PendingTsReload {
    uint32_t cbz_before_word; /* 0xFFFFFFFFu for load-only, else `cbz x18, L_before` */
    uint32_t cbz_after_word;  /* `cbz reg_t, L_after` */
    uint32_t resume_word;     /* Word immediately after `cbz reg_t` */
    uint32_t spill_off;       /* ThreadState spill byte offset */
    uint32_t guest_off;       /* Guest instruction offset for PcMap */
    uint8_t  reg_t;           /* Target GPR (0..30, != 18) */
};

/* =========================================================================
 * Bounded code buffer emitter
 * ========================================================================= */
struct Emitter {
    uint32_t*                     buf;
    uint32_t                      cap_words;
    uint32_t                      count;
    bool                          overflow;
    std::vector<PendingTsReload>* ts_reloads;
    uint32_t                      cur_guest_off;

    Emitter(uint32_t* out_buf,
            uint32_t max_bytes,
            std::vector<PendingTsReload>* reloads = nullptr)
        : buf(out_buf),
          cap_words(((max_bytes >> 2) > 65535u) ? 65535u : (max_bytes >> 2)),
          count(0),
          overflow(false),
          ts_reloads(reloads),
          cur_guest_off(0) {}

    uint32_t cur_word() const { return count; }
    uint32_t cur_byte() const { return count << 2; }
    uint32_t rem_words() const { return (count < cap_words) ? (cap_words - count) : 0u; }

    void emit(uint32_t insn) {
        if (count < cap_words) {
            buf[count++] = insn;
        } else {
            overflow = true;
        }
    }

    void patch_word(uint32_t word_idx, uint32_t insn) {
        if (word_idx < count) {
            buf[word_idx] = insn;
        }
    }

    /* Materialize any 64-bit immediate into Xd (1..4 insns, never touches NZCV) */
    void emit_mov_imm64(uint32_t rd, uint64_t val) {
        if (rd == 31u) return;
        if (val == 0) {
            emit(enc::movz_x(rd, 0, 0));
            return;
        }

        /* Count non-zero and non-0xFFFF 16-bit halfwords to choose MOVZ vs MOVN */
        uint32_t non_zero = 0;
        uint32_t non_ones = 0;
        for (uint32_t hw = 0; hw < 4; ++hw) {
            const uint16_t chunk = static_cast<uint16_t>((val >> (hw * 16u)) & 0xFFFFu);
            if (chunk != 0x0000u) ++non_zero;
            if (chunk != 0xFFFFu) ++non_ones;
        }

        if (non_ones < non_zero) {
            /* Use MOVN for the first non-0xFFFF chunk (or hw=0 if val == ~0ULL) */
            bool first = true;
            for (uint32_t hw = 0; hw < 4; ++hw) {
                const uint16_t chunk = static_cast<uint16_t>((val >> (hw * 16u)) & 0xFFFFu);
                if (chunk != 0xFFFFu || (hw == 3 && first)) {
                    if (first) {
                        emit(enc::movn_x(rd, static_cast<uint16_t>(~chunk), hw));
                        first = false;
                    } else {
                        emit(enc::movk_x(rd, chunk, hw));
                    }
                }
            }
        } else {
            bool first = true;
            for (uint32_t hw = 0; hw < 4; ++hw) {
                const uint16_t chunk = static_cast<uint16_t>((val >> (hw * 16u)) & 0xFFFFu);
                if (chunk != 0x0000u) {
                    if (first) {
                        emit(enc::movz_x(rd, chunk, hw));
                        first = false;
                    } else {
                        emit(enc::movk_x(rd, chunk, hw));
                    }
                }
            }
        }
    }

    /* Spill guest `reg_t` to `ts + spill_off` and load ThreadState* into `reg_t`
     * without touching NZCV or any other guest register.
     *
     * Fast path (when `ts_reloads != nullptr` — invariant: hw x18 is ALWAYS live `ts`
     * or `0` after XNU timer IRQ / sigreturn, enforced by a64_trampoline.S):
     *   str reg_t, [x18, #spill_off]    ; 1 cycle store (Case 1B emulates & pc+=4 if x18==0!)
     *   mov reg_t, x18                  ; 0 cycles (register rename)
     *   cbz reg_t, L_reload_after       ; 0 cycles (1 branch; reloads reg_t & x18 on IRQ!)
     *
     * Fallback (cold chain stubs where `ts_reloads == nullptr`):
     *   Inline 7-instruction self-healing sequence via tpidrro_el0. */
    void emit_spill_and_load_ts(uint32_t reg_t, uint32_t ts_tsd_off, uint32_t spill_off) {
        if (ts_reloads != nullptr) {
            const uint32_t br_before = cur_word();
            emit(enc::cbz(true, false, 18u, 0));
            emit(enc::str_uoff_x(reg_t, 18u, spill_off));
            emit(enc::mov_x(reg_t, 18u));
            const uint32_t br_after = cur_word();
            emit(enc::cbz(true, false, reg_t, 0));
            ts_reloads->push_back(PendingTsReload{
                br_before, br_after, cur_word(), spill_off, cur_guest_off, static_cast<uint8_t>(reg_t)
            });
            return;
        }
        emit(A64JIT_INSN_MRS_X18_TPIDRRO);
        emit(A64JIT_INSN_AND_X18_ALIGN);
        emit(enc::ldr_uoff_x(18, 18, ts_tsd_off));
        emit(enc::str_uoff_x(reg_t, 18, spill_off));
        /* From here on, hw x18 is NEVER read again — 100% IRQ-safe! */
        emit(enc::mrs_tpidrro_el0(reg_t));
        emit(enc::and_imm_align8(reg_t, reg_t));
        emit(enc::ldr_uoff_x(reg_t, reg_t, ts_tsd_off));
    }

    /* Load ThreadState* directly into dead destination `reg_t` (reg_t != 18, 31)
     * without spilling or touching NZCV:
     *   mov reg_t, x18                  ; 0 cycles
     *   cbz reg_t, L_reload_after       ; 0 cycles (0 SIGSEGV on IRQ/sigreturn!) */
    void emit_load_ts_no_spill(uint32_t reg_t, uint32_t ts_tsd_off) {
        if (ts_reloads != nullptr) {
            emit(enc::mov_x(reg_t, 18u));
            const uint32_t br_after = cur_word();
            emit(enc::cbz(true, false, reg_t, 0));
            ts_reloads->push_back(PendingTsReload{
                0xFFFFFFFFu, br_after, cur_word(), 0u, cur_guest_off, static_cast<uint8_t>(reg_t)
            });
            return;
        }
        emit(enc::mrs_tpidrro_el0(reg_t));
        emit(enc::and_imm_align8(reg_t, reg_t));
        emit(enc::ldr_uoff_x(reg_t, reg_t, ts_tsd_off));
    }
};

/* =========================================================================
 * Instruction classification & GPR operand descriptor for A64 translation
 * ========================================================================= */
enum class InsnKind : uint8_t {
    Normal = 0,     /* Regular insn: 1:1 passthrough unless a GPR field == 18 */
    Adr,            /* ADR Xd, label */
    Adrp,           /* ADRP Xd, label */
    LdrLiteral,     /* LDR (literal) GPR or SIMD, or PRFM (literal) */
    BranchImm,      /* B / BL */
    BranchCond,     /* B.cond / BC.cond */
    BranchCbz,      /* CBZ / CBNZ */
    BranchTbz,      /* TBZ / TBNZ */
    BranchReg,      /* BR / BLR / RET */
    BranchPac,      /* RETAA / RETAB / BRAA* / BRAB* / BLRAA* / BLRAB* */
    Svc,            /* SVC #imm16 */
    Brk,            /* BRK #imm16 */
    MrsCtrEl0,      /* MRS Rt, CTR_EL0 */
    MrsCntvctEl0,   /* MRS Rt, CNTVCT_EL0 / CNTVCTSS_EL0 / CNTPCT_EL0 (normalized to 1 GHz across M4 fork/exec!) */
    MrsCntfrqEl0,   /* MRS Rt, CNTFRQ_EL0 (canonical 1,000,000,000 Hz!) */
    MrsPmccntrEl0,  /* MRS Rt, PMCCNTR_EL0 */
    MrsCurrentEl,   /* MRS Rt, CurrentEL */
    MrsPmuZero,     /* Other trapped EL0 PMU reads -> return 0 */
    MsrPmuNop,      /* Trapped EL0 PMU writes -> NOP */
    LoadExclusive,  /* LDXR/LDAXR/LDXRB/LDXRH/LDXP/LDAXP -> SW exclusive monitor */
    StoreExclusive, /* STXR/STLXR/STXRB/STXRH/STXP/STLXP -> LSE CAS/CASP */
    Clrex,          /* CLREX -> clear SW exclusive monitor */
};

struct GprField {
    uint8_t shift;        /* Bit position in insn: 0, 5, 10, 16 */
    uint8_t reg;          /* 0..31 */
    bool    is_read;
    bool    is_write;
    bool    is_pair_even; /* True for CASP Rs/Rt (even pair reg, reg+1) */
};

struct DecodedInsn {
    InsnKind kind          = InsnKind::Normal;
    uint8_t  num_fields    = 0;
    GprField fields[4]     = {};
    bool     uses_x18      = false;
    bool     reads_x18     = false;
    bool     writes_x18    = false;
    bool     has_pair_even = false;
    bool     no_dead_rd    = false; /* Set for STXR/STLXR/CAS/LDADD/SWP where Rd==Rn is unsafe */
    uint32_t used_gpr_mask = 0;     /* Bitmask of GPRs 0..30 touched */
    uint32_t read_gpr_mask = 0;     /* Bitmask of GPRs 0..30 read */
    uint32_t write_gpr_mask= 0;     /* Bitmask of GPRs 0..30 written */
    uint8_t  write_count   = 0;
    uint8_t  single_dest   = 31;    /* Valid when write_count == 1 */

    void add_gpr(uint8_t shift, uint32_t insn, bool r, bool w, bool pair_even = false) {
        const uint8_t reg = static_cast<uint8_t>((insn >> shift) & 0x1Fu);
        if (num_fields < 4) {
            fields[num_fields++] = GprField{shift, reg, r, w, pair_even};
        }
        if (reg < 31u) {
            used_gpr_mask |= (1u << reg);
            if (r) read_gpr_mask |= (1u << reg);
            if (w) {
                write_gpr_mask |= (1u << reg);
                ++write_count;
                single_dest = reg;
            }
            if (pair_even && (reg + 1u) < 31u) {
                has_pair_even = true;
                used_gpr_mask |= (1u << (reg + 1u));
                if (r) read_gpr_mask |= (1u << (reg + 1u));
                if (w) {
                    write_gpr_mask |= (1u << (reg + 1u));
                    ++write_count;
                }
            }
        }
        if (reg == 18u) {
            uses_x18 = true;
            if (r) reads_x18 = true;
            if (w) writes_x18 = true;
        }
    }
};

/* Decode ANY 32-bit A64 instruction into classification + exact GPR fields. */
inline DecodedInsn decode_insn(uint32_t insn) {
    DecodedInsn d{};
    const uint32_t op0 = (insn >> 25) & 0xFu;

    /* =====================================================================
     * GROUP 1: Data Processing — Immediate (op0 = 100x)
     * ===================================================================== */
    if ((op0 & 0xEu) == 0x8u) {
        const uint32_t op1 = (insn >> 23) & 0x7u;
        switch (op1) {
            case 0:
            case 1: {
                /* PC-relative addressing: ADR (op=0) / ADRP (op=1) */
                d.kind = ((insn >> 31) & 1u) ? InsnKind::Adrp : InsnKind::Adr;
                d.add_gpr(0, insn, false, true);
                return d;
            }
            case 2:
            case 3: {
                /* Add/subtract (immediate) & Add/subtract (immediate, with tags) */
                d.add_gpr(5, insn, true, false);  /* Rn */
                d.add_gpr(0, insn, false, true);  /* Rd */
                return d;
            }
            case 4: {
                /* Logical (immediate): AND, ORR, EOR, ANDS */
                d.add_gpr(5, insn, true, false);  /* Rn */
                d.add_gpr(0, insn, false, true);  /* Rd */
                return d;
            }
            case 5: {
                /* Move wide (immediate): MOVN (00), MOVZ (10), MOVK (11)
                 * NOTE: bits [20:5] are imm16, NOT Rn! */
                const uint32_t opc = (insn >> 29) & 3u;
                const bool is_movk = (opc == 3u);
                d.add_gpr(0, insn, is_movk, true); /* Rd (MOVK reads & writes Rd) */
                return d;
            }
            case 6: {
                /* Bitfield: SBFM (00), BFM (01), UBFM (10)
                 * BFM (BFI/BFXIL) reads AND writes Rd! */
                const uint32_t opc = (insn >> 29) & 3u;
                const bool is_bfm = (opc == 1u);
                d.add_gpr(5, insn, true, false);   /* Rn */
                d.add_gpr(0, insn, is_bfm, true);  /* Rd */
                return d;
            }
            case 7: {
                /* Extract: EXTR Rd, Rn, Rm, #lsb */
                d.add_gpr(16, insn, true, false);  /* Rm */
                d.add_gpr(5, insn, true, false);   /* Rn */
                d.add_gpr(0, insn, false, true);   /* Rd */
                return d;
            }
        }
    }

    /* =====================================================================
     * GROUP 2: Branches, Exception Generating, System (op0 = 101x)
     * ===================================================================== */
    if ((op0 & 0xEu) == 0xAu) {
        /* Unconditional branch (immediate): B / BL */
        if ((insn & 0x7C000000u) == 0x14000000u) {
            d.kind = InsnKind::BranchImm;
            return d;
        }
        /* Compare and branch (immediate): CBZ / CBNZ */
        if ((insn & 0x7E000000u) == 0x34000000u) {
            d.kind = InsnKind::BranchCbz;
            d.add_gpr(0, insn, true, false); /* Rt */
            return d;
        }
        /* Test and branch (immediate): TBZ / TBNZ */
        if ((insn & 0x7E000000u) == 0x36000000u) {
            d.kind = InsnKind::BranchTbz;
            d.add_gpr(0, insn, true, false); /* Rt */
            return d;
        }
        /* Conditional branch (immediate): B.cond / BC.cond */
        if ((insn & 0xFF000000u) == 0x54000000u) {
            d.kind = InsnKind::BranchCond;
            return d;
        }
        /* Exception generation: SVC / BRK / HLT / HVC / SMC */
        if ((insn & 0xFF000000u) == 0xD4000000u) {
            if ((insn & 0xFFE0001Fu) == 0xD4000001u) {
                d.kind = InsnKind::Svc;
                return d;
            }
            if ((insn & 0xFFE0001Fu) == 0xD4200000u) {
                d.kind = InsnKind::Brk;
                return d;
            }
            return d;
        }
        /* System instructions (0xD5000000 .. 0xD53FFFFF) */
        if ((insn & 0xFFC00000u) == 0xD5000000u) {
            /* MRS Xt, sysreg */
            if ((insn & 0xFFF00000u) == 0xD5300000u) {
                const uint32_t sys_id = insn & 0xFFFFFFE0u;
                d.add_gpr(0, insn, false, true); /* Rt */
                if (sys_id == 0xD53B0020u) {
                    d.kind = InsnKind::MrsCtrEl0;
                } else if (sys_id == 0xD53BE040u || sys_id == 0xD53BE0C0u || sys_id == 0xD53BE020u) {
                    d.kind = InsnKind::MrsCntvctEl0;
                } else if (sys_id == 0xD53BE000u) {
                    d.kind = InsnKind::MrsCntfrqEl0;
                } else if (sys_id == 0xD53B9D00u) {
                    d.kind = InsnKind::MrsPmccntrEl0;
                } else if (sys_id == 0xD5384240u) {
                    d.kind = InsnKind::MrsCurrentEl;
                } else if ((insn & 0xFFFFFC00u) == 0xD53B9C00u) {
                    /* Other EL0 PMU counter/control reads (CRn=9, CRm=12..15) */
                    d.kind = InsnKind::MrsPmuZero;
                }
                return d;
            }
            /* MSR sysreg, Xt */
            if ((insn & 0xFFF00000u) == 0xD5100000u) {
                if ((insn & 0xFFFFFC00u) == 0xD51B9C00u) {
                    /* EL0 PMU register writes (CRn=9, CRm=12..15) -> NOP */
                    d.kind = InsnKind::MsrPmuNop;
                    return d;
                }
                d.add_gpr(0, insn, true, false); /* Rt */
                return d;
            }
            /* SYS (DC/IC/AT/TLBI with Xt): 0xD5080000..0xD50FFFFF */
            if ((insn & 0xFFF80000u) == 0xD5080000u) {
                d.add_gpr(0, insn, true, false); /* Rt */
                return d;
            }
            /* SYSL (system instruction with result in Xt): 0xD5280000..0xD52FFFFF */
            if ((insn & 0xFFF80000u) == 0xD5280000u) {
                d.add_gpr(0, insn, false, true); /* Rt */
                return d;
            }
            /* CLREX (#imm4): 0xD503305F..0xD5033F5F */
            if ((insn & 0xFFFFF0FFu) == 0xD503305Fu) {
                d.kind = InsnKind::Clrex;
                return d;
            }
            /* HINT / BARRIERS / MSR(imm) -> no GPR operands */
            return d;
        }
        /* Unconditional branch (register): BR, BLR, RET, PAC branches */
        if ((insn & 0xFE000000u) == 0xD6000000u) {
            if ((insn & 0xFFFFFC1Fu) == 0xD61F0000u ||
                (insn & 0xFFFFFC1Fu) == 0xD63F0000u ||
                (insn & 0xFFFFFC1Fu) == 0xD65F0000u) {
                d.kind = InsnKind::BranchReg;
                d.add_gpr(5, insn, true, false); /* Rn */
                return d;
            }
            /* ARMv8.3 PAC branches: RETAA, RETAB, BRAA*, BRAB*, BLRAA*, BLRAB* */
            if (insn == 0xD65F0BFFu || insn == 0xD65F0FFFu ||
                (insn & 0xFE9FF800u) == 0xD61F0800u) {
                d.kind = InsnKind::BranchPac;
                return d;
            }
            return d;
        }
        return d;
    }

    /* =====================================================================
     * GROUP 3: Loads and Stores (op0 = x1x0)
     * ===================================================================== */
    if ((op0 & 0x5u) == 0x4u) {
        /* 3.1 Load register (literal) — PC-relative! */
        if ((insn & 0x3B000000u) == 0x18000000u) {
            d.kind = InsnKind::LdrLiteral;
            const bool is_simd = ((insn >> 26) & 1u) != 0;
            const uint32_t opc = (insn >> 30) & 3u;
            if (!is_simd && opc != 3u) {
                d.add_gpr(0, insn, false, true); /* Rt */
            }
            return d;
        }

        /* 3.2 Load/Store Exclusive, Ordered, CAS, CASP: [29:24] == 001000 */
        if ((insn & 0x3F000000u) == 0x08000000u) {
            const uint32_t o2 = (insn >> 23) & 1u;
            const uint32_t L  = (insn >> 22) & 1u;
            const uint32_t o1 = (insn >> 21) & 1u;
            const uint32_t b31 = (insn >> 31) & 1u;

            d.add_gpr(5, insn, true, false); /* Rn (base address) */

            if (o2 == 1u && o1 == 1u) {
                /* CAS / CASA / CASL / CASAL: Rs (R+W), Rt (R), Rn (R) */
                d.no_dead_rd = true;
                d.add_gpr(16, insn, true, true);  /* Rs */
                d.add_gpr(0,  insn, true, false); /* Rt */
            } else if (o2 == 0u && o1 == 1u && b31 == 0u) {
                /* CASP / CASPA / CASPL / CASPAL: Rs:Rs+1 (R+W), Rt:Rt+1 (R), Rn (R) */
                d.no_dead_rd = true;
                d.add_gpr(16, insn, true, true,  true); /* Rs, Rs+1 */
                d.add_gpr(0,  insn, true, false, true); /* Rt, Rt+1 */
            } else if (o2 == 0u && o1 == 0u) {
                /* LDXR / LDAXR (L=1) or STXR / STLXR (L=0) -> SW exclusive monitor + LSE CAS */
                if (L) {
                    d.kind = InsnKind::LoadExclusive;
                    d.add_gpr(0, insn, false, true);  /* Rt */
                } else {
                    d.kind = InsnKind::StoreExclusive;
                    d.no_dead_rd = true;              /* ARMv8 forbids Rs == Rn! */
                    d.add_gpr(16, insn, false, true); /* Rs (status) */
                    d.add_gpr(0,  insn, true, false); /* Rt */
                }
            } else if (o2 == 0u && o1 == 1u && b31 == 1u) {
                /* LDXP / LDAXP (L=1) or STXP / STLXP (L=0) -> SW exclusive monitor + LSE CASP */
                if (L) {
                    d.kind = InsnKind::LoadExclusive;
                    d.add_gpr(10, insn, false, true); /* Rt2 */
                    d.add_gpr(0,  insn, false, true); /* Rt */
                } else {
                    d.kind = InsnKind::StoreExclusive;
                    d.no_dead_rd = true;
                    d.add_gpr(16, insn, false, true); /* Rs (status) */
                    d.add_gpr(10, insn, true, false); /* Rt2 */
                    d.add_gpr(0,  insn, true, false); /* Rt */
                }
            } else {
                /* o2 == 1, o1 == 0: LDAR / LDLAR (L=1) or STLR / STLLR (L=0) */
                d.add_gpr(0, insn, L == 0u, L != 0u); /* Rt */
            }
            return d;
        }

        /* 3.3 AdvSIMD Load/Store multiple & single structures: [31]=0,[29:25]=00110 */
        if ((insn & 0xBE000000u) == 0x0C000000u) {
            const bool post_idx = ((insn >> 23) & 1u) != 0;
            d.add_gpr(5, insn, true, post_idx); /* Rn (SIMD Vt in [4:0] is NOT GPR) */
            if (post_idx) {
                const uint32_t rm = (insn >> 16) & 0x1Fu;
                if (rm != 31u) {
                    d.add_gpr(16, insn, true, false); /* Rm register post-index */
                }
            }
            return d;
        }

        /* 3.4 ARMv8.4 RCPC2 LDAPUR* / STLUR*: [29:24] == 011001, [21]=0, [11:10]=00 */
        if ((insn & 0x3F200C00u) == 0x19000000u) {
            const uint32_t opc = (insn >> 22) & 3u;
            d.add_gpr(5, insn, true, false);         /* Rn */
            d.add_gpr(0, insn, opc == 0u, opc != 0u); /* Rt */
            return d;
        }

        /* 3.5 Load/Store Register Pair: STP/LDP/STNP/LDNP/LDPSW (GPR & SIMD) */
        if ((insn & 0x3A000000u) == 0x28000000u) {
            const bool is_simd = ((insn >> 26) & 1u) != 0;
            const uint32_t mode = (insn >> 23) & 3u; /* 1=post, 3=pre -> writeback! */
            const bool wb = (mode == 1u || mode == 3u);
            const bool is_load = ((insn >> 22) & 1u) != 0;
            d.add_gpr(5, insn, true, wb); /* Rn */
            if (!is_simd) {
                d.add_gpr(10, insn, !is_load, is_load); /* Rt2 */
                d.add_gpr(0,  insn, !is_load, is_load); /* Rt */
            }
            return d;
        }

        /* 3.6 Load/Store Register (unsigned imm, unscaled, pre/post, unpriv, reg-off, LSE atomics, PAC) */
        if ((insn & 0x3A000000u) == 0x38000000u) {
            const uint32_t size = (insn >> 30) & 3u;
            const bool is_simd  = ((insn >> 26) & 1u) != 0;
            const bool is_uimm  = ((insn >> 24) & 1u) != 0;
            const uint32_t opc  = (insn >> 22) & 3u;
            const bool is_prfm  = (!is_simd && size == 3u && opc == 2u);

            if (is_uimm) {
                /* Unsigned immediate offset */
                d.add_gpr(5, insn, true, false); /* Rn */
                if (!is_simd && !is_prfm) {
                    const bool is_store = (opc == 0u);
                    d.add_gpr(0, insn, is_store, !is_store); /* Rt */
                }
                return d;
            }

            /* bit 24 == 0 */
            const bool b21 = ((insn >> 21) & 1u) != 0;
            const uint32_t sub = (insn >> 10) & 3u;

            if (!b21) {
                /* 00=LDUR/STUR/PRFUM, 01=post-idx, 10=LDTR/STTR, 11=pre-idx */
                const bool wb = (sub == 1u || sub == 3u);
                d.add_gpr(5, insn, true, wb); /* Rn */
                if (!is_simd && !(sub == 0u && is_prfm)) {
                    const bool is_store = (opc == 0u);
                    d.add_gpr(0, insn, is_store, !is_store); /* Rt */
                }
                return d;
            }

            /* bit 24 == 0, bit 21 == 1 */
            if (sub == 2u) {
                /* Register offset: LDR/STR/PRFM [Xn, Rm, extend] */
                d.add_gpr(16, insn, true, false); /* Rm */
                d.add_gpr(5,  insn, true, false); /* Rn */
                if (!is_simd && !is_prfm) {
                    const bool is_store = (opc == 0u);
                    d.add_gpr(0, insn, is_store, !is_store); /* Rt */
                }
                return d;
            }

            if (sub == 0u && !is_simd) {
                /* ARMv8.1 LSE Atomics (LDADD*, LDCLR*, LDEOR*, LDSET*, LDSMAX*,
                 * LDSMIN*, LDUMAX*, LDUMIN*, SWP*) and ARMv8.3 LDAPR */
                d.no_dead_rd = true;
                d.add_gpr(5, insn, true, false);  /* Rn */
                /* LDAPR has bits [20:12] = 0b111111100 (Rs=31), so add_gpr(16) is safe */
                d.add_gpr(16, insn, true, false); /* Rs */
                d.add_gpr(0,  insn, false, true); /* Rt */
                return d;
            }

            if ((sub == 1u || sub == 3u) && !is_simd) {
                /* ARMv8.3 PAC Load Register: LDRAA / LDRAB (W = bit 11) */
                const bool wb = (sub == 3u);
                d.add_gpr(5, insn, true, wb);    /* Rn */
                d.add_gpr(0, insn, false, true); /* Rt */
                return d;
            }
            return d;
        }

        return d;
    }

    /* =====================================================================
     * GROUP 4: Data Processing — Register (op0 = x101)
     * ===================================================================== */
    if ((op0 & 0x7u) == 0x5u) {
        const uint32_t op1 = (insn >> 28) & 1u;
        const uint32_t op2 = (insn >> 21) & 0xFu;

        if (op1 == 0u) {
            /* Logical (shifted reg), Add/sub (shifted reg), Add/sub (extended reg) */
            d.add_gpr(16, insn, true, false); /* Rm */
            d.add_gpr(5,  insn, true, false); /* Rn */
            d.add_gpr(0,  insn, false, true); /* Rd */
            return d;
        }

        /* op1 == 1 */
        if (op2 == 0x0u) {
            /* ADC/ADCS/SBC/SBCS vs RMIF vs SETF8/SETF16 */
            const uint32_t bit10 = (insn >> 10) & 1u;
            const uint32_t bit11 = (insn >> 11) & 1u;
            if (bit10 == 0u && bit11 == 0u) {
                /* ADC, ADCS, SBC, SBCS */
                d.add_gpr(16, insn, true, false); /* Rm */
                d.add_gpr(5,  insn, true, false); /* Rn */
                d.add_gpr(0,  insn, false, true); /* Rd */
            } else {
                /* RMIF / SETF8 / SETF16: only Rn is a GPR */
                d.add_gpr(5, insn, true, false);  /* Rn */
            }
            return d;
        }

        if (op2 == 0x2u) {
            /* Conditional compare: CCMN / CCMP (reg if bit11==0, imm if bit11==1)
             * NOTE: bits [3:0] are nzcv flags, NOT Rd! */
            if (((insn >> 11) & 1u) == 0u) {
                d.add_gpr(16, insn, true, false); /* Rm */
            }
            d.add_gpr(5, insn, true, false);      /* Rn */
            return d;
        }

        if (op2 == 0x4u) {
            /* Conditional select: CSEL, CSINC, CSINV, CSNEG */
            d.add_gpr(16, insn, true, false); /* Rm */
            d.add_gpr(5,  insn, true, false); /* Rn */
            d.add_gpr(0,  insn, false, true); /* Rd */
            return d;
        }

        if (op2 == 0x6u) {
            const uint32_t b30 = (insn >> 30) & 1u;
            if (b30 == 0u) {
                /* Data-processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV, CRC32*, PACGA */
                d.add_gpr(16, insn, true, false); /* Rm */
                d.add_gpr(5,  insn, true, false); /* Rn */
                d.add_gpr(0,  insn, false, true); /* Rd */
            } else {
                /* Data-processing (1 source): RBIT, REV, CLZ, CLS, PAC, AUT, XPAC */
                const uint32_t opcode2 = (insn >> 16) & 0x1Fu;
                const bool is_pac = (opcode2 == 1u);
                d.add_gpr(5, insn, true, false);   /* Rn */
                d.add_gpr(0, insn, is_pac, true);  /* Rd (PAC/AUT read & write Rd in-place!) */
            }
            return d;
        }

        if ((op2 & 0x8u) != 0u) {
            /* Data-processing (3 source): MADD, MSUB, SMADDL, SMSUBL, SMULH, UMADDL, UMSUBL, UMULH */
            d.add_gpr(16, insn, true, false); /* Rm */
            d.add_gpr(10, insn, true, false); /* Ra (31 for SMULH/UMULH -> safe) */
            d.add_gpr(5,  insn, true, false); /* Rn */
            d.add_gpr(0,  insn, false, true); /* Rd */
            return d;
        }

        return d;
    }

    /* =====================================================================
     * GROUP 5: Data Processing — Scalar FP & AdvSIMD (op0 = x111)
     * Only instructions that transfer between GPRs and SIMD/FP regs need
     * GPR fields; pure SIMD/FP ops (even referencing v18) pass through 1:1!
     * ===================================================================== */
    if ((op0 & 0x7u) == 0x7u) {
        /* 5.1 AdvSIMD Copy GPR <-> SIMD element */
        if ((insn & 0xBFE0FC00u) == 0x0E000C00u ||  /* DUP Vd.T, Rn */
            (insn & 0xFFE0FC00u) == 0x4E001C00u) {  /* INS Vd.T[i], Rn */
            d.add_gpr(5, insn, true, false); /* Rn (GPR) */
            return d;
        }
        if ((insn & 0xBFE0FC00u) == 0x0E002C00u ||  /* SMOV Rd, Vn.T[i] */
            (insn & 0xBFE0FC00u) == 0x0E003C00u) {  /* UMOV Rd, Vn.T[i] */
            d.add_gpr(0, insn, false, true); /* Rd (GPR) */
            return d;
        }

        /* 5.2 Conversion between FP and Integer (Scalar, bit 21 == 1, [15:10] == 0)
         * Includes FMOV (general GPR<->FP/SIMD), SCVTF, UCVTF, FCVT*S, FCVT*U, FJCVTZS */
        if ((insn & 0x7F20FC00u) == 0x1E200000u) {
            const uint32_t opcode = (insn >> 16) & 0x7u;
            if (opcode == 2u || opcode == 3u || opcode == 7u) {
                /* Int -> FP: SCVTF, UCVTF, FMOV Vd, Rn */
                d.add_gpr(5, insn, true, false); /* Rn (GPR) */
            } else if (opcode == 0u || opcode == 1u || opcode == 4u ||
                       opcode == 5u || opcode == 6u) {
                /* FP -> Int: FCVT*S, FCVT*U, FCVTAS, FCVTAU, FMOV Rd, Vn, FJCVTZS */
                d.add_gpr(0, insn, false, true); /* Rd (GPR) */
            }
            return d;
        }

        /* 5.3 Conversion between FP and Fixed-point (Scalar, bit 21 == 0, [15:10] != 0) */
        if ((insn & 0x7F200000u) == 0x1E000000u && ((insn >> 10) & 0x3Fu) != 0u) {
            const uint32_t opcode = (insn >> 16) & 0x7u;
            if (opcode == 2u || opcode == 3u) {
                /* SCVTF / UCVTF (fixed-point): Rn (GPR) -> Vd */
                d.add_gpr(5, insn, true, false);
            } else if (opcode == 0u || opcode == 1u) {
                /* FCVTZS / FCVTZU (fixed-point): Vn -> Rd (GPR) */
                d.add_gpr(0, insn, false, true);
            }
            return d;
        }

        /* All other SIMD/FP instructions only touch v0..v31 */
        return d;
    }

    return d;
}

} /* namespace a64jit */

#endif /* A64_EMITTER_HPP */
