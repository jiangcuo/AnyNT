#include "../a64jit.h"

#include <atomic>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

// ============================================================================
// Minimal test harness
// ============================================================================
static int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                      \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::fprintf(stderr, "  [FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,  \
                         ##__VA_ARGS__);                                           \
            ++g_failures;                                                          \
            return false;                                                          \
        }                                                                          \
    } while (0)

#define CHECK_EQ(actual, expected, name)                                           \
    do {                                                                           \
        uint64_t _a = static_cast<uint64_t>(actual);                               \
        uint64_t _e = static_cast<uint64_t>(expected);                             \
        if (_a != _e) {                                                            \
            std::fprintf(stderr,                                                   \
                         "  [FAIL] %s:%d: %s mismatch: got 0x%016" PRIx64          \
                         ", expected 0x%016" PRIx64 "\n",                          \
                         __FILE__, __LINE__, (name), _a, _e);                      \
            ++g_failures;                                                          \
            return false;                                                          \
        }                                                                          \
    } while (0)

// ============================================================================
// Non-executable (PROT_READ | PROT_WRITE ONLY) guest memory RAII wrapper
// ============================================================================
struct GuestMem {
    uint8_t* ptr = nullptr;
    size_t   size = 0;

    GuestMem() = default;
    explicit GuestMem(size_t bytes) { alloc(bytes); }
    ~GuestMem() { release(); }

    GuestMem(const GuestMem&) = delete;
    GuestMem& operator=(const GuestMem&) = delete;

    bool alloc(size_t bytes) {
        release();
        // Round up to 16 KiB host page size
        size = (bytes + 16383u) & ~16383u;
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) {
            ptr = nullptr;
            size = 0;
            return false;
        }
        ptr = static_cast<uint8_t*>(p);
        std::memset(ptr, 0, size);
        return true;
    }

    void release() {
        if (ptr) {
            a64jit_invalidate_range(reinterpret_cast<uint64_t>(ptr), size);
            munmap(ptr, size);
            ptr = nullptr;
            size = 0;
        }
    }

    uint64_t addr(size_t off = 0) const {
        return reinterpret_cast<uint64_t>(ptr + off);
    }
};

// ============================================================================
// Independent ARM64 Machine Code Assembler (verified against Apple Clang)
// ============================================================================
enum Cond : uint32_t {
    COND_EQ = 0x0,
    COND_NE = 0x1,
    COND_CS = 0x2,
    COND_CC = 0x3,
    COND_MI = 0x4,
    COND_PL = 0x5,
    COND_VS = 0x6,
    COND_VC = 0x7,
    COND_HI = 0x8,
    COND_LS = 0x9,
    COND_GE = 0xA,
    COND_LT = 0xB,
    COND_GT = 0xC,
    COND_LE = 0xD,
    COND_AL = 0xE,
};

class A64Asm {
public:
    A64Asm(uint8_t* base, size_t cap) : base_(base), cap_(cap), pos_(0) {}

    uint64_t pc() const { return reinterpret_cast<uint64_t>(base_ + pos_); }
    size_t   offset() const { return pos_; }
    void     set_offset(size_t off) { pos_ = off; }

    void align(size_t alignment) {
        while (pos_ & (alignment - 1)) {
            base_[pos_++] = 0;
        }
    }

    void emit32(uint32_t insn) {
        if (pos_ + 4 > cap_) std::abort();
        std::memcpy(base_ + pos_, &insn, 4);
        pos_ += 4;
    }

    void emit64(uint64_t val) {
        if (pos_ + 8 > cap_) std::abort();
        std::memcpy(base_ + pos_, &val, 8);
        pos_ += 8;
    }

    void patch32(size_t byte_off, uint32_t insn) {
        std::memcpy(base_ + byte_off, &insn, 4);
    }

    // ---- Move immediate / 64-bit constant materialization ----
    void movz_x(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit32(0xD2800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void movk_x(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit32(0xF2800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void movn_x(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit32(0x92800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void movz_w(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit32(0x52800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void mov_imm64(uint32_t rd, uint64_t val) {
        movz_x(rd, static_cast<uint16_t>(val & 0xFFFFu), 0);
        if ((val >> 16) & 0xFFFFu) movk_x(rd, static_cast<uint16_t>((val >> 16) & 0xFFFFu), 1);
        if ((val >> 32) & 0xFFFFu) movk_x(rd, static_cast<uint16_t>((val >> 32) & 0xFFFFu), 2);
        if ((val >> 48) & 0xFFFFu) movk_x(rd, static_cast<uint16_t>((val >> 48) & 0xFFFFu), 3);
    }

    // ---- Data processing (immediate) ----
    void add_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12, uint32_t sh = 0) {
        emit32(0x91000000u | (sh << 22) | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void adds_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12, uint32_t sh = 0) {
        emit32(0xB1000000u | (sh << 22) | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void sub_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12, uint32_t sh = 0) {
        emit32(0xD1000000u | (sh << 22) | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void subs_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12, uint32_t sh = 0) {
        emit32(0xF1000000u | (sh << 22) | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void cmp_imm_x(uint32_t rn, uint32_t imm12) { subs_imm_x(31, rn, imm12); }

    // ---- Data processing (register) ----
    void add_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x8B000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void adds_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xAB000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void sub_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xCB000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void subs_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xEB000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void cmp_x(uint32_t rn, uint32_t rm) { subs_x(31, rn, rm); }
    void adc_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9A000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void adcs_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xBA000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void sbc_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xDA000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void sbcs_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xFA000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void and_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x8A000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void orr_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0xAA000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void mov_x(uint32_t rd, uint32_t rm) { orr_x(rd, 31, rm); }
    void mov_from_sp(uint32_t rd) { add_imm_x(rd, 31, 0); }
    void eor_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift_type = 0, uint32_t imm6 = 0) {
        emit32(0xCA000000u | ((shift_type & 3) << 22) | ((rm & 31) << 16) |
               ((imm6 & 63) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void madd_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
        emit32(0x9B000000u | ((rm & 31) << 16) | ((ra & 31) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void msub_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
        emit32(0x9B008000u | ((rm & 31) << 16) | ((ra & 31) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void mul_x(uint32_t rd, uint32_t rn, uint32_t rm) { madd_x(rd, rn, rm, 31); }
    void udiv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC00800u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void sdiv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC00C00u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void lslv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC02000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void lsrv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC02400u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void asrv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC02800u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void rorv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit32(0x9AC02C00u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void lsl_imm_x(uint32_t rd, uint32_t rn, uint32_t shift) {
        uint32_t immr = (64u - shift) & 63u;
        uint32_t imms = 63u - shift;
        emit32(0xD3400000u | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void lsr_imm_x(uint32_t rd, uint32_t rn, uint32_t shift) {
        emit32(0xD340FC00u | ((shift & 63u) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void rbit_x(uint32_t rd, uint32_t rn) {
        emit32(0xDAC00000u | ((rn & 31) << 5) | (rd & 31));
    }
    void clz_x(uint32_t rd, uint32_t rn) {
        emit32(0xDAC01000u | ((rn & 31) << 5) | (rd & 31));
    }
    void csel_x(uint32_t rd, uint32_t rn, uint32_t rm, Cond cond) {
        emit32(0x9A800000u | ((rm & 31) << 16) | (uint32_t(cond) << 12) | ((rn & 31) << 5) | (rd & 31));
    }
    void csinc_x(uint32_t rd, uint32_t rn, uint32_t rm, Cond cond) {
        emit32(0x9A800400u | ((rm & 31) << 16) | (uint32_t(cond) << 12) | ((rn & 31) << 5) | (rd & 31));
    }

    // ---- PC-relative ----
    void adr(uint32_t rd, int64_t byte_off) {
        uint32_t imm = static_cast<uint32_t>(byte_off);
        uint32_t immlo = imm & 3u;
        uint32_t immhi = (imm >> 2) & 0x7FFFFu;
        emit32(0x10000000u | (immlo << 29) | (immhi << 5) | (rd & 31));
    }
    void adrp_to(uint32_t rd, uint64_t target_va) {
        int64_t page_delta = (static_cast<int64_t>(target_va & ~0xFFFULL) -
                              static_cast<int64_t>(pc() & ~0xFFFULL)) >> 12;
        uint32_t imm = static_cast<uint32_t>(page_delta);
        uint32_t immlo = imm & 3u;
        uint32_t immhi = (imm >> 2) & 0x7FFFFu;
        emit32(0x90000000u | (immlo << 29) | (immhi << 5) | (rd & 31));
    }
    void ldr_lit_x(uint32_t rt, int64_t byte_off) {
        emit32(0x58000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31));
    }
    void ldr_lit_w(uint32_t rt, int64_t byte_off) {
        emit32(0x18000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31));
    }
    void ldrsw_lit(uint32_t rt, int64_t byte_off) {
        emit32(0x98000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31));
    }
    void ldr_lit_s(uint32_t vt, int64_t byte_off) {
        emit32(0x1C000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (vt & 31));
    }
    void ldr_lit_d(uint32_t vt, int64_t byte_off) {
        emit32(0x5C000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (vt & 31));
    }
    void ldr_lit_q(uint32_t vt, int64_t byte_off) {
        emit32(0x9C000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (vt & 31));
    }

    // ---- Branches & System ----
    static uint32_t enc_b(int64_t byte_off) {
        return 0x14000000u | (static_cast<uint32_t>(byte_off >> 2) & 0x03FFFFFFu);
    }
    static uint32_t enc_bl(int64_t byte_off) {
        return 0x94000000u | (static_cast<uint32_t>(byte_off >> 2) & 0x03FFFFFFu);
    }
    static uint32_t enc_b_cond(Cond c, int64_t byte_off) {
        return 0x54000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | uint32_t(c);
    }
    static uint32_t enc_cbz_x(uint32_t rt, int64_t byte_off) {
        return 0xB4000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31);
    }
    static uint32_t enc_cbnz_x(uint32_t rt, int64_t byte_off) {
        return 0xB5000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31);
    }
    static uint32_t enc_cbz_w(uint32_t rt, int64_t byte_off) {
        return 0x34000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31);
    }
    static uint32_t enc_cbnz_w(uint32_t rt, int64_t byte_off) {
        return 0x35000000u | ((static_cast<uint32_t>(byte_off >> 2) & 0x7FFFFu) << 5) | (rt & 31);
    }
    static uint32_t enc_tbz(uint32_t rt, uint32_t bit, int64_t byte_off) {
        uint32_t b5 = (bit >> 5) & 1u;
        uint32_t b40 = bit & 31u;
        return 0x36000000u | (b5 << 31) | (b40 << 19) |
               ((static_cast<uint32_t>(byte_off >> 2) & 0x3FFFu) << 5) | (rt & 31);
    }
    static uint32_t enc_tbnz(uint32_t rt, uint32_t bit, int64_t byte_off) {
        uint32_t b5 = (bit >> 5) & 1u;
        uint32_t b40 = bit & 31u;
        return 0x37000000u | (b5 << 31) | (b40 << 19) |
               ((static_cast<uint32_t>(byte_off >> 2) & 0x3FFFu) << 5) | (rt & 31);
    }

    void b(int64_t byte_off) { emit32(enc_b(byte_off)); }
    void bl(int64_t byte_off) { emit32(enc_bl(byte_off)); }
    void b_cond(Cond c, int64_t byte_off) { emit32(enc_b_cond(c, byte_off)); }
    void cbz_x(uint32_t rt, int64_t byte_off) { emit32(enc_cbz_x(rt, byte_off)); }
    void cbnz_x(uint32_t rt, int64_t byte_off) { emit32(enc_cbnz_x(rt, byte_off)); }
    void cbz_w(uint32_t rt, int64_t byte_off) { emit32(enc_cbz_w(rt, byte_off)); }
    void cbnz_w(uint32_t rt, int64_t byte_off) { emit32(enc_cbnz_w(rt, byte_off)); }
    void tbz(uint32_t rt, uint32_t bit, int64_t byte_off) { emit32(enc_tbz(rt, bit, byte_off)); }
    void tbnz(uint32_t rt, uint32_t bit, int64_t byte_off) { emit32(enc_tbnz(rt, bit, byte_off)); }
    void br(uint32_t rn) { emit32(0xD61F0000u | ((rn & 31) << 5)); }
    void blr(uint32_t rn) { emit32(0xD63F0000u | ((rn & 31) << 5)); }
    void ret(uint32_t rn = 30) { emit32(0xD65F0000u | ((rn & 31) << 5)); }

    void svc(uint16_t imm16) { emit32(0xD4000001u | (uint32_t(imm16) << 5)); }
    void brk(uint16_t imm16) { emit32(0xD4200000u | (uint32_t(imm16) << 5)); }
    void nop() { emit32(0xD503201Fu); }

    void mrs_nzcv(uint32_t rt) { emit32(0xD53B4200u | (rt & 31)); }
    void msr_nzcv(uint32_t rt) { emit32(0xD51B4200u | (rt & 31)); }
    void mrs_ctr_el0(uint32_t rt) { emit32(0xD53B0020u | (rt & 31)); }
    void mrs_pmccntr_el0(uint32_t rt) { emit32(0xD53B9D00u | (rt & 31)); }
    void mrs_current_el(uint32_t rt) { emit32(0xD5384240u | (rt & 31)); }
    void mrs_cntvct_el0(uint32_t rt) { emit32(0xD53BE040u | (rt & 31)); }
    void mrs_cntfrq_el0(uint32_t rt) { emit32(0xD53BE000u | (rt & 31)); }

    // ---- Loads / Stores ----
    void ldr_x(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0xF9400000u | (((uoff >> 3) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_x(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0xF9000000u | (((uoff >> 3) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_w(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0xB9400000u | (((uoff >> 2) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_w(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0xB9000000u | (((uoff >> 2) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldrsw(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0xB9800000u | (((uoff >> 2) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldrh(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x79400000u | (((uoff >> 1) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void strh(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x79000000u | (((uoff >> 1) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldrb(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x39400000u | ((uoff & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void strb(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x39000000u | ((uoff & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_q(uint32_t vt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x3DC00000u | (((uoff >> 4) & 0xFFFu) << 10) | ((rn & 31) << 5) | (vt & 31));
    }
    void str_q(uint32_t vt, uint32_t rn, uint32_t uoff = 0) {
        emit32(0x3D800000u | (((uoff >> 4) & 0xFFFu) << 10) | ((rn & 31) << 5) | (vt & 31));
    }
    void ldur_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8400000u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void stur_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8000000u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_pre_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8400C00u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_pre_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8000C00u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_post_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8400400u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_post_x(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xF8000400u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_post_w(uint32_t rt, uint32_t rn, int32_t simm9) {
        emit32(0xB8400400u | ((static_cast<uint32_t>(simm9) & 0x1FFu) << 12) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_reg_x(uint32_t rt, uint32_t rn, uint32_t rm) {
        emit32(0xF8606800u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_reg_x(uint32_t rt, uint32_t rn, uint32_t rm) {
        emit32(0xF8206800u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldp_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff = 0) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA9400000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void stp_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff = 0) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA9000000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void ldp_pre_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA9C00000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void stp_pre_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA9800000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void ldp_post_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA8C00000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void stp_post_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit32(0xA8800000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }

    // ---- Atomics ----
    void ldar_x(uint32_t rt, uint32_t rn) { emit32(0xC8DFFC00u | ((rn & 31) << 5) | (rt & 31)); }
    void ldar_w(uint32_t rt, uint32_t rn) { emit32(0x88DFFC00u | ((rn & 31) << 5) | (rt & 31)); }
    void stlr_x(uint32_t rt, uint32_t rn) { emit32(0xC89FFC00u | ((rn & 31) << 5) | (rt & 31)); }
    void stlr_w(uint32_t rt, uint32_t rn) { emit32(0x889FFC00u | ((rn & 31) << 5) | (rt & 31)); }
    void ldadd_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xF8200000u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldaddal_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xF8E00000u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void cas_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xC8A07C00u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void casal_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xC8E0FC00u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldxp_x(uint32_t rt1, uint32_t rt2, uint32_t rn) {
        emit32(0xC87F0000u | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void ldaxp_x(uint32_t rt1, uint32_t rt2, uint32_t rn) {
        emit32(0xC87F8000u | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void stxp_x(uint32_t rs, uint32_t rt1, uint32_t rt2, uint32_t rn) {
        emit32(0xC8200000u | ((rs & 31) << 16) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void stlxp_x(uint32_t rs, uint32_t rt1, uint32_t rt2, uint32_t rn) {
        emit32(0xC8208000u | ((rs & 31) << 16) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void ldxr_x(uint32_t rt, uint32_t rn) {
        emit32(0xC85F7C00u | ((rn & 31) << 5) | (rt & 31));
    }
    void ldaxr_x(uint32_t rt, uint32_t rn) {
        emit32(0xC85FFC00u | ((rn & 31) << 5) | (rt & 31));
    }
    void stxr_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xC8007C00u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void stlxr_x(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0xC800FC00u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldxr_w(uint32_t rt, uint32_t rn) {
        emit32(0x885F7C00u | ((rn & 31) << 5) | (rt & 31));
    }
    void stxr_w(uint32_t rs, uint32_t rt, uint32_t rn) {
        emit32(0x88007C00u | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31));
    }
    void clrex() { emit32(0xD5033F5Fu); }

    // ---- SIMD NEON ----
    void add_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit32(0x4EA08400u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void eor_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit32(0x6E201C00u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void fadd_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit32(0x4E20D400u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void fmul_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit32(0x6E20DC00u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void fadd_2d(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit32(0x4E60D400u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }

private:
    uint8_t* base_;
    size_t   cap_;
    size_t   pos_;
};

static constexpr uint16_t SSN_EXIT = 0xFFFFu;

static void default_exit_syscall(a64jit_thread_t* thread, uint16_t ssn,
                                 a64jit_regs_t* /*regs*/, void* /*ud*/) {
    if (ssn == SSN_EXIT) {
        a64jit_exit_run(thread, 0);
    }
}

static void init_regs(a64jit_regs_t& regs, uint64_t pc, uint64_t sp, uint64_t teb) {
    std::memset(&regs, 0, sizeof(regs));
    regs.pc = pc;
    regs.sp = sp;
    regs.x[18] = teb;
}

// ============================================================================
// TEST 1: Basic arithmetic, loops, NZCV flags, SIMD NEON (q0..q31),
//         callee-saved preservation
// ============================================================================
bool test_1_arith_flags_simd() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

    // --- Part A: Arithmetic + loop + bitwise/div/csel ---
    A64Asm a(code.ptr, code.size);
    uint64_t entry_a = a.pc();
    // Compute: acc = 0; for (i = 1; i <= 1000; i++) acc = (acc ^ (i*i + i)) + (i*7 / 3)
    a.movz_x(0, 0);       // x0 = acc
    a.movz_x(1, 1);       // x1 = i
    a.movz_x(2, 1000);    // x2 = limit
    a.movz_x(3, 7);       // x3 = 7
    a.movz_x(4, 3);       // x4 = 3
    size_t loop_off = a.offset();
    a.madd_x(5, 1, 1, 1); // x5 = i*i + i
    a.eor_x(0, 0, 5);     // acc ^= x5
    a.mul_x(6, 1, 3);     // x6 = i*7
    a.udiv_x(6, 6, 4);    // x6 = (i*7)/3
    a.add_x(0, 0, 6);     // acc += x6
    a.add_imm_x(1, 1, 1); // i++
    a.cmp_x(1, 2);
    a.b_cond(COND_LE, static_cast<int64_t>(loop_off) - static_cast<int64_t>(a.offset()));
    // Extra register ops: clz, rbit, sdiv, lslv, lsrv, asrv, rorv, csel
    a.mov_imm64(7, 0x0000001000000001ULL);
    a.clz_x(8, 7);        // clz = 27
    a.rbit_x(9, 7);       // rbit(0x0000001000000001) = 0x8000000008000000
    a.mov_imm64(10, static_cast<uint64_t>(-100LL));
    a.movz_x(11, 7);
    a.sdiv_x(12, 10, 11); // -100 / 7 = -14
    a.movz_x(13, 4);
    a.lslv_x(14, 11, 13); // 7 << 4 = 112
    a.rorv_x(15, 7, 13);  // ror64(0x1000000001, 4) = 0x1000000001000000
    a.svc(SSN_EXIT);

    uint64_t exp_acc = 0;
    for (uint64_t i = 1; i <= 1000; ++i) {
        exp_acc = (exp_acc ^ (i * i + i)) + ((i * 7) / 3);
    }

    a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
    CHECK(thr != nullptr, "thread create failed");

    a64jit_regs_t regs;
    init_regs(regs, entry_a, stack.addr(16384 - 64), teb.addr());
    // Seed callee-saved guest regs x19..x28 to verify preservation
    for (int r = 19; r <= 28; ++r) {
        regs.x[r] = 0xAA00000000000000ULL | (uint64_t(r) << 8) | uint64_t(r);
    }

    // Keep live host locals across a64jit_run to verify host callee-saved preservation
    uint64_t h0 = 0x1122334455667788ULL, h1 = 0x2233445566778899ULL;
    uint64_t h2 = 0x33445566778899AAULL, h3 = 0x445566778899AABBULL;
    uint64_t h4 = 0x5566778899AABBCCULL, h5 = 0x66778899AABBCCDDULL;
    uint64_t h6 = 0x778899AABBCCDDEEULL, h7 = 0x8899AABBCCDDEEFFULL;
    double   d0 = 1.25, d1 = 2.5, d2 = 3.75, d3 = 4.125;
    double   d4 = 5.625, d5 = 6.875, d6 = 7.0625, d7 = 8.9375;
    asm volatile("" : "+r"(h0), "+r"(h1), "+r"(h2), "+r"(h3),
                      "+r"(h4), "+r"(h5), "+r"(h6), "+r"(h7),
                      "+w"(d0), "+w"(d1), "+w"(d2), "+w"(d3),
                      "+w"(d4), "+w"(d5), "+w"(d6), "+w"(d7));

    int rc = a64jit_run(thr, &regs);

    asm volatile("" : "+r"(h0), "+r"(h1), "+r"(h2), "+r"(h3),
                      "+r"(h4), "+r"(h5), "+r"(h6), "+r"(h7),
                      "+w"(d0), "+w"(d1), "+w"(d2), "+w"(d3),
                      "+w"(d4), "+w"(d5), "+w"(d6), "+w"(d7));

    CHECK_EQ(rc, 0, "Part A rc");
    CHECK_EQ(h0, 0x1122334455667788ULL, "host callee-saved h0");
    CHECK_EQ(h1, 0x2233445566778899ULL, "host callee-saved h1");
    CHECK_EQ(h2, 0x33445566778899AAULL, "host callee-saved h2");
    CHECK_EQ(h3, 0x445566778899AABBULL, "host callee-saved h3");
    CHECK_EQ(h4, 0x5566778899AABBCCULL, "host callee-saved h4");
    CHECK_EQ(h5, 0x66778899AABBCCDDULL, "host callee-saved h5");
    CHECK_EQ(h6, 0x778899AABBCCDDEEULL, "host callee-saved h6");
    CHECK_EQ(h7, 0x8899AABBCCDDEEFFULL, "host callee-saved h7");
    CHECK(d0 == 1.25 && d1 == 2.5 && d2 == 3.75 && d3 == 4.125 &&
          d4 == 5.625 && d5 == 6.875 && d6 == 7.0625 && d7 == 8.9375,
          "host callee-saved d8..d15 corrupted");

    CHECK_EQ(regs.x[0], exp_acc, "loop acc");
    CHECK_EQ(regs.x[8], 27, "clz");
    CHECK_EQ(regs.x[9], 0x8000000008000000ULL, "rbit");
    CHECK_EQ(regs.x[12], static_cast<uint64_t>(-14LL), "sdiv");
    CHECK_EQ(regs.x[14], 112, "lslv");
    CHECK_EQ(regs.x[15], 0x1000000100000000ULL, "rorv");
    for (int r = 19; r <= 28; ++r) {
        CHECK_EQ(regs.x[r], 0xAA00000000000000ULL | (uint64_t(r) << 8) | uint64_t(r), "guest callee-saved");
    }

    // --- Part B: NZCV carry/overflow/zero/negative + entry/exit NZCV ---
    a.align(16);
    uint64_t entry_b = a.pc();
    // 1. Verify initial NZCV passed into a64jit_run (C=1, V=1 -> 0x30000000):
    a.adc_x(0, 31, 31);          // x0 = 0 + 0 + C_init (= 1)
    a.movz_x(20, 0xAA);
    a.movz_x(21, 0x55);
    a.csel_x(1, 20, 21, COND_VS);// x1 = V_init ? 0xAA : 0x55 (= 0xAA)
    // 2. Carry + Zero: 0xFFFFFFFFFFFFFFFF + 1 -> Z=1, C=1, N=0, V=0 (0x60000000)
    a.movn_x(2, 0);              // -1
    a.movz_x(3, 1);
    a.adds_x(4, 2, 3);           // x4 = 0, NZCV = 0x60000000
    a.mrs_nzcv(5);               // x5 = 0x60000000
    a.adc_x(6, 3, 3);            // x6 = 1 + 1 + C(1) = 3
    // 3. Signed overflow + Negative: 0x7FFFFFFFFFFFFFFF + 1 -> N=1, Z=0, C=0, V=1 (0x90000000)
    a.mov_imm64(7, 0x7FFFFFFFFFFFFFFFULL);
    a.adds_x(8, 7, 3);           // x8 = 0x8000000000000000, NZCV = 0x90000000
    a.mrs_nzcv(9);               // x9 = 0x90000000
    // 4. Borrow on sub: 0 - 1 -> N=1, Z=0, C=0, V=0 (0x80000000)
    a.subs_x(10, 31, 3);         // x10 = -1, NZCV = 0x80000000
    a.mrs_nzcv(11);              // x11 = 0x80000000
    a.sbc_x(12, 3, 31);          // x12 = 1 - 0 - (1 - C(0)) = 0
    // 5. Signed overflow on sub: 0x8000000000000000 - 1 -> N=0, Z=0, C=1, V=1 (0x30000000)
    a.subs_x(13, 8, 3);          // x13 = 0x7FFFFFFFFFFFFFFF, NZCV = 0x30000000
    // Leave NZCV = 0x30000000 at exit!
    a.svc(SSN_EXIT);

    init_regs(regs, entry_b, stack.addr(16384 - 64), teb.addr());
    regs.nzcv = 0x30000000ULL; // C=1, V=1
    rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 0, "Part B rc");
    CHECK_EQ(regs.x[0], 1, "initial C flag");
    CHECK_EQ(regs.x[1], 0xAA, "initial V flag");
    CHECK_EQ(regs.x[4], 0, "adds wrap");
    CHECK_EQ(regs.x[5], 0x60000000ULL, "NZCV Z+C");
    CHECK_EQ(regs.x[6], 3, "adc with carry");
    CHECK_EQ(regs.x[8], 0x8000000000000000ULL, "adds overflow");
    CHECK_EQ(regs.x[9], 0x90000000ULL, "NZCV N+V");
    CHECK_EQ(regs.x[11], 0x80000000ULL, "NZCV N only");
    CHECK_EQ(regs.x[12], 0, "sbc borrow");
    CHECK_EQ(regs.x[13], 0x7FFFFFFFFFFFFFFFULL, "subs overflow");
    CHECK_EQ(regs.nzcv & 0xF0000000ULL, 0x30000000ULL, "exit NZCV C+V");

    // --- Part C: All 32 NEON/SIMD registers q0..q31 across syscall ---
    struct SimdCtx {
        int mid_hits = 0;
        a64jit_vreg_t mid_v31{};
    } simd_ctx;

    a64jit_thread_destroy(thr);
    thr = a64jit_thread_create(
        teb.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* ud) {
            auto* c = static_cast<SimdCtx*>(ud);
            if (ssn == 0x0001) {
                c->mid_hits++;
                c->mid_v31 = r->v[31];
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 0);
            }
        },
        nullptr, &simd_ctx);

    a.align(16);
    uint64_t entry_c = a.pc();
    a.add_4s(0, 1, 2);           // v0 = v1 + v2 (4x uint32)
    a.eor_16b(3, 4, 5);          // v3 = v4 ^ v5
    a.fadd_2d(6, 7, 8);          // v6 = v7 + v8 (2x double)
    a.fmul_4s(9, 10, 11);        // v9 = v10 * v11 (4x float)
    a.svc(0x0001);               // Mid-run syscall: must preserve ALL v0..v31!
    a.str_q(0, 31, 0);           // [sp+0] = q0
    a.ldr_q(30, 31, 0);          // q30 = [sp+0] (copy of q0)
    a.svc(SSN_EXIT);

    init_regs(regs, entry_c, stack.addr(16384 - 256), teb.addr());
    for (int i = 0; i < 32; ++i) {
        regs.v[i].lo = 0x1000000000000000ULL * uint64_t(i + 1) + 0x01234567ULL;
        regs.v[i].hi = 0xA000000000000000ULL + uint64_t(i) * 0x0001000100010001ULL;
    }
    // Set specific 4x uint32 in v1, v2
    uint32_t v1s[4] = {10, 20, 30, 40};
    uint32_t v2s[4] = {100, 200, 300, 400};
    std::memcpy(&regs.v[1], v1s, 16);
    std::memcpy(&regs.v[2], v2s, 16);
    // Set specific 2x double in v7, v8
    double v7d[2] = {1.5, -2.25};
    double v8d[2] = {3.25, 10.5};
    std::memcpy(&regs.v[7], v7d, 16);
    std::memcpy(&regs.v[8], v8d, 16);
    // Set specific 4x float in v10, v11
    float v10f[4] = {1.5f, -2.0f, 3.5f, 4.0f};
    float v11f[4] = {2.0f, 3.0f, -4.0f, 0.5f};
    std::memcpy(&regs.v[10], v10f, 16);
    std::memcpy(&regs.v[11], v11f, 16);

    a64jit_regs_t orig = regs;
    rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 0, "Part C rc");
    CHECK_EQ(simd_ctx.mid_hits, 1, "mid syscall hit");
    CHECK_EQ(simd_ctx.mid_v31.lo, orig.v[31].lo, "mid v31.lo");
    CHECK_EQ(simd_ctx.mid_v31.hi, orig.v[31].hi, "mid v31.hi");

    uint32_t got_v0[4];
    std::memcpy(got_v0, &regs.v[0], 16);
    for (int k = 0; k < 4; ++k) CHECK_EQ(got_v0[k], v1s[k] + v2s[k], "v0.4s");
    CHECK_EQ(regs.v[3].lo, orig.v[4].lo ^ orig.v[5].lo, "v3.lo eor");
    CHECK_EQ(regs.v[3].hi, orig.v[4].hi ^ orig.v[5].hi, "v3.hi eor");

    double got_v6[2];
    std::memcpy(got_v6, &regs.v[6], 16);
    CHECK(got_v6[0] == 4.75 && got_v6[1] == 8.25, "v6.2d fadd mismatch");

    float got_v9[4];
    std::memcpy(got_v9, &regs.v[9], 16);
    CHECK(got_v9[0] == 3.0f && got_v9[1] == -6.0f && got_v9[2] == -14.0f && got_v9[3] == 2.0f,
          "v9.4s fmul mismatch");

    CHECK_EQ(regs.v[30].lo, regs.v[0].lo, "v30.lo roundtrip");
    CHECK_EQ(regs.v[30].hi, regs.v[0].hi, "v30.hi roundtrip");

    // Verify every untouched vector register (v12..v29, v31) survived bit-for-bit
    for (int i = 12; i < 32; ++i) {
        if (i == 30) continue;
        CHECK_EQ(regs.v[i].lo, orig.v[i].lo, "untouched v[i].lo");
        CHECK_EQ(regs.v[i].hi, orig.v[i].hi, "untouched v[i].hi");
    }

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 2: x18 TEB torture test (all addressing modes, atomics, NZCV,
//         usleep svc, 50ms IRQ busy loop, 4 concurrent threads)
// ============================================================================
bool test_2_x18_teb_torture() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb_buf(8192);
    GuestMem alt_teb_buf(4096);
    CHECK(code.ptr && stack.ptr && teb_buf.ptr && alt_teb_buf.ptr, "mmap failed");

    // Place TEB pointer at +0x400 inside teb_buf so negative LDUR/STUR offsets are valid!
    uint64_t teb_va = teb_buf.addr(0x400);
    uint64_t alt_teb_va = alt_teb_buf.addr(0x000);
    auto* teb_raw = teb_buf.ptr + 0x400;

    auto write_u64 = [](uint8_t* base, int64_t off, uint64_t v) {
        std::memcpy(base + off, &v, 8);
    };
    auto read_u64 = [](const uint8_t* base, int64_t off) {
        uint64_t v = 0;
        std::memcpy(&v, base + off, 8);
        return v;
    };

    write_u64(teb_raw, -16, 0x1111222233334444ULL); // [x18, #-16]
    write_u64(teb_raw, 0x00, 100ULL);               // [x18] for atomics
    write_u64(teb_raw, 0x10, 0xAAAA00001111BBBBULL);// [x18, #0x10]
    write_u64(teb_raw, 0x30, teb_va);               // NtCurrentTeb() self-pointer
    write_u64(teb_raw, 0x38, alt_teb_va);           // alt TEB pointer
    uint32_t w40 = 0xDEADBEEFu;
    std::memcpy(teb_raw + 0x40, &w40, 4);
    write_u64(teb_raw, 0x60, 0x0102030405060708ULL);
    write_u64(teb_raw, 0x68, 0x090A0B0C0D0E0F10ULL);
    write_u64(alt_teb_buf.ptr, 0x00, 0xFEEDFACECAFEBEEFULL);

    A64Asm a(code.ptr, code.size);
    uint64_t entry_ops = a.pc();

    // 1. Unsigned imm ldr/str (64/32/16/8) + NZCV preservation across x18 ops!
    a.movz_x(19, 0x3000, 1);     // 0x30000000 (C=1, V=1)
    a.msr_nzcv(19);
    a.ldr_x(0, 18, 0x30);        // x0 = teb_va
    a.str_x(0, 18, 0x48);        // [teb + 0x48] = teb_va
    a.ldr_w(1, 18, 0x40);        // w1 = 0xDEADBEEF
    a.str_w(1, 18, 0x44);        // [teb + 0x44] = 0xDEADBEEF
    a.ldrb(2, 18, 0x40);         // w2 = 0xEF
    a.ldrh(3, 18, 0x40);         // w3 = 0xBEEF
    a.mrs_nzcv(20);              // MUST still be 0x30000000!

    // 2. LDUR / STUR with negative offset
    a.ldur_x(4, 18, -16);        // x4 = 0x1111222233334444
    a.stur_x(4, 18, -8);         // [teb - 8] = 0x1111222233334444

    // 3. Pre-index & Post-index modifying x18!
    a.ldr_pre_x(5, 18, 0x10);    // x18 += 0x10; x5 = [teb+0x10]
    a.mov_x(6, 18);              // x6 = teb + 0x10
    a.str_post_x(5, 18, -0x10);  // [teb+0x10] = x5; x18 -= 0x10 (back to teb!)
    a.mov_x(7, 18);              // x7 = teb

    // 4. LDP / STP signed, pre-index, post-index
    a.ldp_x(8, 9, 18, 0x60);     // x8=[teb+0x60], x9=[teb+0x68]
    a.stp_pre_x(8, 9, 18, 0x80); // x18 += 0x80; [teb+0x80..8F] = x8, x9
    a.ldp_post_x(10, 11, 18, -0x80); // x10,x11 = [teb+0x80..8F]; x18 -= 0x80 (back to teb!)

    // 5. Register-offset + x16/x17 live-operand stress (`Rd=x16, Rn=x18, Rm=x17`)
    a.movz_x(17, 0x60);
    a.ldr_reg_x(16, 18, 17);     // x16 = [x18 + x17] = [teb+0x60]
    a.add_x(16, 18, 17);         // x16 = teb + 0x60 (uses x16, x17, AND x18!)
    a.mov_x(21, 16);             // x21 = teb + 0x60
    a.movz_x(17, 0x90);
    a.str_reg_x(16, 18, 17);     // [teb + 0x90] = teb + 0x60
    a.stp_x(16, 17, 18, 0xA0);   // [teb + 0xA0] = (teb+0x60, 0x90)

    // 6. Data processing add/sub/mov x18 + cmp x18
    a.add_imm_x(18, 18, 0x20);   // x18 = teb + 0x20
    a.sub_imm_x(12, 18, 0x20);   // x12 = teb
    a.mov_x(18, 12);             // x18 = teb
    a.cmp_x(18, 0);              // teb == teb -> Z=1, C=1
    a.mrs_nzcv(22);              // 0x60000000

    // 7. Rt == Rn == x18 (Windows NtCurrentTeb() idiom + pointer swap + LDP into x18 + MOVK RMW!)
    a.ldr_x(18, 18, 0x38);       // x18 = [teb + 0x38] = alt_teb_va
    a.ldr_x(23, 18, 0x00);       // x23 = [alt_teb + 0] = 0xFEEDFACECAFEBEEF
    a.mov_x(18, 0);              // restore x18 = teb_va
    a.ldp_x(13, 18, 18, 0x30);   // x13 = teb_va, x18 = alt_teb_va (Rt2 == Rn == x18!)
    a.ldr_x(14, 18, 0x00);       // x14 = [alt_teb + 0] = 0xFEEDFACECAFEBEEF
    a.mov_x(18, 0);              // restore x18 = teb_va
    a.stp_x(13, 14, 18, 0xB0);   // save x13, x14 at [teb + 0xB0..B8]
    // MOVK RMW on x18: preserve high 48 bits, replace low 16 bits, check, then restore!
    a.movk_x(18, 0x1234, 0);     // x18 = (teb_va & ~0xFFFF) | 0x1234
    a.mov_x(15, 18);             // x15 = modified teb_va
    a.mov_x(18, 0);              // restore x18 = teb_va
    // CBNZ on x18 (non-zero TEB must be taken!)
    a.cbnz_x(18, 8);
    a.movz_x(15, 0xBAD);         // skipped if cbnz x18 works!
    a.str_x(15, 18, 0xC0);       // save x15 at [teb + 0xC0]

    // 8. SIMD LDR/STR Q via [x18]
    a.str_q(0, 18, 0x100);
    a.ldr_q(1, 18, 0x100);

    // 9. Atomics via [x18]: ldar / stlr / ldadd / cas
    a.ldar_x(24, 18);            // x24 = 100
    a.movz_x(13, 250);
    a.stlr_x(13, 18);            // [teb+0] = 250
    a.movz_x(14, 50);
    a.ldaddal_x(14, 25, 18);     // x25 = old(250), [teb+0] = 300
    a.movz_x(26, 300);           // expected = 300 (match!)
    a.movz_x(15, 777);           // new = 777
    a.casal_x(26, 15, 18);       // x26 = old(300), [teb+0] = 777
    a.movz_x(27, 999);           // expected = 999 (mismatch!)
    a.movz_x(15, 888);
    a.cas_x(27, 15, 18);         // x27 = actual(777), [teb+0] stays 777
    a.ldar_x(28, 18);            // x28 = 777

    // 10. Trigger svc that calls usleep(5000) on host (wiping hw x18 to 0!)
    a.svc(0x0010);
    a.ldr_x(29, 18, 0x30);       // MUST still read teb_va after usleep!
    a.svc(SSN_EXIT);

    a64jit_thread_t* thr = a64jit_thread_create(
        teb_va,
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* /*r*/, void* /*ud*/) {
            if (ssn == 0x0010) {
                usleep(5000);
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 0);
            }
        },
        nullptr, nullptr);
    CHECK(thr != nullptr, "thread create failed");

    a64jit_regs_t regs;
    init_regs(regs, entry_ops, stack.addr(16384 - 64), teb_va);
    regs.v[0].lo = 0xCAFEBABE12345678ULL;
    regs.v[0].hi = 0x87654321DEADBEEFULL;

    int rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 0, "x18 ops rc");
    CHECK_EQ(regs.x[0], teb_va, "ldr [x18, #0x30]");
    CHECK_EQ(read_u64(teb_raw, 0x48), teb_va, "str [x18, #0x48]");
    CHECK_EQ(regs.x[1], 0xDEADBEEFULL, "ldr w [x18, #0x40]");
    CHECK_EQ(regs.x[2], 0xEFULL, "ldrb [x18, #0x40]");
    CHECK_EQ(regs.x[3], 0xBEEFULL, "ldrh [x18, #0x40]");
    CHECK_EQ(regs.x[20], 0x30000000ULL, "NZCV preserved across x18 ops");
    CHECK_EQ(regs.x[4], 0x1111222233334444ULL, "ldur [x18, #-16]");
    CHECK_EQ(read_u64(teb_raw, -8), 0x1111222233334444ULL, "stur [x18, #-8]");
    CHECK_EQ(regs.x[5], 0xAAAA00001111BBBBULL, "ldr pre-index");
    CHECK_EQ(regs.x[6], teb_va + 0x10, "x18 after pre-index");
    CHECK_EQ(regs.x[7], teb_va, "x18 after post-index");
    CHECK_EQ(regs.x[8], 0x0102030405060708ULL, "ldp rt1");
    CHECK_EQ(regs.x[9], 0x090A0B0C0D0E0F10ULL, "ldp rt2");
    CHECK_EQ(regs.x[10], 0x0102030405060708ULL, "ldp post rt1");
    CHECK_EQ(regs.x[11], 0x090A0B0C0D0E0F10ULL, "ldp post rt2");
    CHECK_EQ(regs.x[21], teb_va + 0x60, "add x16, x18, x17");
    CHECK_EQ(read_u64(teb_raw, 0x90), teb_va + 0x60, "str [x18, x17]");
    CHECK_EQ(read_u64(teb_raw, 0xA0), teb_va + 0x60, "stp x16 [x18, #0xA0]");
    CHECK_EQ(read_u64(teb_raw, 0xA8), 0x90ULL, "stp x17 [x18, #0xA8]");
    CHECK_EQ(regs.x[22], 0x60000000ULL, "cmp x18, x0");
    CHECK_EQ(regs.x[23], 0xFEEDFACECAFEBEEFULL, "ldr x18, [x18, #0x38] then load");
    CHECK_EQ(read_u64(teb_raw, 0xB0), teb_va, "ldp x13, x18, [x18, #0x30] rt1");
    CHECK_EQ(read_u64(teb_raw, 0xB8), 0xFEEDFACECAFEBEEFULL, "ldp x13, x18, [x18, #0x30] rt2==x18");
    CHECK_EQ(read_u64(teb_raw, 0xC0), (teb_va & ~0xFFFFULL) | 0x1234ULL, "movk x18 RMW + cbnz x18");
    CHECK_EQ(regs.v[1].lo, regs.v[0].lo, "simd q [x18] lo");
    CHECK_EQ(regs.v[1].hi, regs.v[0].hi, "simd q [x18] hi");
    CHECK_EQ(regs.x[24], 100ULL, "ldar [x18]");
    CHECK_EQ(regs.x[25], 250ULL, "ldaddal old");
    CHECK_EQ(regs.x[26], 300ULL, "casal match old");
    CHECK_EQ(regs.x[27], 777ULL, "cas mismatch old");
    CHECK_EQ(regs.x[28], 777ULL, "final [x18] after cas");
    CHECK_EQ(regs.x[29], teb_va, "ldr [x18, #0x30] after usleep(5000)");
    CHECK_EQ(regs.x[18], teb_va, "final virtual x18");
    a64jit_thread_destroy(thr);

    // --- Part B: 50ms timer-IRQ busy loop + 4 concurrent threads ---
    // Each thread executes the SAME shared guest code buffer with its OWN TEB!
    // On every iteration: reads [x18, #0x30] (must == x20 = my_teb) and [x18, #0x40]
    // (must == x21 = my_magic), increments counter at [x18, #0x50], and checks
    // cntvct_el0 < deadline (55 ms from start), plus a mid-way usleep(2000) svc.
    a.align(16);
    uint64_t entry_busy = a.pc();
    a.mrs_cntvct_el0(10);        // x10 = start ticks
    a.mrs_cntfrq_el0(11);        // x11 = freq (24 MHz on Apple Silicon)
    a.movz_x(12, 18);            // ~55.5 ms = freq / 18
    a.udiv_x(11, 11, 12);
    a.add_x(10, 10, 11);         // x10 = deadline ticks
    a.movz_x(0, 0);              // x0 = error count
    a.movz_x(1, 0);              // x1 = iteration count

    size_t busy_loop = a.offset();
    a.ldr_x(2, 18, 0x30);        // x2 = [x18 + 0x30] (self ptr)
    a.cmp_x(2, 20);              // compare with expected teb_va
    size_t skip_err1 = a.offset();
    a.b_cond(COND_EQ, 8);
    a.add_imm_x(0, 0, 1);        // err++
    (void)skip_err1;

    a.ldr_x(3, 18, 0x40);        // x3 = [x18 + 0x40] (thread magic)
    a.cmp_x(3, 21);
    a.b_cond(COND_EQ, 8);
    a.add_imm_x(0, 0, 1);        // err++

    a.ldr_x(4, 18, 0x50);        // [x18 + 0x50]++
    a.add_imm_x(4, 4, 1);
    a.str_x(4, 18, 0x50);

    a.add_imm_x(1, 1, 1);        // iter++
    // Every 65536 iterations check cntvct_el0
    a.movz_x(5, 0xFFFF);
    a.and_x(6, 1, 5);
    a.cbnz_x(6, static_cast<int64_t>(busy_loop) - static_cast<int64_t>(a.offset()));

    a.mrs_cntvct_el0(7);
    a.cmp_x(7, 10);
    a.b_cond(COND_LT, static_cast<int64_t>(busy_loop) - static_cast<int64_t>(a.offset()));

    // Trigger one more usleep svc and re-check TEB
    a.svc(0x0010);
    a.ldr_x(2, 18, 0x30);
    a.cmp_x(2, 20);
    a.b_cond(COND_EQ, 8);
    a.add_imm_x(0, 0, 1);
    a.svc(SSN_EXIT);

    constexpr int kThreads = 4;
    std::atomic<int> thread_failures{0};
    std::atomic<uint64_t> total_iters{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            GuestMem t_stack(16384);
            GuestMem t_teb(4096);
            if (!t_stack.ptr || !t_teb.ptr) {
                thread_failures.fetch_add(1);
                return;
            }
            uint64_t my_teb = t_teb.addr();
            uint64_t my_magic = 0x1111111100000000ULL * uint64_t(tid + 1) + 0xABCD0000ULL + uint64_t(tid);
            std::memcpy(t_teb.ptr + 0x30, &my_teb, 8);
            std::memcpy(t_teb.ptr + 0x40, &my_magic, 8);
            uint64_t zero = 0;
            std::memcpy(t_teb.ptr + 0x50, &zero, 8);

            a64jit_thread_t* t = a64jit_thread_create(
                my_teb,
                [](a64jit_thread_t* th, uint16_t ssn, a64jit_regs_t* /*r*/, void* /*ud*/) {
                    if (ssn == 0x0010) {
                        usleep(5000);
                    } else if (ssn == SSN_EXIT) {
                        a64jit_exit_run(th, 0);
                    }
                },
                nullptr, nullptr);
            if (!t) {
                thread_failures.fetch_add(1);
                return;
            }

            a64jit_regs_t r;
            init_regs(r, entry_busy, t_stack.addr(16384 - 64), my_teb);
            r.x[20] = my_teb;
            r.x[21] = my_magic;

            int rcode = a64jit_run(t, &r);
            uint64_t stored_cnt = 0;
            std::memcpy(&stored_cnt, t_teb.ptr + 0x50, 8);
            if (rcode != 0 || r.x[0] != 0 || r.x[1] < 100000 ||
                stored_cnt != r.x[1] || r.x[18] != my_teb) {
                std::fprintf(stderr,
                             "  [FAIL] thread %d: rc=%d errs=%" PRIu64 " iters=%" PRIu64
                             " stored=%" PRIu64 " x18=0x%" PRIx64 " exp=0x%" PRIx64 "\n",
                             tid, rcode, r.x[0], r.x[1], stored_cnt, r.x[18], my_teb);
                thread_failures.fetch_add(1);
            }
            total_iters.fetch_add(r.x[1]);
            a64jit_thread_destroy(t);
        });
    }
    for (auto& w : workers) w.join();

    a64jit_stats_t st{};
    a64jit_get_stats(&st);
    std::printf("    (4 threads x 55ms: %" PRIu64 " total TEB iters, %" PRIu64 " hw-x18 IRQ recoveries)\n",
                total_iters.load(), st.x18_irq_recoveries);
    CHECK_EQ(thread_failures.load(), 0, "concurrent x18 thread failures");
    return true;
}

// ============================================================================
// TEST 3: svc #imm16 100% interception (with x16 = 1 Darwin SYS_exit!)
// ============================================================================
bool test_3_svc_interception() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();

    // First syscall: x16 = 1 (Darwin SYS_exit!), svc #0x0026
    a.movz_x(16, 1);
    a.movz_x(0, 42);
    a.movz_x(1, 0x101);
    a.movz_x(2, 0x202);
    a.movz_x(3, 0x303);
    a.movz_x(4, 0x404);
    a.movz_x(5, 0x505);
    a.movz_x(6, 0x606);
    a.movz_x(7, 0x707);
    uint64_t svc1_pc = a.pc();
    a.svc(0x0026);
    a.mov_x(20, 0); // save return value 1

    // Second syscall: x16 = 1 (Darwin SYS_exit!), svc #0x1042
    a.movz_x(16, 1);
    a.movz_x(0, 0xAA);
    a.movz_x(1, 0xBB);
    a.movz_x(2, 0xCC);
    a.movz_x(3, 0xDD);
    a.movz_x(4, 0xEE);
    a.movz_x(5, 0xFF);
    a.movz_x(6, 0x111);
    a.movz_x(7, 0x222);
    uint64_t svc2_pc = a.pc();
    a.svc(0x1042);
    a.mov_x(21, 0); // save return value 2
    a.svc(SSN_EXIT);

    struct SvcLog {
        struct Record {
            uint16_t ssn;
            uint64_t pc;
            uint64_t x16;
            uint64_t x18;
            uint64_t args[8];
        };
        std::vector<Record> recs;
    } log;

    a64jit_thread_t* thr = a64jit_thread_create(
        teb.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* ud) {
            auto* l = static_cast<SvcLog*>(ud);
            if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 0);
                return;
            }
            SvcLog::Record rec{};
            rec.ssn = ssn;
            rec.pc = r->pc;
            rec.x16 = r->x[16];
            rec.x18 = r->x[18];
            for (int i = 0; i < 8; ++i) rec.args[i] = r->x[i];
            l->recs.push_back(rec);
            if (ssn == 0x0026) {
                r->x[0] = 0xC000000100000026ULL;
            } else if (ssn == 0x1042) {
                r->x[0] = 0x000000001042BEEFULL;
            }
        },
        nullptr, &log);
    CHECK(thr != nullptr, "thread create failed");

    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 0, "svc rc");
    CHECK_EQ(log.recs.size(), 2, "syscall count");

    CHECK_EQ(log.recs[0].ssn, 0x0026, "svc1 ssn");
    CHECK_EQ(log.recs[0].pc, svc1_pc + 4, "svc1 next pc");
    CHECK_EQ(log.recs[0].x16, 1, "svc1 x16");
    CHECK_EQ(log.recs[0].x18, teb.addr(), "svc1 x18");
    CHECK_EQ(log.recs[0].args[0], 42, "svc1 x0");
    CHECK_EQ(log.recs[0].args[1], 0x101, "svc1 x1");
    CHECK_EQ(log.recs[0].args[7], 0x707, "svc1 x7");

    CHECK_EQ(log.recs[1].ssn, 0x1042, "svc2 ssn");
    CHECK_EQ(log.recs[1].pc, svc2_pc + 4, "svc2 next pc");
    CHECK_EQ(log.recs[1].x16, 1, "svc2 x16");
    CHECK_EQ(log.recs[1].args[0], 0xAA, "svc2 x0");
    CHECK_EQ(log.recs[1].args[7], 0x222, "svc2 x7");

    CHECK_EQ(regs.x[20], 0xC000000100000026ULL, "svc1 return value in guest x20");
    CHECK_EQ(regs.x[21], 0x000000001042BEEFULL, "svc2 return value in guest x21");

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 4: Context mutation (NtContinue) & Reentrant nested a64jit_run
//         (KiUserCallbackDispatcher + NtCallbackReturn)
// ============================================================================
bool test_4_context_and_reentrancy() {
    GuestMem code(16384);
    GuestMem stack1(16384);
    GuestMem stack2(16384);
    GuestMem teb1(4096);
    GuestMem teb2(4096);
    GuestMem out_buf(4096);
    CHECK(code.ptr && stack1.ptr && stack2.ptr && teb1.ptr && teb2.ptr && out_buf.ptr, "mmap failed");

    uint64_t teb2_va = teb2.addr();
    std::memcpy(teb2.ptr + 0x30, &teb2_va, 8);

    // --- Part A: NtContinue full context mutation ---
    A64Asm a(code.ptr, code.size);
    uint64_t func_a = a.pc();
    a.svc(0x0043);        // NtContinue -> redirects to func_b!
    a.movz_x(0, 0xBAD);   // MUST NOT EXECUTE!
    a.svc(SSN_EXIT);

    a.align(16);
    uint64_t func_b = a.pc();
    // Immediately capture NZCV before anything modifies flags!
    a.mrs_nzcv(29);       // x29 = mutated NZCV (must be 0xA0000000: N=1, Z=0, C=1, V=0)
    a.ldr_x(30, 18, 0x30);// x30 = [new_teb + 0x30] == teb2_va
    // Store v0..v15 into out_buf (pointer passed in x28)
    for (uint32_t v = 0; v < 16; ++v) {
        a.str_q(v, 28, v * 16);
    }
    a.svc(SSN_EXIT);

    struct NtContCtx {
        uint64_t target_pc;
        uint64_t target_sp;
        uint64_t target_teb;
        uint64_t out_ptr;
    } nt_ctx{func_b, stack2.addr(16384 - 128), teb2_va, out_buf.addr()};

    a64jit_thread_t* thr = a64jit_thread_create(
        teb1.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* ud) {
            auto* c = static_cast<NtContCtx*>(ud);
            if (ssn == 0x0043) {
                r->pc = c->target_pc;
                r->sp = c->target_sp;
                for (int i = 0; i <= 27; ++i) {
                    r->x[i] = 0x5500000000000000ULL | uint64_t(i * 0x1111);
                }
                r->x[18] = c->target_teb;
                r->x[28] = c->out_ptr;
                r->nzcv = 0xA0000000ULL; // N=1, C=1
                for (int v = 0; v < 16; ++v) {
                    r->v[v].lo = 0xF000000000000000ULL + uint64_t(v);
                    r->v[v].hi = 0xE000000000000000ULL + uint64_t(v * 3);
                }
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 42);
            }
        },
        nullptr, &nt_ctx);

    a64jit_regs_t regs;
    init_regs(regs, func_a, stack1.addr(16384 - 64), teb1.addr());
    int rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 42, "NtContinue rc");
    CHECK_EQ(regs.sp, stack2.addr(16384 - 128), "NtContinue sp");
    CHECK_EQ(regs.x[18], teb2_va, "NtContinue x18");
    CHECK_EQ(regs.x[29], 0xA0000000ULL, "NtContinue nzcv");
    CHECK_EQ(regs.x[30], teb2_va, "NtContinue [new_x18+0x30]");
    for (int i = 0; i <= 27; ++i) {
        if (i == 18) continue;
        CHECK_EQ(regs.x[i], 0x5500000000000000ULL | uint64_t(i * 0x1111), "NtContinue x[i]");
    }
    for (int v = 0; v < 16; ++v) {
        a64jit_vreg_t got{};
        std::memcpy(&got, out_buf.ptr + v * 16, 16);
        CHECK_EQ(got.lo, 0xF000000000000000ULL + uint64_t(v), "NtContinue v[i].lo");
        CHECK_EQ(got.hi, 0xE000000000000000ULL + uint64_t(v * 3), "NtContinue v[i].hi");
    }
    a64jit_thread_destroy(thr);

    // --- Part B: 2-level nested reentrant user_callback + NtCallbackReturn ---
    a.align(16);
    uint64_t outer_entry = a.pc();
    // Outer invokes svc 0x0100 (dispatches level-1 callback), then adds x19 + x0
    a.svc(0x0100);
    a.add_x(0, 0, 19);
    a.svc(SSN_EXIT);

    a.align(16);
    uint64_t cb1_entry = a.pc();
    // Level-1 callback: x0 = arg1; calls svc 0x0101 (level-2 callback), adds x0 + x20, returns via svc 0x0102
    a.mov_x(20, 0);
    a.svc(0x0101);
    a.add_x(0, 0, 20);
    a.svc(0x0102); // NtCallbackReturn (level 1 -> exit_run 555)

    a.align(16);
    uint64_t cb2_entry = a.pc();
    // Level-2 callback: x0 = x0 * 3 + 7, returns via svc 0x0103
    a.add_x(1, 0, 0);
    a.add_x(0, 1, 0);
    a.add_imm_x(0, 0, 7);
    a.svc(0x0103); // NtCallbackReturn (level 2 -> exit_run 777)

    struct ReentCtx {
        uint64_t cb1_pc;
        uint64_t cb2_pc;
        uint64_t sp_cb1;
        uint64_t sp_cb2;
        uint64_t teb_va;
        int rc1 = -1;
        int rc2 = -1;
    } rctx{cb1_entry, cb2_entry, stack2.addr(8192 - 64), stack2.addr(16384 - 64), teb1.addr()};

    thr = a64jit_thread_create(
        teb1.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* ud) {
            auto* c = static_cast<ReentCtx*>(ud);
            if (ssn == 0x0100) {
                a64jit_regs_t nr;
                init_regs(nr, c->cb1_pc, c->sp_cb1, c->teb_va);
                nr.x[0] = 1000;
                c->rc1 = a64jit_run(t, &nr);
                r->x[0] = nr.x[0];
            } else if (ssn == 0x0101) {
                a64jit_regs_t nr2;
                init_regs(nr2, c->cb2_pc, c->sp_cb2, c->teb_va);
                nr2.x[0] = 100;
                c->rc2 = a64jit_run(t, &nr2);
                r->x[0] = nr2.x[0];
            } else if (ssn == 0x0102) {
                a64jit_exit_run(t, 555);
            } else if (ssn == 0x0103) {
                a64jit_exit_run(t, 777);
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 123);
            }
        },
        nullptr, &rctx);

    init_regs(regs, outer_entry, stack1.addr(16384 - 64), teb1.addr());
    regs.x[19] = 50000;
    regs.x[25] = 0x123456789ABCDEF0ULL;
    regs.v[10].lo = 0xAAAA5555AAAA5555ULL;
    regs.v[10].hi = 0x5555AAAA5555AAAAULL;

    rc = a64jit_run(thr, &regs);
    CHECK_EQ(rc, 123, "outer reentrant rc");
    CHECK_EQ(rctx.rc1, 555, "level-1 callback rc");
    CHECK_EQ(rctx.rc2, 777, "level-2 callback rc");
    // cb2(100) = 307; cb1(1000) = 1000 + 307 = 1307; outer = 50000 + 1307 = 51307
    CHECK_EQ(regs.x[0], 51307, "nested callback result");
    CHECK_EQ(regs.x[19], 50000, "outer x19 preserved");
    CHECK_EQ(regs.x[25], 0x123456789ABCDEF0ULL, "outer x25 preserved");
    CHECK_EQ(regs.sp, stack1.addr(16384 - 64), "outer sp preserved");
    CHECK_EQ(regs.v[10].lo, 0xAAAA5555AAAA5555ULL, "outer v10.lo preserved");
    CHECK_EQ(regs.v[10].hi, 0x5555AAAA5555AAAAULL, "outer v10.hi preserved");

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 5: PC-relative & Branching & Exact Guest LR
//         ADR, ADRP, LDR literal (X/W/SW/S/D/Q), B, BL, B.cond, CBZ/CBNZ,
//         TBZ/TBNZ, BR, BLR (incl. BLR X30!), RET (x30 & non-x30)
// ============================================================================
bool test_5_pcrel_branch_lr() {
    GuestMem code(32768); // 32 KiB so ADRP crosses 4 KiB page boundaries!
    GuestMem stack(16384);
    GuestMem teb(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

    // Place data constants on page 2 (offset 0x2345) for ADRP test
    uint64_t far_data_va = code.addr(0x2345);
    uint64_t far_val = 0xDEADC0DE1337C0DEULL;
    // Actually align to 8 bytes at 0x2348 so LDR doesn't misalign
    far_data_va = code.addr(0x2348);
    std::memcpy(code.ptr + 0x2348, &far_val, 8);

    // Place literal pool at offset 0x1000 (16-byte aligned)
    uint64_t lit_base = code.addr(0x1000);
    uint64_t lit64_val = 0x0123456789ABCDEFULL;
    uint32_t lit32_val = 0xCAFEBABEu;
    int32_t  lit_neg32 = -12345;
    float    lit_f32   = 3.5f;
    double   lit_f64   = -42.125;
    uint64_t lit_q_lo  = 0x1122334455667788ULL;
    uint64_t lit_q_hi  = 0x99AABBCCDDEEFF00ULL;

    std::memcpy(code.ptr + 0x1000, &lit64_val, 8);
    std::memcpy(code.ptr + 0x1008, &lit32_val, 4);
    std::memcpy(code.ptr + 0x100C, &lit_neg32, 4);
    std::memcpy(code.ptr + 0x1010, &lit_f32, 4);
    std::memcpy(code.ptr + 0x1018, &lit_f64, 8);
    std::memcpy(code.ptr + 0x1020, &lit_q_lo, 8);
    std::memcpy(code.ptr + 0x1028, &lit_q_hi, 8);

    A64Asm a(code.ptr, 0x1000);

    // Callee 1 at offset 0x0800: captures exact guest x30 into x19, returns via RET (x30)
    a.set_offset(0x0800);
    uint64_t callee_bl = a.pc();
    a.mov_x(19, 30);
    a.ret(30);

    // Callee 2 at offset 0x0820: captures exact guest x30 into x20, moves x30->x15, clears x30, returns via RET x15
    a.set_offset(0x0820);
    uint64_t callee_blr = a.pc();
    a.mov_x(20, 30);
    a.mov_x(15, 30);
    a.movz_x(30, 0);
    a.ret(15);

    // Callee 3 at offset 0x0840: called via `BLR X30`, captures x30 into x21, returns via RET
    a.set_offset(0x0840);
    uint64_t callee_blr_x30 = a.pc();
    a.mov_x(21, 30);
    a.ret(30);

    // BR target at offset 0x0860: sets x22 = 0x7777 and jumps back via BR x23
    a.set_offset(0x0860);
    uint64_t br_target = a.pc();
    a.movz_x(22, 0x7777);
    a.br(23);

    // Main test body starting at offset 0x0000
    a.set_offset(0x0000);
    uint64_t entry = a.pc();

    // 1. ADR (forward + backward)
    uint64_t adr_fwd_pc = a.pc();
    a.adr(0, static_cast<int64_t>(lit_base - adr_fwd_pc)); // x0 = lit_base
    uint64_t adr_bwd_pc = a.pc();
    a.adr(1, static_cast<int64_t>(entry - adr_bwd_pc));    // x1 = entry

    // 2. ADRP + ADD across 4K page boundary
    a.adrp_to(2, far_data_va);
    a.add_imm_x(2, 2, static_cast<uint32_t>(far_data_va & 0xFFFu)); // x2 = far_data_va
    a.ldr_x(3, 2, 0);                                               // x3 = far_val

    // 3. LDR literal (X, W, SW, S, D, Q)
    a.ldr_lit_x(4, static_cast<int64_t>((lit_base + 0x00) - a.pc()));
    a.ldr_lit_w(5, static_cast<int64_t>((lit_base + 0x08) - a.pc()));
    a.ldrsw_lit(6, static_cast<int64_t>((lit_base + 0x0C) - a.pc()));
    a.ldr_lit_s(0, static_cast<int64_t>((lit_base + 0x10) - a.pc()));
    a.ldr_lit_d(1, static_cast<int64_t>((lit_base + 0x18) - a.pc()));
    a.ldr_lit_q(2, static_cast<int64_t>((lit_base + 0x20) - a.pc()));

    // 4. B (unconditional forward jump over poison)
    a.b(8);
    a.movz_x(28, 0xBAD); // skipped!

    // 5. B.cond + CBZ/CBNZ + TBZ/TBNZ mask accumulator in x7 (each check sets a bit!)
    a.movz_x(7, 0);
    // CBZ taken (x8 = 0)
    a.movz_x(8, 0);
    a.cbz_x(8, 8);
    a.b(8);
    a.add_imm_x(7, 7, 1u << 0); // bit 0
    // CBNZ taken (x8 = 5)
    a.movz_x(8, 5);
    a.cbnz_x(8, 8);
    a.b(8);
    a.add_imm_x(7, 7, 1u << 1); // bit 1
    // CBZ not taken (x8 = 5)
    a.cbz_w(8, 8);
    a.add_imm_x(7, 7, 1u << 2); // bit 2
    // TBNZ bit 63 taken (x9 = 1ULL << 63)
    a.movz_x(9, 0x8000, 3);
    a.tbnz(9, 63, 8);
    a.b(8);
    a.add_imm_x(7, 7, 1u << 3); // bit 3
    // TBZ bit 0 taken (bit 0 of 1ULL<<63 is 0)
    a.tbz(9, 0, 8);
    a.b(8);
    a.add_imm_x(7, 7, 1u << 4); // bit 4
    // TBNZ bit 31 not taken
    a.tbnz(9, 31, 8);
    a.add_imm_x(7, 7, 1u << 5); // bit 5
    // B.cond GT taken (5 > 3)
    a.movz_x(10, 5);
    a.cmp_imm_x(10, 3);
    a.b_cond(COND_GT, 8);
    a.b(8);
    a.add_imm_x(7, 7, 1u << 6); // bit 6
    // B.cond LT not taken
    a.b_cond(COND_LT, 8);
    a.add_imm_x(7, 7, 1u << 7); // bit 7

    // 6. BL direct call -> assert callee saw EXACT guest PC + 4 in x30!
    uint64_t bl_pc = a.pc();
    a.bl(static_cast<int64_t>(callee_bl - bl_pc));

    // 7. BLR indirect call (via x11) -> assert callee saw EXACT guest PC + 4 in x30!
    a.mov_imm64(11, callee_blr);
    uint64_t blr_pc = a.pc();
    a.blr(11);

    // 8. Edge case: BLR X30 (target register IS X30!)
    a.mov_imm64(30, callee_blr_x30);
    uint64_t blr_x30_pc = a.pc();
    a.blr(30);

    // 9. BR indirect jump + return via BR x23
    size_t adr23_off = a.offset();
    a.nop();              // patched below to: adr x23, after_br
    a.mov_imm64(12, br_target);
    a.br(12);
    size_t after_br_off = a.offset();
    {
        uint32_t imm = static_cast<uint32_t>(after_br_off - adr23_off);
        uint32_t insn = 0x10000000u | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5) | 23u;
        a.patch32(adr23_off, insn);
    }

    // 10. Small backward loop to exercise direct branch chaining
    a.movz_x(24, 100);
    size_t chain_loop = a.offset();
    a.subs_imm_x(24, 24, 1);
    a.b_cond(COND_NE, static_cast<int64_t>(chain_loop) - static_cast<int64_t>(a.offset()));

    a.svc(SSN_EXIT);

    a64jit_reset_stats();
    a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "pcrel rc");
    CHECK_EQ(regs.x[0], lit_base, "ADR forward");
    CHECK_EQ(regs.x[1], entry, "ADR backward");
    CHECK_EQ(regs.x[2], far_data_va, "ADRP + ADD across 4K page");
    CHECK_EQ(regs.x[3], far_val, "LDR from ADRP target");
    CHECK_EQ(regs.x[4], lit64_val, "LDR literal X");
    CHECK_EQ(regs.x[5], lit32_val, "LDR literal W");
    CHECK_EQ(regs.x[6], static_cast<uint64_t>(int64_t(lit_neg32)), "LDRSW literal");

    float got_s0 = 0;
    double got_d1 = 0;
    std::memcpy(&got_s0, &regs.v[0].lo, 4);
    std::memcpy(&got_d1, &regs.v[1].lo, 8);
    CHECK(got_s0 == lit_f32, "LDR literal S mismatch");
    CHECK(got_d1 == lit_f64, "LDR literal D mismatch");
    CHECK_EQ(regs.v[2].lo, lit_q_lo, "LDR literal Q lo");
    CHECK_EQ(regs.v[2].hi, lit_q_hi, "LDR literal Q hi");

    CHECK_EQ(regs.x[28], 0, "B skipped poison");
    CHECK_EQ(regs.x[7], 0xFFULL, "B.cond/CBZ/CBNZ/TBZ/TBNZ mask");
    CHECK_EQ(regs.x[19], bl_pc + 4, "BL exact guest LR (not MAP_JIT!)");
    CHECK_EQ(regs.x[20], blr_pc + 4, "BLR exact guest LR (not MAP_JIT!)");
    CHECK_EQ(regs.x[21], blr_x30_pc + 4, "BLR X30 exact guest LR");
    CHECK_EQ(regs.x[22], 0x7777ULL, "BR indirect jump");
    CHECK_EQ(regs.x[24], 0, "chain loop finished");

    a64jit_stats_t st{};
    a64jit_get_stats(&st);
    CHECK(st.chain_patches > 0, "expected direct branch chaining patches > 0");

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 6: 0x7FFE0000 (KUSER_SHARED_DATA) reads via movz/movk & dynamic ptr
// ============================================================================
bool test_6_kusd_reads() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    GuestMem kusd(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr && kusd.ptr, "mmap failed");

    // Populate realistic Windows KUSER_SHARED_DATA fields
    uint64_t interrupt_time_lo = 0x0011223344556677ULL;
    uint64_t interrupt_time_hi = 0x8899AABBCCDDEEFFULL;
    uint8_t  proc_features[8]  = {1, 0, 1, 1, 0, 1, 0, 1};
    uint16_t test_hword        = 0xBEEFu;
    int32_t  test_neg32        = -42;
    uint64_t qpc_freq          = 24000000ULL;
    uint32_t tick_count        = 0x12345678u;
    uint32_t tick_count_hi     = 0x00000001u;
    uint64_t pre_val           = 0x0F0E0D0C0B0A0908ULL;

    std::memcpy(kusd.ptr + 0x008, &interrupt_time_lo, 8);
    std::memcpy(kusd.ptr + 0x010, &interrupt_time_hi, 8);
    std::memcpy(kusd.ptr + 0x274, proc_features, 8);
    std::memcpy(kusd.ptr + 0x2D0, &test_hword, 2);
    std::memcpy(kusd.ptr + 0x2D4, &test_neg32, 4);
    std::memcpy(kusd.ptr + 0x2F8, &pre_val, 8);
    std::memcpy(kusd.ptr + 0x300, &qpc_freq, 8);
    std::memcpy(kusd.ptr + 0x320, &tick_count, 4);
    std::memcpy(kusd.ptr + 0x324, &tick_count_hi, 4);

    a64jit_set_kusd(kusd.ptr);

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();

    // Part A: via movz x10, #0x7ffe, lsl #16 (exact pointer value must stay 0x7FFE0000!)
    a.movz_x(10, 0x7FFE, 1);     // x10 = 0x7FFE0000
    a.ldr_w(0, 10, 0x320);       // w0 = TickCount (32-bit)
    a.ldr_x(1, 10, 0x300);       // x1 = QpcFrequency (64-bit)
    a.ldrb(2, 10, 0x274);        // w2 = ProcessorFeatures[0] = 1
    a.ldrb(3, 10, 0x275);        // w3 = ProcessorFeatures[1] = 0
    a.ldrb(4, 10, 0x276);        // w4 = ProcessorFeatures[2] = 1
    a.ldrh(5, 10, 0x2D0);        // w5 = 0xBEEF
    a.ldrsw(6, 10, 0x2D4);       // x6 = -42 (sign-extended)

    // LDAR (64-bit and 32-bit)
    a.add_imm_x(11, 10, 0x300);
    a.ldar_x(7, 11);             // x7 = QpcFrequency (24000000)
    a.add_imm_x(12, 10, 0x320);
    a.ldar_w(8, 12);             // w8 = TickCount (0x12345678)

    // LDP from 0x7FFE0008
    a.ldp_x(9, 13, 10, 0x008);   // x9 = interrupt_time_lo, x13 = interrupt_time_hi

    // LDUR (negative offset) & pre/post-index
    a.ldur_x(14, 11, -8);        // [0x7FFE0300 - 8] = pre_val
    a.ldr_pre_x(15, 11, -8);     // x11 = 0x7FFE02F8; x15 = pre_val
    a.ldr_post_w(16, 12, 4);     // w16 = 0x12345678; x12 = 0x7FFE0324
    a.ldr_w(17, 12, 0);          // w17 = tick_count_hi (1)

    // SIMD LDR Q from 0x7FFE0000 + 0x300 (16-byte aligned!)
    a.ldr_q(0, 10, 0x300);
    // Discard load into XZR (Rt == 31): MUST NOT clobber SP!
    a.ldr_x(31, 10, 0x300);

    // Part B: dynamically computed pointer (NOT movz 0x7FFE!)
    a.movz_x(20, 0x3FFF, 1);     // 0x3FFF0000
    a.lsl_imm_x(20, 20, 1);      // 0x7FFE0000
    a.add_imm_x(21, 20, 0x320);
    a.ldr_w(22, 21, 0);          // w22 = 0x12345678
    a.sub_imm_x(21, 21, 0x20);   // 0x7FFE0300
    a.ldr_x(23, 21, 0);          // x23 = 24000000
    a.sub_imm_x(21, 21, 0x8C);   // 0x7FFE0274
    a.ldrb(24, 21, 0);           // w24 = 1

    // Syscall mutates live KUSD TickCount, then guest re-reads it
    a.svc(0x0020);
    a.ldr_w(25, 10, 0x320);      // must read updated TickCount 0x99887766!
    a.svc(SSN_EXIT);

    a64jit_reset_stats();
    a64jit_thread_t* thr = a64jit_thread_create(
        teb.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* /*r*/, void* ud) {
            if (ssn == 0x0020) {
                uint32_t updated = 0x99887766u;
                std::memcpy(static_cast<uint8_t*>(ud) + 0x320, &updated, 4);
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 0);
            }
        },
        nullptr, kusd.ptr);

    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "kusd rc");
    CHECK_EQ(regs.x[10], 0x7FFE0000ULL, "x10 pointer value preserved");
    CHECK_EQ(regs.x[0], tick_count, "TickCount 32-bit");
    CHECK_EQ(regs.x[1], qpc_freq, "QpcFrequency 64-bit");
    CHECK_EQ(regs.x[2], 1, "ProcessorFeatures[0]");
    CHECK_EQ(regs.x[3], 0, "ProcessorFeatures[1]");
    CHECK_EQ(regs.x[4], 1, "ProcessorFeatures[2]");
    CHECK_EQ(regs.x[5], test_hword, "ldrh KUSD");
    CHECK_EQ(regs.x[6], static_cast<uint64_t>(int64_t(test_neg32)), "ldrsw KUSD");
    CHECK_EQ(regs.x[7], qpc_freq, "ldar 64-bit KUSD");
    CHECK_EQ(regs.x[8], tick_count, "ldar 32-bit KUSD");
    CHECK_EQ(regs.x[9], interrupt_time_lo, "ldp[0] KUSD");
    CHECK_EQ(regs.x[13], interrupt_time_hi, "ldp[1] KUSD");
    CHECK_EQ(regs.x[14], pre_val, "ldur KUSD");
    CHECK_EQ(regs.x[15], pre_val, "ldr pre-index val KUSD");
    CHECK_EQ(regs.x[11], 0x7FFE02F8ULL, "ldr pre-index writeback KUSD");
    CHECK_EQ(regs.x[16], tick_count, "ldr post-index val KUSD");
    CHECK_EQ(regs.x[12], 0x7FFE0324ULL, "ldr post-index writeback KUSD");
    CHECK_EQ(regs.x[17], tick_count_hi, "ldr after post-index KUSD");
    CHECK_EQ(regs.v[0].lo, qpc_freq, "ldr q KUSD lo");
    CHECK_EQ(regs.x[22], tick_count, "dynamic ptr TickCount");
    CHECK_EQ(regs.x[23], qpc_freq, "dynamic ptr QpcFrequency");
    CHECK_EQ(regs.x[24], 1, "dynamic ptr ProcessorFeatures[0]");
    CHECK_EQ(regs.x[25], 0x99887766ULL, "live updated KUSD TickCount");
    CHECK_EQ(regs.sp, stack.addr(16384 - 64), "ldr xzr from KUSD did not clobber sp");

    a64jit_thread_destroy(thr);
    a64jit_set_kusd(nullptr);
    return true;
}

// ============================================================================
// TEST 7: W^X + Self-Modifying Code (SMC) / JIT-in-JIT
// ============================================================================
bool test_7_wx_smc() {
    GuestMem code(16384); // PROT_READ | PROT_WRITE ONLY (never PROT_EXEC!)
    GuestMem stack(16384);
    GuestMem teb(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

    A64Asm a(code.ptr, code.size);
    // Caller at 0x0000: calls target at 0x0100 via direct BL (populates direct branch chain!)
    uint64_t caller_pc = a.pc();
    a.bl(0x0100);
    a.svc(SSN_EXIT);

    // Target v1 at 0x0100: returns 0x1111111111111111ULL
    a.set_offset(0x0100);
    uint64_t target_pc = a.pc();
    a.mov_imm64(0, 0x1111111111111111ULL);
    a.ret();

    a64jit_thread_t* thr = a64jit_thread_create(
        teb.addr(),
        [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* /*ud*/) {
            if (ssn == 0x0077) {
                // Guest-requested FlushInstructionCache(addr=x0, size=x1)
                a64jit_invalidate_range(r->x[0], static_cast<size_t>(r->x[1]));
            } else if (ssn == SSN_EXIT) {
                a64jit_exit_run(t, 0);
            }
        },
        nullptr, nullptr);

    // Run twice to ensure direct branch chain caller -> target_v1 is patched AND warm!
    for (int i = 0; i < 2; ++i) {
        a64jit_regs_t regs;
        init_regs(regs, caller_pc, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &regs), 0, "SMC v1 rc");
        CHECK_EQ(regs.x[0], 0x1111111111111111ULL, "SMC v1 result");
    }

    // Overwrite target in-place in RW guest memory with v2 returning 0x2222222222222222ULL
    a.set_offset(0x0100);
    a.mov_imm64(0, 0x2222222222222222ULL);
    a.ret();
    a64jit_invalidate_range(target_pc, 64);

    {
        a64jit_regs_t regs;
        init_regs(regs, caller_pc, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &regs), 0, "SMC v2 rc");
        CHECK_EQ(regs.x[0], 0x2222222222222222ULL, "SMC v2 after invalidate (chain unlinked!)");
    }

    // Part B: Guest-emitted JIT-in-JIT! Guest writes new instructions into [0x0200],
    // calls svc #0x0077 (invalidate), and executes via BLR!
    a.set_offset(0x0300);
    uint64_t jit_in_jit_pc = a.pc();
    uint64_t dyn_buf_va = code.addr(0x0200);
    // Emit `movz x0, #0x3333; movk x0, #0x4444, lsl #16; ret` from inside guest code!
    uint32_t insn0 = 0xD2800000u | (0x3333u << 5) | 0u;
    uint32_t insn1 = 0xF2A00000u | (0x4444u << 5) | 0u;
    uint32_t insn2 = 0xD65F03C0u; // ret

    a.mov_imm64(10, dyn_buf_va);
    a.mov_imm64(11, insn0);
    a.str_w(11, 10, 0);
    a.mov_imm64(11, insn1);
    a.str_w(11, 10, 4);
    a.mov_imm64(11, insn2);
    a.str_w(11, 10, 8);
    a.mov_x(0, 10);
    a.movz_x(1, 64);
    a.svc(0x0077);   // a64jit_invalidate_range(dyn_buf_va, 64)
    a.blr(10);       // execute freshly written guest code!
    a.mov_x(20, 0);

    // Now overwrite dyn_buf_va with `movz x0, #0x7777; ret`, invalidate, re-run!
    uint32_t insn0b = 0xD2800000u | (0x7777u << 5) | 0u;
    a.mov_imm64(11, insn0b);
    a.str_w(11, 10, 0);
    a.mov_imm64(11, insn2);
    a.str_w(11, 10, 4);
    a.mov_x(0, 10);
    a.movz_x(1, 64);
    a.svc(0x0077);
    a.blr(10);
    a.mov_x(21, 0);
    a.svc(SSN_EXIT);

    {
        a64jit_regs_t regs;
        init_regs(regs, jit_in_jit_pc, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &regs), 0, "JIT-in-JIT rc");
        CHECK_EQ(regs.x[20], 0x44443333ULL, "guest-emitted v1");
        CHECK_EQ(regs.x[21], 0x00007777ULL, "guest-emitted v2 after SMC");
    }

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 8: 4 KiB sub-page PAGE_GUARD & mixed-permission 16 KiB host page
// ============================================================================
bool test_8_subpage_guard_and_mixed_prot() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    GuestMem page16k(16384); // Single 16 KiB host page containing 4 x 4 KiB sub-pages!
    CHECK(code.ptr && stack.ptr && teb.ptr && page16k.ptr, "mmap failed");

    uint64_t base = page16k.addr();
    CHECK((base & 0x3FFFULL) == 0, "page16k must be 16 KiB aligned");

    // Pre-populate sentinels in all 4 sub-pages before setting protections
    uint64_t s0 = 0x1000000000000001ULL;
    uint64_t s1 = 0x2000000000000002ULL;
    uint64_t s2 = 0x3000000000000003ULL;
    uint64_t s3 = 0x4000000000000004ULL;
    std::memcpy(page16k.ptr + 0x0000, &s0, 8);
    std::memcpy(page16k.ptr + 0x1010, &s1, 8);
    std::memcpy(page16k.ptr + 0x2008, &s2, 8);
    std::memcpy(page16k.ptr + 0x3000, &s3, 8);

    // Register 16 KiB region and set mixed 4 KiB sub-page permissions:
    //   sub-page 0 (+0x0000): RW
    //   sub-page 1 (+0x1000): PAGE_GUARD | RW
    //   sub-page 2 (+0x2000): RO
    //   sub-page 3 (+0x3000): RW
    CHECK_EQ(a64jit_vm_register(base, 16384, A64JIT_PROT_READ | A64JIT_PROT_WRITE), 0, "vm_register");
    CHECK_EQ(a64jit_vm_protect(base + 0x1000, 4096,
                               A64JIT_PROT_READ | A64JIT_PROT_WRITE | A64JIT_PROT_GUARD),
             0, "vm_protect sub1 GUARD|RW");
    CHECK_EQ(a64jit_vm_protect(base + 0x2000, 4096, A64JIT_PROT_READ), 0, "vm_protect sub2 RO");

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();
    a.mov_imm64(10, base);

    // 1. Sub-page 0 (RW): read + write + readback (while host 16K page is PROT_NONE!)
    a.ldr_x(0, 10, 0x0000);      // x0 = s0
    a.mov_imm64(11, 0xAAAAAAAAAAAAAAAAULL);
    a.str_x(11, 10, 0x0008);
    a.ldr_x(1, 10, 0x0008);      // x1 = 0xAAAA...

    // 2. Sub-page 3 (RW): read + write + readback
    a.add_imm_x(12, 10, 3, 1);   // base + 0x3000 (sh=1 -> <<12)
    a.ldr_x(2, 12, 0x0000);      // x2 = s3
    a.mov_imm64(13, 0xBBBBBBBBBBBBBBBBULL);
    a.str_x(13, 12, 0x0008);
    a.ldr_x(3, 12, 0x0008);      // x3 = 0xBBBB...

    // 3. Sub-page 2 (RO): read succeeds, write triggers STATUS_ACCESS_VIOLATION at exact Guest PC!
    a.add_imm_x(14, 10, 2, 1);   // base + 0x2000
    a.ldr_x(4, 14, 0x0008);      // x4 = s2 (read MUST succeed!)
    a.mov_imm64(15, 0xDEADDEADDEADDEADULL);
    uint64_t fault_ro_pc = a.pc();
    a.str_x(15, 14, 0x0008);     // MUST fault (ACCESS_VIOLATION), handler skips +4!
    a.ldr_x(5, 14, 0x0008);      // x5 = MUST STILL BE s2!

    // 4. Sub-page 1 (PAGE_GUARD | RW): first access triggers one-shot GUARD_PAGE_VIOLATION,
    //    handler returns CONTINUE without advancing PC -> retries and succeeds!
    a.add_imm_x(16, 10, 1, 1);   // base + 0x1000
    uint64_t fault_guard_pc = a.pc();
    a.ldr_x(6, 16, 0x0010);      // MUST fire GUARD_PAGE_VIOLATION once, then retry -> x6 = s1!
    // Second access (write + readback) to sub-page 1 MUST NOT fire GUARD again!
    a.mov_imm64(17, 0xCCCCCCCCCCCCCCCCULL);
    a.str_x(17, 16, 0x0018);
    a.ldr_x(7, 16, 0x0018);      // x7 = 0xCCCC...

    // 5. After GUARD cleared, sub-page 2 (RO) write MUST STILL fault!
    uint64_t fault_ro2_pc = a.pc();
    a.str_x(15, 14, 0x0008);     // MUST fault again!
    a.svc(SSN_EXIT);

    struct ExcEvent {
        uint32_t code;
        uint64_t fault_addr;
        int      is_write;
        int      is_exec;
        uint64_t guest_pc;
        uint64_t x18;
    };
    struct ExcLog {
        std::vector<ExcEvent> events;
    } elog;

    a64jit_thread_t* thr = a64jit_thread_create(
        teb.addr(), default_exit_syscall,
        [](a64jit_thread_t* /*t*/, uint32_t code, uint64_t fault_addr,
           int is_write, int is_exec, a64jit_regs_t* r, void* ud) -> int {
            auto* l = static_cast<ExcLog*>(ud);
            l->events.push_back({code, fault_addr, is_write, is_exec, r->pc, r->x[18]});
            if (code == A64JIT_STATUS_ACCESS_VIOLATION) {
                r->pc += 4; // skip the offending write
                return A64JIT_EXC_CONTINUE;
            }
            if (code == A64JIT_STATUS_GUARD_PAGE_VIOLATION) {
                // One-shot GUARD already cleared; retry instruction!
                return A64JIT_EXC_CONTINUE;
            }
            return A64JIT_EXC_UNHANDLED;
        },
        &elog);

    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "subpage rc");
    CHECK_EQ(regs.x[0], s0, "sub0 read");
    CHECK_EQ(regs.x[1], 0xAAAAAAAAAAAAAAAAULL, "sub0 write+read");
    CHECK_EQ(regs.x[2], s3, "sub3 read");
    CHECK_EQ(regs.x[3], 0xBBBBBBBBBBBBBBBBULL, "sub3 write+read");
    CHECK_EQ(regs.x[4], s2, "sub2 RO read");
    CHECK_EQ(regs.x[5], s2, "sub2 RO untouched after fault");
    CHECK_EQ(regs.x[6], s1, "sub1 GUARD retried read");
    CHECK_EQ(regs.x[7], 0xCCCCCCCCCCCCCCCCULL, "sub1 now RW after one-shot GUARD");

    CHECK_EQ(elog.events.size(), 3, "exact exception count (RO1, GUARD, RO2)");
    // Event 0: RO write violation
    CHECK_EQ(elog.events[0].code, A64JIT_STATUS_ACCESS_VIOLATION, "ev0 ACCESS_VIOLATION");
    CHECK_EQ(elog.events[0].fault_addr, base + 0x2008, "ev0 fault_addr");
    CHECK(elog.events[0].is_write != 0 && elog.events[0].is_exec == 0, "ev0 is_write");
    CHECK_EQ(elog.events[0].guest_pc, fault_ro_pc, "ev0 exact guest PC");
    CHECK_EQ(elog.events[0].x18, teb.addr(), "ev0 x18");

    // Event 1: One-shot GUARD_PAGE_VIOLATION
    CHECK_EQ(elog.events[1].code, A64JIT_STATUS_GUARD_PAGE_VIOLATION, "ev1 GUARD_PAGE_VIOLATION");
    CHECK_EQ(elog.events[1].fault_addr, base + 0x1010, "ev1 fault_addr");
    CHECK_EQ(elog.events[1].guest_pc, fault_guard_pc, "ev1 exact guest PC");
    CHECK_EQ(elog.events[1].x18, teb.addr(), "ev1 x18");

    // Event 2: Second RO write violation (proving RO survived GUARD clear)
    CHECK_EQ(elog.events[2].code, A64JIT_STATUS_ACCESS_VIOLATION, "ev2 ACCESS_VIOLATION");
    CHECK_EQ(elog.events[2].fault_addr, base + 0x2008, "ev2 fault_addr");
    CHECK_EQ(elog.events[2].guest_pc, fault_ro2_pc, "ev2 exact guest PC");

    // Query sub-page 1 protection: GUARD must be cleared!
    uint32_t qprot = 0;
    CHECK_EQ(a64jit_vm_query(base + 0x1000, &qprot), 0, "vm_query sub1");
    CHECK_EQ(qprot, A64JIT_PROT_READ | A64JIT_PROT_WRITE, "sub1 GUARD bit cleared");

    // Upgrade sub-page 2 to RW (now entire 16 KiB page is uniform RW) and verify write succeeds
    CHECK_EQ(a64jit_vm_protect(base + 0x2000, 4096, A64JIT_PROT_READ | A64JIT_PROT_WRITE),
             0, "vm_protect sub2 -> RW");
    a.align(16);
    uint64_t entry2 = a.pc();
    a.mov_imm64(14, base + 0x2000);
    a.mov_imm64(15, 0x5555666677778888ULL);
    a.str_x(15, 14, 0x0008);
    a.ldr_x(8, 14, 0x0008);
    a.svc(SSN_EXIT);

    init_regs(regs, entry2, stack.addr(16384 - 64), teb.addr());
    CHECK_EQ(a64jit_run(thr, &regs), 0, "uniform RW rc");
    CHECK_EQ(regs.x[8], 0x5555666677778888ULL, "sub2 now writable");
    CHECK_EQ(elog.events.size(), 3, "no new exceptions after sub2 -> RW");

    a64jit_vm_unmap(base, 16384);
    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 9: Trapped sysregs (ctr_el0, pmccntr_el0, CurrentEL) & brk #0xF000
// ============================================================================
bool test_9_sysregs_and_brk() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();
    a.mrs_ctr_el0(0);            // x0 = CTR_EL0
    a.mrs_pmccntr_el0(1);        // x1 = PMCCNTR_EL0 (t0)
    a.mrs_current_el(2);         // x2 = CurrentEL (must be 0)

    // Small spin so PMCCNTR_EL0 advances or stays monotonic
    a.movz_x(10, 5000);
    size_t spin = a.offset();
    a.subs_imm_x(10, 10, 1);
    a.b_cond(COND_NE, static_cast<int64_t>(spin) - static_cast<int64_t>(a.offset()));
    a.mrs_pmccntr_el0(3);        // x3 = PMCCNTR_EL0 (t1)

    uint64_t brk1_pc = a.pc();
    a.brk(0xF000);               // Windows __fastfail / ARM64 brk #0xF000
    uint64_t brk2_pc = a.pc();
    a.brk(0xF003);               // Windows __debugbreak / ARM64 brk #0xF003
    a.svc(SSN_EXIT);

    struct BrkLog {
        struct Rec {
            uint32_t code;
            uint64_t imm;
            uint64_t pc;
            uint64_t x18;
        };
        std::vector<Rec> recs;
    } blog;

    a64jit_thread_t* thr = a64jit_thread_create(
        teb.addr(), default_exit_syscall,
        [](a64jit_thread_t* /*t*/, uint32_t code, uint64_t fault_addr,
           int /*is_write*/, int /*is_exec*/, a64jit_regs_t* r, void* ud) -> int {
            auto* l = static_cast<BrkLog*>(ud);
            l->recs.push_back({code, fault_addr, r->pc, r->x[18]});
            if (code == A64JIT_STATUS_BREAKPOINT) {
                if (fault_addr == 0xF000) r->x[5] = 0xBADC0FFEULL;
                if (fault_addr == 0xF003) r->x[6] = 0xDEADBEEFULL;
                r->pc += 4;
                return A64JIT_EXC_CONTINUE;
            }
            return A64JIT_EXC_UNHANDLED;
        },
        &blog);

    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "sysregs+brk rc");
    CHECK(regs.x[0] != 0, "CTR_EL0 must be non-zero");
    CHECK(((regs.x[0] >> 16) & 0xFu) != 0 && (regs.x[0] & 0xFu) != 0,
          "CTR_EL0 DminLine/IminLine must be non-zero");
    CHECK(regs.x[3] >= regs.x[1], "PMCCNTR_EL0 must be monotonic");
    CHECK_EQ(regs.x[2], 0, "CurrentEL must be 0 (EL0)");
    CHECK_EQ(blog.recs.size(), 2, "2 breakpoints delivered");
    CHECK_EQ(blog.recs[0].code, A64JIT_STATUS_BREAKPOINT, "brk1 status");
    CHECK_EQ(blog.recs[0].imm, 0xF000ULL, "brk1 imm16");
    CHECK_EQ(blog.recs[0].pc, brk1_pc, "brk1 exact guest PC");
    CHECK_EQ(blog.recs[0].x18, teb.addr(), "brk1 x18");
    CHECK_EQ(blog.recs[1].code, A64JIT_STATUS_BREAKPOINT, "brk2 status");
    CHECK_EQ(blog.recs[1].imm, 0xF003ULL, "brk2 imm16");
    CHECK_EQ(blog.recs[1].pc, brk2_pc, "brk2 exact guest PC");
    CHECK_EQ(regs.x[5], 0xBADC0FFEULL, "brk1 reg mutation preserved");
    CHECK_EQ(regs.x[6], 0xDEADBEEFULL, "brk2 reg mutation preserved");

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 10: LL/SC (LDXP/STXP, LDXR/STXR, CLREX) across split-page SIGBUS & threads
//          Reproduces Win11 ntdll!RtlInterlockedPopEntrySList livelock!
// ============================================================================
bool test_10_llsc_across_split_page() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    GuestMem hdr_page(16384);   // Uniform RW 16 KiB host page (SLIST_HEADER lives here)
    GuestMem split_page(16384); // Mixed 16 KiB host page: sub-page 0 RW, sub-page 1 NONE!
    CHECK(code.ptr && stack.ptr && teb.ptr && hdr_page.ptr && split_page.ptr, "mmap failed");

    const uint64_t hdr_va   = hdr_page.addr(0);
    const uint64_t node1_va = split_page.addr(0x0040);
    const uint64_t node2_va = split_page.addr(0x0080);
    const uint64_t split_hdr_va = split_page.addr(0x0100);
    const uint64_t single64_va  = hdr_page.addr(0x0100);
    const uint64_t single32_va  = hdr_page.addr(0x0108);
    const uint64_t clrex_va     = hdr_page.addr(0x0110);

    // Initialize SList: hdr -> node1 -> node2 -> 0
    uint64_t init_depth = 0x0001000000000002ULL; // seq=1, depth=2
    std::memcpy(hdr_page.ptr + 0x0000, &init_depth, 8);
    std::memcpy(hdr_page.ptr + 0x0008, &node1_va,   8);
    std::memcpy(split_page.ptr + 0x0040, &node2_va, 8);
    uint64_t zero = 0;
    std::memcpy(split_page.ptr + 0x0080, &zero,     8);

    // Also place a 128-bit pair directly on split_page (sub-page 0 RW)
    uint64_t sh0 = 0xAAAA000000000010ULL, sh1 = 0xBBBB000000000020ULL;
    std::memcpy(split_page.ptr + 0x0100, &sh0, 8);
    std::memcpy(split_page.ptr + 0x0108, &sh1, 8);

    // Single-register targets
    uint64_t s64_init = 0x1122334455667788ULL;
    uint32_t s32_init = 0x12345678u;
    uint64_t clx_init = 0xCAFECAFECAFECAFEULL;
    std::memcpy(hdr_page.ptr + 0x0100, &s64_init, 8);
    std::memcpy(hdr_page.ptr + 0x0108, &s32_init, 4);
    std::memcpy(hdr_page.ptr + 0x0110, &clx_init, 8);

    // Make split_page mixed (sub-page 0 = RW, sub-page 1 = NONE -> host 16K page = PROT_NONE!)
    CHECK_EQ(a64jit_vm_register(split_page.addr(), 16384, A64JIT_PROT_READ | A64JIT_PROT_WRITE),
             0, "vm_register split_page");
    CHECK_EQ(a64jit_vm_protect(split_page.addr(0x1000), 4096, A64JIT_PROT_NONE),
             0, "vm_protect sub1 NONE");

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();

    // Part A: Exact Win11 ntdll!RtlInterlockedPopEntrySList pattern (2 pops across split-page SIGBUS!)
    // Pop 1: hdr (normal RW) -> node1 (split PROT_NONE -> SIGBUS!) -> node2
    a.mov_imm64(0, hdr_va);
    a.movz_x(20, 64); // max retries guard (must succeed in 1 attempt!)
    size_t pop1_loop = a.offset();
    a.subs_imm_x(20, 20, 1);
    size_t pop1_abort_b = a.offset();
    a.b_cond(COND_EQ, 0); // patched -> done
    a.ldxp_x(8, 9, 0);
    size_t pop1_empty_b = a.offset();
    a.cbz_x(9, 0);        // splits basic block, exactly like ntdll!
    a.ldr_x(10, 9, 0);    // <-- SIGBUS on split_page! Must NOT break STXP!
    a.sub_imm_x(8, 8, 1);
    a.stxp_x(11, 8, 10, 0);
    a.cbnz_w(11, static_cast<int64_t>(pop1_loop) - static_cast<int64_t>(a.offset()));
    size_t pop1_done = a.offset();
    a.patch32(pop1_abort_b, A64Asm::enc_b_cond(COND_EQ, static_cast<int64_t>(pop1_done) - static_cast<int64_t>(pop1_abort_b)));
    a.patch32(pop1_empty_b, A64Asm::enc_cbz_x(9, static_cast<int64_t>(pop1_done) - static_cast<int64_t>(pop1_empty_b)));
    a.mov_x(19, 9); // x19 = popped node1_va

    // Part B: LDXP/STLXP directly targeting split_hdr_va (tests CASP on split page!)
    a.mov_imm64(1, split_hdr_va);
    a.movz_x(21, 64);
    size_t sp_loop = a.offset();
    a.subs_imm_x(21, 21, 1);
    size_t sp_abort = a.offset();
    a.b_cond(COND_EQ, 0);
    a.ldaxp_x(8, 9, 1);
    a.add_imm_x(8, 8, 1);
    a.add_imm_x(9, 9, 2);
    a.stlxp_x(11, 8, 9, 1);
    a.cbnz_w(11, static_cast<int64_t>(sp_loop) - static_cast<int64_t>(a.offset()));
    size_t sp_done = a.offset();
    a.patch32(sp_abort, A64Asm::enc_b_cond(COND_EQ, static_cast<int64_t>(sp_done) - static_cast<int64_t>(sp_abort)));

    // Part C: LDXR/STXR (64-bit & 32-bit) with split-page SIGBUS in between
    a.mov_imm64(2, single64_va);
    a.mov_imm64(3, node1_va); // split page
    a.movz_x(22, 64);
    size_t s64_loop = a.offset();
    a.subs_imm_x(22, 22, 1);
    size_t s64_abort = a.offset();
    a.b_cond(COND_EQ, 0);
    a.ldaxr_x(8, 2);
    a.ldr_x(10, 3, 0); // SIGBUS inside LDXR..STXR!
    a.add_imm_x(8, 8, 0x10);
    a.stlxr_x(11, 8, 2);
    a.cbnz_w(11, static_cast<int64_t>(s64_loop) - static_cast<int64_t>(a.offset()));
    size_t s64_done = a.offset();
    a.patch32(s64_abort, A64Asm::enc_b_cond(COND_EQ, static_cast<int64_t>(s64_done) - static_cast<int64_t>(s64_abort)));

    a.mov_imm64(4, single32_va);
    a.movz_x(23, 64);
    size_t s32_loop = a.offset();
    a.subs_imm_x(23, 23, 1);
    size_t s32_abort = a.offset();
    a.b_cond(COND_EQ, 0);
    a.ldxr_w(8, 4);
    a.ldr_x(10, 3, 0); // SIGBUS inside 32-bit LDXR..STXR!
    a.add_imm_x(8, 8, 1);
    a.stxr_w(11, 8, 4);
    a.cbnz_w(11, static_cast<int64_t>(s32_loop) - static_cast<int64_t>(a.offset()));
    size_t s32_done = a.offset();
    a.patch32(s32_abort, A64Asm::enc_b_cond(COND_EQ, static_cast<int64_t>(s32_done) - static_cast<int64_t>(s32_abort)));

    // Part D: CLREX must cause subsequent STXR to fail (Ws == 1) and NOT overwrite memory!
    a.mov_imm64(5, clrex_va);
    a.ldxr_x(8, 5);
    a.clrex();
    a.mov_imm64(9, 0xDEADDEADDEADDEADULL);
    a.stxr_x(24, 9, 5); // w24 MUST be 1, memory MUST stay clx_init!
    a.svc(SSN_EXIT);

    a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "llsc rc");
    CHECK(regs.x[20] > 0, "Part A SList pop did not livelock");
    CHECK_EQ(regs.x[19], node1_va, "Part A popped node1_va");
    uint64_t got_depth = 0, got_head = 0;
    std::memcpy(&got_depth, hdr_page.ptr + 0x0000, 8);
    std::memcpy(&got_head,  hdr_page.ptr + 0x0008, 8);
    CHECK_EQ(got_depth, init_depth - 1, "Part A header depth decremented");
    CHECK_EQ(got_head,  node2_va,       "Part A header head advanced to node2");

    CHECK(regs.x[21] > 0, "Part B split-page LDXP/STLXP did not livelock");
    // Read back via guest (split_page host PTE is PROT_NONE, so read via alias / unprotect)
    CHECK_EQ(a64jit_vm_protect(split_page.addr(0x1000), 4096, A64JIT_PROT_READ | A64JIT_PROT_WRITE),
             0, "restore split_page RW");
    uint64_t got_sh0 = 0, got_sh1 = 0;
    std::memcpy(&got_sh0, split_page.ptr + 0x0100, 8);
    std::memcpy(&got_sh1, split_page.ptr + 0x0108, 8);
    CHECK_EQ(got_sh0, sh0 + 1, "Part B split-page CASP lo");
    CHECK_EQ(got_sh1, sh1 + 2, "Part B split-page CASP hi");

    CHECK(regs.x[22] > 0, "Part C 64-bit LDXR/STLXR across split SIGBUS");
    CHECK(regs.x[23] > 0, "Part C 32-bit LDXR/STXR across split SIGBUS");
    uint64_t got_s64 = 0, got_clx = 0;
    uint32_t got_s32 = 0;
    std::memcpy(&got_s64, hdr_page.ptr + 0x0100, 8);
    std::memcpy(&got_s32, hdr_page.ptr + 0x0108, 4);
    std::memcpy(&got_clx, hdr_page.ptr + 0x0110, 8);
    CHECK_EQ(got_s64, s64_init + 0x10, "Part C 64-bit LDXR/STLXR value");
    CHECK_EQ(got_s32, s32_init + 1,    "Part C 32-bit LDXR/STXR value");
    CHECK_EQ(regs.x[24], 1,            "Part D CLREX caused STXR to fail (Ws == 1)");
    CHECK_EQ(got_clx, clx_init,        "Part D CLREX prevented memory overwrite");

    // Part E: 2-thread concurrent 128-bit LDXP/STLXP increment (10,000 iters/thread) -> exact 20,000!
    a.align(16);
    uint64_t mt_entry = a.pc();
    uint64_t mt_pair_va = hdr_page.addr(0x0200);
    uint64_t z2[2] = {0, 0};
    std::memcpy(hdr_page.ptr + 0x0200, z2, 16);
    a.mov_imm64(0, mt_pair_va);
    a.movz_x(1, 10000);
    size_t mt_outer = a.offset();
    size_t mt_inner = a.offset();
    a.ldaxp_x(8, 9, 0);
    a.add_imm_x(8, 8, 1);
    a.add_imm_x(9, 9, 3);
    a.stlxp_x(11, 8, 9, 0);
    a.cbnz_w(11, static_cast<int64_t>(mt_inner) - static_cast<int64_t>(a.offset()));
    a.subs_imm_x(1, 1, 1);
    a.b_cond(COND_NE, static_cast<int64_t>(mt_outer) - static_cast<int64_t>(a.offset()));
    a.svc(SSN_EXIT);

    std::atomic<bool> mt_ok{true};
    std::thread t1([&]() {
        GuestMem st1(16384), tb1(4096);
        auto* jt = a64jit_thread_create(tb1.addr(), default_exit_syscall, nullptr, nullptr);
        a64jit_regs_t r;
        init_regs(r, mt_entry, st1.addr(16384 - 64), tb1.addr());
        if (a64jit_run(jt, &r) != 0) mt_ok.store(false);
        a64jit_thread_destroy(jt);
    });
    std::thread t2([&]() {
        GuestMem st2(16384), tb2(4096);
        auto* jt = a64jit_thread_create(tb2.addr(), default_exit_syscall, nullptr, nullptr);
        a64jit_regs_t r;
        init_regs(r, mt_entry, st2.addr(16384 - 64), tb2.addr());
        if (a64jit_run(jt, &r) != 0) mt_ok.store(false);
        a64jit_thread_destroy(jt);
    });
    t1.join();
    t2.join();
    CHECK(mt_ok.load(), "Part E 2-thread LDXP/STLXP succeeded");
    uint64_t mt_lo = 0, mt_hi = 0;
    std::memcpy(&mt_lo, hdr_page.ptr + 0x0200, 8);
    std::memcpy(&mt_hi, hdr_page.ptr + 0x0208, 8);
    CHECK_EQ(mt_lo, 20000ULL, "Part E 2-thread atomic pair lo == 20000");
    CHECK_EQ(mt_hi, 60000ULL, "Part E 2-thread atomic pair hi == 60000");

    a64jit_vm_unmap(split_page.addr(), 16384);
    a64jit_thread_destroy(thr);
    return true;
}

// =============================================================================
// TEST 11: Phase 6B WOW64 Virtual 4 GiB Low-VA Window (wow32_base = 1ULL << 39)
// =============================================================================
bool test_11_wow32_low_va_window() {
    constexpr uint64_t kWowBase = 0x8000000000ULL;
    // Map 64 KiB NULL guard at [kWowBase, kWowBase + 0x10000) and 128 KiB RW backing at +0x100000
    void* guard_p = mmap(reinterpret_cast<void*>(kWowBase), 0x10000,
                         PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(guard_p == reinterpret_cast<void*>(kWowBase), "mmap WOW64 NULL guard at 0x80_0000_0000");
    void* data_p = mmap(reinterpret_cast<void*>(kWowBase + 0x100000ULL), 0x20000,
                        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(data_p == reinterpret_cast<void*>(kWowBase + 0x100000ULL), "mmap WOW64 data+code at 0x80_0010_0000");

    auto* host_low = static_cast<uint8_t*>(data_p);
    std::memset(host_low, 0, 0x20000);

    GuestMem code64(16384), high_data(16384), stack64(16384);
    uint64_t high_val_init = 0xCAFEBABE12345678ULL;
    std::memcpy(high_data.ptr + 0x40, &high_val_init, 8);

    // Enable WOW64 low-4GiB window in a64jit
    a64jit_set_wow32_base(kWowBase);

    constexpr uint64_t kLowData  = 0x00100000ULL; // backed at kWowBase + 0x100000
    constexpr uint64_t kLowTeb   = 0x00108000ULL; // WOW64 TEB64+TEB32 < 2 GiB!
    constexpr uint64_t kLowCode  = 0x00110000ULL; // Low-VA ARM64 code (like xtajit.dll < 4 GiB)

    // Pre-populate low memory for register-offset UXTW test at kLowData + 0x200 + 3*4
    uint32_t sib_word = 0xA1B2C3D4u;
    std::memcpy(host_low + 0x200 + 12, &sib_word, 4);
    uint64_t reg_low_val = 0x0102030405060708ULL;
    std::memcpy(host_low + 0x220, &reg_low_val, 8);

    // Part A: 64-bit code exercising ALL low-VA (<4G), high-VA (>=4G), X18 (<2G), SP, atomics, NEON, NZCV
    A64Asm a(code64.ptr, code64.addr());
    // Set known NZCV: N=1, Z=0, C=1, V=0 (0xA0000000) via msr nzcv
    a.mov_imm64(0, 0xA0000000ULL);
    a.msr_nzcv(0);

    // 1. Basic LDR/STR (X, W, H, B, LDUR/STUR) on low-VA kLowData
    a.mov_imm64(0, kLowData);
    a.mov_imm64(1, 0x1122334455667788ULL);
    a.str_x(1, 0, 0x00);
    a.ldr_x(2, 0, 0x00);                 // x2 = 0x1122334455667788
    a.movz_w(3, 0xBEEFu);
    a.strh(3, 0, 0x10);
    a.ldrh(4, 0, 0x10);                  // x4 = 0xBEEF
    a.stur_x(1, 0, 0x20);
    a.ldur_x(5, 0, 0x20);                // x5 = 0x1122334455667788

    // 2. LDP/STP pre-index & post-index on low-VA (MUST keep base reg pure 32-bit!)
    a.mov_imm64(6, kLowData + 0x100);
    a.mov_imm64(7, 0xAAAAAAAAAAAAAAAAULL);
    a.mov_imm64(8, 0xBBBBBBBBBBBBBBBBULL);
    a.stp_pre_x(7, 8, 6, 16);            // stores at +0x110, x6 = kLowData + 0x110
    a.ldp_post_x(9, 10, 6, 16);          // loads from +0x110 -> x9,x10; x6 = kLowData + 0x120

    // 3. LDR/STR pre-index & post-index on low-VA
    a.mov_imm64(11, kLowData + 0x180);
    a.str_pre_x(7, 11, 8);               // stores at +0x188, x11 = kLowData + 0x188
    a.ldr_post_x(12, 11, 8);             // loads from +0x188 -> x12; x11 = kLowData + 0x190

    // 4. Register-offset [0, low_idx], [0, high64_idx], and [base, w_idx, uxtw #2]
    a.movz_x(13, 0);
    a.mov_imm64(14, kLowData + 0x220);
    a.ldr_reg_x(15, 13, 14);             // x15 = [0 + kLowData+0x220] = 0x0102030405060708
    a.mov_imm64(14, high_data.addr(0x40));
    a.ldr_reg_x(16, 13, 14);             // x16 = [0 + high_data+0x40] = 0xCAFEBABE12345678 (MUST NOT redirect!)
    a.mov_imm64(13, kLowData + 0x200);
    a.movz_w(14, 3);
    a.emit32(0xB86E59B1u);               // ldr w17, [x13, w14, uxtw #2] -> x17 = 0xA1B2C3D4

    // 5. Virtual X18 (TEB64/TEB32 < 2 GiB!): STR/LDR [x18, #0x30], MOV x19, x18, STR x18, [x0, #0x80]
    a.mov_imm64(19, 0xFACEFEED99887766ULL);
    a.str_x(19, 18, 0x30);
    a.ldr_x(20, 18, 0x30);               // x20 = 0xFACEFEED99887766
    a.mov_x(19, 18);                     // x19 = kLowTeb (pure < 2 GiB guest VA!)
    a.str_x(18, 0, 0x80);                // [kLowData + 0x80] = kLowTeb

    // 6. LSE Atomics (LDADDAL, CASAL) + LL/SC (LDAXR/STLXR, LDAXP/STLXP) on low-VA kLowData + 0x300
    a.mov_imm64(21, kLowData + 0x300);
    a.movz_x(22, 100);
    a.str_x(22, 21, 0);
    a.movz_x(23, 23);
    a.ldaddal_x(23, 24, 21);             // x24 = old(100), mem = 123
    a.movz_x(22, 123);
    a.movz_x(23, 777);
    a.casal_x(22, 23, 21);               // x22 = old(123), mem = 777
    // LL/SC single
    a.ldaxr_x(25, 21);                   // x25 = 777
    a.add_imm_x(23, 25, 11);             // 788
    a.stlxr_x(26, 23, 21);               // x26 = 0 (success), mem = 788
    // LL/SC pair at kLowData + 0x310
    a.mov_imm64(21, kLowData + 0x310);
    a.movz_x(22, 5);
    a.movz_x(23, 9);
    a.stp_x(22, 23, 21, 0);
    a.ldaxp_x(22, 23, 21);
    a.add_imm_x(22, 22, 10);             // 15
    a.add_imm_x(23, 23, 20);             // 29
    a.stlxp_x(27, 22, 23, 21);           // x27 = 0 (success), mem = (15, 29)

    // 7. NEON ST1/LD1 post-index + STR/LDR Q on low-VA kLowData + 0x400
    a.mov_imm64(21, kLowData + 0x400);
    a.mov_imm64(22, 0x0F1E2D3C4B5A6978ULL);
    a.mov_imm64(23, 0x8796A5B4C3D2E1F0ULL);
    a.stp_x(22, 23, 21, 0);
    a.ldr_q(0, 21, 0);                   // q0 = [kLowData+0x400]
    a.mov_imm64(28, kLowData + 0x420);
    a.emit32(0x4C9F7380u);               // st1 {v0.16b}, [x28], #16 -> x28 = kLowData+0x430
    a.mov_imm64(29, kLowData + 0x420);
    a.emit32(0x4CDF73A1u);               // ld1 {v1.16b}, [x29], #16 -> v1 = v0, x29 = kLowData+0x430

    // 8. 64-bit SP stack access untouched
    a.stp_pre_x(2, 4, 31, -16);
    a.ldp_post_x(22, 23, 31, 16);

    // Capture NZCV (must STILL be 0x80000000!)
    a.mrs_nzcv(30);
    a.svc(SSN_EXIT);

    a64jit_thread_t* thr = a64jit_thread_create(kLowTeb, default_exit_syscall, nullptr, nullptr);
    CHECK(thr != nullptr, "create WOW64 test thread");

    a64jit_regs_t regs;
    init_regs(regs, code64.addr(), stack64.addr(16384 - 64), kLowTeb);
    CHECK(a64jit_run(thr, &regs) == 0, "Part A WOW64 run succeeded");

    CHECK_EQ(regs.x[2],  0x1122334455667788ULL, "WOW64 LDR/STR X");
    CHECK_EQ(regs.x[4],  0xBEEFULL,             "WOW64 LDRH/STRH");
    CHECK_EQ(regs.x[5],  0x1122334455667788ULL, "WOW64 LDUR/STUR X");
    CHECK_EQ(regs.x[6],  kLowData + 0x120ULL,   "WOW64 LDP/STP writeback stays pure 32-bit");
    CHECK_EQ(regs.x[9],  0xAAAAAAAAAAAAAAAAULL, "WOW64 LDP lo");
    CHECK_EQ(regs.x[10], 0xBBBBBBBBBBBBBBBBULL, "WOW64 LDP hi");
    CHECK_EQ(regs.x[11], kLowData + 0x190ULL,   "WOW64 LDR/STR pre/post writeback stays pure 32-bit");
    CHECK_EQ(regs.x[12], 0xAAAAAAAAAAAAAAAAULL, "WOW64 LDR post val");
    CHECK_EQ(regs.x[15], 0x0102030405060708ULL, "WOW64 reg-offset [0, low]");
    CHECK_EQ(regs.x[16], 0xCAFEBABE12345678ULL, "WOW64 reg-offset [0, high64] not redirected");
    CHECK_EQ(regs.x[17], 0xA1B2C3D4ULL,         "WOW64 reg-offset [base, w_idx, uxtw #2]");
    CHECK_EQ(regs.x[19], kLowTeb,               "WOW64 MOV Rd, X18 stays pure <2 GiB");
    CHECK_EQ(regs.x[20], 0xFACEFEED99887766ULL, "WOW64 LDR/STR [X18, #0x30] redirected");
    uint64_t stored_teb = 0;
    std::memcpy(&stored_teb, host_low + 0x80, 8);
    CHECK_EQ(stored_teb, kLowTeb,               "WOW64 STR X18, [low] stores pure <2 GiB");
    CHECK_EQ(regs.x[24], 100ULL,                "WOW64 LDADDAL old");
    CHECK_EQ(regs.x[25], 777ULL,                "WOW64 CASAL -> LDAXR");
    CHECK_EQ(regs.x[26], 0ULL,                  "WOW64 STLXR succeeded");
    CHECK_EQ(regs.x[27], 0ULL,                  "WOW64 STLXP succeeded");
    uint64_t atom_v = 0, pair_lo = 0, pair_hi = 0;
    std::memcpy(&atom_v,  host_low + 0x300, 8);
    std::memcpy(&pair_lo, host_low + 0x310, 8);
    std::memcpy(&pair_hi, host_low + 0x318, 8);
    CHECK_EQ(atom_v,  788ULL,                   "WOW64 final atomic value");
    CHECK_EQ(pair_lo, 15ULL,                    "WOW64 STLXP pair lo");
    CHECK_EQ(pair_hi, 29ULL,                    "WOW64 STLXP pair hi");
    CHECK_EQ(regs.x[28], kLowData + 0x430ULL,   "WOW64 ST1 post-index stays pure 32-bit");
    CHECK_EQ(regs.x[29], kLowData + 0x430ULL,   "WOW64 LD1 post-index stays pure 32-bit");
    CHECK_EQ(regs.v[1].lo, 0x0F1E2D3C4B5A6978ULL, "WOW64 NEON ST1/LD1 lo");
    CHECK_EQ(regs.v[1].hi, 0x8796A5B4C3D2E1F0ULL, "WOW64 NEON ST1/LD1 hi");
    CHECK_EQ(regs.x[22], 0x1122334455667788ULL, "WOW64 64-bit SP stack untouched lo");
    CHECK_EQ(regs.x[23], 0xBEEFULL,             "WOW64 64-bit SP stack untouched hi");
    CHECK_EQ(regs.x[30] & 0xF0000000ULL, 0xA0000000ULL, "WOW64 NZCV 100% preserved");

    // Part B: Executing ARM64 code at < 4 GiB VA (simulating xtajit.dll in [2G, 4G))
    // with PC-relative LDR literal, ADR, BL/RET, AND low-VA (< 2 GiB) SP stack (wow64win.dll)!
    constexpr uint64_t kLowStack = 0x0010C000ULL; // backed at kWowBase + 0x10C000
    A64Asm b(host_low + 0x10000, kLowCode);
    size_t adr_off = b.offset();
    b.adr(0, 48);                        // x0 = kLowCode + 48 (pure < 4 GiB VA!)
    b.ldr_lit_x(1, 48 - 4);              // x1 = *(uint64_t*)(kLowCode + 48)
    b.stp_pre_x(0, 1, 31, -16);          // push onto < 2 GiB SP!
    b.ldr_x(3, 31, 8);                   // x3 = [sp, #8] == x1
    b.ldp_post_x(4, 5, 31, 16);          // pop from < 2 GiB SP -> sp restored to kLowStack!
    b.bl(56 - 20);                       // call helper at kLowCode + 56 -> LR = kLowCode + 24
    b.svc(SSN_EXIT);
    b.nop(); b.nop(); b.nop(); b.nop(); b.nop();
    // +48: 64-bit literal pool constant
    CHECK_EQ(b.offset() - adr_off, 48u, "Part B literal aligned at +48");
    b.emit32(0xCAFEBABEu);
    b.emit32(0xDEADBEEFu);
    // +56: helper function (returns x30 in x2 and adds 1 to x1)
    CHECK_EQ(b.offset() - adr_off, 56u, "Part B helper aligned at +56");
    b.mov_x(2, 30);
    b.add_imm_x(1, 1, 1);
    b.ret();

    init_regs(regs, kLowCode, kLowStack, kLowTeb);
    CHECK(a64jit_run(thr, &regs) == 0, "Part B low-VA code + <2 GiB SP execution succeeded");
    CHECK_EQ(regs.x[0], kLowCode + 48ULL,          "Part B ADR produces pure <4 GiB guest VA");
    CHECK_EQ(regs.x[1], 0xDEADBEEFCAFEBABFULL,     "Part B LDR literal + helper executed");
    CHECK_EQ(regs.x[2], kLowCode + 24ULL,          "Part B BL produces pure <4 GiB guest LR");
    CHECK_EQ(regs.x[3], 0xDEADBEEFCAFEBABEULL,     "Part B <2 GiB SP LDR [sp, #8]");
    CHECK_EQ(regs.x[4], kLowCode + 48ULL,          "Part B <2 GiB SP LDP lo");
    CHECK_EQ(regs.x[5], 0xDEADBEEFCAFEBABEULL,     "Part B <2 GiB SP LDP hi");
    CHECK_EQ(regs.sp,   kLowStack,                 "Part B <2 GiB SP writeback stays pure 32-bit");

    // Part C: NULL (0x0 + 0x10) deref faults cleanly with exact guest FAR = 0x10 & unmodified dest reg!
    struct NullExcState {
        bool hit = false;
        uint32_t code = 0;
        uint64_t far = 0;
        uint64_t x0 = 0;
        uint64_t x1 = 0;
    } nst;
    a64jit_thread_destroy(thr);
    thr = a64jit_thread_create(
        kLowTeb,
        default_exit_syscall,
        [](a64jit_thread_t* t, uint32_t code, uint64_t fault_addr, int, int,
           a64jit_regs_t* r, void* ud) -> int {
            auto* s = static_cast<NullExcState*>(ud);
            s->hit = true;
            s->code = code;
            s->far = fault_addr;
            s->x0 = r->x[0];
            s->x1 = r->x[1];
            a64jit_exit_run(t, 0);
            return A64JIT_EXC_EXIT_RUN;
        },
        &nst);

    GuestMem code_null(4096);
    A64Asm cn(code_null.ptr, code_null.addr());
    cn.movz_x(0, 0);
    cn.mov_imm64(1, 0x123456789ABCDEF0ULL);
    cn.ldr_x(1, 0, 0x10); // MUST fault at guest VA 0x10!
    cn.svc(SSN_EXIT);

    init_regs(regs, code_null.addr(), stack64.addr(16384 - 64), kLowTeb);
    a64jit_run(thr, &regs);
    CHECK(nst.hit, "Part C NULL deref triggered exception callback");
    CHECK_EQ(nst.code, A64JIT_STATUS_ACCESS_VIOLATION, "Part C exception code is ACCESS_VIOLATION");
    CHECK_EQ(nst.far,  0x10ULL,                        "Part C fault_addr unmapped back to 0x10");
    CHECK_EQ(nst.x0,   0ULL,                           "Part C pre-fault x0 == 0");
    CHECK_EQ(nst.x1,   0x123456789ABCDEF0ULL,          "Part C pre-fault dest x1 preserved");

    a64jit_thread_destroy(thr);
    a64jit_set_wow32_base(0);
    munmap(data_p, 0x20000);
    munmap(guard_p, 0x10000);
    return true;
}

// ============================================================================
// TEST 12: Phase 5.5 HW-RAS BL/BLR (incl. BLR X30) + Dynamic Rt==Rn KUSD
// ============================================================================
bool test_12_hw_ras_blr30_and_kusd_rt_eq_rn() {
    GuestMem code(16384);
    GuestMem stack(16384);
    GuestMem teb(4096);
    GuestMem kusd(4096);
    GuestMem heap(4096);
    CHECK(code.ptr && stack.ptr && teb.ptr && kusd.ptr && heap.ptr, "mmap failed");

    // Populate KUSD and normal heap values for Rt==Rn hot-site & fallback verification
    const uint8_t  kusd_b  = 0x5Au;
    const uint32_t kusd_w  = 0x13572468u;
    const uint64_t kusd_x  = 0xCAFEBABE01234567ULL;
    const uint8_t  heap_b  = 0xA5u;
    const uint32_t heap_w  = 0x86427531u;
    const uint64_t heap_x  = 0x76543210DEADBEEFULL;
    std::memcpy(kusd.ptr + 0x384, &kusd_b, 1);
    std::memcpy(kusd.ptr + 0x004, &kusd_w, 4);
    std::memcpy(kusd.ptr + 0x320, &kusd_x, 8);
    std::memcpy(heap.ptr + 0x000, &heap_b, 1);
    std::memcpy(heap.ptr + 0x008, &heap_w, 4);
    std::memcpy(heap.ptr + 0x010, &heap_x, 8);
    a64jit_set_kusd(kusd.ptr);

    A64Asm a(code.ptr, code.size);
    uint64_t entry = a.pc();

    // Part A: Nested BL + BLR X10 + BLR X16 + BLR X17 + BLR X30 (Dart AOT call idiom!)
    // Preserves x16, x17, x0, x1, exact Windows guest LR, and NZCV flags!
    a.mov_imm64(16, 0x1616161616161616ULL);
    a.mov_imm64(17, 0x1717171717171717ULL);
    a.movz_x(0, 0);
    a.mov_imm64(1, 0xA0000000ULL);
    a.msr_nzcv(1);

    // Put helper target into x10, x30 (via x10), and call via BL, BLR X10, BLR X30!
    // Helper is placed at code + 0x200 (intra-page).
    const uint64_t helper_va = code.addr(0x200);
    a.mov_imm64(10, helper_va);
    const uint64_t bl_ret_pc = a.pc() + 4;
    a.bl(static_cast<int64_t>(helper_va) - static_cast<int64_t>(a.pc()));
    a.mov_x(19, 2); // capture guest LR observed by helper

    const uint64_t blr10_ret_pc = a.pc() + 4;
    a.blr(10);
    a.mov_x(20, 2);

    a.mov_x(30, 10); // Dart AOT idiom: target in x30, then `blr x30`!
    const uint64_t blr30_ret_pc = a.pc() + 4;
    a.blr(30);
    a.mov_x(21, 2);

    // Also verify NZCV survived BL/BLR/RET untouched
    a.mrs_nzcv(22);

    // Part B: Dynamic hot-site Rt==Rn KUSD loads (0x39400108 ldrb w8,[x8], 0xb9400108 ldr w8,[x8], 0xf9400108 ldr x8,[x8])
    // Loop 64 times on dynamic (non-movz-0x7FFE) KUSD pointers -> triggers hot-site re-opt on iter 2 -> 0 faults on iters 3..64!
    a.movz_x(11, 0x3FFF, 1);
    a.lsl_imm_x(11, 11, 1); // x11 = 0x7FFE0000 (opaque to static tracker)
    a.movz_x(12, 64);
    a.movz_x(23, 0); // sum of ldrb
    a.movz_x(24, 0); // sum of ldr w
    a.movz_x(25, 0); // last ldr x
    size_t kusd_loop = a.offset();
    a.add_imm_x(8, 11, 0x384);
    a.ldrb(8, 8, 0);  // 0x39400108: ldrb w8, [x8] (Rt == Rn!)
    a.add_x(23, 23, 8);
    a.add_imm_x(8, 11, 0x004);
    a.ldr_w(8, 8, 0); // 0xb9400108: ldr w8, [x8] (Rt == Rn!)
    a.add_x(24, 24, 8);
    a.add_imm_x(8, 11, 0x320);
    a.ldr_x(8, 8, 0); // 0xf9400108: ldr x8, [x8] (Rt == Rn!)
    a.mov_x(25, 8);
    a.subs_imm_x(12, 12, 1);
    a.b_cond(COND_NE, static_cast<int64_t>(kusd_loop) - static_cast<int64_t>(a.offset()));

    // Part C: Re-run the EXACT SAME re-optimized Rt==Rn helper on a NON-KUSD normal heap address!
    // (Must take the guarded fallback cleanly without corrupting x16/x17/NZCV!)
    const uint64_t kusd_fn_va = code.addr(0x300);
    a.mov_imm64(9, kusd_fn_va);
    // Warm up kusd_fn with KUSD pointer 8 times -> re-optimizes with Rt==Rn guard
    a.movz_x(12, 8);
    size_t warm_loop = a.offset();
    a.add_imm_x(8, 11, 0x004);
    a.blr(9);
    a.subs_imm_x(12, 12, 1);
    a.b_cond(COND_NE, static_cast<int64_t>(warm_loop) - static_cast<int64_t>(a.offset()));
    a.mov_x(26, 8); // expected kusd_w

    // Now invoke the SAME re-optimized kusd_fn with heap + 8 (non-KUSD!)
    a.mov_imm64(8, heap.addr(8));
    a.blr(9);
    a.mov_x(27, 8); // expected heap_w!
    a.svc(SSN_EXIT);

    // Helper at +0x200: x0 += 1, x2 = x30 (returns observed guest LR), preserves x16/x17/NZCV!
    {
        A64Asm h(code.ptr + 0x200, code.size - 0x200);
        h.add_imm_x(0, 0, 1);
        h.mov_x(2, 30);
        h.ret();
    }
    // Helper at +0x300: `ldr w8, [x8]; ret` (exact MSBuild hot Rt==Rn KUSD pattern!)
    {
        A64Asm kf(code.ptr + 0x300, code.size - 0x300);
        kf.ldr_w(8, 8, 0);
        kf.ret();
    }

    a64jit_reset_stats();
    a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
    a64jit_regs_t regs;
    init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
    int rc = a64jit_run(thr, &regs);

    CHECK_EQ(rc, 0, "Test 12 rc");
    CHECK_EQ(regs.x[0], 3ULL, "BL + BLR X10 + BLR X30 call count");
    CHECK_EQ(regs.x[16], 0x1616161616161616ULL, "x16 preserved across BL/BLR/BLR X30/Rt==Rn KUSD");
    CHECK_EQ(regs.x[17], 0x1717171717171717ULL, "x17 preserved across BL/BLR/BLR X30/Rt==Rn KUSD");
    CHECK_EQ(regs.x[19], bl_ret_pc,    "HW-RAS BL exact guest LR");
    CHECK_EQ(regs.x[20], blr10_ret_pc, "HW-RAS BLR X10 exact guest LR");
    CHECK_EQ(regs.x[21], blr30_ret_pc, "HW-RAS BLR X30 exact guest LR");
    CHECK_EQ(regs.x[22], 0xA0000000ULL, "NZCV preserved across HW-RAS BL/BLR/BLR X30/RET");
    CHECK_EQ(regs.x[23], uint64_t(kusd_b) * 64ULL, "Rt==Rn KUSD ldrb x64 sum");
    CHECK_EQ(regs.x[24], uint64_t(kusd_w) * 64ULL, "Rt==Rn KUSD ldr w x64 sum");
    CHECK_EQ(regs.x[25], kusd_x,                   "Rt==Rn KUSD ldr x value");
    CHECK_EQ(regs.x[26], uint64_t(kusd_w),         "Rt==Rn hot KUSD function value");
    CHECK_EQ(regs.x[27], uint64_t(heap_w),         "Rt==Rn hot KUSD non-KUSD fallback value");

    a64jit_stats_t st{};
    a64jit_get_stats(&st);
    // 3 loads in Part B (<=2 faults each = 6) + 1 load in Part C (<=2 faults = 2) -> <= 8 total (NOT 200!)
    CHECK(st.kusd_faults <= 10, "Rt==Rn dynamic KUSD re-optimized to 0 faults after warmup");

    a64jit_thread_destroy(thr);
    return true;
}

// ============================================================================
// TEST 13: Phase 7 Q6 — M4 fork() CNTVCT/CNTFRQ normalization, WOW64 high64 +
//          2-spill + Same-Base Run Fusion, Post-Index #0 KUSD (0x78400402),
//          and >16 HW-RAS BL/BLR (incl. BLR X0/X16/X17/X30) in 1 superblock
// ============================================================================
bool test_13_q6_timers_wow64_fusion_kusd_ras() {
    // Part A: Apple M4 XNU fork() 24 MHz vs exec() 1 GHz CNTVCT_EL0/CNTFRQ_EL0/PMCCNTR_EL0!
    {
        GuestMem code(4096);
        GuestMem stack(16384);
        GuestMem teb(4096);
        CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

        A64Asm a(code.ptr, code.size);
        const uint64_t entry = a.pc();
        a.mov_imm64(16, 0x1616161616161616ULL);
        a.mov_imm64(17, 0x1717171717171717ULL);
        a.mov_imm64(3,  0xA0000000ULL);
        a.msr_nzcv(3);
        a.emit32(0xD53BE000u | 0u);  // mrs x0, cntfrq_el0
        a.emit32(0xD53BE040u | 1u);  // mrs x1, cntvct_el0
        a.emit32(0xD53B9D00u | 2u);  // mrs x2, pmccntr_el0
        a.emit32(0xD53BE040u | 16u); // mrs x16, cntvct_el0 (rt == 16!)
        a.mov_x(4, 16);
        a.mov_imm64(16, 0x1616161616161616ULL);
        a.mrs_nzcv(5);
        a.svc(SSN_EXIT);

        a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
        CHECK(thr != nullptr, "timer test thread");
        a64jit_regs_t pregs{};
        init_regs(pregs, entry, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &pregs), 0, "parent timer rc");
        CHECK_EQ(pregs.x[0], 1000000000ULL, "parent CNTFRQ_EL0 == 1 GHz");
        CHECK_EQ(pregs.x[16], 0x1616161616161616ULL, "parent x16 preserved");
        CHECK_EQ(pregs.x[17], 0x1717171717171717ULL, "parent x17 preserved");
        CHECK_EQ(pregs.x[5] & 0xF0000000ULL, 0xA0000000ULL, "parent NZCV preserved");
        CHECK(pregs.x[4] >= pregs.x[1], "parent rt==16 CNTVCT monotonic");

        // Now fork() WITHOUT exec() — on Apple M4 XNU this drops hardware CNTFRQ_EL0 to 24 MHz!
        // Execute the EXACT SAME already-compiled MAP_JIT block inside the forked child!
        int fds[2];
        CHECK(pipe(fds) == 0, "pipe");
        pid_t pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            close(fds[0]);
            a64jit_regs_t cregs{};
            init_regs(cregs, entry, stack.addr(16384 - 64), teb.addr());
            int rc = a64jit_run(thr, &cregs);
            uint64_t out[6] = {
                static_cast<uint64_t>(rc), cregs.x[0], cregs.x[1], cregs.x[2],
                cregs.x[17], cregs.x[5] & 0xF0000000ULL
            };
            ssize_t w = write(fds[1], out, sizeof(out));
            (void)w;
            close(fds[1]);
            _exit(0);
        }
        close(fds[1]);
        uint64_t child_out[6]{};
        ssize_t r = read(fds[0], child_out, sizeof(child_out));
        close(fds[0]);
        int status = 0;
        waitpid(pid, &status, 0);
        CHECK_EQ(r, static_cast<ssize_t>(sizeof(child_out)), "child timer pipe read");
        CHECK_EQ(child_out[0], 0ULL, "child timer rc");
        CHECK_EQ(child_out[1], 1000000000ULL, "forked child CNTFRQ_EL0 == 1 GHz");
        CHECK_EQ(child_out[4], 0x1717171717171717ULL, "forked child x17 preserved");
        CHECK_EQ(child_out[5], 0xA0000000ULL, "forked child NZCV preserved");
        // Child CNTVCT must match parent 1 GHz CNTVCT within [0, 2 seconds] (zero 41.67x skew!)
        CHECK(child_out[2] >= pregs.x[1] && (child_out[2] - pregs.x[1]) < 2000000000ULL,
              "forked child CNTVCT (%" PRIu64 ") matches parent 1 GHz (%" PRIu64 ")",
              child_out[2], pregs.x[1]);
        CHECK(child_out[3] >= pregs.x[2] / 2 && child_out[3] <= pregs.x[2] * 2,
              "forked child PMCCNTR (~4 GHz) matches parent");
        a64jit_thread_destroy(thr);
    }

    // Part B: Post-index #0 KUSD (0x78400402 = `ldrh w2, [x0], #0`, ntdll!wcslen entry!)
    {
        GuestMem code(8192);
        GuestMem stack(16384);
        GuestMem teb(4096);
        GuestMem kusd(4096);
        GuestMem heap(4096);
        CHECK(code.ptr && stack.ptr && teb.ptr && kusd.ptr && heap.ptr, "mmap failed");

        const uint16_t kusd_ch = 0x0043u; // L'C' in NtSystemRoot at 0x7FFE0030
        const uint16_t heap_ch = 0x0058u; // L'X'
        std::memcpy(kusd.ptr + 0x030, &kusd_ch, 2);
        std::memcpy(heap.ptr + 0x030, &heap_ch, 2);
        a64jit_set_kusd(kusd.ptr);

        A64Asm a(code.ptr, code.size);
        const uint64_t entry = a.pc();

        // Static KUSD post-index #0 (0 faults!)
        a.movz_x(0, 0x7FFE, 1);
        a.add_imm_x(0, 0, 0x030);
        a.emit32(0x78400402u); // ldrh w2, [x0], #0
        a.mov_x(19, 2);
        a.mov_x(20, 0);        // x0 must stay 0x7FFE0030

        // Dynamic KUSD post-index #0 loop (32 iters -> <= 2 faults!) + non-KUSD fallback
        const uint64_t wcslen_fn = code.addr(0x200);
        a.mov_imm64(9, wcslen_fn);
        a.movz_x(11, 0x3FFF, 1);
        a.lsl_imm_x(11, 11, 1);
        a.add_imm_x(11, 11, 0x030);
        a.movz_x(12, 32);
        a.movz_x(21, 0);
        size_t lp = a.offset();
        a.mov_x(0, 11);
        a.blr(9);
        a.add_x(21, 21, 2);
        a.subs_imm_x(12, 12, 1);
        a.b_cond(COND_NE, static_cast<int64_t>(lp) - static_cast<int64_t>(a.offset()));
        // Now call the SAME re-optimized helper with normal heap pointer!
        a.mov_imm64(0, heap.addr(0x030));
        a.blr(9);
        a.mov_x(22, 2);
        a.svc(SSN_EXIT);

        {
            A64Asm fn(code.ptr + 0x200, code.size - 0x200);
            fn.emit32(0x78400402u); // ldrh w2, [x0], #0
            fn.ret();
        }

        a64jit_reset_stats();
        a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
        a64jit_regs_t regs{};
        init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &regs), 0, "post-idx #0 KUSD rc");
        CHECK_EQ(regs.x[19], kusd_ch, "static post-idx #0 KUSD value");
        CHECK_EQ(regs.x[20], 0x7FFE0030ULL, "static post-idx #0 Rn unchanged");
        CHECK_EQ(regs.x[21], uint64_t(kusd_ch) * 32ULL, "dynamic post-idx #0 KUSD x32 sum");
        CHECK_EQ(regs.x[22], heap_ch, "dynamic post-idx #0 non-KUSD fallback");
        a64jit_stats_t st{};
        a64jit_get_stats(&st);
        CHECK(st.kusd_faults <= 4, "post-idx #0 KUSD re-optimized (got %" PRIu64 " faults)", st.kusd_faults);
        a64jit_thread_destroy(thr);
        a64jit_set_kusd(nullptr);
    }

    // Part C: WOW64 high64_mask (ADRP+ADD+MOV + invalidation) + Same-Base Run Fusion + Mid-Run Fault
    {
        constexpr uint64_t kWowBase = 0x8000000000ULL;
        constexpr uint64_t kLowData = 0x00200000ULL;
        constexpr uint64_t kLowTeb  = 0x00208000ULL;
        void* data_p = mmap(reinterpret_cast<void*>(kWowBase + kLowData), 0x10000,
                            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        void* guard_p = mmap(reinterpret_cast<void*>(kWowBase), 0x10000,
                             PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        CHECK(data_p == reinterpret_cast<void*>(kWowBase + kLowData), "WOW64 Test 13 data mmap");
        CHECK(guard_p == reinterpret_cast<void*>(kWowBase), "WOW64 Test 13 guard mmap");
        a64jit_set_wow32_base(kWowBase);

        GuestMem code_and_hi(16384); // page 0 = code, page 1 (+0x1000) = high64 data!
        GuestMem stack64(16384);
        CHECK(code_and_hi.ptr && stack64.ptr, "mmap failed");

        uint64_t hi_val0 = 0xABCDEF0123456789ULL;
        uint64_t hi_ptr_to_low = kLowData + 0x100ULL; // < 4 GiB pointer stored inside high64 page!
        std::memcpy(code_and_hi.ptr + 0x1040, &hi_val0, 8);
        std::memcpy(code_and_hi.ptr + 0x1048, &hi_ptr_to_low, 8);

        auto* host_low = static_cast<uint8_t*>(data_p);
        uint64_t low_vals[4] = {0x1111ULL, 0x2222ULL, 0x3333ULL, 0x4444ULL};
        std::memcpy(host_low + 0x100, low_vals, sizeof(low_vals));

        A64Asm a(code_and_hi.ptr, code_and_hi.addr());
        const uint64_t entry = a.pc();
        a.mov_imm64(1, 0xA0000000ULL);
        a.msr_nzcv(1);

        // 1. ADRP -> ADD -> MOV -> high64 1:1 passthrough loads/stores
        a.adrp_to(10, code_and_hi.addr(0x1000));
        a.add_imm_x(10, 10, 0x040);
        a.mov_x(11, 10);
        a.ldr_x(19, 11, 0);              // high64 passthrough -> hi_val0
        // 2. Overwrite x10 by loading a < 4 GiB pointer from [x10, #8] -> MUST clear high64_mask!
        a.ldr_x(10, 10, 8);              // x10 = kLowData + 0x100 (< 4 GiB!)
        a.ldr_x(20, 10, 0);              // MUST redirect! -> 0x1111
        // 3. 32-bit `mov w11, w10` MUST clear high64_mask on x11!
        a.emit32(0x2A0A03EBu);           // mov w11, w10
        a.ldr_x(21, 11, 8);              // MUST redirect! -> 0x2222
        // 4. Same-Base Run Fusion: 4 [x10] loads/stores with intervening ALU ops (no NZCV clobber!)
        a.ldr_x(2, 10, 0);               // 0x1111
        a.ldr_x(3, 10, 8);               // 0x2222
        a.add_x(4, 2, 3);                // 0x3333 (pure ALU inside fused run!)
        a.ldr_x(5, 10, 16);              // 0x3333
        a.eor_x(6, 4, 5);                // 0x0000 (pure ALU inside fused run!)
        a.str_x(4, 10, 24);              // store 0x3333 -> [low+0x118]
        a.ldr_x(22, 10, 24);             // load back 0x3333
        a.mrs_nzcv(23);
        a.svc(SSN_EXIT);

        a64jit_thread_t* thr = a64jit_thread_create(kLowTeb, default_exit_syscall, nullptr, nullptr);
        a64jit_regs_t regs{};
        init_regs(regs, entry, stack64.addr(16384 - 64), kLowTeb);
        CHECK_EQ(a64jit_run(thr, &regs), 0, "WOW64 high64 + fusion rc");
        CHECK_EQ(regs.x[19], hi_val0, "high64 ADRP+ADD+MOV passthrough");
        CHECK_EQ(regs.x[20], 0x1111ULL, "high64 cleared after LDR x10,<low>");
        CHECK_EQ(regs.x[21], 0x2222ULL, "high64 cleared after 32-bit mov w11,w10");
        CHECK_EQ(regs.x[6],  0ULL,      "ALU inside fused run exact");
        CHECK_EQ(regs.x[22], 0x3333ULL, "fused run STR+LDR exact");
        CHECK_EQ(regs.x[23] & 0xF0000000ULL, 0xA0000000ULL, "fused run NZCV preserved");
        a64jit_thread_destroy(thr);

        // 5. Mid-run fault inside a 3-op fused run: op 0 succeeds on low, op 1 faults on NULL-ish?
        //    Use a base pointer 0x00000000 where op 0 is [x10, #0x10] (faults on op 0) AND
        //    base pointer kLowData + 0xFFF8 where op 0 [x10, #0] succeeds and op 1 [x10, #0x100] faults!
        //    Simplest: mmap guard at kWowBase + 0x00210000 (right after data_p) and fault on op 1!
        void* guard2 = mmap(reinterpret_cast<void*>(kWowBase + kLowData + 0x10000), 0x10000,
                            PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        CHECK(guard2 == reinterpret_cast<void*>(kWowBase + kLowData + 0x10000), "guard2 mmap");

        struct MidExc { bool hit = false; uint64_t pc = 0, far = 0, x2 = 0, x3 = 0, x16 = 0; } mex;
        thr = a64jit_thread_create(
            kLowTeb, default_exit_syscall,
            [](a64jit_thread_t* t, uint32_t, uint64_t far, int, int, a64jit_regs_t* r, void* ud) -> int {
                auto* m = static_cast<MidExc*>(ud);
                m->hit = true; m->pc = r->pc; m->far = far;
                m->x2 = r->x[2]; m->x3 = r->x[3]; m->x16 = r->x[16];
                a64jit_exit_run(t, 0);
                return A64JIT_EXC_EXIT_RUN;
            }, &mex);

        GuestMem code_fault(4096);
        A64Asm cf(code_fault.ptr, code_fault.addr());
        const uint64_t f_entry = cf.pc();
        cf.mov_imm64(16, 0xFACEB00C12345678ULL);
        cf.mov_imm64(10, kLowData + 0xFF80ULL); // +0x0 valid, +0x100 in guard2!
        cf.mov_imm64(3,  0xDEADBEEF99999999ULL);
        cf.ldr_x(2, 10, 0);                     // op 0: succeeds
        const uint64_t fault_pc = cf.pc();
        cf.ldr_x(3, 10, 0x100);                 // op 1: FAULTS at kLowData + 0x10080!
        cf.ldr_x(4, 10, 8);                     // op 2: never reached
        cf.svc(SSN_EXIT);

        init_regs(regs, f_entry, stack64.addr(16384 - 64), kLowTeb);
        a64jit_run(thr, &regs);
        CHECK(mex.hit, "mid-run fused fault delivered");
        CHECK_EQ(mex.pc,  fault_pc,                 "mid-run exact faulting guest_pc");
        CHECK_EQ(mex.far, kLowData + 0x10080ULL,    "mid-run exact guest FAR");
        CHECK_EQ(mex.x3,  0xDEADBEEF99999999ULL,    "mid-run pre-fault dest x3 preserved");
        CHECK_EQ(mex.x16, 0xFACEB00C12345678ULL,    "mid-run spilled scratch x16 restored");

        a64jit_thread_destroy(thr);
        a64jit_set_wow32_base(0);
        munmap(guard2, 0x10000);
        munmap(data_p, 0x10000);
        munmap(guard_p, 0x10000);
    }

    // Part D: 24 HW-RAS BL + BLR (X30/X0/X16/X17/X10) calls in ONE superblock (kMaxBlCont=64)
    {
        GuestMem code(8192);
        GuestMem stack(16384);
        GuestMem teb(4096);
        CHECK(code.ptr && stack.ptr && teb.ptr, "mmap failed");

        const uint64_t helper_va = code.addr(0x800);
        {
            A64Asm h(code.ptr + 0x800, code.size - 0x800);
            // x28 += 1, x27 ^= x30 (accumulates hash of all 24 exact guest LRs!)
            h.add_imm_x(28, 28, 1);
            h.eor_x(27, 27, 30);
            h.ret();
        }

        A64Asm a(code.ptr, code.size);
        const uint64_t entry = a.pc();
        a.movz_x(28, 0);
        a.movz_x(27, 0);
        a.mov_imm64(1,  0x1111111111111111ULL);
        a.mov_imm64(10, helper_va);
        a.mov_imm64(16, 0x1616161616161616ULL);
        a.mov_imm64(17, 0x1717171717171717ULL);
        a.mov_imm64(2,  0xA0000000ULL);
        a.msr_nzcv(2);

        uint64_t expected_xor = 0;
        // 16 BLs + 4 BLR X30s + 1 BLR X0 + 1 BLR X16 + 1 BLR X17 + 1 BLR X10 = 24 calls in 1 page!
        for (int i = 0; i < 16; ++i) {
            expected_xor ^= (a.pc() + 4);
            a.bl(static_cast<int64_t>(helper_va) - static_cast<int64_t>(a.pc()));
        }
        for (int i = 0; i < 4; ++i) {
            a.mov_x(30, 10);
            expected_xor ^= (a.pc() + 4);
            a.blr(30);
        }
        a.mov_x(0, 10);
        expected_xor ^= (a.pc() + 4);
        a.blr(0);
        a.mov_x(16, 10);
        expected_xor ^= (a.pc() + 4);
        a.blr(16);
        a.mov_x(17, 10);
        expected_xor ^= (a.pc() + 4);
        a.blr(17);
        expected_xor ^= (a.pc() + 4);
        a.blr(10);
        a.mrs_nzcv(26);
        a.svc(SSN_EXIT);

        a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
        a64jit_regs_t regs{};
        init_regs(regs, entry, stack.addr(16384 - 64), teb.addr());
        CHECK_EQ(a64jit_run(thr, &regs), 0, "24-call HW-RAS rc");
        CHECK_EQ(regs.x[28], 24ULL, "all 24 calls executed");
        CHECK_EQ(regs.x[27], expected_xor, "all 24 exact Windows guest LRs matched");
        CHECK_EQ(regs.x[1],  0x1111111111111111ULL, "x1 untouched across zero-SPILL_X1 BLRs");
        CHECK_EQ(regs.x[0],  helper_va, "x0 preserved across BLR X0");
        CHECK_EQ(regs.x[16], helper_va, "x16 preserved across BLR X16");
        CHECK_EQ(regs.x[17], helper_va, "x17 preserved across BLR X17");
        CHECK_EQ(regs.x[26] & 0xF0000000ULL, 0xA0000000ULL, "NZCV preserved across all 24 BL/BLRs");
        a64jit_thread_destroy(thr);
    }

    return true;
}

// ============================================================================
// TEST 14: .jitcache v4 dirty-page tainting (Edge ntdll hot-patch safety)
// ============================================================================
// Reproduces the Edge msedge_elf.dll sandbox hook scenario:
//   1. Register a canonical RO-exec image for persistent .jitcache v4.
//   2. Translate >=68 clean functions across pages 1..17.
//   3. Make page 0 RWX (a64jit_vm_protect), hot-patch a stub, invalidate,
//      restore page 0 back to RX (a64jit_vm_protect), and execute the hook.
//   4. Persist via a64jit_image_cache_save_all() and verify the saved A64JITC4
//      file contains the clean blocks (>=68) and ZERO blocks from tainted page 0!
bool test_14_jitcache_v4_hotpatch_taint() {
    GuestMem img(128 * 1024);   // 32 x 4 KiB pages (16 KiB aligned)
    GuestMem drv(16384);        // External caller outside img
    GuestMem stack(16384);
    GuestMem teb(4096);
    GuestMem kusd(16384);
    CHECK(img.ptr && drv.ptr && stack.ptr && teb.ptr && kusd.ptr, "mmap failed");

    const uint64_t img_base = img.addr();
    const uint64_t page0_end = img_base + 4096ULL;

    // Emit initial stub on page 0 (+0x0000): movz x0, #0x1111; ret
    {
        A64Asm s0(img.ptr, 4096);
        s0.movz_x(0, 0x1111);
        s0.ret();
    }

    // Emit 72 distinct clean functions on pages 1..18 (4 per 4 KiB page, spaced 64 B apart)
    constexpr int kNumClean = 72;
    uint64_t clean_addrs[kNumClean];
    for (int i = 0; i < kNumClean; ++i) {
        size_t page_idx = 1 + static_cast<size_t>(i / 4);
        size_t off = page_idx * 4096 + static_cast<size_t>(i % 4) * 64;
        clean_addrs[i] = img.addr(off);
        A64Asm fn(img.ptr + off, 64);
        fn.movz_x(0, static_cast<uint16_t>(0x2000 + i));
        fn.ret();
    }

    // Driver block outside img: calls target in x10 via BLR, exits via svc
    A64Asm da(drv.ptr, drv.size);
    const uint64_t drv_entry = da.pc();
    da.blr(10);
    da.svc(SSN_EXIT);

    a64jit_set_kusd(kusd.ptr);
    CHECK_EQ(a64jit_vm_register(img_base, img.size, A64JIT_PROT_READ | A64JIT_PROT_EXEC),
             0, "vm_register img RX");

    char cache_path[256];
    std::snprintf(cache_path, sizeof(cache_path),
                  "/tmp/anynt_test14_v4_%d_%llu.jitcache",
                  static_cast<int>(getpid()),
                  static_cast<unsigned long long>(img_base & 0xFFFFFFULL));

    a64jit_image_origin_t origin{};
    origin.device     = 0x14ULL;
    origin.inode      = static_cast<uint64_t>(getpid()) ^ 0xA6414ULL;
    origin.file_size  = img.size;
    origin.image_size = static_cast<uint32_t>(img.size);

    int loaded = a64jit_image_register_and_load(cache_path, img_base, img.size, &origin);
    CHECK_EQ(loaded, 0, "fresh cache_path loads 0 blocks");

    a64jit_thread_t* thr = a64jit_thread_create(teb.addr(), default_exit_syscall, nullptr, nullptr);
    CHECK(thr != nullptr, "thread_create");

    // 1. Execute all 72 clean functions on pages 1..18
    for (int i = 0; i < kNumClean; ++i) {
        a64jit_regs_t regs{};
        init_regs(regs, drv_entry, stack.addr(16384 - 64), teb.addr());
        regs.x[10] = clean_addrs[i];
        CHECK_EQ(a64jit_run(thr, &regs), 0, "clean fn rc");
        CHECK_EQ(regs.x[0], static_cast<uint64_t>(0x2000 + i), "clean fn return value");
    }

    // 2. Simulate Edge msedge_elf.dll inline hook on page 0: RWX -> overwrite -> invalidate -> RX
    CHECK_EQ(a64jit_vm_protect(img_base, 4096,
                               A64JIT_PROT_READ | A64JIT_PROT_WRITE | A64JIT_PROT_EXEC),
             0, "vm_protect page0 RWX");
    {
        A64Asm sh(img.ptr, 4096);
        sh.movz_x(0, 0xBEEF);
        sh.ret();
    }
    a64jit_invalidate_range(img_base, 64);
    CHECK_EQ(a64jit_vm_protect(img_base, 4096, A64JIT_PROT_READ | A64JIT_PROT_EXEC),
             0, "vm_protect page0 back to RX");

    // Execute the hot-patched stub so its live translated block sits in g_all_buckets!
    {
        a64jit_regs_t regs{};
        init_regs(regs, drv_entry, stack.addr(16384 - 64), teb.addr());
        regs.x[10] = img_base;
        CHECK_EQ(a64jit_run(thr, &regs), 0, "hot-patched stub rc");
        CHECK_EQ(regs.x[0], 0xBEEFULL, "hot-patched stub executed");
    }

    // 3. Persist .jitcache v4 and inspect saved file on disk
    a64jit_image_cache_save_all();

    FILE* fp = std::fopen(cache_path, "rb");
    CHECK(fp != nullptr, "saved .jitcache v4 file must exist");
    if (fp) {
        std::fseek(fp, 0, SEEK_END);
        long fsz = std::ftell(fp);
        std::fseek(fp, 0, SEEK_SET);
        CHECK(fsz >= 168, "saved .jitcache v4 file size");
        std::vector<uint8_t> buf(static_cast<size_t>(fsz));
        CHECK_EQ(std::fread(buf.data(), 1, buf.size(), fp), buf.size(), "read .jitcache");
        std::fclose(fp);

        CHECK(std::memcmp(buf.data(), "A64JITC4", 8) == 0, ".jitcache magic must be A64JITC4");
        uint32_t ver = 0, hsz = 0;
        std::memcpy(&ver, buf.data() + 8, 4);
        std::memcpy(&hsz, buf.data() + 12, 4);
        CHECK_EQ(ver, 4u, ".jitcache version must be 4");

        // Locate canonical_base_va in header to read num_blocks cleanly regardless of padding
        size_t base_off = 0;
        for (size_t off = 16; off + 8 <= hsz; off += 8) {
            uint64_t v = 0;
            std::memcpy(&v, buf.data() + off, 8);
            if (v == img_base) {
                base_off = off;
                break;
            }
        }
        CHECK(base_off != 0, "found canonical_base_va in .jitcache v4 header");
        // After canonical_base_va(8), span(8), kusd(8), wow32(8), ts_tsd(4), ctr(4), ibtc(4), direct_off(4) => +48 is num_blocks
        uint32_t num_blocks = 0;
        std::memcpy(&num_blocks, buf.data() + base_off + 48, 4);
        CHECK(num_blocks >= static_cast<uint32_t>(kNumClean), "all clean blocks saved");

        // SavedBlock: {guest_pc(8), min_guest_pc(8), max_guest_pc_end(8), ...} = 56 bytes
        const size_t blocks_off = (hsz + 15u) & ~15u;
        int poisoned_hits = 0;
        for (uint32_t bi = 0; bi < num_blocks; ++bi) {
            const uint8_t* bp = buf.data() + blocks_off + static_cast<size_t>(bi) * 56u;
            uint64_t gpc = 0, ming = 0, maxg = 0;
            std::memcpy(&gpc,  bp + 0,  8);
            std::memcpy(&ming, bp + 8,  8);
            std::memcpy(&maxg, bp + 16, 8);
            if ((gpc >= img_base && gpc < page0_end) ||
                (ming < page0_end && img_base < maxg)) {
                ++poisoned_hits;
            }
        }
        CHECK_EQ(poisoned_hits, 0, "ZERO blocks from hot-patched tainted page 0 saved to .jitcache v4");
    }

    a64jit_thread_destroy(thr);
    a64jit_vm_unmap(img_base, img.size);
    a64jit_set_kusd(nullptr);
    return true;
}

} // namespace

int main() {
    if (a64jit_global_init() != 0) {
        std::fprintf(stderr, "FATAL: a64jit_global_init() failed\n");
        return 1;
    }

    struct TestCase {
        const char* name;
        bool (*fn)();
    };
    const TestCase tests[] = {
        {"Test 1: Arithmetic, loops, NZCV flags, SIMD NEON (q0..q31), callee-saved", test_1_arith_flags_simd},
        {"Test 2: x18 TEB torture (all ops, atomics, usleep, 50ms IRQ, 4 threads)",  test_2_x18_teb_torture},
        {"Test 3: svc #imm16 100% interception (x16=1 Darwin SYS_exit)",             test_3_svc_interception},
        {"Test 4: Context mutation (NtContinue) & reentrant nested a64jit_run",      test_4_context_and_reentrancy},
        {"Test 5: PC-relative, branching, exact Guest LR (SEH/unwind)",              test_5_pcrel_branch_lr},
        {"Test 6: 0x7FFE0000 (KUSER_SHARED_DATA) reads (movz & dynamic ptr)",        test_6_kusd_reads},
        {"Test 7: W^X + Self-Modifying Code (SMC) / JIT-in-JIT",                     test_7_wx_smc},
        {"Test 8: 4 KiB sub-page PAGE_GUARD & mixed-permission 16 KiB host page",    test_8_subpage_guard_and_mixed_prot},
        {"Test 9: Trapped sysregs (ctr_el0, pmccntr_el0, CurrentEL) & brk #0xF000",  test_9_sysregs_and_brk},
        {"Test 10: LL/SC (LDXP/STXP, LDXR/STXR, CLREX) across split-page SIGBUS",    test_10_llsc_across_split_page},
        {"Test 11: WOW64 virtual 4 GiB low-VA window (0x80_0000_0000, X18, NEON)",   test_11_wow32_low_va_window},
        {"Test 12: Phase 5.5 HW-RAS BL/BLR/BLR X30 & Dynamic Rt==Rn KUSD",           test_12_hw_ras_blr30_and_kusd_rt_eq_rn},
        {"Test 13: Phase 7 Q6 M4 fork() timer norm, WOW64 fusion, KUSD #0, 24x RAS", test_13_q6_timers_wow64_fusion_kusd_ras},
        {"Test 14: .jitcache v4 hot-patch dirty-page protection (A64JITC4)",         test_14_jitcache_v4_hotpatch_taint},
    };

    int passed = 0;
    const int total = static_cast<int>(sizeof(tests) / sizeof(tests[0]));
    std::printf("=== anynt-a64jit Real-Hardware Verification Suite (Apple M4 / macOS arm64) ===\n");
    for (const auto& t : tests) {
        std::printf("[RUN ] %s\n", t.name);
        std::fflush(stdout);
        if (t.fn()) {
            std::printf("[PASS] %s\n", t.name);
            ++passed;
        } else {
            std::printf("[FAIL] %s\n", t.name);
        }
    }

    a64jit_stats_t st{};
    a64jit_get_stats(&st);
    std::printf("\n=== Summary: %d / %d passed ===\n", passed, total);
    std::printf("Stats: blocks_compiled=%" PRIu64 " invalidated=%" PRIu64 " chain_patches=%" PRIu64
                " ibtc_misses=%" PRIu64 " syscalls=%" PRIu64 " kusd_faults=%" PRIu64
                " guard_faults=%" PRIu64 " split_emuls=%" PRIu64 " x18_irq_rec=%" PRIu64 "\n",
                st.blocks_compiled, st.blocks_invalidated, st.chain_patches,
                st.ibtc_misses, st.syscalls, st.kusd_faults,
                st.guard_faults, st.split_page_emulations, st.x18_irq_recoveries);

    return (passed == total && g_failures == 0) ? 0 : 1;
}
