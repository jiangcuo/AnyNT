#include "../a64jit.h"

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

namespace {

static constexpr uint16_t SSN_EXIT = 0xFFFFu;

static double now_sec() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

struct GuestMem {
    uint8_t* ptr = nullptr;
    size_t   size = 0;

    explicit GuestMem(size_t bytes) {
        size = (bytes + 16383u) & ~16383u;
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) {
            ptr = static_cast<uint8_t*>(p);
            std::memset(ptr, 0, size);
        }
    }
    ~GuestMem() {
        if (ptr) munmap(ptr, size);
    }
    uint64_t addr(size_t off = 0) const { return reinterpret_cast<uint64_t>(ptr + off); }
};

// Native MAP_JIT page so native baseline runs the EXACT same ARM64 machine code!
struct NativeExec {
    uint8_t* ptr = nullptr;
    size_t   size = 0;

    explicit NativeExec(size_t bytes) {
        size = (bytes + 16383u) & ~16383u;
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
        if (p != MAP_FAILED) ptr = static_cast<uint8_t*>(p);
    }
    ~NativeExec() {
        if (ptr) munmap(ptr, size);
    }

    void copy_and_publish(const void* src, size_t len) {
        pthread_jit_write_protect_np(0);
        std::memcpy(ptr, src, len);
        sys_icache_invalidate(ptr, len);
        pthread_jit_write_protect_np(1);
    }
};

class MiniAsm {
public:
    MiniAsm(uint8_t* base, size_t cap) : base_(base), cap_(cap), pos_(0) {}
    size_t   offset() const { return pos_; }
    uint64_t pc() const { return reinterpret_cast<uint64_t>(base_ + pos_); }
    void     emit(uint32_t insn) {
        if (pos_ + 4 > cap_) std::abort();
        std::memcpy(base_ + pos_, &insn, 4);
        pos_ += 4;
    }
    void movz_x(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit(0xD2800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void movk_x(uint32_t rd, uint16_t imm16, uint32_t hw = 0) {
        emit(0xF2800000u | (hw << 21) | (uint32_t(imm16) << 5) | (rd & 31));
    }
    void mov_imm64(uint32_t rd, uint64_t val) {
        movz_x(rd, uint16_t(val & 0xFFFFu), 0);
        if ((val >> 16) & 0xFFFFu) movk_x(rd, uint16_t((val >> 16) & 0xFFFFu), 1);
        if ((val >> 32) & 0xFFFFu) movk_x(rd, uint16_t((val >> 32) & 0xFFFFu), 2);
        if ((val >> 48) & 0xFFFFu) movk_x(rd, uint16_t((val >> 48) & 0xFFFFu), 3);
    }
    void add_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12) {
        emit(0x91000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void sub_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12) {
        emit(0xD1000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void subs_imm_x(uint32_t rd, uint32_t rn, uint32_t imm12) {
        emit(0xF1000000u | ((imm12 & 0xFFFu) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void add_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit(0x8B000000u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void eor_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift_type = 0, uint32_t imm6 = 0) {
        emit(0xCA000000u | ((shift_type & 3) << 22) | ((rm & 31) << 16) |
             ((imm6 & 63) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    void mul_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit(0x9B007C00u | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }
    void mov_x(uint32_t rd, uint32_t rm) {
        emit(0xAA0003E0u | ((rm & 31) << 16) | (rd & 31));
    }
    void cmp_imm_x(uint32_t rn, uint32_t imm12) { subs_imm_x(31, rn, imm12); }
    void b_cond(uint32_t cond, int64_t off) {
        emit(0x54000000u | ((static_cast<uint32_t>(off >> 2) & 0x7FFFFu) << 5) | (cond & 15));
    }
    void bl(int64_t off) {
        emit(0x94000000u | (static_cast<uint32_t>(off >> 2) & 0x03FFFFFFu));
    }
    void ret() { emit(0xD65F03C0u); }
    void svc(uint16_t imm16) { emit(0xD4000001u | (uint32_t(imm16) << 5)); }
    void ldr_x(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit(0xF9400000u | (((uoff >> 3) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void str_x(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit(0xF9000000u | (((uoff >> 3) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void ldr_w(uint32_t rt, uint32_t rn, uint32_t uoff = 0) {
        emit(0xB9400000u | (((uoff >> 2) & 0xFFFu) << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    void stp_pre_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit(0xA9800000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void ldp_post_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t soff) {
        uint32_t imm7 = static_cast<uint32_t>(soff >> 3) & 0x7Fu;
        emit(0xA8C00000u | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31));
    }
    void fadd_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit(0x4E20D400u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void fmul_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit(0x6E20DC00u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void add_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit(0x4EA08400u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }
    void eor_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
        emit(0x6E201C00u | ((vm & 31) << 16) | ((vn & 31) << 5) | (vd & 31));
    }

    void fmov_4s_1(uint32_t vd) {
        // fmov vD.4s, #1.0  (Q=1, op=0, cmode=1111, o2=0, a=0, b=1, c=1, defgh=10000 -> 0x4F03F400 | vd)
        // Use movi vD.4s, #1 (0x4F000420 | vd) + ucvtf vD.4s, vD.4s (0x6E21D800 | vd<<5 | vd)
        emit(0x4F000420u | (vd & 31));
        emit(0x6E21D800u | ((vd & 31) << 5) | (vd & 31));
    }
    void movi_4s(uint32_t vd, uint8_t imm8) {
        uint32_t abc = (imm8 >> 5) & 7u;
        uint32_t defgh = imm8 & 0x1Fu;
        emit(0x4F000400u | (abc << 16) | (defgh << 5) | (vd & 31));
    }

private:
    uint8_t* base_;
    size_t   cap_;
    size_t   pos_;
};

static void exit_only_svc(a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* /*r*/, void* /*ud*/) {
    if (ssn == SSN_EXIT) a64jit_exit_run(t, 0);
}

// Build pure integer compute kernel: x0 = iters -> returns hash in x0
static size_t emit_int_kernel(uint8_t* buf, size_t cap, bool use_svc_exit) {
    MiniAsm a(buf, cap);
    a.mov_x(1, 0); // x1 = counter
    a.mov_imm64(0, 0x123456789ABCDEF1ULL);
    a.mov_imm64(2, 0x9E3779B97F4A7C15ULL);
    size_t loop = a.offset();
    // 6-insn compute body (xorshift + mul + add)
    a.eor_x(0, 0, 0, 0, 13); // eor x0, x0, x0, lsl #13
    a.eor_x(0, 0, 0, 1, 7);  // eor x0, x0, x0, lsr #7
    a.eor_x(0, 0, 0, 0, 17); // eor x0, x0, x0, lsl #17
    a.mul_x(3, 0, 2);
    a.add_x(0, 0, 3);
    a.subs_imm_x(1, 1, 1);
    a.b_cond(1 /*NE*/, static_cast<int64_t>(loop) - static_cast<int64_t>(a.offset()));
    if (use_svc_exit) a.svc(SSN_EXIT); else a.ret();
    return a.offset();
}

// Build pure SIMD NEON compute kernel: x0 = iters
static size_t emit_simd_kernel(uint8_t* buf, size_t cap, bool use_svc_exit) {
    MiniAsm a(buf, cap);
    a.mov_x(1, 0);
    // Initialize v0..v7 deterministically so native and JIT never hit denormals/NaNs
    a.fmov_4s_1(0);
    a.fmov_4s_1(1);
    a.fmov_4s_1(2);
    a.fmov_4s_1(3);
    a.movi_4s(4, 1);
    a.movi_4s(5, 3);
    a.movi_4s(6, 0x55);
    a.movi_4s(7, 0x33);
    size_t loop = a.offset();
    a.fadd_4s(0, 0, 1);
    a.fmul_4s(2, 2, 3);
    a.add_4s(4, 4, 5);
    a.eor_16b(6, 6, 7);
    a.fadd_4s(0, 0, 2);
    a.add_4s(4, 4, 6);
    a.subs_imm_x(1, 1, 1);
    a.b_cond(1 /*NE*/, static_cast<int64_t>(loop) - static_cast<int64_t>(a.offset()));
    if (use_svc_exit) a.svc(SSN_EXIT); else a.ret();
    return a.offset();
}

// Build recursive Fibonacci(n) kernel: x0 = n -> returns fib(n) in x0
static size_t emit_fib_kernel(uint8_t* buf, size_t cap, bool use_svc_exit) {
    MiniAsm c(buf, cap);
    c.stp_pre_x(29, 30, 31, -16); // 0
    c.bl(12);                     // 4 -> 16
    c.ldp_post_x(29, 30, 31, 16); // 8
    if (use_svc_exit) c.svc(SSN_EXIT); else c.ret(); // 12

    // fib(x0) at offset 16:
    c.cmp_imm_x(0, 1);            // 16
    c.b_cond(13 /*LE*/, 48);      // 20 -> ret at 68
    c.stp_pre_x(29, 30, 31, -16); // 24
    c.stp_pre_x(19, 20, 31, -16); // 28
    c.mov_x(19, 0);               // 32
    c.sub_imm_x(0, 19, 1);        // 36
    c.bl(-24);                    // 40 -> 16
    c.mov_x(20, 0);               // 44
    c.sub_imm_x(0, 19, 2);        // 48
    c.bl(-36);                    // 52 -> 16
    c.add_x(0, 0, 20);            // 56
    c.ldp_post_x(19, 20, 31, 16); // 60
    c.ldp_post_x(29, 30, 31, 16); // 64
    c.ret();                      // 68
    return c.offset();
}

// Build TEB-heavy access loop: base register is `teb_reg` (18 for JIT, 9 for native!)
// x0 = iters, x1 = teb_va (for native, moved into x9; for JIT already in x18!)
static size_t emit_teb_kernel(uint8_t* buf, size_t cap, uint32_t teb_reg, bool use_svc_exit) {
    MiniAsm a(buf, cap);
    if (teb_reg != 18) a.mov_x(teb_reg, 1);
    a.mov_x(2, 0); // iters
    a.movz_x(0, 0);
    size_t loop = a.offset();
    // 3 TEB accesses per iteration (typical Windows TLS / GetLastError / NtCurrentTeb pattern)
    a.ldr_x(3, teb_reg, 0x30);
    a.ldr_x(4, teb_reg, 0x48);
    a.add_x(4, 4, 3);
    a.str_x(4, teb_reg, 0x50);
    a.add_x(0, 0, 4);
    a.subs_imm_x(2, 2, 1);
    a.b_cond(1 /*NE*/, static_cast<int64_t>(loop) - static_cast<int64_t>(a.offset()));
    if (use_svc_exit) a.svc(SSN_EXIT); else a.ret();
    return a.offset();
}

} // namespace

int main() {
    if (a64jit_global_init() != 0) {
        std::fprintf(stderr, "FATAL: a64jit_global_init() failed\n");
        return 1;
    }

    GuestMem stack(65536);
    GuestMem teb(4096);
    GuestMem kusd(4096);
    GuestMem g_int(4096), g_simd(4096), g_fib(4096), g_teb(4096), g_svc(4096), g_kusd(4096);
    NativeExec n_int(4096), n_simd(4096), n_fib(4096), n_teb(4096);

    uint64_t teb_va = teb.addr();
    std::memcpy(teb.ptr + 0x30, &teb_va, 8);
    uint64_t magic = 0x12345ULL;
    std::memcpy(teb.ptr + 0x48, &magic, 8);

    uint64_t qpc_freq = 24000000ULL;
    uint32_t tick_cnt = 0x12345678u;
    std::memcpy(kusd.ptr + 0x300, &qpc_freq, 8);
    std::memcpy(kusd.ptr + 0x320, &tick_cnt, 4);
    a64jit_set_kusd(kusd.ptr);

    // Emit native & guest kernels (identical instruction streams!)
    {
        uint8_t tmp[4096];
        size_t len;
        len = emit_int_kernel(tmp, sizeof(tmp), false);
        n_int.copy_and_publish(tmp, len);
        emit_int_kernel(g_int.ptr, g_int.size, true);

        len = emit_simd_kernel(tmp, sizeof(tmp), false);
        n_simd.copy_and_publish(tmp, len);
        emit_simd_kernel(g_simd.ptr, g_simd.size, true);

        len = emit_fib_kernel(tmp, sizeof(tmp), false);
        n_fib.copy_and_publish(tmp, len);
        emit_fib_kernel(g_fib.ptr, g_fib.size, true);

        len = emit_teb_kernel(tmp, sizeof(tmp), 9, false);
        n_teb.copy_and_publish(tmp, len);
        emit_teb_kernel(g_teb.ptr, g_teb.size, 18, true);
    }

    // Emit svc benchmark kernel: x0 = iters, loops calling svc #0x0026
    {
        MiniAsm a(g_svc.ptr, g_svc.size);
        a.mov_x(19, 0);
        a.movz_x(0, 0);
        size_t loop = a.offset();
        a.svc(0x0026);
        a.subs_imm_x(19, 19, 1);
        a.b_cond(1 /*NE*/, static_cast<int64_t>(loop) - static_cast<int64_t>(a.offset()));
        a.svc(SSN_EXIT);
    }

    // Emit 0x7FFE0000 KUSD read benchmark kernel: x0 = iters, reads TickCount & QpcFrequency
    {
        MiniAsm a(g_kusd.ptr, g_kusd.size);
        a.mov_x(1, 0);
        a.movz_x(10, 0x7FFE, 1);
        a.movz_x(0, 0);
        size_t loop = a.offset();
        a.ldr_w(2, 10, 0x320);
        a.ldr_x(3, 10, 0x300);
        a.add_x(0, 0, 2);
        a.add_x(0, 0, 3);
        a.subs_imm_x(1, 1, 1);
        a.b_cond(1 /*NE*/, static_cast<int64_t>(loop) - static_cast<int64_t>(a.offset()));
        a.svc(SSN_EXIT);
    }

    std::printf("=== anynt-a64jit Apple M4 Benchmark Suite (Native ARM64 vs anynt-a64jit) ===\n\n");

    a64jit_thread_t* thr = a64jit_thread_create(teb_va, exit_only_svc, nullptr, nullptr);
    auto run_jit = [&](uint64_t pc, uint64_t arg0) -> uint64_t {
        a64jit_regs_t r{};
        r.pc = pc;
        r.sp = stack.addr(stack.size - 128);
        r.x[0] = arg0;
        r.x[18] = teb_va;
        a64jit_run(thr, &r);
        return r.x[0];
    };

    // ------------------------------------------------------------------------
    // Benchmark 1a: Pure Integer Compute Loop
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kIters = 100'000'000ULL;
        auto fn_nat = reinterpret_cast<uint64_t (*)(uint64_t)>(n_int.ptr);

        // Warmup
        (void)fn_nat(10000);
        (void)run_jit(g_int.addr(), 10000);

        double t0 = now_sec();
        uint64_t r_nat = fn_nat(kIters);
        double t_nat = now_sec() - t0;

        double t1 = now_sec();
        uint64_t r_jit = run_jit(g_int.addr(), kIters);
        double t_jit = now_sec() - t1;

        double pct = (t_nat / t_jit) * 100.0;
        std::printf("[1a] Pure Integer Compute (100M iters):\n");
        std::printf("     Native : %7.2f ms (%.2f ns/iter)  [res=0x%016" PRIx64 "]\n",
                    t_nat * 1e3, t_nat * 1e9 / kIters, r_nat);
        std::printf("     a64jit : %7.2f ms (%.2f ns/iter)  [res=0x%016" PRIx64 "]\n",
                    t_jit * 1e3, t_jit * 1e9 / kIters, r_jit);
        std::printf("     Speed  : %6.2f%% of native (target >= 85%%)%s\n\n",
                    pct, (r_nat == r_jit ? "" : "  [MISMATCH!]"));
    }

    // ------------------------------------------------------------------------
    // Benchmark 1b: Pure SIMD NEON Compute Loop
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kIters = 100'000'000ULL;
        auto fn_nat = reinterpret_cast<uint64_t (*)(uint64_t)>(n_simd.ptr);

        (void)fn_nat(10000);
        (void)run_jit(g_simd.addr(), 10000);

        double t0 = now_sec();
        (void)fn_nat(kIters);
        double t_nat = now_sec() - t0;

        double t1 = now_sec();
        (void)run_jit(g_simd.addr(), kIters);
        double t_jit = now_sec() - t1;

        double pct = (t_nat / t_jit) * 100.0;
        std::printf("[1b] Pure SIMD NEON Compute (100M iters):\n");
        std::printf("     Native : %7.2f ms (%.2f ns/iter)\n", t_nat * 1e3, t_nat * 1e9 / kIters);
        std::printf("     a64jit : %7.2f ms (%.2f ns/iter)\n", t_jit * 1e3, t_jit * 1e9 / kIters);
        std::printf("     Speed  : %6.2f%% of native (target >= 85%%)\n\n", pct);
    }

    // ------------------------------------------------------------------------
    // Benchmark 2: BL+RET Heavy Recursion (Fibonacci(32) = 7,049,155 calls!)
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kFibN = 32;
        constexpr uint64_t kCalls = 7'049'155ULL; // 2*fib(33) - 1
        auto fn_nat = reinterpret_cast<uint64_t (*)(uint64_t)>(n_fib.ptr);

        (void)fn_nat(10);
        (void)run_jit(g_fib.addr(), 10);
        a64jit_reset_stats();

        double t0 = now_sec();
        uint64_t r_nat = fn_nat(kFibN);
        double t_nat = now_sec() - t0;

        double t1 = now_sec();
        uint64_t r_jit = run_jit(g_fib.addr(), kFibN);
        double t_jit = now_sec() - t1;

        a64jit_stats_t st{};
        a64jit_get_stats(&st);
        double pct = (t_nat / t_jit) * 100.0;
        std::printf("[2 ] BL+RET Heavy Recursion fib(%llu) (%" PRIu64 " calls):\n",
                    (unsigned long long)kFibN, kCalls);
        std::printf("     Native : %7.2f ms (%.2f ns/call)  [fib=%" PRIu64 "]\n",
                    t_nat * 1e3, t_nat * 1e9 / kCalls, r_nat);
        std::printf("     a64jit : %7.2f ms (%.2f ns/call)  [fib=%" PRIu64 ", ibtc_misses=%" PRIu64 "]\n",
                    t_jit * 1e3, t_jit * 1e9 / kCalls, r_jit, st.ibtc_misses);
        std::printf("     Speed  : %6.2f%% of native (IBTC overhead: +%.2f ns/RET)%s\n\n",
                    pct, (t_jit - t_nat) * 1e9 / kCalls, (r_nat == r_jit ? "" : " [MISMATCH!]"));
    }

    // ------------------------------------------------------------------------
    // Benchmark 3: x18-Heavy TEB Access Loop (3 accesses/iter x 20M iters = 60M ops)
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kIters = 20'000'000ULL;
        constexpr uint64_t kAccesses = kIters * 3ULL;
        auto fn_nat = reinterpret_cast<uint64_t (*)(uint64_t, uint64_t)>(n_teb.ptr);

        (void)fn_nat(10000, teb_va);
        (void)run_jit(g_teb.addr(), 10000);
        a64jit_reset_stats();

        double t0 = now_sec();
        uint64_t r_nat = fn_nat(kIters, teb_va);
        double t_nat = now_sec() - t0;

        double t1 = now_sec();
        uint64_t r_jit = run_jit(g_teb.addr(), kIters);
        double t_jit = now_sec() - t1;

        a64jit_stats_t st{};
        a64jit_get_stats(&st);
        double pct = (t_nat / t_jit) * 100.0;
        std::printf("[3 ] x18-Heavy TEB Access Loop (20M iters = 60M [x18] ops):\n");
        std::printf("     Native : %7.2f ms (%.2f ns/op)  [res=0x%016" PRIx64 "]\n",
                    t_nat * 1e3, t_nat * 1e9 / kAccesses, r_nat);
        std::printf("     a64jit : %7.2f ms (%.2f ns/op)  [res=0x%016" PRIx64 ", irq_rec=%" PRIu64 "]\n",
                    t_jit * 1e3, t_jit * 1e9 / kAccesses, r_jit, st.x18_irq_recoveries);
        std::printf("     Speed  : %6.2f%% of native (+%.2f ns per virtual x18 op)%s\n\n",
                    pct, (t_jit - t_nat) * 1e9 / kAccesses, (r_nat == r_jit ? "" : " [MISMATCH!]"));
    }

    // ------------------------------------------------------------------------
    // Benchmark 4: svc #ssn Syscall Throughput (vs Linux SIGSYS & Darwin getpid)
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kCalls = 5'000'000ULL;
        uint64_t cb_count = 0;
        a64jit_thread_t* svc_thr = a64jit_thread_create(
            teb_va,
            [](a64jit_thread_t* t, uint16_t ssn, a64jit_regs_t* r, void* ud) {
                if (ssn == 0x0026) {
                    (*static_cast<uint64_t*>(ud))++;
                    r->x[0] += 1;
                } else if (ssn == SSN_EXIT) {
                    a64jit_exit_run(t, 0);
                }
            },
            nullptr, &cb_count);

        // Warmup
        {
            a64jit_regs_t r{};
            r.pc = g_svc.addr();
            r.sp = stack.addr(stack.size - 128);
            r.x[0] = 1000;
            r.x[18] = teb_va;
            a64jit_run(svc_thr, &r);
        }
        cb_count = 0;

        double t0 = now_sec();
        a64jit_regs_t r{};
        r.pc = g_svc.addr();
        r.sp = stack.addr(stack.size - 128);
        r.x[0] = kCalls;
        r.x[18] = teb_va;
        a64jit_run(svc_thr, &r);
        double t_svc = now_sec() - t0;

        // Measure native Darwin getppid() (uncached kernel syscall) for reference
        constexpr uint64_t kPidCalls = 500'000ULL;
        volatile pid_t pid_sink = 0;
        double tp0 = now_sec();
        for (uint64_t i = 0; i < kPidCalls; ++i) pid_sink = getppid();
        double t_pid = now_sec() - tp0;
        (void)pid_sink;

        double ns_svc = t_svc * 1e9 / kCalls;
        double mps_svc = (kCalls / t_svc) / 1e6;
        double ns_pid = t_pid * 1e9 / kPidCalls;
        std::printf("[4 ] svc #ssn Syscall Interception (5M calls):\n");
        std::printf("     a64jit svc #0x0026 : %7.2f ms (%.1f ns/call, %.2f M calls/sec) [cb=%" PRIu64 "]\n",
                    t_svc * 1e3, ns_svc, mps_svc, cb_count);
        std::printf("     Native getppid()   : %.1f ns/call (%.2f M calls/sec)\n",
                    ns_pid, (kPidCalls / t_pid) / 1e6);
        std::printf("     vs Linux SIGSYS    : ~2000-5000 ns/call (~0.2-0.5M/s) -> ~%.0fx-%.0fx faster!\n\n",
                    2000.0 / ns_svc, 5000.0 / ns_svc);

        a64jit_thread_destroy(svc_thr);
    }

    // ------------------------------------------------------------------------
    // Benchmark 5: 0x7FFE0000 (KUSER_SHARED_DATA) Read Latency
    // ------------------------------------------------------------------------
    {
        constexpr uint64_t kIters = 50'000ULL; // 2 reads/iter = 100,000 KUSD reads
        constexpr uint64_t kReads = kIters * 2ULL;

        (void)run_jit(g_kusd.addr(), 100);
        a64jit_reset_stats();

        double t0 = now_sec();
        uint64_t res = run_jit(g_kusd.addr(), kIters);
        double t_kusd = now_sec() - t0;

        a64jit_stats_t st{};
        a64jit_get_stats(&st);
        uint64_t exp = kIters * (uint64_t(tick_cnt) + qpc_freq);
        std::printf("[5 ] 0x7FFE0000 KUSER_SHARED_DATA Reads (100K reads):\n");
        std::printf("     a64jit : %7.2f ms (%.2f us/read, %.0f reads/sec) [kusd_faults=%" PRIu64 "]%s\n\n",
                    t_kusd * 1e3, t_kusd * 1e6 / kReads, kReads / t_kusd, st.kusd_faults,
                    (res == exp ? "" : " [MISMATCH!]"));
    }

    a64jit_thread_destroy(thr);
    a64jit_set_kusd(nullptr);
    return 0;
}
