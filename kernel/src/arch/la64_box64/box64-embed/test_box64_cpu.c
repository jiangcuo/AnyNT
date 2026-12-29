#define _GNU_SOURCE
#include <assert.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "box64_cpu.h"

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        exit(1); \
    } \
} while (0)

static void* alloc_guest_page(int prot) {
    void* p = mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap failed");
    box64_cpu_mem_protect((uint64_t)(uintptr_t)p, 4096, prot);
    return p;
}

static void free_guest_page(void* p) {
    box64_cpu_mem_unmap((uint64_t)(uintptr_t)p, 4096);
    munmap(p, 4096);
}

/* Global test state */
typedef struct test_ctx_s {
    int syscall_count;
    uint64_t redirect_target;
    uint64_t callback_entry;
    uint64_t callback_ret_val;
    int fault_seen;
    int fault_sig;
    int fault_si_code;
    int fault_si_errno;
    int fault_access;
    uint64_t fault_addr;
    uint64_t fault_rip;
    box64_cpu_regs_t fault_regs;
    uint64_t fault_redirect_rip;
    uint16_t fault_redirect_cs;
    uint64_t fault_redirect_rsp;
    void* guard_page;
    int guard_fixed;
    volatile int stop_seen;
    uint64_t stop_rcx;
    volatile int worker_tid;
    void* worker_emu;
} test_ctx_t;

static void test_syscall_handler(void* emu, void* user_data) {
    test_ctx_t* ctx = (test_ctx_t*)user_data;
    ctx->syscall_count++;
    uint64_t ssn = box64_cpu_get_reg(emu, BOX64_REG_RAX);

    if (ssn == 1) {
        /* Exit with RDI as quit code (or 1 if 0) */
        uint64_t code = box64_cpu_get_reg(emu, BOX64_REG_RDI);
        box64_cpu_set_quit(emu, code ? (int)code : 1);
        return;
    }
    if (ssn == 0x10) {
        /* Simple syscall returning R10 + RDX + R8 + R9 in RAX */
        uint64_t sum = box64_cpu_get_reg(emu, BOX64_REG_R10) +
                       box64_cpu_get_reg(emu, BOX64_REG_RDX) +
                       box64_cpu_get_reg(emu, BOX64_REG_R8) +
                       box64_cpu_get_reg(emu, BOX64_REG_R9);
        box64_cpu_set_reg(emu, BOX64_REG_RAX, sum);
        return;
    }
    if (ssn == 0x20) {
        /* NtContinue simulation: redirect RIP, modify R12, RFLAGS (CF|ZF), XMM2 */
        box64_cpu_set_rip(emu, ctx->redirect_target);
        box64_cpu_set_reg(emu, BOX64_REG_R12, 0xCAFEBABE12345678ULL);
        box64_cpu_set_rflags(emu, 0x243); /* IF | ZF | CF | bit1 */
        uint64_t xmm2[2] = { 0xDEAD000011112222ULL, 0xBEEF000033334444ULL };
        box64_cpu_set_xmm(emu, 2, xmm2);
        return;
    }
    if (ssn == 0x30) {
        /* Reentrant KiUserCallbackDispatcher simulation */
        box64_cpu_regs_t saved;
        box64_cpu_get_regs(emu, &saved);

        box64_cpu_regs_t cb = saved;
        cb.rip = ctx->callback_entry;
        cb.gpr[BOX64_REG_RSP] = (saved.gpr[BOX64_REG_RSP] - 0x80) & ~15ULL;
        cb.gpr[BOX64_REG_RDI] = box64_cpu_get_reg(emu, BOX64_REG_R10);
        box64_cpu_set_regs(emu, &cb);

        int q = box64_cpu_run(emu);
        CHECK(q == 77, "nested box64_cpu_run expected quit=77, got %d", q);

        /* Restore outer context and deliver callback return value in RAX */
        saved.gpr[BOX64_REG_RAX] = ctx->callback_ret_val;
        box64_cpu_set_regs(emu, &saved);
        return;
    }
    if (ssn == 0x31) {
        /* NtCallbackReturn simulation */
        ctx->callback_ret_val = box64_cpu_get_reg(emu, BOX64_REG_R10);
        box64_cpu_set_quit(emu, 77);
        return;
    }

    CHECK(0, "unexpected SSN 0x%lx", (unsigned long)ssn);
}

static int test_fault_handler(void* emu, int sig, void* siginfo, void* ucontext,
                              uint64_t fault_addr, void* user_data) {
    test_ctx_t* ctx = (test_ctx_t*)user_data;
    ctx->fault_seen++;
    ctx->fault_sig = sig;
    ctx->fault_si_code = siginfo ? ((siginfo_t*)siginfo)->si_code : 0;
    ctx->fault_si_errno = siginfo ? ((siginfo_t*)siginfo)->si_errno : 0;
    ctx->fault_addr = fault_addr;
    ctx->fault_rip = box64_cpu_get_rip(emu);
    ctx->fault_access = box64_cpu_fault_access_type(emu, sig, siginfo, ucontext, fault_addr);
    box64_cpu_get_regs(emu, &ctx->fault_regs);

    /* Guard page retry case */
    if (ctx->guard_page &&
        fault_addr >= (uint64_t)(uintptr_t)ctx->guard_page &&
        fault_addr < (uint64_t)(uintptr_t)ctx->guard_page + 4096) {
        CHECK(mprotect(ctx->guard_page, 4096, PROT_READ | PROT_WRITE) == 0, "mprotect guard failed");
        box64_cpu_mem_protect((uint64_t)(uintptr_t)ctx->guard_page, 4096, PROT_READ | PROT_WRITE);
        ctx->guard_fixed = 1;
        return BOX64_FAULT_RETRY;
    }

    /* Fault redirect case */
    if (ctx->fault_redirect_rip) {
        if (ctx->fault_redirect_cs || ctx->fault_redirect_rsp) {
            box64_cpu_regs_t rr;
            box64_cpu_get_regs(emu, &rr);
            rr.rip = ctx->fault_redirect_rip;
            rr.gpr[BOX64_REG_RAX] = 0xF00DF00DULL;
            if (ctx->fault_redirect_cs) rr.seg_cs = ctx->fault_redirect_cs;
            if (ctx->fault_redirect_rsp) rr.gpr[BOX64_REG_RSP] = ctx->fault_redirect_rsp;
            box64_cpu_set_regs(emu, &rr);
        } else {
            box64_cpu_set_rip(emu, ctx->fault_redirect_rip);
            box64_cpu_set_reg(emu, BOX64_REG_RAX, 0xF00DF00DULL);
        }
        return BOX64_FAULT_REDIRECT;
    }

    return BOX64_FAULT_UNHANDLED;
}

static void test_stop_handler(void* emu, void* user_data) {
    test_ctx_t* ctx = (test_ctx_t*)user_data;
    ctx->stop_rcx = box64_cpu_get_reg(emu, BOX64_REG_RCX);
    ctx->stop_seen = 1;
    box64_cpu_set_quit(emu, 42);
}

/* Test 1: Arithmetic + LBT flags + XMM SIMD */
static void run_test_arith_flags_xmm(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* data = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    uint64_t* vec_a = (uint64_t*)(data + 0);
    uint64_t* vec_b = (uint64_t*)(data + 16);
    uint64_t* vec_out = (uint64_t*)(data + 32);
    vec_a[0] = 0x1000000000000001ULL; vec_a[1] = 0x2000000000000002ULL;
    vec_b[0] = 0x0000000000000009ULL; vec_b[1] = 0x0000000000000008ULL;

    /*
     * Compute sum_{i=1..100} i = 5050 in rbx, exercising cmp/jle/add/adc/flags,
     * plus XMM paddq [rsi], [rsi+16] -> [rsi+32],
     * then set CF=1 via stc and test with sub rdx, rdx (ZF=1, PF=1, CF=0),
     * then stc (CF=1, ZF=1, PF=1), pushfq; pop r14;
     * mov rdi, 1; mov eax, 1; syscall
     */
    static const uint8_t prog[] = {
        /* 0: xor rbx, rbx */                 0x48, 0x31, 0xDB,
        /* 3: mov ecx, 1 */                   0xB9, 0x01, 0x00, 0x00, 0x00,
        /* 8: loop: add rbx, rcx */           0x48, 0x01, 0xCB,
        /* 11: inc rcx */                     0x48, 0xFF, 0xC1,
        /* 14: cmp rcx, 100 */                0x48, 0x83, 0xF9, 0x64,
        /* 18: jle loop (-12 = 0xF4) */       0x7E, 0xF4,
        /* 20: movdqu xmm0, [rsi] */          0xF3, 0x0F, 0x6F, 0x06,
        /* 24: movdqu xmm1, [rsi+16] */       0xF3, 0x0F, 0x6F, 0x4E, 0x10,
        /* 29: paddq xmm0, xmm1 */            0x66, 0x0F, 0xD4, 0xC1,
        /* 33: movdqu [rsi+32], xmm0 */       0xF3, 0x0F, 0x7F, 0x46, 0x20,
        /* 38: xor edx, edx */                0x31, 0xD2, /* ZF=1, PF=1, SF=0, OF=0, CF=0 */
        /* 40: stc */                         0xF9,       /* CF=1 (ZF=1, PF=1 preserved!) */
        /* 41: pushfq */                      0x9C,
        /* 42: pop r14 */                     0x41, 0x5E,
        /* 44: mov rdi, 1 */                  0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00,
        /* 51: mov eax, 1 */                  0xB8, 0x01, 0x00, 0x00, 0x00,
        /* 56: syscall */                     0x0F, 0x05
    };
    memcpy(code, prog, sizeof(prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);
    box64_cpu_set_reg(emu, BOX64_REG_RSI, (uint64_t)(uintptr_t)data);

    int q = box64_cpu_run(emu);
    CHECK(q == 1, "test1 quit=%d", q);

    box64_cpu_regs_t r;
    box64_cpu_get_regs(emu, &r);
    CHECK(r.gpr[BOX64_REG_RBX] == 5050, "sum expected 5050, got %lu", (unsigned long)r.gpr[BOX64_REG_RBX]);
    CHECK(vec_out[0] == 0x100000000000000AULL && vec_out[1] == 0x200000000000000AULL,
          "XMM paddq mismatch: %lx %lx", (unsigned long)vec_out[0], (unsigned long)vec_out[1]);
    CHECK(r.xmm[0].lo == vec_out[0] && r.xmm[0].hi == vec_out[1],
          "get_regs XMM0 mismatch: %lx %lx", (unsigned long)r.xmm[0].lo, (unsigned long)r.xmm[0].hi);
    uint64_t f = r.gpr[BOX64_REG_R14];
    CHECK((f & 0x45) == 0x45, "pushfq flags expected CF|PF|ZF (0x45), got 0x%lx", (unsigned long)f);
    CHECK((r.rflags & 0x45) == 0x45, "emu rflags expected CF|PF|ZF (0x45), got 0x%lx", (unsigned long)r.rflags);

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    free_guest_page(data);
    printf("  [PASS] Test 1: x64 arithmetic + LBT flags + XMM SIMD\n");
}

/* Test 2: gs:[0x30] / gs:[0x60] TEB access + Windows segment selectors */
static void run_test_gs_teb(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* teb = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    uint64_t teb_addr = (uint64_t)(uintptr_t)teb;
    *(uint64_t*)(teb + 0x30) = teb_addr;
    *(uint64_t*)(teb + 0x60) = 0x1122334455667788ULL;

    /*
     * mov rbx, gs:[0x30]   ; 65 48 8B 1C 25 30 00 00 00
     * mov rcx, gs:[0x60]   ; 65 48 8B 0C 25 60 00 00 00
     * mov edi, 1; mov eax, 1; syscall
     */
    static const uint8_t prog[] = {
        0x65, 0x48, 0x8B, 0x1C, 0x25, 0x30, 0x00, 0x00, 0x00,
        0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0x00, 0x00, 0x00,
        0xBF, 0x01, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };
    memcpy(code, prog, sizeof(prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), teb_addr, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);

    box64_cpu_regs_t init_r;
    box64_cpu_get_regs(emu, &init_r);
    CHECK(init_r.seg_cs == 0x33 && init_r.seg_ss == 0x2b && init_r.seg_gs == 0x2b && init_r.seg_fs == 0x53,
          "segment selectors mismatch: cs=%x ss=%x gs=%x fs=%x",
          init_r.seg_cs, init_r.seg_ss, init_r.seg_gs, init_r.seg_fs);

    int q = box64_cpu_run(emu);
    CHECK(q == 1, "test2 quit=%d", q);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_RBX) == teb_addr,
          "gs:[0x30] expected 0x%lx, got 0x%lx", (unsigned long)teb_addr,
          (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_RBX));
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_RCX) == 0x1122334455667788ULL,
          "gs:[0x60] mismatch: 0x%lx", (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_RCX));

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    free_guest_page(teb);
    printf("  [PASS] Test 2: gs:[0x30]/gs:[0x60] TEB access + Windows segment selectors\n");
}

/* Test 3: syscall RAX return + NtContinue RIP/R12/RFLAGS/XMM redirect + reentrant callback */
static void run_test_syscall_redirect_and_reentrant(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* scratch = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    /* Main routine at code + 0x00:
     * 1) SSN 0x10: R10=10, RDX=20, R8=30, R9=40 -> returns RAX=100
     * 2) add rax, 5 -> 105; mov r15, rax
     * 3) SSN 0x30 (reentrant callback with R10=15 -> callback returns 15*3+7 = 52)
     * 4) add r15, rax -> 157
     * 5) SSN 0x20 (NtContinue redirect -> jumps to code + 0x100 with R12=0xCAFEBABE12345678, CF|ZF, XMM2)
     * 6) ud2 (must NOT be reached!)
     */
    static const uint8_t main_prog[] = {
        /* mov r10d, 10 */  0x41, 0xBA, 10, 0, 0, 0,
        /* mov edx, 20 */   0xBA, 20, 0, 0, 0,
        /* mov r8d, 30 */   0x41, 0xB8, 30, 0, 0, 0,
        /* mov r9d, 40 */   0x41, 0xB9, 40, 0, 0, 0,
        /* mov eax, 0x10 */ 0xB8, 0x10, 0, 0, 0,
        /* syscall */       0x0F, 0x05,
        /* add rax, 5 */    0x48, 0x83, 0xC0, 0x05,
        /* mov r15, rax */  0x49, 0x89, 0xC7,
        /* mov r10d, 15 */  0x41, 0xBA, 15, 0, 0, 0,
        /* mov eax, 0x30 */ 0xB8, 0x30, 0, 0, 0,
        /* syscall */       0x0F, 0x05,
        /* add r15, rax */  0x49, 0x01, 0xC7,
        /* mov eax, 0x20 */ 0xB8, 0x20, 0, 0, 0,
        /* syscall */       0x0F, 0x05,
        /* ud2 */           0x0F, 0x0B
    };

    /* Redirect target at code + 0x100:
     * pushfq; pop r13;
     * movdqu [rsi], xmm2;
     * mov edi, 9; mov eax, 1; syscall
     */
    static const uint8_t target_prog[] = {
        0x9C,
        0x41, 0x5D,
        0xF3, 0x0F, 0x7F, 0x16,
        0xBF, 0x09, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };

    /* Callback entry at code + 0x200:
     * lea r10, [rdi + rdi*2 + 7]   ; 4C 8D 54 7F 07
     * mov eax, 0x31; syscall
     */
    static const uint8_t cb_prog[] = {
        0x4C, 0x8D, 0x54, 0x7F, 0x07,
        0xB8, 0x31, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };

    memcpy(code + 0x000, main_prog, sizeof(main_prog));
    memcpy(code + 0x100, target_prog, sizeof(target_prog));
    memcpy(code + 0x200, cb_prog, sizeof(cb_prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    ctx.redirect_target = (uint64_t)(uintptr_t)(code + 0x100);
    ctx.callback_entry  = (uint64_t)(uintptr_t)(code + 0x200);

    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);
    box64_cpu_set_reg(emu, BOX64_REG_RSI, (uint64_t)(uintptr_t)scratch);

    int q = box64_cpu_run(emu);
    CHECK(q == 9, "test3 quit expected 9, got %d", q);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_R15) == 157,
          "test3 R15 expected 157 (100+5+52), got %lu", (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_R15));
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_R12) == 0xCAFEBABE12345678ULL,
          "test3 R12 mismatch: 0x%lx", (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_R12));
    uint64_t r13_flags = box64_cpu_get_reg(emu, BOX64_REG_R13);
    CHECK((r13_flags & 0x41) == 0x41, "test3 NtContinue RFLAGS CF|ZF lost: 0x%lx", (unsigned long)r13_flags);
    uint64_t* out_xmm2 = (uint64_t*)scratch;
    CHECK(out_xmm2[0] == 0xDEAD000011112222ULL && out_xmm2[1] == 0xBEEF000033334444ULL,
          "test3 NtContinue XMM2 mismatch: %lx %lx", (unsigned long)out_xmm2[0], (unsigned long)out_xmm2[1]);

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    free_guest_page(scratch);
    printf("  [PASS] Test 3: syscall RAX + NtContinue RIP/RFLAGS/XMM redirect + reentrant callback\n");
}

/* Test 4: SIGSEGV read fault (exact RIP/regs/XMM/LBT-flags + REDIRECT) & write fault (PAGE_GUARD + RETRY) */
static void run_test_fault_recovery(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* data = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* guard = (uint8_t*)alloc_guest_page(PROT_NONE);

    ((uint64_t*)data)[0] = 0x1111222233334444ULL;
    ((uint64_t*)data)[1] = 0x5555666677778888ULL;

    /* 4a: Read fault at code + 0x00:
     * mov rbx, 0x1122334455667788  (10 bytes: 0..9)
     * mov r15, 0xAABBCCDDEEFF0011  (10 bytes: 10..19)
     * movdqu xmm3, [rsi]           (4 bytes: 20..23)
     * xor eax, eax                 (2 bytes: 24..25) -> ZF=1
     * stc                          (1 byte:  26)     -> CF=1
     * mov rdx, [rcx]               (3 bytes: 27..29) -> FAULTS HERE (offset 27)!
     * ud2                          (2 bytes: 30..31)
     */
    static const uint8_t read_fault_prog[] = {
        0x48, 0xBB, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x49, 0xBF, 0x11, 0x00, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA,
        0xF3, 0x0F, 0x6F, 0x1E,
        0x31, 0xC0,
        0xF9,
        0x48, 0x8B, 0x11, /* offset 27: mov rdx, [rcx] */
        0x74, 0x00,       /* jz +0 (keeps ZF live across mov!) */
        0x72, 0x00,       /* jc +0 (keeps CF live across mov!) */
        0x0F, 0x0B
    };

    /* Recovery handler at code + 0x100: mov r11, rax; mov edi, 3; mov eax, 1; syscall */
    static const uint8_t recov_prog[] = {
        0x49, 0x89, 0xC3,
        0xBF, 0x03, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };

    /* 4b: Write fault (PAGE_GUARD retry) at code + 0x200:
     * mov rax, 0x55AA123456789ABC (10 bytes: 0..9)
     * mov [rcx], rax              (3 bytes: 10..12) -> FAULTS HERE, retried after mprotect!
     * mov rdx, [rcx]              (3 bytes: 13..15)
     * mov edi, 4; mov eax, 1; syscall
     */
    static const uint8_t guard_prog[] = {
        0x48, 0xB8, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12, 0xAA, 0x55,
        0x48, 0x89, 0x01, /* offset 10: mov [rcx], rax */
        0x48, 0x8B, 0x11,
        0xBF, 0x04, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };

    memcpy(code + 0x000, read_fault_prog, sizeof(read_fault_prog));
    memcpy(code + 0x100, recov_prog, sizeof(recov_prog));
    memcpy(code + 0x200, guard_prog, sizeof(guard_prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    /* Run 4a: Read fault + redirect */
    test_ctx_t ctx = {0};
    ctx.fault_redirect_rip = (uint64_t)(uintptr_t)(code + 0x100);
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x000));
    box64_cpu_set_reg(emu, BOX64_REG_RSI, (uint64_t)(uintptr_t)data);
    box64_cpu_set_reg(emu, BOX64_REG_RCX, 0x00000000DEAD0000ULL);

    int q = box64_cpu_run(emu);
    CHECK(q == 3, "test4a quit expected 3, got %d", q);
    CHECK(ctx.fault_seen == 1, "test4a fault_seen=%d", ctx.fault_seen);
    CHECK(ctx.fault_sig == SIGSEGV, "test4a sig=%d", ctx.fault_sig);
    CHECK(ctx.fault_addr == 0x00000000DEAD0000ULL, "test4a addr=0x%lx", (unsigned long)ctx.fault_addr);
    CHECK(ctx.fault_rip == (uint64_t)(uintptr_t)(code + 27),
          "test4a RIP expected 0x%lx, got 0x%lx",
          (unsigned long)(uintptr_t)(code + 27), (unsigned long)ctx.fault_rip);
    CHECK(ctx.fault_access == BOX64_ACCESS_READ, "test4a access expected READ(0), got %d", ctx.fault_access);
    CHECK(ctx.fault_regs.gpr[BOX64_REG_RBX] == 0x1122334455667788ULL,
          "test4a RBX recovery mismatch: 0x%lx", (unsigned long)ctx.fault_regs.gpr[BOX64_REG_RBX]);
    CHECK(ctx.fault_regs.gpr[BOX64_REG_R15] == 0xAABBCCDDEEFF0011ULL,
          "test4a R15 recovery mismatch: 0x%lx", (unsigned long)ctx.fault_regs.gpr[BOX64_REG_R15]);
    CHECK(ctx.fault_regs.xmm[3].lo == 0x1111222233334444ULL &&
          ctx.fault_regs.xmm[3].hi == 0x5555666677778888ULL,
          "test4a XMM3 recovery mismatch: %lx %lx",
          (unsigned long)ctx.fault_regs.xmm[3].lo, (unsigned long)ctx.fault_regs.xmm[3].hi);
    CHECK((ctx.fault_regs.rflags & 0x41) == 0x41,
          "test4a LBT RFLAGS CF|ZF recovery mismatch: 0x%lx", (unsigned long)ctx.fault_regs.rflags);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_R11) == 0xF00DF00DULL, "test4a redirect R11 mismatch");

    /* Run 4b: Write fault + PAGE_GUARD retry */
    memset(&ctx, 0, sizeof(ctx));
    ctx.guard_page = guard;
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x200));
    box64_cpu_set_reg(emu, BOX64_REG_RCX, (uint64_t)(uintptr_t)(guard + 64));

    q = box64_cpu_run(emu);
    CHECK(q == 4, "test4b quit expected 4, got %d", q);
    CHECK(ctx.fault_seen == 1 && ctx.guard_fixed == 1, "test4b guard fault not handled");
    CHECK(ctx.fault_addr == (uint64_t)(uintptr_t)(guard + 64), "test4b fault addr mismatch");
    CHECK(ctx.fault_rip == (uint64_t)(uintptr_t)(code + 0x200 + 10),
          "test4b write fault RIP expected 0x%lx, got 0x%lx",
          (unsigned long)(uintptr_t)(code + 0x200 + 10), (unsigned long)ctx.fault_rip);
    CHECK(ctx.fault_access == BOX64_ACCESS_WRITE,
          "test4b access expected WRITE(1), got %d", ctx.fault_access);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_RDX) == 0x55AA123456789ABCULL,
          "test4b retried write value mismatch: 0x%lx",
          (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_RDX));

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    free_guest_page(data);
    free_guest_page(guard);
    printf("  [PASS] Test 4: SIGSEGV read/write exact RIP+GPR+XMM+LBT-RFLAGS recovery, REDIRECT & PAGE_GUARD RETRY\n");
}

/* Test 5: Self-modifying code (guest SMC + host patch invalidate) */
static void run_test_smc(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    /* Target function at code + 0x00:
     * mov ebx, 0x11111111   ; BB 11 11 11 11  (imm32 at code+1)
     * ret                   ; C3
     */
    static const uint8_t fn_prog[] = {
        0xBB, 0x11, 0x11, 0x11, 0x11,
        0xC3
    };
    /* Driver at code + 0x40:
     * call code+0x00        ; call rel32 (-69 = 0xFFFFFFBB)
     * mov r12d, ebx         ; 41 89 DC (first result = 0x11111111)
     * mov dword ptr [rsi+1], 0x22222222 ; C7 46 01 22 22 22 22  <-- GUEST SMC WRITE!
     * call code+0x00        ; call rel32 (-84 = 0xFFFFFFAC)
     * mov r13d, ebx         ; 41 89 DD (second result = 0x22222222)
     * mov edi, 5; mov eax, 1; syscall
     */
    memcpy(code + 0x00, fn_prog, sizeof(fn_prog));
    uint8_t* p = code + 0x40;
    *p++ = 0xE8; *(int32_t*)p = (int32_t)((code + 0x00) - (p + 4)); p += 4;
    *p++ = 0x41; *p++ = 0x89; *p++ = 0xDC;
    *p++ = 0xC7; *p++ = 0x46; *p++ = 0x01; *(uint32_t*)p = 0x22222222U; p += 4;
    *p++ = 0xE8; *(int32_t*)p = (int32_t)((code + 0x00) - (p + 4)); p += 4;
    *p++ = 0x41; *p++ = 0x89; *p++ = 0xDD;
    *p++ = 0xBF; *(uint32_t*)p = 5; p += 4;
    *p++ = 0xB8; *(uint32_t*)p = 1; p += 4;
    *p++ = 0x0F; *p++ = 0x05;

    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x40));
    box64_cpu_set_reg(emu, BOX64_REG_RSI, (uint64_t)(uintptr_t)code);

    int q = box64_cpu_run(emu);
    CHECK(q == 5, "test5a quit=%d", q);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_R12) == 0x11111111ULL,
          "test5a first call expected 0x11111111, got 0x%lx",
          (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_R12));
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_R13) == 0x22222222ULL,
          "test5a guest SMC expected 0x22222222, got 0x%lx",
          (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_R13));

    /* 5b: Host patches code page + calls invalidate_range, re-runs fn directly */
    box64_cpu_prepare_host_write((uint64_t)(uintptr_t)code, 4096);
    *(uint32_t*)(code + 1) = 0x33333333U;
    /* Replace ret with exit syscall */
    code[5] = 0xBF; *(uint32_t*)(code + 6) = 6;
    code[10] = 0xB8; *(uint32_t*)(code + 11) = 1;
    code[15] = 0x0F; code[16] = 0x05;
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);
    q = box64_cpu_run(emu);
    CHECK(q == 6, "test5b quit=%d", q);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_RBX) == 0x33333333ULL,
          "test5b host patch expected 0x33333333, got 0x%lx",
          (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_RBX));

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    printf("  [PASS] Test 5: Self-modifying code (guest SMC + host patch invalidation)\n");
}

/* Test 6: iretq (48 CF) as used by ntdll!RtlRestoreContext */
static void run_test_iretq(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    /* code + 0x00: iretq (48 CF) */
    code[0] = 0x48; code[1] = 0xCF;
    /* code + 0x40: pushfq; pop r14; mov edi, 8; mov eax, 1; syscall */
    static const uint8_t target[] = {
        0x9C, 0x41, 0x5E,
        0xBF, 0x08, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };
    memcpy(code + 0x40, target, sizeof(target));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    uint64_t target_rsp = (uint64_t)(uintptr_t)(stack + 2048);
    uint64_t* frame = (uint64_t*)(stack + 3072);
    frame[0] = (uint64_t)(uintptr_t)(code + 0x40); /* RIP */
    frame[1] = 0x33;                                /* CS */
    frame[2] = 0x247;                               /* RFLAGS (CF|PF|ZF|IF) */
    frame[3] = target_rsp;                          /* RSP */
    frame[4] = 0x2B;                                /* SS */

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)frame, 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);

    int q = box64_cpu_run(emu);
    CHECK(q == 8, "test6 iretq quit expected 8, got %d", q);
    CHECK(box64_cpu_get_reg(emu, BOX64_REG_RSP) == target_rsp, "test6 iretq RSP mismatch");
    CHECK((box64_cpu_get_reg(emu, BOX64_REG_R14) & 0x45) == 0x45,
          "test6 iretq RFLAGS mismatch: 0x%lx", (unsigned long)box64_cpu_get_reg(emu, BOX64_REG_R14));

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    printf("  [PASS] Test 6: iretq (48 CF, ntdll!RtlRestoreContext path)\n");
}

/* Test 7: Async thread suspension / safepoint (box64_cpu_request_stop) */
static void* spin_worker(void* arg) {
    test_ctx_t* ctx = (test_ctx_t*)arg;
    __atomic_store_n(&ctx->worker_tid, (int)syscall(SYS_gettid), __ATOMIC_RELEASE);
    int q = box64_cpu_run(ctx->worker_emu);
    return (void*)(intptr_t)q;
}

static void run_test_async_stop(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    /* Spin loop: inc rcx (48 FF C1); jmp -5 (EB FB) */
    static const uint8_t spin_prog[] = { 0x48, 0xFF, 0xC1, 0xEB, 0xFB };
    memcpy(code, spin_prog, sizeof(spin_prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)code);
    ctx.worker_emu = emu;

    pthread_t th;
    CHECK(pthread_create(&th, NULL, spin_worker, &ctx) == 0, "pthread_create failed");
    while (__atomic_load_n(&ctx.worker_tid, __ATOMIC_ACQUIRE) == 0) {
        usleep(1000);
    }
    usleep(30000); /* let guest spin in interpreter or DynaRec */

    CHECK(box64_cpu_request_stop(emu, ctx.worker_tid) == 0, "request_stop failed");

    void* ret = NULL;
    pthread_join(th, &ret);
    CHECK((int)(intptr_t)ret == 42, "test7 expected quit=42, got %d", (int)(intptr_t)ret);
    CHECK(ctx.stop_seen == 1 && ctx.stop_rcx > 0, "test7 stop_seen=%d rcx=%lu",
          ctx.stop_seen, (unsigned long)ctx.stop_rcx);

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    printf("  [PASS] Test 7: Async thread stop / safepoint (RCX spun to %lu)\n", (unsigned long)ctx.stop_rcx);
}


/* Test 8: Software & hardware traps: INT3 (CC), UD2 (0F 0B), DIV0 (F7 F2), INT 0x29 (__fastfail) */
static void run_test_traps(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);

    /* Recovery stub at code + 0x300: mov edi, 11; mov eax, 1; syscall */
    static const uint8_t recov[] = {
        0xBF, 0x0B, 0x00, 0x00, 0x00,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x0F, 0x05
    };
    memcpy(code + 0x300, recov, sizeof(recov));

    /* 8a: INT 3 at code + 0x00 */
    code[0x00] = 0xCC; code[0x01] = 0x90;
    /* 8b: UD2 at code + 0x40 */
    code[0x40] = 0x0F; code[0x41] = 0x0B;
    /* 8c: DIV 0 at code + 0x80: mov eax, 10; xor edx, edx; xor ecx, ecx; div ecx */
    static const uint8_t div0_prog[] = {
        0xB8, 10, 0, 0, 0,
        0x31, 0xD2,
        0x31, 0xC9,
        0xF7, 0xF1 /* offset 9: div ecx */
    };
    memcpy(code + 0x80, div0_prog, sizeof(div0_prog));
    /* 8d: INT 0x29 (__fastfail) at code + 0xC0: mov ecx, 5; int 0x29 */
    static const uint8_t ff_prog[] = {
        0xB9, 0x05, 0x00, 0x00, 0x00,
        0xCD, 0x29 /* offset 5: int 0x29 */
    };
    memcpy(code + 0xC0, ff_prog, sizeof(ff_prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), 0, &ctx);

    /* 8a: INT 3 */
    memset(&ctx, 0, sizeof(ctx));
    ctx.fault_redirect_rip = (uint64_t)(uintptr_t)(code + 0x300);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x00));
    CHECK(box64_cpu_run(emu) == 11, "test8a INT3 failed");
    CHECK(ctx.fault_seen == 1 && ctx.fault_sig == SIGTRAP, "test8a expected SIGTRAP, got %d", ctx.fault_sig);

    /* 8b: UD2 */
    memset(&ctx, 0, sizeof(ctx));
    ctx.fault_redirect_rip = (uint64_t)(uintptr_t)(code + 0x300);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x40));
    CHECK(box64_cpu_run(emu) == 11, "test8b UD2 failed");
    CHECK(ctx.fault_seen == 1 && ctx.fault_sig == SIGILL, "test8b expected SIGILL, got %d", ctx.fault_sig);
    CHECK(ctx.fault_rip == (uint64_t)(uintptr_t)(code + 0x40), "test8b UD2 RIP mismatch: 0x%lx", (unsigned long)ctx.fault_rip);

    /* 8c: DIV 0 */
    memset(&ctx, 0, sizeof(ctx));
    ctx.fault_redirect_rip = (uint64_t)(uintptr_t)(code + 0x300);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0x80));
    CHECK(box64_cpu_run(emu) == 11, "test8c DIV0 failed");
    CHECK(ctx.fault_seen == 1 && ctx.fault_sig == SIGFPE, "test8c expected SIGFPE, got %d", ctx.fault_sig);

    /* 8d: INT 0x29 (__fastfail) */
    memset(&ctx, 0, sizeof(ctx));
    ctx.fault_redirect_rip = (uint64_t)(uintptr_t)(code + 0x300);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)(code + 0xC0));
    CHECK(box64_cpu_run(emu) == 11, "test8d INT 0x29 failed");
    CHECK(ctx.fault_seen == 1 && ctx.fault_sig == SIGSEGV &&
          ctx.fault_si_errno == BOX64_FAULT_INT_ERRNO && ctx.fault_si_code == 0x29 &&
          ctx.fault_regs.gpr[BOX64_REG_RCX] == 5,
          "test8d INT 0x29 mismatch: sig=%d errno=0x%x code=0x%x rcx=%lu",
          ctx.fault_sig, ctx.fault_si_errno, ctx.fault_si_code, (unsigned long)ctx.fault_regs.gpr[BOX64_REG_RCX]);

    box64_cpu_destroy_thread(emu);
    free_guest_page(code);
    free_guest_page(stack);
    printf("  [PASS] Test 8: Traps (INT3->SIGTRAP, UD2->SIGILL, DIV0->SIGFPE, INT 0x29/__fastfail)\n");
}

/* Test 9: Multi-threaded concurrent execution + direct host SMC write without prepare_host_write */
typedef struct mt_arg_s {
    uint8_t* code;
    uint64_t start_val;
    uint64_t expected;
} mt_arg_t;

static void* mt_worker(void* argp) {
    mt_arg_t* a = (mt_arg_t*)argp;
    uint8_t* stack = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    uint8_t* teb = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE);
    *(uint64_t*)(teb + 0x30) = a->start_val;

    test_ctx_t ctx = {0};
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 3840), (uint64_t)(uintptr_t)teb, &ctx);
    box64_cpu_set_rip(emu, (uint64_t)(uintptr_t)a->code);

    int q = box64_cpu_run(emu);
    CHECK(q == 1, "mt_worker quit=%d", q);
    uint64_t rbx = box64_cpu_get_reg(emu, BOX64_REG_RBX);
    CHECK(rbx == a->expected, "mt_worker expected %lu, got %lu", (unsigned long)a->expected, (unsigned long)rbx);

    box64_cpu_destroy_thread(emu);
    free_guest_page(stack);
    free_guest_page(teb);
    return NULL;
}

static void run_test_mt_and_direct_host_smc(void) {
    uint8_t* code = (uint8_t*)alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    /* Shared guest loop: rbx = gs:[0x30] + sum(1..5000); syscall exit */
    static const uint8_t mt_prog[] = {
        /* mov rbx, gs:[0x30] */ 0x65, 0x48, 0x8B, 0x1C, 0x25, 0x30, 0x00, 0x00, 0x00,
        /* mov ecx, 5000 */      0xB9, 0x88, 0x13, 0x00, 0x00,
        /* add rbx, rcx */       0x48, 0x01, 0xCB,
        /* dec ecx */            0xFF, 0xC9,
        /* jnz -7 (0xF9) */      0x75, 0xF9,
        /* mov edi, 1 */         0xBF, 0x01, 0x00, 0x00, 0x00,
        /* mov eax, 1 */         0xB8, 0x01, 0x00, 0x00, 0x00,
        /* syscall */            0x0F, 0x05
    };
    memcpy(code, mt_prog, sizeof(mt_prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    mt_arg_t a1 = { code, 1000000ULL, 1000000ULL + 12502500ULL };
    mt_arg_t a2 = { code, 2000000ULL, 2000000ULL + 12502500ULL };
    pthread_t t1, t2;
    CHECK(pthread_create(&t1, NULL, mt_worker, &a1) == 0, "t1 failed");
    CHECK(pthread_create(&t2, NULL, mt_worker, &a2) == 0, "t2 failed");
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    /* Now directly overwrite imm32 (5000 -> 10) from HOST C code WITHOUT prepare_host_write!
     * This must transparently trigger & resolve PROT_DYNAREC write-protection! */
    *(uint32_t*)(code + 10) = 10;
    mt_arg_t a3 = { code, 500ULL, 500ULL + 55ULL };
    mt_worker(&a3);

    free_guest_page(code);
    printf("  [PASS] Test 9: Multi-threaded concurrent execution + transparent host direct SMC write\n");
}


static void run_test_unaligned_16bit_locks(void) {
    uint8_t* code = alloc_guest_page(PROT_READ | PROT_WRITE | PROT_EXEC);
    static const uint8_t prog[] = {
        /* lock xor word [rcx], -16 */   0x66, 0xF0, 0x83, 0x31, 0xF0,
        /* setz r8b */                   0x41, 0x0F, 0x94, 0xC0,
        /* lock or word [rcx], 0x1234 */ 0x66, 0xF0, 0x81, 0x09, 0x34, 0x12,
        /* setz r9b */                   0x41, 0x0F, 0x94, 0xC1,
        /* lock and word [rcx], 0x0FF0 */0x66, 0xF0, 0x81, 0x21, 0xF0, 0x0F,
        /* lock add word [rcx], 0x7DD0 */0x66, 0xF0, 0x81, 0x01, 0xD0, 0x7D,
        /* sets r10b */                  0x41, 0x0F, 0x98, 0xC2,
        /* lock inc word [rcx] */        0x66, 0xF0, 0xFF, 0x01,
        /* lock dec word [rcx] */        0x66, 0xF0, 0xFF, 0x09,
        /* lock xadd word [rcx], dx */   0x66, 0xF0, 0x0F, 0xC1, 0x11,
        /* lock cmpxchg [rcx], bx (no)*/ 0x66, 0xF0, 0x0F, 0xB1, 0x19,
        /* setz r11b */                  0x41, 0x0F, 0x94, 0xC3,
        /* lock cmpxchg [rcx], bx (ok)*/ 0x66, 0xF0, 0x0F, 0xB1, 0x19,
        /* setz r12b */                  0x41, 0x0F, 0x94, 0xC4,
        /* lock or word [rcx], si */     0x66, 0xF0, 0x09, 0x31,
        /* lock and word [rcx], di */    0x66, 0xF0, 0x21, 0x39,
        /* lock xor word [rcx], bp */    0x66, 0xF0, 0x31, 0x29,
        /* mov edi, 1 */                 0xBF, 0x01, 0x00, 0x00, 0x00,
        /* mov eax, 1 */                 0xB8, 0x01, 0x00, 0x00, 0x00,
        /* syscall */                    0x0F, 0x05
    };
    memcpy(code, prog, sizeof(prog));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)code, 4096);

    uint8_t* stack = alloc_guest_page(PROT_READ | PROT_WRITE);
    test_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    void* emu = box64_cpu_create_thread((uint64_t)(uintptr_t)(stack + 4096), 0, &ctx);
    CHECK(emu != NULL, "create_thread failed");

    __attribute__((aligned(64))) uint8_t buf[32];
    for (int off = 0; off < 16; ++off) {
        memset(buf, 0xA5, sizeof(buf));
        uint16_t init = 0xFFF0;
        memcpy(buf + off, &init, 2);

        box64_cpu_regs_t r;
        box64_cpu_get_regs(emu, &r);
        r.rip = (uint64_t)(uintptr_t)code;
        r.gpr[BOX64_REG_RSP] = (uint64_t)(uintptr_t)(stack + 4096);
        r.rflags = 0x202;
        r.gpr[BOX64_REG_RAX] = 0x1111;
        r.gpr[BOX64_REG_RBX] = 0xBEEF;
        r.gpr[BOX64_REG_RCX] = (uint64_t)(uintptr_t)(buf + off);
        r.gpr[BOX64_REG_RDX] = 0x0005;
        r.gpr[BOX64_REG_RSI] = 0x0010;
        r.gpr[BOX64_REG_RDI] = 0xF0FF;
        r.gpr[BOX64_REG_RBP] = 0xBEEF;
        box64_cpu_set_regs(emu, &r);
        box64_cpu_set_quit(emu, 0);
        box64_cpu_run(emu);

        box64_cpu_get_regs(emu, &r);
        uint16_t val = 0;
        memcpy(&val, buf + off, 2);
        CHECK(val == 0x0E10, "off=%d: final val=0x%04x != 0x0E10", off, val);
        CHECK((r.gpr[BOX64_REG_RDX] & 0xFFFF) == 0x8000, "off=%d: xadd dx=0x%llx", off, (unsigned long long)r.gpr[BOX64_REG_RDX]);
        CHECK((r.gpr[BOX64_REG_R8] & 0xFF) == 1, "off=%d: xor ZF != 1", off);
        CHECK((r.gpr[BOX64_REG_R9] & 0xFF) == 0, "off=%d: or ZF != 0", off);
        CHECK((r.gpr[BOX64_REG_R10] & 0xFF) == 1, "off=%d: add SF != 1", off);
        CHECK((r.gpr[BOX64_REG_R11] & 0xFF) == 0, "off=%d: cmpxchg mismatch ZF != 0", off);
        CHECK((r.gpr[BOX64_REG_R12] & 0xFF) == 1, "off=%d: cmpxchg match ZF != 1", off);
        for (int b = 0; b < 32; ++b) {
            if (b == off || b == off + 1) continue;
            CHECK(buf[b] == 0xA5, "off=%d: corrupted neighbor byte %d (0x%02x)", off, b, buf[b]);
        }
    }

    box64_cpu_destroy_thread(emu);
    free_guest_page(stack);
    free_guest_page(code);
    printf("  [PASS] Test 10: Unaligned 16-bit LOCK ops (all offsets 0..15, flags + guard bytes)\n");
}


static void* alloc_low4g_pages(size_t size, int prot, uintptr_t start_hint) {
    for (uintptr_t hint = start_hint; hint < 0xF0000000ULL; hint += 0x100000ULL) {
        void* p = mmap((void*)hint, size, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED && (uintptr_t)p >= start_hint && (uintptr_t)p + size < 0x100000000ULL) {
            box64_cpu_mem_protect((uint64_t)(uintptr_t)p, size, prot);
            return p;
        }
        if (p != MAP_FAILED) munmap(p, size);
    }
    CHECK(0, "failed to allocate <4GB guest pages from 0x%llx", (unsigned long long)start_hint);
    return NULL;
}

static void run_test_heavens_gate_wow64_at(uintptr_t start_hint) {
    /* 4 contiguous <4GB pages: page0=code(RWX), page1=teb32+fwords(RW), page2=stack32(RW), page3=stack64(RW) */
    uint8_t* base = (uint8_t*)alloc_low4g_pages(4 * 4096, PROT_READ | PROT_WRITE, start_hint);
    CHECK(mprotect(base, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0, "mprotect code page failed");
    box64_cpu_mem_protect((uint64_t)(uintptr_t)base, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);

    uint8_t* page0 = base + 0x0000;
    uint8_t* page1 = base + 0x1000;
    uint8_t* page2 = base + 0x2000;
    uint8_t* page3 = base + 0x3000;

    uint32_t teb32        = (uint32_t)(uintptr_t)(page1 + 0x000);
    uint32_t fword_b      = (uint32_t)(uintptr_t)(page1 + 0x100);
    uint32_t fword_fault  = (uint32_t)(uintptr_t)(page1 + 0x108);
    uint32_t fword_call64 = (uint32_t)(uintptr_t)(page1 + 0x110);
    uint32_t stack32_top  = (uint32_t)(uintptr_t)(page2 + 0xF00);
    uint64_t stack64_top  = (uint64_t)(uintptr_t)(page3 + 0xF00);

    uint32_t code64_entry     = (uint32_t)(uintptr_t)(page0 + 0x000);
    uint32_t code32_a         = (uint32_t)(uintptr_t)(page0 + 0x100);
    uint32_t code32_b         = (uint32_t)(uintptr_t)(page0 + 0x200);
    uint32_t code64_callee    = (uint32_t)(uintptr_t)(page0 + 0x300);
    uint32_t code64_pre_fault = (uint32_t)(uintptr_t)(page0 + 0x380);
    uint32_t code32_fault     = (uint32_t)(uintptr_t)(page0 + 0x400);
    uint32_t code64_recovered = (uint32_t)(uintptr_t)(page0 + 0x480);

    /* TEB32->Self at fs:[0x18] */
    *(uint32_t*)(page1 + 0x018) = teb32;

    /* Far pointer descriptors (m16:32) */
    memcpy(page1 + 0x100, &code32_b, 4);     *(uint16_t*)(page1 + 0x104) = 0x23;
    memcpy(page1 + 0x108, &code32_fault, 4); *(uint16_t*)(page1 + 0x10C) = 0x23;
    memcpy(page1 + 0x110, &code64_callee, 4);*(uint16_t*)(page1 + 0x114) = 0x33;

    /* 1. code64_entry: WRFSBASE r8 + IRETQ -> CS=0x23 code32_a (mirrors wow64cpu.dll+0x19ed..0x1a46) */
    static const uint8_t p_entry[] = {
        /* wrfsbase r8 */                 0xF3, 0x49, 0x0F, 0xAE, 0xD0,
        /* sub rsp, 0x28 */               0x48, 0x83, 0xEC, 0x28,
        /* mov [rsp+0x00], r9 */          0x4C, 0x89, 0x0C, 0x24,
        /* mov qword [rsp+0x08], 0x23 */  0x48, 0xC7, 0x44, 0x24, 0x08, 0x23, 0x00, 0x00, 0x00,
        /* mov qword [rsp+0x10], 0x202 */ 0x48, 0xC7, 0x44, 0x24, 0x10, 0x02, 0x02, 0x00, 0x00,
        /* mov [rsp+0x18], r10 */         0x4C, 0x89, 0x54, 0x24, 0x18,
        /* mov qword [rsp+0x20], 0x2B */  0x48, 0xC7, 0x44, 0x24, 0x20, 0x2B, 0x00, 0x00, 0x00,
        /* iretq */                       0x48, 0xCF
    };
    memcpy(page0 + 0x000, p_entry, sizeof(p_entry));

    /* 2. code32_a (CS=0x23): FS:[0x18] read, 32-bit inc eax (0x40), stack push/add/pop,
     *    then exact wow64cpu.dll WOW64SVC bop thunk -> CS=0x33, then 64-bit fast-path 41 FF 2E -> code32_b */
    static const uint8_t p_32a[] = {
        /* mov eax, fs:[0x18] */          0x64, 0xA1, 0x18, 0x00, 0x00, 0x00,
        /* inc eax (32-bit only!) */      0x40,
        /* push eax */                    0x50,
        /* add dword [esp], 0x100 */      0x81, 0x04, 0x24, 0x00, 0x01, 0x00, 0x00,
        /* pop ebx */                     0x5B,
        /* wow64cpu WOW64SVC+0x10: push 0x33; push eax; call +0; pop eax; add eax, 0xc; xchg eax, [esp]; jmp far [esp] */
        0x6A, 0x33,
        0x50,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x58,
        0x05, 0x0C, 0x00, 0x00, 0x00,
        0x87, 0x04, 0x24,
        0xFF, 0x2C, 0x24,
        /* --- NOW IN 64-BIT MODE (CS=0x33)! --- */
        /* add rsp, 8 */                  0x48, 0x83, 0xC4, 0x08,
        /* mov r11, 0x44556677 */         0x49, 0xC7, 0xC3, 0x77, 0x66, 0x55, 0x44,
        /* jmp far fword ptr [r14] (wow64cpu+0x199b fast path -> CS=0x23 code32_b) */
        0x41, 0xFF, 0x2E
    };
    memcpy(page0 + 0x100, p_32a, sizeof(p_32a));

    /* 3. code32_b (CS=0x23): push arg; CALL FAR [fword_call64] (FF /3); inc edx (0x42); JMP FAR 0x33:code64_pre_fault (0xEA) */
    uint8_t p_32b[32];
    int o = 0;
    /* push 0x12345678 */
    p_32b[o++] = 0x68; p_32b[o++] = 0x78; p_32b[o++] = 0x56; p_32b[o++] = 0x34; p_32b[o++] = 0x12;
    /* call far fword ptr [fword_call64] */
    p_32b[o++] = 0xFF; p_32b[o++] = 0x1D;
    memcpy(p_32b + o, &fword_call64, 4); o += 4;
    /* inc edx (32-bit only!) */
    p_32b[o++] = 0x42;
    /* jmp far 0x33:code64_pre_fault */
    p_32b[o++] = 0xEA;
    memcpy(p_32b + o, &code64_pre_fault, 4); o += 4;
    p_32b[o++] = 0x33; p_32b[o++] = 0x00;
    memcpy(page0 + 0x200, p_32b, (size_t)o);

    /* 4. code64_callee (CS=0x33): movabs r13, 0xCAFEBABE11223344; retf 4 (CA 04 00) -> back to CS=0x23 */
    static const uint8_t p_callee[] = {
        /* movabs r13, 0xCAFEBABE11223344 */ 0x49, 0xBD, 0x44, 0x33, 0x22, 0x11, 0xBE, 0xBA, 0xFE, 0xCA,
        /* retf 4 */                         0xCA, 0x04, 0x00
    };
    memcpy(page0 + 0x300, p_callee, sizeof(p_callee));

    /* 5. code64_pre_fault (CS=0x33): mov r12, rsp; add r14, 8; jmp far [r14] -> code32_fault (CS=0x23) */
    static const uint8_t p_prefault[] = {
        /* mov r12, rsp */   0x49, 0x89, 0xE4,
        /* add r14, 8 */     0x49, 0x83, 0xC6, 0x08,
        /* jmp far [r14] */  0x41, 0xFF, 0x2E
    };
    memcpy(page0 + 0x380, p_prefault, sizeof(p_prefault));

    /* 6. code32_fault (CS=0x23): xor ecx, ecx; mov eax, [ecx] -> SIGSEGV in 32-bit mode */
    static const uint8_t p_fault32[] = {
        /* xor ecx, ecx */   0x31, 0xC9,
        /* mov eax, [ecx] */ 0x8B, 0x01
    };
    memcpy(page0 + 0x400, p_fault32, sizeof(p_fault32));

    /* 7. code64_recovered (CS=0x33): exit via syscall */
    static const uint8_t p_rec[] = {
        /* mov edi, 1 */     0xBF, 0x01, 0x00, 0x00, 0x00,
        /* mov eax, 1 */     0xB8, 0x01, 0x00, 0x00, 0x00,
        /* syscall */        0x0F, 0x05
    };
    memcpy(page0 + 0x480, p_rec, sizeof(p_rec));
    box64_cpu_invalidate_range((uint64_t)(uintptr_t)page0, 4096);

    test_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fault_redirect_rip = code64_recovered;
    ctx.fault_redirect_cs  = 0x33;
    ctx.fault_redirect_rsp = stack64_top;

    void* emu = box64_cpu_create_thread(stack64_top, 0, &ctx);
    CHECK(emu != NULL, "create_thread failed");

    box64_cpu_regs_t r;
    box64_cpu_get_regs(emu, &r);
    r.rip = code64_entry;
    r.gpr[BOX64_REG_RSP] = stack64_top;
    r.gpr[BOX64_REG_RDX] = 0x1000;
    r.gpr[BOX64_REG_R8]  = teb32;
    r.gpr[BOX64_REG_R9]  = code32_a;
    r.gpr[BOX64_REG_R10] = stack32_top;
    r.gpr[BOX64_REG_R14] = fword_b;
    box64_cpu_set_regs(emu, &r);

    for (int iter = 0; iter < 10; ++iter) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.fault_redirect_rip = code64_recovered;
        ctx.fault_redirect_cs  = 0x33;
        ctx.fault_redirect_rsp = stack64_top;
        box64_cpu_get_regs(emu, &r);
        r.rip = code64_entry;
        r.seg_cs = 0x33;
        r.gpr[BOX64_REG_RSP] = stack64_top;
        r.gpr[BOX64_REG_RDX] = 0x1000;
        r.gpr[BOX64_REG_R8]  = teb32;
        r.gpr[BOX64_REG_R9]  = code32_a;
        r.gpr[BOX64_REG_R10] = stack32_top;
        r.gpr[BOX64_REG_R14] = fword_b;
        box64_cpu_set_regs(emu, &r);
        box64_cpu_set_quit(emu, 0);
        int q = box64_cpu_run(emu);
        CHECK(q == 1, "iter=%d: expected quit=1, got %d", iter, q);
    }

    box64_cpu_get_regs(emu, &r);
    CHECK(ctx.fault_seen == 1, "expected 1 32-bit fault, got %d", ctx.fault_seen);
    CHECK(ctx.fault_sig == SIGSEGV, "expected SIGSEGV, got %d", ctx.fault_sig);
    CHECK(ctx.fault_rip == (uint64_t)(code32_fault + 2), "32-bit fault RIP mismatch: got 0x%llx expected 0x%x",
          (unsigned long long)ctx.fault_rip, code32_fault + 2);
    CHECK(ctx.fault_regs.seg_cs == 0x23, "32-bit fault CS expected 0x23, got 0x%x", ctx.fault_regs.seg_cs);
    CHECK(ctx.fault_addr == 0, "expected fault_addr=0, got 0x%llx", (unsigned long long)ctx.fault_addr);
    CHECK((ctx.fault_regs.gpr[BOX64_REG_RAX] & 0xFFFFFFFFULL) == (uint64_t)(teb32 + 1),
          "32-bit FS:[0x18]+inc eax mismatch: got 0x%llx expected 0x%x",
          (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_RAX], teb32 + 1);
    CHECK((ctx.fault_regs.gpr[BOX64_REG_RBX] & 0xFFFFFFFFULL) == (uint64_t)(teb32 + 0x101),
          "32-bit stack push/add/pop mismatch: got 0x%llx expected 0x%x",
          (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_RBX], teb32 + 0x101);
    CHECK((ctx.fault_regs.gpr[BOX64_REG_RDX] & 0xFFFFFFFFULL) == 0x1001ULL,
          "32-bit post-retf4 inc edx mismatch: got 0x%llx", (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_RDX]);
    CHECK(ctx.fault_regs.gpr[BOX64_REG_R11] == 0x44556677ULL, "64-bit R11 mismatch: 0x%llx",
          (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_R11]);
    CHECK(ctx.fault_regs.gpr[BOX64_REG_R12] == (uint64_t)stack32_top,
          "retf 4 RSP mismatch: got 0x%llx expected 0x%x",
          (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_R12], stack32_top);
    CHECK(ctx.fault_regs.gpr[BOX64_REG_R13] == 0xCAFEBABE11223344ULL,
          "64-bit CALL FAR callee R13 mismatch: 0x%llx", (unsigned long long)ctx.fault_regs.gpr[BOX64_REG_R13]);
    CHECK(r.seg_cs == 0x33, "recovered CS expected 0x33, got 0x%x", r.seg_cs);
    CHECK(r.fs_base == (uint64_t)teb32, "WRFSBASE fs_base mismatch: 0x%llx", (unsigned long long)r.fs_base);

    box64_cpu_destroy_thread(emu);
    box64_cpu_mem_unmap((uint64_t)(uintptr_t)base, 4 * 4096);
    munmap(base, 4 * 4096);
}

static void run_test_heavens_gate_wow64(void) {
    /* Test both <2GB (32-bit user code) and [2GB,4GB) (bit-31 set, where wow64cpu.dll maps under g_wow_up!) */
    run_test_heavens_gate_wow64_at(0x30000000ULL);
    run_test_heavens_gate_wow64_at(0x90000000ULL);
    printf("  [PASS] Test 11: WoW64 Heaven's Gate (<2GB & [2GB,4GB) bit-31, 10x cached loops, WRFSBASE, IRETQ->0x23, FS:[0x18], wow64cpu bop, FF/3+CA+EA, 32-bit SIGSEGV->0x33)\n");
}

int main(int argc, char** argv) {
    int use_dynarec = 1;
    int log_level = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dynarec=0") == 0) use_dynarec = 0;
        else if (strcmp(argv[i], "--dynarec=1") == 0) use_dynarec = 1;
        else if (strcmp(argv[i], "-v") == 0) log_level = 2;
    }

    CHECK(box64_cpu_init(use_dynarec, 1, log_level) == 0, "box64_cpu_init failed");
    box64_cpu_set_syscall_handler(test_syscall_handler);
    box64_cpu_set_fault_handler(test_fault_handler);
    box64_cpu_set_stop_handler(test_stop_handler);

    printf("=== test_box64_cpu: mode=%s, dynarec_active=%d, cpuext.lbt=%d ===\n",
           use_dynarec ? "LA64+LBT DynaRec" : "Interpreter",
           box64_cpu_get_dynarec_enabled(),
           box64_cpu_has_lbt());
    CHECK(box64_cpu_has_lbt() == 1, "Expected cpuext.lbt == 1 on 3A6000 4K kernel!");
    CHECK(box64_cpu_get_dynarec_enabled() == use_dynarec, "dynarec mode mismatch!");

    run_test_arith_flags_xmm();
    run_test_gs_teb();
    run_test_syscall_redirect_and_reentrant();
    run_test_fault_recovery();
    run_test_smc();
    run_test_iretq();
    run_test_async_stop();
    run_test_traps();
    run_test_mt_and_direct_host_smc();
    run_test_unaligned_16bit_locks();
    run_test_heavens_gate_wow64();

    printf("=== ALL 11 TESTS PASSED (%s) ===\n", use_dynarec ? "LA64+LBT DynaRec" : "Interpreter");
    return 0;
}
