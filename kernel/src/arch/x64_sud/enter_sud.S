// Native x86_64 Syscall User Dispatch (SUD) + WOW64 32-bit compatibility mode trampolines.
//
// Everything between `anynt_sud_allow_start` and `anynt_sud_allow_end` is whitelisted in
// PR_SET_SYSCALL_USER_DISPATCH so `anynt_rt_sigreturn` executes __NR_rt_sigreturn (15)
// cleanly even after `t_sud_selector` has been flipped back to BLOCK (1).
//
// Every Windows thread's signal stack (altstack and callout stacks) is allocated from a
// 1 MiB-aligned virtual pool `[g_stack_pool_base, g_stack_pool_end)`. The bottom page of
// each 1 MiB slot stores `struct SignalTls`:
//   0x00: u64 host_fsbase     (Linux glibc TLS %fs base)
//   0x08: u64 teb64           (Windows 64-bit TEB %gs base)
//   0x10: u64 teb32           (Windows 32-bit TEB %fs base when g_wow != 0)
//   0x18: u8* sud_selector    (&t_sud_selector)
//   0x20: u32 is_wow          (1 for 32-bit WOW64 process, else 0)
//   0x28: u64 fast_sp         (host stack top available for fast-syscall frames)
//
// Because Linux switches %rsp onto the 1 MiB-aligned altstack before entering any signal
// handler, `(%rsp & ~0xFFFFF)` always locates `SignalTls` — even when a signal arrives
// from 32-bit compatibility mode (CS=0x23, FS_BASE=TEB32) or immediately after wow64cpu.dll
// executes `mov gs, 0x2b` (which zeroes GS_BASE).

    .text
    .p2align 4
    .global anynt_sud_allow_start
anynt_sud_allow_start:

// Custom SA_RESTORER installed via raw SYS_rt_sigaction.
    .global anynt_rt_sigreturn
    .type anynt_rt_sigreturn, %function
    .p2align 4
anynt_rt_sigreturn:
    movq    $15, %rax               // __NR_rt_sigreturn on x86_64
    syscall
    ud2                             // unreachable; ensures RIP after syscall < anynt_sud_allow_end
    .size anynt_rt_sigreturn, .-anynt_rt_sigreturn

// struct EnterX64 {
//   0x00: rax   0x08: rbx   0x10: rcx   0x18: rdx
//   0x20: rsi   0x28: rdi   0x30: rbp   0x38: rsp
//   0x40: r8    0x48: r9    0x50: r10   0x58: r11
//   0x60: r12   0x68: r13   0x70: r14   0x78: r15
//   0x80: rip   0x88: selector_ptr (uint8_t*)   0x90: mxcsr (uint32_t)   0x94: is_wow (uint32_t)
//   0x98: teb64 (uint64_t)  0xA0: teb32 (uint64_t)
//   0xA8: fast_sp_slot (uint64_t*)  0xB0: xmm_ptr (const void*)
//   0xB8: rflags (uint64_t)         0xC0: fcw (uint16_t)
// };
// [[noreturn]] void anynt_enter_x64(const EnterX64* regs);  // System V arg0 in %rdi
    .global anynt_enter_x64
    .type anynt_enter_x64, %function
    .p2align 4
anynt_enter_x64:
    movq    %rdi, %r11              // keep struct pointer in volatile %r11
    // Record current host stack headroom below this frame if requested (initial entry & callouts).
    movq    0xA8(%r11), %rax        // fast_sp_slot
    testq   %rax, %rax
    jz      0f
    leaq    -128(%rsp), %rcx
    andq    $-16, %rcx
    movq    %rcx, (%rax)
0:
    // Optional full XMM0..15 + x87 FCW restore (used when redirecting after APC / SetThreadContext).
    movq    0xB0(%r11), %rax        // xmm_ptr
    testq   %rax, %rax
    jz      4f
    movups  0x00(%rax), %xmm0
    movups  0x10(%rax), %xmm1
    movups  0x20(%rax), %xmm2
    movups  0x30(%rax), %xmm3
    movups  0x40(%rax), %xmm4
    movups  0x50(%rax), %xmm5
    movups  0x60(%rax), %xmm6
    movups  0x70(%rax), %xmm7
    movups  0x80(%rax), %xmm8
    movups  0x90(%rax), %xmm9
    movups  0xA0(%rax), %xmm10
    movups  0xB0(%rax), %xmm11
    movups  0xC0(%rax), %xmm12
    movups  0xD0(%rax), %xmm13
    movups  0xE0(%rax), %xmm14
    movups  0xF0(%rax), %xmm15
4:
    cmpw    $0, 0xC0(%r11)          // fcw?
    je      5f
    fldcw   0xC0(%r11)
5:
    ldmxcsr 0x90(%r11)              // clean or restored MXCSR
    // Arm SUD BLOCK BEFORE swapping %fs -> TEB32 so any nested SIGUSR1 sees prev_sel=1
    // (and host_pc(rip)==true) and re-restores TEB32 on exit.
    movq    0x88(%r11), %rax        // &t_sud_selector
    movb    $1, (%rax)              // SYSCALL_DISPATCH_FILTER_BLOCK = 1
    movq    0x98(%r11), %rax        // teb64
    wrgsbase %rax                   // ensure %gs base = TEB64
    cmpl    $0, 0x94(%r11)          // is_wow?
    je      1f
    movl    $0x2b, %eax
    movw    %ax, %ds                // flat 4GB selectors required in 32-bit compat mode (CS=0x23)
    movw    %ax, %es
    movw    %ax, %fs
    movq    0xA0(%r11), %rax        // teb32
    wrfsbase %rax                   // %fs base = TEB32 for 32-bit compatibility mode
1:
    // Restore user RFLAGS (or clear DF) while still on the host stack; subsequent movq/jmp preserve flags.
    movq    0xB8(%r11), %rax        // rflags
    testq   %rax, %rax
    jz      6f
    pushq   %rax
    popfq
    jmp     7f
6:
    cld                             // Windows x64 ABI mandates DF = 0
7:
    movq    0x38(%r11), %rsp        // switch to Windows guest stack
    movq    0x00(%r11), %rax
    movq    0x08(%r11), %rbx
    movq    0x10(%r11), %rcx
    movq    0x18(%r11), %rdx
    movq    0x20(%r11), %rsi
    movq    0x28(%r11), %rdi
    movq    0x30(%r11), %rbp
    movq    0x40(%r11), %r8
    movq    0x48(%r11), %r9
    movq    0x50(%r11), %r10
    movq    0x60(%r11), %r12
    movq    0x68(%r11), %r13
    movq    0x70(%r11), %r14
    movq    0x78(%r11), %r15
    movq    0x80(%r11), %r11        // target Windows RIP (volatile in MS x64 ABI)
    jmp     *%r11
    .size anynt_enter_x64, .-anynt_enter_x64

// Fast user-space syscall trampoline entered directly from hotpatched 64-bit ntdll.dll / win32u.dll
// stubs (bypassing Linux SUD SIGSYS + rt_sigreturn).
//
// Patched 24-byte stub layout:
//   +00: 4C 8B D1                   mov r10, rcx       (untouched -> bind_syscalls still parses SSN!)
//   +03: B8 <u32 ssn>               mov eax, ssn       (untouched)
//   +08: 49 BB <u64 &trampoline>    movabs r11, &anynt_sud_fast_syscall
//   +18: 41 FF E3                   jmp r11
//   +21: 90 90                      nop; nop
//   +23: C3                         ret                (untouched -> used as g_stub_ret_rip[ssn])
//
// Entry state:
//   %eax = ssn, %r10 = arg0, %rdx = arg1, %r8 = arg2, %r9 = arg3
//   %rsp = guest_rsp ([guest_rsp] = caller return address, [guest_rsp+0x28..] = stack args)
//   %r11, %rcx = free scratch (clobbered by hardware x64 syscall anyway)
//   %gs:0x1FF8 = SignalTls* (primary altstack slot base)
//
// struct FastFrame (size 0x280, 16-byte aligned at %rsp):
//   0x00: r10   0x08: rdx   0x10: r8    0x18: r9
//   0x20: rsp   0x28: rbp   0x30: rbx   0x38: rsi   0x40: rdi
//   0x48: r12   0x50: r13   0x58: r14   0x60: r15   0x68: rax
//   0x80..0x27F: _libc_fpstate fp (FXSAVE ABI layout: cwd @ +0x00, mxcsr @ +0x18, _xmm[6..15] @ +0x100..+0x19F)
    .global anynt_sud_fast_syscall
    .type anynt_sud_fast_syscall, %function
    .p2align 4
anynt_sud_fast_syscall:
    // 1. Locate SignalTls* via %gs:0x1FF8 and validate it lies in the 1 MiB stack pool.
    movq    %gs:0x1FF8, %r11
    cmpq    anynt_stack_pool_base(%rip), %r11
    jb      anynt_sud_slow_fallback
    cmpq    anynt_stack_pool_end(%rip), %r11
    jae     anynt_sud_slow_fallback
    movq    0x28(%r11), %rcx        // tls->fast_sp
    testq   %rcx, %rcx
    jz      anynt_sud_slow_fallback

    // 2. Switch from Windows guest stack to per-thread host stack and reserve FastFrame (0x280).
    andq    $-16, %rcx
    subq    $0x280, %rcx
    movq    %rsp, 0x20(%rcx)        // frame->rsp = guest_rsp
    movq    %rcx, %rsp              // %rsp = &FastFrame (16-byte aligned for SysV ABI call)

    // 3. Disarm SUD selector FIRST, then restore host glibc TLS %fs if WOW64 (atomic order).
    movq    0x18(%r11), %rcx        // &t_sud_selector
    movb    $0, (%rcx)              // SYSCALL_DISPATCH_FILTER_ALLOW = 0
    cmpl    $0, 0x20(%r11)          // is_wow?
    je      1f
    movq    0x00(%r11), %rcx        // host_fsbase
    wrfsbase %rcx
1:
    cld                             // SysV ABI requires DF = 0

    // 4. Save syscall args + Windows x64 ABI callee-saved GPRs and FP/SIMD state directly into FastFrame.
    movq    %r10, 0x00(%rsp)
    movq    %rdx, 0x08(%rsp)
    movq    %r8,  0x10(%rsp)
    movq    %r9,  0x18(%rsp)
    movq    %rbp, 0x28(%rsp)
    movq    %rbx, 0x30(%rsp)
    movq    %rsi, 0x38(%rsp)
    movq    %rdi, 0x40(%rsp)
    movq    %r12, 0x48(%rsp)
    movq    %r13, 0x50(%rsp)
    movq    %r14, 0x58(%rsp)
    movq    %r15, 0x60(%rsp)
    movq    %rax, 0x68(%rsp)
    fnstcw  0x80(%rsp)              // frame->fp.cwd
    stmxcsr 0x98(%rsp)              // frame->fp.mxcsr
    movaps  %xmm6,  0x180(%rsp)     // frame->fp._xmm[6..15]
    movaps  %xmm7,  0x190(%rsp)
    movaps  %xmm8,  0x1A0(%rsp)
    movaps  %xmm9,  0x1B0(%rsp)
    movaps  %xmm10, 0x1C0(%rsp)
    movaps  %xmm11, 0x1D0(%rsp)
    movaps  %xmm12, 0x1E0(%rsp)
    movaps  %xmm13, 0x1F0(%rsp)
    movaps  %xmm14, 0x200(%rsp)
    movaps  %xmm15, 0x210(%rsp)

    movq    %r11, %rbx              // preserve SignalTls* in SysV callee-saved %rbx

    // Ensure default MXCSR (0x1F80) while running host C++ if guest altered rounding/masks.
    cmpl    $0x1F80, 0x98(%rsp)
    je      2f
    ldmxcsr .Lanynt_default_mxcsr(%rip)
2:
    // 5. Dispatch in C++: void anynt_cpp_fast_syscall(u32 ssn, FastFrame* frame, SignalTls* tls).
    movl    %eax, %edi
    movq    %rsp, %rsi
    movq    %rbx, %rdx
    call    anynt_cpp_fast_syscall

    // 6. Normal return: restore Windows x64 callee-saved state + return value (%rax).
    movaps  0x180(%rsp), %xmm6
    movaps  0x190(%rsp), %xmm7
    movaps  0x1A0(%rsp), %xmm8
    movaps  0x1B0(%rsp), %xmm9
    movaps  0x1C0(%rsp), %xmm10
    movaps  0x1D0(%rsp), %xmm11
    movaps  0x1E0(%rsp), %xmm12
    movaps  0x1F0(%rsp), %xmm13
    movaps  0x200(%rsp), %xmm14
    movaps  0x210(%rsp), %xmm15
    cmpl    $0x1F80, 0x98(%rsp)     // skip serializing ldmxcsr when MXCSR was default 0x1F80
    je      4f
    ldmxcsr 0x98(%rsp)
4:
    movq    0x68(%rsp), %rax        // NTSTATUS / win32k return value
    movq    0x60(%rsp), %r15
    movq    0x58(%rsp), %r14
    movq    0x50(%rsp), %r13
    movq    0x48(%rsp), %r12
    movq    0x40(%rsp), %rdi
    movq    0x38(%rsp), %rsi
    movq    0x28(%rsp), %rbp
    movq    0x20(%rsp), %rcx        // guest_rsp
    movq    %rbx, %r11              // SignalTls*
    movq    0x30(%rsp), %rbx        // guest %rbx

    // 7. Re-arm SUD BLOCK FIRST, then restore TEB64/TEB32 if WOW64 (atomic order).
    movq    0x18(%r11), %rdx        // &t_sud_selector (rdx is volatile in MS x64 ABI)
    movb    $1, (%rdx)              // SYSCALL_DISPATCH_FILTER_BLOCK = 1
    cmpl    $0, 0x20(%r11)          // is_wow?
    je      3f
    movq    0x08(%r11), %rdx        // teb64
    wrgsbase %rdx
    movl    $0x2b, %edx
    movw    %dx, %fs
    movq    0x10(%r11), %rdx        // teb32
    wrfsbase %rdx
3:
    movq    %rcx, %rsp              // restore guest %rsp ([%rsp] = caller return address)
    ret
    .size anynt_sud_fast_syscall, .-anynt_sud_fast_syscall

// Common assembly signal entry/exit wrappers. Placed inside [anynt_sud_allow_start,
// anynt_sud_allow_end) so host_pc(rip) is always true during the selector/fsbase transition.
.macro DEFINE_SIG_WRAPPER name, cpp_target
    .global \name
    .type \name, %function
    .p2align 4
\name:
    pushq   %rbx                    // callee-saved: SignalTls* (or 0 if outside pool)
    pushq   %r12                    // callee-saved: prev_sel (0 or 1)
    subq    $8, %rsp                // keep 16-byte stack alignment before C++ call
    xorl    %ebx, %ebx
    xorl    %r12d, %r12d
    movq    %rsp, %rax
    cmpq    anynt_stack_pool_base(%rip), %rax
    jb      1f
    cmpq    anynt_stack_pool_end(%rip), %rax
    jae     1f
    andq    $-0x100000, %rax        // base of 1 MiB-aligned slot = SignalTls*
    movq    %rax, %rbx
    movq    0x00(%rbx), %rax        // host_fsbase
    wrfsbase %rax                   // restore host glibc TLS (%fs) BEFORE any C++ runs
    movq    0x08(%rbx), %rax        // teb64
    wrgsbase %rax                   // heal TEB64 (%gs) even if wow64cpu executed mov gs, 0x2b
    movq    0x18(%rbx), %rax        // &t_sud_selector
    movzbl  (%rax), %r12d           // prev_sel
    movb    $0, (%rax)              // SYSCALL_DISPATCH_FILTER_ALLOW = 0
1:
    movq    %r12, %rcx              // arg3 = prev_sel
    call    \cpp_target
    testq   %rbx, %rbx
    jz      2f
    testl   %r12d, %r12d            // returning to guest (prev_sel == BLOCK)?
    jz      2f
    // Set SUD = BLOCK FIRST, then switch %fs -> TEB32 so nested signals stay atomic.
    movq    0x18(%rbx), %rax        // &t_sud_selector
    movb    $1, (%rax)              // SYSCALL_DISPATCH_FILTER_BLOCK = 1
    movq    0x08(%rbx), %rax        // teb64
    wrgsbase %rax
    cmpl    $0, 0x20(%rbx)          // is_wow?
    je      2f
    movl    $0x2b, %eax
    movw    %ax, %fs                // non-null 4GB flat selector required for CS=0x23
    movq    0x10(%rbx), %rax        // teb32
    wrfsbase %rax
2:
    addq    $8, %rsp
    popq    %r12
    popq    %rbx
    ret                             // returns to anynt_rt_sigreturn
    .size \name, .-\name
.endm

DEFINE_SIG_WRAPPER anynt_sig_sigsys, anynt_cpp_sigsys
DEFINE_SIG_WRAPPER anynt_sig_fault,  anynt_cpp_fault
DEFINE_SIG_WRAPPER anynt_sig_stop,   anynt_cpp_stop
DEFINE_SIG_WRAPPER anynt_sig_report, anynt_cpp_report

    .p2align 4
    .global anynt_sud_allow_end
anynt_sud_allow_end:
    nop

// Fallback OUTSIDE [anynt_sud_allow_start, anynt_sud_allow_end) so `syscall` traps cleanly via SUD
// if TEB64+0x1FF8 was ever uninitialized or overwritten.
    .global anynt_sud_slow_fallback
    .type anynt_sud_slow_fallback, %function
    .p2align 4
anynt_sud_slow_fallback:
    syscall
    ret
    .size anynt_sud_slow_fallback, .-anynt_sud_slow_fallback

    .section .rodata
    .p2align 2
.Lanynt_default_mxcsr:
    .long   0x1F80

    .section .note.GNU-stack,"",%progbits
