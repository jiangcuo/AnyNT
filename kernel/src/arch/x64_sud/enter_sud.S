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
// };
// [[noreturn]] void anynt_enter_x64(const EnterX64* regs);  // System V arg0 in %rdi
    .global anynt_enter_x64
    .type anynt_enter_x64, %function
    .p2align 4
anynt_enter_x64:
    movq    %rdi, %r11              // keep struct pointer in volatile %r11
    cld                             // Windows x64 ABI mandates DF = 0
    ldmxcsr 0x90(%r11)              // clean MXCSR (0x1F80)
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

    .section .note.GNU-stack,"",%progbits
