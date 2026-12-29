// Native x86_64 Syscall User Dispatch (SUD) restorer and guest entry trampoline for AnyNT.
//
// Everything between `anynt_sud_allow_start` and `anynt_sud_allow_end` is registered as
// the always-allowed code window in PR_SET_SYSCALL_USER_DISPATCH. This guarantees that
// `anynt_rt_sigreturn` can execute __NR_rt_sigreturn (15) cleanly even after
// `t_sud_selector` has been flipped back to SYSCALL_DISPATCH_FILTER_BLOCK (1).

    .text
    .p2align 4
    .global anynt_sud_allow_start
anynt_sud_allow_start:

// Custom SA_RESTORER installed via raw SYS_rt_sigaction (glibc's sigaction wrapper
// overwrites sa_restorer with libc's __restore_rt, which lies outside this window).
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
//   0x80: rip   0x88: selector_ptr (uint8_t*)   0x90: mxcsr (uint32_t)
// };
// [[noreturn]] void anynt_enter_x64(const EnterX64* regs);  // System V arg0 in %rdi
    .global anynt_enter_x64
    .type anynt_enter_x64, %function
    .p2align 4
anynt_enter_x64:
    movq    %rdi, %r11              // keep struct pointer in volatile %r11
    cld                             // Windows x64 ABI mandates DF = 0
    ldmxcsr 0x90(%r11)              // clean MXCSR (0x1F80)
    movq    0x88(%r11), %rax        // &t_sud_selector
    movb    $1, (%rax)              // SYSCALL_DISPATCH_FILTER_BLOCK = 1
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

    .p2align 4
    .global anynt_sud_allow_end
anynt_sud_allow_end:
    nop

    .section .note.GNU-stack,"",%progbits
