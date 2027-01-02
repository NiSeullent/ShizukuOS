; SPDX-License-Identifier: GPL-2.0-only
; ShizukuVM: the VMRUN world switch for AMD-V (shvm_svm.c). Called with GIF clear and host interrupts enabled, so a
; host interrupt ends the guest with an INTR exit and is taken once the caller sets GIF again.
;
;   void shvm_svm_launch(uint64_t guest_vmcb_pa, uint64_t *gpr, uint64_t host_vmcb_pa);
;
; gpr[] is in instruction encoding order. RAX and RSP of the guest live in the VMCB, not here. VMLOAD/VMSAVE switch
; FS, GS, TR, LDTR, KernelGSBase, STAR, LSTAR, CSTAR, SFMASK and the SYSENTER registers.
bits 64
default rel
section .text

global shvm_svm_launch
shvm_svm_launch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdx                    ; host VMCB
    push rsi                    ; gpr[]
    mov rax, rdx
    vmsave
    mov rax, rdi
    vmload
    mov rcx, [rsi + 1 * 8]
    mov rdx, [rsi + 2 * 8]
    mov rbx, [rsi + 3 * 8]
    mov rbp, [rsi + 5 * 8]
    mov rdi, [rsi + 7 * 8]
    mov r8,  [rsi + 8 * 8]
    mov r9,  [rsi + 9 * 8]
    mov r10, [rsi + 10 * 8]
    mov r11, [rsi + 11 * 8]
    mov r12, [rsi + 12 * 8]
    mov r13, [rsi + 13 * 8]
    mov r14, [rsi + 14 * 8]
    mov r15, [rsi + 15 * 8]
    mov rsi, [rsi + 6 * 8]
    vmrun                       ; RAX = guest VMCB, preserved across the exit
    vmsave
    xchg rsi, [rsp]             ; RSI = gpr[], guest RSI parked on the stack
    mov [rsi + 1 * 8], rcx
    mov [rsi + 2 * 8], rdx
    mov [rsi + 3 * 8], rbx
    mov [rsi + 5 * 8], rbp
    mov [rsi + 7 * 8], rdi
    mov [rsi + 8 * 8], r8
    mov [rsi + 9 * 8], r9
    mov [rsi + 10 * 8], r10
    mov [rsi + 11 * 8], r11
    mov [rsi + 12 * 8], r12
    mov [rsi + 13 * 8], r13
    mov [rsi + 14 * 8], r14
    mov [rsi + 15 * 8], r15
    pop rax                     ; guest RSI
    mov [rsi + 6 * 8], rax
    pop rax                     ; host VMCB
    vmload
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
