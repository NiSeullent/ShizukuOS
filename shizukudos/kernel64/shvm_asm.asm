; SPDX-License-Identifier: GPL-2.0-only
; ShizukuVM world switches. First, VMRUN for AMD-V (shvm_svm.c). Called with GIF clear and host interrupts enabled, so a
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

; Intel VT-x (shvm_vmx.c), called with interrupts off and the VMCS current. Loads the guest's general registers,
; points the VMCS host RSP and RIP here and enters with VMLAUNCH (the VMCS is cleared after every exit).
;
;   int shvm_vmx_launch(uint64_t *gpr);         0 after a VM exit, 1 when VMLAUNCH itself failed
;
; RSP of the guest lives in the VMCS, not in gpr[].
global shvm_vmx_launch
shvm_vmx_launch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi                    ; gpr[]
    mov rax, 0x6c14             ; host RSP
    vmwrite rax, rsp
    mov rax, 0x6c16             ; host RIP
    lea rdx, [rel .exit]
    vmwrite rax, rdx
    mov rax, [rdi + 0 * 8]
    mov rcx, [rdi + 1 * 8]
    mov rdx, [rdi + 2 * 8]
    mov rbx, [rdi + 3 * 8]
    mov rbp, [rdi + 5 * 8]
    mov rsi, [rdi + 6 * 8]
    mov r8,  [rdi + 8 * 8]
    mov r9,  [rdi + 9 * 8]
    mov r10, [rdi + 10 * 8]
    mov r11, [rdi + 11 * 8]
    mov r12, [rdi + 12 * 8]
    mov r13, [rdi + 13 * 8]
    mov r14, [rdi + 14 * 8]
    mov r15, [rdi + 15 * 8]
    mov rdi, [rdi + 7 * 8]
    vmlaunch
    ; only reached when the entry failed
    mov eax, 1
    add rsp, 8
    jmp .out
.exit:
    xchg rdi, [rsp]             ; RDI = gpr[], guest RDI parked on the stack
    mov [rdi + 0 * 8], rax
    mov [rdi + 1 * 8], rcx
    mov [rdi + 2 * 8], rdx
    mov [rdi + 3 * 8], rbx
    mov [rdi + 5 * 8], rbp
    mov [rdi + 6 * 8], rsi
    mov [rdi + 8 * 8], r8
    mov [rdi + 9 * 8], r9
    mov [rdi + 10 * 8], r10
    mov [rdi + 11 * 8], r11
    mov [rdi + 12 * 8], r12
    mov [rdi + 13 * 8], r13
    mov [rdi + 14 * 8], r14
    mov [rdi + 15 * 8], r15
    pop rax                     ; guest RDI
    mov [rdi + 7 * 8], rax
    xor eax, eax
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
