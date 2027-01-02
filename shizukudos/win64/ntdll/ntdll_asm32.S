# SPDX-License-Identifier: GPL-2.0-only
# 32-bit ntdll assembly helpers (AT&T syntax).

    .text
    .globl _RtlCaptureContext@4
    .def _RtlCaptureContext@4; .scl 2; .type 32; .endef
# void __stdcall RtlCaptureContext(PCONTEXT ctx)
# Control, integer and segment registers of the caller: EIP/ESP describe the instruction after the call.
_RtlCaptureContext@4:
    pushfl
    pushl %eax
    movl 12(%esp), %eax             # ctx
    movl $0x10007, 0(%eax)          # CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS
    movl %edi, 156(%eax)
    movl %esi, 160(%eax)
    movl %ebx, 164(%eax)
    movl %edx, 168(%eax)
    movl %ecx, 172(%eax)
    popl %ecx                       # the caller's EAX
    movl %ecx, 176(%eax)
    popl %ecx                       # EFLAGS
    movl %ecx, 192(%eax)
    movl %ebp, 180(%eax)
    movl (%esp), %ecx               # return address
    movl %ecx, 184(%eax)
    leal 8(%esp), %ecx              # ESP after the return and the argument
    movl %ecx, 196(%eax)
    xorl %ecx, %ecx
    movw %cs, %cx
    movl %ecx, 188(%eax)
    movw %ss, %cx
    movl %ecx, 200(%eax)
    movw %ds, %cx
    movl %ecx, 152(%eax)
    movw %es, %cx
    movl %ecx, 148(%eax)
    movw %fs, %cx
    movl %ecx, 144(%eax)
    movw %gs, %cx
    movl %ecx, 140(%eax)
    movl 172(%eax), %ecx
    movl 176(%eax), %eax
    ret $4
