/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM kernel interface: the CPU virtualization part of ShizukuVM, shared by Kernel64 (kernel64/shvm*.c) and the
 * virtual machine process (win64/apps/shzvmm). The kernel owns only what needs ring 0: nested page tables, guest memory
 * and the processor's VM entry and exit. Every device is emulated by the user process that created the machine.
 *
 *   NtShzVmQuery(shz_vm_info *info)
 *   NtShzVmCreate(HANDLE *out)
 *   NtShzVmMap(HANDLE vm, ULONG64 gpa, ULONG64 bytes, ULONG64 *user_va)   new zeroed guest memory, also mapped here;
 *                                                                          with *user_va set, moves that range to gpa
 *   NtShzVmRun(HANDLE vm, shz_vm_run *run)                                 runs one virtual CPU until it needs help
 *
 * The whole guest CPU state travels in shz_vm_run, so the kernel keeps none of it between calls: saving a machine is
 * saving this structure, the guest memory and the device models. Every structure starts with its size. */
#ifndef SHZ_ABI_VM_H
#define SHZ_ABI_VM_H

#include <stdint.h>

#define SHZ_VM_ABI_VERSION 1u

/* shz_vm_info.backend */
#define SHZ_VM_BACKEND_NONE 0u
#define SHZ_VM_BACKEND_SVM  1u          /* AMD-V with nested paging */
#define SHZ_VM_BACKEND_VMX  2u          /* Intel VT-x with EPT and unrestricted guest */

/* shz_vm_info.reason: why there is no backend (SHZ_VM_OK when there is one) */
#define SHZ_VM_OK                 0u
#define SHZ_VM_NO_CPU_SUPPORT     1u    /* the processor has neither VT-x nor AMD-V */
#define SHZ_VM_FIRMWARE_DISABLED  2u    /* the processor has it, the firmware setting is off */
#define SHZ_VM_NO_NESTED_PAGING   3u    /* AMD-V without NPT, or VT-x without EPT / unrestricted guest (or older) */
#define SHZ_VM_INIT_FAILED        4u    /* the processor refused to enter virtualization mode */
#define SHZ_VM_NESTED_BROKEN      5u    /* nested paging did not isolate a test guest (some emulators) */

/* shz_vm_info.flags */
#define SHZ_VM_INFO_UNDER_HYPERVISOR 1u /* ShizukuOS is itself running in a virtual machine (nested virtualization) */

typedef struct {
    uint32_t size, version;
    uint32_t backend, reason, flags, reserved;
    uint64_t max_memory;                /* largest guest memory one machine may map, bytes */
    char cpu_vendor[16];
} shz_vm_info;

typedef struct {
    uint16_t selector;
    uint16_t attrib;                    /* type[3:0] S DPL[2] P AVL L DB G, as in the AMD VMCB (12 bits) */
    uint32_t limit;                     /* byte granular */
    uint64_t base;
} shz_vm_seg;

/* Register indexes of shz_vm_state.gpr, in instruction encoding order. */
enum { SHZ_RAX, SHZ_RCX, SHZ_RDX, SHZ_RBX, SHZ_RSP, SHZ_RBP, SHZ_RSI, SHZ_RDI,
       SHZ_R8, SHZ_R9, SHZ_R10, SHZ_R11, SHZ_R12, SHZ_R13, SHZ_R14, SHZ_R15 };
enum { SHZ_SEG_ES, SHZ_SEG_CS, SHZ_SEG_SS, SHZ_SEG_DS, SHZ_SEG_FS, SHZ_SEG_GS, SHZ_SEG_LDTR, SHZ_SEG_TR,
       SHZ_SEG_GDTR, SHZ_SEG_IDTR, SHZ_SEG_COUNT };

typedef struct {
    uint64_t gpr[16];
    uint64_t rip, rflags;
    shz_vm_seg seg[SHZ_SEG_COUNT];
    uint64_t cr0, cr2, cr3, cr4, cr8, efer, dr6, dr7;
    uint64_t star, lstar, cstar, sfmask, kernel_gs_base, sysenter_cs, sysenter_esp, sysenter_eip, pat;
    uint64_t pending_event;             /* an event whose delivery an exit interrupted (VMCB EVENTINJ format) */
    uint32_t interrupt_shadow, cpl;
    uint64_t tsc_offset;                /* guest time-stamp counter minus the host's */
    uint8_t fpu[512];                   /* FXSAVE image */
} shz_vm_state;

/* shz_vm_run.request (input) */
#define SHZ_VM_REQ_INJECT 1u            /* deliver external interrupt `irq_vector` as soon as the guest accepts one */

/* shz_vm_run.exit_reason */
#define SHZ_VM_EXIT_HOST      1u        /* a host interrupt arrived: run timers and devices, then continue */
#define SHZ_VM_EXIT_IO        2u        /* IN/OUT; io_* and next_rip describe it */
#define SHZ_VM_EXIT_HLT       3u        /* the guest halted; rip is already past the HLT */
#define SHZ_VM_EXIT_MEMORY    4u        /* access to guest-physical fault_gpa, which has no memory */
#define SHZ_VM_EXIT_SHUTDOWN  5u        /* triple fault: reset the machine */
#define SHZ_VM_EXIT_WINDOW    6u        /* the guest can now take the requested interrupt */
#define SHZ_VM_EXIT_ERROR     7u        /* entry failed or an exit the kernel does not handle; see hw_reason */

/* shz_vm_run.io_flags */
#define SHZ_VM_IO_IN     1u
#define SHZ_VM_IO_STRING 2u
#define SHZ_VM_IO_REP    4u

typedef struct {
    uint32_t size, request;
    uint32_t irq_vector, injected;      /* injected: 1 when irq_vector was delivered during this run */
    uint32_t exit_reason, hw_reason;
    uint32_t io_port, io_size, io_flags, io_addr_size;  /* sizes in bytes */
    uint32_t io_seg, reserved;          /* segment of a string OUT's source (SHZ_SEG_*), or SHZ_SEG_COUNT when the
                                           processor does not report it and the caller must read the prefixes at rip;
                                           string IN always uses ES */
    uint64_t next_rip, fault_gpa, hw_info;
    shz_vm_state st;
} shz_vm_run;

#endif
