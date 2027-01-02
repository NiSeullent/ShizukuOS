/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM, kernel part: shared between the object/memory side (shvm.c) and the two processor backends
 * (shvm_svm.c for AMD-V, shvm_vmx.c for Intel VT-x). The interface to user mode is abi/shz_vm.h. */
#ifndef K64_SHVM_H
#define K64_SHVM_H

#include "proc_internal.h"
#include "../abi/shz_vm.h"

#define SHVM_REGIONS 16
#define SHVM_MAX_GPA 0x100000000ull             /* guest-physical addresses below 4 GiB */

typedef struct shvm {
    process_t *owner;                           /* the only process that may use the machine; 0 once it is gone */
    uint64_t nested_root;                       /* physical address of the nested PML4 */
    uint64_t pages;                             /* guest pages allocated */
    kmutex_t lock;                              /* one caller at a time */
    struct { uint64_t gpa, uva, bytes; } region[SHVM_REGIONS];
    uint32_t generation;                        /* bumped whenever the nested tables change */
    void *cpu;                                  /* backend state (VMCB / VMCS) */
    struct shvm *next;
    uint8_t fpu[512] __attribute__((aligned(16)));
} shvm_t;

typedef struct {
    uint32_t backend;
    int (*init)(shvm_t *vm);                    /* allocates vm->cpu; 0 = ok */
    void (*destroy)(shvm_t *vm);
    void (*run)(shvm_t *vm, shz_vm_run *run);   /* fills exit_reason; guest state in run->st both ways */
    uint64_t leaf_bits, table_bits;             /* nested page table entry flags */
} shvm_backend_t;

/* The processor's backend, probed once; 0 with *reason set when there is none. */
const shvm_backend_t *shvm_svm_probe(uint32_t *reason);
const shvm_backend_t *shvm_vmx_probe(uint32_t *reason);

/* The host view of guest-physical memory, or 0 where the machine has none; at most up to the end of that page. */
const void *shvm_guest_ptr(shvm_t *vm, uint64_t gpa);

/* Instructions the kernel answers itself (CPUID, MSR). Both advance rip past the instruction of `length` bytes. */
void shvm_emulate_cpuid(shz_vm_state *st, unsigned length);
void shvm_emulate_msr(shz_vm_state *st, int write, unsigned length);

/* Guest FPU state is loaded only between these two, with interrupts off. */
static inline void shvm_fpu_swap_in(const uint8_t *guest, uint8_t *host)
{
    __asm__ volatile("fxsave64 (%0); fxrstor64 (%1)" :: "r"(host), "r"(guest) : "memory");
}
static inline void shvm_fpu_swap_out(uint8_t *guest, const uint8_t *host)
{
    __asm__ volatile("fxsave64 (%0); fxrstor64 (%1)" :: "r"(guest), "r"(host) : "memory");
}

#define SHVM_CPUS 16
extern void shvm_svm_launch(uint64_t guest_vmcb_pa, uint64_t *gpr, uint64_t host_vmcb_pa);

#endif
