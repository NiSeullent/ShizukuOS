/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel self-protection: SMEP, SMAP, UMIP and the stack-protector canary.
 *
 * The kernel never touches user memory through user addresses (copy_from_user/copy_to_user translate the page tables
 * and go through the direct map), so SMAP needs no STAC/CLAC windows: any access that faults here is a bug. SFMASK
 * clears AC on SYSCALL and isr_common executes CLAC, so ring 3 cannot switch the check off.
 *
 * The bits are chosen from CPUID, so a hypervisor that hides a feature (the ShizukuOS Supervisor hides SMAP and
 * UMIP from its guests) simply gets the others. */
#include "hardening.h"

extern volatile uint8_t arch_smap_on;           /* start.asm: isr_common executes CLAC when set */

/* -mstack-protector-guard=global. kmain replaces the value before anything that returns can be entered. */
uint64_t __stack_chk_guard = 0x595e9fbd94fda700ull;

__attribute__((noreturn)) void __stack_chk_fail(void)
{
    kprintf("K64 STACK CORRUPTION: canary overwritten, detected at %llx\n",
            (unsigned long long)__builtin_return_address(0));
    for (;;)
        __asm__ volatile("ud2");                /* fatal #UD: the ordinary exception report and dead screen */
}

static void cpuid(uint32_t leaf, uint32_t r[4])
{
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0));
}

/* RDRAND when the CPU has it, mixed with the TSC. The low byte stays zero so a string overflow cannot reproduce it. */
__attribute__((no_stack_protector)) uint64_t arch_canary_value(void)
{
    uint32_t r[4], lo, hi;
    uint64_t v;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    v = (((uint64_t)hi << 32 | lo) * 0x9e3779b97f4a7c15ull) ^ __stack_chk_guard;
    cpuid(1, r);
    if (r[2] & (1u << 30)) {
        uint64_t rnd;
        unsigned char ok;
        for (unsigned i = 0; i < 10; ++i) {
            __asm__ volatile("rdrand %0; setc %1" : "=r"(rnd), "=qm"(ok));
            if (ok) {
                v ^= rnd;
                break;
            }
        }
    }
    return v & ~0xffull;
}

void arch_harden_cpu(void)
{
    const uint64_t bits = arch_hardening_supported();
    write_cr4(read_cr4() | bits);
    if (bits & CR4_SMAP) {
        arch_smap_on = 1;
        __asm__ volatile("clac" : : : "cc");
    }
}

/* ---- boot self-test: a one-shot fault fixup for two deliberate violations ---- */
static volatile uint64_t probe_at, probe_resume;
static volatile uint32_t probe_drops_return;

/* isr_dispatch: 1 when the #PF is the armed probe (kernel mode, this exact RIP). */
int arch_probe_fixup(struct regs *r)
{
    if ((r->cs & 3) || !probe_at || r->rip != probe_at)
        return 0;
    probe_at = 0;
    if (probe_drops_return)
        r->rsp += 8;                            /* the CALL into the user page already pushed a return address */
    r->rip = probe_resume;
    return 1;
}

static int probe_read(uint64_t va)
{
    uint32_t faulted = 1;
    probe_drops_return = 0;
    __asm__ volatile("lea 1f(%%rip), %%rax\n\t"
                     "mov %%rax, %[at]\n\t"
                     "lea 2f(%%rip), %%rax\n\t"
                     "mov %%rax, %[resume]\n\t"
                     "1: movb (%[va]), %%al\n\t"
                     "movl $0, %[faulted]\n"
                     "2:"
                     : [at] "=m"(probe_at), [resume] "=m"(probe_resume), [faulted] "+m"(faulted)
                     : [va] "r"(va)
                     : "rax", "memory");
    probe_at = 0;
    return (int)faulted;
}

static int probe_exec(uint64_t va)
{
    uint32_t faulted = 1;
    probe_drops_return = 1;
    __asm__ volatile("mov %[va], %[at]\n\t"
                     "lea 2f(%%rip), %%rax\n\t"
                     "mov %%rax, %[resume]\n\t"
                     "call *%[va]\n\t"
                     "movl $0, %[faulted]\n"
                     "2:"
                     : [at] "=m"(probe_at), [resume] "=m"(probe_resume), [faulted] "+m"(faulted)
                     : [va] "r"(va)
                     : "rax", "memory");
    probe_at = 0;
    return (int)faulted;
}

static int probe_write(uint64_t va)
{
    uint32_t faulted = 1;
    probe_drops_return = 0;
    __asm__ volatile("lea 1f(%%rip), %%rax\n\t"
                     "mov %%rax, %[at]\n\t"
                     "lea 2f(%%rip), %%rax\n\t"
                     "mov %%rax, %[resume]\n\t"
                     "movb (%[va]), %%al\n\t"
                     "1: movb %%al, (%[va])\n\t"          /* writes back the same byte if it is not stopped */
                     "movl $0, %[faulted]\n"
                     "2:"
                     : [at] "=m"(probe_at), [resume] "=m"(probe_resume), [faulted] "+m"(faulted)
                     : [va] "r"(va)
                     : "rax", "memory");
    probe_at = 0;
    return (int)faulted;
}

/* W^X: bit 0 a write to kernel text through the image alias faulted, bit 1 through the direct map, bit 2 a CALL into
 * kernel data faulted. */
unsigned arch_wx_probe(void)
{
    static uint8_t data_ret = 0xc3;
    const uint64_t code = (uint64_t)&arch_harden_cpu, f = irq_save();
    unsigned stopped = 0;
    if (probe_write(code)) stopped |= 1;
    if (probe_write(p2v(kimage_v2p(code)))) stopped |= 2;
    if (probe_exec((uint64_t)&data_ret)) stopped |= 4;
    irq_restore(f);
    return stopped;
}

/* Maps one user page holding a single RET in the unused low half of the kernel address space and tries to read and to
 * execute it from ring 0. Returns the features that stopped the access (CR4 bit positions), -1 on a setup failure. */
int64_t arch_hardening_probe(void)
{
    const uint64_t va = 0x0000200000000000ull, pa = pmm_alloc();
    uint64_t stopped = 0, f;
    if (!pa)
        return -1;
    *(uint8_t *)p2v(pa) = 0xc3;                 /* RET */
    f = irq_save();
    if (read_cr3() != kernel_pml4() || vm_map(kernel_pml4(), va, pa, PT_U)) {
        irq_restore(f);
        pmm_free(pa);
        return -1;
    }
    if (probe_read(va)) stopped |= CR4_SMAP;
    if (probe_exec(va)) stopped |= CR4_SMEP;
    KASSERT(vm_unmap(kernel_pml4(), va, 0) == 0);
    irq_restore(f);
    pmm_free(pa);
    return (int64_t)stopped;
}
