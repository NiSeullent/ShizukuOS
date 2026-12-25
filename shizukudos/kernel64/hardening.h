/* SPDX-License-Identifier: GPL-2.0-only
 * CPU self-protection bits, shared by the boot processor and the application processors. Header-only for the AP side
 * so that host tests which compile cpu_bringup.c need no extra object. */
#ifndef SHZ_HARDENING_H
#define SHZ_HARDENING_H
#include "k64.h"

#define CR4_UMIP (1ull << 11)
#define CR4_SMEP (1ull << 20)
#define CR4_SMAP (1ull << 21)

static inline uint64_t arch_hardening_supported(void)
{
    uint32_t a = 0, b, c = 0, d;
    uint64_t bits = 0;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    if (a < 7)
        return 0;
    a = 7;
    c = 0;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    if (b & (1u << 7)) bits |= CR4_SMEP;
    if (b & (1u << 20)) bits |= CR4_SMAP;
    if (c & (1u << 2)) bits |= CR4_UMIP;
    return bits;
}

/* An application processor takes the boot processor's protections before it runs any other C code path. */
static inline void arch_harden_ap(void) { write_cr4(read_cr4() | arch_hardening_supported()); }

void arch_harden_cpu(void);             /* boot processor, on the kernel's own page tables */
uint64_t arch_canary_value(void);
extern uint64_t __stack_chk_guard;
int arch_probe_fixup(struct regs *r);   /* isr_dispatch: 1 when the fault was an armed self-test probe */
int64_t arch_hardening_probe(void);     /* CR4 bits that stopped a ring-0 access to a user page, -1 on setup failure */
unsigned arch_wx_probe(void);           /* 7 when kernel text is not writable and kernel data not executable */
#endif
