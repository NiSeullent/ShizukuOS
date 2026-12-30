/* SPDX-License-Identifier: GPL-2.0-only
 * For the files host tests link (or #include) without tlb.c: one CPU, nothing to invalidate. tlb.c overrides these weak
 * definitions in the kernel; the guard keeps one copy when a test includes several such files in one unit. */
#ifndef SHZ_TLB_STUBS_H
#define SHZ_TLB_STUBS_H
#include "tlb.h"

void __attribute__((weak)) tlb_shootdown(uint64_t va, uint64_t pages) { (void)va; (void)pages; }
void __attribute__((weak)) tlb_poll(void) {}
int __attribute__((weak)) tlb_has_remote(void) { return 0; }
void __attribute__((weak)) tlb_cpu_join(unsigned cpu) { (void)cpu; }
void __attribute__((weak)) tlb_cpu_leave(unsigned cpu) { (void)cpu; }

#endif
