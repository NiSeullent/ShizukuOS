/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_TLB_H
#define SHZ_TLB_H
#include <stdint.h>

/* After vm_unmap / vm_protect / a remap of [va, va + pages * 4096): invalidate it on every other CPU that runs threads
 * and return when they have. Call before the old frame is freed. Does nothing while only the boot CPU runs threads. */
void tlb_shootdown(uint64_t va, uint64_t pages);
/* Answer a pending request. For loops that spin with interrupts off on a lock a sender may hold. */
void tlb_poll(void);
int tlb_has_remote(void);
uint64_t tlb_request_count(void);
void tlb_cpu_join(unsigned cpu);
void tlb_cpu_leave(unsigned cpu);

#endif
