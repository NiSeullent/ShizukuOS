/* SPDX-License-Identifier: GPL-2.0-only
 * See power.c.
 */
#ifndef K64_POWER_H
#define K64_POWER_H
#include "k64.h"

#define K64_POWER_RESTART 1u
#define K64_POWER_OFF 2u

void k64_power_init(const shz_bootinfo_t *bi);  /* once, right after mem_init: reads the ACPI tables */
void k64_writeback_start(void);                 /* once, after sched_init */
int k64_power_request(uint32_t action);         /* 0 accepted, 1 already in progress, -1 no thread */
#endif
