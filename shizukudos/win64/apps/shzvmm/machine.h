/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_VMM_MACHINE_H
#define SHZ_VMM_MACHINE_H

#include "vmm.h"

enum { MACHINE_RUNNING, MACHINE_IDLE, MACHINE_HALTED, MACHINE_ERROR };

extern int machine_verbose;
int machine_create(const vmconfig_t *c, const char *bios, const char *vgabios, char *why, unsigned cap);
void machine_destroy(void);
void machine_reset(void);
void machine_poll(void);
int machine_run_slice(char *why, unsigned cap);         /* MACHINE_* */
int machine_interrupt_waiting(void);
const char *machine_no_backend_text(uint32_t reason, uint32_t flags);
shz_vm_state *machine_cpu(void);
uint32_t machine_ram_bytes(void);
uint8_t *machine_ram(void);

void plat_time_init(void);
uint64_t plat_tsc(void);

#endif
