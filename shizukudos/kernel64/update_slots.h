/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef K64_UPDATE_SLOTS_H
#define K64_UPDATE_SLOTS_H
#include "../abi/shz_slot.h"

struct process;
void k64_update_init(void);                    /* after disk_init(): which slot is running */
void k64_update_desktop_started(int pid);      /* the desktop or logon helper: confirms a trial after it stays up */
void k64_update_session_started(void);         /* a signed-in session: confirms a trial at once */
int32_t k64_update_syscall(struct process *p, uint32_t op, uint64_t arg, uint64_t ubuf, uint64_t len);
int shz_auth_update_allowed(struct process *p);    /* sysk32_auth.c */
#endif
