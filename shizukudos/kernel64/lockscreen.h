/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_K64_LOCKSCREEN_H
#define SHZ_K64_LOCKSCREEN_H
#include "proc_internal.h"
#include "../accounts/account.h"

/* Locks the screen for the session `who`, whose account is named `name`. Does nothing when it is locked already. */
int32_t k64_lock_engage(const shz_subject *who, const char *name);
void k64_lock_release(void);
/* The lock screen process while the screen is locked, else 0. */
uint32_t k64_lock_pid(void);
int k64_lock_active(void);

/* sysk32_auth.c: starts LOCK.EXE (from the system image only) as that account, suspended. */
int32_t shz_auth_launch_lock(const shz_subject *who, const char *command, process_t **child, thread_t **thread);
#endif
