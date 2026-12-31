/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SHZ_GFX_CAPTURE_H
#define SHZ_GFX_CAPTURE_H
#include "gfx.h"

int32_t cap_winop(process_t *cur, shz_winop_t *o);          /* NtUserWindowOp CAPTURE; takes gfx_lock */
int cap_window_private(const gwin_t *w);                    /* lock held: left out of captures and previews */
int cap_screen_locked(void);                                /* lock held: a full-screen secure window is up */

#endif
