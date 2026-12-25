/* SPDX-License-Identifier: GPL-2.0-only
 * The control centre (quick settings opened from the menu bar or Win+A) and the desktop appearance it controls. */
#ifndef SHZ_CENTER_H
#define SHZ_CENTER_H
#include "shell.h"

/* Appearance: read the saved choice before the first theme is published, hand it to the window manager once the
 * shell's windows exist, and give back a plain desktop when the shell ends. */
void ShzLookStartup(void);
void ShzLookApply(void);
void ShzLookReset(void);

BOOL ShzHangulOn(void);
void ShzHangulToggle(void);

BOOL ShzCenterRegister(void);
void ShzCenterToggle(int right, int top);        /* right and top edge of the panel, screen pixels */
void ShzCenterClose(void);
void ShzCenterDestroy(void);
#endif
