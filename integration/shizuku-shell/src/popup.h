/* SPDX-License-Identifier: GPL-2.0-only
 * The shell's one context-menu window (desktop, taskbar, task buttons). Original ShizukuOS code. */
#ifndef SHZ_POPUP_H
#define SHZ_POPUP_H

#include "shell.h"

#define SHZ_POPUP_MAX 16
typedef struct SHZ_POPUP_ITEM {
    int id;                     /* 0: separator */
    const WCHAR *label;
    int icon;                   /* SHZ_ICON_*, or -1 */
    BOOL disabled;
} SHZ_POPUP_ITEM;
typedef void (*SHZ_POPUP_FN)(int id, LPARAM context);

BOOL ShzPopupRegister(void);
/* x,y are screen coordinates of the pointer; the menu is kept on screen (opening upwards near the bottom). */
void ShzPopupShow(const SHZ_POPUP_ITEM *items, int count, int x, int y, SHZ_POPUP_FN fn, LPARAM context);
void ShzPopupClose(void);
void ShzPopupDestroy(void);
BOOL ShzPopupIsOpen(void);

#endif
