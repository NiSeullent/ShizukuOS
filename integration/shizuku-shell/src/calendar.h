/* SPDX-License-Identifier: GPL-2.0-only
 * Month calendar flyout opened from the taskbar clock. Original ShizukuOS code. */
#ifndef SHZ_CALENDAR_H
#define SHZ_CALENDAR_H
#include "shell.h"

BOOL ShzCalendarRegister(void);
void ShzCalendarToggle(int right, int y, BOOL below);   /* right edge; y is its top if below, else its bottom */
void ShzCalendarClose(void);
void ShzCalendarDestroy(void);
int  ShzWeekday(int year, int month, int day);     /* 0 = Sunday */

#endif
