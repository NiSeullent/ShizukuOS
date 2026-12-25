/* SPDX-License-Identifier: GPL-2.0-only
 * Window management the shell offers on top of user32: show desktop, edge snapping, Alt+Tab switcher.
 * Original ShizukuOS code. */
#ifndef SHZ_WINCTL_H
#define SHZ_WINCTL_H

#include "shell.h"

int  ShzIconForWindow(HWND hwnd);                 /* SHZ_ICON_* for a task button or switcher tile */
void ShzShowDesktop(void);                        /* minimize all task windows, or restore the ones it minimized */
void ShzSnapWindow(HWND hwnd, UINT vk);           /* VK_LEFT/RIGHT: half of the work area; VK_UP: maximize; VK_DOWN: restore/minimize */
void ShzWindowMenu(HWND target, int x, int y);    /* context menu for one task window */
BOOL ShzSwitcherRegister(void);
void ShzSwitcherStep(BOOL backwards);             /* open (or advance) the Alt+Tab overlay */
void ShzSwitcherDestroy(void);

#endif
