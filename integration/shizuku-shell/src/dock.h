/* SPDX-License-Identifier: GPL-2.0-only
 * The "dock" taskbar style: a menu bar along the top edge and a floating dock of programs and windows at the bottom.
 * Used when the theme says taskbar.style=dock. The dock is the Shell_TrayWnd window taskbar.c creates; this file
 * paints it, handles its pointer input and owns the menu bar window. Original ShizukuOS code. */
#ifndef SHZ_DOCK_H
#define SHZ_DOCK_H

#include "shell.h"

static inline int ShzDockStyle(void) { return TH()->taskbar_style == SHZ_TBS_DOCK; }

BOOL ShzDockRegister(void);                 /* menu bar and tooltip classes */
BOOL ShzDockRelayout(void);                 /* create/resize the menu bar, size the dock to its items */
void ShzDockRemove(void);                   /* destroy the menu bar and tooltip (bar style, or shutdown) */
void ShzDockPaint(HWND tray);
void ShzDockClick(HWND tray, int x, int y);
void ShzDockContext(HWND tray, int x, int y);
void ShzDockMiddle(HWND tray, int x, int y);
void ShzDockHover(HWND tray, int x, int y);
void ShzDockLeave(HWND tray);
void ShzDockTick(void);                     /* once a second: follow window changes, repaint */
void ShzDockInvalidate(void);
int  ShzMenuBarHeight(void);                /* 0 in the bar style */

#endif
