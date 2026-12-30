/* SPDX-License-Identifier: GPL-2.0-only
 * Original resolution-independent ShizukuOS pictograms (icons.c), rasterized with anti-aliasing at the requested
 * size. No icon font, borrowed artwork or bitmap assets. */
#ifndef SHZ_SHELL_ICONS_H
#define SHZ_SHELL_ICONS_H

#include <windows.h>

enum { SHZ_ICON_COMPUTER, SHZ_ICON_FOLDER, SHZ_ICON_RUN, SHZ_ICON_THEME,
       SHZ_ICON_DROP, SHZ_ICON_DRIVE, SHZ_ICON_DOCUMENT, SHZ_ICON_UP, SHZ_ICON_REFRESH,
       SHZ_ICON_SEARCH, SHZ_ICON_SETTINGS, SHZ_ICON_EDITOR, SHZ_ICON_IMAGE, SHZ_ICON_MUSIC,
       SHZ_ICON_GAME, SHZ_ICON_POWER, SHZ_ICON_WINDOW, SHZ_ICON_APPS, SHZ_ICON_FIND,
       SHZ_ICON_CALC, SHZ_ICON_PAINT, SHZ_ICON_ARCHIVE, SHZ_ICON_TASKS, SHZ_ICON_INFO, SHZ_ICON_CLOCK,
       SHZ_ICON_CHARMAP, SHZ_ICON_SNAKE, SHZ_ICON_REVERSI, SHZ_ICON_SUDOKU,
       SHZ_ICON_CONTROLS, SHZ_ICON_BROWSER, SHZ_ICON_MEDIACENTER, SHZ_ICON_COUNT };

static COLORREF ShzTint(COLORREF a, COLORREF b, int percent)
{
    int p = percent < 0 ? 0 : percent > 100 ? 100 : percent;
    return RGB((GetRValue(a) * (100-p) + GetRValue(b) * p) / 100,
               (GetGValue(a) * (100-p) + GetGValue(b) * p) / 100,
               (GetBValue(a) * (100-p) + GetBValue(b) * p) / 100);
}

/* accent is the theme colour for this pictogram; the rest of each drawing uses fixed, theme-neutral paint. */
void ShzDrawIcon(HDC dc, const RECT *b, int kind, COLORREF accent);

#endif
