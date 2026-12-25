/* SPDX-License-Identifier: GPL-2.0-only
 * Text for the public installer screens, drawn through gdi32. gdi32 owns the only font provider (Noto Sans / Noto Sans KR,
 * no other fallback), so setup links no font library of its own. UI thread only. */
#ifndef SHZ_SETUP_TEXT_H
#define SHZ_SETUP_TEXT_H
#include <windows.h>

/* Opens the measuring DC and proves that Latin and Hangul text can be measured. FALSE means no usable font:
 * *win32 receives the last error. */
BOOL setup_text_init(DWORD *win32);
/* px is the em height, 1..128. length is in UTF-16 code units. */
BOOL setup_text_measure(LPCWSTR text, int length, int px, SIZE *extent);
BOOL setup_text_draw(HDC dc, int x, int y, LPCWSTR text, int length, COLORREF color, int px);
void setup_text_shutdown(void);
#endif
