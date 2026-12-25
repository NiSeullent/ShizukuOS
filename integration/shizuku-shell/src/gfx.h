/* SPDX-License-Identifier: GPL-2.0-only
 * Windows glue for raster.c: anti-aliased surfaces blended with GdiAlphaBlend, and a flicker-free back buffer.
 * Colours are GDI COLORREF like the rest of the shell. Original ShizukuOS code. */
#ifndef SHZ_GFX_H
#define SHZ_GFX_H

#ifndef UNICODE
#define UNICODE 1
#endif
#include <windows.h>
#include "raster.h"

typedef struct SHZ_CANVAS {
    SHZ_SURF s;
    HDC dc;
    HBITMAP bmp, old;
} SHZ_CANVAS;

static inline uint32_t ShzRgbOf(COLORREF c)
{
    return ((uint32_t)(c & 0xff) << 16) | (uint32_t)(c & 0xff00) | (uint32_t)((c >> 16) & 0xff);
}

BOOL ShzCanvasBegin(SHZ_CANVAS *c, HDC target, int w, int h);      /* FALSE: nothing allocated */
void ShzCanvasBlend(SHZ_CANVAS *c, HDC target, int x, int y);      /* alpha blend the surface at x,y */
void ShzCanvasEnd(SHZ_CANVAS *c);

/* One-shot shapes in target coordinates. They fall back to a plain fill if the surface cannot be created. */
void ShzGfxRound(HDC dc, const RECT *r, int radius, COLORREF top, COLORREF bottom, int alpha);
void ShzGfxOutline(HDC dc, const RECT *r, int radius, COLORREF color, int alpha);
void ShzGfxCircle(HDC dc, int cx, int cy, int radius, COLORREF color);

/* Round the corners of a popup window (window region). Failure leaves it rectangular. */
void ShzRoundWindow(HWND hwnd, int w, int h, int radius);

/* Back buffer for one paint of a window client area. ShzBackBegin returns the DC to draw on (the window DC itself
 * when a buffer cannot be allocated); ShzBackEnd copies it to the window and frees it. */
typedef struct SHZ_BACK { HDC target, mem; HBITMAP bmp, old; int w, h; } SHZ_BACK;
HDC  ShzBackBegin(SHZ_BACK *b, HDC target, int w, int h);
void ShzBackEnd(SHZ_BACK *b);

#endif
