/* SPDX-License-Identifier: GPL-2.0-only
 * Surface and back-buffer glue over documented GDI (CreateDIBSection, GdiAlphaBlend, BitBlt). */
#include "gfx.h"

#define SHZ_CANVAS_MAX 4096

BOOL ShzCanvasBegin(SHZ_CANVAS *c, HDC target, int w, int h)
{
    BITMAPINFO bi;
    void *bits = NULL;
    c->dc = NULL; c->bmp = NULL; c->old = NULL;
    if (w <= 0 || h <= 0 || w > SHZ_CANVAS_MAX || h > SHZ_CANVAS_MAX) return FALSE;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;                   /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    c->dc = CreateCompatibleDC(target);
    if (!c->dc) return FALSE;
    c->bmp = CreateDIBSection(c->dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!c->bmp || !bits) { if (c->bmp) DeleteObject(c->bmp); DeleteDC(c->dc); c->dc = NULL; c->bmp = NULL; return FALSE; }
    c->old = SelectObject(c->dc, c->bmp);
    ShzSurfInit(&c->s, (uint32_t *)bits, w, h);
    ShzSurfClear(&c->s);
    return TRUE;
}

void ShzCanvasBlend(SHZ_CANVAS *c, HDC target, int x, int y)
{
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    if (c->dc) {
        GdiFlush();
        GdiAlphaBlend(target, x, y, c->s.w, c->s.h, c->dc, 0, 0, c->s.w, c->s.h, bf);
    }
}

void ShzCanvasEnd(SHZ_CANVAS *c)
{
    if (!c->dc) return;
    SelectObject(c->dc, c->old);
    DeleteObject(c->bmp);
    DeleteDC(c->dc);
    c->dc = NULL; c->bmp = NULL;
}

static void Plain(HDC dc, const RECT *r, COLORREF color)
{
    HBRUSH b = CreateSolidBrush(color);
    if (b) { FillRect(dc, r, b); DeleteObject(b); }
}

void ShzGfxRound(HDC dc, const RECT *r, int radius, COLORREF top, COLORREF bottom, int alpha)
{
    SHZ_CANVAS c;
    int w = r->right - r->left, h = r->bottom - r->top;
    if (w <= 0 || h <= 0) return;
    if (!ShzCanvasBegin(&c, dc, w, h)) { if (alpha > 127) Plain(dc, r, top); return; }
    ShzRasterRound(&c.s, 0, 0, (float)w, (float)h, (float)radius, ShzRgbOf(top), ShzRgbOf(bottom), alpha, alpha);
    ShzCanvasBlend(&c, dc, r->left, r->top);
    ShzCanvasEnd(&c);
}

void ShzGfxOutline(HDC dc, const RECT *r, int radius, COLORREF color, int alpha)
{
    SHZ_CANVAS c;
    int w = r->right - r->left, h = r->bottom - r->top;
    if (w <= 0 || h <= 0) return;
    if (!ShzCanvasBegin(&c, dc, w, h)) return;
    ShzRasterRoundStroke(&c.s, 0, 0, (float)w, (float)h, (float)radius, 1.0f, ShzRgbOf(color), alpha);
    ShzCanvasBlend(&c, dc, r->left, r->top);
    ShzCanvasEnd(&c);
}

void ShzGfxCircle(HDC dc, int cx, int cy, int radius, COLORREF color)
{
    RECT r = { cx - radius, cy - radius, cx + radius, cy + radius };
    ShzGfxRound(dc, &r, radius, color, color, 255);
}

void ShzRoundWindow(HWND hwnd, int w, int h, int radius)
{
    HRGN all, row;
    int y;
    if (!hwnd || w <= 0 || h <= 0 || radius <= 0 || radius * 2 > h || radius * 2 > w) return;
    all = CreateRectRgn(0, radius, w, h - radius);
    if (!all) return;
    for (y = 0; y < radius; ++y) {
        float dy = (float)radius - ((float)y + 0.5f);
        int inset = radius - (int)(ShzSqrtf((float)radius * (float)radius - dy * dy) + 0.5f);
        row = CreateRectRgn(inset, y, w - inset, y + 1);
        if (row) { CombineRgn(all, all, row, RGN_OR); DeleteObject(row); }
        row = CreateRectRgn(inset, h - 1 - y, w - inset, h - y);
        if (row) { CombineRgn(all, all, row, RGN_OR); DeleteObject(row); }
    }
    if (!SetWindowRgn(hwnd, all, TRUE)) DeleteObject(all);     /* on success the system owns the region */
}

HDC ShzBackBegin(SHZ_BACK *b, HDC target, int w, int h)
{
    b->target = target; b->mem = NULL; b->bmp = NULL; b->old = NULL; b->w = w; b->h = h;
    if (w <= 0 || h <= 0 || w > SHZ_CANVAS_MAX || h > SHZ_CANVAS_MAX) return target;
    b->mem = CreateCompatibleDC(target);
    if (!b->mem) return target;
    b->bmp = CreateCompatibleBitmap(target, w, h);
    if (!b->bmp) { DeleteDC(b->mem); b->mem = NULL; return target; }
    b->old = SelectObject(b->mem, b->bmp);
    SetBkMode(b->mem, TRANSPARENT);
    return b->mem;
}

void ShzBackEnd(SHZ_BACK *b)
{
    if (!b->mem) return;
    BitBlt(b->target, 0, 0, b->w, b->h, b->mem, 0, 0, SRCCOPY);
    SelectObject(b->mem, b->old);
    DeleteObject(b->bmp);
    DeleteDC(b->mem);
    b->mem = NULL;
}
