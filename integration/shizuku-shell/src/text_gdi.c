/* SPDX-License-Identifier: GPL-2.0-only
 * shz_text_diag.h over plain GDI, for builds that do not carry their own FreeType copy. ShizukuOS gdi32 realises
 * only the pinned Noto Sans / Noto Sans KR faces (win64/dlls/gdi32/gdi_text.c) and fails every text call when those
 * files are absent or altered, so the shell's Noto-only rule and its fail-closed start are kept without a second
 * rasteriser in the process. Missing-glyph counts are not available through GDI and are reported as 0.
 * build.py (the FreeType-provider build) does not compile this file. */
#include <windows.h>
#include "shz_text_diag.h"

#ifndef SHZ_TEXT_FACE
#define SHZ_TEXT_FACE L"Noto Sans"
#endif
#define SHZ_TEXT_MAX_PX 128

static HDC g_dc;
static HFONT g_font[SHZ_TEXT_MAX_PX + 1];       /* one UI thread paints; fonts live until shutdown */

static HFONT face(int px)
{
    if (px < 1 || px > SHZ_TEXT_MAX_PX) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    if (!g_font[px])
        g_font[px] = CreateFontW(-px, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_TT_PRECIS,
                                 CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH, SHZ_TEXT_FACE);
    return g_font[px];
}

static int bound(LPCWSTR text, int length)
{
    if (length >= 0) return length;
    for (length = 0; length < 32767 && text[length]; ++length) {}
    return length;
}

BOOL ShzTextMeasurePxExW(LPCWSTR text, int length, int px, SIZE *extent, unsigned *missing, int *ascent)
{
    HFONT f, old;
    TEXTMETRICW tm;
    SIZE size;
    BOOL ok;
    if (missing) *missing = 0;
    if (ascent) *ascent = 0;
    if (!text || !extent || !g_dc || !(f = face(px))) return FALSE;
    length = bound(text, length);
    old = SelectObject(g_dc, f);
    size.cx = 0; size.cy = 0;
    ok = GetTextMetricsW(g_dc, &tm) && (!length || GetTextExtentPoint32W(g_dc, text, length, &size));
    SelectObject(g_dc, old);
    if (!ok) return FALSE;
    extent->cx = size.cx; extent->cy = tm.tmHeight;
    if (ascent) *ascent = tm.tmAscent;
    return TRUE;
}

BOOL ShzTextFontInit(DWORD *win32, int *noto_status)
{
    SIZE probe;
    BOOL ok;
    if (!g_dc) g_dc = CreateCompatibleDC(NULL);
    ok = g_dc && ShzTextMeasurePxExW(L"A\xD55C", 2, 16, &probe, NULL, NULL) && probe.cx > 0;
    if (win32) *win32 = ok ? 0 : GetLastError();
    if (noto_status) *noto_status = ok ? 0 : -1;
    return ok;
}

BOOL ShzTextDrawPxW(HDC dc, int x, int y, LPCWSTR text, int length, COLORREF foreground, int px)
{
    HFONT f, old;
    COLORREF fg;
    UINT align;
    int mode;
    BOOL ok;
    if (!dc || !text || !(f = face(px))) return FALSE;
    length = bound(text, length);
    old = SelectObject(dc, f);
    fg = SetTextColor(dc, foreground & 0xFFFFFF);
    mode = SetBkMode(dc, TRANSPARENT);
    align = SetTextAlign(dc, TA_LEFT | TA_TOP);
    ok = !length || TextOutW(dc, x, y, text, length);
    SetTextAlign(dc, align);
    SetBkMode(dc, mode);
    SetTextColor(dc, fg);
    SelectObject(dc, old);
    return ok;
}

BOOL ShzTextMeasureExW(LPCWSTR text, int length, int scale, SIZE *extent, unsigned *missing, int *ascent)
{
    return ShzTextMeasurePxExW(text, length, scale * 16, extent, missing, ascent);
}

BOOL ShzTextMeasureW(LPCWSTR text, int length, int scale, SIZE *extent)
{
    return ShzTextMeasureExW(text, length, scale, extent, NULL, NULL);
}

BOOL ShzTextDrawW(HDC dc, int x, int y, LPCWSTR text, int length, COLORREF foreground, int scale)
{
    return ShzTextDrawPxW(dc, x, y, text, length, foreground, scale * 16);
}

BOOL ShzTextFontShutdown(void)
{
    int i;
    for (i = 0; i <= SHZ_TEXT_MAX_PX; ++i)
        if (g_font[i]) { DeleteObject(g_font[i]); g_font[i] = NULL; }
    if (g_dc) { DeleteDC(g_dc); g_dc = NULL; }
    return TRUE;
}
