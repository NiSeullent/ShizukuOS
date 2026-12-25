/* SPDX-License-Identifier: GPL-2.0-only */
#include "setup_text.h"

#define FONT_SLOTS 8

static HDC measure_dc;
static struct { int px; HFONT font; } fonts[FONT_SLOTS];
static unsigned next_slot;

static HFONT font_for(int px)
{
    unsigned i;
    HFONT font;
    if (px < 1 || px > 128) return 0;
    for (i = 0; i < FONT_SLOTS; ++i)
        if (fonts[i].font && fonts[i].px == px) return fonts[i].font;
    font = CreateFontW(-px, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Noto Sans");
    if (!font) return 0;
    i = next_slot++ % FONT_SLOTS;                      /* an evicted font is never left selected: every user restores */
    if (fonts[i].font) DeleteObject(fonts[i].font);
    fonts[i].px = px;
    fonts[i].font = font;
    return font;
}

BOOL setup_text_measure(LPCWSTR text, int length, int px, SIZE *extent)
{
    HFONT font = font_for(px);
    HGDIOBJ old;
    BOOL ok;
    if (!measure_dc || !font || !text || length < 0 || !extent) return FALSE;
    old = SelectObject(measure_dc, font);
    if (!old) return FALSE;
    ok = GetTextExtentPoint32W(measure_dc, text, length, extent);
    SelectObject(measure_dc, old);
    return ok;
}

BOOL setup_text_draw(HDC dc, int x, int y, LPCWSTR text, int length, COLORREF color, int px)
{
    HFONT font = font_for(px);
    HGDIOBJ old;
    COLORREF old_color;
    int old_mode;
    BOOL ok;
    if (!dc || !font || !text || length < 0) return FALSE;
    old = SelectObject(dc, font);
    if (!old) return FALSE;
    old_color = SetTextColor(dc, color);
    old_mode = SetBkMode(dc, TRANSPARENT);
    ok = TextOutW(dc, x, y, text, length);
    SetBkMode(dc, old_mode);
    SetTextColor(dc, old_color);
    SelectObject(dc, old);
    return ok;
}

BOOL setup_text_init(DWORD *win32)
{
    SIZE z;
    if (!measure_dc) measure_dc = CreateCompatibleDC(0);
    if (measure_dc && setup_text_measure(L"A\xAC00", 2, 16, &z) && z.cx > 0 && z.cy > 0) return TRUE;
    if (win32) *win32 = GetLastError();
    setup_text_shutdown();
    return FALSE;
}

void setup_text_shutdown(void)
{
    unsigned i;
    for (i = 0; i < FONT_SLOTS; ++i) {
        if (fonts[i].font) DeleteObject(fonts[i].font);
        fonts[i].font = 0;
    }
    if (measure_dc) DeleteDC(measure_dc);
    measure_dc = 0;
}
