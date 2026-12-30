/* SPDX-License-Identifier: GPL-2.0-only
 * Caption titles of the composed desktop. The window manager has no outline font rasterizer (and font files are parsed in
 * user space), so the title is drawn here with GDI and handed over as coverage; the kernel colours it for the frame's
 * light or dark state. Without it (or in the classic look) the kernel draws the title with its built-in font.
 */
#include "user32_int.h"
#include "shzdesign.h"

#define TITLE_PX 14

void u32_title_art(HWND hwnd)
{
    WCHAR text[160];
    BITMAPINFO bi;
    shz_winop_t o;
    TEXTMETRICW tm;
    SIZE size;
    HDC dc;
    HFONT font;
    HBITMAP bmp = 0;
    HGDIOBJ old_font, old_bmp;
    shz_wnd_t q;
    void *bits = 0;
    uint8_t *cov;
    const DWORD style = (DWORD)GetWindowLongW(hwnd, GWL_STYLE);
    int len, w, h, i;

    if ((style & WS_CAPTION) != WS_CAPTION || (style & WS_CHILD)) return;
    memset(&o, 0, sizeof o);
    o.op = SHZ_WOP_GET_APPEARANCE;
    if (NtUserWindowOp(&o) < 0 || !(o.flags & SHZ_LOOK_SHADOWS)) return;
    memset(&q, 0, sizeof q);
    q.hwnd = H2U(hwnd);
    q.what = SHZ_WQ_TEXT;
    q.buf = (uint64_t)(uintptr_t)text;
    q.buf_len = 160;
    if (NtUserWindowQuery(&q) < 0 || !q.buf_len || q.buf_len > 160) return;   /* a new text already dropped the old drawing */
    len = (int)q.buf_len;
    dc = CreateCompatibleDC(0);
    if (!dc) return;
    font = CreateFontW(-TITLE_PX, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                       CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    old_font = font ? SelectObject(dc, font) : 0;
    if (font && GetTextExtentPoint32W(dc, text, len, &size) && GetTextMetricsW(dc, &tm) && size.cx > 0) {
        w = size.cx + 2 < SHZ_TITLE_ART_W ? size.cx + 2 : SHZ_TITLE_ART_W;
        h = tm.tmHeight < SHZ_TITLE_ART_H ? tm.tmHeight : SHZ_TITLE_ART_H;
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        if (h > 0) bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, 0, 0);
        cov = bmp ? HeapAlloc(GetProcessHeap(), 0, (SIZE_T)w * (SIZE_T)h) : 0;
        if (cov) {
            old_bmp = SelectObject(dc, bmp);
            memset(bits, 0, (size_t)w * (size_t)h * 4);
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, RGB(255, 255, 255));
            TextOutW(dc, 0, 0, text, len);
            GdiFlush();
            for (i = 0; i < w * h; ++i) cov[i] = (uint8_t)(((const uint32_t *)bits)[i] >> 8);
            memset(&o, 0, sizeof o);
            o.op = SHZ_WOP_SET_TITLE_ART;
            o.hwnd = H2U(hwnd);
            o.w = w;
            o.h = h;
            o.bits = (uint64_t)(uintptr_t)cov;
            NtUserWindowOp(&o);
            HeapFree(GetProcessHeap(), 0, cov);
            SelectObject(dc, old_bmp);
        }
    }
    if (bmp) DeleteObject(bmp);
    if (old_font) SelectObject(dc, old_font);
    if (font) DeleteObject(font);
    DeleteDC(dc);
}
