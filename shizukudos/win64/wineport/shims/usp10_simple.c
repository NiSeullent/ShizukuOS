/* SPDX-License-Identifier: GPL-2.0-only
 * The part of Uniscribe (usp10) that the Wine edit control uses, linked into comctl32: a string analysis that measures
 * and draws one left-to-right run with GDI. There is no complex-script shaping, reordering or font fallback here; the
 * analysis holds the text, its advance widths and tab stops. */
#include <stdarg.h>
#include "windef.h"
#include "winbase.h"
#include "wingdi.h"
#include "winuser.h"
#include "usp10.h"

typedef struct {
    HDC dc;                                     /* font of the analysis is selected into it again when drawing */
    HFONT font;
    int chars;
    SIZE size;
    SCRIPT_LOGATTR *attr;
    int *edge;                                  /* edge[i]: x of the left side of character i; edge[chars]: the width */
    WCHAR *text;
} shz_ssa_t;

static void ssa_destroy(shz_ssa_t *a)
{
    HeapFree(GetProcessHeap(), 0, a->attr);
    HeapFree(GetProcessHeap(), 0, a->edge);
    HeapFree(GetProcessHeap(), 0, a->text);
    HeapFree(GetProcessHeap(), 0, a);
}

static void break_attributes(const WCHAR *s, int n, SCRIPT_LOGATTR *attr)
{
    int i;
    for (i = 0; i < n; ++i) {
        const int space = s[i] == ' ' || s[i] == '\t', low = s[i] >= 0xdc00 && s[i] <= 0xdfff;
        memset(&attr[i], 0, sizeof attr[i]);
        attr[i].fCharStop = !low;
        attr[i].fWhiteSpace = space;
        /* a word starts, and a line may break, at the first non-blank after blanks */
        attr[i].fSoftBreak = i > 0 && !space && !low && (s[i - 1] == ' ' || s[i - 1] == '\t');
        attr[i].fWordStop = i == 0 || attr[i].fSoftBreak;
    }
}

HRESULT WINAPI ScriptBreak(const WCHAR *chars, int count, const SCRIPT_ANALYSIS *analysis, SCRIPT_LOGATTR *attr)
{
    (void)analysis;
    if (count < 0 || !chars || !attr) return E_INVALIDARG;
    if (!count) return E_FAIL;
    break_attributes(chars, count, attr);
    return S_OK;
}

static int next_tab(const SCRIPT_TABDEF *tabs, int x, int cell)
{
    int i, step = 8 * cell;
    if (tabs && tabs->cTabStops == 1 && tabs->pTabStops && tabs->pTabStops[0] > 0) step = tabs->pTabStops[0];
    else if (tabs && tabs->cTabStops > 1 && tabs->pTabStops) {
        for (i = 0; i < tabs->cTabStops; ++i)
            if (tabs->pTabStops[i] + tabs->iTabOrigin > x) return tabs->pTabStops[i] + tabs->iTabOrigin;
    }
    if (step <= 0) step = 1;
    return (x / step + 1) * step;
}

HRESULT WINAPI ScriptStringAnalyse(HDC dc, const void *string, int chars, int glyphs, int charset, DWORD flags, int width,
                                   SCRIPT_CONTROL *control, SCRIPT_STATE *state, const int *dx, SCRIPT_TABDEF *tabs,
                                   const BYTE *classes, SCRIPT_STRING_ANALYSIS *out)
{
    const WCHAR *s = string;
    shz_ssa_t *a;
    TEXTMETRICW tm;
    int i, start, x = 0;
    int *part;
    (void)glyphs; (void)width; (void)control; (void)state; (void)classes; (void)dx;
    if (!dc || !string || !out || chars <= 0 || chars > 0x100000 || charset != -1) return E_INVALIDARG;
    if (!GetTextMetricsW(dc, &tm)) return E_FAIL;
    a = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *a);
    if (!a) return E_OUTOFMEMORY;
    a->chars = chars;
    a->dc = dc;
    a->font = GetCurrentObject(dc, OBJ_FONT);
    a->text = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)chars * sizeof *a->text);
    a->edge = HeapAlloc(GetProcessHeap(), 0, ((SIZE_T)chars + 1) * sizeof *a->edge);
    a->attr = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)chars * sizeof *a->attr);
    part = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)chars * sizeof *part);
    if (!a->text || !a->edge || !a->attr || !part) {
        HeapFree(GetProcessHeap(), 0, part);
        ssa_destroy(a);
        return E_OUTOFMEMORY;
    }
    for (i = 0; i < chars; ++i) a->text[i] = (flags & SSA_PASSWORD) ? s[0] : s[i];
    break_attributes(a->text, chars, a->attr);
    a->edge[0] = 0;
    for (start = 0; start < chars; start = i + 1) {      /* measure the pieces between tabs */
        SIZE sz = { 0, 0 };
        int k;
        for (i = start; i < chars && !((flags & SSA_TAB) && a->text[i] == '\t'); ++i) ;
        if (i > start) {
            if (!GetTextExtentExPointW(dc, a->text + start, i - start, 0, NULL, part, &sz)) {
                HeapFree(GetProcessHeap(), 0, part);
                ssa_destroy(a);
                return E_FAIL;
            }
            for (k = 0; k < i - start; ++k) a->edge[start + k + 1] = x + part[k];
            x += sz.cx;
        }
        if (i < chars) {                                  /* the tab itself */
            x = next_tab(tabs, x, tm.tmAveCharWidth);
            a->edge[i + 1] = x;
        }
    }
    HeapFree(GetProcessHeap(), 0, part);
    a->size.cx = x;
    a->size.cy = tm.tmHeight;
    *out = a;
    return S_OK;
}

HRESULT WINAPI ScriptStringFree(SCRIPT_STRING_ANALYSIS *ssa)
{
    if (!ssa || !*ssa) return E_INVALIDARG;
    ssa_destroy(*ssa);
    *ssa = NULL;
    return S_OK;
}

const SIZE *WINAPI ScriptString_pSize(SCRIPT_STRING_ANALYSIS ssa)
{
    return ssa ? &((shz_ssa_t *)ssa)->size : NULL;
}

const int *WINAPI ScriptString_pcOutChars(SCRIPT_STRING_ANALYSIS ssa)
{
    return ssa ? &((shz_ssa_t *)ssa)->chars : NULL;
}

HRESULT WINAPI ScriptStringGetLogicalWidths(SCRIPT_STRING_ANALYSIS ssa, int *widths)
{
    shz_ssa_t *a = ssa;
    int i;
    if (!a || !widths) return E_INVALIDARG;
    for (i = 0; i < a->chars; ++i) widths[i] = a->edge[i + 1] - a->edge[i];
    return S_OK;
}

HRESULT WINAPI ScriptStringCPtoX(SCRIPT_STRING_ANALYSIS ssa, int index, BOOL trailing, int *x)
{
    shz_ssa_t *a = ssa;
    if (!a || !x) return E_INVALIDARG;
    if (index < 0) { *x = 0; return S_OK; }
    if (index >= a->chars) { *x = a->size.cx; return S_OK; }
    *x = a->edge[index + (trailing ? 1 : 0)];
    return S_OK;
}

HRESULT WINAPI ScriptStringXtoCP(SCRIPT_STRING_ANALYSIS ssa, int x, int *index, int *trailing)
{
    shz_ssa_t *a = ssa;
    int i;
    if (!a || !index || !trailing) return E_INVALIDARG;
    if (x < 0) { *index = -1; *trailing = TRUE; return S_OK; }
    for (i = 0; i < a->chars; ++i)
        if (x < a->edge[i + 1]) {
            *index = i;
            *trailing = x >= (a->edge[i] + a->edge[i + 1] + 1) / 2;
            return S_OK;
        }
    *index = a->chars;
    *trailing = FALSE;
    return S_OK;
}

/* Draws characters [from, to) of the analysis at its origin (x, y); tabs only fill their background. */
static void draw_range(const shz_ssa_t *a, HDC dc, int x, int y, UINT options, const RECT *clip, int from, int to)
{
    int i, start;
    for (start = from; start < to; start = i + 1) {
        RECT r;
        for (i = start; i < to && a->text[i] != '\t'; ++i) ;
        if (i > start) {
            r.left = x + a->edge[start];
            r.right = x + a->edge[i];
            r.top = y;
            r.bottom = y + a->size.cy;
            if (clip) IntersectRect(&r, &r, clip);
            ExtTextOutW(dc, x + a->edge[start], y, options | ETO_CLIPPED | ETO_OPAQUE, &r, a->text + start, i - start, NULL);
        }
        if (i < to) {
            r.left = x + a->edge[i];
            r.right = x + a->edge[i + 1];
            r.top = y;
            r.bottom = y + a->size.cy;
            if (clip) IntersectRect(&r, &r, clip);
            ExtTextOutW(dc, r.left, y, ETO_OPAQUE, &r, NULL, 0, NULL);
        }
    }
}

HRESULT WINAPI ScriptStringOut(SCRIPT_STRING_ANALYSIS ssa, int x, int y, UINT options, const RECT *clip, int min_sel,
                               int max_sel, BOOL disabled)
{
    shz_ssa_t *a = ssa;
    HDC dc;
    HGDIOBJ old;
    if (!a) return E_INVALIDARG;
    dc = a->dc;
    old = SelectObject(dc, a->font);
    if (min_sel < 0) min_sel = 0;
    if (max_sel > a->chars) max_sel = a->chars;
    if (min_sel >= max_sel) {
        draw_range(a, dc, x, y, options, clip, 0, a->chars);
    } else {
        COLORREF text, back;
        draw_range(a, dc, x, y, options, clip, 0, min_sel);
        draw_range(a, dc, x, y, options, clip, max_sel, a->chars);
        text = SetTextColor(dc, GetSysColor(disabled ? COLOR_GRAYTEXT : COLOR_HIGHLIGHTTEXT));
        back = SetBkColor(dc, GetSysColor(disabled ? COLOR_BTNFACE : COLOR_HIGHLIGHT));
        draw_range(a, dc, x, y, options, clip, min_sel, max_sel);
        SetTextColor(dc, text);
        SetBkColor(dc, back);
    }
    SelectObject(dc, old);
    return S_OK;
}
