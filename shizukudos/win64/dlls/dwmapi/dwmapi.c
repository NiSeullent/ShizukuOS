/* SPDX-License-Identifier: GPL-2.0-only
 * dwmapi.dll over the kernel compositor (kernel64/gfx_fx.c, NtUserWindowOp). The compositor is always on.
 *
 *   Window attributes   dark frame, corner preference, transitions off, cloaking, caption / text / border colours, frame
 *                       bounds, and (layered windows only) the system backdrop. Anything else: E_INVALIDARG.
 *   Live thumbnails     DwmRegisterThumbnail family.
 *   Pacing              DwmFlush and DwmGetCompositionTimingInfo follow the display's refresh period (the compositor
 *                       itself presents damage at most every 16 ms; there is no vertical blank to wait for). An adapter that
 *                       reports no refresh rate counts as 60 Hz.
 *   Blur behind         layered windows only; a blur region is taken as its bounding box.
 *   Not implemented     frame extension into the client area (only all-zero margins succeed).
 *
 * ShizukuOS extensions (look them up with GetProcAddress so the same binary runs on Windows):
 *   DwmShzSetGlass(hwnd, const shz_glass_t *, count)   liquid glass under parts of a layered window (count 0: none)
 *   DwmShzSetMinimizeTarget(hwnd, const RECT *)        where the window minimises to, in screen coordinates (NULL: default)
 *   DwmShzSetAppearance(flags) / DwmShzGetAppearance   SHZ_LOOK_* (only the shell's process may set them)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#pragma GCC diagnostic ignored "-Wattributes"
#include <windows.h>
#define DWMAPI EXTERN_C HRESULT WINAPI
#define DWMAPI_(type) EXTERN_C type WINAPI
#include <dwmapi.h>
#include <string.h>
#include "shzgfx.h"
#include "shzdesign.h"

#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)
#endif

#define HR_COMPOSITION_DISABLED ((HRESULT)0x80263001)
#define HR_MISMATCHED_SIZE ((HRESULT)0x88980090)     /* MILERR_MISMATCHED_SIZE */
#define HR_NOT_SUFFICIENT_BUFFER ((HRESULT)0x8007007a)

/* DWMWINDOWATTRIBUTE values (the SDK headers do not all name them) */
enum {
    ATTR_NCRENDERING_ENABLED = 1, ATTR_TRANSITIONS_FORCEDISABLED = 3, ATTR_EXTENDED_FRAME_BOUNDS = 9, ATTR_CLOAK = 13,
    ATTR_CLOAKED = 14, ATTR_DARK_OLD = 19, ATTR_DARK = 20, ATTR_CORNER = 33, ATTR_BORDER_COLOR = 34, ATTR_CAPTION_COLOR = 35,
    ATTR_TEXT_COLOR = 36, ATTR_BACKDROP_TYPE = 38
};

static HRESULT hr_from(int32_t st)
{
    if (st >= 0) return S_OK;
    switch ((uint32_t)st) {
    case 0xc0000008u: return E_HANDLE;                    /* STATUS_INVALID_HANDLE */
    case 0xc000000du: return E_INVALIDARG;                /* STATUS_INVALID_PARAMETER */
    case 0xc0000022u: return E_ACCESSDENIED;
    case 0xc0000017u: return E_OUTOFMEMORY;
    case 0xc000000eu: return HR_COMPOSITION_DISABLED;     /* STATUS_NO_SUCH_DEVICE: no display */
    default: return E_FAIL;
    }
}

static HRESULT winop(shz_winop_t *o, uint32_t op, HWND hwnd)
{
    o->op = op;
    o->hwnd = (uint64_t)(uintptr_t)hwnd;
    return hr_from(NtUserWindowOp(o));
}

static HRESULT set_attr(HWND hwnd, uint32_t attr, uint32_t value)
{
    shz_winop_t o;
    memset(&o, 0, sizeof o);
    o.key = attr;
    o.alpha = value;
    return winop(&o, SHZ_WOP_SET_ATTR, hwnd);
}

static HRESULT get_attr(HWND hwnd, uint32_t attr, shz_winop_t *o)
{
    memset(o, 0, sizeof *o);
    o->key = attr;
    return winop(o, SHZ_WOP_GET_ATTR, hwnd);
}

static int top_level(HWND hwnd)
{
    return IsWindow(hwnd) && GetAncestor(hwnd, GA_PARENT) == GetDesktopWindow();
}

/* COLORREF 0x00BBGGRR -> 0x00RRGGBB; the two special values pass through */
static uint32_t rgb_of(COLORREF c)
{
    if (c == 0xffffffffu || c == 0xfffffffeu) return c;
    return (GetRValue(c) << 16) | (GetGValue(c) << 8) | GetBValue(c);
}

DLLAPI HRESULT WINAPI DwmIsCompositionEnabled(BOOL *enabled)
{
    if (!enabled) return E_INVALIDARG;
    *enabled = TRUE;
    return S_OK;
}

DLLAPI HRESULT WINAPI DwmEnableComposition(UINT action)
{
    return action <= 1 ? S_OK : E_INVALIDARG;            /* composition cannot be turned off (as on Windows 8 and later) */
}

static UINT refresh_rate(void)
{
    DEVMODEW mode;
    memset(&mode, 0, sizeof mode);
    mode.dmSize = sizeof mode;
    if (EnumDisplaySettingsW(0, ENUM_CURRENT_SETTINGS, &mode) && mode.dmDisplayFrequency > 1) return mode.dmDisplayFrequency;
    return 60;
}

/* the refresh period in QueryPerformanceCounter units, and the number of periods since the counter started */
static uint64_t refresh_period(uint64_t *frame, UINT *rate)
{
    LARGE_INTEGER freq, now;
    uint64_t period;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    *rate = refresh_rate();
    period = (uint64_t)freq.QuadPart / *rate;
    if (!period) period = 1;
    *frame = (uint64_t)now.QuadPart / period;
    return period;
}

DLLAPI HRESULT WINAPI DwmFlush(void)
{
    LARGE_INTEGER freq, now;
    uint64_t frame, period, next;
    UINT rate;
    period = refresh_period(&frame, &rate);
    next = (frame + 1) * period;
    QueryPerformanceFrequency(&freq);
    for (;;) {
        QueryPerformanceCounter(&now);
        if ((uint64_t)now.QuadPart >= next) return S_OK;
        Sleep((DWORD)((next - (uint64_t)now.QuadPart) * 1000 / (uint64_t)freq.QuadPart) + 1);
    }
}

DLLAPI HRESULT WINAPI DwmGetCompositionTimingInfo(HWND hwnd, DWM_TIMING_INFO *info)
{
    uint64_t period, frame;
    UINT rate;
    if (hwnd) return E_INVALIDARG;                        /* per-window timing was removed in Windows 8.1 */
    if (!info) return E_INVALIDARG;
    if (info->cbSize != sizeof *info) return HR_MISMATCHED_SIZE;
    period = refresh_period(&frame, &rate);
    memset(info, 0, sizeof *info);
    info->cbSize = sizeof *info;
    info->rateRefresh.uiNumerator = info->rateCompose.uiNumerator = rate;
    info->rateRefresh.uiDenominator = info->rateCompose.uiDenominator = 1;
    info->qpcRefreshPeriod = period;
    info->qpcVBlank = info->qpcCompose = frame * period;
    info->cRefresh = info->cFrame = frame;
    info->cDXRefresh = (UINT)frame;
    return S_OK;
}

DLLAPI HRESULT WINAPI DwmGetColorizationColor(DWORD *color, BOOL *opaque)
{
    shz_winop_t o;
    shz_theme_t t;
    uint32_t dark, accent;
    if (!color || !opaque) return E_INVALIDARG;
    memset(&o, 0, sizeof o);
    if (FAILED(winop(&o, SHZ_WOP_GET_APPEARANCE, 0))) o.flags = 0;
    dark = o.flags & SHZ_LOOK_DARK;
    memset(&o, 0, sizeof o);
    o.bits = (uint64_t)(uintptr_t)&t;
    o.count = sizeof t;
    if (FAILED(winop(&o, SHZ_WOP_GET_THEME, 0))) accent = dark ? SHZ_DARK_ACCENT : SHZ_ACCENT;
    else accent = dark ? t.dark.accent : t.light.accent;
    *color = 0xff000000u | accent;
    *opaque = FALSE;
    return S_OK;
}

DLLAPI HRESULT WINAPI DwmSetWindowAttribute(HWND hwnd, DWORD attr, LPCVOID value, DWORD size)
{
    DWORD v;
    if (!top_level(hwnd)) return E_HANDLE;
    if (!value || size < sizeof v) return E_INVALIDARG;
    v = *(const DWORD *)value;
    switch (attr) {
    case ATTR_DARK_OLD: case ATTR_DARK: return set_attr(hwnd, SHZ_ATTR_DARK, v ? 1 : 2);
    case ATTR_CORNER: return set_attr(hwnd, SHZ_ATTR_CORNER, v);
    case ATTR_TRANSITIONS_FORCEDISABLED: return set_attr(hwnd, SHZ_ATTR_NO_TRANSITIONS, v != 0);
    case ATTR_CLOAK: return set_attr(hwnd, SHZ_ATTR_CLOAK, v != 0);
    case ATTR_CAPTION_COLOR: return set_attr(hwnd, SHZ_ATTR_CAPTION_COLOR, rgb_of(v));
    case ATTR_TEXT_COLOR: return set_attr(hwnd, SHZ_ATTR_TEXT_COLOR, rgb_of(v));
    case ATTR_BORDER_COLOR: return set_attr(hwnd, SHZ_ATTR_BORDER_COLOR, rgb_of(v));
    case ATTR_BACKDROP_TYPE:                             /* 0 auto, 1 none, 2 main window, 3 transient, 4 tabbed */
        if (v > 4) return E_INVALIDARG;
        if (v >= 2 && !(GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_LAYERED)) return E_NOTIMPL;
        return set_attr(hwnd, SHZ_ATTR_BACKDROP, v >= 2);
    default: return E_INVALIDARG;
    }
}

DLLAPI HRESULT WINAPI DwmGetWindowAttribute(HWND hwnd, DWORD attr, PVOID value, DWORD size)
{
    shz_winop_t o;
    HRESULT hr;
    if (!top_level(hwnd)) return E_HANDLE;
    if (!value) return E_INVALIDARG;
    if (size < (attr == ATTR_EXTENDED_FRAME_BOUNDS ? sizeof(RECT) : sizeof(DWORD))) return HR_NOT_SUFFICIENT_BUFFER;
    switch (attr) {
    case ATTR_EXTENDED_FRAME_BOUNDS: {
        RECT *r = value;
        hr = get_attr(hwnd, SHZ_ATTR_BOUNDS, &o);
        if (SUCCEEDED(hr)) { r->left = o.x; r->top = o.y; r->right = o.x + o.w; r->bottom = o.y + o.h; }
        return hr;
    }
    case ATTR_NCRENDERING_ENABLED:
        *(BOOL *)value = TRUE;
        return S_OK;
    case ATTR_CLOAKED:                                   /* DWM_CLOAKED_APP */
    case ATTR_CORNER:
    case ATTR_DARK_OLD: case ATTR_DARK:
        hr = get_attr(hwnd, attr == ATTR_CLOAKED ? SHZ_ATTR_CLOAK : attr == ATTR_CORNER ? SHZ_ATTR_CORNER : SHZ_ATTR_DARK, &o);
        if (SUCCEEDED(hr)) *(DWORD *)value = (attr == ATTR_DARK || attr == ATTR_DARK_OLD) ? o.alpha == 1 : o.alpha;
        return hr;
    default: return E_INVALIDARG;
    }
}

DLLAPI HRESULT WINAPI DwmExtendFrameIntoClientArea(HWND hwnd, const MARGINS *m)
{
    if (!IsWindow(hwnd)) return E_HANDLE;
    if (!m) return E_INVALIDARG;
    return m->cxLeftWidth || m->cxRightWidth || m->cyTopHeight || m->cyBottomHeight ? E_NOTIMPL : S_OK;
}

DLLAPI BOOL WINAPI DwmDefWindowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LRESULT *result)
{
    (void)hwnd; (void)msg; (void)wp; (void)lp;
    if (result) *result = 0;
    return FALSE;                                        /* the window manager handles caption buttons itself */
}

/* ---------------------------------------------------------------- glass and blur */
static HRESULT set_glass(HWND hwnd, const shz_glass_t *g, UINT count)
{
    shz_winop_t o;
    if (count > SHZ_GLASS_MAX || (count && !g)) return E_INVALIDARG;
    memset(&o, 0, sizeof o);
    o.count = count;
    o.bits = (uint64_t)(uintptr_t)g;
    return winop(&o, SHZ_WOP_SET_GLASS, hwnd);
}

DLLAPI HRESULT WINAPI DwmShzSetGlass(HWND hwnd, const shz_glass_t *glass, UINT count)
{
    return set_glass(hwnd, glass, count);
}

DLLAPI HRESULT WINAPI DwmEnableBlurBehindWindow(HWND hwnd, const DWM_BLURBEHIND *bb)
{
    shz_glass_t g;
    RECT box;
    HRESULT hr;
    if (!bb) return E_INVALIDARG;
    if (!IsWindow(hwnd)) return E_HANDLE;
    if (!(GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_LAYERED)) return E_NOTIMPL;
    if ((bb->dwFlags & DWM_BB_ENABLE) && !bb->fEnable) {
        hr = set_glass(hwnd, 0, 0);
        return SUCCEEDED(hr) ? set_attr(hwnd, SHZ_ATTR_BACKDROP, 0) : hr;
    }
    if ((bb->dwFlags & DWM_BB_BLURREGION) && bb->hRgnBlur) {
        if (GetRgnBox(bb->hRgnBlur, &box) <= NULLREGION) return set_glass(hwnd, 0, 0);
        memset(&g, 0, sizeof g);
        g.x = box.left; g.y = box.top; g.w = box.right - box.left; g.h = box.bottom - box.top;
        g.material = SHZ_MAT_PANEL;
        return set_glass(hwnd, &g, 1);
    }
    return set_attr(hwnd, SHZ_ATTR_BACKDROP, 1);
}

DLLAPI HRESULT WINAPI DwmShzSetMinimizeTarget(HWND hwnd, const RECT *r)
{
    shz_winop_t o;
    memset(&o, 0, sizeof o);
    o.key = SHZ_ATTR_MINIMIZE_RECT;
    if (r) { o.x = r->left; o.y = r->top; o.w = r->right - r->left; o.h = r->bottom - r->top; }
    return winop(&o, SHZ_WOP_SET_ATTR, hwnd);
}

DLLAPI HRESULT WINAPI DwmShzSetAppearance(DWORD flags)
{
    shz_winop_t o;
    memset(&o, 0, sizeof o);
    o.flags = flags;
    return winop(&o, SHZ_WOP_SET_APPEARANCE, 0);
}

DLLAPI HRESULT WINAPI DwmShzGetAppearance(DWORD *flags)
{
    shz_winop_t o;
    HRESULT hr;
    if (!flags) return E_INVALIDARG;
    memset(&o, 0, sizeof o);
    hr = winop(&o, SHZ_WOP_GET_APPEARANCE, 0);
    *flags = SUCCEEDED(hr) ? o.flags : 0;
    return hr;
}

/* ---------------------------------------------------------------- live thumbnails */
/* The kernel names a thumbnail by (destination window, id); an HTHUMBNAIL is the id, this table remembers the window. */
#define THUMBS 32
static struct { volatile LONG id; HWND dst, src; BOOL client_only; } g_thumb[THUMBS];

static int thumb_slot(HTHUMBNAIL h)
{
    const LONG id = (LONG)(uintptr_t)h;
    int i;
    for (i = 0; id > 0 && i < THUMBS; ++i)
        if (g_thumb[i].id == id) return i;
    return -1;
}

DLLAPI HRESULT WINAPI DwmRegisterThumbnail(HWND dst, HWND src, PHTHUMBNAIL out)
{
    shz_winop_t o;
    HRESULT hr;
    int i;
    if (!out) return E_INVALIDARG;
    *out = 0;
    for (i = 0; i < THUMBS; ++i)                          /* the kernel drops a destroyed window's thumbnails itself */
        if (g_thumb[i].id > 0 && !IsWindow(g_thumb[i].dst)) InterlockedExchange(&g_thumb[i].id, 0);
    for (i = 0; i < THUMBS; ++i)
        if (InterlockedCompareExchange(&g_thumb[i].id, -1, 0) == 0) break;
    if (i == THUMBS) return E_OUTOFMEMORY;
    memset(&o, 0, sizeof o);
    o.bits = (uint64_t)(uintptr_t)src;
    hr = winop(&o, SHZ_WOP_THUMB_REGISTER, dst);
    if (FAILED(hr)) { InterlockedExchange(&g_thumb[i].id, 0); return hr; }
    g_thumb[i].dst = dst;
    g_thumb[i].src = src;
    g_thumb[i].client_only = FALSE;
    InterlockedExchange(&g_thumb[i].id, (LONG)o.count);
    *out = (HTHUMBNAIL)(uintptr_t)o.count;
    return S_OK;
}

DLLAPI HRESULT WINAPI DwmUpdateThumbnailProperties(HTHUMBNAIL h, const DWM_THUMBNAIL_PROPERTIES *p)
{
    shz_winop_t o;
    const int i = thumb_slot(h);
    DWORD f;
    if (i < 0 || !p) return E_INVALIDARG;
    f = p->dwFlags;
    memset(&o, 0, sizeof o);
    o.count = (uint32_t)(uintptr_t)h;
    if (f & DWM_TNP_RECTDESTINATION) {
        o.flags |= SHZ_THUMB_RECTDEST;
        o.x = p->rcDestination.left; o.y = p->rcDestination.top;
        o.w = p->rcDestination.right - p->rcDestination.left; o.h = p->rcDestination.bottom - p->rcDestination.top;
    }
    if (f & DWM_TNP_RECTSOURCE) {
        o.flags |= SHZ_THUMB_RECTSOURCE;
        o.dirty.left = p->rcSource.left; o.dirty.top = p->rcSource.top;
        o.dirty.right = p->rcSource.right; o.dirty.bottom = p->rcSource.bottom;
    }
    if (f & DWM_TNP_OPACITY) { o.flags |= SHZ_THUMB_OPACITY; o.alpha = p->opacity; }
    if (f & DWM_TNP_VISIBLE) o.flags |= SHZ_THUMB_VISIBLE | (p->fVisible ? SHZ_THUMB_IS_VISIBLE : 0);
    if (f & DWM_TNP_SOURCECLIENTAREAONLY) {
        o.flags |= SHZ_THUMB_CLIENTONLY | (p->fSourceClientAreaOnly ? SHZ_THUMB_IS_CLIENTONLY : 0);
        g_thumb[i].client_only = p->fSourceClientAreaOnly;
    }
    return winop(&o, SHZ_WOP_THUMB_UPDATE, g_thumb[i].dst);
}

DLLAPI HRESULT WINAPI DwmUnregisterThumbnail(HTHUMBNAIL h)
{
    shz_winop_t o;
    const int i = thumb_slot(h);
    HRESULT hr;
    if (i < 0) return E_INVALIDARG;
    memset(&o, 0, sizeof o);
    o.count = (uint32_t)(uintptr_t)h;
    hr = winop(&o, SHZ_WOP_THUMB_UNREGISTER, g_thumb[i].dst);
    InterlockedExchange(&g_thumb[i].id, 0);
    return hr == E_HANDLE ? S_OK : hr;                    /* the destination window is already gone */
}

DLLAPI HRESULT WINAPI DwmQueryThumbnailSourceSize(HTHUMBNAIL h, PSIZE size)
{
    const int i = thumb_slot(h);
    shz_winop_t o;
    RECT r;
    HRESULT hr;
    if (i < 0 || !size) return E_INVALIDARG;
    if (g_thumb[i].client_only) {
        if (!GetClientRect(g_thumb[i].src, &r)) return E_HANDLE;
        size->cx = r.right; size->cy = r.bottom;
        return S_OK;
    }
    memset(&o, 0, sizeof o);
    hr = winop(&o, SHZ_WOP_THUMB_QUERY, g_thumb[i].src);
    if (SUCCEEDED(hr)) { size->cx = o.w; size->cy = o.h; }
    return hr;
}

/* ---------------------------------------------------------------- present on Windows, with nothing behind them here */
DLLAPI HRESULT WINAPI DwmEnableMMCSS(BOOL enable) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmSetPresentParameters(HWND hwnd, DWM_PRESENT_PARAMETERS *p) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmSetDxFrameDuration(HWND hwnd, INT refreshes) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmModifyPreviousDxFrameDuration(HWND hwnd, INT refreshes, BOOL relative) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmSetIconicThumbnail(HWND hwnd, HBITMAP bmp, DWORD flags) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmSetIconicLivePreviewBitmap(HWND hwnd, HBITMAP bmp, POINT *client, DWORD flags) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmInvalidateIconicBitmaps(HWND hwnd) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmAttachMilContent(HWND hwnd) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmDetachMilContent(HWND hwnd) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmGetTransportAttributes(BOOL *remoting, BOOL *connected, DWORD *generation) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmGetGraphicsStreamClient(UINT index, UUID *client) { return E_NOTIMPL; }
DLLAPI HRESULT WINAPI DwmGetGraphicsStreamTransformHint(UINT index, MilMatrix3x2D *m) { return E_NOTIMPL; }
