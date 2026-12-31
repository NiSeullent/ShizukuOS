/* SPDX-License-Identifier: GPL-2.0-only
 * The D3DKMT entry points that Direct3D runtimes (DXVK, vkd3d-proton) import from gdi32: the user-mode side of the
 * WDDM kernel interface (adapters, shared resources, keyed mutexes). ShizukuOS has no WDDM display kernel, so every
 * one reports STATUS_NOT_SUPPORTED, which the callers treat as "no sharing with other processes or APIs". */
#define _GDI32_                 /* wingdi.h: these are our exports, not imports */
#include <windows.h>

#include "gdi_internal.h"        /* DLLAPI: build.py lists the exports of lines that start with it */

#define SHZ_STATUS_NOT_SUPPORTED ((LONG)0xC00000BB)

DLLAPI LONG WINAPI D3DKMTCreateDCFromMemory(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTCreateKeyedMutex2(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTDestroyAllocation(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTDestroyDCFromMemory(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTDestroyKeyedMutex(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTDestroySynchronizationObject(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTEscape(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTOpenKeyedMutex(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTOpenResource2(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTOpenResourceFromNtHandle(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTOpenSyncObjectFromNtHandle(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTOpenSynchronizationObject(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTQueryResourceInfo(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTQueryResourceInfoFromNtHandle(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTQueryVideoMemoryInfo(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }
DLLAPI LONG WINAPI D3DKMTShareObjects(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }

/* The one display adapter and its device: wined3d (Direct3D 8, 9 and DirectDraw) refuses to start unless these open.
 * The handles carry no kernel object; sharing and memory queries above and below still report "not supported".
 * The structures are the head of the d3dkmthk.h ones, up to the last member written here. */
#define SHZ_KMT_ADAPTER 0x40000001u
#define SHZ_KMT_DEVICE 0x40000002u
typedef struct { LUID luid; UINT adapter; } shz_kmt_open_luid;
typedef struct { WCHAR name[32]; UINT adapter; LUID luid; UINT source; } shz_kmt_open_name;
typedef struct { void *adapter; UINT flags; UINT device; } shz_kmt_create_device;

DLLAPI LONG WINAPI D3DKMTOpenAdapterFromLuid(shz_kmt_open_luid *args)
{
    if (!args) return SHZ_STATUS_NOT_SUPPORTED;
    args->adapter = SHZ_KMT_ADAPTER;
    return 0;
}

DLLAPI LONG WINAPI D3DKMTOpenAdapterFromGdiDisplayName(shz_kmt_open_name *args)
{
    if (!args) return SHZ_STATUS_NOT_SUPPORTED;
    args->adapter = SHZ_KMT_ADAPTER;
    args->luid.LowPart = SHZ_KMT_ADAPTER;
    args->luid.HighPart = 0;
    args->source = 0;
    return 0;
}

DLLAPI LONG WINAPI D3DKMTCreateDevice(shz_kmt_create_device *args)
{
    if (!args) return SHZ_STATUS_NOT_SUPPORTED;
    args->device = SHZ_KMT_DEVICE;
    return 0;
}

DLLAPI LONG WINAPI D3DKMTCloseAdapter(void *args) { (void)args; return 0; }
DLLAPI LONG WINAPI D3DKMTDestroyDevice(void *args) { (void)args; return 0; }
/* Exclusive full-screen ownership: nothing else draws to the screen on the program's behalf, so it is granted. */
DLLAPI LONG WINAPI D3DKMTSetVidPnSourceOwner(void *args) { (void)args; return 0; }

/* Outline text (wglUseFontOutlines, glyph bitmaps): the FreeType-backed text engine does not expose outlines yet. */
DLLAPI DWORD WINAPI GetGlyphOutlineW(HDC dc, UINT ch, UINT format, GLYPHMETRICS *gm, DWORD size,
                                                    void *buffer, const MAT2 *mat)
{
    (void)dc; (void)ch; (void)format; (void)gm; (void)size; (void)buffer; (void)mat;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return GDI_ERROR;
}

DLLAPI DWORD WINAPI GetGlyphOutlineA(HDC dc, UINT ch, UINT format, GLYPHMETRICS *gm, DWORD size,
                                                    void *buffer, const MAT2 *mat)
{
    return GetGlyphOutlineW(dc, ch, format, gm, size, buffer, mat);
}

/* Gamma ramps (old games fade and brighten with them): the display has no lookup table, so reading returns the
 * identity ramp and setting one reports failure. */
DLLAPI BOOL WINAPI GetDeviceGammaRamp(HDC dc, LPVOID ramp)
{
    WORD *r = ramp;
    (void)dc;
    if (!r) return FALSE;
    for (int i = 0; i < 3 * 256; ++i) r[i] = (WORD)((i % 256) * 257);
    return TRUE;
}

DLLAPI BOOL WINAPI SetDeviceGammaRamp(HDC dc, LPVOID ramp)
{
    (void)dc; (void)ramp;
    return FALSE;
}

/* DirectDraw's clipper asks for the visible part of a window in screen coordinates. The window manager keeps no
 * per-window visible region for gdi32, so this is the whole client area. */
static int dc_client_on_screen(HDC hdc, RECT *r)
{
    HMODULE user = GetModuleHandleA("user32.dll");
    BOOL (WINAPI *client_rect)(HWND, RECT *) = user ? (void *)GetProcAddress(user, "GetClientRect") : NULL;
    BOOL (WINAPI *to_screen)(HWND, POINT *) = user ? (void *)GetProcAddress(user, "ClientToScreen") : NULL;
    HWND window = NULL;
    dc_t *dc;
    GDI_ENTER();
    dc = gdi_dc_get(hdc);
    if (dc && !dc->memdc) window = dc->hwnd;
    GDI_LEAVE();
    if (!window || !client_rect || !to_screen || !client_rect(window, r)) return 0;
    POINT origin = {0, 0};
    if (!to_screen(window, &origin)) return 0;
    r->left += origin.x; r->right += origin.x;
    r->top += origin.y; r->bottom += origin.y;
    return 1;
}

DLLAPI BOOL WINAPI GetDCOrgEx(HDC hdc, LPPOINT point)
{
    RECT r;
    if (!point) return FALSE;
    point->x = point->y = 0;
    if (dc_client_on_screen(hdc, &r)) { point->x = r.left; point->y = r.top; }
    return TRUE;
}

DLLAPI int WINAPI GetRandomRgn(HDC hdc, HRGN region, INT what)
{
    RECT r;
    if (what != SYSRGN || !dc_client_on_screen(hdc, &r)) return 0;
    return SetRectRgn(region, r.left, r.top, r.right, r.bottom) ? 1 : -1;
}
