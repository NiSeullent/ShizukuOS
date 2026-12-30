/* SPDX-License-Identifier: GPL-2.0-only
 * dwmapi.dll over the kernel compositor. Argument checks run without a display; with one (run_k64_gui.py) the calls that
 * need a window are checked too: attributes, frame bounds, timing, DwmFlush, glass and live thumbnails. The four groups of
 * Wine's dwmapi test (composition enabled, timing info, extended frame bounds, flush without running APCs) are included. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <dwmapi.h>
#include <string.h>
#include "shzgfx.h"

/* dwmapi.dll is not among the modules the test apps link: resolved at run time */
#define DWM(ret, name, args) typedef ret (WINAPI *name##_t) args; static name##_t p##name
DWM(HRESULT, DwmIsCompositionEnabled, (BOOL *));
DWM(HRESULT, DwmSetWindowAttribute, (HWND, DWORD, LPCVOID, DWORD));
DWM(HRESULT, DwmGetWindowAttribute, (HWND, DWORD, PVOID, DWORD));
DWM(HRESULT, DwmExtendFrameIntoClientArea, (HWND, const MARGINS *));
DWM(BOOL, DwmDefWindowProc, (HWND, UINT, WPARAM, LPARAM, LRESULT *));
DWM(HRESULT, DwmGetCompositionTimingInfo, (HWND, DWM_TIMING_INFO *));
DWM(HRESULT, DwmFlush, (void));
DWM(HRESULT, DwmShzSetGlass, (HWND, const shz_glass_t *, UINT));
DWM(HRESULT, DwmRegisterThumbnail, (HWND, HWND, PHTHUMBNAIL));
DWM(HRESULT, DwmUpdateThumbnailProperties, (HTHUMBNAIL, const DWM_THUMBNAIL_PROPERTIES *));
DWM(HRESULT, DwmQueryThumbnailSourceSize, (HTHUMBNAIL, PSIZE));
DWM(HRESULT, DwmUnregisterThumbnail, (HTHUMBNAIL));
#include "u_check.h"

static unsigned apcs;
static void WINAPI count_apc(ULONG_PTR p) { (void)p; ++apcs; }

static int load(HMODULE dm)
{
    int all = 1;
#define GET(name) all &= (p##name = (name##_t)(void *)GetProcAddress(dm, #name)) != 0
    GET(DwmIsCompositionEnabled); GET(DwmSetWindowAttribute); GET(DwmGetWindowAttribute); GET(DwmExtendFrameIntoClientArea);
    GET(DwmDefWindowProc); GET(DwmGetCompositionTimingInfo); GET(DwmFlush); GET(DwmShzSetGlass); GET(DwmRegisterThumbnail);
    GET(DwmUpdateThumbnailProperties); GET(DwmQueryThumbnailSourceSize); GET(DwmUnregisterThumbnail);
#undef GET
    return all;
}

int main(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"dwm", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 150, 0, 0, 0, 0);
    DWORD dark = 1, v = 0;
    MARGINS m = { -1, -1, -1, -1 }, none = { 0, 0, 0, 0 };
    LRESULT lr = 55;
    HMODULE dm = LoadLibraryW(L"dwmapi.dll");
    BOOL on = -1;
    U_CHECK("dwmapi.dll loads and exports the functions", dm && load(dm));
    if (!dm || !load(dm)) return u_finish("t_u_dwmapi");
    U_CHECK("composition is enabled", pDwmIsCompositionEnabled(&on) == S_OK && on == TRUE);
    U_CHECK("DwmSetWindowAttribute(non-window) is E_HANDLE", pDwmSetWindowAttribute((HWND)0x1234, 20, &dark, 4) == E_HANDLE);
    U_CHECK("DwmExtendFrameIntoClientArea(non-window) is E_HANDLE", pDwmExtendFrameIntoClientArea((HWND)0x1234, &m) == E_HANDLE);
    U_CHECK("DwmDefWindowProc handles nothing and clears the result", !pDwmDefWindowProc(w, WM_NCHITTEST, 0, 0, &lr) && lr == 0);
    U_CHECK("DwmGetCompositionTimingInfo(NULL info) is E_INVALIDARG", pDwmGetCompositionTimingInfo(0, 0) == E_INVALIDARG);
    if (w) {
        DWM_TIMING_INFO t;
        LARGE_INTEGER freq;
        DEVMODEA mode;
        UINT rate;
        RECT bounds, wr, both;
        HWND child, glassy;
        HTHUMBNAIL thumb = 0;
        DWM_THUMBNAIL_PROPERTIES tp;
        shz_glass_t glass = { 0, 0, 80, 40, 12, SHZ_MAT_CLEAR, 0, 0 };
        SIZE size = { 0, 0 };
        U_CHECK("dark frame attribute is stored", pDwmSetWindowAttribute(w, 20, &dark, 4) == S_OK &&
                pDwmGetWindowAttribute(w, 20, &v, 4) == S_OK && v == 1);
        U_CHECK("NULL attribute is E_INVALIDARG", pDwmSetWindowAttribute(w, 20, 0, 4) == E_INVALIDARG);
        U_CHECK("frame extension: zero margins only", pDwmExtendFrameIntoClientArea(w, &none) == S_OK &&
                pDwmExtendFrameIntoClientArea(w, &m) == E_NOTIMPL && pDwmExtendFrameIntoClientArea(w, 0) == E_INVALIDARG);
        memset(&t, 0, sizeof t);
        U_CHECK("timing info checks the size", pDwmGetCompositionTimingInfo(0, &t) == (HRESULT)0x88980090);
        memset(&mode, 0, sizeof mode);
        mode.dmSize = sizeof mode;
        QueryPerformanceFrequency(&freq);
        t.cbSize = sizeof t;
        /* an adapter without a refresh rate reports 1 ("hardware default"): composition timing then says 60 Hz */
        rate = EnumDisplaySettingsA(0, ENUM_CURRENT_SETTINGS, &mode) && mode.dmDisplayFrequency > 1 ? mode.dmDisplayFrequency : 60;
        U_CHECK("timing info follows the display", pDwmGetCompositionTimingInfo(0, &t) == S_OK && t.cbSize == sizeof t &&
                t.rateRefresh.uiDenominator == 1 && t.rateRefresh.uiNumerator == rate &&
                t.qpcRefreshPeriod == (QPC_TIME)(freq.QuadPart / rate));
        child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, w, 0, 0, 0);
        U_CHECK("extended frame bounds: handles and sizes", pDwmGetWindowAttribute(0, 9, &bounds, sizeof bounds) == E_HANDLE &&
                pDwmGetWindowAttribute(child, 9, &bounds, sizeof bounds) == E_HANDLE &&
                pDwmGetWindowAttribute(w, 9, &v, 4) == (HRESULT)0x8007007a &&
                pDwmGetWindowAttribute(w, 9, 0, sizeof bounds) == E_INVALIDARG);
        U_CHECK("extended frame bounds lie inside the window rectangle", pDwmGetWindowAttribute(w, 9, &bounds, sizeof bounds) == S_OK &&
                GetWindowRect(w, &wr) && IntersectRect(&both, &wr, &bounds) && EqualRect(&both, &bounds));
        U_CHECK("DwmFlush does not run queued APCs", QueueUserAPC(count_apc, GetCurrentThread(), 0) && pDwmFlush() == S_OK && !apcs);
        SleepEx(0, TRUE);
        U_CHECK("the APC runs in the next alertable wait", apcs == 1);
        U_CHECK("glass needs a layered window", pDwmShzSetGlass(w, &glass, 1) == E_INVALIDARG);
        glassy = CreateWindowExW(WS_EX_LAYERED, L"STATIC", L"g", WS_POPUP | WS_VISIBLE, 20, 20, 80, 40, 0, 0, 0, 0);
        U_CHECK("glass on a layered window, and removing it", glassy && SetLayeredWindowAttributes(glassy, 0, 255, LWA_ALPHA) &&
                pDwmShzSetGlass(glassy, &glass, 1) == S_OK && pDwmShzSetGlass(glassy, 0, 0) == S_OK &&
                pDwmShzSetGlass(glassy, &glass, 17) == E_INVALIDARG);
        memset(&tp, 0, sizeof tp);
        tp.dwFlags = DWM_TNP_RECTDESTINATION | DWM_TNP_VISIBLE;
        tp.rcDestination.right = 60; tp.rcDestination.bottom = 40;
        tp.fVisible = TRUE;
        U_CHECK("a live thumbnail registers, updates and reports its source size",
                glassy && pDwmRegisterThumbnail(glassy, w, &thumb) == S_OK && thumb &&
                pDwmUpdateThumbnailProperties(thumb, &tp) == S_OK && pDwmQueryThumbnailSourceSize(thumb, &size) == S_OK &&
                GetWindowRect(w, &wr) && size.cx == wr.right - wr.left && size.cy == wr.bottom - wr.top);
        U_CHECK("unregistering ends the thumbnail", pDwmUnregisterThumbnail(thumb) == S_OK &&
                pDwmUpdateThumbnailProperties(thumb, &tp) == E_INVALIDARG);
        if (glassy) DestroyWindow(glassy);
        DestroyWindow(w);
    } else {
        printf("INFO: no window (no display device): the window-attribute checks need run_k64_gui.py\n");
    }
    return u_finish("t_u_dwmapi");
}
