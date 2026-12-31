/* SPDX-License-Identifier: GPL-2.0-only
 * The D3DKMT entry points that Direct3D runtimes (DXVK, vkd3d-proton) import from gdi32: the user-mode side of the
 * WDDM kernel interface (adapters, shared resources, keyed mutexes). ShizukuOS has no WDDM display kernel, so every
 * one reports STATUS_NOT_SUPPORTED, which the callers treat as "no sharing with other processes or APIs". */
#define _GDI32_                 /* wingdi.h: these are our exports, not imports */
#include <windows.h>

#define SHZ_STATUS_NOT_SUPPORTED ((LONG)0xC00000BB)
#define D3DKMT_UNSUPPORTED(name) __declspec(dllexport) LONG WINAPI name(void *args); \
    __declspec(dllexport) LONG WINAPI name(void *args) { (void)args; return SHZ_STATUS_NOT_SUPPORTED; }

D3DKMT_UNSUPPORTED(D3DKMTCloseAdapter)
D3DKMT_UNSUPPORTED(D3DKMTCreateDCFromMemory)
D3DKMT_UNSUPPORTED(D3DKMTCreateDevice)
D3DKMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
D3DKMT_UNSUPPORTED(D3DKMTDestroyAllocation)
D3DKMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory)
D3DKMT_UNSUPPORTED(D3DKMTDestroyDevice)
D3DKMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
D3DKMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject)
D3DKMT_UNSUPPORTED(D3DKMTEscape)
D3DKMT_UNSUPPORTED(D3DKMTOpenAdapterFromGdiDisplayName)
D3DKMT_UNSUPPORTED(D3DKMTOpenAdapterFromLuid)
D3DKMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
D3DKMT_UNSUPPORTED(D3DKMTOpenResource2)
D3DKMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle)
D3DKMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
D3DKMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject)
D3DKMT_UNSUPPORTED(D3DKMTQueryResourceInfo)
D3DKMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
D3DKMT_UNSUPPORTED(D3DKMTQueryVideoMemoryInfo)
D3DKMT_UNSUPPORTED(D3DKMTSetVidPnSourceOwner)
D3DKMT_UNSUPPORTED(D3DKMTShareObjects)

/* Outline text (wglUseFontOutlines, glyph bitmaps): the FreeType-backed text engine does not expose outlines yet. */
__declspec(dllexport) DWORD WINAPI GetGlyphOutlineW(HDC dc, UINT ch, UINT format, GLYPHMETRICS *gm, DWORD size,
                                                    void *buffer, const MAT2 *mat)
{
    (void)dc; (void)ch; (void)format; (void)gm; (void)size; (void)buffer; (void)mat;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return GDI_ERROR;
}

__declspec(dllexport) DWORD WINAPI GetGlyphOutlineA(HDC dc, UINT ch, UINT format, GLYPHMETRICS *gm, DWORD size,
                                                    void *buffer, const MAT2 *mat)
{
    return GetGlyphOutlineW(dc, ch, format, gm, size, buffer, mat);
}

/* Gamma ramps (old games fade and brighten with them): the display has no lookup table, so reading returns the
 * identity ramp and setting one reports failure. */
__declspec(dllexport) BOOL WINAPI GetDeviceGammaRamp(HDC dc, LPVOID ramp)
{
    WORD *r = ramp;
    (void)dc;
    if (!r) return FALSE;
    for (int i = 0; i < 3 * 256; ++i) r[i] = (WORD)((i % 256) * 257);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetDeviceGammaRamp(HDC dc, LPVOID ramp)
{
    (void)dc; (void)ramp;
    return FALSE;
}

/* 8-bit DIB sections keep the color table they were created with. */
__declspec(dllexport) UINT WINAPI SetDIBColorTable(HDC dc, UINT start, UINT count, const RGBQUAD *colors)
{
    (void)dc; (void)start; (void)count; (void)colors;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}
