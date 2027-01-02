/* SPDX-License-Identifier: GPL-2.0-only
 * magnification.dll: the full screen part of the Windows Magnification API, on the kernel's screen effects
 * (kernel64/gfx_screenfx.c). Magnifier windows (WC_MAGNIFIER) are not provided.
 *
 * ShizukuOS addition: an offset of MAG_SHZ_FOLLOW (INT_MIN) in MagSetFullscreenTransform keeps the view on the
 * pointer. The effects belong to the desktop, so they stay after the program that set them ends. */
#include <windows.h>
#include <string.h>
#include "shzgfx.h"

#define DLLAPI __declspec(dllexport)
typedef struct { float transform[5][5]; } MAGCOLOR;

static BOOL screenfx(int what, shz_screenfx_t *fx)
{
    shz_input_t in;
    int32_t st;
    memset(&in, 0, sizeof in);
    in.op = SHZ_IN_SCREENFX;
    in.c = what;
    in.buf = (uint64_t)(uintptr_t)fx;
    in.buf_len = sizeof *fx;
    st = NtUserInput(&in);
    if (st < 0) {
        SetLastError(st == (int32_t)0xC0000022 ? ERROR_ACCESS_DENIED :
                     st == (int32_t)0xC000000D ? ERROR_INVALID_PARAMETER : ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return TRUE;
}

DLLAPI BOOL WINAPI MagInitialize(void)
{
    shz_screenfx_t fx;
    return screenfx(SHZ_SFX_GET, &fx);
}
DLLAPI BOOL WINAPI MagUninitialize(void) { return TRUE; }

DLLAPI BOOL WINAPI MagSetFullscreenTransform(float level, int x, int y)
{
    shz_screenfx_t fx;
    if (!(level >= 1.0f && level <= 16.0f)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(&fx, 0, sizeof fx);
    fx.zoom = (uint32_t)(level * 65536.0f + 0.5f);
    fx.focus_x = x;
    fx.focus_y = y;
    return screenfx(SHZ_SFX_SET_ZOOM, &fx);
}

DLLAPI BOOL WINAPI MagGetFullscreenTransform(float *level, int *x, int *y)
{
    shz_screenfx_t fx;
    if (!level || !x || !y) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!screenfx(SHZ_SFX_GET, &fx)) return FALSE;
    *level = (float)fx.zoom / 65536.0f;
    *x = fx.focus_x;
    *y = fx.focus_y;
    return TRUE;
}

/* The API multiplies a row vector [r g b a 1] by the 5x5 matrix, channels 0..1; the fifth row is the offset. */
static int32_t fixed(float v, float scale) { return (int32_t)(v * scale + (v < 0 ? -0.5f : 0.5f)); }

DLLAPI BOOL WINAPI MagSetFullscreenColorEffect(MAGCOLOR *effect)
{
    shz_screenfx_t fx;
    int out, in;
    if (!effect) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(&fx, 0, sizeof fx);
    for (out = 0; out < 3; ++out) {
        for (in = 0; in < 3; ++in) {
            const float v = effect->transform[in][out];
            if (!(v >= -4.0f && v <= 4.0f)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
            fx.color[out][in] = fixed(v, 65536.0f);
        }
        if (!(effect->transform[4][out] >= -4.0f && effect->transform[4][out] <= 4.0f)) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        fx.color[out][3] = fixed(effect->transform[4][out], 255.0f);
    }
    return screenfx(SHZ_SFX_SET_COLOR, &fx);
}

DLLAPI BOOL WINAPI MagGetFullscreenColorEffect(MAGCOLOR *effect)
{
    shz_screenfx_t fx;
    int out, in;
    if (!effect) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!screenfx(SHZ_SFX_GET, &fx)) return FALSE;
    memset(effect, 0, sizeof *effect);
    for (out = 0; out < 3; ++out) {
        for (in = 0; in < 3; ++in) effect->transform[in][out] = (float)fx.color[out][in] / 65536.0f;
        effect->transform[4][out] = (float)fx.color[out][3] / 255.0f;
    }
    effect->transform[3][3] = effect->transform[4][4] = 1.0f;
    return TRUE;
}
