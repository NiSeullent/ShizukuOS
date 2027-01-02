/* SPDX-License-Identifier: GPL-2.0-only
 * DirectDraw and Direct3D 7: what older Windows games use. A back buffer is filled by the blitter and by the 3D
 * pipeline, read back with Lock, then copied to the window through a clipper. */
#define INITGUID
#include "common.h"
#include <ddraw.h>
#include <d3d.h>

#define HR(x) check(SUCCEEDED(x), #x)

static unsigned pixel(IDirectDrawSurface7 *s, int x, int y)
{
    DDSURFACEDESC2 sd = {.dwSize = sizeof sd};
    unsigned v = 0x123456;
    if (HR(IDirectDrawSurface7_Lock(s, NULL, &sd, DDLOCK_WAIT | DDLOCK_READONLY, NULL))) {
        v = *(const DWORD *)((const char *)sd.lpSurface + y * sd.lPitch + x * 4) & 0xffffff;
        IDirectDrawSurface7_Unlock(s, NULL);
    }
    return v;
}

static void fill(IDirectDrawSurface7 *s, RECT r, DWORD color)
{
    DDBLTFX fx = {.dwSize = sizeof fx};
    fx.dwFillColor = color;
    HR(IDirectDrawSurface7_Blt(s, &r, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx));
}

int main(int argc, char **argv)
{
    g_api = "ddraw";
    HWND w = make_window("DirectDraw test");
    IDirectDraw7 *dd = NULL;
    if (!HR(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL))) return finish(argc, argv);
    HR(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL));

    DDSURFACEDESC2 sd = {.dwSize = sizeof sd};
    sd.dwFlags = DDSD_CAPS;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    IDirectDrawSurface7 *primary = NULL, *back = NULL;
    if (!HR(IDirectDraw7_CreateSurface(dd, &sd, &primary, NULL))) return finish(argc, argv);
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE;
    sd.dwWidth = W;
    sd.dwHeight = H;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0xff0000;
    sd.ddpfPixelFormat.dwGBitMask = 0x00ff00;
    sd.ddpfPixelFormat.dwBBitMask = 0x0000ff;
    if (!HR(IDirectDraw7_CreateSurface(dd, &sd, &back, NULL))) return finish(argc, argv);

    IDirect3D7 *d3d = NULL;
    IDirect3DDevice7 *dev = NULL;
    if (HR(IDirectDraw7_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d)) &&
        HR(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DHALDevice, back, &dev))) {
        struct vertex { float x, y, z, rhw; DWORD color; } tri[3] = {
            {40, 40, 0.5f, 1, 0xff00ff00}, {280, 40, 0.5f, 1, 0xff00ff00}, {40, 220, 0.5f, 1, 0xff00ff00}};
        HR(IDirect3DDevice7_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0xff404040, 1.0f, 0));
        HR(IDirect3DDevice7_BeginScene(dev));
        IDirect3DDevice7_SetRenderState(dev, D3DRENDERSTATE_LIGHTING, FALSE);
        IDirect3DDevice7_SetRenderState(dev, D3DRENDERSTATE_CULLMODE, D3DCULL_NONE);
        HR(IDirect3DDevice7_DrawPrimitive(dev, D3DPT_TRIANGLELIST, D3DFVF_XYZRHW | D3DFVF_DIFFUSE, tri, 3, 0));
        HR(IDirect3DDevice7_EndScene(dev));
    }
    fill(back, (RECT){200, 160, 300, 220}, 0xff8000);        /* the 2D blitter over the 3D picture */

    check_pixel("Direct3D 7 triangle", pixel(back, 70, 70), 0x00ff00, 2);
    check_pixel("clear colour", pixel(back, 8, 8), 0x404040, 2);
    check_pixel("colour fill", pixel(back, 250, 190), 0xff8000, 2);

    IDirectDrawClipper *clip = NULL;
    if (HR(IDirectDraw7_CreateClipper(dd, 0, &clip, NULL))) {
        HR(IDirectDrawClipper_SetHWnd(clip, 0, w));
        HR(IDirectDrawSurface7_SetClipper(primary, clip));
    }
    for (int frame = 0; frame < 3; ++frame) {
        RECT dst;
        POINT origin = {0, 0};
        GetClientRect(w, &dst);
        ClientToScreen(w, &origin);
        OffsetRect(&dst, origin.x, origin.y);
        HR(IDirectDrawSurface7_Blt(primary, &dst, back, NULL, DDBLT_WAIT, NULL));
        pump();
    }
    return finish(argc, argv);
}
