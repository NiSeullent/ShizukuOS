/* SPDX-License-Identifier: GPL-2.0-only
 * Direct3D 9: fixed-function geometry, a texture and the depth buffer (no shader compiler involved), read back with
 * GetRenderTargetData and presented to the window. */
#define COBJMACROS
#include "common.h"
#include <d3d9.h>

#define HR(call) check(SUCCEEDED(call), #call)

struct vertex {
    float x, y, z, rhw;
    DWORD color;
    float u, v;
};
#define FVF (D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX1)

static void quad(IDirect3DDevice9 *d, float x0, float y0, float x1, float y1, float z, DWORD color)
{
    struct vertex v[4] = {{x0, y0, z, 1, color, 0, 0}, {x1, y0, z, 1, color, 1, 0},
                          {x0, y1, z, 1, color, 0, 1}, {x1, y1, z, 1, color, 1, 1}};
    HR(IDirect3DDevice9_DrawPrimitiveUP(d, D3DPT_TRIANGLESTRIP, 2, v, sizeof v[0]));
}

int main(int argc, char **argv)
{
    g_api = "d3d9";
    HWND w = make_window("Direct3D 9 test");
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!check(d3d != NULL, "Direct3DCreate9")) return finish(argc, argv);
    D3DADAPTER_IDENTIFIER9 id;
    if (SUCCEEDED(IDirect3D9_GetAdapterIdentifier(d3d, 0, 0, &id))) say("adapter: %s", id.Description);
    D3DPRESENT_PARAMETERS pp = {0};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = W;
    pp.BackBufferHeight = H;
    pp.EnableAutoDepthStencil = TRUE;
    pp.AutoDepthStencilFormat = D3DFMT_D24S8;
    pp.hDeviceWindow = w;
    IDirect3DDevice9 *d = NULL;
    if (!HR(IDirect3D9_CreateDevice(d3d, 0, D3DDEVTYPE_HAL, w, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &d)))
        return finish(argc, argv);

    IDirect3DTexture9 *tex = NULL;
    if (HR(IDirect3DDevice9_CreateTexture(d, 2, 2, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, &tex, NULL))) {
        D3DLOCKED_RECT lr;
        HR(IDirect3DTexture9_LockRect(tex, 0, &lr, NULL, 0));
        ((DWORD *)lr.pBits)[0] = 0xffffffff;
        ((DWORD *)lr.pBits)[1] = 0xff000000;
        DWORD *row = (DWORD *)((char *)lr.pBits + lr.Pitch);
        row[0] = 0xff000000;
        row[1] = 0xffffffff;
        IDirect3DTexture9_UnlockRect(tex, 0);
    }

    for (int frame = 0; frame < 3; ++frame) {
        HR(IDirect3DDevice9_Clear(d, 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xff404040, 1.0f, 0));
        HR(IDirect3DDevice9_BeginScene(d));
        IDirect3DDevice9_SetRenderState(d, D3DRS_LIGHTING, FALSE);
        IDirect3DDevice9_SetRenderState(d, D3DRS_CULLMODE, D3DCULL_NONE);
        IDirect3DDevice9_SetFVF(d, FVF);
        IDirect3DDevice9_SetSamplerState(d, 0, D3DSAMP_MINFILTER, D3DTEXF_POINT);
        IDirect3DDevice9_SetSamplerState(d, 0, D3DSAMP_MAGFILTER, D3DTEXF_POINT);
        IDirect3DDevice9_SetTexture(d, 0, (IDirect3DBaseTexture9 *)tex);
        quad(d, 16, 60, 208, 180, 0.25f, 0xff00ff00);          /* near, textured */
        IDirect3DDevice9_SetTexture(d, 0, NULL);
        IDirect3DDevice9_SetTextureStageState(d, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG2);
        IDirect3DDevice9_SetTextureStageState(d, 0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
        quad(d, 112, 24, 304, 216, 0.75f, 0xffff8000);         /* far, drawn after: the depth test must hide it */
        IDirect3DDevice9_SetTextureStageState(d, 0, D3DTSS_COLOROP, D3DTOP_MODULATE);
        HR(IDirect3DDevice9_EndScene(d));

        if (frame == 2) {
            IDirect3DSurface9 *back = NULL, *copy = NULL;
            HR(IDirect3DDevice9_GetBackBuffer(d, 0, 0, D3DBACKBUFFER_TYPE_MONO, &back));
            HR(IDirect3DDevice9_CreateOffscreenPlainSurface(d, W, H, D3DFMT_X8R8G8B8, D3DPOOL_SYSTEMMEM, &copy, NULL));
            D3DLOCKED_RECT lr;
            if (back && copy && HR(IDirect3DDevice9_GetRenderTargetData(d, back, copy)) &&
                HR(IDirect3DSurface9_LockRect(copy, &lr, NULL, D3DLOCK_READONLY))) {
#define PX(x, y) (((const DWORD *)((const char *)lr.pBits + (y) * lr.Pitch))[x])
                /* the near quad's texture: top-left and bottom-right quadrants white (modulated by green) */
                check_pixel("near quad, textured", PX(64, 90), 0x00ff00, 2);
                check_pixel("near quad, dark texel", PX(64, 150), 0x000000, 2);
                check_pixel("depth test keeps the near quad", PX(180, 150), 0x00ff00, 2);
                check_pixel("far quad outside the near one", PX(260, 40), 0xff8000, 2);
                check_pixel("background", PX(8, 8), 0x404040, 2);
#undef PX
                IDirect3DSurface9_UnlockRect(copy);
            }
        }
        HR(IDirect3DDevice9_Present(d, NULL, NULL, NULL, NULL));
        pump();
    }
    return finish(argc, argv);
}
