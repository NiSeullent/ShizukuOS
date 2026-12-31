/* SPDX-License-Identifier: GPL-2.0-only
 * Direct3D 11 and DXGI: HLSL compiled at run time by d3dcompiler_47, a textured draw and a compute shader, read back
 * through staging resources, presented through a DXGI swap chain. */
#define COBJMACROS
#include "common.h"
#include <d3d11.h>
#include <d3dcompiler.h>

#define HR(call) check(SUCCEEDED(call), #call)

static const char HLSL[] =
    "struct V { float4 p : SV_Position; float2 uv : TEXCOORD; };\n"
    "V vs(uint i : SV_VertexID) { V o; float2 t = float2((i << 1) & 2, i & 2);\n"
    "  o.p = float4(t.x * 0.75 - 0.75, 0.75 - t.y * 0.75, 0, 1); o.uv = t; return o; }\n"
    "Texture2D tex : register(t0); SamplerState smp : register(s0);\n"
    "float4 ps(V v) : SV_Target { return tex.Sample(smp, v.uv) * float4(0, 1, 0, 1); }\n"
    "RWBuffer<uint> data : register(u0);\n"
    "[numthreads(64, 1, 1)] void cs(uint3 id : SV_DispatchThreadID) { data[id.x] = id.x * id.x + 7; }\n";

static ID3DBlob *compile(const char *entry, const char *target)
{
    ID3DBlob *code = NULL, *log = NULL;
    HRESULT hr = D3DCompile(HLSL, sizeof HLSL - 1, "test.hlsl", NULL, NULL, entry, target, 0, 0, &code, &log);
    if (!check(SUCCEEDED(hr), entry) && log) say("%s", (const char *)ID3D10Blob_GetBufferPointer(log));
    return code;
}
#define PTR(b) ID3D10Blob_GetBufferPointer(b)
#define LEN(b) ID3D10Blob_GetBufferSize(b)

static void compute(ID3D11Device *d, ID3D11DeviceContext *c)
{
    enum { N = 256 };
    /* A typed buffer: the vkd3d HLSL compiler behind d3dcompiler_47 cannot store into structured buffers yet. */
    D3D11_BUFFER_DESC bd = {N * 4, D3D11_USAGE_DEFAULT, D3D11_BIND_UNORDERED_ACCESS, 0, 0, 0};
    D3D11_UNORDERED_ACCESS_VIEW_DESC view = {DXGI_FORMAT_R32_UINT, D3D11_UAV_DIMENSION_BUFFER, {.Buffer = {0, N, 0}}};
    ID3D11Buffer *buf = NULL, *staging = NULL;
    ID3D11UnorderedAccessView *uav = NULL;
    ID3D11ComputeShader *cs = NULL;
    ID3DBlob *code = compile("cs", "cs_5_0");
    if (!code || !HR(ID3D11Device_CreateComputeShader(d, PTR(code), LEN(code), NULL, &cs))) return;
    HR(ID3D11Device_CreateBuffer(d, &bd, NULL, &buf));
    HR(ID3D11Device_CreateUnorderedAccessView(d, (ID3D11Resource *)buf, &view, &uav));
    bd.Usage = D3D11_USAGE_STAGING;
    bd.BindFlags = 0;
    bd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    HR(ID3D11Device_CreateBuffer(d, &bd, NULL, &staging));
    ID3D11DeviceContext_CSSetShader(c, cs, NULL, 0);
    ID3D11DeviceContext_CSSetUnorderedAccessViews(c, 0, 1, &uav, NULL);
    ID3D11DeviceContext_Dispatch(c, N / 64, 1, 1);
    ID3D11DeviceContext_CopyResource(c, (ID3D11Resource *)staging, (ID3D11Resource *)buf);
    D3D11_MAPPED_SUBRESOURCE map;
    if (HR(ID3D11DeviceContext_Map(c, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &map))) {
        int good = 1;
        for (unsigned i = 0; i < N; ++i) good &= ((const unsigned *)map.pData)[i] == i * i + 7;
        check(good, "compute shader results");
        ID3D11DeviceContext_Unmap(c, (ID3D11Resource *)staging, 0);
    }
}

int main(int argc, char **argv)
{
    g_api = "d3d11";
    HWND w = make_window("Direct3D 11 test");
    DXGI_SWAP_CHAIN_DESC sd = {0};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = W;
    sd.BufferDesc.Height = H;
    sd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = w;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    IDXGISwapChain *chain = NULL;
    ID3D11Device *d = NULL;
    ID3D11DeviceContext *c = NULL;
    D3D_FEATURE_LEVEL level = 0;
    if (!HR(D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &sd,
                                          &chain, &d, &level, &c)))
        return finish(argc, argv);
    say("feature level %x", level);
    compute(d, c);

    ID3D11Texture2D *back = NULL, *tex = NULL, *staging = NULL;
    ID3D11RenderTargetView *rtv = NULL;
    HR(IDXGISwapChain_GetBuffer(chain, 0, &IID_ID3D11Texture2D, (void **)&back));
    HR(ID3D11Device_CreateRenderTargetView(d, (ID3D11Resource *)back, NULL, &rtv));
    static const unsigned texels[4] = {0xffffffff, 0xff000000, 0xff000000, 0xffffffff};
    D3D11_TEXTURE2D_DESC td = {2, 2, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, {1, 0}, D3D11_USAGE_IMMUTABLE,
                               D3D11_BIND_SHADER_RESOURCE, 0, 0};
    D3D11_SUBRESOURCE_DATA init = {texels, 8, 0};
    ID3D11ShaderResourceView *srv = NULL;
    ID3D11SamplerState *sampler = NULL;
    D3D11_SAMPLER_DESC smp = {D3D11_FILTER_MIN_MAG_MIP_POINT, D3D11_TEXTURE_ADDRESS_CLAMP, D3D11_TEXTURE_ADDRESS_CLAMP,
                              D3D11_TEXTURE_ADDRESS_CLAMP, 0, 1, D3D11_COMPARISON_NEVER, {0}, 0, D3D11_FLOAT32_MAX};
    HR(ID3D11Device_CreateTexture2D(d, &td, &init, &tex));
    HR(ID3D11Device_CreateShaderResourceView(d, (ID3D11Resource *)tex, NULL, &srv));
    HR(ID3D11Device_CreateSamplerState(d, &smp, &sampler));
    ID3DBlob *vsb = compile("vs", "vs_5_0"), *psb = compile("ps", "ps_5_0");
    ID3D11VertexShader *vs = NULL;
    ID3D11PixelShader *ps = NULL;
    if (vsb) HR(ID3D11Device_CreateVertexShader(d, PTR(vsb), LEN(vsb), NULL, &vs));
    if (psb) HR(ID3D11Device_CreatePixelShader(d, PTR(psb), LEN(psb), NULL, &ps));
    td.Width = W;
    td.Height = H;
    td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.Usage = D3D11_USAGE_STAGING;
    td.BindFlags = 0;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    HR(ID3D11Device_CreateTexture2D(d, &td, NULL, &staging));

    for (int frame = 0; frame < 3; ++frame) {
        const float grey[4] = {0.25f, 0.25f, 0.25f, 1.0f};
        D3D11_VIEWPORT vp = {0, 0, W, H, 0, 1};
        ID3D11DeviceContext_OMSetRenderTargets(c, 1, &rtv, NULL);
        ID3D11DeviceContext_RSSetViewports(c, 1, &vp);
        ID3D11DeviceContext_ClearRenderTargetView(c, rtv, grey);
        ID3D11DeviceContext_IASetPrimitiveTopology(c, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D11DeviceContext_VSSetShader(c, vs, NULL, 0);
        ID3D11DeviceContext_PSSetShader(c, ps, NULL, 0);
        ID3D11DeviceContext_PSSetShaderResources(c, 0, 1, &srv);
        ID3D11DeviceContext_PSSetSamplers(c, 0, 1, &sampler);
        ID3D11DeviceContext_Draw(c, 3, 0);
        if (frame == 2) {
            D3D11_MAPPED_SUBRESOURCE map;
            ID3D11DeviceContext_CopyResource(c, (ID3D11Resource *)staging, (ID3D11Resource *)back);
            if (HR(ID3D11DeviceContext_Map(c, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &map))) {
#define PX(x, y) (((const unsigned *)((const char *)map.pData + (y) * map.RowPitch))[x])
                /* a right triangle with its corner at (40,30), legs 240 wide and 180 high; uv 0..2 along them */
                check_pixel("white texel, green tint", PX(70, 55), 0x00ff00, 2);
                check_pixel("black texel", PX(130, 55), 0x000000, 2);
                check_pixel("background", PX(290, 220), 0x404040, 2);
#undef PX
                ID3D11DeviceContext_Unmap(c, (ID3D11Resource *)staging, 0);
            }
        }
        HR(IDXGISwapChain_Present(chain, 0, 0));
        pump();
    }
    return finish(argc, argv);
}
