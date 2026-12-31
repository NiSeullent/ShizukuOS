/* SPDX-License-Identifier: GPL-2.0-only
 * Direct3D 12 (vkd3d-proton on Vulkan): a root-signature pipeline draws a triangle with HLSL shaders (D3DCompile), the
 * render target is copied to a readback buffer and checked, and the same frame is presented through a DXGI flip swap
 * chain on the window. */
#define COBJMACROS
#define CINTERFACE
#include "common.h"
#include <initguid.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <d3dcompiler.h>

#define HR(x) hr_ok((x), #x)
static int hr_ok(HRESULT hr, const char *what)
{
    if (FAILED(hr)) say("hr %08lx from %s", (unsigned long)hr, what);
    return check(SUCCEEDED(hr), what);
}

static const char HLSL[] =
    "float4 vs(uint i : SV_VertexID) : SV_Position {\n"
    "  float2 p[3] = { float2(-0.75, 0.75), float2(0.75, -0.75), float2(-0.75, -0.75) };\n"
    "  return float4(p[i], 0, 1);\n"
    "}\n"
    "float4 ps() : SV_Target { return float4(0, 1, 0, 1); }\n";

static ID3DBlob *compile(const char *entry, const char *target)
{
    ID3DBlob *code = NULL, *errors = NULL;
    HRESULT hr = D3DCompile(HLSL, sizeof HLSL - 1, "test", NULL, NULL, entry, target, 0, 0, &code, &errors);
    if (FAILED(hr) && errors) say("%s", (const char *)ID3D10Blob_GetBufferPointer(errors));
    check(SUCCEEDED(hr), entry);
    return code;
}

static void barrier(ID3D12GraphicsCommandList *cl, ID3D12Resource *res, D3D12_RESOURCE_STATES from,
                    D3D12_RESOURCE_STATES to)
{
    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = res;
    b.Transition.StateBefore = from;
    b.Transition.StateAfter = to;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
}

int main(int argc, char **argv)
{
    g_api = "d3d12";
    HWND window = make_window("Direct3D 12 test");
    ID3D12Device *dev = NULL;
    ID3D12CommandQueue *queue = NULL;
    ID3D12CommandAllocator *alloc = NULL;
    ID3D12GraphicsCommandList *cl = NULL;
    ID3D12Fence *fence = NULL;
    IDXGIFactory4 *factory = NULL;
    IDXGISwapChain1 *chain = NULL;
    ID3D12DescriptorHeap *heap = NULL;
    ID3D12RootSignature *rs = NULL;
    ID3D12PipelineState *pso = NULL;
    ID3D12Resource *buffers[2] = {0}, *readback = NULL;

    if (!HR(CreateDXGIFactory1(&IID_IDXGIFactory4, (void **)&factory))) return finish(argc, argv);
    if (!HR(D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev)))
        return finish(argc, argv);
    D3D12_COMMAND_QUEUE_DESC qd = {0};
    qd.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    if (!HR(ID3D12Device_CreateCommandQueue(dev, &qd, &IID_ID3D12CommandQueue, (void **)&queue)))
        return finish(argc, argv);

    DXGI_SWAP_CHAIN_DESC1 sd = {0};
    sd.Width = W;
    sd.Height = H;
    sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    if (!HR(IDXGIFactory4_CreateSwapChainForHwnd(factory, (IUnknown *)queue, window, &sd, NULL, NULL, &chain)))
        return finish(argc, argv);

    D3D12_DESCRIPTOR_HEAP_DESC hd = {0};
    hd.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    hd.NumDescriptors = 2;
    if (!HR(ID3D12Device_CreateDescriptorHeap(dev, &hd, &IID_ID3D12DescriptorHeap, (void **)&heap)))
        return finish(argc, argv);
    D3D12_CPU_DESCRIPTOR_HANDLE first;
    heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(heap, &first);
    UINT step = ID3D12Device_GetDescriptorHandleIncrementSize(dev, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    for (int i = 0; i < 2; ++i) {
        D3D12_CPU_DESCRIPTOR_HANDLE h = {first.ptr + (SIZE_T)i * step};
        if (!HR(IDXGISwapChain1_GetBuffer(chain, i, &IID_ID3D12Resource, (void **)&buffers[i])))
            return finish(argc, argv);
        ID3D12Device_CreateRenderTargetView(dev, buffers[i], NULL, h);
    }

    D3D12_ROOT_SIGNATURE_DESC rd = {0};
    rd.Flags = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT;
    ID3DBlob *blob = NULL, *errors = NULL;
    if (!HR(D3D12SerializeRootSignature(&rd, D3D_ROOT_SIGNATURE_VERSION_1, &blob, &errors)) ||
        !HR(ID3D12Device_CreateRootSignature(dev, 0, ID3D10Blob_GetBufferPointer(blob), ID3D10Blob_GetBufferSize(blob),
                                             &IID_ID3D12RootSignature, (void **)&rs)))
        return finish(argc, argv);
    ID3DBlob *vs = compile("vs", "vs_5_0"), *ps = compile("ps", "ps_5_0");
    if (!vs || !ps) return finish(argc, argv);
    D3D12_GRAPHICS_PIPELINE_STATE_DESC pd = {0};
    pd.pRootSignature = rs;
    pd.VS.pShaderBytecode = ID3D10Blob_GetBufferPointer(vs);
    pd.VS.BytecodeLength = ID3D10Blob_GetBufferSize(vs);
    pd.PS.pShaderBytecode = ID3D10Blob_GetBufferPointer(ps);
    pd.PS.BytecodeLength = ID3D10Blob_GetBufferSize(ps);
    pd.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    pd.SampleMask = 0xffffffffu;
    pd.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    pd.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    pd.RasterizerState.DepthClipEnable = TRUE;
    pd.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    pd.NumRenderTargets = 1;
    pd.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
    pd.SampleDesc.Count = 1;
    if (!HR(ID3D12Device_CreateGraphicsPipelineState(dev, &pd, &IID_ID3D12PipelineState, (void **)&pso)))
        return finish(argc, argv);

    /* readback buffer for one W x H RGBA8 image (row pitch is a multiple of 256) */
    const UINT pitch = (W * 4 + 255) & ~255u;
    D3D12_HEAP_PROPERTIES hp = {0};
    hp.Type = D3D12_HEAP_TYPE_READBACK;
    D3D12_RESOURCE_DESC bd = {0};
    bd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    bd.Width = (UINT64)pitch * H;
    bd.Height = 1;
    bd.DepthOrArraySize = 1;
    bd.MipLevels = 1;
    bd.SampleDesc.Count = 1;
    bd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    if (!HR(ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &bd, D3D12_RESOURCE_STATE_COPY_DEST,
                                                 NULL, &IID_ID3D12Resource, (void **)&readback)))
        return finish(argc, argv);
    if (!HR(ID3D12Device_CreateCommandAllocator(dev, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator,
                                                (void **)&alloc)) ||
        !HR(ID3D12Device_CreateCommandList(dev, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL,
                                           &IID_ID3D12GraphicsCommandList, (void **)&cl)) ||
        !HR(ID3D12GraphicsCommandList_Close(cl)) ||
        !HR(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence)))
        return finish(argc, argv);
    HANDLE done = CreateEventA(NULL, FALSE, FALSE, NULL);
    UINT64 value = 0;

    for (int frame = 0; frame < 3; ++frame) {
        IDXGISwapChain3 *chain3 = NULL;
        if (!HR(IDXGISwapChain1_QueryInterface(chain, &IID_IDXGISwapChain3, (void **)&chain3))) break;
        UINT index = IDXGISwapChain3_GetCurrentBackBufferIndex(chain3);
        IDXGISwapChain3_Release(chain3);
        D3D12_CPU_DESCRIPTOR_HANDLE rtv = {first.ptr + (SIZE_T)index * step};
        HR(ID3D12CommandAllocator_Reset(alloc));
        HR(ID3D12GraphicsCommandList_Reset(cl, alloc, pso));
        ID3D12GraphicsCommandList_SetGraphicsRootSignature(cl, rs);
        D3D12_VIEWPORT vp = {0, 0, W, H, 0, 1};
        D3D12_RECT scissor = {0, 0, W, H};
        ID3D12GraphicsCommandList_RSSetViewports(cl, 1, &vp);
        ID3D12GraphicsCommandList_RSSetScissorRects(cl, 1, &scissor);
        barrier(cl, buffers[index], D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_RENDER_TARGET);
        ID3D12GraphicsCommandList_OMSetRenderTargets(cl, 1, &rtv, FALSE, NULL);
        const float grey[4] = {0.25f, 0.25f, 0.25f, 1.0f};
        ID3D12GraphicsCommandList_ClearRenderTargetView(cl, rtv, grey, 0, NULL);
        ID3D12GraphicsCommandList_IASetPrimitiveTopology(cl, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D12GraphicsCommandList_DrawInstanced(cl, 3, 1, 0, 0);
        barrier(cl, buffers[index], D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE);
        D3D12_TEXTURE_COPY_LOCATION src = {0}, dst = {0};
        src.pResource = buffers[index];
        src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        dst.pResource = readback;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        dst.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        dst.PlacedFootprint.Footprint.Width = W;
        dst.PlacedFootprint.Footprint.Height = H;
        dst.PlacedFootprint.Footprint.Depth = 1;
        dst.PlacedFootprint.Footprint.RowPitch = pitch;
        ID3D12GraphicsCommandList_CopyTextureRegion(cl, &dst, 0, 0, 0, &src, NULL);
        barrier(cl, buffers[index], D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_PRESENT);
        if (!HR(ID3D12GraphicsCommandList_Close(cl))) break;
        ID3D12CommandList *list = (ID3D12CommandList *)cl;
        ID3D12CommandQueue_ExecuteCommandLists(queue, 1, &list);
        HR(IDXGISwapChain1_Present(chain, 0, 0));
        HR(ID3D12CommandQueue_Signal(queue, fence, ++value));
        if (ID3D12Fence_GetCompletedValue(fence) < value) {
            HR(ID3D12Fence_SetEventOnCompletion(fence, value, done));
            check(WaitForSingleObject(done, 60000) == WAIT_OBJECT_0, "the GPU finishes the frame");
        }
        pump();
    }
    unsigned char *map = NULL;
    if (HR(ID3D12Resource_Map(readback, 0, NULL, (void **)&map))) {
#define PX(x, y) ({ const unsigned char *p_ = map + (y) * pitch + (x) * 4; \
                    (unsigned)p_[0] << 16 | (unsigned)p_[1] << 8 | p_[2]; })
        check_pixel("triangle (lower left)", PX(70, 180), 0x00ff00, 2);
        check_pixel("outside the triangle (upper right)", PX(240, 60), 0x404040, 2);
        check_pixel("background corner", PX(8, 8), 0x404040, 2);
#undef PX
        ID3D12Resource_Unmap(readback, 0, NULL);
    }
    return finish(argc, argv);
}
