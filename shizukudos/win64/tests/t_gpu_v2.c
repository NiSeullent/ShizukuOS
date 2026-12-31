/* SPDX-License-Identifier: GPL-2.0-only
 * GPU ABI v2 from user mode (shzgpu.dll): shared resources, transfers with a backing offset, asynchronous submission,
 * fences, per-process isolation and, with `shz.gpu.hangtest` on the kernel command line, recovery from a hung GPU.
 *
 * With VIRGL: two contexts, a render target and a vertex buffer made through one context and drawn through the other,
 * 24 submissions in flight (more than the driver has slots for), a fence wait, a pixel check of the triangle, a buffer
 * round trip at non-zero backing offsets, refused arguments, and a child process that must not be able to touch the
 * parent's objects. The hang part prints "GPU-V2: recovered after a hang"; without the switch it says "not enabled".
 * Without VIRGL every v2 call must return STATUS_NOT_SUPPORTED ("GPU-V2: unavailable"); that is not a pass of the v2
 * path. Without a display it reports SKIP.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "shzcrt.h"
#include "shzgpu.h"
#include "shzvirgl.h"

static int bad;
#define CHECK(cond, name) do { if (cond) printf("PASS: %s\n", name); else { printf("FAIL: %s (line %d)\n", name, __LINE__); ++bad; } } while (0)
#define NT_TIMEOUT ((int32_t)0x00000102)
#define NT_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define NT_INVALID_HANDLE ((int32_t)0xC0000008)
#define NT_INVALID_PARAMETER ((int32_t)0xC000000D)
#define NT_NO_SUCH_DEVICE ((int32_t)0xC000000E)
#define NT_NOT_SUPPORTED ((int32_t)0xC00000BB)
#define NT_DEVICE_REMOVED ((int32_t)0xC00002B6)
#define W 64
#define H 64
#define RT_OFFSET 4096u                     /* where in its backing the render target is read back to */
#define IN_FLIGHT 24u

static const float clear[4] = { 0.2f, 0.4f, 0.6f, 1.0f };
static const float verts[24] = { -0.8f, -0.7f, 0.0f, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f,
                                 0.9f, -0.55f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f,
                                 -0.1f, 0.85f, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f, 1.0f };
static uint32_t cmd[4096], pix[W * H];
static uint8_t out_bytes[1024], in_bytes[1024];

static int32_t make_target(uint32_t ctx, shz_gpu_res2_t *r)
{
    memset(r, 0, sizeof *r);
    r->ctx = ctx; r->target = SHZ_PIPE_TEXTURE_2D; r->format = SHZ_VIRGL_FORMAT_B8G8R8A8_UNORM;
    r->bind = SHZ_VIRGL_BIND_RENDER_TARGET | SHZ_VIRGL_BIND_SAMPLER_VIEW;
    r->width = W; r->height = H; r->depth = 1; r->array_size = 1;
    r->backing_bytes = RT_OFFSET + W * H * 4;
    return ShzGpuCreateResource2(r);
}

static int32_t make_buffer(uint32_t ctx, uint32_t bytes, shz_gpu_res2_t *r)
{
    memset(r, 0, sizeof *r);
    r->ctx = ctx; r->target = SHZ_PIPE_BUFFER; r->format = SHZ_VIRGL_FORMAT_R8_UNORM;
    r->bind = SHZ_VIRGL_BIND_VERTEX_BUFFER;
    r->width = bytes; r->height = 1; r->depth = 1; r->array_size = 1;
    r->backing_bytes = bytes;
    return ShzGpuCreateResource2(r);
}

static int32_t move_box(uint32_t ctx, uint32_t res, uint32_t dir, uint32_t x, uint32_t w, uint32_t h, uint32_t stride,
                        uint64_t offset, void *data, uint64_t len)
{
    shz_gpu_xfer2_t t;
    memset(&t, 0, sizeof t);
    t.ctx = ctx; t.res = res; t.direction = dir;
    t.x = x; t.w = w; t.h = h; t.d = 1; t.stride = stride;
    t.offset = offset; t.data = (uint64_t)(uintptr_t)data; t.data_len = len;
    return ShzGpuTransfer2(&t);
}

static uint32_t encode_triangle(uint32_t rt, uint32_t vb)
{
    shz_virgl_cs_t cs;
    shz_virgl_init(&cs, cmd, sizeof cmd / 4);
    shz_virgl_encode_triangle(&cs, rt, vb, W, H, clear, verts);
    return cs.overflow ? 0 : cs.len;
}

static int triangle_ok(uint32_t ctx, uint32_t rt)
{
    shz_virgl_tri_check_t t;
    memset(pix, 0xab, sizeof pix);
    if (move_box(ctx, rt, SHZ_GPU_FROM_HOST, 0, W, H, W * 4, RT_OFFSET, pix, sizeof pix) < 0) return 0;
    shz_virgl_check_triangle(pix, W, H, clear, verts, &t);
    return t.covered > 500 && t.inside_ok == t.covered && t.outside > 500 && t.outside_ok == t.outside && t.edge < 64;
}

static uint32_t number(const char *s)
{
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (uint32_t)(*s++ - '0');
    return v;
}

/* Another process naming the parent's context and resource ids: it must get nowhere. */
static int child(uint32_t res, uint32_t parent_ctx)
{
    uint32_t mine = 0, dw[2] = { 0, 0 };
    uint64_t fence = 0;
    CHECK(ShzGpuCreateContext("t_gpu_v2 child", &mine) >= 0, "child: own context");
    CHECK(move_box(mine, res, SHZ_GPU_FROM_HOST, 0, W, H, W * 4, RT_OFFSET, pix, sizeof pix) == NT_INVALID_HANDLE,
          "child: reading the parent's render target is refused");
    CHECK(ShzGpuDestroyResource(res) == NT_INVALID_HANDLE, "child: destroying the parent's resource is refused");
    CHECK(ShzGpuSubmit2(parent_ctx, dw, 2, 0, &fence) == NT_INVALID_HANDLE,
          "child: submitting on the parent's context is refused");
    ShzGpuDestroyContext(mine);
    return bad ? 1 : 0;
}

static int run_child(uint32_t res, uint32_t ctx)
{
    char path[MAX_PATH], line[64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    DWORD n = GetModuleFileNameA(0, path, sizeof path);
    if (!n || n >= sizeof path) return 0;
    snprintf(line, sizeof line, "t_gpu_v2.exe child %u %u", res, ctx);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(path, line, 0, 0, FALSE, 0, 0, 0, &si, &pi)) return 0;
    if (WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static void hang_part(uint32_t ctx, uint32_t rt, uint32_t vb, uint32_t dwords)
{
    uint32_t fresh = 0, dw[2] = { 0, 0 };
    uint64_t fence = 0;
    shz_gpu_res2_t rt2, vb2;
    int32_t st = ShzGpuSubmit2(ctx, dw, 2, SHZ_GPU_SUBMIT_TEST_HANG, &fence);
    if (st == NT_INVALID_PARAMETER) {
        printf("GPU-V2: hang test not enabled (shz.gpu.hangtest)\n");
        return;
    }
    CHECK(st >= 0 && fence, "a submission the GPU never answers is accepted");
    CHECK(ShzGpuWaitFence(fence, 30000) == NT_DEVICE_REMOVED, "its fence reports STATUS_DEVICE_REMOVED after the reset");
    CHECK(ShzGpuSubmit2(ctx, cmd, dwords, 0, &fence) == NT_DEVICE_REMOVED, "the old context is gone");
    CHECK(move_box(ctx, rt, SHZ_GPU_FROM_HOST, 0, W, H, W * 4, RT_OFFSET, pix, sizeof pix) == NT_DEVICE_REMOVED,
          "the old resource is gone");
    CHECK(ShzGpuDestroyResource(rt) >= 0 && ShzGpuDestroyResource(vb) >= 0 && ShzGpuDestroyContext(ctx) >= 0,
          "dead objects can still be destroyed");
    CHECK(ShzGpuCreateContext("t_gpu_v2 again", &fresh) >= 0, "a new context after the reset");
    CHECK(make_target(fresh, &rt2) >= 0 && make_buffer(fresh, 4096, &vb2) >= 0, "new resources after the reset");
    dwords = encode_triangle(rt2.res, vb2.res);
    CHECK(ShzGpuSubmit2(fresh, cmd, dwords, 0, &fence) >= 0 && ShzGpuWaitFence(fence, 10000) == 0,
          "rendering works after the reset");
    CHECK(triangle_ok(fresh, rt2.res), "the triangle is right after the reset");
    ShzGpuDestroyResource(rt2.res);
    ShzGpuDestroyResource(vb2.res);
    ShzGpuDestroyContext(fresh);
    if (!bad) printf("GPU-V2: recovered after a hang\n");
}

int main(int argc, char **argv)
{
    shz_gpu_info_t info;
    shz_gpu_res2_t rt, vb, buf, bad_res;
    shz_gpu_res2_t short_res;
    uint32_t a = 0, b = 0, dwords, i;
    uint64_t fence = 0, prev = 0, done = 0;
    int ordered = 1, accepted = 1;
    int32_t st;

    if (argc == 4 && argv[1][0] == 'c') return child(number(argv[2]), number(argv[3]));
    st = ShzGpuQuery(&info);
    if (st == NT_NO_SUCH_DEVICE) { printf("SKIP: no display device (%08x)\n", (unsigned)st); return 0; }
    CHECK(st >= 0, "ShzGpuQuery");
    if (st < 0) return 1;

    memset(&short_res, 0, sizeof short_res);
    short_res.size = 4;
    CHECK(NtShzGpuResourceCreate2(&short_res) == NT_LENGTH_MISMATCH, "a structure of the wrong size is refused");

    if (!(info.features & SHZ_GPU_FEAT_V2)) {
        CHECK(!(info.features & SHZ_GPU_FEAT_VIRGL), "without V2 there is no VIRGL either");
        CHECK(make_buffer(1, 4096, &buf) == NT_NOT_SUPPORTED, "ShzGpuCreateResource2 -> STATUS_NOT_SUPPORTED");
        CHECK(move_box(1, 16, SHZ_GPU_TO_HOST, 0, 1, 1, 0, 0, in_bytes, 1) == NT_NOT_SUPPORTED,
              "ShzGpuTransfer2 -> STATUS_NOT_SUPPORTED");
        CHECK(ShzGpuSubmit2(1, cmd, 2, 0, &fence) == NT_NOT_SUPPORTED, "ShzGpuSubmit2 -> STATUS_NOT_SUPPORTED");
        CHECK(ShzGpuWaitFence(1, 0) == NT_NOT_SUPPORTED, "ShzGpuWaitFence -> STATUS_NOT_SUPPORTED");
        printf("GPU-V2: unavailable (backend %u): every v2 call refused\n", info.backend);
        printf("%s: GPU v2 test (negative path only)\n", bad ? "FAIL" : "PASS");
        return bad ? 1 : 0;
    }

    CHECK(ShzGpuCreateContext("t_gpu_v2 a", &a) >= 0 && ShzGpuCreateContext("t_gpu_v2 b", &b) >= 0 && a != b,
          "two contexts");
    CHECK(make_target(a, &rt) >= 0 && rt.res >= 16, "render target through context a");
    CHECK(make_buffer(a, 4096, &vb) >= 0 && vb.res > rt.res, "vertex buffer through context a");
    dwords = encode_triangle(rt.res, vb.res);
    CHECK(dwords, "stream encoded");
    for (i = 0; i < IN_FLIGHT; ++i) {
        if (ShzGpuSubmit2(b, cmd, dwords, 0, &fence) < 0) accepted = 0;
        if (fence <= prev) ordered = 0;
        prev = fence;
    }
    CHECK(accepted, "24 submissions accepted without waiting");
    CHECK(ordered, "fences grow with every submission");
    CHECK(ShzGpuWaitFence(prev, 20000) == 0, "the last fence is reached");
    CHECK(ShzGpuSignaledFence(&done) >= 0 && done >= prev, "the signaled fence covers it");
    CHECK(ShzGpuWaitFence(prev + 1000000, 0) == NT_INVALID_PARAMETER, "a fence never issued is refused");
    CHECK(triangle_ok(a, rt.res), "context a reads the triangle context b drew (read back at a backing offset)");

    CHECK(make_buffer(b, 8192, &buf) >= 0, "8 KiB buffer through context b");
    for (i = 0; i < sizeof in_bytes; ++i) in_bytes[i] = (uint8_t)(i * 7 + 3);
    CHECK(move_box(a, buf.res, SHZ_GPU_TO_HOST, 1000, sizeof in_bytes, 1, 0, 256, in_bytes, sizeof in_bytes) >= 0,
          "upload from backing offset 256");
    memset(out_bytes, 0, sizeof out_bytes);
    CHECK(move_box(b, buf.res, SHZ_GPU_FROM_HOST, 1000, sizeof out_bytes, 1, 0, 2048, out_bytes, sizeof out_bytes) >= 0,
          "download to backing offset 2048");
    CHECK(!memcmp(in_bytes, out_bytes, sizeof in_bytes), "the bytes survive the round trip");
    CHECK(move_box(a, buf.res, SHZ_GPU_TO_HOST, 0, 16, 1, 0, 8192 - 8, in_bytes, 16) == NT_INVALID_PARAMETER,
          "a transfer past the backing is refused");
    CHECK(move_box(a, buf.res, SHZ_GPU_TO_HOST, 0, 16, 1, 0, ~0ull - 7, in_bytes, 16) == NT_INVALID_PARAMETER,
          "an offset that would wrap is refused");
    CHECK(move_box(a, buf.res, SHZ_GPU_TO_HOST, 0, 16, 1, 0, 0, (void *)(uintptr_t)0x10, 16) < 0,
          "a bad data pointer is refused");
    {   /* 1200 pages of backing: the list of its pages does not start on a page boundary */
        shz_gpu_res2_t big;
        const uint32_t size = 1200 * 4096, at = size - sizeof in_bytes;
        CHECK(make_buffer(a, size, &big) >= 0, "a 4.7 MiB buffer");
        memset(out_bytes, 0, sizeof out_bytes);
        CHECK(move_box(a, big.res, SHZ_GPU_TO_HOST, at, sizeof in_bytes, 1, 0, at, in_bytes, sizeof in_bytes) >= 0 &&
              move_box(a, big.res, SHZ_GPU_FROM_HOST, at, sizeof out_bytes, 1, 0, 0, out_bytes, sizeof out_bytes) >= 0 &&
              !memcmp(in_bytes, out_bytes, sizeof in_bytes), "its last kilobyte survives the round trip");
        CHECK(ShzGpuDestroyResource(big.res) >= 0, "the large buffer is destroyed");
    }
    CHECK(make_buffer(a, 4096, &bad_res) >= 0, "a resource to destroy");
    CHECK(ShzGpuDestroyResource(bad_res.res) >= 0 && ShzGpuDestroyResource(bad_res.res) == NT_INVALID_HANDLE,
          "a destroyed resource id is invalid");
    memset(&bad_res, 0, sizeof bad_res);
    bad_res.ctx = a; bad_res.width = bad_res.height = bad_res.depth = bad_res.array_size = 1;
    bad_res.backing_bytes = (uint64_t)SHZ_GPU_MAX_BACKING2 + 1;
    CHECK(ShzGpuCreateResource2(&bad_res) == NT_INVALID_PARAMETER, "too much backing is refused");
    CHECK(run_child(rt.res, a), "another process cannot use this process' objects");
    CHECK(ShzGpuDestroyContext(b) >= 0, "context b destroyed");
    CHECK(triangle_ok(a, rt.res), "shared resources outlive a context");
    CHECK(ShzGpuDestroyResource(buf.res) >= 0, "buffer destroyed");
    hang_part(a, rt.res, vb.res, dwords);
    /* without the hang test these are still alive; with it they are already gone */
    ShzGpuDestroyResource(rt.res);
    ShzGpuDestroyResource(vb.res);
    ShzGpuDestroyContext(a);
    if (!bad) printf("GPU-V2: verified\n");
    printf("%s: GPU v2 test\n", bad ? "FAIL" : "PASS");
    return bad ? 1 : 0;
}
