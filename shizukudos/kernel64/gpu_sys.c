/* SPDX-License-Identifier: GPL-2.0-only
 * GPU system calls 0xd0-0xdf (sys_ext_gpu, routed by sysext.c; ABI in win64/include/shzgpu.h, user library shzgpu.dll).
 *
 * This file owns validation, copying between user and kernel memory and object ownership; the device work is done by
 * gfx_virtio.c (gpu.h). 3D contexts and resources belong to the process that created them: only it can use or destroy
 * them, and the ones of processes that no longer exist are released at the next GPU system call (no process-exit hook is
 * needed). Resource ids 1 and 2 are the kernel's own (desktop scanout, cursor); user resources start at 16 and are never
 * reused. Every buffer handed to the device is kernel memory (gfx_pages_alloc): user pages are never given to the device.
 *
 * Isolation: the host looks a resource handle in a command stream up in the submitting context's own table, and the
 * kernel attaches a resource only to contexts of the process that created it, so a stream cannot name another process'
 * (or the desktop's) memory.
 *
 * A device reset (gfx_virtio.c, hung GPU) starts a new generation. Objects of an older one no longer exist on the
 * device: calls naming them return STATUS_DEVICE_REMOVED until they are destroyed (which only frees kernel memory).
 *
 * ResourceCreate (v1) resources belong to their context and go with it. ResourceCreate2 ones are "shared": attached to
 * every context of the process, and live until destroyed or the process ends.
 */
#include "gpu.h"

typedef struct { int used; uint32_t id, gen; int pid; } gctx_t;
typedef struct { int used, shared; uint32_t id, ctx, gen; int pid; void *backing; uint64_t bytes; } gres_t;

#define GPU_PMM_RESERVE_PAGES ((32u << 20) / PAGE_SIZE)  /* GPU backing never takes the last 32 MiB of RAM */

static gctx_t g_ctx[SHZ_GPU_MAX_CONTEXTS];
static gres_t g_res[SHZ_GPU_MAX_RESOURCES];
int k64_cmdline_has(const char *word);              /* autorun.c */
static uint32_t g_next_res = 16;
static kmutex_t gpu_lock;                           /* the two tables; held across device calls (they never re-enter) */

static int pid_alive(int pid)
{
    process_t *p = process_by_pid(pid);
    return p && !p->terminated;
}

/* gpu_lock held */
static void res_release(gres_t *r)
{
    if (r->gen == vg_generation()) {
        if (r->shared) vg_res3d_unref(r->id);
        else vg_res3d_destroy(r->ctx, r->id);
    }
    gfx_pages_free(r->backing, r->bytes);
    memset(r, 0, sizeof *r);
}

/* gpu_lock held */
static void ctx_release(gctx_t *c)
{
    if (c->gen == vg_generation()) vg_ctx_destroy(c->id);
    memset(c, 0, sizeof *c);
}

/* gpu_lock held: drop everything owned by processes that are gone */
static void reap(void)
{
    unsigned i;
    for (i = 0; i < SHZ_GPU_MAX_RESOURCES; ++i)
        if (g_res[i].used && !pid_alive(g_res[i].pid)) res_release(&g_res[i]);
    for (i = 0; i < SHZ_GPU_MAX_CONTEXTS; ++i)
        if (g_ctx[i].used && !pid_alive(g_ctx[i].pid)) ctx_release(&g_ctx[i]);
}

/* gpu_lock held: the caller's context `id`, or 0 with *st saying why not. */
static gctx_t *ctx_of(process_t *cur, uint64_t id, int32_t *st)
{
    gctx_t *c;
    if (!id || id > SHZ_GPU_MAX_CONTEXTS || !g_ctx[id - 1].used || g_ctx[id - 1].pid != cur->pid) {
        *st = STATUS_INVALID_HANDLE;
        return 0;
    }
    c = &g_ctx[id - 1];
    if (c->gen != vg_generation()) {
        *st = STATUS_DEVICE_REMOVED;
        return 0;
    }
    return c;
}

static gres_t *res_of(process_t *cur, uint64_t id)
{
    unsigned i;
    for (i = 0; i < SHZ_GPU_MAX_RESOURCES; ++i)
        if (g_res[i].used && g_res[i].id == id && g_res[i].pid == cur->pid) return &g_res[i];
    return 0;
}

/* gpu_lock held: a free resource slot and room for `bytes` more of guest backing for this process. */
static int32_t res_reserve(process_t *cur, uint64_t bytes, gres_t **out)
{
    uint64_t mine = 0;
    gres_t *slot = 0;
    unsigned i;
    for (i = 0; i < SHZ_GPU_MAX_RESOURCES; ++i) {
        if (!g_res[i].used) { if (!slot) slot = &g_res[i]; }
        else if (g_res[i].pid == cur->pid) mine += g_res[i].bytes;
    }
    if (!slot) return STATUS_INSUFFICIENT_RESOURCES;
    if (mine + bytes > SHZ_GPU_MAX_PROCESS_BYTES) return STATUS_NO_MEMORY;
    if (bytes && pmm_free_count() < bytes / PAGE_SIZE + GPU_PMM_RESERVE_PAGES) return STATUS_NO_MEMORY;
    *out = slot;
    return STATUS_SUCCESS;
}

/* gpu_lock held: create on the device and record. `slot` came from res_reserve(). */
static int32_t res_make(process_t *cur, gres_t *slot, uint32_t ctx, const vg_res_args_t *va, uint64_t bytes, int shared)
{
    int32_t st;
    void *backing = 0;
    if (bytes && !(backing = gfx_pages_alloc(bytes))) return STATUS_NO_MEMORY;
    slot->gen = vg_generation();
    slot->id = g_next_res++;
    st = vg_res3d_create(ctx, slot->id, va, backing, bytes);
    if (st) {
        vg_res3d_unref(slot->id);                   /* in case the device made it and only a later step failed */
        gfx_pages_free(backing, bytes);
        memset(slot, 0, sizeof *slot);
        return st;
    }
    slot->used = 1;
    slot->shared = shared;
    slot->ctx = ctx;
    slot->pid = cur->pid;
    slot->backing = backing;
    slot->bytes = bytes;
    return STATUS_SUCCESS;
}

static int32_t sys_query(process_t *cur, uint64_t uinfo)
{
    shz_gpu_info_t info;
    uint32_t size = 0;
    if (copy_from_user(cur, &size, uinfo, sizeof size)) return STATUS_ACCESS_VIOLATION;
    if (size != sizeof info) return STATUS_INFO_LENGTH_MISMATCH;
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    info.backend = g_fb.backend->id;
    info.width = g_fb.width;
    info.height = g_fb.height;
    info.pitch = g_fb.pitch;
    info.stats.presents = g_fb.stat_presents;
    info.stats.present_pixels = g_fb.stat_present_pixels;
    if (info.backend == SHZ_GPU_BACKEND_VIRTIO) vg_fill_info(&info);
    return copy_to_user(cur, uinfo, &info, sizeof info) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int32_t sys_edid(process_t *cur, uint64_t ubuf, uint64_t len, uint64_t uout)
{
    static uint8_t e[1024];
    uint32_t n = 0;
    int32_t st;
    if (!vg_active()) return STATUS_NOT_SUPPORTED;
    mutex_lock(&gpu_lock);
    st = vg_get_edid(e, sizeof e, &n);
    if (!st && ubuf && copy_to_user(cur, ubuf, e, len < n ? len : n)) st = STATUS_ACCESS_VIOLATION;
    mutex_unlock(&gpu_lock);
    if (!st && uout && copy_to_user(cur, uout, &n, sizeof n)) st = STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_cursor(process_t *cur, uint64_t uc)
{
    const uint64_t bytes = SHZ_GPU_CURSOR_W * SHZ_GPU_CURSOR_H * 4u;
    shz_gpu_cursor_t c;
    uint32_t *img = 0;
    int32_t st;
    if (copy_from_user(cur, &c, uc, sizeof c)) return STATUS_ACCESS_VIOLATION;
    if (c.op < SHZ_GPU_CURSOR_SHAPE || c.op > SHZ_GPU_CURSOR_HIDE) return STATUS_INVALID_PARAMETER;
    if (!vg_active()) return STATUS_NOT_SUPPORTED;                          /* the BGA has no cursor plane */
    if (c.op == SHZ_GPU_CURSOR_SHAPE) {
        img = gfx_pages_alloc(bytes);
        if (!img) return STATUS_NO_MEMORY;
        if (copy_from_user(cur, img, c.pixels, bytes)) {
            gfx_pages_free(img, bytes);
            return STATUS_ACCESS_VIOLATION;
        }
    }
    st = vg_cursor(c.op, img, c.hot_x, c.hot_y, c.x, c.y);
    if (img) gfx_pages_free(img, bytes);
    return st;
}

static int32_t sys_capset(process_t *cur, uint64_t uc)
{
    shz_gpu_capset_t c;
    uint8_t *buf;
    uint32_t n = 0;
    int32_t st;
    if (copy_from_user(cur, &c, uc, sizeof c)) return STATUS_ACCESS_VIOLATION;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (c.buf_len > (64u << 10)) c.buf_len = 64u << 10;
    buf = gfx_pages_alloc(c.buf_len ? c.buf_len : 1);
    if (!buf) return STATUS_NO_MEMORY;
    st = vg_capset(c.id, c.version, buf, c.buf_len, &n);
    if (!st && c.buf_len && copy_to_user(cur, c.buf, buf, c.buf_len < n ? c.buf_len : n)) st = STATUS_ACCESS_VIOLATION;
    gfx_pages_free(buf, c.buf_len ? c.buf_len : 1);
    c.out_len = n;
    if (!st && copy_to_user(cur, uc, &c, sizeof c)) st = STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_ctx_create(process_t *cur, uint64_t uname, uint64_t uout)
{
    char name[64];
    uint64_t len = 0;
    unsigned i, k;
    uint32_t id = 0;
    int32_t st;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (uname) {
        if (user_string_len(cur, uname, sizeof name - 1, &len) || copy_from_user(cur, name, uname, len)) return STATUS_ACCESS_VIOLATION;
    }
    name[len] = 0;
    mutex_lock(&gpu_lock);
    reap();
    for (i = 0; i < SHZ_GPU_MAX_CONTEXTS && g_ctx[i].used; ++i)
        ;
    if (i == SHZ_GPU_MAX_CONTEXTS)                  /* full: take a slot whose context a device reset destroyed */
        for (i = 0; i < SHZ_GPU_MAX_CONTEXTS && g_ctx[i].gen == vg_generation(); ++i)
            ;
    if (i == SHZ_GPU_MAX_CONTEXTS) st = STATUS_INSUFFICIENT_RESOURCES;
    else {
        id = i + 1;
        st = vg_ctx_create(id, name, (uint32_t)len);
        if (!st) {
            g_ctx[i].used = 1;
            g_ctx[i].id = id;
            g_ctx[i].gen = vg_generation();
            g_ctx[i].pid = cur->pid;
            for (k = 0; k < SHZ_GPU_MAX_RESOURCES; ++k)
                if (g_res[k].used && g_res[k].shared && g_res[k].pid == cur->pid && g_res[k].gen == g_ctx[i].gen)
                    vg_ctx_attach(id, g_res[k].id);
        }
    }
    mutex_unlock(&gpu_lock);
    if (!st && copy_to_user(cur, uout, &id, sizeof id)) st = STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_ctx_destroy(process_t *cur, uint64_t id)
{
    gctx_t *c;
    unsigned i;
    int32_t st = STATUS_INVALID_HANDLE;
    mutex_lock(&gpu_lock);
    if (id && id <= SHZ_GPU_MAX_CONTEXTS && g_ctx[id - 1].used && g_ctx[id - 1].pid == cur->pid) {
        c = &g_ctx[id - 1];
        for (i = 0; i < SHZ_GPU_MAX_RESOURCES; ++i)
            if (g_res[i].used && !g_res[i].shared && g_res[i].pid == cur->pid && g_res[i].ctx == c->id &&
                g_res[i].gen == c->gen)
                res_release(&g_res[i]);
        ctx_release(c);
        st = STATUS_SUCCESS;
    }
    mutex_unlock(&gpu_lock);
    return st;
}

static int32_t sys_res_create(process_t *cur, uint64_t ur)
{
    shz_gpu_res_t a;
    gres_t *slot = 0;
    uint64_t bytes;
    int32_t st;
    if (copy_from_user(cur, &a, ur, sizeof a)) return STATUS_ACCESS_VIOLATION;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (a.target == 0 /* PIPE_BUFFER */) {
        if (!a.width || a.height != 1 || a.depth != 1 || a.array_size != 1) return STATUS_INVALID_PARAMETER;
        bytes = a.width;
    } else if (a.target == 2 /* PIPE_TEXTURE_2D */) {
        if (!a.width || !a.height || a.width > 4096 || a.height > 4096 || a.depth != 1 || a.array_size != 1)
            return STATUS_INVALID_PARAMETER;
        bytes = (uint64_t)a.width * a.height * 4u;                         /* 32-bit formats only */
    } else {
        return STATUS_NOT_SUPPORTED;
    }
    if (bytes > SHZ_GPU_MAX_BACKING) return STATUS_INVALID_PARAMETER;
    bytes = (bytes + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);
    mutex_lock(&gpu_lock);
    reap();
    if (ctx_of(cur, a.ctx, &st) && !(st = res_reserve(cur, bytes, &slot))) {
        const vg_res_args_t va = { a.target, a.format, a.bind, a.width, a.height, a.depth, a.array_size, 0, 0, 0 };
        st = res_make(cur, slot, a.ctx, &va, bytes, 0);
        if (!st) {
            a.res = slot->id;
            a.backing_bytes = bytes;
        }
    }
    mutex_unlock(&gpu_lock);
    if (!st && copy_to_user(cur, ur, &a, sizeof a)) st = STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_res_create2(process_t *cur, uint64_t ur)
{
    shz_gpu_res2_t a;
    gres_t *slot = 0;
    uint64_t bytes;
    unsigned i;
    int32_t st;
    if (copy_from_user(cur, &a, ur, sizeof a)) return STATUS_ACCESS_VIOLATION;
    if (a.size != sizeof a) return STATUS_INFO_LENGTH_MISMATCH;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    /* formats, targets and their limits are the host's to judge; these bounds keep the numbers sane for it */
    if (!a.width || !a.height || !a.depth || !a.array_size || a.last_level > 15 || a.nr_samples > 16 ||
        a.backing_bytes > SHZ_GPU_MAX_BACKING2)
        return STATUS_INVALID_PARAMETER;
    bytes = (a.backing_bytes + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);
    mutex_lock(&gpu_lock);
    reap();
    if (ctx_of(cur, a.ctx, &st) && !(st = res_reserve(cur, bytes, &slot))) {
        const vg_res_args_t va = { a.target, a.format, a.bind, a.width, a.height, a.depth, a.array_size, a.last_level,
                                   a.nr_samples, a.flags };
        st = res_make(cur, slot, a.ctx, &va, bytes, 1);
        if (!st) {
            for (i = 0; i < SHZ_GPU_MAX_CONTEXTS; ++i)
                if (g_ctx[i].used && g_ctx[i].pid == cur->pid && g_ctx[i].id != a.ctx && g_ctx[i].gen == slot->gen)
                    vg_ctx_attach(g_ctx[i].id, slot->id);
            a.res = slot->id;
            a.backing_bytes = bytes;
        }
    }
    mutex_unlock(&gpu_lock);
    if (!st && copy_to_user(cur, ur, &a, sizeof a)) st = STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_res_destroy(process_t *cur, uint64_t id)
{
    gres_t *r;
    int32_t st = STATUS_INVALID_HANDLE;
    mutex_lock(&gpu_lock);
    r = res_of(cur, id);
    if (r) {
        res_release(r);
        st = STATUS_SUCCESS;
    }
    mutex_unlock(&gpu_lock);
    return st;
}

/* The command stream in kernel memory, or NULL with *st set. */
static void *copy_stream(process_t *cur, uint64_t ustream, uint64_t bytes, int32_t *st)
{
    void *buf;
    if (!bytes || bytes % 4 || bytes > SHZ_GPU_MAX_SUBMIT) { *st = STATUS_INVALID_PARAMETER; return 0; }
    buf = gfx_pages_alloc(bytes);
    if (!buf) { *st = STATUS_NO_MEMORY; return 0; }
    if (copy_from_user(cur, buf, ustream, bytes)) {
        gfx_pages_free(buf, bytes);
        *st = STATUS_ACCESS_VIOLATION;
        return 0;
    }
    return buf;
}

static int32_t sys_submit(process_t *cur, uint64_t ctx, uint64_t ustream, uint64_t bytes)
{
    void *buf;
    int32_t st;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    buf = copy_stream(cur, ustream, bytes, &st);
    if (!buf) return st;
    mutex_lock(&gpu_lock);
    if (ctx_of(cur, ctx, &st)) st = vg_submit3d((uint32_t)ctx, buf, (uint32_t)bytes);
    mutex_unlock(&gpu_lock);
    gfx_pages_free(buf, bytes);
    return st;
}

static int32_t sys_submit2(process_t *cur, uint64_t us)
{
    shz_gpu_submit2_t a;
    void *buf;
    int hang;
    int32_t st;
    if (copy_from_user(cur, &a, us, sizeof a)) return STATUS_ACCESS_VIOLATION;
    if (a.size != sizeof a) return STATUS_INFO_LENGTH_MISMATCH;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    hang = (a.flags & SHZ_GPU_SUBMIT_TEST_HANG) != 0;
    if ((a.flags & ~SHZ_GPU_SUBMIT_TEST_HANG) || (hang && !k64_cmdline_has("shz.gpu.hangtest")))
        return STATUS_INVALID_PARAMETER;
    buf = copy_stream(cur, a.stream, a.bytes, &st);
    if (!buf) return st;
    mutex_lock(&gpu_lock);
    if (ctx_of(cur, a.ctx, &st)) st = vg_submit3d_async(a.ctx, buf, (uint32_t)a.bytes, hang, &a.fence);
    mutex_unlock(&gpu_lock);
    if (st) {
        gfx_pages_free(buf, a.bytes);               /* on success the driver owns it */
        return st;
    }
    return copy_to_user(cur, us, &a, sizeof a) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* No gpu_lock: waiting must not keep other programs off the GPU. Fences are global numbers and carry no data. */
static int32_t sys_fence(process_t *cur, uint64_t uf)
{
    shz_gpu_fence_t a;
    int32_t st = STATUS_SUCCESS;
    if (copy_from_user(cur, &a, uf, sizeof a)) return STATUS_ACCESS_VIOLATION;
    if (a.size != sizeof a) return STATUS_INFO_LENGTH_MISMATCH;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (a.wait) st = vg_fence_wait(a.fence, a.timeout_ms);
    a.signaled = vg_fence_signaled();
    if (copy_to_user(cur, uf, &a, sizeof a)) return STATUS_ACCESS_VIOLATION;
    return st;
}

static int32_t sys_transfer(process_t *cur, uint64_t ux)
{
    shz_gpu_xfer_t x;
    gres_t *r;
    vg_box_t box;
    int32_t st;
    if (copy_from_user(cur, &x, ux, sizeof x)) return STATUS_ACCESS_VIOLATION;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (x.direction != SHZ_GPU_TO_HOST && x.direction != SHZ_GPU_FROM_HOST) return STATUS_INVALID_PARAMETER;
    mutex_lock(&gpu_lock);
    r = res_of(cur, x.res);
    if (!ctx_of(cur, x.ctx, &st)) { }
    else if (!r || (!r->shared && r->ctx != x.ctx)) st = STATUS_INVALID_HANDLE;
    else if (r->gen != vg_generation()) st = STATUS_DEVICE_REMOVED;
    else if (x.data_len > r->bytes || !r->backing) st = STATUS_INVALID_PARAMETER;
    else if (x.direction == SHZ_GPU_TO_HOST && x.data_len && copy_from_user(cur, r->backing, x.data, x.data_len))
        st = STATUS_ACCESS_VIOLATION;
    else {
        box.x = x.x; box.y = x.y; box.z = x.z; box.w = x.w; box.h = x.h; box.d = x.d;
        st = vg_transfer3d(x.ctx, x.res, x.direction == SHZ_GPU_TO_HOST, &box, x.level, x.stride, x.layer_stride, 0);
        if (!st && x.direction == SHZ_GPU_FROM_HOST && x.data_len && copy_to_user(cur, x.data, r->backing, x.data_len))
            st = STATUS_ACCESS_VIOLATION;
    }
    mutex_unlock(&gpu_lock);
    return st;
}

static int32_t sys_transfer2(process_t *cur, uint64_t ux)
{
    shz_gpu_xfer2_t x;
    gres_t *r;
    vg_box_t box;
    uint8_t *at;
    int32_t st;
    if (copy_from_user(cur, &x, ux, sizeof x)) return STATUS_ACCESS_VIOLATION;
    if (x.size != sizeof x) return STATUS_INFO_LENGTH_MISMATCH;
    if (!vg_has_virgl()) return STATUS_NOT_SUPPORTED;
    if (x.direction != SHZ_GPU_TO_HOST && x.direction != SHZ_GPU_FROM_HOST) return STATUS_INVALID_PARAMETER;
    mutex_lock(&gpu_lock);
    r = res_of(cur, x.res);
    if (!ctx_of(cur, x.ctx, &st)) { }
    else if (!r || (!r->shared && r->ctx != x.ctx)) st = STATUS_INVALID_HANDLE;
    else if (r->gen != vg_generation()) st = STATUS_DEVICE_REMOVED;
    else if (!r->backing || x.offset > r->bytes || x.data_len > r->bytes - x.offset) st = STATUS_INVALID_PARAMETER;
    else {
        at = (uint8_t *)r->backing + x.offset;
        box.x = x.x; box.y = x.y; box.z = x.z; box.w = x.w; box.h = x.h; box.d = x.d;
        if (x.direction == SHZ_GPU_TO_HOST && x.data_len && copy_from_user(cur, at, x.data, x.data_len))
            st = STATUS_ACCESS_VIOLATION;
        else {
            st = vg_transfer3d(x.ctx, x.res, x.direction == SHZ_GPU_TO_HOST, &box, x.level, x.stride, x.layer_stride,
                               x.offset);
            if (!st && x.direction == SHZ_GPU_FROM_HOST && x.data_len && copy_to_user(cur, x.data, at, x.data_len))
                st = STATUS_ACCESS_VIOLATION;
        }
    }
    mutex_unlock(&gpu_lock);
    return st;
}

int32_t sys_ext_gpu(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    int32_t st;
    (void)r;
    (void)a4;
    if ((num < SYS_NtShzGpuQuery || num > SYS_NtShzGpuTransfer) &&
        (num < SYS_NtShzGpuResourceCreate2 || num > SYS_NtShzGpuFence))
        return STATUS_INVALID_SYSTEM_SERVICE;
    st = gfx_fb_init();                                 /* lazily brings the display up (STATUS_NO_SUCH_DEVICE without one) */
    if (st) return st;
    switch (num) {
    case SYS_NtShzGpuQuery: return sys_query(cur, a1);
    case SYS_NtShzGpuEdid: return sys_edid(cur, a1, a2, a3);
    case SYS_NtShzGpuCursor: return sys_cursor(cur, a1);
    case SYS_NtShzGpuCapset: return sys_capset(cur, a1);
    case SYS_NtShzGpuCtxCreate: return sys_ctx_create(cur, a1, a2);
    case SYS_NtShzGpuCtxDestroy: return sys_ctx_destroy(cur, a1);
    case SYS_NtShzGpuResourceCreate: return sys_res_create(cur, a1);
    case SYS_NtShzGpuResourceDestroy: return sys_res_destroy(cur, a1);
    case SYS_NtShzGpuSubmit: return sys_submit(cur, a1, a2, a3);
    case SYS_NtShzGpuTransfer: return sys_transfer(cur, a1);
    case SYS_NtShzGpuResourceCreate2: return sys_res_create2(cur, a1);
    case SYS_NtShzGpuTransfer2: return sys_transfer2(cur, a1);
    case SYS_NtShzGpuSubmit2: return sys_submit2(cur, a1);
    case SYS_NtShzGpuFence: return sys_fence(cur, a1);
    default: return STATUS_INVALID_SYSTEM_SERVICE;
    }
}
