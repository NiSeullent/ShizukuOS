/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 runtime display modes: which desktop sizes and rotations this display offers, switching between them, and
 * going back. The buffers and the hardware are gfx_fb.c's and its backends'; the windows are gfx_wm.c's.
 *
 * The persistent mode (SHZ_MODE_PERSIST) is the one a restore returns to; it starts as the boot mode and is kept in
 * memory only. A temporary mode (SHZ_MODE_TEMPORARY, a full-screen game) is undone when the process that set it ends.
 * Who may switch: what may read the shared desktop and may access whatever is in front; never a sandboxed process,
 * which may only list the modes (the screen is the whole machine's).
 */
#include "gfx.h"
#include "gfx_auth.h"

/* Desktop sizes offered, landscape; a portrait rotation offers them swapped. */
static const struct { uint16_t w, h; } k_modes[] = {
    { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 800 }, { 1280, 1024 },
    { 1366, 768 }, { 1440, 900 }, { 1600, 900 }, { 1680, 1050 }, { 1920, 1080 }, { 1920, 1200 }, { 2560, 1440 },
    { 2560, 1600 },
};

typedef struct { uint32_t w, h, rotate; } mode_t_;

static mode_t_ g_registry;                  /* gfx_lock; w == 0: not recorded yet, the current mode is it */
static uint32_t g_owner_pid;                /* gfx_lock: the process whose temporary mode is on screen, or 0 */

/* gfx_lock held */
static mode_t_ current(void)
{
    const mode_t_ m = { g_fb.width, g_fb.height, g_fb.rotate };
    return m;
}

/* gfx_lock held: switch, and let the window system adapt. */
static int32_t apply(const mode_t_ *m)
{
    const uint32_t old_w = g_fb.width, old_h = g_fb.height, old_r = g_fb.rotate;
    const int32_t st = gfx_fb_set_mode(m->w, m->h, m->rotate);
    if (!st && (old_w != g_fb.width || old_h != g_fb.height || old_r != g_fb.rotate)) wm_screen_resized(old_w, old_h);
    return st;
}

void gfx_mode_tick(void)
{
    process_t *p;
    if (!g_owner_pid) return;
    p = process_by_pid((int)g_owner_pid);
    if (p && !(p->terminated && p->threads_alive <= 0)) return;
    g_owner_pid = 0;
    if (g_registry.w) apply(&g_registry);
}

/* The index-th offered size under rotation r; a fixed panel's own size is offered even if it is not in the table. */
static int enum_mode(uint32_t r, uint32_t index, shz_display_mode_t *out)
{
    const uint32_t turned = r & 1u;
    uint32_t i, n = 0;
    int native_listed = 0;
    const uint32_t nw = turned ? g_fb.phys_h : g_fb.phys_w, nh = turned ? g_fb.phys_w : g_fb.phys_h;
    for (i = 0; i < sizeof k_modes / sizeof k_modes[0]; ++i) {
        const uint32_t w = turned ? k_modes[i].h : k_modes[i].w, h = turned ? k_modes[i].w : k_modes[i].h;
        if (w == nw && h == nh) native_listed = 1;
        if (!gfx_fb_mode_ok(w, h, r)) continue;
        if (n++ == index) {
            out->width = w;
            out->height = h;
            out->rotate = r;
            return 1;
        }
    }
    if (!g_fb.backend->set_mode && !native_listed && n == index && gfx_fb_mode_ok(nw, nh, r)) {
        out->width = nw;
        out->height = nh;
        out->rotate = r;
        return 1;
    }
    return 0;
}

/* Only listed sizes (and the one to return to) can be set, as on Windows. */
static int offered(const mode_t_ *m)
{
    shz_display_mode_t x;
    uint32_t i;
    if (g_registry.w && m->w == g_registry.w && m->h == g_registry.h && m->rotate == g_registry.rotate) return 1;
    for (i = 0; enum_mode(m->rotate, i, &x); ++i)
        if (x.width == m->w && x.height == m->h) return 1;
    return 0;
}

int32_t gfx_mode_syscall(process_t *cur, uint64_t uarg, uint64_t op)
{
    shz_display_mode_t a;
    mode_t_ want;
    int32_t st = STATUS_SUCCESS;
    if (copy_from_user(cur, &a, uarg, sizeof a)) return STATUS_ACCESS_VIOLATION;
    if (a.size != sizeof a) return STATUS_INFO_LENGTH_MISMATCH;
    mutex_lock(&gfx_lock);
    if (op == SHZ_DISP_ENUMMODE) {
        if (a.index == SHZ_MODE_CURRENT || (a.index == SHZ_MODE_REGISTRY && !g_registry.w)) {
            a.width = g_fb.width; a.height = g_fb.height; a.rotate = g_fb.rotate;
        } else if (a.index == SHZ_MODE_REGISTRY) {
            a.width = g_registry.w; a.height = g_registry.h; a.rotate = g_registry.rotate;
        } else if (!enum_mode(g_fb.rotate, a.index, &a)) {
            st = STATUS_NO_MORE_ENTRIES;
        }
        mutex_unlock(&gfx_lock);
        if (!st && copy_to_user(cur, uarg, &a, sizeof a)) st = STATUS_ACCESS_VIOLATION;
        return st;
    }
    if ((a.flags & ~(SHZ_MODE_TEST | SHZ_MODE_PERSIST | SHZ_MODE_TEMPORARY | SHZ_MODE_RESTORE)) ||
        ((a.flags & SHZ_MODE_PERSIST) && (a.flags & SHZ_MODE_TEMPORARY))) {
        st = STATUS_INVALID_PARAMETER;
    } else if (cur->box || !shz_auth_desktop_data_allowed(cur) || !gfx_auth_desktop(cur, 0)) {
        st = STATUS_ACCESS_DENIED;
    } else {
        if (!g_registry.w) g_registry = current();
        if (a.flags & SHZ_MODE_RESTORE) {
            want = g_registry;
        } else {
            want.w = a.width; want.h = a.height; want.rotate = a.rotate;
        }
        if (want.rotate > 3 || !offered(&want) || !gfx_fb_mode_ok(want.w, want.h, want.rotate)) st = STATUS_NOT_SUPPORTED;
        else if (!(a.flags & SHZ_MODE_TEST)) {
            st = apply(&want);
            if (!st) {
                if (a.flags & SHZ_MODE_PERSIST) g_registry = want;
                g_owner_pid = (a.flags & SHZ_MODE_TEMPORARY) ? (uint32_t)cur->pid : 0;
            }
        }
    }
    mutex_unlock(&gfx_lock);
    return st;
}
