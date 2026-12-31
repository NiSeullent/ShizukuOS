/* SPDX-License-Identifier: GPL-2.0-only
 * Screen capture (NtUserWindowOp CAPTURE): the composed screen, for screenshots and screen recording. Programs do not call
 * it themselves: gdi32 uses it when they read the screen DC (BitBlt, StretchBlt, GetPixel from GetDC(NULL)), as on Windows.
 *
 *  - Who: a signed-in program that may access whatever is in front (gfx_auth.h). Never a sandboxed process, and never the
 *    logon helper.
 *  - Never while a full-screen window marked SHZ_WDA_SECURE is up (a lock screen).
 *  - Windows marked with SetWindowDisplayAffinity, the windows they own, and windows of processes the caller may not
 *    access come out black. A window in front of them that paints opaquely is still shown.
 *  - The mouse pointer is left out, as BitBlt leaves it out on Windows.
 */
#include "gfx.h"
#include "gfx_auth.h"
#include "gfx_fx.h"
#include "gfx_capture.h"
#include "auth_policy.h"

#define CAP_HIDDEN 64

static int on_screen(const gwin_t *w)
{
    return w->used && !w->destroying && !w->msgonly && (w->style & SHZ_WS_VISIBLE) && !(w->style & SHZ_WS_MINIMIZE) &&
           !fx_window_hidden(w);
}

/* w asked not to be captured, itself or through the window that owns it (menus and dialogs follow their window) */
int cap_window_private(const gwin_t *w)
{
    unsigned depth;
    for (depth = 0; w && depth < 8; ++depth) {
        if (w->affinity) return 1;
        w = w->owner ? wm_lookup(w->owner) : 0;
    }
    return 0;
}

int cap_screen_locked(void)
{
    gwin_t *w;
    shz_rect_t r;
    for (w = wm_desktop()->child; w; w = w->next)
        if (w->affinity == SHZ_WDA_SECURE && on_screen(w) && wm_screen_rect(w, &r) && r.left <= 0 && r.top <= 0 &&
            r.right >= (int32_t)g_fb.width && r.bottom >= (int32_t)g_fb.height)
            return 1;
    return 0;
}

static void hide_add(shz_rect_t *list, unsigned *n, const shz_rect_t *r)
{
    if (*n < CAP_HIDDEN) list[(*n)++] = *r;
    else rc_union(&list[CAP_HIDDEN - 1], r);                  /* out of room: hide more rather than less */
}

/* Removes the opaque rectangle o, painted in front, from the hidden areas. */
static void hide_cover(shz_rect_t *list, unsigned *n, const shz_rect_t *o)
{
    unsigned i = 0;
    while (i < *n) {
        const shz_rect_t h = list[i];
        shz_rect_t x, part[4];
        unsigned k = 0, j;
        if (!rc_isect(&h, o, &x)) { ++i; continue; }
        if (h.top < x.top) { part[k] = h; part[k++].bottom = x.top; }
        if (x.bottom < h.bottom) { part[k] = h; part[k++].top = x.bottom; }
        if (h.left < x.left) { part[k] = h; part[k].top = x.top; part[k].bottom = x.bottom; part[k++].right = x.left; }
        if (x.right < h.right) { part[k] = h; part[k].top = x.top; part[k].bottom = x.bottom; part[k++].left = x.right; }
        if (*n - 1 + k > CAP_HIDDEN) { ++i; continue; }          /* no room to split: keep the whole area hidden */
        list[i] = list[--*n];                                    /* the pieces no longer meet o, so revisiting is safe */
        for (j = 0; j < k; ++j) list[(*n)++] = part[j];
    }
}

static unsigned hidden_areas(process_t *cur, shz_rect_t *list)
{
    gwin_t *w;
    unsigned n = 0;
    for (w = wm_desktop()->child; w && w->next; w = w->next) { }
    for (; w; w = w->prev) {                                    /* bottom to top */
        shz_rect_t r, inner;
        int rad, top;
        if (!on_screen(w) || !wm_screen_rect(w, &r)) continue;
        if (cap_window_private(w) || !gfx_auth_window(cur, w)) { hide_add(list, &n, &r); continue; }
        if (!n) continue;
        rad = fx_modern() ? fx_radius(w) : 8;                   /* the classic frame rounds its corners by less than this */
        top = rad;
        if (fx_modern() && (w->style & SHZ_WS_CAPTION) == SHZ_WS_CAPTION && w->nct > top) top = w->nct;   /* glass */
        inner.left = w->x + rad; inner.right = w->x + w->w - rad; inner.top = w->y + top; inner.bottom = w->y + w->h - rad;
        if (!rc_empty(&inner) && wm_covers_opaquely(w, &inner)) hide_cover(list, &n, &inner);
    }
    return n;
}

/* o->x, y, w, h: screen rectangle; o->bits, o->stride: 0x00RRGGBB rows. o->alpha out: a number that changes whenever the
 * screen does, so a recorder can skip identical frames. */
int32_t cap_winop(process_t *cur, shz_winop_t *o)
{
    shz_rect_t screen, want, got, hidden[CAP_HIDDEN];
    uint32_t *line;
    uint64_t line_bytes;
    unsigned nhidden, i;
    int32_t y, st = STATUS_SUCCESS;
    if (o->w <= 0 || o->h <= 0 || o->w > 16384 || o->h > 16384 || o->x < -16384 || o->x > 16384 || o->y < -16384 ||
        o->y > 16384 || o->stride < (uint32_t)o->w * 4u || !o->bits)
        return STATUS_INVALID_PARAMETER;
    if (!shz_auth_desktop_data_allowed(cur) || gfx_lock_hides((uint32_t)cur->pid)) return STATUS_ACCESS_DENIED;
    line_bytes = (uint64_t)o->w * 4;
    line = gfx_pages_alloc(line_bytes);
    if (!line) return STATUS_NO_MEMORY;
    mutex_lock(&gfx_lock);
    if (!g_fb.ready) { st = STATUS_NOT_SUPPORTED; goto out; }
    if (!gfx_auth_desktop(cur, 0) || cap_screen_locked()) { st = STATUS_ACCESS_DENIED; goto out; }
    fx_flush_pending();                                         /* damage waiting for the next frame */
    screen.left = screen.top = 0; screen.right = (int32_t)g_fb.width; screen.bottom = (int32_t)g_fb.height;
    want.left = o->x; want.top = o->y; want.right = o->x + o->w; want.bottom = o->y + o->h;
    if (!rc_isect(&want, &screen, &got)) got.left = got.right = got.top = got.bottom = 0;
    nhidden = hidden_areas(cur, hidden);
    for (y = want.top; y < want.bottom; ++y) {
        memset(line, 0, (size_t)line_bytes);
        if (y >= got.top && y < got.bottom) {
            memcpy(line + (got.left - want.left), g_fb.back + (uint64_t)(uint32_t)y * g_fb.width + (uint32_t)got.left,
                   (size_t)(got.right - got.left) * 4);
            gin_pointer_erase(line + (got.left - want.left), y, got.left, got.right);
            for (i = 0; i < nhidden; ++i) {
                int32_t l = hidden[i].left > got.left ? hidden[i].left : got.left;
                const int32_t r = hidden[i].right < got.right ? hidden[i].right : got.right;
                if (y < hidden[i].top || y >= hidden[i].bottom) continue;
                for (; l < r; ++l) line[l - want.left] = 0;
            }
        }
        if (copy_to_user(cur, o->bits + (uint64_t)(uint32_t)(y - want.top) * o->stride, line, line_bytes)) {
            st = STATUS_ACCESS_VIOLATION;
            break;
        }
    }
    o->alpha = (uint32_t)g_fb.stat_presents;
out:
    mutex_unlock(&gfx_lock);
    gfx_pages_free(line, line_bytes);
    return st;
}
