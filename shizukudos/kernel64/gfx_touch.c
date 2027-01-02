/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 touch input. Contacts come from a touch screen driver (gin_touch_report) or from InjectTouchInput
 * (SHZ_IN_TOUCH_INJECT). Recognition is in touch_gesture.c; this file routes its results:
 *
 *   - The system filter keeps edge swipes and three-or-more-finger gestures for the windows the shell registered
 *     (SHZ_IN_SYSGESTURE); everything else belongs to the window under the finger.
 *   - A client-area contact arrives as WM_POINTERDOWN/UPDATE/UP, or as WM_TOUCH for a window that called
 *     RegisterTouchWindow. As on Windows, mouse messages and WM_GESTURE follow only if the window passes the pointer
 *     message to DefWindowProc, which asks for them with SHZ_IN_POINTER_PROMOTE.
 *   - A contact on a window frame is turned into mouse input at once, so that a hung program can still be moved and
 *     closed.
 *
 * All state is under gfx_lock. */
#include "gfx.h"
#include "gfx_auth.h"
#include "gfx_touch.h"
#include "touch_gesture.h"
#include "../win64/include/shztouch.h"

#define WM_SETTINGCHANGE_ 0x001Au
#define WM_GESTURE_ 0x0119u
#define WM_TOUCH_ 0x0240u
#define WM_POINTERUPDATE_ 0x0245u
#define WM_POINTERDOWN_ 0x0246u
#define WM_POINTERUP_ 0x0247u
#define WM_POINTERCAPTURECHANGED_ 0x024Cu
#define PF_NEW 0x0001u
#define PF_INRANGE 0x0002u
#define PF_INCONTACT 0x0004u
#define PF_FIRSTBUTTON 0x0010u
#define PF_PRIMARY 0x2000u
#define PF_CANCELED 0x8000u

#define TC_SLOTS 16                 /* live contacts and the most recently lifted ones (a late DefWindowProc) */
#define TW_SLOTS 64
#define TF_FRAMES 32
#define TG_RING 64
#define SYS_SLOTS 4
#define INJECT_ID 0x80000000u

typedef struct {
    int used, live;
    uint32_t dev_id, pointer_id;
    uint64_t hwnd;
    int primary, legacy, touchwin, nonclient, canceled, fed;
    uint32_t block;                  /* TG_F_* of the target */
    int32_t x, y, x0, y0;
    uint32_t t0, t;
} tcontact_t;

typedef struct { uint64_t hwnd; int touch; uint32_t block; } twin_t;
typedef struct { uint64_t handle, hwnd; uint32_t n; shz_contact_t c[SHZ_TOUCH_MAX]; } tframe_t;
typedef struct { uint64_t handle; shz_gesture_t g; } tgest_t;
typedef struct { uint64_t hwnd; uint32_t msg; } tsys_t;

static tcontact_t g_tc[TC_SLOTS];
static twin_t g_tw[TW_SLOTS];
static tframe_t g_frames[TF_FRAMES];
static tgest_t g_gest[TG_RING];
static tsys_t g_sys[SYS_SLOTS];
static tg_filter_t g_filter;
static tg_legacy_t g_legacy;
static tg_actions_t g_fa, g_la;
static uint64_t g_legacy_hwnd;
static uint32_t g_pointer_seq, g_frame_seq, g_gesture_seq, g_instance;
static int g_ready, g_present, g_max_contacts;
static int g_tablet;
static uint32_t g_mouse_buttons;    /* buttons this file holds down */

static void touch_setup(void)
{
    tg_config_t c;
    if (g_ready || !g_fb.ready) return;
    tg_config_default(&c, (int32_t)g_fb.width, (int32_t)g_fb.height, 96);
    tg_filter_init(&g_filter, &c);
    tg_legacy_init(&g_legacy, &c);
    g_ready = 1;
}

static int64_t point_lparam(int32_t x, int32_t y)
{
    return (int64_t)(uint64_t)(((uint32_t)(uint16_t)x) | ((uint32_t)(uint16_t)y << 16));
}

static void post_input(gwin_t *w, uint32_t msg, uint64_t wparam, int64_t lparam, int32_t x, int32_t y, int coalesce)
{
    shz_msg_t m;
    if (!w || !w->q) return;
    memset(&m, 0, sizeof m);
    m.hwnd = w->handle;
    m.message = msg;
    m.wparam = wparam;
    m.lparam = lparam;
    m.time = gq_time();
    m.pt.x = x;
    m.pt.y = y;
    m.pad1 = SHZ_TOUCH_MOUSE_EXTRA;
    gq_post_input(w->q, &m, coalesce);
}

/* ---------------------------------------------------------------- window settings */
static twin_t *twin_find(uint64_t hwnd)
{
    int i;
    for (i = 0; i < TW_SLOTS; ++i) if (g_tw[i].hwnd == hwnd) return &g_tw[i];
    return 0;
}

static int twin_is_touch(uint64_t hwnd)
{
    const twin_t *t = hwnd ? twin_find(hwnd) : 0;
    return t && t->touch;
}

/* SetGestureConfig of the window or of an ancestor. */
static uint32_t block_of(gwin_t *w)
{
    uint32_t b = 0;
    for (; w && w != wm_desktop(); w = w->parent) {
        const twin_t *t = twin_find(w->handle);
        if (t) b |= t->block;
    }
    return b;
}

/* ---------------------------------------------------------------- contacts */
static tcontact_t *by_dev(uint32_t dev_id)
{
    int i;
    for (i = 0; i < TC_SLOTS; ++i) if (g_tc[i].used && g_tc[i].live && g_tc[i].dev_id == dev_id) return &g_tc[i];
    return 0;
}

static tcontact_t *by_pointer(uint32_t pointer_id)
{
    int i;
    for (i = 0; i < TC_SLOTS; ++i) if (g_tc[i].used && g_tc[i].pointer_id == pointer_id) return &g_tc[i];
    return 0;
}

static tcontact_t *tc_alloc(void)
{
    int i;
    tcontact_t *old = 0;
    for (i = 0; i < TC_SLOTS; ++i) {
        if (!g_tc[i].used) return &g_tc[i];
        if (!g_tc[i].live && (!old || (int32_t)(g_tc[i].t - old->t) < 0)) old = &g_tc[i];
    }
    return old;
}

static uint32_t pointer_flags(const tcontact_t *c, uint32_t msg)
{
    uint32_t f = PF_INRANGE | PF_FIRSTBUTTON;
    if (msg != WM_POINTERUP_) f |= PF_INCONTACT;
    if (msg == WM_POINTERDOWN_) f |= PF_NEW;
    if (c->primary) f |= PF_PRIMARY;
    if (c->canceled) f |= PF_CANCELED;
    return f;
}

static uint32_t contact_flags(const tcontact_t *c, uint32_t msg)
{
    uint32_t f = msg == WM_POINTERUP_ ? SHZ_CONTACT_WENT_UP : SHZ_CONTACT_DOWN;
    if (msg == WM_POINTERDOWN_) f |= SHZ_CONTACT_WENT_DOWN;
    if (c->primary) f |= SHZ_CONTACT_PRIMARY;
    if (c->canceled) f |= SHZ_CONTACT_CANCELED;
    return f;
}

/* WM_TOUCH carries every contact the window has, so that two fingers arrive together. */
static void post_touch_frame(gwin_t *w, const tcontact_t *changed, uint32_t msg)
{
    tframe_t *f = &g_frames[++g_frame_seq % TF_FRAMES];
    int i;
    f->handle = ((uint64_t)g_frame_seq << 8) | 0x54u;
    f->hwnd = w->handle;
    f->n = 0;
    for (i = 0; i < TC_SLOTS && f->n < SHZ_TOUCH_MAX; ++i) {
        const tcontact_t *c = &g_tc[i];
        shz_contact_t *o;
        if (!c->used || c->hwnd != w->handle || !c->touchwin || (!c->live && c != changed)) continue;
        o = &f->c[f->n++];
        o->id = c->pointer_id;
        o->flags = contact_flags(c, c == changed ? msg : WM_POINTERUPDATE_);
        o->x = c->x; o->y = c->y; o->time = c->t; o->pad = 0;
    }
    post_input(w, WM_TOUCH_, f->n, (int64_t)f->handle, changed->x, changed->y, 0);
}

static void notify(tcontact_t *c, uint32_t msg)
{
    gwin_t *w = wm_lookup(c->hwnd);
    if (!w || c->nonclient) return;
    if (c->touchwin) { post_touch_frame(w, c, msg); return; }
    if (msg == WM_POINTERUP_ && c->canceled)
        post_input(w, WM_POINTERCAPTURECHANGED_, c->pointer_id, 0, c->x, c->y, 0);
    post_input(w, msg, c->pointer_id | ((uint64_t)pointer_flags(c, msg) << 16), point_lparam(c->x, c->y), c->x, c->y,
               msg == WM_POINTERUPDATE_);
}

/* ---------------------------------------------------------------- mouse and gesture output */
static void mouse(int32_t x, int32_t y, uint32_t buttons)
{
    g_mouse_buttons = buttons;
    gin_touch_mouse(x, y, buttons);
}

static void post_gesture(const tg_action_t *a)
{
    gwin_t *w = wm_lookup(g_legacy_hwnd);
    tgest_t *g;
    if (!w) return;
    if (a->id == SHZ_GID_BEGIN) ++g_instance;
    g = &g_gest[++g_gesture_seq % TG_RING];
    g->handle = ((uint64_t)g_gesture_seq << 8) | 0x47u;
    g->g.id = a->id;
    g->g.flags = a->flags;
    g->g.hwnd = w->handle;
    g->g.x = a->x; g->g.y = a->y;
    g->g.instance = g_instance;
    g->g.sequence = g_gesture_seq;
    g->g.arguments = a->arg;
    post_input(w, WM_GESTURE_, a->id, (int64_t)g->handle, a->x, a->y, 0);
}

static void run_legacy(void)
{
    int i;
    for (i = 0; i < g_la.n; ++i) {
        const tg_action_t *a = &g_la.a[i];
        switch (a->type) {
        case TG_A_CURSOR: mouse(a->x, a->y, g_mouse_buttons); break;
        case TG_A_LDOWN: mouse(a->x, a->y, g_mouse_buttons | 1u); break;
        case TG_A_MOVE: mouse(a->x, a->y, g_mouse_buttons); break;
        case TG_A_LUP: mouse(a->x, a->y, g_mouse_buttons & ~1u); break;
        case TG_A_RDOWN: mouse(a->x, a->y, g_mouse_buttons | 2u); break;
        case TG_A_RUP: mouse(a->x, a->y, g_mouse_buttons & ~2u); break;
        case TG_A_GESTURE: post_gesture(a); break;
        default: break;
        }
    }
    tg_actions_reset(&g_la);
}

/* Give the legacy recogniser a contact: at once for frames, after DefWindowProc for client areas. */
static void legacy_start(tcontact_t *c, uint32_t now)
{
    if (g_legacy.state == TG_L_IDLE) g_legacy_hwnd = c->hwnd;
    else if (g_legacy.n && g_legacy_hwnd != c->hwnd) return;            /* one window at a time */
    else if (!g_legacy.n) g_legacy_hwnd = c->hwnd;
    c->legacy = 1;
    c->fed = 1;
    tg_legacy_down(&g_legacy, c->pointer_id, c->x0, c->y0, c->t0, c->block | (c->nonclient ? TG_F_DRAG : 0), &g_la);
    run_legacy();
    if (c->x != c->x0 || c->y != c->y0) {
        tg_legacy_move(&g_legacy, c->pointer_id, c->x, c->y, c->live ? now : c->t, &g_la);
        run_legacy();
    }
    if (!c->live) {                                                     /* lifted before the window asked */
        tg_legacy_tick(&g_legacy, c->t, &g_la);
        run_legacy();
        if (c->canceled) tg_legacy_cancel(&g_legacy, &g_la);
        else tg_legacy_up(&g_legacy, c->pointer_id, c->x, c->y, c->t, &g_la);
        run_legacy();
    }
}

static void system_gesture(const tg_action_t *a)
{
    int i;
    for (i = 0; i < SYS_SLOTS; ++i) {
        gwin_t *w = g_sys[i].hwnd ? wm_lookup(g_sys[i].hwnd) : 0;
        if (w && w->q)
            gq_post(w->q, w->handle, g_sys[i].msg, a->id | ((uint64_t)a->arg << 16), point_lparam(a->x, a->y));
    }
}

static void run_filter(uint32_t now)
{
    int i, k;
    for (i = 0; i < g_fa.n; ++i) {
        const tg_action_t a = g_fa.a[i];
        tcontact_t *c;
        if (a.type == TG_A_SYSTEM) { system_gesture(&a); continue; }
        /* the filter speaks in device ids */
        c = by_dev(a.id);
        if (!c) continue;
        if (a.type == TG_A_DOWN) {
            gwin_t *w = wm_input_hit(a.x, a.y);
            int32_t cx = 0, cy = 0;
            c->primary = 1;
            for (k = 0; k < TC_SLOTS; ++k)
                if (&g_tc[k] != c && g_tc[k].used && g_tc[k].live && g_tc[k].hwnd) c->primary = 0;
            if (!w || !w->q) {
                mouse(a.x, a.y, g_mouse_buttons);
                continue;
            }
            wm_client_origin(w, &cx, &cy);
            c->hwnd = w->handle;
            c->nonclient = a.x < cx || a.y < cy || a.x >= cx + (w->w - w->ncl - w->ncr) || a.y >= cy + (w->h - w->nct - w->ncb);
            c->touchwin = !c->nonclient && twin_is_touch(w->handle);
            c->block = block_of(w);
            /* an edge contact is delivered late: the press is where the filter saw it, the finger may have moved on */
            c->x0 = a.x; c->y0 = a.y;
            if (c->nonclient) legacy_start(c, now);
            else notify(c, WM_POINTERDOWN_);
            continue;
        }
        if (!c->hwnd) continue;
        if (a.type == TG_A_UPDATE) {
            notify(c, WM_POINTERUPDATE_);
            if (c->legacy) { tg_legacy_move(&g_legacy, c->pointer_id, a.x, a.y, c->t, &g_la); run_legacy(); }
        } else if (a.type == TG_A_UP || a.type == TG_A_CANCEL) {
            c->live = 0;
            c->canceled |= a.type == TG_A_CANCEL;
            notify(c, WM_POINTERUP_);
            if (c->legacy) {
                if (c->canceled) tg_legacy_cancel(&g_legacy, &g_la);
                else {
                    tg_legacy_tick(&g_legacy, c->t, &g_la);
                    run_legacy();
                    tg_legacy_up(&g_legacy, c->pointer_id, a.x, a.y, c->t, &g_la);
                }
                run_legacy();
            }
        }
    }
    tg_actions_reset(&g_fa);
}

/* One contact report (lock held). down = 0: lifted; canceled: the touch was not intentional (palm). */
static void report(uint32_t dev_id, int32_t x, int32_t y, int down, int canceled)
{
    tcontact_t *c;
    const uint32_t now = gq_time();
    touch_setup();
    if (!g_ready) return;
    gin_note_input();                   /* a finger keeps the screen from locking, whatever takes it */
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    if (x >= (int32_t)g_fb.width) x = (int32_t)g_fb.width - 1;
    if (y >= (int32_t)g_fb.height) y = (int32_t)g_fb.height - 1;
    c = by_dev(dev_id);
    if (!c) {
        if (!down) return;
        c = tc_alloc();
        if (!c) return;
        memset(c, 0, sizeof *c);
        c->used = c->live = 1;
        c->dev_id = dev_id;
        g_pointer_seq = (g_pointer_seq % 0xFFFEu) + 1u;
        c->pointer_id = g_pointer_seq + 1u;                             /* 1 is the mouse pointer on Windows */
        c->x = c->x0 = x; c->y = c->y0 = y;
        c->t = c->t0 = now;
        tg_filter_down(&g_filter, dev_id, x, y, now, &g_fa);
    } else {
        const int moved = c->x != x || c->y != y;
        c->x = x; c->y = y; c->t = now;
        if (down && !moved) return;
        if (down) tg_filter_move(&g_filter, dev_id, x, y, now, &g_fa);
        else {
            c->canceled |= canceled;
            if (canceled) { if (c->legacy) { tg_legacy_cancel(&g_legacy, &g_la); run_legacy(); c->legacy = 0; } }
            tg_filter_up(&g_filter, dev_id, x, y, now, &g_fa);
        }
    }
    run_filter(now);
    if (!down) c->live = 0;
}

void gin_touch_report(uint32_t contact_id, int32_t x, int32_t y, int down)
{
    mutex_lock(&gfx_lock);
    gfx_fb_from_physical(&x, &y);       /* a touch screen covers the panel: undo rotation and scaling */
    report(contact_id & ~INJECT_ID, x, y, down, 0);
    mutex_unlock(&gfx_lock);
}

void gin_touch_cancel(uint32_t contact_id)
{
    mutex_lock(&gfx_lock);
    {
        const tcontact_t *c = by_dev(contact_id & ~INJECT_ID);
        if (c) report(contact_id & ~INJECT_ID, c->x, c->y, 0, 1);
    }
    mutex_unlock(&gfx_lock);
}

void gin_touch_present(int max_contacts)
{
    mutex_lock(&gfx_lock);
    g_present = max_contacts > 0;
    g_max_contacts = max_contacts > (int)SHZ_TOUCH_MAX ? (int)SHZ_TOUCH_MAX : max_contacts;
    mutex_unlock(&gfx_lock);
}

void gin_touch_tick(void)
{
    const uint32_t now = gq_time();
    if (!g_ready) return;
    tg_filter_tick(&g_filter, now, &g_fa);
    run_filter(now);
    tg_legacy_tick(&g_legacy, now, &g_la);
    run_legacy();
}

void gin_touch_window_gone(uint64_t hwnd)
{
    int i;
    twin_t *t = twin_find(hwnd);
    if (t) memset(t, 0, sizeof *t);
    for (i = 0; i < SYS_SLOTS; ++i) if (g_sys[i].hwnd == hwnd) g_sys[i].hwnd = 0;
    if (g_legacy_hwnd == hwnd && g_ready) {                              /* let go of anything held on it */
        tg_legacy_cancel(&g_legacy, &g_la);
        tg_actions_reset(&g_la);
        g_legacy_hwnd = 0;
        if (g_mouse_buttons) mouse(g_ptr_x, g_ptr_y, 0);
    }
    for (i = 0; i < TC_SLOTS; ++i) if (g_tc[i].used && g_tc[i].hwnd == hwnd) { g_tc[i].hwnd = 0; g_tc[i].legacy = 0; }
}

static void set_tablet(int on)
{
    unsigned i;
    if (on == g_tablet) return;
    g_tablet = on;
    for (i = 1; i < GFX_MAX_WINDOWS; ++i) {
        gwin_t *w = &g_win[i];
        if (w->used && !w->destroying && !w->msgonly && w->parent == wm_desktop() && w->q)
            gq_post(w->q, w->handle, WM_SETTINGCHANGE_, 0, 0);
    }
}

/* ---------------------------------------------------------------- system call (gfx_lock held) */
int32_t gin_touch_syscall(process_t *cur, gqueue_t *q, shz_input_t *in)
{
    static shz_contact_t tmp[SHZ_TOUCH_MAX];
    touch_setup();
    switch (in->op) {
    case SHZ_IN_TOUCH_INJECT: {
        int i;
        if (in->a <= 0 || in->a > (int64_t)SHZ_TOUCH_MAX) return STATUS_INVALID_PARAMETER;
        if (copy_from_user(cur, tmp, in->buf, (uint64_t)in->a * sizeof tmp[0])) return STATUS_ACCESS_VIOLATION;
        if (gfx_lock_hides((uint32_t)cur->pid)) return STATUS_ACCESS_DENIED;
        for (i = 0; i < (int)in->a; ++i) {                  /* a new finger may only land where the caller may reach */
            gwin_t *w;
            if (!(tmp[i].flags & SHZ_CONTACT_DOWN) || by_dev(INJECT_ID | (tmp[i].id & 0xffffu))) continue;
            w = wm_input_hit(tmp[i].x, tmp[i].y);
            if (w && w->q && !gfx_auth_queue(cur, w->q)) return STATUS_ACCESS_DENIED;
        }
        gin_inject_begin(cur);
        for (i = 0; i < (int)in->a; ++i)
            report(INJECT_ID | (tmp[i].id & 0xffffu), tmp[i].x, tmp[i].y,
                   (tmp[i].flags & SHZ_CONTACT_DOWN) != 0, (tmp[i].flags & SHZ_CONTACT_CANCELED) != 0);
        gin_inject_end();
        return STATUS_SUCCESS;
    }
    case SHZ_IN_TOUCH_WINDOW: {
        gwin_t *w = wm_lookup((uint64_t)in->a);
        twin_t *t;
        if (!w) return STATUS_INVALID_HANDLE;
        if (in->b == SHZ_TW_QUERY) {
            t = twin_find(w->handle);
            in->out0 = t ? (uint64_t)t->touch | ((uint64_t)t->block << 32) : 0;
            return STATUS_SUCCESS;
        }
        if (w->q != q) return STATUS_ACCESS_DENIED;
        t = twin_find(w->handle);
        if (!t) t = twin_find(0);
        if (!t) return STATUS_NO_MEMORY;
        t->hwnd = w->handle;
        if (in->b == SHZ_TW_REGISTER) t->touch = 1;
        else if (in->b == SHZ_TW_UNREGISTER) t->touch = 0;
        else if (in->b == SHZ_TW_BLOCK) t->block = (uint32_t)in->c & (TG_F_DRAG | TG_F_NOZOOM | TG_F_NOROTATE | TG_F_NOPAN);
        else return STATUS_INVALID_PARAMETER;
        if (!t->touch && !t->block) t->hwnd = 0;
        return STATUS_SUCCESS;
    }
    case SHZ_IN_TOUCH_GET: {
        const uint64_t h = (uint64_t)in->a;
        const tframe_t *f = &g_frames[(h >> 8) % TF_FRAMES];
        gwin_t *w;
        if (!h || f->handle != h) return STATUS_INVALID_HANDLE;
        w = wm_lookup(f->hwnd);
        if (!w || w->q != q) return STATUS_ACCESS_DENIED;
        in->out0 = f->n;
        if (!in->buf) return STATUS_SUCCESS;
        if (in->buf_len < f->n * sizeof f->c[0]) return STATUS_BUFFER_TOO_SMALL;
        return copy_to_user(cur, in->buf, f->c, f->n * sizeof f->c[0]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
    }
    case SHZ_IN_GESTURE_GET: {
        const uint64_t h = (uint64_t)in->a;
        const tgest_t *g = &g_gest[(h >> 8) % TG_RING];
        gwin_t *w;
        if (!h || g->handle != h) return STATUS_INVALID_HANDLE;
        w = wm_lookup(g->g.hwnd);
        if (!w || w->q != q) return STATUS_ACCESS_DENIED;
        if (in->buf_len < sizeof g->g) return STATUS_BUFFER_TOO_SMALL;
        return copy_to_user(cur, in->buf, &g->g, sizeof g->g) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
    }
    case SHZ_IN_POINTER_GET:
    case SHZ_IN_POINTER_PROMOTE: {
        tcontact_t *c = by_pointer((uint32_t)in->a);
        gwin_t *w = c ? wm_lookup(c->hwnd) : 0;
        if (!c || !w) return STATUS_INVALID_HANDLE;
        if (w->q != q) return STATUS_ACCESS_DENIED;
        if (in->op == SHZ_IN_POINTER_PROMOTE) {
            if (!c->fed && g_ready) legacy_start(c, gq_time());
            return STATUS_SUCCESS;
        }
        {
            shz_pointer_t p;
            if (in->buf_len < sizeof p) return STATUS_BUFFER_TOO_SMALL;
            memset(&p, 0, sizeof p);
            p.pointer_id = c->pointer_id;
            p.flags = (c->live ? SHZ_CONTACT_DOWN : 0) | (c->primary ? SHZ_CONTACT_PRIMARY : 0) |
                      (c->canceled ? SHZ_CONTACT_CANCELED : 0);
            p.x = c->x; p.y = c->y; p.down_x = c->x0; p.down_y = c->y0;
            p.time = c->t; p.frame = g_frame_seq;
            p.hwnd = c->hwnd;
            return copy_to_user(cur, in->buf, &p, sizeof p) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
        }
    }
    case SHZ_IN_SYSGESTURE: {
        gwin_t *w = wm_lookup((uint64_t)in->a);
        int i, at = -1;
        if (!w) return STATUS_INVALID_HANDLE;
        if (w->q != q || !gfx_auth_desktop(cur, 0)) return STATUS_ACCESS_DENIED;
        for (i = 0; i < SYS_SLOTS; ++i) if (g_sys[i].hwnd == w->handle) at = i;
        if (!in->b) { if (at >= 0) g_sys[at].hwnd = 0; return STATUS_SUCCESS; }
        if (in->b < 0x8000 || in->b > 0xFFFF) return STATUS_INVALID_PARAMETER;       /* WM_APP or a registered message */
        for (i = 0; i < SYS_SLOTS && at < 0; ++i) if (!g_sys[i].hwnd) at = i;
        if (at < 0) return STATUS_NO_MEMORY;
        g_sys[at].hwnd = w->handle;
        g_sys[at].msg = (uint32_t)in->b;
        return STATUS_SUCCESS;
    }
    case SHZ_IN_TABLET:
        if (in->a >= 0) {
            if (!gfx_auth_desktop(cur, 0)) return STATUS_ACCESS_DENIED;
            set_tablet(in->a != 0);
        }
        in->out0 = (uint64_t)g_tablet | ((uint64_t)g_present << 1) | ((uint64_t)gin_keyboard_present() << 2);
        in->out1 = (uint64_t)g_max_contacts;
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}
