/* SPDX-License-Identifier: GPL-2.0-only
 * Touch recognition (touch_gesture.h). Pure integer code: no allocation, no kernel or OS calls. */
#include "touch_gesture.h"
#include "../win64/include/shztouch.h"

enum { F_APP = 1, F_EDGE, F_SYSTEM };

static int32_t tg_abs(int32_t v) { return v < 0 ? -v : v; }

int32_t tg_isqrt(int64_t v)
{
    int64_t r = 0, bit = (int64_t)1 << 46;
    if (v <= 0) return 0;
    while (bit > v) bit >>= 2;
    while (bit) {
        if (v >= r + bit) { v -= r + bit; r = (r >> 1) + bit; }
        else r >>= 1;
        bit >>= 2;
    }
    return (int32_t)r;
}

/* atan2 in milliradians, within about 4 mrad (z*pi/4 + 0.273 z (1-z) on one octant). */
int32_t tg_atan2_mrad(int32_t y, int32_t x)
{
    const int32_t ax = tg_abs(x), ay = tg_abs(y);
    int32_t z, a;
    if (!ax && !ay) return 0;
    z = (int32_t)(((int64_t)(ax >= ay ? ay : ax) << 12) / (ax >= ay ? ax : ay));      /* 0..4096 */
    a = (int32_t)(((int64_t)785 * z) >> 12);
    a += (int32_t)(((int64_t)273 * z * (4096 - z)) >> 24);
    if (ay > ax) a = 1571 - a;
    if (x < 0) a = 3142 - a;
    return y < 0 ? -a : a;
}

void tg_config_default(tg_config_t *c, int32_t w, int32_t h, uint32_t dpi)
{
    if (dpi < 96) dpi = 96;
    c->screen_w = w;
    c->screen_h = h;
    c->slop = (int32_t)(10u * dpi / 96u);
    c->edge = (int32_t)(16u * dpi / 96u);
    c->swipe = (int32_t)(48u * dpi / 96u);
    c->multi = (int32_t)(72u * dpi / 96u);
    c->hold_ms = 500;
    c->edge_ms = 250;
}

static void emit(tg_actions_t *out, int type, uint32_t id, uint32_t flags, int32_t x, int32_t y, uint64_t arg)
{
    tg_action_t *a;
    if (out->n >= TG_MAX_ACTIONS) { ++out->dropped; return; }
    a = &out->a[out->n++];
    a->type = type; a->id = id; a->flags = flags; a->x = x; a->y = y; a->arg = arg; a->vx = a->vy = 0;
}

/* ---------------------------------------------------------------- filter */
static tg_finger_t *find(tg_finger_t *f, int n, uint32_t id)
{
    int i;
    for (i = 0; i < n; ++i) if (f[i].used && f[i].id == id) return &f[i];
    return 0;
}

static int count(const tg_filter_t *s)
{
    int i, n = 0;
    for (i = 0; i < TG_MAX_CONTACTS; ++i) n += s->f[i].used;
    return n;
}

static void centroid(const tg_filter_t *s, int32_t *x, int32_t *y, int32_t *spread)
{
    int i, n = 0;
    int64_t sx = 0, sy = 0, d = 0;
    for (i = 0; i < TG_MAX_CONTACTS; ++i) if (s->f[i].used) { sx += s->f[i].x; sy += s->f[i].y; ++n; }
    if (!n) return;
    *x = (int32_t)(sx / n);
    *y = (int32_t)(sy / n);
    for (i = 0; i < TG_MAX_CONTACTS; ++i)
        if (s->f[i].used) d += tg_isqrt((int64_t)(s->f[i].x - *x) * (s->f[i].x - *x) + (int64_t)(s->f[i].y - *y) * (s->f[i].y - *y));
    *spread = (int32_t)(d / n);
}

void tg_filter_init(tg_filter_t *s, const tg_config_t *c)
{
    int i;
    s->cfg = *c;
    for (i = 0; i < TG_MAX_CONTACTS; ++i) s->f[i].used = 0;
    s->multi = s->fired = s->peak = s->moved = 0;
    s->cx0 = s->cy0 = s->spread0 = 0;
    s->mt0 = 0;
}

static int edge_of(const tg_config_t *c, int32_t x, int32_t y)
{
    if (x < c->edge) return TG_EDGE_LEFT;
    if (x >= c->screen_w - c->edge) return TG_EDGE_RIGHT;
    if (y < c->edge) return TG_EDGE_TOP;
    if (y >= c->screen_h - c->edge) return TG_EDGE_BOTTOM;
    return TG_EDGE_NONE;
}

/* The held-back edge contact turns out to be the application's: deliver the press where it happened. */
static void release_edge(tg_finger_t *f, tg_actions_t *out)
{
    f->state = F_APP;
    emit(out, TG_A_DOWN, f->id, 0, f->x0, f->y0, f->t0);
}

void tg_filter_down(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out)
{
    tg_finger_t *f = 0;
    int i, n;
    if (find(s->f, TG_MAX_CONTACTS, id)) return;
    for (i = 0; i < TG_MAX_CONTACTS; ++i) if (!s->f[i].used) { f = &s->f[i]; break; }
    if (!f) return;
    f->used = 1; f->id = id; f->x0 = f->x = x; f->y0 = f->y = y; f->t0 = t; f->edge = 0;
    n = count(s);
    if (n >= 3 || s->multi) {
        /* three fingers are the system's: take back what applications were given */
        for (i = 0; i < TG_MAX_CONTACTS; ++i) {
            tg_finger_t *g = &s->f[i];
            if (!g->used || g == f) continue;
            if (g->state == F_APP) emit(out, TG_A_CANCEL, g->id, 0, g->x, g->y, 0);
            g->state = F_SYSTEM;
        }
        f->state = F_SYSTEM;
        if (!s->multi || n > s->peak) {
            s->multi = 1;
            s->peak = n;
            centroid(s, &s->cx0, &s->cy0, &s->spread0);
            if (s->mt0 == 0) s->mt0 = t ? t : 1;
        }
        return;
    }
    f->edge = (uint8_t)(n == 1 ? edge_of(&s->cfg, x, y) : TG_EDGE_NONE);
    if (f->edge) { f->state = F_EDGE; return; }
    for (i = 0; i < TG_MAX_CONTACTS; ++i)
        if (s->f[i].used && s->f[i].state == F_EDGE) release_edge(&s->f[i], out);
    f->state = F_APP;
    emit(out, TG_A_DOWN, id, 0, x, y, t);
}

void tg_filter_move(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out)
{
    tg_finger_t *f = find(s->f, TG_MAX_CONTACTS, id);
    if (!f) return;
    f->x = x; f->y = y;
    if (f->state == F_APP) { emit(out, TG_A_UPDATE, id, 0, x, y, t); return; }
    if (f->state == F_EDGE) {
        const int horizontal = f->edge == TG_EDGE_LEFT || f->edge == TG_EDGE_RIGHT;
        int32_t inward = horizontal ? x - f->x0 : y - f->y0;
        const int32_t along = tg_abs(horizontal ? y - f->y0 : x - f->x0);
        if (f->edge == TG_EDGE_RIGHT || f->edge == TG_EDGE_BOTTOM) inward = -inward;
        if (inward >= s->cfg.swipe && inward > along) {
            static const uint32_t code[5] = { 0, SHZ_SYSG_EDGE_LEFT, SHZ_SYSG_EDGE_RIGHT, SHZ_SYSG_EDGE_TOP, SHZ_SYSG_EDGE_BOTTOM };
            f->state = F_SYSTEM;
            emit(out, TG_A_SYSTEM, code[f->edge], 0, f->x0, f->y0, 1);
        } else if ((along > s->cfg.slop && along >= inward) || inward < -s->cfg.slop) {
            release_edge(f, out);
            emit(out, TG_A_UPDATE, id, 0, x, y, t);
        }
        return;
    }
    if (s->multi && !s->fired) {
        int32_t cx = 0, cy = 0, spread = 0, dx, dy;
        const int n = count(s);
        if (n < s->peak) return;                        /* fingers leaving one by one move the centroid */
        centroid(s, &cx, &cy, &spread);
        dx = cx - s->cx0; dy = cy - s->cy0;
        if (tg_abs(dx) > s->cfg.slop * 2 || tg_abs(dy) > s->cfg.slop * 2) s->moved = 1;
        if (s->peak >= 4 && tg_abs(spread - s->spread0) > s->cfg.multi) {
            s->fired = s->moved = 1;
            emit(out, TG_A_SYSTEM, spread < s->spread0 ? SHZ_SYSG_PINCH : SHZ_SYSG_SPREAD, 0, cx, cy, (uint64_t)s->peak);
        } else if (tg_abs(dx) >= s->cfg.multi || tg_abs(dy) >= s->cfg.multi) {
            const uint32_t code = tg_abs(dx) > tg_abs(dy) ? (dx < 0 ? SHZ_SYSG_SWIPE_LEFT : SHZ_SYSG_SWIPE_RIGHT)
                                                          : (dy < 0 ? SHZ_SYSG_SWIPE_UP : SHZ_SYSG_SWIPE_DOWN);
            s->fired = s->moved = 1;
            emit(out, TG_A_SYSTEM, code, 0, cx, cy, (uint64_t)s->peak);
        }
    }
}

void tg_filter_up(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out)
{
    tg_finger_t *f = find(s->f, TG_MAX_CONTACTS, id);
    if (!f) return;
    f->x = x; f->y = y;
    if (f->state == F_EDGE) release_edge(f, out);
    if (f->state == F_APP) emit(out, TG_A_UP, id, 0, x, y, t);
    f->used = 0;
    if (s->multi && !count(s)) {
        if (!s->fired && !s->moved && t - s->mt0 < 300)
            emit(out, TG_A_SYSTEM, SHZ_SYSG_TAP, 0, s->cx0, s->cy0, (uint64_t)s->peak);
        s->multi = s->fired = s->moved = s->peak = 0;
        s->mt0 = 0;
    }
}

void tg_filter_tick(tg_filter_t *s, uint32_t t, tg_actions_t *out)
{
    int i;
    for (i = 0; i < TG_MAX_CONTACTS; ++i) {
        tg_finger_t *f = &s->f[i];
        if (f->used && f->state == F_EDGE && t - f->t0 >= s->cfg.edge_ms) release_edge(f, out);
    }
}

/* ---------------------------------------------------------------- legacy */
void tg_legacy_init(tg_legacy_t *s, const tg_config_t *c)
{
    s->cfg = *c;
    s->state = TG_L_IDLE;
    s->n = 0;
    s->f[0].used = s->f[1].used = 0;
    s->kind = 0;
    s->no_tap = 0;
    s->held_first = s->tapped_second = 0;
    s->hn = 0;
    s->vx = s->vy = 0;
    s->flags = 0;
}

static void gesture(tg_actions_t *out, uint32_t gid, uint32_t flags, int32_t x, int32_t y, uint64_t arg)
{
    emit(out, TG_A_GESTURE, gid, flags, x, y, arg);
}
static void gesture_start(tg_actions_t *out, uint32_t gid, int32_t x, int32_t y, uint64_t arg)
{
    gesture(out, SHZ_GID_BEGIN, SHZ_GF_BEGIN, x, y, 0);
    gesture(out, gid, SHZ_GF_BEGIN, x, y, arg);
}
static void gesture_stop(tg_actions_t *out, uint32_t gid, uint32_t flags, int32_t x, int32_t y, uint64_t arg)
{
    gesture(out, gid, flags | SHZ_GF_END, x, y, arg);
    gesture(out, SHZ_GID_END, SHZ_GF_END, x, y, 0);
}

static void track(tg_legacy_t *s, int32_t x, int32_t y, uint32_t t)
{
    if (s->hn == 8) {
        int i;
        for (i = 1; i < 8; ++i) { s->hx[i - 1] = s->hx[i]; s->hy[i - 1] = s->hy[i]; s->ht[i - 1] = s->ht[i]; }
        s->hn = 7;
    }
    s->hx[s->hn] = x; s->hy[s->hn] = y; s->ht[s->hn] = t; ++s->hn;
}

/* Speed over the last tenth of a second; a finger that stopped before lifting has none. */
static void velocity(tg_legacy_t *s, uint32_t t)
{
    int i = s->hn - 1;
    int32_t dt;
    s->vx = s->vy = 0;
    if (s->hn < 2 || t - s->ht[s->hn - 1] > 60) return;
    while (i > 0 && t - s->ht[i - 1] <= 100) --i;
    if (i == s->hn - 1) --i;
    dt = (int32_t)(s->ht[s->hn - 1] - s->ht[i]);
    if (dt <= 0) return;
    s->vx = (s->hx[s->hn - 1] - s->hx[i]) * 256 / dt;
    s->vy = (s->hy[s->hn - 1] - s->hy[i]) * 256 / dt;
    if (s->vx > 1536) s->vx = 1536;
    if (s->vx < -1536) s->vx = -1536;
    if (s->vy > 1536) s->vy = 1536;
    if (s->vy < -1536) s->vy = -1536;
}

static int32_t dist2f(const tg_legacy_t *s)
{
    const int64_t dx = s->f[1].x - s->f[0].x, dy = s->f[1].y - s->f[0].y;
    return tg_isqrt(dx * dx + dy * dy);
}

static uint64_t angle_arg(int32_t mrad)
{
    /* GID_ROTATE_ANGLE_TO_ARGUMENT: (angle + 2 pi) / (4 pi) * 65535 */
    return (uint64_t)(((int64_t)(mrad + 6283) * 65535) / 12566);
}

static void two_begin(tg_legacy_t *s, uint32_t t)
{
    s->state = TG_L_TWO;
    s->kind = 0;
    s->t0 = t;
    s->d0 = dist2f(s);
    s->a0 = tg_atan2_mrad(s->f[0].y - s->f[1].y, s->f[1].x - s->f[0].x);      /* counter-clockwise on screen */
    s->c0x = (s->f[0].x + s->f[1].x) / 2;
    s->c0y = (s->f[0].y + s->f[1].y) / 2;
}

void tg_legacy_down(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, uint32_t flags, tg_actions_t *out)
{
    tg_finger_t *f;
    if (s->state == TG_L_INERTIA) {
        gesture_stop(out, SHZ_GID_PAN, SHZ_GF_INERTIA, s->px, s->py, 0);
        s->state = TG_L_IDLE;
        s->no_tap = 1;
    } else if (s->state == TG_L_IDLE) {
        s->no_tap = 0;
    }
    if (s->n >= 2) { ++s->n; return; }
    f = &s->f[s->f[0].used ? 1 : 0];
    if (f->used) return;
    f->used = 1; f->id = id; f->x0 = f->x = x; f->y0 = f->y = y; f->t0 = t;
    ++s->n;
    switch (s->state) {
    case TG_L_IDLE:
        s->flags = flags;
        s->state = TG_L_PRESS;
        s->t0 = t;
        s->hn = 0;
        s->held_first = s->tapped_second = 0;
        track(s, x, y, t);
        emit(out, TG_A_CURSOR, id, 0, x, y, 0);
        break;
    case TG_L_PRESS:
        two_begin(s, t);
        break;
    case TG_L_HELD:
        s->held_first = 1;
        two_begin(s, t);
        break;
    case TG_L_PAN:
        gesture_stop(out, SHZ_GID_PAN, 0, s->px, s->py, 0);
        s->no_tap = 1;
        two_begin(s, t);
        break;
    default:
        break;                              /* a drag keeps going with its first finger */
    }
}

static void pan_to(tg_legacy_t *s, int32_t x, int32_t y, uint32_t t, uint32_t flags, tg_actions_t *out, uint64_t arg)
{
    s->px = x; s->py = y;
    track(s, x, y, t);
    gesture(out, SHZ_GID_PAN, flags, x, y, arg);
}

static void two_move(tg_legacy_t *s, uint32_t t, tg_actions_t *out)
{
    const int32_t d = dist2f(s), cx = (s->f[0].x + s->f[1].x) / 2, cy = (s->f[0].y + s->f[1].y) / 2;
    int32_t turn = tg_atan2_mrad(s->f[0].y - s->f[1].y, s->f[1].x - s->f[0].x) - s->a0;
    if (turn > 3142) turn -= 6283;
    if (turn < -3142) turn += 6283;
    if (!s->kind) {
        /* contacts are reported one at a time: judge only once both have moved, or one has moved far on its own */
        const int32_t m0 = tg_abs(s->f[0].x - s->f[0].x0) + tg_abs(s->f[0].y - s->f[0].y0);
        const int32_t m1 = tg_abs(s->f[1].x - s->f[1].x0) + tg_abs(s->f[1].y - s->f[1].y0);
        if ((m0 <= s->cfg.slop / 2 || m1 <= s->cfg.slop / 2) && m0 <= s->cfg.slop * 4 && m1 <= s->cfg.slop * 4) return;
        if (!(s->flags & TG_F_NOZOOM) && tg_abs(d - s->d0) > s->cfg.slop * 2) {
            s->kind = SHZ_GID_ZOOM;
            gesture_start(out, SHZ_GID_ZOOM, s->c0x, s->c0y, (uint64_t)s->d0);
        } else if (!(s->flags & TG_F_NOROTATE) && d >= s->cfg.slop * 4 && tg_abs(turn) > 200) {
            s->kind = SHZ_GID_ROTATE;
            gesture_start(out, SHZ_GID_ROTATE, s->c0x, s->c0y, angle_arg(0));
        } else if (!(s->flags & TG_F_NOPAN) && (tg_abs(cx - s->c0x) > s->cfg.slop || tg_abs(cy - s->c0y) > s->cfg.slop)) {
            s->kind = SHZ_GID_PAN;
            s->hn = 0;
            gesture_start(out, SHZ_GID_PAN, s->c0x, s->c0y, (uint64_t)d);
            s->px = s->c0x; s->py = s->c0y;
            track(s, s->c0x, s->c0y, s->t0);
        } else
            return;
    }
    if (s->kind == SHZ_GID_ZOOM) { s->px = cx; s->py = cy; gesture(out, SHZ_GID_ZOOM, 0, cx, cy, (uint64_t)d); }
    else if (s->kind == SHZ_GID_ROTATE) { s->px = cx; s->py = cy; gesture(out, SHZ_GID_ROTATE, 0, cx, cy, angle_arg(turn)); }
    else pan_to(s, cx, cy, t, 0, out, (uint64_t)d);
}

void tg_legacy_move(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out)
{
    tg_finger_t *f = find(s->f, 2, id);
    int far;
    if (!f) return;
    f->x = x; f->y = y;
    far = tg_abs(x - f->x0) > s->cfg.slop || tg_abs(y - f->y0) > s->cfg.slop;
    switch (s->state) {
    case TG_L_PRESS:
        if (!far) return;
        if (s->flags & TG_F_DRAG) {
            s->state = TG_L_DRAG;
            emit(out, TG_A_LDOWN, id, 0, f->x0, f->y0, 0);
            emit(out, TG_A_MOVE, id, 0, x, y, 0);
        } else {
            s->state = TG_L_PAN;
            gesture_start(out, SHZ_GID_PAN, f->x0, f->y0, 0);
            s->px = f->x0; s->py = f->y0;
            pan_to(s, x, y, t, 0, out, 0);
        }
        break;
    case TG_L_HELD:
        if (!far) return;
        s->state = TG_L_DRAG;
        emit(out, TG_A_LDOWN, id, 0, f->x0, f->y0, 0);
        emit(out, TG_A_MOVE, id, 0, x, y, 0);
        break;
    case TG_L_DRAG:
        if (f == &s->f[0]) emit(out, TG_A_MOVE, id, 0, x, y, 0);
        break;
    case TG_L_PAN:
        pan_to(s, x, y, t, 0, out, 0);
        break;
    case TG_L_TWO:
        if (s->f[0].used && s->f[1].used) two_move(s, t, out);
        break;
    default:
        break;
    }
}

static void finish_two(tg_legacy_t *s, tg_finger_t *lifted, uint32_t t, tg_actions_t *out)
{
    const int32_t cx = (s->f[0].x + s->f[1].x) / 2, cy = (s->f[0].y + s->f[1].y) / 2;
    if (s->kind) {
        uint64_t arg = 0;
        if (s->kind == SHZ_GID_ZOOM) arg = (uint64_t)dist2f(s);
        else if (s->kind == SHZ_GID_ROTATE) arg = angle_arg(tg_atan2_mrad(s->f[0].y - s->f[1].y, s->f[1].x - s->f[0].x) - s->a0);
        gesture_stop(out, s->kind, 0, s->px, s->py, arg);
    } else if (s->held_first && lifted == &s->f[1] && t - lifted->t0 < 300) {
        const uint64_t off = (uint32_t)(uint16_t)(s->f[1].x - s->f[0].x) | ((uint32_t)(uint16_t)(s->f[1].y - s->f[0].y) << 16);
        gesture(out, SHZ_GID_BEGIN, SHZ_GF_BEGIN, s->f[0].x, s->f[0].y, 0);
        gesture_stop(out, SHZ_GID_PRESSANDTAP, SHZ_GF_BEGIN, s->f[0].x, s->f[0].y, off);
    } else if (!s->no_tap && t - s->t0 < 300) {
        gesture(out, SHZ_GID_BEGIN, SHZ_GF_BEGIN, cx, cy, 0);
        gesture_stop(out, SHZ_GID_TWOFINGERTAP, SHZ_GF_BEGIN, cx, cy, (uint64_t)dist2f(s));
    }
    s->kind = 0;
    s->state = TG_L_WAIT;
}

void tg_legacy_up(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out)
{
    tg_finger_t *f = find(s->f, 2, id);
    if (!f) { if (s->n > 0) --s->n; if (!s->n && s->state == TG_L_WAIT) s->state = TG_L_IDLE; return; }
    f->x = x; f->y = y;
    switch (s->state) {
    case TG_L_PRESS:
        if (!s->no_tap) {
            emit(out, TG_A_LDOWN, id, 0, f->x0, f->y0, 0);
            emit(out, TG_A_LUP, id, 0, f->x0, f->y0, 0);
        }
        s->state = TG_L_IDLE;
        break;
    case TG_L_HELD:
        emit(out, TG_A_RDOWN, id, 0, f->x0, f->y0, 0);
        emit(out, TG_A_RUP, id, 0, f->x0, f->y0, 0);
        s->state = TG_L_IDLE;
        break;
    case TG_L_DRAG:
        if (f == &s->f[0]) {
            emit(out, TG_A_LUP, id, 0, x, y, 0);
            s->state = TG_L_WAIT;
        }
        break;
    case TG_L_PAN:
        track(s, x, y, t);
        velocity(s, t);
        if (tg_abs(s->vx) > 96 || tg_abs(s->vy) > 96) {
            s->state = TG_L_INERTIA;
            s->fx = s->px * 256; s->fy = s->py * 256;
            s->itick = t;
        } else {
            gesture_stop(out, SHZ_GID_PAN, 0, x, y, 0);
            s->state = TG_L_IDLE;
        }
        break;
    case TG_L_TWO:
        if (s->f[0].used && s->f[1].used) finish_two(s, f, t, out);
        break;
    default:
        break;
    }
    f->used = 0;
    if (s->n > 0) --s->n;
    if (!s->n && s->state == TG_L_WAIT) s->state = TG_L_IDLE;
}

void tg_legacy_cancel(tg_legacy_t *s, tg_actions_t *out)
{
    switch (s->state) {
    case TG_L_DRAG: emit(out, TG_A_LUP, s->f[0].id, 0, s->f[0].x, s->f[0].y, 0); break;
    case TG_L_PAN: gesture_stop(out, SHZ_GID_PAN, 0, s->px, s->py, 0); break;
    case TG_L_INERTIA: gesture_stop(out, SHZ_GID_PAN, SHZ_GF_INERTIA, s->px, s->py, 0); break;
    case TG_L_TWO: if (s->kind) gesture_stop(out, s->kind, 0, s->px, s->py, 0); break;
    default: break;
    }
    s->state = TG_L_IDLE;
    s->n = 0;
    s->kind = 0;
    s->f[0].used = s->f[1].used = 0;
}

void tg_legacy_tick(tg_legacy_t *s, uint32_t t, tg_actions_t *out)
{
    if (s->state == TG_L_PRESS && t - s->t0 >= s->cfg.hold_ms) {
        s->state = TG_L_HELD;
        emit(out, TG_A_HOLD, s->f[0].id, 0, s->f[0].x0, s->f[0].y0, 0);
        return;
    }
    if (s->state == TG_L_INERTIA) {
        uint32_t dt = t - s->itick;
        int32_t x, y;
        if (dt > 100) dt = 100;
        s->itick = t;
        while (dt--) {                                  /* 0.996 per millisecond: most of the way in half a second */
            s->fx += s->vx;
            s->fy += s->vy;
            s->vx -= s->vx / 256 + (s->vx > 0) - (s->vx < 0);
            s->vy -= s->vy / 256 + (s->vy > 0) - (s->vy < 0);
        }
        x = s->fx / 256;
        y = s->fy / 256;
        if (tg_abs(s->vx) < 16 && tg_abs(s->vy) < 16) {
            s->px = x; s->py = y;
            gesture_stop(out, SHZ_GID_PAN, SHZ_GF_INERTIA, x, y, 0);
            s->state = TG_L_IDLE;
        } else if (x != s->px || y != s->py) {
            s->px = x; s->py = y;
            gesture(out, SHZ_GID_PAN, SHZ_GF_INERTIA, x, y, 0);
        }
    }
}
