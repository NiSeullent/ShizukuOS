/* SPDX-License-Identifier: GPL-2.0-only
 * Touch recognition, free of kernel and OS headers so that tests/test_touch_gesture.c runs it on the host.
 *
 * Two independent state machines:
 *   tg_filter   sees every contact of the screen and decides which of them belong to applications. It keeps the system
 *               gestures for itself: swipes that start at a screen edge and three or more fingers.
 *   tg_legacy   sees only the contacts an application did not consume as pointer or touch messages, and turns them into
 *               what a mouse-era program understands: click, right click (press and hold), drag, scroll with momentum,
 *               pinch, rotate, two-finger tap, press and tap.
 * Both only append actions to a caller-owned list; they never call out. Coordinates are screen pixels, times are
 * milliseconds. */
#ifndef SHZ_TOUCH_GESTURE_H
#define SHZ_TOUCH_GESTURE_H
#include <stdint.h>

#define TG_MAX_CONTACTS 10
#define TG_MAX_ACTIONS 32

typedef struct {
    int32_t screen_w, screen_h;
    int32_t slop;               /* travel that turns a press into a movement */
    int32_t edge;               /* width of the band at each screen edge */
    int32_t swipe;              /* inward travel that makes an edge swipe */
    int32_t multi;              /* travel of the centroid that makes a three/four finger swipe */
    uint32_t hold_ms;           /* press and hold */
    uint32_t edge_ms;           /* a contact resting in the edge band this long belongs to the application */
} tg_config_t;

enum { TG_EDGE_NONE, TG_EDGE_LEFT, TG_EDGE_RIGHT, TG_EDGE_TOP, TG_EDGE_BOTTOM };

enum {
    TG_A_NONE,
    /* filter -> application */
    TG_A_DOWN, TG_A_UPDATE, TG_A_UP, TG_A_CANCEL,
    /* filter -> system (id = SHZ_SYSG_*, arg = finger count) */
    TG_A_SYSTEM,
    /* legacy -> mouse */
    TG_A_CURSOR, TG_A_LDOWN, TG_A_MOVE, TG_A_LUP, TG_A_RDOWN, TG_A_RUP,
    TG_A_HOLD,                  /* press and hold reached (visual feedback) */
    /* legacy -> WM_GESTURE (id = GID_*, flags = GF_*) */
    TG_A_GESTURE
};

typedef struct {
    int type;
    uint32_t id;                /* contact id, system gesture or GID_* */
    uint32_t flags;             /* GF_* */
    int32_t x, y;
    uint64_t arg;               /* GID_PAN/ZOOM: distance; GID_ROTATE: angle argument; PRESSANDTAP: offset */
    int32_t vx, vy;             /* inertia: pixels per 100 ms */
} tg_action_t;

typedef struct {
    int n, dropped;
    tg_action_t a[TG_MAX_ACTIONS];
} tg_actions_t;

typedef struct {
    uint32_t id;
    uint8_t used, state, edge, pad;
    int32_t x0, y0, x, y;
    uint32_t t0;
} tg_finger_t;

typedef struct {
    tg_config_t cfg;
    tg_finger_t f[TG_MAX_CONTACTS];
    /* multi finger gesture */
    int multi, fired, peak;
    int32_t cx0, cy0, spread0;
    uint32_t mt0;
    int moved;
} tg_filter_t;

enum { TG_L_IDLE, TG_L_PRESS, TG_L_HELD, TG_L_DRAG, TG_L_PAN, TG_L_TWO, TG_L_INERTIA, TG_L_WAIT };

/* what the contacts' target allows */
#define TG_F_DRAG 1u            /* movement drags (window frames, programs that block panning) */
#define TG_F_NOZOOM 2u
#define TG_F_NOROTATE 4u
#define TG_F_NOPAN 8u           /* two-finger pan is not wanted either */

typedef struct {
    tg_config_t cfg;
    int state;
    uint32_t flags;
    int n;                      /* contacts down */
    tg_finger_t f[2];
    uint32_t t0;
    int no_tap;                 /* the touch that stopped a scroll does not click */
    /* two fingers */
    uint32_t kind;              /* 0 undecided, else GID_* */
    int32_t d0, a0, c0x, c0y;
    int held_first, tapped_second;
    /* velocity and momentum */
    int32_t px, py;             /* last reported pan position */
    int32_t hx[8], hy[8];
    uint32_t ht[8];
    int hn;
    int32_t vx, vy;             /* pixels per ms, 8.8 fixed point */
    int32_t fx, fy;             /* momentum position, 8 fraction bits */
    uint32_t itick;
} tg_legacy_t;

void tg_config_default(tg_config_t *c, int32_t w, int32_t h, uint32_t dpi);

void tg_filter_init(tg_filter_t *s, const tg_config_t *c);
void tg_filter_down(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out);
void tg_filter_move(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out);
void tg_filter_up(tg_filter_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out);
void tg_filter_tick(tg_filter_t *s, uint32_t t, tg_actions_t *out);

void tg_legacy_init(tg_legacy_t *s, const tg_config_t *c);
void tg_legacy_down(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, uint32_t flags, tg_actions_t *out);
void tg_legacy_move(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out);
void tg_legacy_up(tg_legacy_t *s, uint32_t id, int32_t x, int32_t y, uint32_t t, tg_actions_t *out);
void tg_legacy_cancel(tg_legacy_t *s, tg_actions_t *out);     /* release whatever is held, without clicking */
void tg_legacy_tick(tg_legacy_t *s, uint32_t t, tg_actions_t *out);

static inline void tg_actions_reset(tg_actions_t *a) { a->n = a->dropped = 0; }
int32_t tg_isqrt(int64_t v);
int32_t tg_atan2_mrad(int32_t y, int32_t x);                  /* -3142 .. 3142 */
#endif
