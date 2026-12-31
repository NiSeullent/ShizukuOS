/* SPDX-License-Identifier: GPL-2.0-only
 * Popion: what every built-in game shares. The game rules live in core_*.h and use only this header and libm, so
 * tests/test_popion.c runs them on the build machine. A game reads pg_input, advances by one fixed step and reports
 * what happened as events; drawing and sound are the application's business. */
#ifndef PG_CORE_H
#define PG_CORE_H
#include <stdint.h>

#define PG_W 960.0f                  /* logical playfield */
#define PG_H 540.0f
#define PG_DT (1.0f / 60.0f)         /* one simulation step */

double sin(double);
double cos(double);

#define PG_PI 3.14159265f
static inline float pg_sin(float a) { return (float)sin((double)a); }
static inline float pg_cos(float a) { return (float)cos((double)a); }
static inline float pg_sqrt(float v) { return v > 0 ? __builtin_sqrtf(v) : 0.0f; }
static inline float pg_abs(float v) { return v < 0 ? -v : v; }
static inline float pg_clamp(float v, float lo, float hi) { return v < lo ? lo : v > hi ? hi : v; }
static inline float pg_min(float a, float b) { return a < b ? a : b; }
static inline float pg_max(float a, float b) { return a > b ? a : b; }

enum { PG_EASY, PG_NORMAL, PG_HARD, PG_DIFFICULTIES };
enum { PG_PRISM, PG_STAR, PG_ORBIT, PG_JELLY, PG_NEON, PG_BEAT, PG_GAMES };

typedef struct pg_input {
    int left, right, up, down, action, alt;                 /* held */
    int p_left, p_right, p_up, p_down, p_action, p_alt;     /* pressed since the last step */
    float px, py;                                           /* pointer, logical units */
    int pointer_down, pointer_pressed, pointer_released, pointer_moved;
    int lane_pressed[4], lane_held[4];                      /* rhythm lanes */
    int song_ms;                                            /* position of the playing song */
} pg_input;

/* The edges are delivered to one step only. */
static inline void pg_input_consume(pg_input *in)
{
    int i;
    in->p_left = in->p_right = in->p_up = in->p_down = in->p_action = in->p_alt = 0;
    in->pointer_pressed = in->pointer_released = in->pointer_moved = 0;
    for (i = 0; i < 4; ++i) in->lane_pressed[i] = 0;
}

enum {
    PG_EV_BOUNCE = 1, PG_EV_BREAK, PG_EV_POWERUP, PG_EV_SHOOT, PG_EV_EXPLODE, PG_EV_HURT, PG_EV_JUMP,
    PG_EV_CAPTURE, PG_EV_COIN, PG_EV_MATCH, PG_EV_SWAP, PG_EV_REFUSED, PG_EV_LEVEL, PG_EV_OVER, PG_EV_WIN,
    PG_EV_PERFECT, PG_EV_GOOD, PG_EV_MISS, PG_EV_BOSS
};

typedef struct pg_event { int type, value; float x, y; uint32_t color; } pg_event;
#define PG_MAX_EVENTS 96
typedef struct pg_events { pg_event e[PG_MAX_EVENTS]; int n; } pg_events;

static inline void pg_emit(pg_events *ev, int type, float x, float y, uint32_t color, int value)
{
    pg_event *e;
    if (!ev || ev->n >= PG_MAX_EVENTS) return;
    e = &ev->e[ev->n++];
    e->type = type;
    e->x = x;
    e->y = y;
    e->color = color;
    e->value = value;
}

typedef struct pg_rng { uint32_t s; } pg_rng;
static inline void pg_seed(pg_rng *r, uint32_t s) { r->s = s ? s : 0x9E3779B9u; }
static inline uint32_t pg_rand(pg_rng *r)
{
    r->s ^= r->s << 13;
    r->s ^= r->s >> 17;
    r->s ^= r->s << 5;
    return r->s;
}
static inline int pg_range(pg_rng *r, int n) { return n > 0 ? (int)(pg_rand(r) % (uint32_t)n) : 0; }
static inline float pg_frand(pg_rng *r, float lo, float hi)
{
    return lo + (hi - lo) * (float)(pg_rand(r) >> 8) / 16777216.0f;
}

/* What the application shows and records for any game. */
typedef struct pg_status {
    int score, level, lives, combo, best_combo;
    int over, won;
} pg_status;

#endif
