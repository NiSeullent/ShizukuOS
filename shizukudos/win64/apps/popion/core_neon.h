/* SPDX-License-Identifier: GPL-2.0-only
 * 네온 러너: an endless run over a night city. Jump (twice) over barriers, slide under drones, mind the gaps. */
#ifndef PG_CORE_NEON_H
#define PG_CORE_NEON_H
#include "pg_core.h"

#define NE_GROUND 420.0f
#define NE_X 170.0f
#define NE_W 30.0f
#define NE_H 52.0f
#define NE_SLIDE_H 26.0f
#define NE_THINGS 16

enum { NE_BARRIER = 1, NE_DRONE, NE_GAP, NE_COIN };

typedef struct ne_thing { float x, y, w, h; int kind; } ne_thing;

typedef struct ne_game {
    pg_status st;                         /* level: speed step */
    pg_rng rng;
    int difficulty, jumps, on_ground, sliding, coins;
    float y, vy, speed, distance, next, slide_t, coyote;
    ne_thing t[NE_THINGS];
} ne_game;

static inline void ne_start(ne_game *g, uint32_t seed, int difficulty)
{
    __builtin_memset(g, 0, sizeof *g);
    pg_seed(&g->rng, seed);
    g->difficulty = difficulty;
    g->y = NE_GROUND;
    g->on_ground = 1;
    g->st.lives = difficulty == PG_EASY ? 3 : 1;
    g->st.level = 1;
    g->speed = difficulty == PG_EASY ? 290.0f : difficulty == PG_HARD ? 410.0f : 340.0f;
    g->next = 500;
}

static inline ne_thing *ne_add(ne_game *g, int kind, float x, float y, float w, float h)
{
    int i;
    for (i = 0; i < NE_THINGS; ++i)
        if (!g->t[i].kind) {
            g->t[i].kind = kind;
            g->t[i].x = x;
            g->t[i].y = y;
            g->t[i].w = w;
            g->t[i].h = h;
            return &g->t[i];
        }
    return 0;
}

/* One obstacle pattern past the right edge. Spacing grows with speed so every pattern can be cleared. */
static inline void ne_spawn(ne_game *g)
{
    float x = PG_W + 40;
    int roll = pg_range(&g->rng, 100), i;
    if (roll < 34) {
        float h = pg_frand(&g->rng, 34, 62);
        ne_add(g, NE_BARRIER, x, NE_GROUND - h, 26, h);
        for (i = 0; i < 3; ++i) ne_add(g, NE_COIN, x - 40 + i * 44.0f, NE_GROUND - h - 50 - (i == 1 ? 22 : 0), 16, 16);
    } else if (roll < 58) {
        ne_add(g, NE_DRONE, x, NE_GROUND - 66, 46, 28);          /* too high to hop at a run: slide under it */
        ne_add(g, NE_COIN, x + 14, NE_GROUND - 22, 16, 16);
    } else if (roll < 76) {
        ne_add(g, NE_GAP, x, NE_GROUND, pg_frand(&g->rng, 80, 80 + g->speed * 0.22f), 200);
    } else {
        for (i = 0; i < 4; ++i) ne_add(g, NE_COIN, x + i * 34.0f, NE_GROUND - 40, 16, 16);
    }
    g->next = g->speed * pg_frand(&g->rng, g->difficulty == PG_HARD ? 0.85f : 1.05f, 1.65f);
}

static inline void ne_crash(ne_game *g, ne_thing *t, pg_events *ev)
{
    int i;
    --g->st.lives;
    g->st.combo = 0;
    pg_emit(ev, PG_EV_HURT, NE_X, g->y - 20, 0xFF5A5F, g->st.lives);
    if (g->st.lives <= 0) {
        g->st.lives = 0;
        g->st.over = 1;
        pg_emit(ev, PG_EV_OVER, NE_X, g->y - 20, 0xFF5A5F, 0);
        return;
    }
    for (i = 0; i < NE_THINGS; ++i)                      /* a spare life clears the way */
        if (&g->t[i] == t || g->t[i].x < NE_X + 320) g->t[i].kind = 0;
    g->y = NE_GROUND;
    g->vy = 0;
    g->on_ground = 1;
}

static inline void ne_step(ne_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int i, over_gap = 0, want_jump, want_slide;
    float h, move;
    if (g->st.over) return;
    want_jump = in->p_action || in->p_up || (in->pointer_pressed && in->py < PG_H * 0.66f);
    want_slide = in->down || (in->pointer_down && in->py >= PG_H * 0.66f);
    if (want_jump && (g->on_ground || g->coyote > 0 || g->jumps < 2)) {
        g->jumps = (g->on_ground || g->coyote > 0) ? 1 : 2;
        g->vy = g->jumps == 1 ? -640.0f : -540.0f;
        g->on_ground = 0;
        g->coyote = 0;
        pg_emit(ev, PG_EV_JUMP, NE_X, g->y, 0x7DD3FC, g->jumps);
    }
    g->sliding = want_slide && g->on_ground;
    if (want_slide && !g->on_ground) g->vy += 2600.0f * dt;              /* dive */
    g->vy += 1750.0f * dt;
    g->y += g->vy * dt;
    move = g->speed * dt;
    g->distance += move;
    g->speed += (g->difficulty == PG_HARD ? 7.0f : 4.5f) * dt;
    if (g->speed > 720) g->speed = 720;
    g->st.level = 1 + (int)(g->distance / 6000.0f);
    g->next -= move;
    if (g->next <= 0) ne_spawn(g);

    for (i = 0; i < NE_THINGS; ++i) {
        ne_thing *t = &g->t[i];
        if (!t->kind) continue;
        t->x -= move;
        if (t->x + t->w < -20) { t->kind = 0; continue; }
        if (t->kind == NE_GAP && NE_X > t->x + 6 && NE_X + NE_W < t->x + t->w + 18) over_gap = 1;
    }
    if (g->y >= NE_GROUND && !over_gap) {
        if (g->y > NE_GROUND + 30) {                     /* came up against the far edge */
            ne_crash(g, 0, ev);
            return;
        }
        g->y = NE_GROUND;
        g->vy = 0;
        g->on_ground = 1;
        g->jumps = 0;
        g->coyote = 0.09f;
    } else {
        if (g->on_ground) g->on_ground = 0, g->jumps = 1;
        if (g->coyote > 0) g->coyote -= dt;
    }
    if (g->y > PG_H + 40) { ne_crash(g, 0, ev); return; }

    h = g->sliding ? NE_SLIDE_H : NE_H;
    for (i = 0; i < NE_THINGS; ++i) {
        ne_thing *t = &g->t[i];
        if (!t->kind || t->kind == NE_GAP) continue;
        if (NE_X + NE_W - 5 < t->x || NE_X + 5 > t->x + t->w || g->y < t->y || g->y - h > t->y + t->h) continue;
        if (t->kind == NE_COIN) {
            t->kind = 0;
            ++g->coins;
            ++g->st.combo;
            if (g->st.combo > g->st.best_combo) g->st.best_combo = g->st.combo;
            pg_emit(ev, PG_EV_COIN, t->x, t->y, 0xFFE066, g->coins);
        } else {
            ne_crash(g, t, ev);
            return;
        }
    }
    g->st.score = (int)(g->distance / 20.0f) + g->coins * 25;
}

#endif
