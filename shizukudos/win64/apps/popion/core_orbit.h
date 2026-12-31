/* SPDX-License-Identifier: GPL-2.0-only
 * 궤도 도약: one button. The probe circles a planet; let go and it flies along the tangent until another planet's
 * gravity catches it. A dark tide rises from below, so waiting is not free. */
#ifndef PG_CORE_ORBIT_H
#define PG_CORE_ORBIT_H
#include "pg_core.h"

#define OR_PLANETS 12

typedef struct or_planet { float x, y, r, orbit; int index, star, visited; } or_planet;

typedef struct or_game {
    pg_status st;
    pg_rng rng;
    int difficulty;
    or_planet p[OR_PLANETS];              /* ring buffer, index ascending */
    int made, at, flying, from;
    float x, y, vx, vy, angle, spin, camera, tide, flight_t;
} or_game;

static inline or_planet *or_get(or_game *g, int index) { return &g->p[index % OR_PLANETS]; }

static inline void or_make(or_game *g)
{
    int i = g->made++;
    or_planet *p = or_get(g, i), *prev = i ? or_get(g, i - 1) : 0;
    float hard = pg_min(1.0f, (float)i / 40.0f) + (g->difficulty == PG_HARD ? 0.3f : g->difficulty == PG_EASY ? -0.25f : 0);
    p->index = i;
    p->visited = 0;
    p->r = pg_frand(&g->rng, 20, 34) - hard * 6.0f;
    p->orbit = p->r + 30.0f;
    if (!prev) {
        p->x = PG_W / 2;
        p->y = 400;
    } else {
        float side = pg_range(&g->rng, 2) ? 1.0f : -1.0f, dx = side * pg_frand(&g->rng, 90, 240);
        if (prev->x + dx < 130 || prev->x + dx > PG_W - 130) dx = -dx;
        p->x = prev->x + dx;
        p->y = prev->y - pg_frand(&g->rng, 120, 170) - hard * 25.0f;
    }
    p->star = prev && pg_range(&g->rng, 3) == 0;
}

static inline void or_start(or_game *g, uint32_t seed, int difficulty)
{
    __builtin_memset(g, 0, sizeof *g);
    pg_seed(&g->rng, seed);
    g->difficulty = difficulty;
    g->st.lives = 1;
    g->st.level = 1;
    while (g->made < 8) or_make(g);
    g->angle = PG_PI / 2;
    g->spin = difficulty == PG_EASY ? 2.6f : difficulty == PG_HARD ? 4.0f : 3.2f;
    g->x = g->p[0].x + pg_cos(g->angle) * g->p[0].orbit;
    g->y = g->p[0].y + pg_sin(g->angle) * g->p[0].orbit;
    g->p[0].visited = 1;
    g->tide = 640;
}

/* gravity reach: how close the probe must pass to be caught */
static inline float or_reach(const or_game *g, const or_planet *p)
{
    return p->orbit + (g->difficulty == PG_EASY ? 26.0f : g->difficulty == PG_HARD ? 8.0f : 16.0f);
}

static inline void or_lose(or_game *g, pg_events *ev)
{
    g->st.over = 1;
    g->st.lives = 0;
    pg_emit(ev, PG_EV_OVER, g->x, g->y - g->camera, 0xFF5A5F, 0);
}

static inline void or_step(or_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int i;
    float target;
    if (g->st.over) return;
    if (!g->flying) {
        or_planet *p = or_get(g, g->at);
        g->angle += g->spin * dt;
        if (g->angle > 2 * PG_PI) g->angle -= 2 * PG_PI;
        if (g->angle < 0) g->angle += 2 * PG_PI;
        g->x = p->x + pg_cos(g->angle) * p->orbit;
        g->y = p->y + pg_sin(g->angle) * p->orbit;
        if (in->p_action || in->p_up || in->pointer_pressed) {
            float speed = 520.0f, dir = g->spin > 0 ? 1.0f : -1.0f;
            g->flying = 1;
            g->from = g->at;
            g->flight_t = 0;
            g->vx = -pg_sin(g->angle) * speed * dir;
            g->vy = pg_cos(g->angle) * speed * dir;
            pg_emit(ev, PG_EV_JUMP, g->x, g->y - g->camera, 0xFFFFFF, 0);
        }
    } else {
        int steps = 4, s;
        g->flight_t += dt;
        for (s = 0; s < steps && g->flying; ++s) {
            g->x += g->vx * dt / steps;
            g->y += g->vy * dt / steps;
            if (g->x < 8) { g->x = 8; g->vx = pg_abs(g->vx); pg_emit(ev, PG_EV_BOUNCE, g->x, g->y - g->camera, 0x7DD3FC, 0); }
            if (g->x > PG_W - 8) { g->x = PG_W - 8; g->vx = -pg_abs(g->vx); pg_emit(ev, PG_EV_BOUNCE, g->x, g->y - g->camera, 0x7DD3FC, 0); }
            for (i = g->made - OR_PLANETS > 0 ? g->made - OR_PLANETS : 0; i < g->made; ++i) {
                or_planet *p = or_get(g, i);
                float dx, dy, reach;
                if (i == g->from && g->flight_t < 0.35f) continue;
                dx = g->x - p->x;
                dy = g->y - p->y;
                reach = or_reach(g, p);
                if (dx * dx + dy * dy <= reach * reach) {
                    float d = pg_sqrt(dx * dx + dy * dy);
                    /* keep turning the way the probe was passing */
                    float cross = dx * g->vy - dy * g->vx, speed = pg_abs(g->spin);
                    g->angle = 0;
                    /* atan2 by bisection of the circle: enough for an orbit angle and needs no libm extra */
                    {
                        float best = -2, a;
                        for (a = 0; a < 2 * PG_PI; a += 0.03f) {
                            float dot = d > 0 ? (pg_cos(a) * dx + pg_sin(a) * dy) / d : 1;
                            if (dot > best) { best = dot; g->angle = a; }
                        }
                    }
                    g->spin = cross >= 0 ? speed : -speed;
                    g->flying = 0;
                    g->at = i;
                    if (!p->visited) {
                        int gained = i - g->from > 0 ? i - g->from : 1;
                        p->visited = 1;
                        g->st.score += 10 * gained;
                        ++g->st.combo;
                        if (g->st.combo > g->st.best_combo) g->st.best_combo = g->st.combo;
                        if (gained > 1) g->st.score += 20 * (gained - 1);
                        if (p->star) {
                            p->star = 0;
                            g->st.score += 25;
                            pg_emit(ev, PG_EV_COIN, p->x, p->y - g->camera, 0xFFE066, 25);
                        }
                        g->st.level = 1 + i / 10;
                        g->spin *= 1.008f;
                        if (i % 10 == 0) pg_emit(ev, PG_EV_LEVEL, p->x, p->y - g->camera, 0x7CFFB2, g->st.level);
                    }
                    pg_emit(ev, PG_EV_CAPTURE, g->x, g->y - g->camera, 0x7CFFB2, i);
                    while (g->made < i + 7) or_make(g);
                    break;
                }
            }
        }
        if (g->flying) {
            float screen_y = g->y - g->camera;
            if (screen_y > PG_H + 30 || screen_y < -260 || g->flight_t > 3.0f) or_lose(g, ev);
        }
    }
    /* the camera follows upwards only */
    target = or_get(g, g->at)->y - 370.0f;
    if (target < g->camera) g->camera += (target - g->camera) * pg_min(1.0f, 5.0f * dt);
    if (g->at > 0 || g->flying) {
        float rise = (g->difficulty == PG_EASY ? 14.0f : g->difficulty == PG_HARD ? 34.0f : 22.0f) + (float)g->at * 0.6f;
        g->tide -= pg_min(rise, 70.0f) * dt;
    }
    if (g->tide > g->camera + PG_H + 90) g->tide = g->camera + PG_H + 90;
    if (!g->st.over && g->y > g->tide) or_lose(g, ev);
}

#endif
