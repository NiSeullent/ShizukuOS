/* SPDX-License-Identifier: GPL-2.0-only
 * 프리즘 브레이커: a ball, a paddle and walls of glass prisms, with falling power-ups. */
#ifndef PG_CORE_PRISM_H
#define PG_CORE_PRISM_H
#include "pg_core.h"

#define PR_COLS 12
#define PR_ROWS 8
#define PR_BW 72.0f
#define PR_BH 24.0f
#define PR_GAP 5.0f
#define PR_LEFT ((PG_W - (PR_COLS * (PR_BW + PR_GAP) - PR_GAP)) / 2.0f)
#define PR_TOP 74.0f
#define PR_PADDLE_Y 500.0f
#define PR_PADDLE_H 14.0f
#define PR_BALL_R 8.0f
#define PR_MAX_BALLS 12
#define PR_MAX_DROPS 8
#define PR_STEEL 9
#define PR_LEVELS 8

enum { PR_DROP_WIDE = 1, PR_DROP_MULTI, PR_DROP_SLOW, PR_DROP_FIRE, PR_DROP_LIFE };

typedef struct pr_ball { float x, y, vx, vy; int live, stuck; } pr_ball;
typedef struct pr_drop { float x, y; int kind; } pr_drop;

typedef struct pr_game {
    pg_status st;
    pg_rng rng;
    int difficulty;
    uint8_t brick[PR_ROWS][PR_COLS];      /* hit points, PR_STEEL: unbreakable, 0: none */
    pr_ball ball[PR_MAX_BALLS];
    pr_drop drop[PR_MAX_DROPS];
    float paddle_x, paddle_w, speed;
    float wide_t, slow_t, fire_t, banner_t;
    int left;                             /* breakable bricks still standing */
} pr_game;

/* '1'..'3' hit points, '#' steel, '.' empty */
static const char *const pr_layout[PR_LEVELS][PR_ROWS] = {
    {"............", "111111111111", "111111111111", "222222222222", "111111111111", "............", "............", "............"},
    {".....22.....", "....2112....", "...211112...", "..21111112..", ".2111111112.", "211111111112", "............", "............"},
    {"222..11..222", "212..11..212", "222..11..222", "............", "111..33..111", "111..33..111", "............", "............"},
    {"121212121212", "212121212121", "121212121212", "............", "##..####..##", "111111111111", "............", "............"},
    {"..3333333...", ".32222222 3.", "32111111123.", "32111111123.", ".322222223..", "..3333333...", "............", "............"},
    {"1..1..1..1..", "11.11.11.11.", "111111111111", "#2#2#2#2#2#2", "222222222222", "............", "1.1.1.1.1.1.", "............"},
    {"333333333333", "#..........#", "#.11111111.#", "#.12222221.#", "#.11111111.#", "#..........#", "222222222222", "............"},
    {"3.3.3.3.3.3.", ".3.3.3.3.3.3", "2.2.2.2.2.2.", ".2.2.2.2.2.2", "1.1.1.1.1.1.", ".1.1.1.1.1.1", "##..##..##..", "............"},
};

static inline void pr_brick_rect(int r, int c, float *x, float *y)
{
    *x = PR_LEFT + c * (PR_BW + PR_GAP);
    *y = PR_TOP + r * (PR_BH + PR_GAP);
}

static inline void pr_stick(pr_game *g)
{
    int i;
    for (i = 0; i < PR_MAX_BALLS; ++i) g->ball[i].live = 0;
    for (i = 0; i < PR_MAX_DROPS; ++i) g->drop[i].kind = 0;
    g->ball[0].live = g->ball[0].stuck = 1;
    g->ball[0].x = g->paddle_x;
    g->ball[0].y = PR_PADDLE_Y - PR_BALL_R - 1;
    g->ball[0].vx = g->ball[0].vy = 0;
    g->wide_t = g->slow_t = g->fire_t = 0;
}

static inline void pr_load_level(pr_game *g, int level)
{
    const char *const *rows = pr_layout[(level - 1) % PR_LEVELS];
    int r, c;
    g->left = 0;
    for (r = 0; r < PR_ROWS; ++r)
        for (c = 0; c < PR_COLS; ++c) {
            char k = rows[r][c];
            uint8_t hp = k == '#' ? PR_STEEL : (k >= '1' && k <= '3') ? (uint8_t)(k - '0') : 0;
            g->brick[r][c] = hp;
            if (hp && hp != PR_STEEL) ++g->left;
        }
    g->st.level = level;
    g->speed = (g->difficulty == PG_EASY ? 310.0f : g->difficulty == PG_HARD ? 430.0f : 370.0f) + (level - 1) * 14.0f;
    if (g->speed > 620.0f) g->speed = 620.0f;
    g->banner_t = 1.6f;
    pr_stick(g);
}

static inline void pr_start(pr_game *g, uint32_t seed, int difficulty)
{
    __builtin_memset(g, 0, sizeof *g);
    pg_seed(&g->rng, seed);
    g->difficulty = difficulty;
    g->st.lives = difficulty == PG_EASY ? 5 : 3;
    g->paddle_x = PG_W / 2;
    g->paddle_w = 120.0f;
    pr_load_level(g, 1);
}

static inline void pr_launch(pr_game *g, pr_ball *b)
{
    float a = pg_frand(&g->rng, -0.45f, 0.45f);
    b->stuck = 0;
    b->vx = pg_sin(a) * g->speed;
    b->vy = -pg_cos(a) * g->speed;
}

static inline void pr_add_drop(pr_game *g, float x, float y)
{
    int i, roll;
    if (pg_range(&g->rng, 100) >= (g->difficulty == PG_HARD ? 12 : 18)) return;
    for (i = 0; i < PR_MAX_DROPS; ++i)
        if (!g->drop[i].kind) {
            roll = pg_range(&g->rng, 20);
            g->drop[i].kind = roll < 6 ? PR_DROP_WIDE : roll < 11 ? PR_DROP_MULTI : roll < 15 ? PR_DROP_SLOW :
                              roll < 19 ? PR_DROP_FIRE : PR_DROP_LIFE;
            g->drop[i].x = x;
            g->drop[i].y = y;
            return;
        }
}

static inline void pr_split(pr_game *g)
{
    int i, j, made = 0;
    for (i = 0; i < PR_MAX_BALLS; ++i) {
        pr_ball *src = &g->ball[i];
        if (!src->live || src->stuck) continue;
        for (j = 0; j < PR_MAX_BALLS && made < 2; ++j)
            if (!g->ball[j].live) {
                float a = made ? 0.42f : -0.42f, ca = pg_cos(a), sa = pg_sin(a);
                g->ball[j] = *src;
                g->ball[j].vx = src->vx * ca - src->vy * sa;
                g->ball[j].vy = src->vx * sa + src->vy * ca;
                ++made;
            }
        return;
    }
}

static inline void pr_take(pr_game *g, int kind, pg_events *ev, float x)
{
    switch (kind) {
    case PR_DROP_WIDE: g->wide_t = 14; break;
    case PR_DROP_MULTI: pr_split(g); break;
    case PR_DROP_SLOW: g->slow_t = 10; break;
    case PR_DROP_FIRE: g->fire_t = 8; break;
    case PR_DROP_LIFE: if (g->st.lives < 9) ++g->st.lives; break;
    default: return;
    }
    g->st.score += 50;
    pg_emit(ev, PG_EV_POWERUP, x, PR_PADDLE_Y, 0xFFE066, kind);
}

/* Circle against a brick; returns 1 when the ball touched it and reflects along the shallower axis. */
static inline int pr_brick_hit(pr_game *g, pr_ball *b, int r, int c, pg_events *ev)
{
    static const uint32_t tint[4] = {0, 0x4FD1FF, 0xA78BFA, 0xFF6BCB};
    float x, y, cx, cy, dx, dy, ox, oy;
    uint8_t *hp = &g->brick[r][c];
    pr_brick_rect(r, c, &x, &y);
    cx = pg_clamp(b->x, x, x + PR_BW);
    cy = pg_clamp(b->y, y, y + PR_BH);
    dx = b->x - cx;
    dy = b->y - cy;
    if (dx * dx + dy * dy > PR_BALL_R * PR_BALL_R) return 0;
    if (g->fire_t <= 0 || *hp == PR_STEEL) {
        ox = pg_min(b->x + PR_BALL_R - x, x + PR_BW - (b->x - PR_BALL_R));
        oy = pg_min(b->y + PR_BALL_R - y, y + PR_BH - (b->y - PR_BALL_R));
        if (ox < oy) {
            b->vx = b->x < x + PR_BW / 2 ? -pg_abs(b->vx) : pg_abs(b->vx);
            b->x += b->vx < 0 ? -ox : ox;
        } else {
            b->vy = b->y < y + PR_BH / 2 ? -pg_abs(b->vy) : pg_abs(b->vy);
            b->y += b->vy < 0 ? -oy : oy;
        }
    }
    if (*hp == PR_STEEL) {
        pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, 0x9AA4B2, 2);
        return 1;
    }
    if (g->fire_t > 0) *hp = 1;
    if (--*hp == 0) {
        --g->left;
        ++g->st.combo;
        if (g->st.combo > g->st.best_combo) g->st.best_combo = g->st.combo;
        g->st.score += 10 * (1 + g->st.combo / 5);
        pg_emit(ev, PG_EV_BREAK, x + PR_BW / 2, y + PR_BH / 2, tint[1 + r % 3], g->st.combo);
        pr_add_drop(g, x + PR_BW / 2, y + PR_BH / 2);
    } else {
        g->st.score += 5;
        pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, tint[*hp], 1);
    }
    return 1;
}

static inline void pr_move_ball(pr_game *g, pr_ball *b, float dt, pg_events *ev)
{
    float speed = g->speed * (g->slow_t > 0 ? 0.68f : 1.0f), len = pg_sqrt(b->vx * b->vx + b->vy * b->vy);
    int steps, i, r, c;
    if (len <= 0) return;
    b->vx *= speed / len;
    b->vy *= speed / len;
    steps = 1 + (int)(speed * dt / (PR_BALL_R * 0.6f));
    for (i = 0; i < steps && b->live; ++i) {
        float half = g->paddle_w / 2;
        b->x += b->vx * dt / steps;
        b->y += b->vy * dt / steps;
        if (b->x < PR_BALL_R) { b->x = PR_BALL_R; b->vx = pg_abs(b->vx); pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, 0xFFFFFF, 0); }
        if (b->x > PG_W - PR_BALL_R) { b->x = PG_W - PR_BALL_R; b->vx = -pg_abs(b->vx); pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, 0xFFFFFF, 0); }
        if (b->y < 44 + PR_BALL_R) { b->y = 44 + PR_BALL_R; b->vy = pg_abs(b->vy); pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, 0xFFFFFF, 0); }
        if (b->vy > 0 && b->y + PR_BALL_R >= PR_PADDLE_Y && b->y < PR_PADDLE_Y + PR_PADDLE_H &&
            b->x >= g->paddle_x - half - PR_BALL_R && b->x <= g->paddle_x + half + PR_BALL_R) {
            float a = pg_clamp((b->x - g->paddle_x) / half, -1, 1) * 1.05f;
            b->vx = pg_sin(a) * speed;
            b->vy = -pg_cos(a) * speed;
            b->y = PR_PADDLE_Y - PR_BALL_R;
            g->st.combo = 0;
            pg_emit(ev, PG_EV_BOUNCE, b->x, b->y, 0xFFFFFF, 0);
        }
        if (b->y > PG_H + PR_BALL_R) b->live = 0;
        for (r = 0; r < PR_ROWS && b->live; ++r)
            for (c = 0; c < PR_COLS; ++c)
                if (g->brick[r][c] && pr_brick_hit(g, b, r, c, ev)) { r = PR_ROWS; break; }
    }
}

static inline void pr_step(pr_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int i, live = 0;
    float half;
    if (g->st.over) return;
    if (g->banner_t > 0) g->banner_t -= dt;
    if (g->wide_t > 0) g->wide_t -= dt;
    if (g->slow_t > 0) g->slow_t -= dt;
    if (g->fire_t > 0) g->fire_t -= dt;
    g->paddle_w = (g->difficulty == PG_EASY ? 140.0f : g->difficulty == PG_HARD ? 100.0f : 120.0f) +
                  (g->wide_t > 0 ? 64.0f : 0);
    half = g->paddle_w / 2;
    if (in->left) g->paddle_x -= 620.0f * dt;
    if (in->right) g->paddle_x += 620.0f * dt;
    if (in->pointer_moved || in->pointer_down) g->paddle_x = in->px;
    g->paddle_x = pg_clamp(g->paddle_x, half, PG_W - half);

    for (i = 0; i < PR_MAX_BALLS; ++i) {
        pr_ball *b = &g->ball[i];
        if (!b->live) continue;
        if (b->stuck) {
            b->x = g->paddle_x;
            b->y = PR_PADDLE_Y - PR_BALL_R - 1;
            if (in->p_action || in->p_up || in->pointer_released) pr_launch(g, b);
        } else
            pr_move_ball(g, b, dt, ev);
        live += b->live;
    }
    for (i = 0; i < PR_MAX_DROPS; ++i) {
        pr_drop *d = &g->drop[i];
        if (!d->kind) continue;
        d->y += 150.0f * dt;
        if (d->y >= PR_PADDLE_Y - 8 && d->y <= PR_PADDLE_Y + PR_PADDLE_H + 8 && pg_abs(d->x - g->paddle_x) <= half + 14) {
            int kind = d->kind;
            d->kind = 0;
            pr_take(g, kind, ev, d->x);
        } else if (d->y > PG_H + 20)
            d->kind = 0;
    }
    if (g->left <= 0) {
        g->st.score += 500 + g->st.lives * 100;
        pg_emit(ev, PG_EV_LEVEL, PG_W / 2, PG_H / 2, 0x7CFFB2, g->st.level);
        pr_load_level(g, g->st.level + 1);
        return;
    }
    if (!live) {
        --g->st.lives;
        g->st.combo = 0;
        pg_emit(ev, PG_EV_HURT, g->paddle_x, PR_PADDLE_Y, 0xFF5A5F, g->st.lives);
        if (g->st.lives <= 0) {
            g->st.lives = 0;
            g->st.over = 1;
            pg_emit(ev, PG_EV_OVER, PG_W / 2, PG_H / 2, 0xFF5A5F, 0);
        } else
            pr_stick(g);
    }
}

#endif
