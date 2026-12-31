/* SPDX-License-Identifier: GPL-2.0-only
 * 젤리 연쇄: swap neighbouring jellies to line up three or more. Four in a line leaves a jelly that bursts its row
 * and column; five leaves a rainbow jelly that takes a whole colour. Each level has a target and a move budget. */
#ifndef PG_CORE_JELLY_H
#define PG_CORE_JELLY_H
#include "pg_core.h"

#define JL_N 8
#define JL_CELL 58.0f
#define JL_X ((PG_W - JL_N * JL_CELL) / 2.0f)
#define JL_Y ((PG_H - JL_N * JL_CELL) / 2.0f)
#define JL_KINDS 6
#define JL_RAINBOW 7

enum { JL_PLAIN, JL_CROSS };
enum { JL_IDLE, JL_SWAPPING, JL_RETURNING, JL_CLEARING, JL_FALLING };

typedef struct jl_cell { uint8_t kind, special; float fall; } jl_cell;   /* fall: cells above its place */

typedef struct jl_game {
    pg_status st;                         /* lives: moves left */
    pg_rng rng;
    int difficulty, kinds, target;
    jl_cell c[JL_N][JL_N];
    uint8_t doomed[JL_N][JL_N];
    int phase, cur_r, cur_c, sel_r, sel_c, a_r, a_c, b_r, b_c, chain;
    float t, hint_t;
    int drag_r, drag_c;
} jl_game;

static inline void jl_center(int r, int c, float *x, float *y)
{
    *x = JL_X + c * JL_CELL + JL_CELL / 2;
    *y = JL_Y + r * JL_CELL + JL_CELL / 2;
}

static inline uint32_t jl_color(int kind)
{
    static const uint32_t col[8] = {0, 0xFF5A7A, 0xFFB020, 0xFFE24A, 0x4ADE80, 0x38BDF8, 0xA78BFA, 0xFFFFFF};
    return col[kind & 7];
}

static inline int jl_runs_through(const jl_game *g, int r, int c)
{
    int k = g->c[r][c].kind, n, i;
    if (!k || k == JL_RAINBOW) return 0;
    n = 1;
    for (i = c - 1; i >= 0 && g->c[r][i].kind == k; --i) ++n;
    for (i = c + 1; i < JL_N && g->c[r][i].kind == k; ++i) ++n;
    if (n >= 3) return 1;
    n = 1;
    for (i = r - 1; i >= 0 && g->c[i][c].kind == k; --i) ++n;
    for (i = r + 1; i < JL_N && g->c[i][c].kind == k; ++i) ++n;
    return n >= 3;
}

static inline void jl_swap_cells(jl_game *g, int r1, int c1, int r2, int c2)
{
    jl_cell t = g->c[r1][c1];
    g->c[r1][c1] = g->c[r2][c2];
    g->c[r2][c2] = t;
}

/* Is there any swap that does something? Fills the first one found. */
static inline int jl_find_move(jl_game *g, int *r1, int *c1, int *r2, int *c2)
{
    int r, c, d;
    for (r = 0; r < JL_N; ++r)
        for (c = 0; c < JL_N; ++c)
            for (d = 0; d < 2; ++d) {
                int nr = r + (d == 1), nc = c + (d == 0), ok;
                if (nr >= JL_N || nc >= JL_N) continue;
                if (g->c[r][c].kind == JL_RAINBOW || g->c[nr][nc].kind == JL_RAINBOW) ok = 1;
                else {
                    jl_swap_cells(g, r, c, nr, nc);
                    ok = jl_runs_through(g, r, c) || jl_runs_through(g, nr, nc);
                    jl_swap_cells(g, r, c, nr, nc);
                }
                if (ok) {
                    if (r1) { *r1 = r; *c1 = c; *r2 = nr; *c2 = nc; }
                    return 1;
                }
            }
    return 0;
}

/* A fresh board with no ready-made line and at least one move. */
static inline void jl_fill_board(jl_game *g)
{
    int r, c, tries;
    for (tries = 0; tries < 200; ++tries) {
        for (r = 0; r < JL_N; ++r)
            for (c = 0; c < JL_N; ++c) {
                do {
                    g->c[r][c].kind = (uint8_t)(1 + pg_range(&g->rng, g->kinds));
                } while ((c >= 2 && g->c[r][c - 1].kind == g->c[r][c].kind && g->c[r][c - 2].kind == g->c[r][c].kind) ||
                         (r >= 2 && g->c[r - 1][c].kind == g->c[r][c].kind && g->c[r - 2][c].kind == g->c[r][c].kind));
                g->c[r][c].special = JL_PLAIN;
                g->c[r][c].fall = 0;
            }
        if (jl_find_move(g, 0, 0, 0, 0)) return;
    }
}

static inline void jl_level(jl_game *g, int level)
{
    g->st.level = level;
    g->kinds = g->difficulty == PG_EASY ? 5 : level >= 4 || g->difficulty == PG_HARD ? 6 : 5;
    g->target = g->st.score + 1500 + (level - 1) * 600;
    g->st.lives = g->difficulty == PG_EASY ? 30 : g->difficulty == PG_HARD ? 18 : 24;
    g->phase = JL_IDLE;
    g->sel_r = g->sel_c = g->drag_r = g->drag_c = -1;
    jl_fill_board(g);
}

static inline void jl_start(jl_game *g, uint32_t seed, int difficulty)
{
    __builtin_memset(g, 0, sizeof *g);
    pg_seed(&g->rng, seed);
    g->difficulty = difficulty;
    g->cur_r = g->cur_c = 3;
    jl_level(g, 1);
}

static inline void jl_doom(jl_game *g, int r, int c)
{
    int i;
    if (g->doomed[r][c] || !g->c[r][c].kind) return;
    g->doomed[r][c] = 1;
    if (g->c[r][c].special == JL_CROSS) {                 /* bursts may set off other bursts */
        g->c[r][c].special = JL_PLAIN;
        for (i = 0; i < JL_N; ++i) { jl_doom(g, r, i); jl_doom(g, i, c); }
    }
}

/* Marks every line of three or more; returns how many cells will go. Long lines leave a special jelly behind, at
 * (a_r, a_c) or (b_r, b_c) when the player's swap is part of the line. */
static inline int jl_mark(jl_game *g, pg_events *ev)
{
    int r, c, dir, n, total = 0;
    struct { int r, c, kind, special; } born[16];
    int nborn = 0, i;
    __builtin_memset(g->doomed, 0, sizeof g->doomed);
    for (dir = 0; dir < 2; ++dir)
        for (r = 0; r < JL_N; ++r)
            for (c = 0; c < JL_N; c += n) {
                int k = dir ? g->c[c][r].kind : g->c[r][c].kind;
                n = 1;
                while (c + n < JL_N && (dir ? g->c[c + n][r].kind : g->c[r][c + n].kind) == k) ++n;
                if (!k || k == JL_RAINBOW || n < 3) continue;
                if (n >= 4 && nborn < 16) {
                    int at = c + n / 2;
                    for (i = c; i < c + n; ++i) {
                        int rr = dir ? i : r, cc = dir ? r : i;
                        if ((rr == g->a_r && cc == g->a_c) || (rr == g->b_r && cc == g->b_c)) at = i;
                    }
                    born[nborn].r = dir ? at : r;
                    born[nborn].c = dir ? r : at;
                    born[nborn].kind = n >= 5 ? JL_RAINBOW : k;
                    born[nborn].special = n >= 5 ? JL_PLAIN : JL_CROSS;
                    ++nborn;
                }
                for (i = c; i < c + n; ++i) jl_doom(g, dir ? i : r, dir ? r : i);
            }
    for (r = 0; r < JL_N; ++r)
        for (c = 0; c < JL_N; ++c) total += g->doomed[r][c];
    for (i = 0; i < nborn; ++i) {
        float x, y;
        g->doomed[born[i].r][born[i].c] = 0;
        g->c[born[i].r][born[i].c].kind = (uint8_t)born[i].kind;
        g->c[born[i].r][born[i].c].special = (uint8_t)born[i].special;
        jl_center(born[i].r, born[i].c, &x, &y);
        pg_emit(ev, PG_EV_POWERUP, x, y, jl_color(born[i].kind), born[i].special);
    }
    return total;
}

static inline void jl_clear_marked(jl_game *g, pg_events *ev)
{
    int r, c, n = 0;
    for (r = 0; r < JL_N; ++r)
        for (c = 0; c < JL_N; ++c)
            if (g->doomed[r][c]) {
                float x, y;
                jl_center(r, c, &x, &y);
                pg_emit(ev, PG_EV_BREAK, x, y, jl_color(g->c[r][c].kind), g->chain);
                g->c[r][c].kind = 0;
                g->c[r][c].special = JL_PLAIN;
                ++n;
            }
    g->st.score += n * 10 * g->chain;
    __builtin_memset(g->doomed, 0, sizeof g->doomed);
}

static inline void jl_drop(jl_game *g)
{
    int r, c, w;
    for (c = 0; c < JL_N; ++c) {
        int holes;
        for (r = w = JL_N - 1; r >= 0; --r)
            if (g->c[r][c].kind) {
                if (w != r) {
                    g->c[w][c] = g->c[r][c];
                    g->c[w][c].fall = (float)(w - r);
                    g->c[r][c].kind = 0;
                }
                --w;
            }
        holes = w + 1;
        for (r = w; r >= 0; --r) {
            g->c[r][c].kind = (uint8_t)(1 + pg_range(&g->rng, g->kinds));
            g->c[r][c].special = JL_PLAIN;
            g->c[r][c].fall = (float)holes;
        }
    }
}

static inline void jl_begin_swap(jl_game *g, int r1, int c1, int r2, int c2, pg_events *ev)
{
    float x, y;
    if (r1 < 0 || c1 < 0 || r2 < 0 || c2 < 0 || r1 >= JL_N || r2 >= JL_N || c1 >= JL_N || c2 >= JL_N) return;
    if ((r1 > r2 ? r1 - r2 : r2 - r1) + (c1 > c2 ? c1 - c2 : c2 - c1) != 1) return;
    g->a_r = r1; g->a_c = c1; g->b_r = r2; g->b_c = c2;
    jl_swap_cells(g, r1, c1, r2, c2);
    g->phase = JL_SWAPPING;
    g->t = 0;
    g->sel_r = g->sel_c = -1;
    g->hint_t = 0;
    jl_center(r2, c2, &x, &y);
    pg_emit(ev, PG_EV_SWAP, x, y, 0xFFFFFF, 0);
}

/* The swap landed: resolve a rainbow, or the lines it made, or take it back. */
static inline void jl_landed(jl_game *g, pg_events *ev)
{
    jl_cell *a = &g->c[g->a_r][g->a_c], *b = &g->c[g->b_r][g->b_c];
    int r, c;
    g->chain = 1;
    if (a->kind == JL_RAINBOW || b->kind == JL_RAINBOW) {
        int k = a->kind == JL_RAINBOW ? b->kind : a->kind;
        __builtin_memset(g->doomed, 0, sizeof g->doomed);
        g->doomed[g->a_r][g->a_c] = g->doomed[g->b_r][g->b_c] = 1;
        for (r = 0; r < JL_N; ++r)
            for (c = 0; c < JL_N; ++c)
                if (k == JL_RAINBOW || g->c[r][c].kind == k) jl_doom(g, r, c);
        --g->st.lives;
        g->phase = JL_CLEARING;
    } else if (jl_mark(g, ev)) {
        --g->st.lives;
        g->phase = JL_CLEARING;
    } else {
        jl_swap_cells(g, g->a_r, g->a_c, g->b_r, g->b_c);
        g->phase = JL_RETURNING;
        pg_emit(ev, PG_EV_REFUSED, JL_X, JL_Y, 0xFF5A5F, 0);
    }
    g->t = 0;
}

static inline void jl_settled(jl_game *g, pg_events *ev)
{
    g->phase = JL_IDLE;
    g->st.combo = g->chain;
    if (g->chain > g->st.best_combo) g->st.best_combo = g->chain;
    g->a_r = g->a_c = g->b_r = g->b_c = -1;
    if (g->st.score >= g->target) {
        g->st.score += g->st.lives * 50;
        pg_emit(ev, PG_EV_LEVEL, PG_W / 2, PG_H / 2, 0x7CFFB2, g->st.level);
        jl_level(g, g->st.level + 1);
    } else if (g->st.lives <= 0) {
        g->st.lives = 0;
        g->st.over = 1;
        pg_emit(ev, PG_EV_OVER, PG_W / 2, PG_H / 2, 0xFF5A5F, 0);
    } else if (!jl_find_move(g, 0, 0, 0, 0))
        jl_fill_board(g);
}

static inline void jl_step(jl_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int r, c, moving = 0;
    if (g->st.over) return;
    switch (g->phase) {
    case JL_IDLE: {
        int pr = -1, pc = -1;
        g->hint_t += dt;
        if (in->px >= JL_X && in->py >= JL_Y) {
            pc = (int)((in->px - JL_X) / JL_CELL);
            pr = (int)((in->py - JL_Y) / JL_CELL);
            if (pr >= JL_N || pc >= JL_N) pr = pc = -1;
        }
        if (in->pointer_pressed && pr >= 0) {
            g->cur_r = pr;
            g->cur_c = pc;
            if (g->sel_r >= 0 && (g->sel_r > pr ? g->sel_r - pr : pr - g->sel_r) +
                                 (g->sel_c > pc ? g->sel_c - pc : pc - g->sel_c) == 1)
                jl_begin_swap(g, g->sel_r, g->sel_c, pr, pc, ev);
            else {
                g->sel_r = g->drag_r = pr;
                g->sel_c = g->drag_c = pc;
            }
        } else if (in->pointer_down && g->drag_r >= 0 && pr >= 0 && (pr != g->drag_r || pc != g->drag_c)) {
            int tr = g->drag_r, tc = g->drag_c;          /* a drag swaps towards where it went */
            if (pr > tr) ++tr; else if (pr < tr) --tr; else if (pc > tc) ++tc; else --tc;
            jl_begin_swap(g, g->drag_r, g->drag_c, tr, tc, ev);
            g->drag_r = g->drag_c = -1;
        }
        if (!in->pointer_down) g->drag_r = g->drag_c = -1;
        if (g->phase == JL_IDLE) {
            int dr = in->p_down - in->p_up, dc = in->p_right - in->p_left;
            if (dr || dc) {
                int nr = g->cur_r + dr, nc = g->cur_c + dc;
                if (nr >= 0 && nr < JL_N && nc >= 0 && nc < JL_N) {
                    if (g->sel_r == g->cur_r && g->sel_c == g->cur_c)
                        jl_begin_swap(g, g->cur_r, g->cur_c, nr, nc, ev);
                    g->cur_r = nr;
                    g->cur_c = nc;
                }
            }
            if (in->p_action) {
                if (g->sel_r == g->cur_r && g->sel_c == g->cur_c) g->sel_r = g->sel_c = -1;
                else { g->sel_r = g->cur_r; g->sel_c = g->cur_c; }
            }
        }
        break;
    }
    case JL_SWAPPING:
        g->t += dt / 0.14f;
        if (g->t >= 1) jl_landed(g, ev);
        break;
    case JL_RETURNING:
        g->t += dt / 0.14f;
        if (g->t >= 1) g->phase = JL_IDLE;
        break;
    case JL_CLEARING:
        g->t += dt / 0.22f;
        if (g->t >= 1) {
            jl_clear_marked(g, ev);
            jl_drop(g);
            g->phase = JL_FALLING;
            g->t = 0;
        }
        break;
    case JL_FALLING:
        g->t += dt;
        for (r = 0; r < JL_N; ++r)
            for (c = 0; c < JL_N; ++c)
                if (g->c[r][c].fall > 0) {
                    g->c[r][c].fall -= dt * (6.0f + g->t * 40.0f);
                    if (g->c[r][c].fall <= 0) g->c[r][c].fall = 0;
                    else moving = 1;
                }
        if (!moving) {
            g->a_r = g->a_c = g->b_r = g->b_c = -1;
            if (jl_mark(g, ev)) {
                ++g->chain;
                pg_emit(ev, PG_EV_MATCH, PG_W / 2, JL_Y, 0xFFE066, g->chain);
                g->phase = JL_CLEARING;
                g->t = 0;
            } else
                jl_settled(g, ev);
        }
        break;
    default: break;
    }
}

#endif
