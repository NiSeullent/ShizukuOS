/* SPDX-License-Identifier: GPL-2.0-only
 * Host test of Popion's portable parts: the rules of the six games, the profile file and the synthesiser.
 *   gcc -Wall -Wextra -Werror -fsanitize=address,undefined -I.. test_popion.c -lm -o /tmp/t && /tmp/t */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core_prism.h"
#include "core_star.h"
#include "core_orbit.h"
#include "core_jelly.h"
#include "core_neon.h"
#include "core_beat.h"
#include "save_core.h"

static int failures, checks;
#define CHECK(c) do { ++checks; if (!(c)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static pg_input no_input(void)
{
    pg_input in;
    memset(&in, 0, sizeof in);
    return in;
}

/* Random key and pointer mashing must never break an invariant or read out of bounds. */
static void mash(pg_input *in, pg_rng *r, int frame)
{
    memset(in, 0, sizeof *in);
    in->px = pg_frand(r, -100, PG_W + 100);
    in->py = pg_frand(r, -100, PG_H + 100);
    in->pointer_down = pg_range(r, 4) == 0;
    in->pointer_pressed = pg_range(r, 11) == 0;
    in->pointer_released = pg_range(r, 11) == 0;
    in->pointer_moved = pg_range(r, 3) == 0;
    in->left = pg_range(r, 5) == 0;
    in->right = pg_range(r, 5) == 0;
    in->up = pg_range(r, 7) == 0;
    in->down = pg_range(r, 7) == 0;
    in->p_left = pg_range(r, 13) == 0;
    in->p_right = pg_range(r, 13) == 0;
    in->p_up = pg_range(r, 13) == 0;
    in->p_down = pg_range(r, 13) == 0;
    in->p_action = pg_range(r, 9) == 0;
    in->p_alt = pg_range(r, 200) == 0;
    in->lane_pressed[pg_range(r, 4)] = pg_range(r, 5) == 0;
    in->song_ms = frame * 16 - BT_LEAD_MS;
}

static void test_prism(void)
{
    static pr_game g;
    pg_events ev;
    pg_input in = no_input();
    int i, r, c, launched = 0;
    for (i = 0; i < PR_LEVELS; ++i) {
        for (r = 0; r < PR_ROWS; ++r) CHECK(strlen(pr_layout[i][r]) == PR_COLS);
        pr_start(&g, 7, PG_NORMAL);
        pr_load_level(&g, i + 1);
        CHECK(g.left > 0);
    }
    pr_start(&g, 7, PG_NORMAL);
    CHECK(g.st.lives == 3 && g.ball[0].stuck);
    in.p_action = 1;
    ev.n = 0;
    pr_step(&g, &in, PG_DT, &ev);
    CHECK(!g.ball[0].stuck && g.ball[0].vy < 0);
    in = no_input();
    for (i = 0; i < 60 * 30 && g.left > 0 && !g.st.over; ++i) {   /* a paddle that follows the ball keeps it up */
        int before = g.st.level;
        in.pointer_moved = 1;
        in.px = g.ball[0].live ? g.ball[0].x : PG_W / 2;
        in.p_action = g.ball[0].live && g.ball[0].stuck;
        ev.n = 0;
        pr_step(&g, &in, PG_DT, &ev);
        launched += in.p_action;
        if (g.st.level != before) break;
    }
    CHECK(g.st.score > 0);
    CHECK(g.st.lives >= 1);
    /* losing every ball ends the game */
    pr_start(&g, 9, PG_HARD);
    for (i = 0; i < 60 * 120 && !g.st.over; ++i) {
        in = no_input();
        in.p_action = 1;
        in.pointer_moved = 1;
        in.px = g.ball[0].live && g.ball[0].x > PG_W / 2 ? 0 : PG_W;
        ev.n = 0;
        pr_step(&g, &in, PG_DT, &ev);
    }
    CHECK(g.st.over && g.st.lives == 0);
    (void)c;
}

static void test_fuzz(void)
{
    static pr_game pr;
    static st_game st;
    static or_game orb;
    static jl_game jl;
    static ne_game ne;
    static bt_game bt;
    pg_rng r;
    pg_events ev;
    pg_input in;
    int round, i, a, b;
    pg_seed(&r, 12345);
    for (round = 0; round < 60; ++round) {
        int d = round % PG_DIFFICULTIES;
        pr_start(&pr, pg_rand(&r), d);
        st_start(&st, pg_rand(&r), d);
        or_start(&orb, pg_rand(&r), d);
        jl_start(&jl, pg_rand(&r), d);
        ne_start(&ne, pg_rand(&r), d);
        bt_start(&bt, d);
        for (i = 0; i < 2400; ++i) {
            mash(&in, &r, i);
            ev.n = 0; pr_step(&pr, &in, PG_DT, &ev);
            ev.n = 0; st_step(&st, &in, PG_DT, &ev);
            ev.n = 0; or_step(&orb, &in, PG_DT, &ev);
            ev.n = 0; jl_step(&jl, &in, PG_DT, &ev);
            ev.n = 0; ne_step(&ne, &in, PG_DT, &ev);
            ev.n = 0; bt_step(&bt, &in, PG_DT, &ev);
            CHECK(ev.n <= PG_MAX_EVENTS);
            if (failures) return;
        }
        CHECK(pr.paddle_x >= 0 && pr.paddle_x <= PG_W);
        CHECK(st.x >= 0 && st.x <= PG_W && st.bombs >= 0 && st.st.lives >= 0);
        CHECK(st.st.score >= 0 && orb.st.score >= 0 && ne.st.score >= 0 && bt.st.score >= 0);
        CHECK(bt.st.lives >= 0 && bt.st.lives <= 100);
        CHECK(jl.st.lives >= 0);
        for (a = 0; a < JL_N; ++a)
            for (b = 0; b < JL_N; ++b) CHECK(jl.c[a][b].kind <= JL_RAINBOW);
    }
}

static void test_jelly(void)
{
    static jl_game g;
    pg_events ev;
    pg_input in = no_input();
    int seed, a, b, r1, c1, r2, c2, i, moves;
    for (seed = 1; seed < 200; ++seed) {
        jl_start(&g, (uint32_t)seed, seed % 3);
        for (a = 0; a < JL_N; ++a)
            for (b = 0; b < JL_N; ++b) {
                CHECK(g.c[a][b].kind >= 1);
                CHECK(!jl_runs_through(&g, a, b));
            }
        CHECK(jl_find_move(&g, &r1, &c1, &r2, &c2));
    }
    /* a found move scores, spends one move and leaves a settled board without lines */
    jl_start(&g, 42, PG_NORMAL);
    moves = g.st.lives;
    CHECK(jl_find_move(&g, &r1, &c1, &r2, &c2));
    ev.n = 0;
    jl_begin_swap(&g, r1, c1, r2, c2, &ev);
    CHECK(g.phase == JL_SWAPPING);
    for (i = 0; i < 600 && g.phase != JL_IDLE; ++i) { ev.n = 0; jl_step(&g, &in, PG_DT, &ev); }
    CHECK(g.phase == JL_IDLE && g.st.score > 0 && g.st.lives == moves - 1);
    for (a = 0; a < JL_N; ++a)
        for (b = 0; b < JL_N; ++b) CHECK(g.c[a][b].kind && !jl_runs_through(&g, a, b));
    /* a useless swap is taken back and costs nothing */
    for (a = 0; a < JL_N; ++a)
        for (b = 0; b < JL_N; ++b) g.c[a][b].kind = (uint8_t)(1 + (a * 2 + b) % 5), g.c[a][b].special = 0;
    moves = g.st.lives;
    ev.n = 0;
    jl_begin_swap(&g, 0, 0, 0, 1, &ev);
    for (i = 0; i < 100 && g.phase != JL_IDLE; ++i) { ev.n = 0; jl_step(&g, &in, PG_DT, &ev); }
    CHECK(g.st.lives == moves && g.c[0][0].kind == 1 && g.c[0][1].kind == 2);
    /* four in a row leaves a cross jelly, five a rainbow */
    for (b = 0; b < 4; ++b) g.c[7][b].kind = 6;
    g.a_r = g.a_c = g.b_r = g.b_c = -1;
    ev.n = 0;
    CHECK(jl_mark(&g, &ev) == 4);
    CHECK(g.c[7][2].special == JL_CROSS && !g.doomed[7][2]);
    for (b = 0; b < 5; ++b) g.c[5][b].kind = 6, g.c[5][b].special = 0;
    ev.n = 0;
    jl_mark(&g, &ev);
    CHECK(g.c[5][2].kind == JL_RAINBOW);
    /* out of moves ends the game */
    jl_start(&g, 5, PG_HARD);
    g.st.lives = 1;
    g.target = 1000000;
    CHECK(jl_find_move(&g, &r1, &c1, &r2, &c2));
    ev.n = 0;
    jl_begin_swap(&g, r1, c1, r2, c2, &ev);
    for (i = 0; i < 900 && !g.st.over; ++i) { ev.n = 0; jl_step(&g, &in, PG_DT, &ev); }
    CHECK(g.st.over);
}

static void test_orbit(void)
{
    static or_game g;
    pg_events ev;
    pg_input in;
    int seed, i, hops = 0, tries;
    /* the next planet is always reachable: some moment of the orbit flies into it */
    for (seed = 1; seed <= 40; ++seed) {
        or_start(&g, (uint32_t)seed * 977u, PG_NORMAL);
        for (hops = 0; hops < 12; ++hops) {
            static or_game keep;
            int at = g.at, landed = 0;
            keep = g;
            for (tries = 0; tries < 200 && !landed; ++tries) {
                g = keep;
                in = no_input();
                for (i = 0; i < tries && !g.st.over; ++i) { ev.n = 0; g.tide = 100000; or_step(&g, &in, PG_DT, &ev); }
                in.p_action = 1;
                ev.n = 0;
                g.tide = 100000;
                or_step(&g, &in, PG_DT, &ev);
                in.p_action = 0;
                for (i = 0; i < 240 && g.flying && !g.st.over; ++i) { ev.n = 0; g.tide = 100000; or_step(&g, &in, PG_DT, &ev); }
                landed = !g.st.over && !g.flying && g.at > at;
            }
            if (!landed) break;
        }
        CHECK(hops >= 12);
        if (hops < 12) { printf("  seed %d stopped after %d hops\n", seed, hops); break; }
    }
    /* the tide ends a game that waits too long after the first hop */
    or_start(&g, 3, PG_NORMAL);
    g.at = 1;
    for (i = 0; i < 60 * 60 && !g.st.over; ++i) { in = no_input(); ev.n = 0; or_step(&g, &in, PG_DT, &ev); }
    CHECK(g.st.over);
}

/* A runner that jumps and slides at the right moments lasts a long while, so the patterns are fair. */
static void test_neon(void)
{
    static ne_game g;
    pg_events ev;
    pg_input in;
    int seed, i, k, died = 0;
    for (seed = 1; seed <= 40; ++seed) {
        ne_start(&g, (uint32_t)seed * 131u, PG_NORMAL);
        for (i = 0; i < 60 * 60 && !g.st.over; ++i) {
            in = no_input();
            for (k = 0; k < NE_THINGS; ++k) {
                const ne_thing *t = &g.t[k];
                float ahead = t->x - (NE_X + NE_W);
                if (!t->kind || t->x + t->w < NE_X) continue;
                if (t->kind == NE_DRONE && ahead < 90) in.down = 1;
                if (t->kind == NE_BARRIER && ahead < g.speed * 0.20f && ahead > 0 && g.on_ground) in.p_action = 1;
                if (t->kind == NE_GAP && ahead < 12 && ahead > -40 && g.on_ground) in.p_action = 1;
            }
            ev.n = 0;
            ne_step(&g, &in, PG_DT, &ev);
        }
        died += g.st.over;
        CHECK(g.distance > 3000);
    }
    CHECK(died <= 8);
    /* standing still runs into something */
    ne_start(&g, 1, PG_NORMAL);
    in = no_input();
    for (i = 0; i < 60 * 60 && !g.st.over; ++i) { ev.n = 0; ne_step(&g, &in, PG_DT, &ev); }
    CHECK(g.st.over);
}

static void test_beat(void)
{
    static bt_game g;
    pg_events ev;
    pg_input in;
    int d, i, ms, last_count = 0;
    for (d = 0; d < 3; ++d) {
        bt_start(&g, d);
        CHECK(g.count > 40 && g.count < BT_MAX_NOTES && g.count > last_count);
        last_count = g.count;
        for (i = 1; i < g.count; ++i) CHECK(g.note[i].ms >= g.note[i - 1].ms);
        CHECK(g.note[g.count - 1].ms < g.length_ms);
        /* a perfect player: every note pressed on its frame */
        for (ms = -BT_LEAD_MS; !g.st.over; ms += 16) {
            in = no_input();
            in.song_ms = ms;
            for (i = g.next; i < g.count && g.note[i].ms <= ms; ++i)
                if (!g.note[i].state) in.lane_pressed[g.note[i].lane] = 1;
            ev.n = 0;
            bt_step(&g, &in, PG_DT, &ev);
        }
        CHECK(g.st.won && g.missed == 0 && g.perfect == g.count && bt_accuracy(&g) == 100);
        CHECK(g.st.best_combo == g.count);
        /* nobody at the keys: the gauge runs out */
        bt_start(&g, d);
        for (ms = -BT_LEAD_MS; !g.st.over && ms < 600000; ms += 16) {
            in = no_input();
            in.song_ms = ms;
            ev.n = 0;
            bt_step(&g, &in, PG_DT, &ev);
        }
        CHECK(g.st.over && !g.st.won && g.st.lives == 0);
    }
}

static void test_save(void)
{
    sv_data a, b;
    char text[SV_TEXT_MAX];
    pg_status st;
    int n, i, k;
    sv_default(&a);
    CHECK(sv_add_score(&a, PG_STAR, 0, 1, 1, 5) == -1);
    CHECK(sv_add_score(&a, PG_STAR, 100, 1, 1, 5) == 0);
    CHECK(sv_add_score(&a, PG_STAR, 300, 2, 2, 6) == 0);
    CHECK(sv_add_score(&a, PG_STAR, 200, 1, 0, 7) == 1);
    for (i = 0; i < 6; ++i) sv_add_score(&a, PG_STAR, 1000 + i, 1, 1, 8);
    CHECK(a.game[PG_STAR].count == SV_TOP && sv_best(&a, PG_STAR) == 1005);
    CHECK(sv_add_score(&a, PG_STAR, 1, 1, 1, 9) == -1);
    a.music = 30;
    a.shake = 0;
    a.difficulty = PG_HARD;
    a.game[PG_NEON].plays = 7;
    a.game[PG_NEON].seconds = 4000;
    a.earned[3] = 123456789012345ull;
    n = sv_format(&a, text, sizeof text);
    CHECK(n > 0 && n < SV_TEXT_MAX);
    sv_parse(text, n, &b);
    CHECK(memcmp(&a, &b, sizeof a) == 0);
    /* every table full still fits the buffer */
    for (i = 0; i < PG_GAMES; ++i) {
        a.game[i].plays = 0xFFFFFFFFu;
        a.game[i].seconds = 0xFFFFFFFFFFFFull;
        for (k = 0; k < SV_TOP; ++k) sv_add_score(&a, i, 0x7FFFFFF0, 100000, 2, 0xFFFFFFFFFFFFFFFFull);
    }
    for (i = 0; i < SV_GOALS; ++i) a.earned[i] = 0xFFFFFFFFFFFFFFFFull;
    n = sv_format(&a, text, sizeof text);
    CHECK(n < SV_TEXT_MAX);
    sv_parse(text, n, &b);
    CHECK(memcmp(&a, &b, sizeof a) == 0);
    /* rubbish is skipped */
    {
        static const char junk[] = "\n\nset music 999\nset nothing 1\nscore zzz 1 2 3 4\nscore star -5 1 1 1\nstat star x\n"
                                   "goal nope 4\nset sfx\nscore star 10 1 9 1\nstat neon 2 30\n\x01\x02\xff";
        sv_parse(junk, (int)sizeof junk - 1, &b);
        CHECK(b.music == 100 && b.sfx == 80 && b.game[PG_STAR].count == 0 && b.game[PG_NEON].plays == 2);
    }
    sv_parse(text, 0, &b);
    CHECK(b.music == 60);
    /* achievements arrive once */
    sv_default(&a);
    memset(&st, 0, sizeof st);
    st.level = 2;
    CHECK(sv_award(&a, PG_PRISM, &st, 100, 50) == 0);
    CHECK(sv_award(&a, PG_PRISM, &st, 100, 60) == -1 && a.earned[0] == 50);
    for (i = 0; i < PG_GAMES; ++i) a.game[i].plays = 1;
    st.level = 1;
    CHECK(sv_award(&a, PG_NEON, &st, 100, 70) == 15);        /* all_games */
    for (i = 0; i < SV_GOALS; ++i) CHECK(sv_goals[i].id[0] && sv_goals[i].need > 0);
}

static void test_synth(void)
{
    static sy_state s;
    static int16_t out[4096 * 2];
    int i, id, peak = 0, fx;
    CHECK(sy_note_inc(69) == (uint32_t)(440.0 * 4294967296.0 / 44100.0) ||
          fabs((double)sy_note_inc(69) * 44100.0 / 4294967296.0 - 440.0) < 0.05);
    CHECK(fabs((double)sy_note_inc(81) * 44100.0 / 4294967296.0 - 880.0) < 0.1);
    for (i = 12; i <= 107; ++i) CHECK(sy_note_inc(i) > sy_note_inc(i - 1) || i == 12);
    for (id = 0; id < SY_SONGS; ++id) {
        const sy_song *g = sy_song_get(id);
        long long frames = 0;
        CHECK(g != 0);
        for (i = 0; i < g->orders; ++i) CHECK(g->order[i] < g->bars);
        sy_init(&s);
        sy_play(&s, id, 0);
        while (frames < (long long)sy_song_steps(g) * sy_step_samples(g) + SY_RATE) {
            sy_render(&s, out, 4096);
            for (i = 0; i < 8192; ++i)
                if (abs(out[i]) > peak) peak = abs(out[i]);
            frames += 4096;
        }
        for (i = 0; i < SY_VOICES; ++i) CHECK(!s.v[i].live);     /* a song that does not loop falls silent */
    }
    CHECK(peak > 3000 && peak < 32767);                          /* audible, and never clipping */
    sy_init(&s);
    for (fx = 0; fx <= SY_FX_MISS; ++fx) { sy_effect(&s, fx, 40); sy_render(&s, out, 512); }
    for (i = 0; i < 2000; ++i) { sy_effect(&s, i % 16, i); sy_render(&s, out, 7); }
    CHECK(sy_song_get(-1) == 0 && sy_song_get(SY_SONGS) == 0);
}

int main(void)
{
    test_prism();
    test_jelly();
    test_orbit();
    test_neon();
    test_beat();
    test_save();
    test_synth();
    test_fuzz();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
