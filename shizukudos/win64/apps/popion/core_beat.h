/* SPDX-License-Identifier: GPL-2.0-only
 * 비트 레인: notes fall down four lanes in time with the music Popion is synthesising. The chart is derived from the
 * same bars the synthesiser plays, so the two cannot drift apart. */
#ifndef PG_CORE_BEAT_H
#define PG_CORE_BEAT_H
#include "pg_core.h"
#include "synth_core.h"

#define BT_MAX_NOTES 1200
#define BT_LANE_W 96.0f
#define BT_X ((PG_W - 4 * BT_LANE_W) / 2.0f)
#define BT_LINE 452.0f
#define BT_LEAD_MS 1800                   /* silence before the song, so the first notes can be seen coming */

typedef struct bt_note { int ms; uint8_t lane, state; } bt_note;   /* state: 0 pending, 1 hit, 2 missed */

typedef struct bt_game {
    pg_status st;                         /* lives: gauge 0..100; level: stage 1..3 */
    int difficulty, song, count, next, perfect, good, missed, length_ms, judge;
    float judge_t, flash[4];
    int now_ms;
    bt_note note[BT_MAX_NOTES];
} bt_game;

static inline int bt_song_for(int difficulty) { return SY_SONG_BEAT1 + difficulty; }

static inline void bt_start(bt_game *g, int difficulty)
{
    const sy_song *song;
    int step, total, last_lane = -1;
    long long step_samples;
    __builtin_memset(g, 0, sizeof *g);
    g->difficulty = difficulty;
    g->song = bt_song_for(difficulty);
    g->st.level = difficulty + 1;
    g->st.lives = 70;
    g->now_ms = -BT_LEAD_MS;
    song = sy_song_get(g->song);
    total = sy_song_steps(song);
    step_samples = sy_step_samples(song);
    for (step = 0; step < total && g->count < BT_MAX_NOTES; ++step) {
        const sy_bar *b = &song->bar[song->order[step / SY_STEPS]];
        int at = step % SY_STEPS, lead = b->lead[at], lane = -1;
        int ms = (int)(step * step_samples * 1000 / SY_RATE);
        if (lead) lane = (lead / 2 + at / 4) % 4;
        else if (difficulty >= PG_NORMAL && (b->drums[at] & SY_SNARE)) lane = (at / 4 + 2) % 4;
        else if (difficulty == PG_HARD && at % 4 == 0) lane = (step / 4) % 4;
        if (lane < 0) continue;
        if (difficulty == PG_EASY && at % 4) continue;
        if (lane == last_lane && g->count && ms - g->note[g->count - 1].ms < 200) lane = (lane + 2) % 4;
        g->note[g->count].ms = ms;
        g->note[g->count].lane = (uint8_t)lane;
        ++g->count;
        last_lane = lane;
    }
    g->length_ms = sy_song_ms(song) + 600;
}

static inline float bt_note_y(const bt_game *g, const bt_note *n)
{
    float speed = g->difficulty == PG_EASY ? 0.26f : g->difficulty == PG_HARD ? 0.40f : 0.32f;   /* units per ms */
    return BT_LINE - (float)(n->ms - g->now_ms) * speed;
}

static inline void bt_judge(bt_game *g, int kind, int lane, pg_events *ev)
{
    static const uint32_t tint[4] = {0x38BDF8, 0xF472B6, 0xFACC15, 0x4ADE80};
    float x = BT_X + lane * BT_LANE_W + BT_LANE_W / 2;
    g->judge = kind;
    g->judge_t = 0.5f;
    if (kind == PG_EV_MISS) {
        ++g->missed;
        g->st.combo = 0;
        g->st.lives -= g->difficulty == PG_EASY ? 3 : 5;
        pg_emit(ev, PG_EV_MISS, x, BT_LINE, 0xFF5A5F, lane);
        return;
    }
    if (kind == PG_EV_PERFECT) ++g->perfect;
    else ++g->good;
    ++g->st.combo;
    if (g->st.combo > g->st.best_combo) g->st.best_combo = g->st.combo;
    g->st.score += (kind == PG_EV_PERFECT ? 100 : 60) + (g->st.combo > 100 ? 100 : g->st.combo);
    g->st.lives += 1;
    if (g->st.lives > 100) g->st.lives = 100;
    pg_emit(ev, kind, x, BT_LINE, tint[lane], lane);
}

/* Share of notes hit, in percent, perfects counting fully and goods at 60. */
static inline int bt_accuracy(const bt_game *g)
{
    int judged = g->perfect + g->good + g->missed;
    return judged ? (g->perfect * 100 + g->good * 60) / judged : 100;
}

static inline void bt_step(bt_game *g, const pg_input *in, float dt, pg_events *ev)
{
    int i, lane, pressed[4];
    if (g->st.over) return;
    g->now_ms = in->song_ms;
    if (g->judge_t > 0) g->judge_t -= dt;
    for (lane = 0; lane < 4; ++lane) {
        pressed[lane] = in->lane_pressed[lane];
        if (g->flash[lane] > 0) g->flash[lane] -= dt;
    }
    if (in->pointer_pressed && in->px >= BT_X && in->px < BT_X + 4 * BT_LANE_W && in->py > 120)
        pressed[(int)((in->px - BT_X) / BT_LANE_W) & 3] = 1;
    for (lane = 0; lane < 4; ++lane) {
        int best = -1, best_d = 161;
        if (!pressed[lane]) continue;
        g->flash[lane] = 0.16f;
        for (i = g->next; i < g->count && g->note[i].ms <= g->now_ms + 160; ++i) {
            int d = g->note[i].ms - g->now_ms;
            if (g->note[i].state || g->note[i].lane != lane) continue;
            if (d < 0) d = -d;
            if (d < best_d) { best_d = d; best = i; }
        }
        if (best < 0) continue;                           /* a stray press costs nothing */
        g->note[best].state = 1;
        bt_judge(g, best_d <= 60 ? PG_EV_PERFECT : PG_EV_GOOD, lane, ev);
    }
    while (g->next < g->count && (g->note[g->next].state || g->note[g->next].ms < g->now_ms - 160)) {
        if (!g->note[g->next].state) {
            g->note[g->next].state = 2;
            bt_judge(g, PG_EV_MISS, g->note[g->next].lane, ev);
        }
        ++g->next;
    }
    if (g->st.lives <= 0) {
        g->st.lives = 0;
        g->st.over = 1;
        pg_emit(ev, PG_EV_OVER, PG_W / 2, PG_H / 2, 0xFF5A5F, 0);
    } else if (g->now_ms >= g->length_ms) {
        g->st.over = g->st.won = 1;
        pg_emit(ev, PG_EV_WIN, PG_W / 2, PG_H / 2, 0x7CFFB2, bt_accuracy(g));
    }
}

#endif
