/* SPDX-License-Identifier: GPL-2.0-only
 * Popion's local profile: settings, high scores, play time and achievements, as a small text file. Portable and
 * tolerant: a damaged or newer line is skipped, never fatal. */
#ifndef PG_SAVE_CORE_H
#define PG_SAVE_CORE_H
#include "pg_core.h"

#define SV_TOP 5
#define SV_TEXT_MAX 8192

typedef struct sv_score { int score, level, difficulty; uint64_t when; } sv_score;
typedef struct sv_game { uint32_t plays; uint64_t seconds; int count; sv_score top[SV_TOP]; } sv_game;

enum { SV_SCORE, SV_LEVEL, SV_COMBO, SV_CLEAR, SV_ACCURACY, SV_ALL_GAMES, SV_TOTAL_PLAYS, SV_TOTAL_MINUTES };
typedef struct sv_goal { const char *id; int game, type, need; } sv_goal;

#define SV_GOALS 18
/* The order is the order on screen; the id is what the file stores. */
static const sv_goal sv_goals[SV_GOALS] = {
    {"prism_first", PG_PRISM, SV_LEVEL, 2},
    {"prism_score", PG_PRISM, SV_SCORE, 5000},
    {"prism_combo", PG_PRISM, SV_COMBO, 20},
    {"star_boss", PG_STAR, SV_LEVEL, 6},
    {"star_score", PG_STAR, SV_SCORE, 10000},
    {"star_combo", PG_STAR, SV_COMBO, 40},
    {"orbit_25", PG_ORBIT, SV_COMBO, 25},
    {"orbit_score", PG_ORBIT, SV_SCORE, 800},
    {"jelly_chain", PG_JELLY, SV_COMBO, 4},
    {"jelly_level", PG_JELLY, SV_LEVEL, 3},
    {"neon_1000", PG_NEON, SV_SCORE, 1000},
    {"neon_coins", PG_NEON, SV_COMBO, 50},
    {"beat_clear", PG_BEAT, SV_CLEAR, 1},
    {"beat_combo", PG_BEAT, SV_COMBO, 100},
    {"beat_sharp", PG_BEAT, SV_ACCURACY, 95},
    {"all_games", -1, SV_ALL_GAMES, PG_GAMES},
    {"plays_50", -1, SV_TOTAL_PLAYS, 50},
    {"hour_one", -1, SV_TOTAL_MINUTES, 60},
};

typedef struct sv_data {
    int music, sfx, shake, difficulty, fullscreen;
    sv_game game[PG_GAMES];
    uint64_t earned[SV_GOALS];           /* when, 0: not yet */
} sv_data;

static const char *const sv_ids[PG_GAMES] = {"prism", "star", "orbit", "jelly", "neon", "beat"};

static inline void sv_default(sv_data *d)
{
    __builtin_memset(d, 0, sizeof *d);
    d->music = 60;
    d->sfx = 80;
    d->shake = 1;
    d->difficulty = PG_NORMAL;
}

static inline int sv_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

/* Inserts into the table; returns the rank (0 best) or -1. A score of 0 is not kept. */
static inline int sv_add_score(sv_data *d, int game, int score, int level, int difficulty, uint64_t when)
{
    sv_game *g;
    int i, j;
    if (game < 0 || game >= PG_GAMES || score <= 0) return -1;
    g = &d->game[game];
    for (i = 0; i < g->count && g->top[i].score >= score; ++i) {}
    if (i >= SV_TOP) return -1;
    if (g->count < SV_TOP) ++g->count;
    for (j = g->count - 1; j > i; --j) g->top[j] = g->top[j - 1];
    g->top[i].score = score;
    g->top[i].level = level;
    g->top[i].difficulty = difficulty;
    g->top[i].when = when;
    return i;
}

static inline int sv_best(const sv_data *d, int game) { return d->game[game].count ? d->game[game].top[0].score : 0; }

/* Where a goal stands: the value to compare with goal->need. status may be NULL outside a game. */
static inline int sv_progress(const sv_data *d, const sv_goal *goal, const pg_status *st, int accuracy)
{
    int i, n = 0;
    uint64_t total = 0;
    switch (goal->type) {
    case SV_SCORE: n = sv_best(d, goal->game); return st && st->score > n ? st->score : n;
    case SV_LEVEL:
        for (i = 0; i < d->game[goal->game].count; ++i)
            if (d->game[goal->game].top[i].level > n) n = d->game[goal->game].top[i].level;
        return st && st->level > n ? st->level : n;
    case SV_COMBO: return st ? st->best_combo : 0;
    case SV_CLEAR: return st && st->won ? 1 : 0;
    case SV_ACCURACY: return st && st->won ? accuracy : 0;
    case SV_ALL_GAMES:
        for (i = 0; i < PG_GAMES; ++i) n += d->game[i].plays > 0;
        return n;
    case SV_TOTAL_PLAYS:
        for (i = 0; i < PG_GAMES; ++i) total += d->game[i].plays;
        return total > 1000000 ? 1000000 : (int)total;
    case SV_TOTAL_MINUTES:
        for (i = 0; i < PG_GAMES; ++i) total += d->game[i].seconds;
        return total / 60 > 1000000 ? 1000000 : (int)(total / 60);
    default: return 0;
    }
}

/* Marks what has just been reached for `game` (and the general goals); returns the first new goal's index or -1. */
static inline int sv_award(sv_data *d, int game, const pg_status *st, int accuracy, uint64_t when)
{
    int i, first = -1;
    for (i = 0; i < SV_GOALS; ++i) {
        const sv_goal *g = &sv_goals[i];
        if (d->earned[i] || (g->game >= 0 && g->game != game)) continue;
        if (sv_progress(d, g, g->game >= 0 ? st : 0, accuracy) >= g->need) {
            d->earned[i] = when ? when : 1;
            if (first < 0) first = i;
        }
    }
    return first;
}

/* ---------------------------------------------------------------- the file */

typedef struct sv_out { char *p; int n, cap; } sv_out;

static inline void sv_puts(sv_out *o, const char *s)
{
    while (*s && o->n < o->cap) o->p[o->n++] = *s++;
}

static inline void sv_putu(sv_out *o, uint64_t v)
{
    char t[24];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n && o->n < o->cap) o->p[o->n++] = t[--n];
}

static inline void sv_field(sv_out *o, uint64_t v)
{
    sv_puts(o, " ");
    sv_putu(o, v);
}

static inline int sv_format(const sv_data *d, char *buf, int cap)
{
    sv_out o = {buf, 0, cap};
    int i, k;
    const int set[5] = {d->music, d->sfx, d->shake, d->difficulty, d->fullscreen};
    static const char *const names[5] = {"music", "sfx", "shake", "difficulty", "fullscreen"};
    sv_puts(&o, "popion 1\n");
    for (i = 0; i < 5; ++i) {
        sv_puts(&o, "set ");
        sv_puts(&o, names[i]);
        sv_field(&o, (uint64_t)set[i]);
        sv_puts(&o, "\n");
    }
    for (i = 0; i < PG_GAMES; ++i) {
        const sv_game *g = &d->game[i];
        if (g->plays || g->seconds) {
            sv_puts(&o, "stat ");
            sv_puts(&o, sv_ids[i]);
            sv_field(&o, g->plays);
            sv_field(&o, g->seconds);
            sv_puts(&o, "\n");
        }
        for (k = 0; k < g->count; ++k) {
            sv_puts(&o, "score ");
            sv_puts(&o, sv_ids[i]);
            sv_field(&o, (uint64_t)g->top[k].score);
            sv_field(&o, (uint64_t)g->top[k].level);
            sv_field(&o, (uint64_t)g->top[k].difficulty);
            sv_field(&o, g->top[k].when);
            sv_puts(&o, "\n");
        }
    }
    for (i = 0; i < SV_GOALS; ++i)
        if (d->earned[i]) {
            sv_puts(&o, "goal ");
            sv_puts(&o, sv_goals[i].id);
            sv_field(&o, d->earned[i]);
            sv_puts(&o, "\n");
        }
    return o.n;
}

/* The next space-separated word of a line, at most cap-1 characters. */
static inline const char *sv_word(const char *s, const char *end, char *out, int cap)
{
    int n = 0;
    while (s < end && *s == ' ') ++s;
    while (s < end && *s != ' ') {
        if (n + 1 < cap) out[n++] = *s;
        ++s;
    }
    out[n] = 0;
    return s;
}

static inline int sv_num(const char **s, const char *end, uint64_t *v)
{
    char w[24];
    int i;
    *s = sv_word(*s, end, w, sizeof w);
    if (!w[0]) return 0;
    *v = 0;
    for (i = 0; w[i]; ++i) {
        if (w[i] < '0' || w[i] > '9' || i > 19) return 0;
        *v = *v * 10 + (uint64_t)(w[i] - '0');
    }
    return 1;
}

static inline int sv_game_of(const char *id)
{
    int i;
    for (i = 0; i < PG_GAMES; ++i)
        if (sv_eq(id, sv_ids[i])) return i;
    return -1;
}

/* Reads `len` bytes over the defaults. */
static inline void sv_parse(const char *text, int len, sv_data *d)
{
    const char *p = text, *stop = text + len;
    sv_default(d);
    while (p < stop) {
        const char *end = p, *s;
        char verb[8], id[24];
        uint64_t v[4];
        int i, g;
        while (end < stop && *end != '\n') ++end;
        s = sv_word(p, end, verb, sizeof verb);
        s = sv_word(s, end, id, sizeof id);
        p = end + 1;
        if (sv_eq(verb, "set")) {
            if (!sv_num(&s, end, &v[0])) continue;
            if (sv_eq(id, "music")) d->music = v[0] > 100 ? 100 : (int)v[0];
            else if (sv_eq(id, "sfx")) d->sfx = v[0] > 100 ? 100 : (int)v[0];
            else if (sv_eq(id, "shake")) d->shake = v[0] != 0;
            else if (sv_eq(id, "difficulty")) d->difficulty = v[0] < PG_DIFFICULTIES ? (int)v[0] : PG_NORMAL;
            else if (sv_eq(id, "fullscreen")) d->fullscreen = v[0] != 0;
        } else if (sv_eq(verb, "stat")) {
            g = sv_game_of(id);
            if (g < 0 || !sv_num(&s, end, &v[0]) || !sv_num(&s, end, &v[1])) continue;
            d->game[g].plays = v[0] > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)v[0];
            d->game[g].seconds = v[1];
        } else if (sv_eq(verb, "score")) {
            g = sv_game_of(id);
            for (i = 0; i < 4; ++i)
                if (!sv_num(&s, end, &v[i])) break;
            if (g < 0 || i < 4 || v[0] > 0x7FFFFFFF || v[1] > 100000 || v[2] >= PG_DIFFICULTIES) continue;
            sv_add_score(d, g, (int)v[0], (int)v[1], (int)v[2], v[3]);
        } else if (sv_eq(verb, "goal")) {
            if (!sv_num(&s, end, &v[0])) continue;
            for (i = 0; i < SV_GOALS; ++i)
                if (sv_eq(id, sv_goals[i].id)) d->earned[i] = v[0];
        }
    }
}

#endif
