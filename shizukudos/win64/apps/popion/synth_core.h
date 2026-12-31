/* SPDX-License-Identifier: GPL-2.0-only
 * Popion's sound: a small synthesiser that plays original loops and effects into interleaved 16-bit stereo. No
 * samples and no files; every tune below is written for Popion. Portable, so the host test can render it. */
#ifndef PG_SYNTH_CORE_H
#define PG_SYNTH_CORE_H
#include <stdint.h>

#define SY_RATE 44100
#define SY_VOICES 24
#define SY_STEPS 16                  /* steps (sixteenth notes) in one bar */

enum { SY_SQUARE, SY_TRIANGLE, SY_SAW, SY_PULSE, SY_NOISE };

typedef struct sy_voice {
    int live, wave;
    uint32_t phase, inc, noise;
    int32_t slide;                   /* change of inc per sample */
    int vol, age, len, attack;
    int pan;                         /* 0 left .. 256 right */
    int music;
} sy_voice;

/* A song: a loop of bars. Notes are MIDI numbers, 0 rests. */
typedef struct sy_bar { uint8_t lead[SY_STEPS], bass[SY_STEPS], chord[3], drums[SY_STEPS]; } sy_bar;
typedef struct sy_song { const char *name; int bpm, bars, lead_wave; const sy_bar *bar; const uint8_t *order; int orders; } sy_song;

enum { SY_KICK = 1, SY_SNARE = 2, SY_HAT = 4 };

typedef struct sy_state {
    sy_voice v[SY_VOICES];
    const sy_song *song;
    int loop;                        /* 0: stop after the last order */
    int step, step_left, step_len;   /* sequencer position, in steps and samples */
    long long song_samples;          /* rendered since the song began */
    int music_vol, sfx_vol;          /* 0..100 */
    uint32_t seed;
} sy_state;

/* phase increments of MIDI notes 72..83 (C5..B5) at 44100 Hz: f * 2^32 / 44100 */
static inline uint32_t sy_note_inc(int note)
{
    static const uint32_t top[12] = {50960238, 53990491, 57200933, 60602278, 64205876, 68023757,
                                     72068660, 76354085, 80894335, 85704563, 90800821, 96200119};
    int oct;
    if (note < 12 || note > 107) return 0;
    oct = note / 12 - 6;             /* 72 / 12 == 6 */
    return oct >= 0 ? top[note % 12] << oct : top[note % 12] >> -oct;
}

static inline void sy_init(sy_state *s)
{
    __builtin_memset(s, 0, sizeof *s);
    s->music_vol = 60;
    s->sfx_vol = 80;
    s->seed = 0x1234567u;
}

static inline sy_voice *sy_alloc(sy_state *s, int music)
{
    int i, oldest = -1;
    for (i = 0; i < SY_VOICES; ++i)
        if (!s->v[i].live) return &s->v[i];
    for (i = 0; i < SY_VOICES; ++i)
        if (s->v[i].music == music && (oldest < 0 || s->v[i].age > s->v[oldest].age)) oldest = i;
    return &s->v[oldest < 0 ? 0 : oldest];
}

/* from, to: MIDI notes (a slide between them); len_ms; vol 0..255; pan 0..256 */
static inline void sy_tone(sy_state *s, int wave, int from, int to, int len_ms, int vol, int pan, int music)
{
    sy_voice *v = sy_alloc(s, music);
    uint32_t a = sy_note_inc(from), b = sy_note_inc(to);
    __builtin_memset(v, 0, sizeof *v);
    v->live = 1;
    v->wave = wave;
    v->inc = a;
    v->len = len_ms * (SY_RATE / 100) / 10;
    if (v->len < 64) v->len = 64;
    v->slide = (int32_t)(((long long)b - (long long)a) / v->len);
    v->vol = vol;
    v->attack = 96;
    v->pan = pan;
    v->music = music;
    v->noise = s->seed = s->seed * 1664525u + 1013904223u;
}

enum {
    SY_FX_BOUNCE, SY_FX_BREAK, SY_FX_POWER, SY_FX_SHOOT, SY_FX_BOOM, SY_FX_HURT, SY_FX_JUMP, SY_FX_CAPTURE,
    SY_FX_COIN, SY_FX_SWAP, SY_FX_NO, SY_FX_LEVEL, SY_FX_OVER, SY_FX_CLICK, SY_FX_HIT, SY_FX_MISS
};

/* lift raises the pitch, for combos */
static inline void sy_effect(sy_state *s, int fx, int lift)
{
    if (lift > 24) lift = 24;
    if (lift < 0) lift = 0;
    switch (fx) {
    case SY_FX_BOUNCE: sy_tone(s, SY_TRIANGLE, 69, 69, 45, 150, 128, 0); break;
    case SY_FX_BREAK: sy_tone(s, SY_SQUARE, 72 + lift, 79 + lift, 70, 80, 128, 0);
                      sy_tone(s, SY_NOISE, 84, 84, 40, 60, 128, 0); break;
    case SY_FX_POWER: sy_tone(s, SY_SQUARE, 60, 84, 260, 90, 128, 0);
                      sy_tone(s, SY_TRIANGLE, 67, 91, 260, 90, 128, 0); break;
    case SY_FX_SHOOT: sy_tone(s, SY_PULSE, 93, 76, 40, 26, 128, 0); break;
    case SY_FX_BOOM: sy_tone(s, SY_NOISE, 60, 36, 320, 150, 128, 0);
                     sy_tone(s, SY_TRIANGLE, 45, 28, 260, 170, 128, 0); break;
    case SY_FX_HURT: sy_tone(s, SY_SAW, 55, 36, 340, 120, 128, 0); break;
    case SY_FX_JUMP: sy_tone(s, SY_TRIANGLE, 60, 76, 120, 130, 128, 0); break;
    case SY_FX_CAPTURE: sy_tone(s, SY_TRIANGLE, 76 + lift, 76 + lift, 90, 140, 128, 0);
                        sy_tone(s, SY_TRIANGLE, 83 + lift, 83 + lift, 160, 100, 128, 0); break;
    case SY_FX_COIN: sy_tone(s, SY_SQUARE, 88, 88, 55, 55, 128, 0);
                     sy_tone(s, SY_SQUARE, 95, 95, 130, 45, 128, 0); break;
    case SY_FX_SWAP: sy_tone(s, SY_TRIANGLE, 64, 71, 90, 110, 128, 0); break;
    case SY_FX_NO: sy_tone(s, SY_SQUARE, 52, 50, 160, 80, 128, 0); break;
    case SY_FX_LEVEL: sy_tone(s, SY_SQUARE, 72, 72, 120, 80, 96, 0);
                      sy_tone(s, SY_SQUARE, 76, 76, 220, 70, 160, 0);
                      sy_tone(s, SY_TRIANGLE, 79, 91, 420, 100, 128, 0); break;
    case SY_FX_OVER: sy_tone(s, SY_SQUARE, 67, 43, 700, 80, 128, 0);
                     sy_tone(s, SY_TRIANGLE, 55, 31, 800, 130, 128, 0); break;
    case SY_FX_CLICK: sy_tone(s, SY_TRIANGLE, 84, 84, 30, 90, 128, 0); break;
    case SY_FX_HIT: sy_tone(s, SY_TRIANGLE, 96, 96, 40, 90, 128, 0); break;
    case SY_FX_MISS: sy_tone(s, SY_NOISE, 48, 48, 70, 50, 128, 0); break;
    default: break;
    }
}

/* ---------------------------------------------------------------- tunes */

#define K SY_KICK
#define S SY_SNARE
#define H SY_HAT
/* 0 Am, 1 F, 2 C, 3 G, 4 Dm, 5 E */
static const sy_bar sy_bars_menu[] = {
    {{76,0,0,0, 72,0,0,0, 69,0,0,0, 72,0,74,0}, {45,0,0,0, 0,0,45,0, 52,0,0,0, 0,0,45,0}, {57,60,64}, {K,0,H,0, 0,0,H,0, K,0,H,0, 0,0,H,0}},
    {{77,0,0,0, 0,0,76,0, 72,0,0,0, 0,0,0,0}, {41,0,0,0, 0,0,41,0, 48,0,0,0, 0,0,41,0}, {53,57,60}, {K,0,H,0, 0,0,H,0, K,0,H,0, 0,0,H,0}},
    {{79,0,0,0, 76,0,0,0, 72,0,0,0, 76,0,79,0}, {48,0,0,0, 0,0,48,0, 55,0,0,0, 0,0,48,0}, {60,64,67}, {K,0,H,0, 0,0,H,0, K,0,H,0, 0,0,H,0}},
    {{74,0,0,0, 0,0,71,0, 67,0,0,0, 0,0,0,0}, {43,0,0,0, 0,0,43,0, 50,0,0,0, 0,0,43,0}, {55,59,62}, {K,0,H,0, 0,0,H,0, K,0,H,0, S,0,H,H}},
};
static const sy_bar sy_bars_drive[] = {
    {{69,0,72,0, 76,0,72,0, 81,0,76,0, 72,0,76,0}, {33,0,45,0, 33,0,45,0, 33,0,45,0, 33,0,45,0}, {57,60,64}, {K,0,H,0, K|S,0,H,0, K,0,H,0, K|S,0,H,H}},
    {{69,0,72,0, 77,0,72,0, 81,0,77,0, 72,0,77,0}, {29,0,41,0, 29,0,41,0, 29,0,41,0, 29,0,41,0}, {53,57,60}, {K,0,H,0, K|S,0,H,0, K,0,H,0, K|S,0,H,H}},
    {{67,0,72,0, 76,0,72,0, 79,0,76,0, 72,0,76,0}, {36,0,48,0, 36,0,48,0, 36,0,48,0, 36,0,48,0}, {60,64,67}, {K,0,H,0, K|S,0,H,0, K,0,H,0, K|S,0,H,H}},
    {{67,0,71,0, 74,0,71,0, 79,0,74,0, 83,0,81,0}, {31,0,43,0, 31,0,43,0, 31,0,43,0, 31,0,43,0}, {55,59,62}, {K,0,H,0, K|S,0,H,0, K,0,H,0, S,S,S,S}},
    {{81,0,0,81, 0,0,79,0, 76,0,0,0, 72,0,74,0}, {38,0,50,0, 38,0,50,0, 38,0,50,0, 38,0,50,0}, {62,65,69}, {K,H,H,H, K|S,H,H,H, K,H,H,H, K|S,H,H,H}},
    {{80,0,0,0, 76,0,0,0, 71,0,76,0, 80,0,83,0}, {28,0,40,0, 28,0,40,0, 28,0,40,0, 28,0,40,0}, {52,56,59}, {K,H,H,H, K|S,H,H,H, K,H,S,H, S,S,S,S}},
};
static const sy_bar sy_bars_calm[] = {
    {{72,0,0,0, 0,0,0,0, 76,0,0,0, 0,0,0,0}, {48,0,0,0, 0,0,0,0, 43,0,0,0, 0,0,0,0}, {60,64,67}, {0,0,H,0, 0,0,H,0, 0,0,H,0, 0,0,H,0}},
    {{74,0,0,0, 71,0,0,0, 67,0,0,0, 0,0,0,0}, {43,0,0,0, 0,0,0,0, 50,0,0,0, 0,0,0,0}, {55,59,62}, {0,0,H,0, 0,0,H,0, 0,0,H,0, 0,0,H,0}},
    {{72,0,0,0, 0,0,69,0, 64,0,0,0, 0,0,0,0}, {45,0,0,0, 0,0,0,0, 40,0,0,0, 0,0,0,0}, {57,60,64}, {0,0,H,0, 0,0,H,0, 0,0,H,0, 0,0,H,0}},
    {{69,0,0,0, 72,0,0,0, 77,0,0,0, 76,0,74,0}, {41,0,0,0, 0,0,0,0, 48,0,0,0, 0,0,0,0}, {53,57,60}, {0,0,H,0, 0,0,H,0, 0,0,H,0, 0,0,H,H}},
};
#undef K
#undef S
#undef H

static const uint8_t sy_order_menu[] = {0, 1, 2, 3};
static const uint8_t sy_order_drive[] = {0, 1, 2, 3, 0, 1, 2, 3, 4, 1, 4, 5};
static const uint8_t sy_order_calm[] = {0, 1, 2, 3};
/* the rhythm game's three stages */
static const uint8_t sy_order_beat1[] = {0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3};
static const uint8_t sy_order_beat2[] = {0, 1, 2, 3, 0, 1, 2, 3, 4, 1, 4, 5, 0, 1, 2, 3, 4, 1, 4, 5};
static const uint8_t sy_order_beat3[] = {4, 1, 4, 5, 0, 1, 2, 3, 4, 1, 4, 5, 0, 1, 2, 3, 4, 1, 4, 5, 0, 1, 2, 3};

enum { SY_SONG_MENU, SY_SONG_DRIVE, SY_SONG_CALM, SY_SONG_BEAT1, SY_SONG_BEAT2, SY_SONG_BEAT3, SY_SONGS };

static inline const sy_song *sy_song_get(int id)
{
    static const sy_song songs[SY_SONGS] = {
        {"Lantern Lobby", 96, 4, SY_TRIANGLE, sy_bars_menu, sy_order_menu, 4},
        {"Comet Drive", 132, 6, SY_PULSE, sy_bars_drive, sy_order_drive, 12},
        {"Paper Tide", 80, 4, SY_TRIANGLE, sy_bars_calm, sy_order_calm, 4},
        {"Window Light", 100, 4, SY_SQUARE, sy_bars_menu, sy_order_beat1, 20},
        {"Comet Drive", 128, 6, SY_PULSE, sy_bars_drive, sy_order_beat2, 20},
        {"Night Express", 156, 6, SY_SQUARE, sy_bars_drive, sy_order_beat3, 24},
    };
    return id >= 0 && id < SY_SONGS ? &songs[id] : 0;
}

static inline int sy_step_samples(const sy_song *g) { return SY_RATE * 60 / g->bpm / 4; }
static inline int sy_song_steps(const sy_song *g) { return g->orders * SY_STEPS; }
static inline int sy_song_ms(const sy_song *g) { return (int)((long long)sy_song_steps(g) * sy_step_samples(g) * 1000 / SY_RATE); }

static inline void sy_play(sy_state *s, int id, int loop)
{
    int i;
    for (i = 0; i < SY_VOICES; ++i)
        if (s->v[i].music) s->v[i].live = 0;
    s->song = sy_song_get(id);
    s->loop = loop;
    s->step = 0;
    s->step_left = 0;
    s->step_len = s->song ? sy_step_samples(s->song) : 0;
    s->song_samples = 0;
}

static inline void sy_sequence(sy_state *s)
{
    const sy_song *g = s->song;
    const sy_bar *b;
    int step_ms = s->step_len * 1000 / SY_RATE, at = s->step % SY_STEPS, i;
    if (!g) return;
    if (s->step >= sy_song_steps(g)) {
        if (!s->loop) return;
        s->step = 0;
    }
    b = &g->bar[g->order[s->step / SY_STEPS]];
    at = s->step % SY_STEPS;
    if (b->lead[at]) sy_tone(s, g->lead_wave, b->lead[at], b->lead[at], step_ms * 2, g->lead_wave == SY_TRIANGLE ? 100 : 46, 150, 1);
    if (b->bass[at]) sy_tone(s, SY_TRIANGLE, b->bass[at], b->bass[at], step_ms * 2, 120, 110, 1);
    if (at == 0)
        for (i = 0; i < 3; ++i) sy_tone(s, SY_TRIANGLE, b->chord[i], b->chord[i], step_ms * 14, 30, 60 + i * 68, 1);
    if (b->drums[at] & SY_KICK) sy_tone(s, SY_TRIANGLE, 48, 24, 90, 170, 128, 1);
    if (b->drums[at] & SY_SNARE) sy_tone(s, SY_NOISE, 76, 76, 90, 52, 140, 1);
    if (b->drums[at] & SY_HAT) sy_tone(s, SY_NOISE, 105, 105, 25, 24, 170, 1);
    ++s->step;
}

static inline void sy_render(sy_state *s, int16_t *out, int frames)
{
    int n, i;
    for (n = 0; n < frames; ++n) {
        int l = 0, r = 0;
        if (s->song) {
            if (s->step_left <= 0) {
                sy_sequence(s);
                s->step_left = s->step_len;
            }
            --s->step_left;
            ++s->song_samples;
        }
        for (i = 0; i < SY_VOICES; ++i) {
            sy_voice *v = &s->v[i];
            int sample, env, left_over;
            uint32_t prev;
            if (!v->live) continue;
            prev = v->phase;
            v->phase += v->inc;
            v->inc += (uint32_t)v->slide;
            switch (v->wave) {
            case SY_SQUARE: sample = v->phase < 0x80000000u ? 9000 : -9000; break;
            case SY_PULSE: sample = v->phase < 0x40000000u ? 10000 : -5000; break;
            case SY_SAW: sample = (int)(v->phase >> 18) - 8192; break;
            case SY_TRIANGLE: {
                int t = (int)(v->phase >> 17);          /* 0..32767 */
                sample = (t < 16384 ? t : 32767 - t) * 2 - 16384;
                break;
            }
            default:                                     /* noise, clocked by the pitch */
                if (((v->phase ^ prev) & 0xC0000000u) != 0) v->noise = (v->noise >> 1) ^ ((0u - (v->noise & 1u)) & 0xB400u);
                sample = (v->noise & 1u) ? 8000 : -8000;
                break;
            }
            left_over = v->len - v->age;
            env = v->age < v->attack ? v->age * 256 / v->attack : (int)((long long)left_over * 256 / (v->len - v->attack + 1));
            sample = sample * env / 256 * v->vol / 256 * (v->music ? s->music_vol : s->sfx_vol) / 100;
            l += sample * (256 - v->pan) / 128;
            r += sample * v->pan / 128;
            if (++v->age >= v->len) v->live = 0;
        }
        out[n * 2] = (int16_t)(l > 32767 ? 32767 : l < -32768 ? -32768 : l);
        out[n * 2 + 1] = (int16_t)(r > 32767 ? 32767 : r < -32768 ? -32768 : r);
    }
}

#endif
