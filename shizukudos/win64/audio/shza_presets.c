/* SPDX-License-Identifier: GPL-2.0-only
 * See shza_presets.h. The curves are ShizukuOS's own. */
#include "shza_presets.h"

typedef struct {
    const char *key;
    uint16_t name[12];
    int8_t eq[SHZA_EQ_BANDS];       /* dB */
    int8_t preamp, bass, treble;    /* dB */
    uint8_t harmonics, dialogue, leveler, night;    /* percent */
} preset;

/* Names are UTF-16 code units: 평탄 음악 영화 게임 음성 야간, "저음 강화", "또렷한 고음". */
static const preset table[SHZA_PRESETS] = {
    { "flat",   { 0xd3c9, 0xd0c4 },                                  { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },     0, 0, 0,  0,  0,  0,  0 },
    { "music",  { 0xc74c, 0xc545 },                                  { 3, 2, 1, 0, -1, -1, 0, 1, 2, 3 },  -3, 1, 0,  0,  0,  0,  0 },
    { "movie",  { 0xc601, 0xd654 },                                  { 3, 2, 0, 0, 0, 1, 2, 1, 1, 1 },    -3, 3, 0,  0, 50,  0,  0 },
    { "game",   { 0xac8c, 0xc784 },                                  { 1, 1, 0, 0, 0, 1, 3, 3, 2, 1 },    -3, 2, 0,  0,  0, 20,  0 },
    { "voice",  { 0xc74c, 0xc131 },                                  { -6, -4, -1, 1, 2, 3, 3, 1, -1, -2 }, -3, 0, 0,  0, 70, 30,  0 },
    { "night",  { 0xc57c, 0xac04 },                                  { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },     0, 0, 0,  0, 30, 60, 80 },
    { "bass",   { 0xc800, 0xc74c, ' ', 0xac15, 0xd654 },             { 4, 3, 2, 0, 0, 0, 0, 0, 0, 0 },    -6, 6, 0, 50,  0,  0,  0 },
    { "treble", { 0xb610, 0xb837, 0xd55c, ' ', 0xace0, 0xc74c },     { 0, 0, 0, 0, 0, 0, 1, 2, 3, 3 },    -4, 0, 4,  0, 20,  0,  0 },
};

const char *shza_preset_key(unsigned i) { return i < SHZA_PRESETS ? table[i].key : 0; }
const uint16_t *shza_preset_name(unsigned i) { return i < SHZA_PRESETS ? table[i].name : 0; }

int shza_preset_apply(unsigned i, shza_fx_params *p)
{
    const preset *s;
    unsigned b, eq = 0;
    if (i >= SHZA_PRESETS) return 0;
    s = &table[i];
    for (b = 0; b < SHZA_EQ_BANDS; ++b) {
        p->eq_db[b] = (float)s->eq[b];
        if (s->eq[b]) eq = 1;
    }
    p->eq_on = eq;
    /* correction filters bring their own preamp: keep it when it is the lower one */
    if (!p->peq_count || (float)s->preamp < p->preamp_db) p->preamp_db = (float)s->preamp;
    p->bass_db = (float)s->bass;
    p->treble_db = (float)s->treble;
    p->bass_harmonics = (float)s->harmonics / 100.0f;
    p->dialogue = (float)s->dialogue / 100.0f;
    p->leveler = (float)s->leveler / 100.0f;
    p->night = (float)s->night / 100.0f;
    return 1;
}

/* ---- correction files */
typedef struct { const char *p, *end; } cursor;

static void blanks(cursor *c) { while (c->p < c->end && (*c->p == ' ' || *c->p == '\t')) ++c->p; }

static int word(cursor *c, const char *w)          /* case-blind; advances past it */
{
    const char *p;
    blanks(c);
    for (p = c->p; *w; ++w, ++p)
        if (p >= c->end || ((*p | 0x20) != (*w | 0x20))) return 0;
    if (p < c->end && ((*p | 0x20) >= 'a' && (*p | 0x20) <= 'z') && ((p[-1] | 0x20) >= 'a' && (p[-1] | 0x20) <= 'z')) return 0;
    c->p = p;
    return 1;
}

static int number(cursor *c, float *out)           /* [+-]digits[.digits], at most 1e7 */
{
    double v = 0, scale = 1;
    int neg = 0, digits = 0;
    blanks(c);
    if (c->p < c->end && (*c->p == '-' || *c->p == '+')) neg = *c->p++ == '-';
    for (; c->p < c->end && *c->p >= '0' && *c->p <= '9'; ++c->p, ++digits)
        if (v < 1e7) v = v * 10 + (*c->p - '0');
    if (c->p < c->end && *c->p == '.')
        for (++c->p; c->p < c->end && *c->p >= '0' && *c->p <= '9'; ++c->p, ++digits) {
            if (scale > 1e-7) { scale /= 10; v += (*c->p - '0') * scale; }
        }
    if (!digits) return 0;
    *out = (float)(neg ? -v : v);
    return 1;
}

static float clamp(float v, float lo, float hi) { return v < lo ? lo : v > hi ? hi : v; }

static int filter_line(cursor c, shza_band *b)
{
    static const struct { const char *name; uint32_t type; } types[] = {
        { "PEQ", SHZA_PEQ_PEAK }, { "PK", SHZA_PEQ_PEAK }, { "LSC", SHZA_PEQ_LOWSHELF }, { "LSQ", SHZA_PEQ_LOWSHELF },
        { "LS", SHZA_PEQ_LOWSHELF }, { "HSC", SHZA_PEQ_HIGHSHELF }, { "HSQ", SHZA_PEQ_HIGHSHELF }, { "HS", SHZA_PEQ_HIGHSHELF },
        { "LPQ", SHZA_PEQ_LOWPASS }, { "LP", SHZA_PEQ_LOWPASS }, { "HPQ", SHZA_PEQ_HIGHPASS }, { "HP", SHZA_PEQ_HIGHPASS },
        { "NO", SHZA_PEQ_NOTCH },
    };
    float index;
    unsigned i;
    if (!word(&c, "Filter")) return 0;
    number(&c, &index);                             /* "Filter 1:" or "Filter:" */
    blanks(&c);
    if (c.p >= c.end || *c.p != ':') return 0;
    ++c.p;
    if (!word(&c, "ON")) return 0;
    for (i = 0; i < sizeof types / sizeof types[0] && !word(&c, types[i].name); ++i) ;
    if (i == sizeof types / sizeof types[0]) return 0;
    b->type = types[i].type;
    b->gain_db = 0;
    b->q = 0.707f;
    if (!word(&c, "Fc") || !number(&c, &b->hz) || !word(&c, "Hz")) return 0;
    if (word(&c, "Gain")) {
        if (!number(&c, &b->gain_db) || !word(&c, "dB")) return 0;
    }
    if (word(&c, "Q") && !number(&c, &b->q)) return 0;
    if (b->hz < 10.0f || b->hz > 23000.0f) return 0;
    b->gain_db = clamp(b->gain_db, -24.0f, 24.0f);
    b->q = clamp(b->q, 0.1f, 30.0f);
    return 1;
}

int shza_correction_parse(const char *text, size_t length, shza_fx_params *p)
{
    shza_band found[SHZA_PEQ_BANDS];
    float preamp = 0;
    unsigned n = 0, i;
    size_t at = 0;
    if (length > SHZA_CORRECTION_MAX) return -1;
    if (length >= 3 && (uint8_t)text[0] == 0xef && (uint8_t)text[1] == 0xbb && (uint8_t)text[2] == 0xbf) at = 3;
    while (at < length) {
        cursor c, d;
        shza_band b;
        size_t end = at;
        while (end < length && text[end] != '\n' && text[end] != '\r') ++end;
        c.p = text + at;
        c.end = text + end;
        d = c;
        if (word(&d, "Preamp")) {
            float v;
            blanks(&d);
            if (d.p < d.end && *d.p == ':') { ++d.p; if (number(&d, &v)) preamp = clamp(v, -24.0f, 12.0f); }
        } else if (n < SHZA_PEQ_BANDS && filter_line(c, &b)) {
            found[n++] = b;
        }
        at = end + 1;
    }
    if (!n) return -1;
    for (i = 0; i < n; ++i) p->peq[i] = found[i];
    p->peq_count = n;
    p->preamp_db = preamp;
    return (int)n;
}
