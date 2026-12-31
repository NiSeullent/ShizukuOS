/* SPDX-License-Identifier: GPL-2.0-only
 * Host check and mutation fuzz of the sound presets and the correction file reader (win64/audio/shza_presets.c).
 *   cc -O1 -g -fsanitize=address,undefined -o h h_u_audio_presets.c ../audio/shza_presets.c && ./h */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../audio/shza_presets.h"

static int fails;
#define CK(n, c) do { const int ok_ = (c); if (!ok_) ++fails; printf("%s: %s\n", ok_ ? "PASS" : "FAIL", n); } while (0)
static int near(float a, float b) { return a - b < 0.001f && b - a < 0.001f; }

static const char autoeq[] =
    "Preamp: -6.1 dB\r\n"
    "Filter 1: ON LSC Fc 105 Hz Gain 6.5 dB Q 0.70\r\n"
    "Filter 2: ON PK Fc 170 Hz Gain -2.2 dB Q 0.53\r\n"
    "Filter 3: OFF PK Fc 500 Hz Gain 9 dB Q 1\r\n"
    "Filter 4: ON HSC Fc 10000 Hz Gain 2.0 dB Q 0.70\r\n"
    "Filter 5: ON HP Fc 30 Hz\r\n"
    "# a comment\r\n"
    "Filter 6: ON PK Fc 99999 Hz Gain 1 dB Q 1\r\n";

static int sane(const shza_fx_params *p)
{
    unsigned i;
    if (p->peq_count > SHZA_PEQ_BANDS || p->preamp_db < -24 || p->preamp_db > 12) return 0;
    for (i = 0; i < p->peq_count; ++i) {
        const shza_band *b = &p->peq[i];
        if (b->type < SHZA_PEQ_PEAK || b->type > SHZA_PEQ_NOTCH || !(b->hz >= 10 && b->hz <= 23000) ||
            !(b->gain_db >= -24 && b->gain_db <= 24) || !(b->q >= 0.1f && b->q <= 30)) return 0;
    }
    return 1;
}

int main(void)
{
    shza_fx_params p, q;
    unsigned i;
    int n;
    memset(&p, 0, sizeof p);
    p.size = sizeof p;
    p.enabled = 1;
    n = shza_correction_parse(autoeq, sizeof autoeq - 1, &p);
    CK("an AutoEq file gives its four usable bands", n == 4 && p.peq_count == 4);
    CK("preamp", near(p.preamp_db, -6.1f));
    CK("low shelf", p.peq[0].type == SHZA_PEQ_LOWSHELF && near(p.peq[0].hz, 105) && near(p.peq[0].gain_db, 6.5f) && near(p.peq[0].q, 0.7f));
    CK("peak with a negative gain", p.peq[1].type == SHZA_PEQ_PEAK && near(p.peq[1].gain_db, -2.2f));
    CK("high shelf", p.peq[2].type == SHZA_PEQ_HIGHSHELF && near(p.peq[2].hz, 10000));
    CK("a high pass without gain or Q", p.peq[3].type == SHZA_PEQ_HIGHPASS && near(p.peq[3].gain_db, 0) && near(p.peq[3].q, 0.707f));
    q = p;
    CK("text without filters is refused and changes nothing",
       shza_correction_parse("Preamp: -3 dB\nhello\n", 20, &p) == -1 && !memcmp(&p, &q, sizeof p));
    CK("an empty text is refused", shza_correction_parse("", 0, &p) == -1);
    CK("an oversized text is refused", shza_correction_parse(autoeq, SHZA_CORRECTION_MAX + 1, &p) == -1);

    p.spatial_mode = SHZA_SPATIAL_HEADPHONES;
    p.balance = 0.5f;
    CK("a preset keeps spatial mode, balance and correction",
       shza_preset_apply(1, &p) && p.spatial_mode == SHZA_SPATIAL_HEADPHONES && near(p.balance, 0.5f) && p.peq_count == 4);
    CK("and the lower of the two preamps", near(p.preamp_db, -6.1f) && p.eq_on && near(p.eq_db[0], 3));
    CK("flat switches the equaliser off", shza_preset_apply(0, &p) && !p.eq_on && near(p.bass_db, 0));
    CK("unknown preset", !shza_preset_apply(SHZA_PRESETS, &p) && !shza_preset_key(SHZA_PRESETS) && !shza_preset_name(SHZA_PRESETS));
    for (i = 0; i < SHZA_PRESETS; ++i)
        if (!shza_preset_key(i) || !shza_preset_name(i) || !shza_preset_name(i)[0]) break;
    CK("every preset has a key and a name", i == SHZA_PRESETS);

    srand(1);
    for (i = 0; i < 200000; ++i) {
        size_t len = rand() % sizeof autoeq, k, edits = 1 + rand() % 8;
        char *t = malloc(len ? len : 1);
        memcpy(t, autoeq, len);
        for (k = 0; len && k < edits; ++k)
            t[rand() % len] = rand() % 3 ? "0123456789.-: \n\rFiltHzdBQONPK"[rand() % 29] : (char)rand();
        memset(&p, 0, sizeof p);
        shza_correction_parse(t, len, &p);
        free(t);
        if (!sane(&p)) break;
    }
    CK("200000 mutated files stay within bounds", i == 200000);
    printf("%d failure(s)\n", fails);
    return fails != 0;
}
