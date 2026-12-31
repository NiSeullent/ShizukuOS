/* SPDX-License-Identifier: GPL-2.0-only
 * Host measurements of the sound processing (win64/audio/shza_fx.c): frequency responses, dynamics, spatial cues.
 *   cc -O2 -o h_fx h_u_audio_fx.c ../audio/shza_fx.c ../audio/shza_mix.c -lm && ./h_fx */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../audio/shza_fx.h"

static int fails;
#define CK(n, c, ...) do { const int ok_ = (c); if (!ok_) ++fails; printf("%s: %s  [", ok_ ? "PASS" : "FAIL", n); printf(__VA_ARGS__); printf("]\n"); } while (0)

static shza_fx fx;
static float bus[SHZA_FX_BLOCK * SHZA_BUS], out[SHZA_FX_BLOCK * 2];

/* Feeds `blocks` blocks of a sine on bus channel ch (ch2 >= 0: the same on a second channel) and measures the last
 * quarter: RMS of each ear relative to the input's RMS, in dB. */
static void tone(const shza_fx_params *p, double hz, double amp, int ch, int ch2, int blocks, double *left, double *right)
{
    double el = 0, er = 0, ref = 0;
    int b, i;
    long n = 0;
    memset(&fx, 0, sizeof fx);
    shza_fx_set(&fx, p);
    for (b = 0; b < blocks; ++b) {
        memset(bus, 0, sizeof bus);
        for (i = 0; i < (int)SHZA_FX_BLOCK; ++i, ++n) {
            const float v = (float)(amp * sin(2 * M_PI * hz * n / 48000.0));
            bus[i * 8 + ch] = v;
            if (ch2 >= 0) bus[i * 8 + ch2] = v;
        }
        shza_fx_process(&fx, bus, out, SHZA_FX_BLOCK, ch > 1 || ch2 > 1);
        if (b >= blocks * 3 / 4)
            for (i = 0; i < (int)SHZA_FX_BLOCK; ++i) {
                el += (double)out[2 * i] * out[2 * i];
                er += (double)out[2 * i + 1] * out[2 * i + 1];
                ref += (double)bus[i * 8 + ch] * bus[i * 8 + ch];
            }
    }
    *left = 10 * log10(el / ref + 1e-30);
    if (right) *right = 10 * log10(er / ref + 1e-30);
}

static double response(const shza_fx_params *p, double hz)
{
    double l;
    tone(p, hz, 0.1, 0, 1, 80, &l, 0);
    return l;
}

int main(void)
{
    shza_fx_params p;
    double l, r, a, b;

    shza_fx_defaults(&p);
    CK("defaults change nothing", shza_fx_neutral(&p), "neutral");
    {
        int i, same = 1;
        memset(&fx, 0, sizeof fx);
        shza_fx_set(&fx, &p);
        memset(bus, 0, sizeof bus);
        for (i = 0; i < (int)SHZA_FX_BLOCK; ++i) { bus[8 * i] = (float)((i * 37 % 200) - 100) / 128.0f; bus[8 * i + 1] = -bus[8 * i] * 0.5f; }
        shza_fx_process(&fx, bus, out, SHZA_FX_BLOCK, 0);
        for (i = 0; i < (int)SHZA_FX_BLOCK; ++i) same &= out[2 * i] == bus[8 * i] && out[2 * i + 1] == bus[8 * i + 1];
        CK("defaults pass stereo through bit for bit", same, "%s", same ? "identical" : "differs");
    }

    shza_fx_defaults(&p);
    p.eq_on = 1; p.eq_db[5] = 6;                          /* 1 kHz */
    a = response(&p, 1000); b = response(&p, 100);
    CK("graphic EQ 1 kHz +6 dB", fabs(a - 6) < 0.3 && fabs(b) < 0.6, "1k %+.2f, 100 %+.2f", a, b);
    p.eq_db[5] = -9;
    a = response(&p, 1000);
    CK("graphic EQ 1 kHz -9 dB", fabs(a + 9) < 0.3, "%+.2f", a);

    shza_fx_defaults(&p);
    p.bass_db = 8;
    a = response(&p, 40); b = response(&p, 2000);
    CK("bass shelf", fabs(a - 8) < 0.8 && fabs(b) < 0.3, "40 Hz %+.2f, 2 kHz %+.2f", a, b);
    shza_fx_defaults(&p);
    p.treble_db = 6;
    a = response(&p, 14000); b = response(&p, 300);
    CK("treble shelf", fabs(a - 6) < 0.8 && fabs(b) < 0.3, "14 kHz %+.2f, 300 Hz %+.2f", a, b);

    shza_fx_defaults(&p);
    p.preamp_db = -6;
    p.peq_count = 2;
    p.peq[0].type = SHZA_PEQ_PEAK; p.peq[0].hz = 3000; p.peq[0].gain_db = -5; p.peq[0].q = 2;
    p.peq[1].type = SHZA_PEQ_HIGHPASS; p.peq[1].hz = 80; p.peq[1].q = 0.707f;
    a = response(&p, 3000); b = response(&p, 40);
    CK("parametric correction bands with preamp", fabs(a + 11) < 0.3 && b < -17, "3 kHz %+.2f, 40 Hz %+.2f", a, b);

    shza_fx_defaults(&p);
    p.dialogue = 1;
    tone(&p, 1400, 0.1, 0, 1, 60, &a, 0);
    tone(&p, 80, 0.1, 0, 1, 60, &b, 0);
    CK("dialogue boost lifts the voice band of the centre", a > 5 && a < 7 && b < 1, "1.4 kHz %+.2f, 80 Hz %+.2f", a, b);
    {
        /* out-of-phase (side only) content is not voice */
        double el = 0, ref = 0;
        int i, k;
        memset(&fx, 0, sizeof fx);
        shza_fx_set(&fx, &p);
        for (k = 0; k < 40; ++k) {
            memset(bus, 0, sizeof bus);
            for (i = 0; i < 480; ++i) { bus[8 * i] = (float)(0.1 * sin(2 * M_PI * 1400 * (k * 480 + i) / 48000.0)); bus[8 * i + 1] = -bus[8 * i]; }
            shza_fx_process(&fx, bus, out, 480, 0);
            if (k > 20) for (i = 0; i < 480; ++i) { el += (double)out[2 * i] * out[2 * i]; ref += (double)bus[8 * i] * bus[8 * i]; }
        }
        CK("dialogue boost leaves the sides alone", fabs(10 * log10(el / ref)) < 0.1, "%+.2f dB", 10 * log10(el / ref));
    }

    shza_fx_defaults(&p);
    p.leveler = 1;
    tone(&p, 1000, 0.03, 0, 1, 800, &a, 0);                /* 8 s of a quiet programme */
    tone(&p, 1000, 0.7, 0, 1, 800, &b, 0);                 /* and of a loud one */
    CK("levelling pulls quiet and loud programmes together", a > 9 && b < -9,
       "quiet %+.1f dB, loud %+.1f dB: spread %.1f -> %.1f dB", a, b, 20 * log10(0.7 / 0.03), 20 * log10(0.7 / 0.03) + b - a);

    shza_fx_defaults(&p);
    p.night = 1;
    tone(&p, 1000, 0.02, 0, 1, 200, &a, 0);
    tone(&p, 1000, 0.8, 0, 1, 200, &b, 0);
    CK("night mode narrows the dynamic range", a > 6 && b < -8, "quiet %+.1f dB, loud %+.1f dB", a, b);

    shza_fx_defaults(&p);
    p.balance = 1;
    tone(&p, 1000, 0.3, 0, 1, 20, &l, &r);
    CK("balance hard right", l < -100 && fabs(r) < 0.01, "%+.1f %+.1f", l, r);
    shza_fx_defaults(&p);
    p.mono = 1;
    tone(&p, 1000, 0.3, 0, -1, 20, &l, &r);
    CK("mono", fabs(l + 6.02) < 0.05 && fabs(r + 6.02) < 0.05, "%+.2f %+.2f", l, r);

    shza_fx_defaults(&p);
    p.spatial_mode = SHZA_SPATIAL_HEADPHONES;
    p.spatial_amount = 1;
    tone(&p, 4000, 0.2, 5, -1, 20, &l, &r);                /* back right */
    CK("headphones: a right speaker is louder at the right ear", r - l > 3,     /* KEMAR at 135 deg, 4 kHz: 4.2 dB */ "L %+.1f R %+.1f", l, r);
    tone(&p, 4000, 0.2, 4, -1, 20, &a, &b);
    CK("headphones: left mirrors right", fabs(a - r) < 0.01 && fabs(b - l) < 0.01, "L %+.1f R %+.1f", a, b);
    tone(&p, 1000, 0.2, 2, -1, 20, &l, &r);
    CK("headphones: the centre is equal in both ears, near unity", fabs(l - r) < 0.01 && fabs(l) < 6, "L %+.1f R %+.1f", l, r);
    {
        /* interaural time difference: an impulse from the side reaches the far ear later */
        int i, il = 0, ir = 0;
        double ml = 0, mr = 0;
        memset(&fx, 0, sizeof fx);
        shza_fx_set(&fx, &p);
        memset(bus, 0, sizeof bus);
        bus[7] = 0.5f;                                     /* side right */
        shza_fx_process(&fx, bus, out, SHZA_FX_BLOCK, 1);
        for (i = 0; i < 200; ++i) {
            if (fabs(out[2 * i]) > ml) { ml = fabs(out[2 * i]); il = i; }
            if (fabs(out[2 * i + 1]) > mr) { mr = fabs(out[2 * i + 1]); ir = i; }
        }
        CK("headphones: interaural time difference of a side source", il - ir > 20 && il - ir < 48, "%d samples (%.2f ms)", il - ir, (il - ir) / 48.0);
    }
    shza_fx_defaults(&p);
    p.spatial_mode = SHZA_SPATIAL_SPEAKERS;
    p.spatial_amount = 1;
    tone(&p, 1000, 0.2, 0, -1, 20, &l, &r);
    CK("speakers: a hard-left source is pushed wider", l > 0.5 && r < -6 && r > -40, "L %+.1f R %+.1f", l, r);
    p.enabled = 0;
    tone(&p, 1000, 0.2, 0, -1, 20, &l, &r);
    CK("A/B bypass restores the plain mix", fabs(l) < 0.01 && r < -100, "L %+.1f R %+.1f", l, r);

    shza_fx_defaults(&p);
    p.eq_db[0] = 1e30f; p.eq_on = 1; p.preamp_db = -1e30f; p.peq_count = 1000; p.balance = 77; p.leveler = NAN;
    memset(&fx, 0, sizeof fx);
    shza_fx_set(&fx, &p);
    CK("hostile settings are clamped", fx.p.eq_db[0] == 12 && fx.p.preamp_db == -24 && fx.p.peq_count == SHZA_PEQ_BANDS &&
       fx.p.balance == 1 && fx.p.leveler == 0, "%f %f %u", fx.p.eq_db[0], fx.p.preamp_db, fx.p.peq_count);

    {
        clock_t c0;
        int k, i;
        shza_fx_defaults(&p);
        p.eq_on = 1; for (i = 0; i < 10; ++i) p.eq_db[i] = 3;
        p.bass_db = 4; p.bass_harmonics = 0.5f; p.treble_db = 3; p.dialogue = 0.5f; p.leveler = 1; p.night = 0.5f;
        p.spatial_mode = SHZA_SPATIAL_HEADPHONES; p.upmix = 1; p.peq_count = 10;
        for (i = 0; i < 10; ++i) { p.peq[i].type = SHZA_PEQ_PEAK; p.peq[i].hz = 100.0f * (i + 1); p.peq[i].gain_db = 2; p.peq[i].q = 1; }
        memset(&fx, 0, sizeof fx);
        shza_fx_set(&fx, &p);
        for (i = 0; i < 480 * 8; ++i) bus[i] = (float)((i * 7919 % 2000) - 1000) / 8000.0f;
        c0 = clock();
        for (k = 0; k < 1000; ++k) shza_fx_process(&fx, bus, out, 480, 1);      /* 10 s of audio */
        a = (double)(clock() - c0) / CLOCKS_PER_SEC;
        CK("everything on at 7.1 runs far faster than real time", a < 2.0, "%.3f s of CPU for 10 s of audio", a);
    }
    printf("%d failure(s)\n", fails);
    return fails != 0;
}
