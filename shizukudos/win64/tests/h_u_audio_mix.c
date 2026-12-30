/* SPDX-License-Identifier: GPL-2.0-only
 * Host measurements of the mixer's DSP (win64/audio/shza_mix.c): conversion, resampling accuracy, gain, limiter.
 *   cc -O2 -o h_mix h_u_audio_mix.c ../audio/shza_mix.c -lm && ./h_mix */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../audio/shza_mix.h"
#include "../audio/shza_proto.h"

static int fails;
#define CK(n, c, ...) do { const int ok_ = (c); if (!ok_) ++fails; printf("%s: %s  [", ok_ ? "PASS" : "FAIL", n); printf(__VA_ARGS__); printf("]\n"); } while (0)

/* Resample a sine of `hz` from `rate` to 48 kHz in uneven pieces and return the error against the ideal sine (dB). */
static double sine_error_db(double hz, uint32_t rate, double *out_gain)
{
    const uint32_t in_n = rate, out_cap = 48000;
    const double step = (double)rate / 48000.0;
    static shza_filter f;
    float *in = calloc((in_n + SHZA_TAPS) * 2, sizeof *in), *out = calloc(out_cap * 2, sizeof *out);
    double pos = SHZA_TAPS / 2, err = 0, ref = 0, got = 0;
    uint32_t have = SHZA_TAPS / 2, done = 0, i, fed = 0;
    shza_filter_build(&f, step);
    while (done < out_cap - 1000) {
        uint32_t add = 997, n;
        if (add > in_n - fed) add = in_n - fed;
        for (i = 0; i < add; ++i, ++fed, ++have) in[2 * have] = in[2 * have + 1] = (float)(0.5 * sin(2 * M_PI * hz * fed / rate));
        n = shza_resample(&f, in, 2, have, &pos, step, out + 2 * done, out_cap - done < 480 ? out_cap - done : 480, 0);
        done += n;
        if (!n && fed == in_n) break;
    }
    for (i = 200; i + 200 < done; ++i) {
        const double want = 0.5 * sin(2 * M_PI * hz * (i * step) / rate);
        err += (out[2 * i] - want) * (out[2 * i] - want);
        ref += want * want;
        got += (double)out[2 * i] * out[2 * i];
    }
    if (out_gain) *out_gain = 10 * log10(got / ref);
    free(in);
    free(out);
    return 10 * log10(err / ref + 1e-30);
}

int main(void)
{
    static const uint32_t rates[] = { 8000, 11025, 22050, 32000, 44100, 88200, 96000, 192000 };
    uint32_t i;
    double e, g;

    {
        double worst = 0;
        for (i = 0; i < 20000; ++i) {
            const double x = (i - 10000) * 0.0123;
            const double d = fabs(shza_sin(x) - sin(x));
            if (d > worst) worst = d;
        }
        CK("shza_sin matches libm", worst < 1e-8, "worst %.2e", worst);
    }
    {
        const uint8_t u8[2] = { 0, 255 };
        const uint8_t s24[6] = { 0x00, 0x00, 0x40, 0x00, 0x00, 0xc0 };
        const int16_t six[6] = { 100, 200, 1000, 3000, 10, 20 };
        float o[8];
        shza_convert(o, 2, u8, SHZA_FMT_U8, 2, 1);
        CK("u8 extremes", o[0] == -1.0f && fabsf(o[1] - 127.0f / 128) < 1e-6f, "%f %f", o[0], o[1]);
        shza_convert(o, 2, s24, SHZA_FMT_S24, 2, 1);
        CK("s24 sign", o[0] == 0.5f && o[1] == -0.5f, "%f %f", o[0], o[1]);
        shza_convert(o, 8, six, SHZA_FMT_S16, 6, 1);
        CK("5.1 channels keep their places", o[0] * 32768 == 100 && o[1] * 32768 == 200 && o[2] * 32768 == 1000 &&
           o[3] * 32768 == 3000 && o[4] * 32768 == 10 && o[5] * 32768 == 20 && o[6] == 0, "%f %f", o[2] * 32768, o[5] * 32768);
    }
    for (i = 0; i < sizeof rates / sizeof rates[0]; ++i) {
        const double hz = rates[i] < 16000 ? 440.0 : 1000.0;
        e = sine_error_db(hz, rates[i], &g);
        printf("      %6u Hz -> 48000: %4.0f Hz sine, error %.1f dB, level %+.3f dB\n", rates[i], hz, e, g);
        CK("resampled sine is clean and at level", e < -60.0 && fabs(g) < 0.1, "%u Hz", rates[i]);
    }
    e = sine_error_db(15000, 44100, &g);
    CK("15 kHz at 44.1 kHz stays within 1 dB", fabs(g) < 1.0, "%+.2f dB", g);
    {
        /* a tone above the output's Nyquist frequency must not fold back */
        static shza_filter f;
        static float in[96064 * 2], out[48000 * 2];
        double pos = SHZA_TAPS / 2, p = 0;
        uint32_t n;
        for (i = 0; i < 96000; ++i) in[2 * (i + 16)] = in[2 * (i + 16) + 1] = (float)(0.5 * sin(2 * M_PI * 36000.0 * i / 96000));
        shza_filter_build(&f, 2.0);
        n = shza_resample(&f, in, 2, 96016, &pos, 2.0, out, 48000, 0);
        for (i = 100; i + 100 < n; ++i) p += (double)out[2 * i] * out[2 * i];
        p = 10 * log10(p / (n - 200) / 0.125 + 1e-30);
        CK("36 kHz at 96 kHz is rejected, not aliased", p < -50, "%.1f dB", p);
    }
    {
        static float in[1000 * 2], out[1000 * 2];
        static shza_filter f;
        double pos = 0;
        uint32_t n;
        int same = 1;
        for (i = 0; i < 2000; ++i) in[i] = (float)((int)(i * 7919 % 65536) - 32768) / 32768.0f;
        n = shza_resample(&f, in, 2, 1000, &pos, 1.0, out, 1000, 0);
        same = n == 1000 && !memcmp(in, out, sizeof in) && pos == 1000.0;
        CK("48 kHz passes through untouched", same, "n=%u", n);
    }
    {
        /* end of a stream: without drain the filter keeps the tail, with it every input frame is used exactly once */
        static float in[116 * 2], out[400 * 2];
        static shza_filter f;
        double pos = 16;
        uint32_t a, b;
        shza_filter_build(&f, 0.5);
        a = shza_resample(&f, in, 2, 116, &pos, 0.5, out, 400, 0);
        b = shza_resample(&f, in, 2, 116, &pos, 0.5, out, 400, 1);
        CK("drain emits the tail and stops at the end", a + b == 200 && pos == 116.0, "%u+%u pos %f", a, b, pos);
    }
    {
        static float acc[480 * 2], bus[480 * 8], src[480 * 2];
        static int16_t pcm[480 * 2];
        float gain = 1.0f, peak;
        int full = 0, k;
        for (i = 0; i < 960; ++i) src[i] = 0.25f;
        memset(bus, 0, sizeof bus);
        peak = shza_add(bus, src, 2, 480, 1.0f, 0.5f, 1.0f, 0.5f);
        for (i = 0; i < 480; ++i) { acc[2 * i] = bus[8 * i]; acc[2 * i + 1] = bus[8 * i + 1]; }
        shza_limit_s16(pcm, acc, 480, &gain);
        CK("unity gain is bit exact", pcm[0] == 8192 && pcm[1] == 4096 && peak == 0.25f && gain == 1.0f, "%d %d %f", pcm[0], pcm[1], gain);
        memset(bus, 0, sizeof bus);
        shza_add(bus, src, 2, 480, 0.0f, 0.0f, 1.0f, 1.0f);
        CK("gain ramps instead of jumping", bus[0] == 0.0f && fabsf(bus[479 * 8] - 0.25f) < 0.001f && fabsf(bus[240 * 8] - 0.125f) < 0.001f,
           "%f %f", bus[240 * 8], bus[479 * 8]);
        for (k = 0; k < 20; ++k) {
            for (i = 0; i < 960; ++i) acc[i] = (float)(2.0 * sin(2 * M_PI * 1000 * (k * 480 + i / 2) / 48000.0));
            shza_limit_s16(pcm, acc, 480, &gain);
            for (i = 2; i < 960; ++i) if (abs(pcm[i]) >= 32767 && abs(pcm[i - 2]) >= 32767) ++full;    /* a clipped run */
        }
        CK("limiter holds a +6 dB mix inside full scale without flat tops", full == 0 && gain < 0.51f && gain > 0.45f, "full=%d gain=%f", full, gain);
        for (k = 0; k < 200; ++k) { memset(acc, 0, sizeof acc); shza_limit_s16(pcm, acc, 480, &gain); }
        CK("limiter releases", gain == 1.0f, "%f", gain);
    }
    printf("%d failure(s)\n", fails);
    return fails != 0;
}
