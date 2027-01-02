/* SPDX-License-Identifier: GPL-2.0-only
 * Host checks of the recording conversion and noise suppression (audio/shza_cap.c), judged by measurement.
 *   gcc -O2 -Wall -Wextra h_u_audio_cap.c ../audio/shza_cap.c ../audio/shza_mix.c -lm -o out && ./out */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../audio/shza_cap.h"

static int fails, checks;
#define CHECK(x) do { ++checks; if (!(x)) { ++fails; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

#define SECONDS 8
#define N (48000 * SECONDS)
static int16_t mic[N * 2];
static float out_f[N * 2 * 4];

/* amplitude of the `hz` component */
static double tone(const float *x, unsigned stride, unsigned n, double hz, double rate)
{
    double s = 0, c = 0;
    for (unsigned i = 0; i < n; ++i) {
        const double a = 2 * M_PI * hz * i / rate;
        s += x[i * stride] * sin(a);
        c += x[i * stride] * cos(a);
    }
    return 2 * sqrt(s * s + c * c) / n;
}
static double rms(const float *x, unsigned stride, unsigned n)
{
    double e = 0;
    for (unsigned i = 0; i < n; ++i) e += (double)x[i * stride] * x[i * stride];
    return sqrt(e / n);
}
static double db(double a, double b) { return 20 * log10(a / b); }

static uint32_t convert(shza_capconv *c, void *out, uint32_t max)
{
    uint32_t in = 0, done = 0;
    while (in < N && done < max) {
        uint32_t taken = 0;
        const uint32_t chunk = N - in < 997 ? N - in : 997;            /* uneven pieces, like real reads */
        const uint32_t got = shza_capconv_run(c, mic + in * 2, chunk, &taken, (uint8_t *)out + done * c->block_align,
                                              max - done);
        in += taken; done += got;
        if (!got && !taken) break;
    }
    return done;
}

int main(void)
{
    static shza_capconv c;
    static int16_t s16[N * 4];
    uint32_t n, i;
    srand(7);
    /* "speech": 1 kHz bursts, half a second on and off, over steady noise */
    for (i = 0; i < N; ++i) {
        const double sp = (i / 24000) & 1 ? 0.3 * sin(2 * M_PI * 1000 * i / 48000.0) : 0.0;
        const double noise = 0.02 * ((double)rand() / RAND_MAX * 2 - 1);
        mic[2 * i] = (int16_t)lrint((sp + noise) * 32767);
        mic[2 * i + 1] = (int16_t)lrint((0.5 * sp + noise) * 32767);
    }

    /* the native format passes through unchanged */
    CHECK(shza_capconv_init(&c, 2, 2, 48000, 0));
    n = convert(&c, s16, N);
    CHECK(n == N && !memcmp(s16, mic, sizeof mic));

    /* 16 kHz mono: the tone keeps its level, the length follows the rate */
    CHECK(shza_capconv_init(&c, 5, 1, 16000, 0));
    n = convert(&c, out_f, N);
    CHECK(n > 16000 * SECONDS - 64 && n <= 16000 * SECONDS);
    CHECK(fabs(db(tone(out_f + 104800, 1, 6400, 1000, 16000), 0.75 * 0.3)) < 0.3);

    /* noise suppression: the gaps get quieter, the speech keeps its level */
    CHECK(shza_capconv_init(&c, 5, 2, 48000, 1));
    n = convert(&c, out_f, N);
    CHECK(n == N);
    {
        static float raw[N * 2];
        const unsigned gap = 6 * 48000 + 4800, on = 6 * 48000 + 24000 + 4800, len = 14400, lag = SHZA_DN_N;
        for (i = 0; i < N * 2; ++i) raw[i] = mic[i] / 32768.0f;
        const double cut = db(rms(out_f + 2 * (gap + lag), 2, len), rms(raw + 2 * gap, 2, len));
        const double speech = db(tone(out_f + 2 * (on + lag), 2, len, 1000, 48000), tone(raw + 2 * on, 2, len, 1000, 48000));
        const double right = db(tone(out_f + 2 * (on + lag) + 1, 2, len, 1000, 48000),
                                tone(out_f + 2 * (on + lag), 2, len, 1000, 48000));
        printf("noise in gaps %.1f dB, speech %.2f dB, right/left %.2f dB\n", cut, speech, right);
        CHECK(cut < -10.0);
        CHECK(fabs(speech) < 1.0);
        CHECK(fabs(right - db(0.5, 1.0)) < 0.5);        /* the channels stay apart */
    }

    /* 8-bit and 24-bit, and formats that are refused */
    CHECK(shza_capconv_init(&c, 1, 1, 8000, 0));
    n = convert(&c, s16, 8000);
    CHECK(n == 8000);
    CHECK(shza_capconv_init(&c, 3, 2, 44100, 0));
    n = convert(&c, s16, 44100);
    CHECK(n == 44100);
    CHECK(!shza_capconv_init(&c, 2, 3, 48000, 0) && !shza_capconv_init(&c, 9, 1, 48000, 0) && !shza_capconv_init(&c, 2, 1, 1000, 0));

    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
