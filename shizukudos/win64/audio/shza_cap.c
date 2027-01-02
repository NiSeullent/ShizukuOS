/* SPDX-License-Identifier: GPL-2.0-only
 * Processing of recorded audio (shza_cap.h). */
#include "shza_cap.h"
#include <string.h>

#define CAP_PI 3.14159265358979323846
#define BINS (SHZA_DN_N / 2u + 1u)
#define FLOOR_GAIN 0.12f                    /* about -18 dB: deeper sounds watery */
#define OVERSUB 3.0f                        /* noise estimate counted this much (the minimum underestimates the mean) */

static float cap_sqrtf(float x) { __asm__("sqrtss %1, %0" : "=x"(x) : "x"(x)); return x; }

void shza_denoise_init(shza_denoise *d)
{
    uint32_t i;
    memset(d, 0, sizeof *d);
    for (i = 0; i < SHZA_DN_N; ++i)          /* square root of a Hann window: applied twice it overlaps to 1 */
        d->window[i] = (float)shza_sin(CAP_PI * (double)i / SHZA_DN_N);
    for (i = 0; i < SHZA_DN_N / 2u; ++i) {
        const double a = -2.0 * CAP_PI * (double)i / SHZA_DN_N;
        d->tw_re[i] = (float)shza_sin(a + CAP_PI / 2);
        d->tw_im[i] = (float)shza_sin(a);
    }
    for (i = 0; i < BINS; ++i) d->gain[i] = 1.0f;
    d->ready_pos = SHZA_DN_HOP;
}

/* radix-2 in place; inverse without the 1/N */
static void fft(const shza_denoise *d, float *re, float *im, int inverse)
{
    uint32_t i, j = 0, len;
    for (i = 1; i < SHZA_DN_N; ++i) {
        uint32_t bit = SHZA_DN_N >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j |= bit;
        if (i < j) {
            float t = re[i]; re[i] = re[j]; re[j] = t;
            t = im[i]; im[i] = im[j]; im[j] = t;
        }
    }
    for (len = 2; len <= SHZA_DN_N; len <<= 1) {
        const uint32_t half = len >> 1, stride = SHZA_DN_N / len;
        for (i = 0; i < SHZA_DN_N; i += len)
            for (j = 0; j < half; ++j) {
                const float wr = d->tw_re[j * stride], wi = inverse ? -d->tw_im[j * stride] : d->tw_im[j * stride];
                const uint32_t a = i + j, b = a + half;
                const float tr = re[b] * wr - im[b] * wi, ti = re[b] * wi + im[b] * wr;
                re[b] = re[a] - tr; im[b] = im[a] - ti;
                re[a] += tr; im[a] += ti;
            }
    }
}

/* one window: left in the real part, right in the imaginary part; a gain that is equal for bins k and N-k keeps the two
 * channels apart */
static void denoise_window(shza_denoise *d)
{
    float re[SHZA_DN_N], im[SHZA_DN_N];
    uint32_t i, k;
    for (i = 0; i < SHZA_DN_N; ++i) {
        re[i] = d->in[2 * i] * d->window[i];
        im[i] = d->in[2 * i + 1] * d->window[i];
    }
    fft(d, re, im, 0);
    for (k = 0; k < BINS; ++k) {
        const uint32_t m = (SHZA_DN_N - k) % SHZA_DN_N;
        const float p = re[k] * re[k] + im[k] * im[k] + re[m] * re[m] + im[m] * im[m];
        float g;
        d->power[k] = d->frames ? 0.6f * d->power[k] + 0.4f * p : p;
        d->track[k] = d->frames ? 0.9f * d->track[k] + 0.1f * p : p;
        /* the noise floor follows quiet moments quickly and creeps up (about 3 dB a second) otherwise */
        if (d->frames < 8u) d->noise[k] = d->track[k];
        else if (d->track[k] < d->noise[k]) d->noise[k] = 0.8f * d->noise[k] + 0.2f * d->track[k];
        else d->noise[k] = d->noise[k] * 1.0037f + 1e-12f;
        g = d->power[k] > 1e-20f ? 1.0f - OVERSUB * d->noise[k] / d->power[k] : 0.0f;
        g = g > 0.0f ? cap_sqrtf(g) : 0.0f;
        if (g < FLOOR_GAIN) g = FLOOR_GAIN;
        /* open at once for speech, close gently */
        d->gain[k] = g > d->gain[k] ? g : 0.6f * d->gain[k] + 0.4f * g;
    }
    ++d->frames;
    for (k = 0; k < SHZA_DN_N; ++k) {
        const uint32_t b = k < BINS ? k : SHZA_DN_N - k;
        re[k] *= d->gain[b];
        im[k] *= d->gain[b];
    }
    fft(d, re, im, 1);
    for (i = 0; i < SHZA_DN_N; ++i) {
        d->out[2 * i] += re[i] * d->window[i] / SHZA_DN_N;
        d->out[2 * i + 1] += im[i] * d->window[i] / SHZA_DN_N;
    }
}

void shza_denoise_run(shza_denoise *d, float *stereo, uint32_t frames)
{
    uint32_t n;
    for (n = 0; n < frames; ++n) {
        const uint32_t at = SHZA_DN_N - SHZA_DN_HOP + d->fill;
        d->in[2 * at] = stereo[2 * n];
        d->in[2 * at + 1] = stereo[2 * n + 1];
        if (d->ready_pos < SHZA_DN_HOP) {
            stereo[2 * n] = d->ready[2 * d->ready_pos];
            stereo[2 * n + 1] = d->ready[2 * d->ready_pos + 1];
            ++d->ready_pos;
        } else stereo[2 * n] = stereo[2 * n + 1] = 0.0f;
        if (++d->fill == SHZA_DN_HOP) {
            d->fill = 0;
            denoise_window(d);
            memcpy(d->ready, d->out, sizeof d->ready);
            d->ready_pos = 0;
            memmove(d->out, d->out + SHZA_DN_HOP * 2u, (SHZA_DN_N - SHZA_DN_HOP) * 2u * sizeof(float));
            memset(d->out + (SHZA_DN_N - SHZA_DN_HOP) * 2u, 0, SHZA_DN_HOP * 2u * sizeof(float));
            memmove(d->in, d->in + SHZA_DN_HOP * 2u, (SHZA_DN_N - SHZA_DN_HOP) * 2u * sizeof(float));
        }
    }
}

int shza_capconv_init(shza_capconv *c, uint32_t format, uint32_t channels, uint32_t rate, int denoise)
{
    const uint32_t bytes = format == 1u ? 1u : format == 2u ? 2u : format == 3u ? 3u : format == 4u || format == 5u ? 4u : 0u;
    if (!bytes || channels < 1u || channels > 2u || rate < 8000u || rate > 192000u) return 0;
    memset(c, 0, sizeof *c);
    c->format = format; c->channels = channels; c->rate = rate; c->block_align = bytes * channels;
    c->denoise = denoise != 0;
    c->step = 48000.0 / rate;
    if (c->denoise) shza_denoise_init(&c->dn);
    if (rate != 48000u) {
        shza_filter_build(&c->filter, c->step);
        c->count = SHZA_TAPS / 2u;              /* silent history before the first frame */
        c->pos = (double)c->count;
    }
    return 1;
}

static void put_sample(uint8_t *p, uint32_t format, float v)
{
    if (v > 1.0f) v = 1.0f;
    if (v < -1.0f) v = -1.0f;
    if (format == 5u) { memcpy(p, &v, 4); return; }
    {
        double s = (double)v * 2147483648.0;
        int32_t i;
        if (s > 2147483647.0) s = 2147483647.0;
        i = (int32_t)s;
        if (format == 1u) {                     /* round to the width asked for */
            int32_t w = (i >> 23) + 1; w >>= 1;
            p[0] = (uint8_t)((w > 127 ? 127 : w) + 128);
        } else if (format == 2u) {
            int32_t w = (i >> 15) + 1; w >>= 1;
            if (w > 32767) w = 32767;
            p[0] = (uint8_t)w; p[1] = (uint8_t)(w >> 8);
        } else if (format == 3u) {
            p[0] = (uint8_t)(i >> 8); p[1] = (uint8_t)(i >> 16); p[2] = (uint8_t)(i >> 24);
        } else memcpy(p, &i, 4);
    }
}

static uint32_t put_frames(const shza_capconv *c, uint8_t *out, const float *stereo, uint32_t n)
{
    const uint32_t sb = c->block_align / c->channels;
    uint32_t i;
    for (i = 0; i < n; ++i) {
        if (c->channels == 1u) put_sample(out + i * c->block_align, c->format, 0.5f * (stereo[2 * i] + stereo[2 * i + 1]));
        else {
            put_sample(out + i * c->block_align, c->format, stereo[2 * i]);
            put_sample(out + i * c->block_align + sb, c->format, stereo[2 * i + 1]);
        }
    }
    return n;
}

uint32_t shza_capconv_run(shza_capconv *c, const int16_t *in, uint32_t in_frames, uint32_t *taken, void *out,
                          uint32_t out_frames)
{
    uint8_t *dst = out;
    uint32_t done = 0, used = 0, i;
    float tmp[SHZA_CAPCONV_BLOCK * 2u];
    while (done < out_frames) {
        if (c->rate == 48000u) {
            uint32_t n = in_frames - used;
            if (n > out_frames - done) n = out_frames - done;
            if (n > SHZA_CAPCONV_BLOCK) n = SHZA_CAPCONV_BLOCK;
            if (!n) break;
            for (i = 0; i < n * 2u; ++i) tmp[i] = (float)in[used * 2u + i] / 32768.0f;
            if (c->denoise) shza_denoise_run(&c->dn, tmp, n);
            put_frames(c, dst + done * c->block_align, tmp, n);
            used += n; done += n;
            continue;
        }
        {
            uint32_t got, want = out_frames - done < SHZA_CAPCONV_BLOCK ? out_frames - done : SHZA_CAPCONV_BLOCK;
            got = shza_resample(&c->filter, c->hist, 2u, c->count, &c->pos, c->step, tmp, want, 0);
            if (got) {
                put_frames(c, dst + done * c->block_align, tmp, got);
                done += got;
                continue;
            }
        }
        {   /* refill: forget what the filter no longer looks at, then add input */
            const uint32_t drop = (uint32_t)c->pos > SHZA_TAPS / 2u ? (uint32_t)c->pos - SHZA_TAPS / 2u : 0;
            const uint32_t cap = sizeof c->hist / sizeof c->hist[0] / 2u;
            uint32_t n;
            if (drop) {
                memmove(c->hist, c->hist + drop * 2u, (c->count - drop) * 2u * sizeof(float));
                c->count -= drop;
                c->pos -= drop;
            }
            n = cap - c->count;
            if (n > in_frames - used) n = in_frames - used;
            if (n > SHZA_CAPCONV_BLOCK) n = SHZA_CAPCONV_BLOCK;
            if (!n) break;
            for (i = 0; i < n * 2u; ++i) c->hist[c->count * 2u + i] = (float)in[used * 2u + i] / 32768.0f;
            if (c->denoise) shza_denoise_run(&c->dn, c->hist + c->count * 2u, n);
            c->count += n; used += n;
        }
    }
    *taken = used;
    return done;
}
