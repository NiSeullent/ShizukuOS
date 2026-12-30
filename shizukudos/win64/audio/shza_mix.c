/* SPDX-License-Identifier: GPL-2.0-only
 * See shza_mix.h. */
#include "shza_mix.h"
#include "shza_proto.h"

#define PI 3.14159265358979323846

double shza_sin(double x)
{
    const double two_pi = 2.0 * PI;
    double k = x / two_pi, y, y2;
    long long n = (long long)(k >= 0 ? k + 0.5 : k - 0.5);
    y = x - (double)n * two_pi;                          /* [-pi, pi] */
    if (y > PI / 2) y = PI - y;
    else if (y < -PI / 2) y = -PI - y;                   /* [-pi/2, pi/2] */
    y2 = y * y;
    return y * (1.0 + y2 * (-1.0 / 6 + y2 * (1.0 / 120 + y2 * (-1.0 / 5040 + y2 * (1.0 / 362880 +
           y2 * (-1.0 / 39916800 + y2 * (1.0 / 6227020800.0)))))));
}

static float one_sample(const uint8_t *p, uint32_t format)
{
    switch (format) {
    case SHZA_FMT_U8: return (float)((int)p[0] - 128) * (1.0f / 128.0f);
    case SHZA_FMT_S16: return (float)(int16_t)(p[0] | p[1] << 8) * (1.0f / 32768.0f);
    case SHZA_FMT_S24: {
        const int32_t v = (int32_t)((uint32_t)p[0] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 24) >> 8;
        return (float)v * (1.0f / 8388608.0f);
    }
    case SHZA_FMT_S32: {
        const int32_t v = (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
        return (float)v * (1.0f / 2147483648.0f);
    }
    case SHZA_FMT_F32: {
        union { uint32_t u; float f; } v;
        v.u = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        if (!(v.f >= -16.0f && v.f <= 16.0f)) return 0.0f;      /* NaN, infinity and absurd input become silence */
        return v.f;
    }
    default: return 0.0f;
    }
}

void shza_to_stereo(float *dst, const void *src, uint32_t format, uint32_t channels, uint32_t frames)
{
    const uint32_t sb = shza_sample_bytes(format);
    const uint8_t *p = src;
    uint32_t i;
    if (!sb || !channels || channels > 8) {
        for (i = 0; i < frames * 2u; ++i) dst[i] = 0.0f;
        return;
    }
    for (i = 0; i < frames; ++i, p += sb * channels) {
        float s[8], l, r;
        uint32_t c;
        for (c = 0; c < channels; ++c) s[c] = one_sample(p + c * sb, format);
        switch (channels) {                              /* FL FR [FC] [LFE] [BL BR] [SL SR] */
        case 1: l = r = s[0]; break;
        case 2: l = s[0]; r = s[1]; break;
        case 3: l = s[0] + 0.7071f * s[2]; r = s[1] + 0.7071f * s[2]; break;
        case 4: l = s[0] + 0.7071f * s[2]; r = s[1] + 0.7071f * s[3]; break;
        case 5: l = s[0] + 0.7071f * (s[2] + s[3]); r = s[1] + 0.7071f * (s[2] + s[4]); break;
        case 6: l = s[0] + 0.7071f * (s[2] + s[4]); r = s[1] + 0.7071f * (s[2] + s[5]); break;
        case 7: l = s[0] + 0.7071f * (s[2] + s[4]) + 0.5f * s[6]; r = s[1] + 0.7071f * (s[2] + s[5]) + 0.5f * s[6]; break;
        default: l = s[0] + 0.7071f * (s[2] + s[4] + s[6]); r = s[1] + 0.7071f * (s[2] + s[5] + s[7]); break;
        }
        dst[2 * i] = l;
        dst[2 * i + 1] = r;
    }
}

/* Blackman-windowed sinc, cut off just below the lower of the two Nyquist frequencies. */
void shza_filter_build(shza_filter *f, double step)
{
    const double cutoff = 0.945 * (step > 1.0 ? 1.0 / step : 1.0);
    uint32_t p, t;
    f->step = step;
    for (p = 0; p <= SHZA_PHASES; ++p) {
        const double frac = (double)p / SHZA_PHASES;
        double sum = 0.0, v[SHZA_TAPS];
        for (t = 0; t < SHZA_TAPS; ++t) {
            /* distance of tap t (input frame i - TAPS/2 + 1 + t) from the output time i + frac */
            const double d = (double)t - (double)(SHZA_TAPS / 2 - 1) - frac;
            const double x = d / (double)(SHZA_TAPS / 2);            /* -1..1 */
            const double a = PI * cutoff * d;
            const double sinc = d > -1e-9 && d < 1e-9 ? 1.0 : shza_sin(a) / a;
            const double w = x <= -1.0 || x >= 1.0 ? 0.0 :
                0.42 + 0.5 * shza_sin(PI * x + PI / 2) + 0.08 * shza_sin(2 * PI * x + PI / 2);
            v[t] = cutoff * sinc * w;
            sum += v[t];
        }
        for (t = 0; t < SHZA_TAPS; ++t) f->table[p][t] = (float)(v[t] / sum);   /* unity gain at DC */
    }
}

uint32_t shza_resample(const shza_filter *f, const float *in, uint32_t in_frames, double *pos, double step,
                       float *out, uint32_t out_frames, int drain)
{
    double t = *pos;
    uint32_t n = 0;
    if (step == 1.0 && t == (double)(uint32_t)t) {
        uint32_t i = (uint32_t)t;
        for (; n < out_frames && i < in_frames; ++n, ++i) {
            out[2 * n] = in[2 * i];
            out[2 * n + 1] = in[2 * i + 1];
        }
        *pos = (double)i;
        return n;
    }
    for (; n < out_frames; ++n) {
        const uint32_t i = (uint32_t)t;
        const double frac = t - (double)i;
        const double ph = frac * SHZA_PHASES;
        const uint32_t p = (uint32_t)ph;
        const float a = (float)(ph - (double)p);
        float l = 0.0f, r = 0.0f;
        int32_t first = (int32_t)i - (int32_t)(SHZA_TAPS / 2 - 1);
        uint32_t k;
        if (i >= in_frames) break;
        if (!drain && i + SHZA_TAPS / 2 >= in_frames) break;
        for (k = 0; k < SHZA_TAPS; ++k) {
            const int32_t j = first + (int32_t)k;
            float c;
            if (j < 0 || j >= (int32_t)in_frames) continue;
            c = f->table[p][k] + a * (f->table[p + 1][k] - f->table[p][k]);
            l += c * in[2 * j];
            r += c * in[2 * j + 1];
        }
        out[2 * n] = l;
        out[2 * n + 1] = r;
        t += step;
    }
    *pos = t > (double)in_frames ? (double)in_frames : t;
    return n;
}

float shza_add(float *acc, const float *src, uint32_t frames, float l0, float r0, float l1, float r1)
{
    float peak = 0.0f, gl = l0, gr = r0;
    const float dl = frames ? (l1 - l0) / (float)frames : 0.0f, dr = frames ? (r1 - r0) / (float)frames : 0.0f;
    uint32_t i;
    for (i = 0; i < frames; ++i) {
        const float l = src[2 * i] * gl, r = src[2 * i + 1] * gr;
        const float al = l < 0 ? -l : l, ar = r < 0 ? -r : r;
        acc[2 * i] += l;
        acc[2 * i + 1] += r;
        if (al > peak) peak = al;
        if (ar > peak) peak = ar;
        gl += dl;
        gr += dr;
    }
    return peak;
}

void shza_limit_s16(int16_t *out, const float *mix, uint32_t frames, float *gain)
{
    const float full = 32767.0f / 32768.0f;
    float peak = 0.0f, g0 = *gain, g1, g, step;
    uint32_t i;
    for (i = 0; i < frames * 2u; ++i) {
        const float a = mix[i] < 0 ? -mix[i] : mix[i];
        if (a > peak) peak = a;
    }
    if (!(g0 > 0.0f) || g0 > 1.0f) g0 = 1.0f;
    g1 = g0 + (1.0f - g0) * 0.05f;                      /* release: about 200 ms in 10 ms blocks */
    if (g1 > 0.9999f) g1 = 1.0f;
    if (peak * g1 > full) g1 = full / peak;
    if (g1 < g0) g0 = g1;                               /* attack at once */
    g = g0;
    step = frames ? (g1 - g0) / (float)frames : 0.0f;
    for (i = 0; i < frames * 2u; ++i) {
        float v = mix[i] * g * 32768.0f;
        if (v > 32767.0f) v = 32767.0f;
        if (v < -32768.0f) v = -32768.0f;
        out[i] = (int16_t)(v >= 0 ? v + 0.5f : v - 0.5f);
        if (i & 1u) g += step;
    }
    *gain = g1;
}
