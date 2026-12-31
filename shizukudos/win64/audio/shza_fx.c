/* SPDX-License-Identifier: GPL-2.0-only
 * See shza_fx.h. Filters are the usual RBJ biquads; loudness uses the K weighting of ITU-R BS.1770. */
#include "shza_fx.h"
#include "shza_hrtf.h"

double shza_sin(double x);                  /* shza_mix.c */

#define PI 3.14159265358979323846
static double fx_cos(double x) { return shza_sin(x + PI / 2); }
static float fx_sqrtf(float x) { __asm__("sqrtss %1, %0" : "=x"(x) : "x"(x)); return x; }
static float fx_absf(float x) { return x < 0 ? -x : x; }

static double fx_log2(double x)             /* x > 0 */
{
    union { double d; uint64_t u; } v;
    int e;
    double m, t, t2;
    v.d = x;
    e = (int)((v.u >> 52) & 0x7ff) - 1023;
    v.u = (v.u & 0x000fffffffffffffull) | 0x3ff0000000000000ull;
    m = v.d;                                 /* [1, 2) */
    if (m > 1.41421356237309505) { m *= 0.5; ++e; }
    t = (m - 1) / (m + 1);
    t2 = t * t;
    return e + 2.0 * t * (1 + t2 * (1.0 / 3 + t2 * (1.0 / 5 + t2 * (1.0 / 7 + t2 * (1.0 / 9))))) * 1.4426950408889634;
}

static double fx_exp2(double x)
{
    union { double d; uint64_t u; } v;
    double f, y;
    int e;
    if (x > 60) x = 60;
    if (x < -60) x = -60;
    e = (int)(x >= 0 ? x + 0.5 : x - 0.5);
    f = (x - e) * 0.69314718055994531;
    y = 1 + f * (1 + f * (1.0 / 2 + f * (1.0 / 6 + f * (1.0 / 24 + f * (1.0 / 120 + f * (1.0 / 720 + f * (1.0 / 5040)))))));
    v.u = (uint64_t)(e + 1023) << 52;
    return y * v.d;
}

static double db_to_gain(double db) { return fx_exp2(db * 0.16609640474436813); }
static double gain_to_db(double g) { return g > 1e-12 ? 6.0205999132796239 * fx_log2(g) : -240.0; }

static float clampf(float v, float lo, float hi) { return !(v >= lo) ? lo : v > hi ? hi : v; }

/* ---------------------------------------------------------------- filters */
static void design(shza_biquad *f, uint32_t type, double hz, double gain_db, double q)
{
    const double a = fx_exp2(gain_db * 0.08304820237218406);      /* 10^(dB/40) */
    double w, cs, sn, alpha, b0, b1, b2, a0, a1, a2, sq;
    if (hz < 10) hz = 10;
    if (hz > 22000) hz = 22000;
    if (!(q > 0.1)) q = 0.1;
    if (q > 30) q = 30;
    w = 2 * PI * hz / 48000.0;
    cs = fx_cos(w);
    sn = shza_sin(w);
    alpha = sn / (2 * q);
    sq = 2.0 * fx_sqrtf((float)a) * alpha;
    switch (type) {
    case SHZA_PEQ_LOWSHELF:
        b0 = a * ((a + 1) - (a - 1) * cs + sq); b1 = 2 * a * ((a - 1) - (a + 1) * cs); b2 = a * ((a + 1) - (a - 1) * cs - sq);
        a0 = (a + 1) + (a - 1) * cs + sq; a1 = -2 * ((a - 1) + (a + 1) * cs); a2 = (a + 1) + (a - 1) * cs - sq;
        break;
    case SHZA_PEQ_HIGHSHELF:
        b0 = a * ((a + 1) + (a - 1) * cs + sq); b1 = -2 * a * ((a - 1) + (a + 1) * cs); b2 = a * ((a + 1) + (a - 1) * cs - sq);
        a0 = (a + 1) - (a - 1) * cs + sq; a1 = 2 * ((a - 1) - (a + 1) * cs); a2 = (a + 1) - (a - 1) * cs - sq;
        break;
    case SHZA_PEQ_LOWPASS:
        b0 = (1 - cs) / 2; b1 = 1 - cs; b2 = b0; a0 = 1 + alpha; a1 = -2 * cs; a2 = 1 - alpha;
        break;
    case SHZA_PEQ_HIGHPASS:
        b0 = (1 + cs) / 2; b1 = -(1 + cs); b2 = b0; a0 = 1 + alpha; a1 = -2 * cs; a2 = 1 - alpha;
        break;
    case SHZA_PEQ_NOTCH:
        b0 = 1; b1 = -2 * cs; b2 = 1; a0 = 1 + alpha; a1 = -2 * cs; a2 = 1 - alpha;
        break;
    case 100:                                /* band pass, 0 dB at the centre */
        b0 = alpha; b1 = 0; b2 = -alpha; a0 = 1 + alpha; a1 = -2 * cs; a2 = 1 - alpha;
        break;
    default:                                 /* peak */
        b0 = 1 + alpha * a; b1 = -2 * cs; b2 = 1 - alpha * a; a0 = 1 + alpha / a; a1 = -2 * cs; a2 = 1 - alpha / a;
        break;
    }
    f->b0 = b0 / a0; f->b1 = b1 / a0; f->b2 = b2 / a0; f->a1 = a1 / a0; f->a2 = a2 / a0;
}

static inline double run(shza_biquad *f, unsigned c, double x)
{
    const double y = f->b0 * x + f->z1[c];
    f->z1[c] = f->b1 * x - f->a1 * y + f->z2[c];
    f->z2[c] = f->b2 * x - f->a2 * y;
    if (f->z1[c] < 1e-20 && f->z1[c] > -1e-20) f->z1[c] = 0;     /* no denormals */
    if (f->z2[c] < 1e-20 && f->z2[c] > -1e-20) f->z2[c] = 0;
    return y;
}

static void filter(shza_biquad *f, float *buf, uint32_t frames)
{
    uint32_t i;
    for (i = 0; i < frames; ++i) {
        buf[2 * i] = (float)run(f, 0, buf[2 * i]);
        buf[2 * i + 1] = (float)run(f, 1, buf[2 * i + 1]);
    }
}

/* ---------------------------------------------------------------- settings */
void shza_fx_defaults(shza_fx_params *p)
{
    uint8_t *b = (uint8_t *)p;
    uint32_t i;
    for (i = 0; i < sizeof *p; ++i) b[i] = 0;
    p->size = sizeof *p;
    p->enabled = 1;
    p->spatial_amount = 0.7f;
}

int shza_fx_neutral(const shza_fx_params *p)
{
    uint32_t i;
    if (!p->enabled) return 1;
    if (p->preamp_db != 0 || p->peq_count || p->bass_db > 0 || p->bass_harmonics > 0 || p->treble_db > 0 || p->dialogue > 0 ||
        p->leveler > 0 || p->night > 0 || p->spatial_mode != SHZA_SPATIAL_OFF || p->balance != 0 || p->mono) return 0;
    if (p->eq_on) for (i = 0; i < SHZA_EQ_BANDS; ++i) if (p->eq_db[i] != 0) return 0;
    return 1;
}

void shza_fx_set(shza_fx *fx, const shza_fx_params *in)
{
    static const double centre[SHZA_EQ_BANDS] = { 31.25, 62.5, 125, 250, 500, 1000, 2000, 4000, 8000, 16000 };
    shza_fx_params p = *in;
    uint32_t i;
    /* the settings come from shared memory: clamp everything that scales the signal */
    p.preamp_db = clampf(p.preamp_db, -24, 12);
    for (i = 0; i < SHZA_EQ_BANDS; ++i) p.eq_db[i] = clampf(p.eq_db[i], -12, 12);
    if (p.peq_count > SHZA_PEQ_BANDS) p.peq_count = SHZA_PEQ_BANDS;
    p.bass_db = clampf(p.bass_db, 0, 12);
    p.treble_db = clampf(p.treble_db, 0, 12);
    p.bass_harmonics = clampf(p.bass_harmonics, 0, 1);
    p.dialogue = clampf(p.dialogue, 0, 1);
    p.leveler = clampf(p.leveler, 0, 1);
    p.night = clampf(p.night, 0, 1);
    p.spatial_amount = clampf(p.spatial_amount, 0, 1);
    p.balance = clampf(p.balance, -1, 1);
    for (i = 0; i < SHZA_EQ_BANDS; ++i) design(&fx->eq[i], SHZA_PEQ_PEAK, centre[i], p.eq_db[i], 1.41);
    for (i = 0; i < p.peq_count; ++i)
        design(&fx->peq[i], p.peq[i].type, p.peq[i].hz, clampf(p.peq[i].gain_db, -24, 24), p.peq[i].q);
    design(&fx->bass, SHZA_PEQ_LOWSHELF, 110, p.bass_db, 0.707);
    design(&fx->treble, SHZA_PEQ_HIGHSHELF, 6000, p.treble_db, 0.707);
    design(&fx->harm_lo, SHZA_PEQ_LOWPASS, 110, 0, 0.707);
    design(&fx->harm_hi, SHZA_PEQ_HIGHPASS, 110, 0, 0.707);
    design(&fx->harm_bp, SHZA_PEQ_LOWPASS, 450, 0, 0.707);
    design(&fx->voice, 100, 1400, 0, 0.55);
    /* BS.1770 K weighting at 48 kHz (published coefficients) */
    fx->k1.b0 = 1.53512485958697; fx->k1.b1 = -2.69169618940638; fx->k1.b2 = 1.19839281085285;
    fx->k1.a1 = -1.69065929318241; fx->k1.a2 = 0.73248077421585;
    fx->k2.b0 = 1.0; fx->k2.b1 = -2.0; fx->k2.b2 = 1.0; fx->k2.a1 = -1.99004745483398; fx->k2.a2 = 0.99007225036621;
    if (!fx->p.size) fx->level_gain = 1.0;
    fx->p = p;
}

/* ---------------------------------------------------------------- surround rendering */
static void downmix(const float *b, float *l, float *r)
{
    *l = b[0] + 0.7071f * (b[2] + b[4] + b[6]);
    *r = b[1] + 0.7071f * (b[2] + b[5] + b[7]);
}

static void convolve(shza_fx *fx, unsigned speaker, const float *in, float *out, uint32_t frames, unsigned az, int left_side)
{
    static float line[SHZA_HRTF_TAPS + SHZA_FX_BLOCK];
    const float *near_ir = shza_hrtf[az][1], *far_ir = shza_hrtf[az][0];
    const float *to_l = left_side ? near_ir : far_ir, *to_r = left_side ? far_ir : near_ir;
    uint32_t i, k;
    for (i = 0; i < SHZA_HRTF_TAPS; ++i) line[i] = fx->hist[speaker][i];
    for (i = 0; i < frames; ++i) line[SHZA_HRTF_TAPS + i] = in[i];
    for (i = 0; i < frames; ++i) {
        const float *x = line + SHZA_HRTF_TAPS + i;
        float l = 0, r = 0;
        for (k = 0; k < SHZA_HRTF_TAPS; ++k) {
            const float s = x[-(int)k];
            l += to_l[k] * s;
            r += to_r[k] * s;
        }
        out[2 * i] += l;
        out[2 * i + 1] += r;
    }
    for (i = 0; i < SHZA_HRTF_TAPS; ++i) fx->hist[speaker][i] = line[frames + i];
}

static void headphones(shza_fx *fx, const float *bus, float *out, uint32_t frames, int multichannel)
{
    static float spk[SHZA_BUS][SHZA_FX_BLOCK];
    /* speaker: bus channel, azimuth set, side */
    static const struct { uint8_t ch, az, left; } place[7] = {
        { 0, 1, 1 }, { 1, 1, 0 }, { 2, 0, 0 }, { 4, 3, 1 }, { 5, 3, 0 }, { 6, 2, 1 }, { 7, 2, 0 }
    };
    const int upmix = !multichannel && fx->p.upmix;
    uint32_t i, k;
    for (i = 0; i < frames; ++i) {
        const float *b = bus + SHZA_BUS * i;
        for (k = 0; k < SHZA_BUS; ++k) spk[k][i] = b[k];
        if (upmix) {                                   /* centre from what the channels share, surrounds from what differs */
            const float mid = 0.5f * (b[0] + b[1]), side = 0.5f * (b[0] - b[1]);
            float late;
            fx->delay[fx->delay_at] = side;
            late = fx->delay[(fx->delay_at + 512u - 480u) % 512u];      /* 10 ms */
            fx->delay_at = (fx->delay_at + 1u) % 512u;
            spk[0][i] = b[0] - 0.3f * mid;
            spk[1][i] = b[1] - 0.3f * mid;
            spk[2][i] = 0.6f * mid;
            spk[6][i] = 0.6f * late;
            spk[7][i] = -0.6f * late;
        }
        out[2 * i] = out[2 * i + 1] = 0.5f * b[3];     /* the LFE channel has no direction */
    }
    for (k = 0; k < 7; ++k) {
        const unsigned c = place[k].ch;
        int live = 0;
        for (i = 0; i < frames && !live; ++i) live = spk[c][i] != 0;
        for (i = 0; i < SHZA_HRTF_TAPS && !live; ++i) live = fx->hist[c][i] != 0;
        if (live) convolve(fx, c, spk[c], out, frames, place[k].az, place[k].left);
    }
}

static void render(shza_fx *fx, const float *bus, float *out, uint32_t frames, int multichannel)
{
    const uint32_t mode = fx->p.enabled ? fx->p.spatial_mode : SHZA_SPATIAL_OFF;
    const float amount = fx->p.spatial_amount;
    uint32_t i;
    if (mode == SHZA_SPATIAL_HEADPHONES) {
        headphones(fx, bus, out, frames, multichannel);
        if (amount < 1.0f)
            for (i = 0; i < frames; ++i) {
                float l, r;
                downmix(bus + SHZA_BUS * i, &l, &r);
                out[2 * i] = amount * out[2 * i] + (1 - amount) * l;
                out[2 * i + 1] = amount * out[2 * i + 1] + (1 - amount) * r;
            }
        return;
    }
    for (i = 0; i < frames; ++i) {
        const float *b = bus + SHZA_BUS * i;
        float l, r;
        downmix(b, &l, &r);
        if (mode == SHZA_SPATIAL_SPEAKERS) {           /* wider stage; surrounds pushed outwards with opposite phase */
            const float mid = 0.5f * (l + r), side = 0.5f * (l - r) * (1.0f + 0.8f * amount);
            l = mid + side - 0.35f * amount * (b[5] + b[7]);
            r = mid - side - 0.35f * amount * (b[4] + b[6]);
        }
        out[2 * i] = l;
        out[2 * i + 1] = r;
    }
}

/* ---------------------------------------------------------------- the chain */
static void level(shza_fx *fx, float *out, uint32_t frames)
{
    double sum = 0, gain = fx->level_gain, want = 1.0, step;
    uint32_t i;
    for (i = 0; i < frames; ++i) {
        const double l = run(&fx->k2, 0, run(&fx->k1, 0, out[2 * i])), r = run(&fx->k2, 1, run(&fx->k1, 1, out[2 * i + 1]));
        sum += l * l + r * r;
    }
    sum /= frames ? frames : 1;
    if (gain_to_db(fx_sqrtf((float)sum)) - 0.691 > -55.0)      /* gate: silence does not count */
        fx->loud_ms += (sum - fx->loud_ms) * (frames / (48000.0 * 0.4));
    if (fx->loud_ms > 1e-7) {
        double db = -18.0 - (-0.691 + 10.0 * fx_log2(fx->loud_ms) * 0.30102999566398120);
        if (db > 12) db = 12;
        if (db < -12) db = -12;
        want = db_to_gain(db * fx->p.leveler);
    }
    step = frames / (48000.0 * (want < gain ? 0.3 : 1.5));
    gain += (want - gain) * step;
    for (i = 0; i < frames; ++i) {
        const double g = fx->level_gain + (gain - fx->level_gain) * (i + 1) / frames;
        out[2 * i] = (float)(out[2 * i] * g);
        out[2 * i + 1] = (float)(out[2 * i + 1] * g);
    }
    fx->level_gain = gain;
}

/* Downward compressor with make-up gain: quiet sound rises, peaks come down. */
static void night(shza_fx *fx, float *out, uint32_t frames)
{
    const double ratio = 1.0 + 3.0 * fx->p.night, threshold = -28.0, makeup = 8.0 * fx->p.night;
    uint32_t i, k;
    for (i = 0; i < frames; i += 48) {                   /* 1 ms steps */
        const uint32_t n = frames - i < 48 ? frames - i : 48;
        double peak = 0, env = fx->comp_env, db, g;
        for (k = 2 * i; k < 2 * (i + n); ++k) if (fx_absf(out[k]) > peak) peak = fx_absf(out[k]);
        env += (peak - env) * (peak > env ? 0.2 : 0.005);      /* 5 ms attack, 200 ms release */
        fx->comp_env = env;
        db = gain_to_db(env > peak ? env : peak);
        g = db_to_gain(makeup + (db > threshold ? (threshold - db) * (1.0 - 1.0 / ratio) : 0.0));
        for (k = 2 * i; k < 2 * (i + n); ++k) out[k] = (float)(out[k] * g);
    }
}

void shza_fx_process(shza_fx *fx, const float *bus, float *out, uint32_t frames, int multichannel)
{
    const shza_fx_params *p = &fx->p;
    uint32_t i, b;
    if (frames > SHZA_FX_BLOCK) frames = SHZA_FX_BLOCK;
    render(fx, bus, out, frames, multichannel);
    if (!p->enabled) return;
    if (p->preamp_db != 0) {
        const float g = (float)db_to_gain(p->preamp_db);
        for (i = 0; i < 2 * frames; ++i) out[i] *= g;
    }
    if (p->eq_on) for (b = 0; b < SHZA_EQ_BANDS; ++b) if (p->eq_db[b] != 0) filter(&fx->eq[b], out, frames);
    for (b = 0; b < p->peq_count; ++b) filter(&fx->peq[b], out, frames);
    if (p->bass_harmonics > 0) {
        const float amount = p->bass_harmonics * 1.6f;
        for (i = 0; i < frames; ++i) {
            const double mono = 0.5 * (out[2 * i] + out[2 * i + 1]);
            const double low = run(&fx->harm_lo, 0, mono);
            const double made = run(&fx->harm_bp, 0, run(&fx->harm_hi, 0, low * (low < 0 ? -low : low) * 4.0 + (low < 0 ? -low : low) * 0.5));
            out[2 * i] += (float)(made * amount);
            out[2 * i + 1] += (float)(made * amount);
        }
    }
    if (p->bass_db > 0) filter(&fx->bass, out, frames);
    if (p->treble_db > 0) filter(&fx->treble, out, frames);
    if (p->dialogue > 0) {
        for (i = 0; i < frames; ++i) {
            const float v = (float)run(&fx->voice, 0, 0.5 * (out[2 * i] + out[2 * i + 1])) * p->dialogue;
            out[2 * i] += v;
            out[2 * i + 1] += v;
        }
    }
    if (p->leveler > 0) level(fx, out, frames);
    if (p->night > 0) night(fx, out, frames);
    if (p->mono)
        for (i = 0; i < frames; ++i) out[2 * i] = out[2 * i + 1] = 0.5f * (out[2 * i] + out[2 * i + 1]);
    if (p->balance != 0) {
        const float gl = p->balance > 0 ? 1.0f - p->balance : 1.0f, gr = p->balance < 0 ? 1.0f + p->balance : 1.0f;
        for (i = 0; i < frames; ++i) { out[2 * i] *= gl; out[2 * i + 1] *= gr; }
    }
}
