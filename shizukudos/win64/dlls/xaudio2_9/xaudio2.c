/* SPDX-License-Identifier: GPL-2.0-only
 * XAudio2 (2.8/2.9) over the ShizukuOS audio service: source, submix and mastering voices mixed in the program into one
 * 48 kHz stereo stream, with queued buffers, loop regions, callbacks, frequency ratio, output matrices and the voice
 * filter. X3DAudio gives pan, distance attenuation and Doppler. Limits: PCM and float only (no ADPCM or xWMA); reverb and
 * meter effects are accepted but not applied; operation sets take effect at once; the older 2.7 interface is absent. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <stdint.h>
#include <string.h>
#include "../../audio/shza_client.h"

#define DLLAPI __declspec(dllexport)

__declspec(dllimport) double __cdecl sin(double);
__declspec(dllimport) double __cdecl cos(double);
__declspec(dllimport) double __cdecl acos(double);
__declspec(dllimport) float __cdecl sqrtf(float);

#define PI_F 3.14159265f
#define RATE 48000u
#define QUANTUM 480u                    /* 10 ms */
#define AHEAD (QUANTUM * 3u)            /* queued at the mixer */
#define MAXCH 8u
#define MAX_SENDS 4u
#define MAX_EVENTS 256u
#define BADFMT ((HRESULT)0x88890008)    /* AUDCLNT_E_UNSUPPORTED_FORMAT */

static const GUID guid_pcm = { 1, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } };
static const GUID guid_float = { 3, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } };
static const GUID guid_unknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

enum { V_SOURCE, V_SUBMIX, V_MASTER };
enum { E_BUFFER_START, E_BUFFER_END, E_LOOP_END, E_STREAM_END };

typedef struct engine_t engine_t;
typedef struct voice_t voice_t;

typedef struct {
    voice_t *to;
    UINT32 dst;
    float m[MAXCH * MAXCH];             /* m[source channels * d + s] */
} send_t;

struct voice_t {
    const void *vtbl;                   /* IXAudio2SourceVoice, SubmixVoice or MasteringVoice */
    voice_t *next;
    engine_t *eng;
    int type;
    UINT32 flags, stage, channels, rate, declared_rate;
    float volume, chvol[MAXCH];
    send_t send[MAX_SENDS];
    UINT32 sends;
    XAUDIO2_FILTER_PARAMETERS filter;
    int filtering;
    float low[MAXCH], band[MAXCH];
    float *in;                          /* submix and master: what has been mixed into this voice this pass */
    /* source */
    IXAudio2VoiceCallback *cb;
    uint32_t fmt, block;
    XAUDIO2_BUFFER q[XAUDIO2_MAX_QUEUED_BUFFERS];
    UINT32 head, count;
    int started, fresh;                 /* fresh: the head buffer has not been entered yet */
    UINT32 pos, loops;                  /* frame in the head buffer, loops left */
    UINT64 played;
    float ratio, max_ratio;
    double phase;
    float hist[4][MAXCH];
    int tail;                           /* frames of silence still to push through after the last buffer */
};

struct engine_t {
    IXAudio2 iface;
    LONG refs;
    CRITICAL_SECTION cs, dispatch;
    HANDLE thread, wake;
    volatile LONG quit;
    int running;
    voice_t *voices, *master;
    IXAudio2EngineCallback *cbs[8];
    shza_stream *stream;
    DWORD thread_id;
    struct { voice_t *v; int what; void *ctx; } ev[MAX_EVENTS];
    UINT32 nev;
    float out[QUANTUM * 2], tmp[QUANTUM * MAXCH];
};

/* ---------------------------------------------------------------- formats */
static uint32_t format_of(const WAVEFORMATEX *f)
{
    uint32_t tag, fmt = 0;
    if (!f) return 0;
    tag = f->wFormatTag;
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        const WAVEFORMATEXTENSIBLE *x = (const WAVEFORMATEXTENSIBLE *)f;
        if (f->cbSize < 22) return 0;
        tag = !memcmp(&x->SubFormat, &guid_pcm, sizeof(GUID)) ? WAVE_FORMAT_PCM
            : !memcmp(&x->SubFormat, &guid_float, sizeof(GUID)) ? WAVE_FORMAT_IEEE_FLOAT : 0;
    }
    if (tag == WAVE_FORMAT_IEEE_FLOAT && f->wBitsPerSample == 32) fmt = SHZA_FMT_F32;
    else if (tag == WAVE_FORMAT_PCM) fmt = f->wBitsPerSample == 8 ? SHZA_FMT_U8 : f->wBitsPerSample == 16 ? SHZA_FMT_S16
                                         : f->wBitsPerSample == 24 ? SHZA_FMT_S24 : f->wBitsPerSample == 32 ? SHZA_FMT_S32 : 0;
    if (!fmt || !f->nChannels || f->nChannels > MAXCH || f->nSamplesPerSec < XAUDIO2_MIN_SAMPLE_RATE ||
        f->nSamplesPerSec > XAUDIO2_MAX_SAMPLE_RATE || f->nBlockAlign != f->nChannels * (f->wBitsPerSample / 8)) return 0;
    return fmt;
}

static float sample(const BYTE *p, uint32_t fmt)
{
    switch (fmt) {
    case SHZA_FMT_U8: return ((int)*p - 128) / 128.0f;
    case SHZA_FMT_S16: return (int16_t)(p[0] | p[1] << 8) / 32768.0f;
    case SHZA_FMT_S24: return (int32_t)((uint32_t)p[0] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 24) / 2147483648.0f;
    case SHZA_FMT_S32: { int32_t v; memcpy(&v, p, 4); return v / 2147483648.0f; }
    default: { float v; memcpy(&v, p, 4); return v; }
    }
}

/* ---------------------------------------------------------------- source playback (engine lock held) */
static void post(voice_t *v, int what, void *ctx)
{
    engine_t *e = v->eng;
    if (!v->cb || e->nev >= MAX_EVENTS) return;
    e->ev[e->nev].v = v;
    e->ev[e->nev].what = what;
    e->ev[e->nev].ctx = ctx;
    ++e->nev;
}

static UINT32 play_end(const voice_t *v, const XAUDIO2_BUFFER *b)
{
    const UINT32 frames = b->AudioBytes / v->block;
    return b->PlayLength ? b->PlayBegin + b->PlayLength : frames;
}

static UINT32 loop_end(const voice_t *v, const XAUDIO2_BUFFER *b)
{
    return b->LoopLength ? b->LoopBegin + b->LoopLength : play_end(v, b);
}

static void drop_head(voice_t *v)
{
    v->head = (v->head + 1) % XAUDIO2_MAX_QUEUED_BUFFERS;
    --v->count;
    v->fresh = 1;
}

/* the next source frame, or 0 when nothing is queued */
static int next_frame(voice_t *v, float *out)
{
    const XAUDIO2_BUFFER *b;
    UINT32 c;
    for (;;) {
        if (!v->count) return 0;
        b = &v->q[v->head];
        if (v->fresh) {
            v->fresh = 0;
            v->pos = b->PlayBegin;
            v->loops = b->LoopCount;
            post(v, E_BUFFER_START, b->pContext);
        }
        if (v->loops && v->pos >= loop_end(v, b)) {
            v->pos = b->LoopBegin;
            if (v->loops != XAUDIO2_LOOP_INFINITE) --v->loops;
            post(v, E_LOOP_END, b->pContext);
            continue;
        }
        if (v->pos >= play_end(v, b)) {
            post(v, E_BUFFER_END, b->pContext);
            if (b->Flags & XAUDIO2_END_OF_STREAM) { post(v, E_STREAM_END, 0); v->played = 0; }
            drop_head(v);
            continue;
        }
        for (c = 0; c < v->channels; ++c)
            out[c] = sample(b->pAudioData + (size_t)v->pos * v->block + c * (v->block / v->channels), v->fmt);
        ++v->pos;
        ++v->played;
        return 1;
    }
}

/* Cubic (Catmull-Rom) resampling of the queue to 48 kHz. Returns 0 when the voice has nothing to say this pass. */
static int render_source(voice_t *v, float *out)
{
    const double step = (double)v->rate * v->ratio / RATE;
    UINT32 i, c;
    if (!v->count && !v->tail) return 0;
    for (i = 0; i < QUANTUM; ++i) {
        const float t = (float)v->phase;
        for (c = 0; c < v->channels; ++c) {
            const float a = v->hist[0][c], b = v->hist[1][c], d = v->hist[2][c], e = v->hist[3][c];
            out[i * v->channels + c] = b + 0.5f * t * (d - a + t * (2 * a - 5 * b + 4 * d - e + t * (3 * (b - d) + e - a)));
        }
        v->phase += step;
        while (v->phase >= 1.0) {
            v->phase -= 1.0;
            memmove(v->hist[0], v->hist[1], 3 * sizeof v->hist[0]);
            if (next_frame(v, v->hist[3])) v->tail = 3;
            else {
                memset(v->hist[3], 0, sizeof v->hist[3]);
                if (v->tail) --v->tail;
            }
        }
    }
    return 1;
}

static void run_filter(voice_t *v, float *buf)
{
    const float f = v->filter.Frequency, q = v->filter.OneOverQ;
    UINT32 i, c;
    for (i = 0; i < QUANTUM; ++i)
        for (c = 0; c < v->channels; ++c) {
            const float in = buf[i * v->channels + c];
            float high, out;
            v->low[c] += f * v->band[c];
            high = in - v->low[c] - q * v->band[c];
            v->band[c] += f * high;
            out = v->filter.Type == LowPassFilter ? v->low[c] : v->filter.Type == BandPassFilter ? v->band[c]
                : v->filter.Type == HighPassFilter ? high : high + v->low[c];
            buf[i * v->channels + c] = out;
        }
}

static void mix_out(voice_t *v, float *buf)
{
    UINT32 i, s, d, k, sc = v->channels;
    if (v->filtering) run_filter(v, buf);
    for (i = 0; i < QUANTUM; ++i)
        for (s = 0; s < sc; ++s) buf[i * sc + s] *= v->volume * v->chvol[s];
    for (k = 0; k < v->sends; ++k) {
        voice_t *to = v->send[k].to;
        const UINT32 dc = to->channels;
        for (d = 0; d < dc; ++d)
            for (s = 0; s < sc; ++s) {
                const float gain = v->send[k].m[sc * d + s];
                if (gain == 0.0f) continue;
                for (i = 0; i < QUANTUM; ++i) to->in[i * dc + d] += buf[i * sc + s] * gain;
            }
    }
}

static void default_matrix(float *m, UINT32 sc, UINT32 dc)
{
    /* channel order FL FR FC LFE BL BR SL SR */
    UINT32 s;
    memset(m, 0, MAXCH * MAXCH * sizeof *m);
    if (sc == 1) {
        m[0] = 1.0f;
        if (dc > 1) m[sc * 1] = 1.0f;
    } else if (dc == 1) {
        for (s = 0; s < sc; ++s) m[s] = 1.0f / (float)sc;
    } else if (dc >= sc) {
        for (s = 0; s < sc; ++s) m[sc * s + s] = 1.0f;
    } else {                                     /* fold down */
        for (s = 0; s < sc; ++s) {
            const int quad = sc == 4;
            const int left = quad ? s == 0 || s == 2 : s == 0 || s == 4 || s == 6;
            const int right = quad ? s == 1 || s == 3 : s == 1 || s == 5 || s == 7;
            if (s == 0 || s == 1) m[sc * s + s] = 1.0f;
            else if (s == 2 && !quad) m[s] = m[sc + s] = 0.707f;
            else if (s == 3 && !quad) continue;                     /* LFE */
            else if (left) m[s] = 0.707f;
            else if (right) m[sc + s] = 0.707f;
        }
    }
}

/* one 10 ms pass; returns 0 when there was nothing to play. Engine lock held. */
static int render(engine_t *e)
{
    voice_t *v, *m = e->master;
    UINT32 i, stage = 0, next;
    int any = 0;
    if (!m) return 0;
    for (v = e->voices; v; v = v->next)
        if (v->in) memset(v->in, 0, QUANTUM * v->channels * sizeof *v->in);
    for (v = e->voices; v; v = v->next)
        if (v->type == V_SOURCE && v->started && render_source(v, e->tmp)) {
            mix_out(v, e->tmp);
            any = 1;
        }
    if (!any) return 0;
    for (;;) {                                  /* submix voices, lowest processing stage first */
        next = 0xffffffffu;
        for (v = e->voices; v; v = v->next)
            if (v->type == V_SUBMIX && v->stage >= stage && v->stage < next) next = v->stage;
        if (next == 0xffffffffu) break;
        for (v = e->voices; v; v = v->next)
            if (v->type == V_SUBMIX && v->stage == next) {
                memcpy(e->tmp, v->in, QUANTUM * v->channels * sizeof *v->in);
                mix_out(v, e->tmp);
            }
        stage = next + 1;
    }
    if (m->filtering) run_filter(m, m->in);
    {
        float fold[MAXCH * MAXCH];
        default_matrix(fold, m->channels, 2);
        for (i = 0; i < QUANTUM; ++i) {
            float l = 0, r = 0;
            UINT32 s;
            for (s = 0; s < m->channels; ++s) {
                const float x = m->in[i * m->channels + s] * m->volume * m->chvol[s];
                l += x * fold[s];
                r += m->channels == 1 ? x * fold[s] : x * fold[m->channels + s];
            }
            if (m->channels == 1) r = l = m->in[i] * m->volume * m->chvol[0];
            e->out[i * 2] = l > 1 ? 1 : l < -1 ? -1 : l;
            e->out[i * 2 + 1] = r > 1 ? 1 : r < -1 ? -1 : r;
        }
    }
    return 1;
}

/* ---------------------------------------------------------------- engine thread */
static void dispatch(engine_t *e)
{
    UINT32 i;
    EnterCriticalSection(&e->dispatch);
    for (i = 0;; ++i) {
        IXAudio2VoiceCallback *cb;
        int what;
        void *ctx;
        EnterCriticalSection(&e->cs);
        while (i < e->nev && !e->ev[i].v) ++i;
        if (i >= e->nev) { e->nev = 0; LeaveCriticalSection(&e->cs); break; }
        cb = e->ev[i].v->cb;
        what = e->ev[i].what;
        ctx = e->ev[i].ctx;
        LeaveCriticalSection(&e->cs);
        if (what == E_BUFFER_START) cb->lpVtbl->OnBufferStart(cb, ctx);
        else if (what == E_BUFFER_END) cb->lpVtbl->OnBufferEnd(cb, ctx);
        else if (what == E_LOOP_END) cb->lpVtbl->OnLoopEnd(cb, ctx);
        else cb->lpVtbl->OnStreamEnd(cb);
    }
    LeaveCriticalSection(&e->dispatch);
}

static void pass_callbacks(engine_t *e, int end)
{
    IXAudio2EngineCallback *ecb[8];
    IXAudio2VoiceCallback *vcb[64];
    UINT32 need[64], n = 0, i;
    voice_t *v;
    EnterCriticalSection(&e->dispatch);
    EnterCriticalSection(&e->cs);
    memcpy(ecb, e->cbs, sizeof ecb);
    for (v = e->voices; v && n < 64; v = v->next)
        if (v->type == V_SOURCE && v->started && v->cb) {
            vcb[n] = v->cb;
            need[n] = v->count ? 0 : (UINT32)((double)v->rate * v->ratio / 100.0) * v->block;
            ++n;
        }
    LeaveCriticalSection(&e->cs);
    for (i = 0; i < 8; ++i)
        if (ecb[i]) {
            if (end) ecb[i]->lpVtbl->OnProcessingPassEnd(ecb[i]);
            else ecb[i]->lpVtbl->OnProcessingPassStart(ecb[i]);
        }
    for (i = 0; i < n; ++i) {
        if (end) vcb[i]->lpVtbl->OnVoiceProcessingPassEnd(vcb[i]);
        else vcb[i]->lpVtbl->OnVoiceProcessingPassStart(vcb[i], need[i]);
    }
    LeaveCriticalSection(&e->dispatch);
}

static DWORD WINAPI engine_thread(void *arg)
{
    engine_t *e = arg;
    while (!e->quit) {
        int wrote = 0, passes = 0;
        if (e->running && e->master) {
            while (passes < 4 && !e->quit) {
                int got;
                if (e->stream && shza_written(e->stream) - shza_played(e->stream) >= AHEAD) break;
                pass_callbacks(e, 0);
                EnterCriticalSection(&e->cs);
                got = render(e);
                LeaveCriticalSection(&e->cs);
                if (got) {
                    if (!e->stream) e->stream = shza_open(SHZA_FMT_F32, 2, RATE, QUANTUM * 6);
                    if (e->stream) shza_write(e->stream, e->out, sizeof e->out);
                }
                dispatch(e);
                pass_callbacks(e, 1);
                if (!got || !e->stream) break;
                wrote = 1;
                ++passes;
            }
        }
        if (wrote && e->stream) shza_wait(e->stream, 5);
        else WaitForSingleObject(e->wake, e->running ? 10 : INFINITE);
    }
    return 0;
}

/* ---------------------------------------------------------------- voices: common methods */
static HRESULT invalid(void) { return XAUDIO2_E_INVALID_CALL; }

static void WINAPI v_GetVoiceDetails(voice_t *v, XAUDIO2_VOICE_DETAILS *d)
{
    if (!d) return;
    d->CreationFlags = d->ActiveFlags = v->flags;
    d->InputChannels = v->channels;
    d->InputSampleRate = v->declared_rate;
}

/* lock held */
static HRESULT set_sends(voice_t *v, const XAUDIO2_VOICE_SENDS *list)
{
    send_t send[MAX_SENDS];
    UINT32 i, n = 0;
    if (!list) {
        if (v->eng->master) {
            send[0].to = v->eng->master;
            n = 1;
        }
    } else {
        if (list->SendCount > MAX_SENDS || (list->SendCount && !list->pSends)) return invalid();
        for (i = 0; i < list->SendCount; ++i) {
            voice_t *to = (voice_t *)list->pSends[i].pOutputVoice;
            if (!to || to->type == V_SOURCE || to->eng != v->eng) return invalid();
            if (v->type == V_SUBMIX && to->type == V_SUBMIX && to->stage <= v->stage) return invalid();
            send[n++].to = to;
        }
    }
    for (i = 0; i < n; ++i) {
        send[i].dst = send[i].to->channels;
        default_matrix(send[i].m, v->channels, send[i].dst);
    }
    memcpy(v->send, send, n * sizeof *send);
    v->sends = n;
    return S_OK;
}

static HRESULT WINAPI v_SetOutputVoices(voice_t *v, const XAUDIO2_VOICE_SENDS *list)
{
    HRESULT hr;
    if (v->type == V_MASTER) return invalid();
    EnterCriticalSection(&v->eng->cs);
    hr = set_sends(v, list);
    LeaveCriticalSection(&v->eng->cs);
    return hr;
}

static HRESULT WINAPI v_SetEffectChain(voice_t *v, const XAUDIO2_EFFECT_CHAIN *chain) { (void)v; (void)chain; return S_OK; }
static HRESULT WINAPI v_EnableEffect(voice_t *v, UINT32 index, UINT32 set) { (void)v; (void)index; (void)set; return S_OK; }
static void WINAPI v_GetEffectState(voice_t *v, UINT32 index, BOOL *on) { (void)v; (void)index; if (on) *on = FALSE; }
static HRESULT WINAPI v_SetEffectParameters(voice_t *v, UINT32 i, const void *p, UINT32 n, UINT32 set)
{
    (void)v; (void)i; (void)p; (void)n; (void)set;
    return S_OK;
}
static HRESULT WINAPI v_GetEffectParameters(voice_t *v, UINT32 i, void *p, UINT32 n)
{
    (void)v; (void)i;
    if (p) memset(p, 0, n);
    return S_OK;
}

static HRESULT WINAPI v_SetFilterParameters(voice_t *v, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 set)
{
    (void)set;
    if (!p || !(v->flags & XAUDIO2_VOICE_USEFILTER) || p->Frequency < 0 || p->Frequency > XAUDIO2_MAX_FILTER_FREQUENCY ||
        p->OneOverQ <= 0 || p->OneOverQ > XAUDIO2_MAX_FILTER_ONEOVERQ) return invalid();
    EnterCriticalSection(&v->eng->cs);
    v->filter = *p;
    v->filtering = !(p->Type == LowPassFilter && p->Frequency >= 1.0f && p->OneOverQ >= 1.0f);
    LeaveCriticalSection(&v->eng->cs);
    return S_OK;
}
static void WINAPI v_GetFilterParameters(voice_t *v, XAUDIO2_FILTER_PARAMETERS *p) { if (p) *p = v->filter; }
static HRESULT WINAPI v_SetOutputFilterParameters(voice_t *v, voice_t *to, const XAUDIO2_FILTER_PARAMETERS *p, UINT32 set)
{
    (void)v; (void)to; (void)p; (void)set;
    return invalid();                               /* send filters are not here */
}
static void WINAPI v_GetOutputFilterParameters(voice_t *v, voice_t *to, XAUDIO2_FILTER_PARAMETERS *p)
{
    (void)v; (void)to;
    if (p) { p->Type = LowPassFilter; p->Frequency = 1; p->OneOverQ = 1; }
}

static HRESULT WINAPI v_SetVolume(voice_t *v, float volume, UINT32 set)
{
    (void)set;
    if (!(volume >= -XAUDIO2_MAX_VOLUME_LEVEL && volume <= XAUDIO2_MAX_VOLUME_LEVEL)) return invalid();
    v->volume = volume;
    return S_OK;
}
static void WINAPI v_GetVolume(voice_t *v, float *out) { if (out) *out = v->volume; }

static HRESULT WINAPI v_SetChannelVolumes(voice_t *v, UINT32 channels, const float *volumes, UINT32 set)
{
    (void)set;
    if (channels != v->channels || !volumes) return invalid();
    EnterCriticalSection(&v->eng->cs);
    memcpy(v->chvol, volumes, channels * sizeof *volumes);
    LeaveCriticalSection(&v->eng->cs);
    return S_OK;
}
static void WINAPI v_GetChannelVolumes(voice_t *v, UINT32 channels, float *out)
{
    if (out && channels == v->channels) memcpy(out, v->chvol, channels * sizeof *out);
}

static send_t *find_send(voice_t *v, voice_t *to)
{
    UINT32 i;
    if (!to) return v->sends == 1 ? &v->send[0] : 0;
    for (i = 0; i < v->sends; ++i)
        if (v->send[i].to == to) return &v->send[i];
    return 0;
}

static HRESULT WINAPI v_SetOutputMatrix(voice_t *v, voice_t *to, UINT32 sc, UINT32 dc, const float *m, UINT32 set)
{
    send_t *s;
    HRESULT hr = invalid();
    (void)set;
    EnterCriticalSection(&v->eng->cs);
    s = find_send(v, to);
    if (s && m && sc == v->channels && dc == s->dst) {
        memcpy(s->m, m, (size_t)sc * dc * sizeof *m);
        hr = S_OK;
    }
    LeaveCriticalSection(&v->eng->cs);
    return hr;
}
static void WINAPI v_GetOutputMatrix(voice_t *v, voice_t *to, UINT32 sc, UINT32 dc, float *m)
{
    send_t *s;
    EnterCriticalSection(&v->eng->cs);
    s = find_send(v, to);
    if (s && m && sc == v->channels && dc == s->dst) memcpy(m, s->m, (size_t)sc * dc * sizeof *m);
    LeaveCriticalSection(&v->eng->cs);
}

/* lock held: stops anyone sending to v and frees it */
static void free_voice(engine_t *e, voice_t *v)
{
    voice_t **pp, *o;
    UINT32 i, n;
    for (pp = &e->voices; *pp; pp = &(*pp)->next)
        if (*pp == v) { *pp = v->next; break; }
    for (o = e->voices; o; o = o->next) {
        for (i = n = 0; i < o->sends; ++i)
            if (o->send[i].to != v) o->send[n++] = o->send[i];
        o->sends = n;
    }
    for (i = 0; i < e->nev; ++i)
        if (e->ev[i].v == v) e->ev[i].v = 0;
    if (e->master == v) e->master = 0;
    if (v->in) HeapFree(GetProcessHeap(), 0, v->in);
    HeapFree(GetProcessHeap(), 0, v);
}

static void WINAPI v_DestroyVoice(voice_t *v)
{
    engine_t *e = v->eng;
    EnterCriticalSection(&e->dispatch);          /* no callback for this voice is running once we have it */
    EnterCriticalSection(&e->cs);
    free_voice(e, v);
    LeaveCriticalSection(&e->cs);
    LeaveCriticalSection(&e->dispatch);
}

/* ---------------------------------------------------------------- source voices */
static HRESULT WINAPI s_Start(voice_t *v, UINT32 flags, UINT32 set)
{
    (void)flags; (void)set;
    v->started = 1;
    SetEvent(v->eng->wake);
    return S_OK;
}
static HRESULT WINAPI s_Stop(voice_t *v, UINT32 flags, UINT32 set)
{
    (void)flags; (void)set;
    v->started = 0;
    return S_OK;
}

static HRESULT WINAPI s_SubmitSourceBuffer(voice_t *v, const XAUDIO2_BUFFER *b, const XAUDIO2_BUFFER_WMA *wma)
{
    UINT32 frames, end, lend;
    HRESULT hr = S_OK;
    if (!b || wma || !b->pAudioData || !b->AudioBytes || b->AudioBytes > XAUDIO2_MAX_BUFFER_BYTES ||
        b->LoopCount > XAUDIO2_LOOP_INFINITE) return invalid();
    frames = b->AudioBytes / v->block;
    if (!frames || b->PlayBegin >= frames || (b->PlayLength && b->PlayLength > frames - b->PlayBegin)) return invalid();
    end = play_end(v, b);
    if (b->LoopCount) {
        lend = loop_end(v, b);
        if (b->LoopBegin >= end || lend > end || lend <= b->PlayBegin) return invalid();
    } else if (b->LoopBegin || b->LoopLength) return invalid();
    EnterCriticalSection(&v->eng->cs);
    if (v->count >= XAUDIO2_MAX_QUEUED_BUFFERS) hr = invalid();
    else {
        v->q[(v->head + v->count) % XAUDIO2_MAX_QUEUED_BUFFERS] = *b;
        if (!v->count) v->fresh = 1;
        ++v->count;
    }
    LeaveCriticalSection(&v->eng->cs);
    SetEvent(v->eng->wake);
    return hr;
}

static HRESULT WINAPI s_FlushSourceBuffers(voice_t *v)
{
    UINT32 keep, i;
    EnterCriticalSection(&v->eng->cs);
    keep = v->started && v->count && !v->fresh;          /* the buffer being played stays */
    for (i = keep; i < v->count; ++i)
        post(v, E_BUFFER_END, v->q[(v->head + i) % XAUDIO2_MAX_QUEUED_BUFFERS].pContext);
    v->count = keep;
    if (!keep) v->fresh = 1;
    LeaveCriticalSection(&v->eng->cs);
    SetEvent(v->eng->wake);
    return S_OK;
}

static HRESULT WINAPI s_Discontinuity(voice_t *v)
{
    EnterCriticalSection(&v->eng->cs);
    if (v->count) v->q[(v->head + v->count - 1) % XAUDIO2_MAX_QUEUED_BUFFERS].Flags |= XAUDIO2_END_OF_STREAM;
    LeaveCriticalSection(&v->eng->cs);
    return S_OK;
}

static HRESULT WINAPI s_ExitLoop(voice_t *v, UINT32 set)
{
    (void)set;
    EnterCriticalSection(&v->eng->cs);
    if (v->count && !v->fresh) v->loops = 0;
    LeaveCriticalSection(&v->eng->cs);
    return S_OK;
}

static void WINAPI s_GetState(voice_t *v, XAUDIO2_VOICE_STATE *s, UINT32 flags)
{
    if (!s) return;
    EnterCriticalSection(&v->eng->cs);
    s->pCurrentBufferContext = v->count ? v->q[v->head].pContext : 0;
    s->BuffersQueued = v->count;
    if (!(flags & XAUDIO2_VOICE_NOSAMPLESPLAYED)) s->SamplesPlayed = v->played;
    LeaveCriticalSection(&v->eng->cs);
}

static HRESULT WINAPI s_SetFrequencyRatio(voice_t *v, float ratio, UINT32 set)
{
    (void)set;
    if (v->flags & XAUDIO2_VOICE_NOPITCH) return S_OK;
    if (!(ratio >= XAUDIO2_MIN_FREQ_RATIO)) ratio = XAUDIO2_MIN_FREQ_RATIO;
    v->ratio = ratio > v->max_ratio ? v->max_ratio : ratio;
    return S_OK;
}
static void WINAPI s_GetFrequencyRatio(voice_t *v, float *out) { if (out) *out = v->ratio; }

static HRESULT WINAPI s_SetSourceSampleRate(voice_t *v, UINT32 rate)
{
    HRESULT hr = invalid();
    EnterCriticalSection(&v->eng->cs);
    if (!v->count && rate >= XAUDIO2_MIN_SAMPLE_RATE && rate <= XAUDIO2_MAX_SAMPLE_RATE) {
        v->rate = v->declared_rate = rate;
        hr = S_OK;
    }
    LeaveCriticalSection(&v->eng->cs);
    return hr;
}

static void WINAPI m_GetChannelMask(voice_t *v, DWORD *mask)
{
    static const DWORD masks[9] = { 0, 0x4, 0x3, 0x7, 0x33, 0x37, 0x3f, 0x13f, 0x63f };
    if (mask) *mask = masks[v->channels];
}

#define VOICE_METHODS \
    v_GetVoiceDetails, v_SetOutputVoices, v_SetEffectChain, v_EnableEffect, v_EnableEffect, v_GetEffectState, \
    v_SetEffectParameters, v_GetEffectParameters, v_SetFilterParameters, v_GetFilterParameters, \
    v_SetOutputFilterParameters, v_GetOutputFilterParameters, v_SetVolume, v_GetVolume, v_SetChannelVolumes, \
    v_GetChannelVolumes, v_SetOutputMatrix, v_GetOutputMatrix, v_DestroyVoice

static const struct { const void *m[30]; } source_vtbl = { { VOICE_METHODS, s_Start, s_Stop, s_SubmitSourceBuffer,
    s_FlushSourceBuffers, s_Discontinuity, s_ExitLoop, s_GetState, s_SetFrequencyRatio, s_GetFrequencyRatio,
    s_SetSourceSampleRate } };
static const struct { const void *m[19]; } submix_vtbl = { { VOICE_METHODS } };
static const struct { const void *m[20]; } master_vtbl = { { VOICE_METHODS, m_GetChannelMask } };

/* ---------------------------------------------------------------- IXAudio2 */
static voice_t *voice_new(engine_t *e, int type, UINT32 channels, UINT32 rate, UINT32 flags)
{
    voice_t *v = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *v);
    UINT32 i;
    if (!v) return 0;
    v->eng = e;
    v->type = type;
    v->channels = channels;
    v->rate = v->declared_rate = rate;
    v->flags = flags;
    v->volume = 1.0f;
    v->ratio = 1.0f;
    v->max_ratio = XAUDIO2_DEFAULT_FREQ_RATIO;
    v->fresh = 1;
    v->filter.Frequency = 1.0f;
    v->filter.OneOverQ = 1.0f;
    for (i = 0; i < MAXCH; ++i) v->chvol[i] = 1.0f;
    v->vtbl = type == V_SOURCE ? (const void *)&source_vtbl : type == V_SUBMIX ? (const void *)&submix_vtbl : (const void *)&master_vtbl;
    if (type != V_SOURCE) {
        v->in = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, QUANTUM * channels * sizeof *v->in);
        if (!v->in) { HeapFree(GetProcessHeap(), 0, v); return 0; }
    }
    return v;
}

#define ENGINE(t) ((engine_t *)(t))

static HRESULT WINAPI x_QueryInterface(IXAudio2 *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(iid, &guid_unknown, sizeof(GUID))) {
        /* IID_IXAudio2 of 2.8 and 2.9 */
        static const GUID iid29 = { 0x2b02e3cf, 0x2e0b, 0x4ec3, { 0xbe, 0x45, 0x1b, 0x2a, 0x3f, 0xe7, 0x21, 0x0d } };
        if (memcmp(iid, &iid29, sizeof(GUID))) { *out = 0; return E_NOINTERFACE; }
    }
    InterlockedIncrement(&ENGINE(t)->refs);
    *out = t;
    return S_OK;
}
static ULONG WINAPI x_AddRef(IXAudio2 *t) { return (ULONG)InterlockedIncrement(&ENGINE(t)->refs); }

static ULONG WINAPI x_Release(IXAudio2 *t)
{
    engine_t *e = ENGINE(t);
    const ULONG left = (ULONG)InterlockedDecrement(&e->refs);
    if (left) return left;
    InterlockedExchange(&e->quit, 1);
    SetEvent(e->wake);
    if (e->thread) {
        if (GetCurrentThreadId() != e->thread_id) WaitForSingleObject(e->thread, INFINITE);
        CloseHandle(e->thread);
    }
    while (e->voices) free_voice(e, e->voices);
    shza_close(e->stream);
    CloseHandle(e->wake);
    DeleteCriticalSection(&e->cs);
    DeleteCriticalSection(&e->dispatch);
    HeapFree(GetProcessHeap(), 0, e);
    return 0;
}

static HRESULT WINAPI x_RegisterForCallbacks(IXAudio2 *t, IXAudio2EngineCallback *cb)
{
    engine_t *e = ENGINE(t);
    HRESULT hr = E_OUTOFMEMORY;
    UINT32 i;
    EnterCriticalSection(&e->cs);
    for (i = 0; i < 8; ++i)
        if (e->cbs[i] == cb || !e->cbs[i]) { e->cbs[i] = cb; hr = S_OK; break; }
    LeaveCriticalSection(&e->cs);
    return hr;
}
static void WINAPI x_UnregisterForCallbacks(IXAudio2 *t, IXAudio2EngineCallback *cb)
{
    engine_t *e = ENGINE(t);
    UINT32 i;
    EnterCriticalSection(&e->dispatch);
    EnterCriticalSection(&e->cs);
    for (i = 0; i < 8; ++i)
        if (e->cbs[i] == cb) e->cbs[i] = 0;
    LeaveCriticalSection(&e->cs);
    LeaveCriticalSection(&e->dispatch);
}

/* lock held */
static HRESULT link_voice(voice_t *v, const XAUDIO2_VOICE_SENDS *sends)
{
    HRESULT hr = set_sends(v, sends);
    if (FAILED(hr)) return hr;
    v->next = v->eng->voices;
    v->eng->voices = v;
    return S_OK;
}

static HRESULT WINAPI x_CreateSourceVoice(IXAudio2 *t, IXAudio2SourceVoice **out, const WAVEFORMATEX *f, UINT32 flags,
                                          float max_ratio, IXAudio2VoiceCallback *cb, const XAUDIO2_VOICE_SENDS *sends,
                                          const XAUDIO2_EFFECT_CHAIN *chain)
{
    engine_t *e = ENGINE(t);
    const uint32_t fmt = format_of(f);
    voice_t *v;
    HRESULT hr;
    (void)chain;
    if (!out) return E_POINTER;
    *out = 0;
    if (!fmt) return BADFMT;
    if (!(max_ratio >= XAUDIO2_MIN_FREQ_RATIO && max_ratio <= XAUDIO2_MAX_FREQ_RATIO)) return invalid();
    v = voice_new(e, V_SOURCE, f->nChannels, f->nSamplesPerSec, flags);
    if (!v) return E_OUTOFMEMORY;
    v->fmt = fmt;
    v->block = f->nBlockAlign;
    v->max_ratio = max_ratio;
    v->cb = cb;
    EnterCriticalSection(&e->cs);
    hr = e->master ? link_voice(v, sends) : invalid();
    LeaveCriticalSection(&e->cs);
    if (FAILED(hr)) { HeapFree(GetProcessHeap(), 0, v); return hr; }
    *out = (IXAudio2SourceVoice *)v;
    return S_OK;
}

static HRESULT WINAPI x_CreateSubmixVoice(IXAudio2 *t, IXAudio2SubmixVoice **out, UINT32 channels, UINT32 rate, UINT32 flags,
                                          UINT32 stage, const XAUDIO2_VOICE_SENDS *sends, const XAUDIO2_EFFECT_CHAIN *chain)
{
    engine_t *e = ENGINE(t);
    voice_t *v;
    HRESULT hr;
    (void)chain;
    if (!out) return E_POINTER;
    *out = 0;
    if (!channels || channels > MAXCH || rate < XAUDIO2_MIN_SAMPLE_RATE || rate > XAUDIO2_MAX_SAMPLE_RATE) return invalid();
    v = voice_new(e, V_SUBMIX, channels, RATE, flags);      /* everything is mixed at 48 kHz */
    if (!v) return E_OUTOFMEMORY;
    v->declared_rate = rate;
    v->stage = stage;
    EnterCriticalSection(&e->cs);
    hr = e->master ? link_voice(v, sends) : invalid();
    LeaveCriticalSection(&e->cs);
    if (FAILED(hr)) { HeapFree(GetProcessHeap(), 0, v->in); HeapFree(GetProcessHeap(), 0, v); return hr; }
    *out = (IXAudio2SubmixVoice *)v;
    return S_OK;
}

static HRESULT WINAPI x_CreateMasteringVoice(IXAudio2 *t, IXAudio2MasteringVoice **out, UINT32 channels, UINT32 rate,
                                             UINT32 flags, LPCWSTR device, const XAUDIO2_EFFECT_CHAIN *chain,
                                             AUDIO_STREAM_CATEGORY category)
{
    engine_t *e = ENGINE(t);
    voice_t *v;
    (void)device; (void)chain; (void)category;
    if (!out) return E_POINTER;
    *out = 0;
    if (channels > MAXCH) return invalid();
    if (!shza_present()) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
    v = voice_new(e, V_MASTER, channels ? channels : 2, RATE, flags);
    if (!v) return E_OUTOFMEMORY;
    if (rate) v->declared_rate = rate;
    EnterCriticalSection(&e->cs);
    if (e->master) {
        LeaveCriticalSection(&e->cs);
        HeapFree(GetProcessHeap(), 0, v->in);
        HeapFree(GetProcessHeap(), 0, v);
        return invalid();
    }
    e->master = v;
    v->next = e->voices;
    e->voices = v;
    LeaveCriticalSection(&e->cs);
    SetEvent(e->wake);
    *out = (IXAudio2MasteringVoice *)v;
    return S_OK;
}

static HRESULT WINAPI x_StartEngine(IXAudio2 *t) { ENGINE(t)->running = 1; SetEvent(ENGINE(t)->wake); return S_OK; }
static void WINAPI x_StopEngine(IXAudio2 *t) { ENGINE(t)->running = 0; }
static HRESULT WINAPI x_CommitChanges(IXAudio2 *t, UINT32 set) { (void)t; (void)set; return S_OK; }

static void WINAPI x_GetPerformanceData(IXAudio2 *t, XAUDIO2_PERFORMANCE_DATA *p)
{
    engine_t *e = ENGINE(t);
    voice_t *v;
    if (!p) return;
    memset(p, 0, sizeof *p);
    EnterCriticalSection(&e->cs);
    for (v = e->voices; v; v = v->next) {
        if (v->type == V_SOURCE) { ++p->TotalSourceVoiceCount; p->ActiveSourceVoiceCount += v->started && v->count; }
        if (v->type == V_SUBMIX) ++p->ActiveSubmixVoiceCount;
    }
    p->CurrentLatencyInSamples = AHEAD;
    LeaveCriticalSection(&e->cs);
}

static void WINAPI x_SetDebugConfiguration(IXAudio2 *t, const XAUDIO2_DEBUG_CONFIGURATION *c, void *r) { (void)t; (void)c; (void)r; }

static const IXAudio2Vtbl engine_vtbl = {
    .QueryInterface = x_QueryInterface, .AddRef = x_AddRef, .Release = x_Release,
    .RegisterForCallbacks = x_RegisterForCallbacks, .UnregisterForCallbacks = x_UnregisterForCallbacks,
    .CreateSourceVoice = x_CreateSourceVoice, .CreateSubmixVoice = x_CreateSubmixVoice,
    .CreateMasteringVoice = x_CreateMasteringVoice, .StartEngine = x_StartEngine, .StopEngine = x_StopEngine,
    .CommitChanges = x_CommitChanges, .GetPerformanceData = x_GetPerformanceData,
    .SetDebugConfiguration = x_SetDebugConfiguration };

DLLAPI HRESULT WINAPI XAudio2Create(IXAudio2 **out, UINT32 flags, XAUDIO2_PROCESSOR processor)
{
    engine_t *e;
    (void)flags; (void)processor;
    if (!out) return E_POINTER;
    *out = 0;
    e = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *e);
    if (!e) return E_OUTOFMEMORY;
    e->iface.lpVtbl = (IXAudio2Vtbl *)&engine_vtbl;
    e->refs = 1;
    e->running = 1;
    InitializeCriticalSection(&e->cs);
    InitializeCriticalSection(&e->dispatch);
    e->wake = CreateEventW(0, FALSE, FALSE, 0);
    LoadLibraryW(L"xaudio2_9.dll");                  /* the engine thread runs our code: never unload */
    e->thread = CreateThread(0, 0, engine_thread, e, 0, &e->thread_id);
    if (!e->wake || !e->thread) { x_Release(&e->iface); return E_OUTOFMEMORY; }
    SetThreadPriority(e->thread, THREAD_PRIORITY_TIME_CRITICAL);
    *out = &e->iface;
    return S_OK;
}

DLLAPI HRESULT WINAPI XAudio2CreateWithVersionInfo(IXAudio2 **out, UINT32 flags, XAUDIO2_PROCESSOR processor, DWORD version)
{
    (void)version;
    return XAudio2Create(out, flags, processor);
}

/* ---------------------------------------------------------------- effects: accepted, not applied */
typedef struct { const IUnknownVtbl *vtbl; LONG refs; } effect_t;
static HRESULT WINAPI fx_QueryInterface(IUnknown *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (memcmp(iid, &guid_unknown, sizeof(GUID))) { *out = 0; return E_NOINTERFACE; }
    InterlockedIncrement(&((effect_t *)t)->refs);
    *out = t;
    return S_OK;
}
static ULONG WINAPI fx_AddRef(IUnknown *t) { return (ULONG)InterlockedIncrement(&((effect_t *)t)->refs); }
static ULONG WINAPI fx_Release(IUnknown *t)
{
    const ULONG left = (ULONG)InterlockedDecrement(&((effect_t *)t)->refs);
    if (!left) HeapFree(GetProcessHeap(), 0, t);
    return left;
}
static const IUnknownVtbl effect_vtbl = { fx_QueryInterface, fx_AddRef, fx_Release };

static HRESULT effect_new(IUnknown **out)
{
    effect_t *f;
    if (!out) return E_POINTER;
    *out = 0;
    f = HeapAlloc(GetProcessHeap(), 0, sizeof *f);
    if (!f) return E_OUTOFMEMORY;
    f->vtbl = &effect_vtbl;
    f->refs = 1;
    *out = (IUnknown *)f;
    return S_OK;
}
DLLAPI HRESULT WINAPI CreateAudioReverb(IUnknown **out) { return effect_new(out); }
DLLAPI HRESULT WINAPI CreateAudioVolumeMeter(IUnknown **out) { return effect_new(out); }

/* ---------------------------------------------------------------- X3DAudio */
#pragma pack(push, 1)
typedef struct { float x, y, z; } vec_t;
typedef struct { float Distance, DSPSetting; } curve_point_t;
typedef struct { curve_point_t *pPoints; UINT32 PointCount; } curve_t;
typedef struct { vec_t OrientFront, OrientTop, Position, Velocity; void *pCone; } listener_t;
typedef struct {
    void *pCone;
    vec_t OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle;
    UINT32 ChannelCount;
    float ChannelRadius;
    float *pChannelAzimuths;
    curve_t *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
} emitter_t;
typedef struct {
    float *pMatrixCoefficients, *pDelayTimes;
    UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor, EmitterToListenerAngle,
          EmitterToListenerDistance, EmitterVelocityComponent, ListenerVelocityComponent;
} dsp_t;
#pragma pack(pop)

#define CALC_MATRIX 0x01u
#define CALC_DELAY 0x02u
#define CALC_LPF_DIRECT 0x04u
#define CALC_LPF_REVERB 0x08u
#define CALC_REVERB 0x10u
#define CALC_DOPPLER 0x20u
#define CALC_EMITTER_ANGLE 0x40u

typedef struct { UINT32 mask; float sound; } x3d_t;      /* lives in the caller's 20-byte handle */

DLLAPI HRESULT WINAPI X3DAudioInitialize(UINT32 mask, float speed_of_sound, BYTE *handle)
{
    x3d_t h = { mask, speed_of_sound };
    if (!handle || !(speed_of_sound > 0)) return E_INVALIDARG;
    memset(handle, 0, 20);
    memcpy(handle, &h, sizeof h);
    return S_OK;
}

static float vdot(const vec_t *a, const vec_t *b) { return a->x * b->x + a->y * b->y + a->z * b->z; }

static float curve_at(const curve_t *c, float d)
{
    UINT32 i;
    if (!c || !c->pPoints || c->PointCount < 2) return d <= 1.0f ? 1.0f : 1.0f / d;
    for (i = 1; i < c->PointCount; ++i) {
        const curve_point_t a = c->pPoints[i - 1], b = c->pPoints[i];
        if (d <= b.Distance)
            return b.Distance > a.Distance ? a.DSPSetting + (b.DSPSetting - a.DSPSetting) * (d - a.Distance) / (b.Distance - a.Distance)
                                           : b.DSPSetting;
    }
    return c->pPoints[c->PointCount - 1].DSPSetting;
}

DLLAPI void WINAPI X3DAudioCalculate(const BYTE *handle, const listener_t *l, const emitter_t *em, UINT32 flags, dsp_t *out)
{
    x3d_t h;
    vec_t rel, right, to_listener;
    float dist, x = 0, z = 0, scaler;
    UINT32 s, d;
    if (!handle || !l || !em || !out) return;
    memcpy(&h, handle, sizeof h);
    rel.x = em->Position.x - l->Position.x; rel.y = em->Position.y - l->Position.y; rel.z = em->Position.z - l->Position.z;
    dist = sqrtf(vdot(&rel, &rel));
    right.x = l->OrientTop.y * l->OrientFront.z - l->OrientTop.z * l->OrientFront.y;       /* left-handed */
    right.y = l->OrientTop.z * l->OrientFront.x - l->OrientTop.x * l->OrientFront.z;
    right.z = l->OrientTop.x * l->OrientFront.y - l->OrientTop.y * l->OrientFront.x;
    if (dist > 0.000001f) {
        x = vdot(&rel, &right) / dist;
        z = vdot(&rel, &l->OrientFront) / dist;
    }
    scaler = em->CurveDistanceScaler > 0 ? em->CurveDistanceScaler : 1.0f;
    if ((flags & CALC_MATRIX) && out->pMatrixCoefficients) {
        const float level = curve_at(em->pVolumeCurve, dist / scaler);
        /* constant power between the two sides; inside InnerRadius the sound spreads to both */
        const float spread = em->InnerRadius > 0 && dist < em->InnerRadius ? dist / em->InnerRadius : 1.0f;
        const float pan = (x < -1 ? -1 : x > 1 ? 1 : x) * spread;
        const float gl = (float)cos((pan + 1) * PI_F / 4) * level, gr = (float)sin((pan + 1) * PI_F / 4) * level;
        for (d = 0; d < out->DstChannelCount; ++d) {
            const float g = out->DstChannelCount == 1 ? level : d == 0 ? gl : d == 1 ? gr : 0.0f;
            for (s = 0; s < out->SrcChannelCount; ++s) out->pMatrixCoefficients[out->SrcChannelCount * d + s] = g;
        }
    }
    if ((flags & CALC_DELAY) && out->pDelayTimes)
        for (d = 0; d < out->DstChannelCount; ++d) out->pDelayTimes[d] = 0;
    if (flags & CALC_LPF_DIRECT) out->LPFDirectCoefficient = em->pLPFDirectCurve ? curve_at(em->pLPFDirectCurve, dist / scaler) : 1.0f;
    if (flags & CALC_LPF_REVERB) out->LPFReverbCoefficient = em->pLPFReverbCurve ? curve_at(em->pLPFReverbCurve, dist / scaler) : 0.75f;
    if (flags & CALC_REVERB) out->ReverbLevel = curve_at(em->pReverbCurve, dist / scaler);
    if (flags & CALC_EMITTER_ANGLE) {
        const float c = -z;
        const float fl = sqrtf(vdot(&em->OrientFront, &em->OrientFront));
        float a = dist > 0.000001f && fl > 0 ? -vdot(&rel, &em->OrientFront) / (dist * fl) : c;
        out->EmitterToListenerAngle = (float)acos(a > 1 ? 1 : a < -1 ? -1 : a);
    }
    out->EmitterToListenerDistance = dist;
    to_listener.x = -rel.x; to_listener.y = -rel.y; to_listener.z = -rel.z;
    if (flags & CALC_DOPPLER) {
        float vl = 0, ve = 0, factor = 1.0f;
        if (dist > 0.000001f) {
            vl = vdot(&l->Velocity, &to_listener) / dist;          /* along emitter -> listener */
            ve = vdot(&em->Velocity, &to_listener) / dist;
        }
        if (em->DopplerScaler > 0) {
            const float num = h.sound - em->DopplerScaler * vl, den = h.sound - em->DopplerScaler * ve;
            if (den > 0.001f && num > 0) factor = num / den;
        }
        out->DopplerFactor = factor;
        out->ListenerVelocityComponent = vl;
        out->EmitterVelocityComponent = ve;
    }
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID res)
{
    (void)inst; (void)reason; (void)res;
    return TRUE;
}
