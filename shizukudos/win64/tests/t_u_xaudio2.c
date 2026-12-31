/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of XAudio2 (xaudio2_9.dll) and X3DAudio. The sound is measured on the host (run_k64_audio.py):
 *   A  880 Hz, float 48 kHz mono, a 0.1 s buffer looped 14 more times, amplitude 0.3                     1.5 s
 *   B  660 Hz, 16 bit 44.1 kHz mono, through a submix voice at volume one half                           1.0 s
 *   C  330 Hz data at frequency ratio 2 (660 Hz), sent to the left only                                  0.5 s
 *   D  770 Hz streamed as ten 0.1 s buffers, the next queued from OnBufferEnd                            1.0 s
 *   E  550 Hz placed by X3DAudio two metres to the right                                                 0.5 s
 * with 0.6 s of silence between them. Without a sound device it only checks that there is no mastering voice. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <xaudio2.h>
#include "u_check.h"

#define PI 3.14159265358979323846

static double mysin(double x)
{
    double y, y2;
    long long n = (long long)(x / (2 * PI));
    y = x - (double)n * 2 * PI;
    if (y > PI) y -= 2 * PI;
    if (y > PI / 2) y = PI - y; else if (y < -PI / 2) y = -PI - y;
    y2 = y * y;
    return y * (1 - y2 / 6 * (1 - y2 / 20 * (1 - y2 / 42 * (1 - y2 / 72 * (1 - y2 / 110)))));
}

static int done_checks(void)
{
    printf("t_u_xaudio2: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}

typedef HRESULT (WINAPI *init_fn)(UINT32, float, BYTE *);
#pragma pack(push, 1)
typedef struct { float x, y, z; } vec_t;
typedef struct { vec_t front, top, position, velocity; void *cone; } listener_t;
typedef struct {
    void *cone;
    vec_t front, top, position, velocity;
    float inner, inner_angle;
    UINT32 channels;
    float radius;
    float *azimuths;
    void *volume, *lfe, *lpf_direct, *lpf_reverb, *reverb;
    float scaler, doppler;
} emitter_t;
typedef struct {
    float *matrix, *delays;
    UINT32 src, dst;
    float lpf_direct, lpf_reverb, reverb, doppler, angle, distance, emitter_velocity, listener_velocity;
} dsp_t;
#pragma pack(pop)
typedef void (WINAPI *calc_fn)(const BYTE *, const listener_t *, const emitter_t *, UINT32, dsp_t *);

/* counts what the voices report; D queues its next buffer from here */
typedef struct {
    IXAudio2VoiceCallback iface;
    LONG starts, ends, loops, streams, passes;
    IXAudio2SourceVoice *voice;
    const float *next;                  /* the streamed signal */
    LONG sent, total;
} counter_t;

static void submit(counter_t *c)
{
    XAUDIO2_BUFFER b;
    if (c->sent >= c->total) return;
    memset(&b, 0, sizeof b);
    b.AudioBytes = 4800 * sizeof(float);
    b.pAudioData = (const BYTE *)(c->next + 4800 * c->sent);
    b.pContext = (void *)(uintptr_t)(c->sent + 1);
    if (++c->sent == c->total) b.Flags = XAUDIO2_END_OF_STREAM;
    IXAudio2SourceVoice_SubmitSourceBuffer(c->voice, &b, 0);
}

static void WINAPI c_pass(IXAudio2VoiceCallback *t, UINT32 bytes) { (void)bytes; InterlockedIncrement(&((counter_t *)t)->passes); }
static void WINAPI c_pass_end(IXAudio2VoiceCallback *t) { (void)t; }
static void WINAPI c_stream_end(IXAudio2VoiceCallback *t) { InterlockedIncrement(&((counter_t *)t)->streams); }
static void WINAPI c_buffer_start(IXAudio2VoiceCallback *t, void *ctx) { (void)ctx; InterlockedIncrement(&((counter_t *)t)->starts); }
static void WINAPI c_buffer_end(IXAudio2VoiceCallback *t, void *ctx)
{
    counter_t *c = (counter_t *)t;
    (void)ctx;
    InterlockedIncrement(&c->ends);
    if (c->next) submit(c);
}
static void WINAPI c_loop_end(IXAudio2VoiceCallback *t, void *ctx) { (void)ctx; InterlockedIncrement(&((counter_t *)t)->loops); }
static void WINAPI c_error(IXAudio2VoiceCallback *t, void *ctx, HRESULT hr) { (void)t; (void)ctx; (void)hr; }
static IXAudio2VoiceCallbackVtbl counter_vtbl = { c_pass, c_pass_end, c_stream_end, c_buffer_start, c_buffer_end,
                                                  c_loop_end, c_error };

static WAVEFORMATEX format(WORD tag, DWORD rate, WORD channels, WORD bits)
{
    WAVEFORMATEX f = { tag, channels, rate, rate * channels * (bits / 8u), (WORD)(channels * (bits / 8)), bits, 0 };
    return f;
}

static DWORD wait_empty(IXAudio2SourceVoice *v, DWORD limit)
{
    const DWORD t0 = GetTickCount();
    XAUDIO2_VOICE_STATE s;
    do {
        Sleep(10);
        IXAudio2SourceVoice_GetState(v, &s, 0);
    } while (s.BuffersQueued && GetTickCount() - t0 < limit);
    return GetTickCount() - t0;
}

static float a_data[4800], d_data[48000], e_data[24000];
static short b_data[44100], c_data[11025];

int main(void)
{
    IXAudio2 *x = 0;
    IXAudio2MasteringVoice *master = 0;
    IXAudio2SubmixVoice *submix = 0;
    IXAudio2SourceVoice *a = 0, *b = 0, *c = 0, *d = 0, *e = 0;
    XAUDIO2_BUFFER buf;
    XAUDIO2_VOICE_STATE state;
    XAUDIO2_VOICE_DETAILS details;
    XAUDIO2_SEND_DESCRIPTOR send;
    XAUDIO2_VOICE_SENDS sends = { 1, &send };
    counter_t ca = { { &counter_vtbl }, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, cd = ca;
    WAVEFORMATEX f;
    HRESULT hr;
    DWORD took, mask = 0;
    float matrix[2], volume;
    int i;

    for (i = 0; i < 4800; ++i) a_data[i] = (float)(0.3 * mysin(2 * PI * 880 * i / 48000.0));
    for (i = 0; i < 48000; ++i) d_data[i] = (float)(0.3 * mysin(2 * PI * 770 * i / 48000.0));
    for (i = 0; i < 24000; ++i) e_data[i] = (float)(0.3 * mysin(2 * PI * 550 * i / 48000.0));
    for (i = 0; i < 44100; ++i) b_data[i] = (short)(0.3 * 32767 * mysin(2 * PI * 660 * i / 44100.0));
    for (i = 0; i < 11025; ++i) c_data[i] = (short)(0.3 * 32767 * mysin(2 * PI * 330 * i / 11025.0));

    U_CHECK("CoInitializeEx", SUCCEEDED(CoInitializeEx(0, COINIT_MULTITHREADED)));
    hr = XAudio2Create(&x, 0, XAUDIO2_DEFAULT_PROCESSOR);
    U_CHECKF("XAudio2Create", hr == S_OK && x, "hr=%08x", (unsigned)hr);
    if (!x) return done_checks();
    hr = IXAudio2_CreateMasteringVoice(x, &master, 0, 0, 0, 0, 0, AudioCategory_GameEffects);
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) {
        printf("t_u_xaudio2: no sound device\n");
        IXAudio2_Release(x);
        return done_checks();
    }
    U_CHECKF("mastering voice", hr == S_OK && master, "hr=%08x", (unsigned)hr);
    if (!master) return done_checks();
    IXAudio2MasteringVoice_GetChannelMask(master, &mask);
    U_CHECK("stereo", mask == 3);
    IXAudio2MasteringVoice_GetVoiceDetails(master, &details);
    U_CHECK("master details", details.InputChannels == 2 && details.InputSampleRate == 48000);

    /* A: loops and callbacks */
    f = format(WAVE_FORMAT_IEEE_FLOAT, 48000, 1, 32);
    U_CHECK("float source voice", IXAudio2_CreateSourceVoice(x, &a, &f, XAUDIO2_VOICE_USEFILTER, XAUDIO2_DEFAULT_FREQ_RATIO,
            &ca.iface, 0, 0) == S_OK && a);
    if (!a) return done_checks();
    {
        XAUDIO2_FILTER_PARAMETERS p = { LowPassFilter, 2.0f, 1.0f };
        U_CHECK("a bad filter is refused", IXAudio2SourceVoice_SetFilterParameters(a, &p, 0) == XAUDIO2_E_INVALID_CALL);
    }
    memset(&buf, 0, sizeof buf);
    buf.AudioBytes = sizeof a_data;
    buf.pAudioData = (const BYTE *)a_data;
    buf.Flags = XAUDIO2_END_OF_STREAM;
    buf.LoopCount = 14;
    U_CHECK("submit", IXAudio2SourceVoice_SubmitSourceBuffer(a, &buf, 0) == S_OK);
    IXAudio2SourceVoice_GetState(a, &state, 0);
    U_CHECK("one buffer queued", state.BuffersQueued == 1 && !state.SamplesPlayed);
    U_CHECK("start", IXAudio2SourceVoice_Start(a, 0, 0) == S_OK);
    took = wait_empty(a, 4000);
    U_CHECKF("fifteen times a tenth of a second", took > 1200 && took < 2200, "%u ms", (unsigned)took);
    Sleep(100);
    U_CHECKF("callbacks: one buffer, 14 loops, one end of stream", ca.starts == 1 && ca.ends == 1 && ca.loops == 14 && ca.streams == 1,
             "%d %d %d %d", (int)ca.starts, (int)ca.ends, (int)ca.loops, (int)ca.streams);
    U_CHECK("processing passes were reported", ca.passes > 100);
    Sleep(500);

    /* B: submix */
    U_CHECK("submix voice", IXAudio2_CreateSubmixVoice(x, &submix, 1, 48000, 0, 0, 0, 0) == S_OK && submix);
    send.Flags = 0;
    send.pOutputVoice = (IXAudio2Voice *)submix;
    f = format(WAVE_FORMAT_PCM, 44100, 1, 16);
    U_CHECK("source into the submix", IXAudio2_CreateSourceVoice(x, &b, &f, 0, XAUDIO2_DEFAULT_FREQ_RATIO, 0, &sends, 0) == S_OK && b);
    if (submix && b) {
        U_CHECK("submix volume", IXAudio2SubmixVoice_SetVolume(submix, 0.5f, 0) == S_OK);
        IXAudio2SubmixVoice_GetVolume(submix, &volume);
        U_CHECK("volume is kept", volume == 0.5f);
        memset(&buf, 0, sizeof buf);
        buf.AudioBytes = sizeof b_data;
        buf.pAudioData = (const BYTE *)b_data;
        IXAudio2SourceVoice_SubmitSourceBuffer(b, &buf, 0);
        IXAudio2SourceVoice_Start(b, 0, 0);
        wait_empty(b, 3000);
        IXAudio2SourceVoice_GetState(b, &state, 0);
        U_CHECKF("samples played", state.SamplesPlayed == 44100, "%u", (unsigned)state.SamplesPlayed);
    }
    Sleep(700);

    /* C: ratio and matrix */
    f = format(WAVE_FORMAT_PCM, 11025, 1, 16);
    U_CHECK("source at 11025 Hz", IXAudio2_CreateSourceVoice(x, &c, &f, 0, 4.0f, 0, 0, 0) == S_OK && c);
    if (c) {
        U_CHECK("ratio two", IXAudio2SourceVoice_SetFrequencyRatio(c, 2.0f, 0) == S_OK);
        matrix[0] = 1.0f;
        matrix[1] = 0.0f;
        U_CHECK("left only", IXAudio2SourceVoice_SetOutputMatrix(c, (IXAudio2Voice *)master, 1, 2, matrix, 0) == S_OK);
        memset(&buf, 0, sizeof buf);
        buf.AudioBytes = sizeof c_data;
        buf.pAudioData = (const BYTE *)c_data;
        IXAudio2SourceVoice_SubmitSourceBuffer(c, &buf, 0);
        IXAudio2SourceVoice_Start(c, 0, 0);
        took = wait_empty(c, 3000);
        U_CHECKF("one second of data lasts half a second", took > 350 && took < 1100, "%u ms", (unsigned)took);
    }
    Sleep(700);

    /* D: streaming from the callback */
    f = format(WAVE_FORMAT_IEEE_FLOAT, 48000, 1, 32);
    cd.next = d_data;
    cd.total = 10;
    U_CHECK("streaming voice", IXAudio2_CreateSourceVoice(x, &d, &f, 0, XAUDIO2_DEFAULT_FREQ_RATIO, &cd.iface, 0, 0) == S_OK && d);
    if (d) {
        cd.voice = d;
        submit(&cd);
        submit(&cd);
        IXAudio2SourceVoice_Start(d, 0, 0);
        wait_empty(d, 4000);
        Sleep(100);
        U_CHECKF("ten buffers, each followed by the next", cd.starts == 10 && cd.ends == 10 && cd.streams == 1,
                 "%d %d %d", (int)cd.starts, (int)cd.ends, (int)cd.streams);
    }
    Sleep(500);

    /* E: X3DAudio */
    {
        HMODULE dll = GetModuleHandleW(L"xaudio2_9.dll");
        init_fn init = (init_fn)(void *)GetProcAddress(dll, "X3DAudioInitialize");
        calc_fn calc = (calc_fn)(void *)GetProcAddress(dll, "X3DAudioCalculate");
        BYTE handle[20];
        listener_t l = { { 0, 0, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 0, 0, 0 }, 0 };
        emitter_t em;
        dsp_t dsp;
        memset(&em, 0, sizeof em);
        memset(&dsp, 0, sizeof dsp);
        em.position.x = 2.0f;
        em.channels = 1;
        em.scaler = 1.0f;
        dsp.matrix = matrix;
        dsp.src = 1;
        dsp.dst = 2;
        U_CHECK("X3DAudio entry points", init && calc && init(3, 343.5f, handle) == S_OK);
        if (init && calc) {
            calc(handle, &l, &em, 1, &dsp);
            U_CHECKF("to the right and half as loud", dsp.distance == 2.0f && matrix[0] < 0.001f && matrix[1] > 0.499f &&
                     matrix[1] < 0.501f, "distance %d/1000, %d/1000 %d/1000", (int)(dsp.distance * 1000),
                     (int)(matrix[0] * 1000), (int)(matrix[1] * 1000));
        }
    }
    U_CHECK("voice for it", IXAudio2_CreateSourceVoice(x, &e, &f, 0, XAUDIO2_DEFAULT_FREQ_RATIO, 0, 0, 0) == S_OK && e);
    if (e) {
        IXAudio2SourceVoice_SetOutputMatrix(e, 0, 1, 2, matrix, 0);
        memset(&buf, 0, sizeof buf);
        buf.AudioBytes = sizeof e_data;
        buf.pAudioData = (const BYTE *)e_data;
        IXAudio2SourceVoice_SubmitSourceBuffer(e, &buf, 0);
        IXAudio2SourceVoice_Start(e, 0, 0);
        wait_empty(e, 3000);
    }
    Sleep(200);
    if (a) IXAudio2SourceVoice_DestroyVoice(a);
    if (b) IXAudio2SourceVoice_DestroyVoice(b);
    if (submix) IXAudio2SubmixVoice_DestroyVoice(submix);
    if (c) IXAudio2SourceVoice_DestroyVoice(c);
    if (d) IXAudio2SourceVoice_DestroyVoice(d);
    if (e) IXAudio2SourceVoice_DestroyVoice(e);
    IXAudio2MasteringVoice_DestroyVoice(master);
    U_CHECK("the engine goes away", IXAudio2_Release(x) == 0);
    CoUninitialize();
    return done_checks();
}
