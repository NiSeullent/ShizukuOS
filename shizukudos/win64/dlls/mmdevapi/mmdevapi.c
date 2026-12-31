/* SPDX-License-Identifier: GPL-2.0-only
 * mmdevapi.dll: the Windows Core Audio interfaces (WASAPI) over the ShizukuOS audio service. One render endpoint stands
 * for the output the user picked in the Sound Manager, one capture endpoint for the microphone or line input. Shared
 * mode only; the streams are mixed (and the microphone shared) by SHZAUDIO.EXE.
 * Not here: exclusive mode, loopback, device change and volume change notifications (registrations succeed and are
 * never called), and offload. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <propidl.h>
#include <propsys.h>
#include <functiondiscoverykeys_devpkey.h>
#include <stdint.h>
#include <string.h>
#include <shzsound.h>
#include "../../audio/shza_client.h"

#define DLLAPI __declspec(dllexport)

/* IAudioMeterInformation (endpointvolume.h of the Windows SDK; the MinGW header lacks it) */
typedef struct IAudioMeterInformation IAudioMeterInformation;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAudioMeterInformation *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IAudioMeterInformation *);
    ULONG (WINAPI *Release)(IAudioMeterInformation *);
    HRESULT (WINAPI *GetPeakValue)(IAudioMeterInformation *, float *);
    HRESULT (WINAPI *GetMeteringChannelCount)(IAudioMeterInformation *, UINT *);
    HRESULT (WINAPI *GetChannelsPeakValues)(IAudioMeterInformation *, UINT32, float *);
    HRESULT (WINAPI *QueryHardwareSupport)(IAudioMeterInformation *, DWORD *);
} IAudioMeterInformationVtbl;
struct IAudioMeterInformation { const IAudioMeterInformationVtbl *lpVtbl; };
DEFINE_GUID(IID_IAudioMeterInformation, 0xC02216F6, 0x8C67, 0x4B5B, 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64);

__declspec(dllimport) double __cdecl log10(double);
__declspec(dllimport) double __cdecl pow(double, double);

DEFINE_GUID(iid_unknown, 0x00000000, 0x0000, 0x0000, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
DEFINE_GUID(iid_classfactory, 0x00000001, 0x0000, 0x0000, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
DEFINE_GUID(subtype_pcm, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(subtype_float, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

#define DEVICE_ID L"{0.0.0.00000000}.{5A0E7C52-8D33-4C55-9E20-53485A415544}"
#define CAPTURE_ID L"{0.0.1.00000000}.{5A0E7C52-8D33-4C55-9E20-53485A415544}"
#define E_NOTFOUND_ HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
#define PERIOD_HNS 100000                       /* 10 ms */
#define MIN_PERIOD_HNS 30000

#define SAME(a, b) (!memcmp((a), (b), sizeof(GUID)))

static WCHAR *task_string(const WCHAR *s)
{
    const size_t n = (size_t)(lstrlenW(s) + 1) * sizeof(WCHAR);
    WCHAR *p = CoTaskMemAlloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

/* ---------------------------------------------------------------- formats */
/* The service's sample format for a wave format, 0 when it cannot play it. */
static uint32_t format_of(const WAVEFORMATEX *f)
{
    uint32_t tag, bits, fmt = 0;
    if (!f) return 0;
    tag = f->wFormatTag;
    bits = f->wBitsPerSample;
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        const WAVEFORMATEXTENSIBLE *x = (const WAVEFORMATEXTENSIBLE *)f;
        if (f->cbSize < 22) return 0;
        tag = SAME(&x->SubFormat, &subtype_pcm) ? WAVE_FORMAT_PCM : SAME(&x->SubFormat, &subtype_float) ? WAVE_FORMAT_IEEE_FLOAT : 0;
    }
    if (tag == WAVE_FORMAT_IEEE_FLOAT && bits == 32) fmt = SHZA_FMT_F32;
    else if (tag == WAVE_FORMAT_PCM) fmt = bits == 8 ? SHZA_FMT_U8 : bits == 16 ? SHZA_FMT_S16 : bits == 24 ? SHZA_FMT_S24
                                         : bits == 32 ? SHZA_FMT_S32 : 0;
    if (!fmt || !shza_format_ok(fmt, f->nChannels, f->nSamplesPerSec) || f->nBlockAlign != f->nChannels * (bits / 8)) return 0;
    return fmt;
}

static WAVEFORMATEX *mix_format(void)
{
    WAVEFORMATEXTENSIBLE *x = CoTaskMemAlloc(sizeof *x);
    if (!x) return 0;
    memset(x, 0, sizeof *x);
    x->Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    x->Format.nChannels = 2;
    x->Format.nSamplesPerSec = SHZA_DEVICE_RATE;
    x->Format.wBitsPerSample = 32;
    x->Format.nBlockAlign = 8;
    x->Format.nAvgBytesPerSec = SHZA_DEVICE_RATE * 8;
    x->Format.cbSize = 22;
    x->Samples.wValidBitsPerSample = 32;
    x->dwChannelMask = SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT;
    x->SubFormat = subtype_float;
    return &x->Format;
}

static float volume_of(uint32_t v) { return (float)v / (float)SHZA_UNITY; }
static uint32_t volume_fixed(float v) { return v <= 0 ? 0 : v >= 1 ? SHZA_UNITY : (uint32_t)(v * (float)SHZA_UNITY + 0.5f); }

/* ---------------------------------------------------------------- the audio client and its services */
typedef struct {
    IAudioClient3 client;
    IAudioRenderClient render;
    IAudioClock clock;
    ISimpleAudioVolume volume;
    IAudioStreamVolume stream_volume;
    IAudioSessionControl2 control;
    LONG refs;
    CRITICAL_SECTION lock;              /* every call on the stream */
    shza_stream *stream;
    uint32_t block, rate, channels, fmt, frames;    /* frames: size of the buffer the program sees */
    DWORD flags;
    int started;
    HANDLE app_event, thread;
    volatile LONG quit;
    BYTE *scratch;                      /* what GetBuffer hands out */
    UINT32 held;                        /* frames of the GetBuffer not yet released */
    int holding;
} client_t;

#define FROM(p, field) ((client_t *)((char *)(p) - offsetof(client_t, field)))

static HRESULT client_qi(client_t *c, REFIID iid, void **out);

static ULONG client_addref(client_t *c) { return (ULONG)InterlockedIncrement(&c->refs); }

static ULONG client_release(client_t *c)
{
    const ULONG left = (ULONG)InterlockedDecrement(&c->refs);
    if (left) return left;
    if (c->thread) {
        InterlockedExchange(&c->quit, 1);
        WaitForSingleObject(c->thread, INFINITE);
        CloseHandle(c->thread);
    }
    shza_close(c->stream);
    DeleteCriticalSection(&c->lock);
    if (c->scratch) HeapFree(GetProcessHeap(), 0, c->scratch);
    HeapFree(GetProcessHeap(), 0, c);
    return 0;
}

/* Signals the program's event once per period while the stream runs, and follows a restarted mixer. */
static DWORD WINAPI event_thread(void *arg)
{
    client_t *c = arg;
    ULONGLONG last = 0;
    while (!c->quit) {
        ULONGLONG now;
        WaitForSingleObject(shza_wake_event(c->stream), 5);
        EnterCriticalSection(&c->lock);
        now = GetTickCount64();
        if (c->started && c->app_event && now - last >= 10) {
            shza_wait(c->stream, 0);
            last = now;
            SetEvent(c->app_event);
        }
        LeaveCriticalSection(&c->lock);
    }
    return 0;
}

static UINT32 padding_locked(client_t *c)
{
    const uint32_t room = shza_writable(c->stream) / c->block;
    return room >= c->frames ? 0 : c->frames - room;
}

static HRESULT WINAPI ac_QueryInterface(IAudioClient3 *t, REFIID iid, void **out) { return client_qi(FROM(t, client), iid, out); }
static ULONG WINAPI ac_AddRef(IAudioClient3 *t) { return client_addref(FROM(t, client)); }
static ULONG WINAPI ac_Release(IAudioClient3 *t) { return client_release(FROM(t, client)); }

static HRESULT WINAPI ac_Initialize(IAudioClient3 *t, AUDCLNT_SHAREMODE mode, DWORD flags, REFERENCE_TIME duration,
                                    REFERENCE_TIME periodicity, const WAVEFORMATEX *f, LPCGUID session)
{
    client_t *c = FROM(t, client);
    uint32_t fmt, frames;
    HRESULT hr = S_OK;
    (void)periodicity; (void)session;
    if (!f) return E_POINTER;
    if (mode == AUDCLNT_SHAREMODE_EXCLUSIVE) return AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
    if (mode != AUDCLNT_SHAREMODE_SHARED || duration < 0) return E_INVALIDARG;
    if (flags & AUDCLNT_STREAMFLAGS_LOOPBACK) return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
    fmt = format_of(f);
    if (!fmt) return AUDCLNT_E_UNSUPPORTED_FORMAT;
    EnterCriticalSection(&c->lock);
    if (c->stream) hr = AUDCLNT_E_ALREADY_INITIALIZED;
    else {
        const uint64_t want = ((uint64_t)duration * f->nSamplesPerSec + 9999999u) / 10000000u;
        frames = want > SHZA_RING_MAX / f->nBlockAlign ? SHZA_RING_MAX / f->nBlockAlign : (uint32_t)want;
        if (frames < f->nSamplesPerSec * 3 / 100) frames = f->nSamplesPerSec * 3 / 100;    /* three periods */
        if (frames < 1024) frames = 1024;
        c->scratch = HeapAlloc(GetProcessHeap(), 0, (size_t)frames * f->nBlockAlign);
        c->stream = c->scratch ? shza_open(fmt, f->nChannels, f->nSamplesPerSec, frames) : 0;
        if (!c->stream) {
            hr = c->scratch ? AUDCLNT_E_DEVICE_INVALIDATED : E_OUTOFMEMORY;
            if (c->scratch) HeapFree(GetProcessHeap(), 0, c->scratch);
            c->scratch = 0;
        } else {
            shza_pause(c->stream, 1);
            c->fmt = fmt;
            c->block = f->nBlockAlign;
            c->rate = f->nSamplesPerSec;
            c->channels = f->nChannels;
            c->frames = frames;
            c->flags = flags;
        }
    }
    LeaveCriticalSection(&c->lock);
    return hr;
}

#define NEED_STREAM(c) if (!(c)->stream) return AUDCLNT_E_NOT_INITIALIZED

static HRESULT WINAPI ac_GetBufferSize(IAudioClient3 *t, UINT32 *out)
{
    client_t *c = FROM(t, client);
    if (!out) return E_POINTER;
    NEED_STREAM(c);
    *out = c->frames;
    return S_OK;
}

static HRESULT WINAPI ac_GetStreamLatency(IAudioClient3 *t, REFERENCE_TIME *out)
{
    client_t *c = FROM(t, client);
    if (!out) return E_POINTER;
    NEED_STREAM(c);
    *out = 2 * PERIOD_HNS;
    return S_OK;
}

static HRESULT WINAPI ac_GetCurrentPadding(IAudioClient3 *t, UINT32 *out)
{
    client_t *c = FROM(t, client);
    if (!out) return E_POINTER;
    NEED_STREAM(c);
    EnterCriticalSection(&c->lock);
    *out = padding_locked(c);
    LeaveCriticalSection(&c->lock);
    return S_OK;
}

static HRESULT WINAPI ac_IsFormatSupported(IAudioClient3 *t, AUDCLNT_SHAREMODE mode, const WAVEFORMATEX *f, WAVEFORMATEX **closest)
{
    (void)t;
    if (closest) *closest = 0;
    if (!f) return E_POINTER;
    if (mode == AUDCLNT_SHAREMODE_EXCLUSIVE) return AUDCLNT_E_UNSUPPORTED_FORMAT;
    if (mode != AUDCLNT_SHAREMODE_SHARED || !closest) return E_INVALIDARG;
    if (format_of(f)) return S_OK;
    *closest = mix_format();
    return *closest ? S_FALSE : E_OUTOFMEMORY;
}

static HRESULT WINAPI ac_GetMixFormat(IAudioClient3 *t, WAVEFORMATEX **out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = mix_format();
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI ac_GetDevicePeriod(IAudioClient3 *t, REFERENCE_TIME *def, REFERENCE_TIME *min)
{
    (void)t;
    if (!def && !min) return E_POINTER;
    if (def) *def = PERIOD_HNS;
    if (min) *min = MIN_PERIOD_HNS;
    return S_OK;
}

static HRESULT WINAPI ac_Start(IAudioClient3 *t)
{
    client_t *c = FROM(t, client);
    HRESULT hr = S_OK;
    NEED_STREAM(c);
    EnterCriticalSection(&c->lock);
    if (c->started) hr = AUDCLNT_E_NOT_STOPPED;
    else if ((c->flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) && !c->app_event) hr = AUDCLNT_E_EVENTHANDLE_NOT_SET;
    else {
        c->started = 1;
        shza_pause(c->stream, 0);
    }
    LeaveCriticalSection(&c->lock);
    return hr;
}

static HRESULT WINAPI ac_Stop(IAudioClient3 *t)
{
    client_t *c = FROM(t, client);
    HRESULT hr;
    NEED_STREAM(c);
    EnterCriticalSection(&c->lock);
    hr = c->started ? S_OK : S_FALSE;
    c->started = 0;
    shza_pause(c->stream, 1);
    LeaveCriticalSection(&c->lock);
    return hr;
}

static HRESULT WINAPI ac_Reset(IAudioClient3 *t)
{
    client_t *c = FROM(t, client);
    HRESULT hr = S_OK;
    NEED_STREAM(c);
    EnterCriticalSection(&c->lock);
    if (c->started) hr = AUDCLNT_E_NOT_STOPPED;
    else if (c->holding) hr = AUDCLNT_E_BUFFER_OPERATION_PENDING;
    else shza_reset(c->stream);
    LeaveCriticalSection(&c->lock);
    return hr;
}

static HRESULT WINAPI ac_SetEventHandle(IAudioClient3 *t, HANDLE event)
{
    client_t *c = FROM(t, client);
    HRESULT hr = S_OK;
    if (!event) return E_INVALIDARG;
    NEED_STREAM(c);
    if (!(c->flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK)) return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    EnterCriticalSection(&c->lock);
    c->app_event = event;
    if (!c->thread) {
        c->thread = CreateThread(0, 0, event_thread, c, 0, 0);
        if (!c->thread) hr = E_OUTOFMEMORY;
        else SetThreadPriority(c->thread, THREAD_PRIORITY_TIME_CRITICAL);
    }
    LeaveCriticalSection(&c->lock);
    return hr;
}

static HRESULT WINAPI ac_GetService(IAudioClient3 *t, REFIID iid, void **out)
{
    client_t *c = FROM(t, client);
    if (!out) return E_POINTER;
    *out = 0;
    NEED_STREAM(c);
    if (SAME(iid, &IID_IAudioRenderClient)) *out = &c->render;
    else if (SAME(iid, &IID_IAudioClock)) *out = &c->clock;
    else if (SAME(iid, &IID_ISimpleAudioVolume)) *out = &c->volume;
    else if (SAME(iid, &IID_IAudioStreamVolume)) *out = &c->stream_volume;
    else if (SAME(iid, &IID_IAudioSessionControl) || SAME(iid, &IID_IAudioSessionControl2)) *out = &c->control;
    else return E_NOINTERFACE;
    client_addref(c);
    return S_OK;
}

static HRESULT WINAPI ac_IsOffloadCapable(IAudioClient3 *t, AUDIO_STREAM_CATEGORY category, BOOL *out)
{
    (void)t; (void)category;
    if (!out) return E_POINTER;
    *out = FALSE;
    return S_OK;
}

static HRESULT WINAPI ac_SetClientProperties(IAudioClient3 *t, const AudioClientProperties *p)
{
    (void)t;
    return p ? S_OK : E_POINTER;
}

static HRESULT WINAPI ac_GetBufferSizeLimits(IAudioClient3 *t, const WAVEFORMATEX *f, BOOL event_driven, REFERENCE_TIME *min, REFERENCE_TIME *max)
{
    (void)t; (void)f; (void)event_driven;
    if (!min || !max) return E_POINTER;
    return AUDCLNT_E_OFFLOAD_MODE_ONLY;
}

static HRESULT WINAPI ac_GetSharedModeEnginePeriod(IAudioClient3 *t, const WAVEFORMATEX *f, UINT32 *def, UINT32 *fundamental,
                                                   UINT32 *min, UINT32 *max)
{
    (void)t;
    if (!f || !def || !fundamental || !min || !max) return E_POINTER;
    if (!format_of(f)) return AUDCLNT_E_UNSUPPORTED_FORMAT;
    *def = *fundamental = *min = *max = f->nSamplesPerSec / 100;
    return S_OK;
}

static HRESULT WINAPI ac_GetCurrentSharedModeEnginePeriod(IAudioClient3 *t, WAVEFORMATEX **f, UINT32 *period)
{
    (void)t;
    if (!f || !period) return E_POINTER;
    *period = SHZA_DEVICE_RATE / 100;
    *f = mix_format();
    return *f ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI ac_InitializeSharedAudioStream(IAudioClient3 *t, DWORD flags, UINT32 period, const WAVEFORMATEX *f, LPCGUID session)
{
    (void)period;
    return ac_Initialize(t, AUDCLNT_SHAREMODE_SHARED, flags, 0, 0, f, session);
}

static const IAudioClient3Vtbl client_vtbl = {
    .QueryInterface = ac_QueryInterface, .AddRef = ac_AddRef, .Release = ac_Release, .Initialize = ac_Initialize,
    .GetBufferSize = ac_GetBufferSize, .GetStreamLatency = ac_GetStreamLatency, .GetCurrentPadding = ac_GetCurrentPadding,
    .IsFormatSupported = ac_IsFormatSupported, .GetMixFormat = ac_GetMixFormat, .GetDevicePeriod = ac_GetDevicePeriod,
    .Start = ac_Start, .Stop = ac_Stop, .Reset = ac_Reset, .SetEventHandle = ac_SetEventHandle, .GetService = ac_GetService,
    .IsOffloadCapable = ac_IsOffloadCapable, .SetClientProperties = ac_SetClientProperties,
    .GetBufferSizeLimits = ac_GetBufferSizeLimits, .GetSharedModeEnginePeriod = ac_GetSharedModeEnginePeriod,
    .GetCurrentSharedModeEnginePeriod = ac_GetCurrentSharedModeEnginePeriod,
    .InitializeSharedAudioStream = ac_InitializeSharedAudioStream };

/* IAudioRenderClient */
static HRESULT WINAPI rc_QueryInterface(IAudioRenderClient *t, REFIID iid, void **out) { return client_qi(FROM(t, render), iid, out); }
static ULONG WINAPI rc_AddRef(IAudioRenderClient *t) { return client_addref(FROM(t, render)); }
static ULONG WINAPI rc_Release(IAudioRenderClient *t) { return client_release(FROM(t, render)); }

static HRESULT WINAPI rc_GetBuffer(IAudioRenderClient *t, UINT32 frames, BYTE **data)
{
    client_t *c = FROM(t, render);
    HRESULT hr = S_OK;
    if (!data) return E_POINTER;
    *data = 0;
    EnterCriticalSection(&c->lock);
    if (c->holding) hr = AUDCLNT_E_OUT_OF_ORDER;
    else if (frames) {
        if (frames > c->frames || frames > c->frames - padding_locked(c)) hr = AUDCLNT_E_BUFFER_TOO_LARGE;
        else {
            c->holding = 1;
            c->held = frames;
            *data = c->scratch;
        }
    }
    LeaveCriticalSection(&c->lock);
    return hr;
}

static HRESULT WINAPI rc_ReleaseBuffer(IAudioRenderClient *t, UINT32 frames, DWORD flags)
{
    client_t *c = FROM(t, render);
    HRESULT hr = S_OK;
    if (flags & ~AUDCLNT_BUFFERFLAGS_SILENT) return E_INVALIDARG;
    EnterCriticalSection(&c->lock);
    if (!c->holding) hr = frames ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
    else if (frames > c->held) hr = AUDCLNT_E_INVALID_SIZE;
    else {
        if (flags & AUDCLNT_BUFFERFLAGS_SILENT) memset(c->scratch, c->fmt == SHZA_FMT_U8 ? 0x80 : 0, (size_t)frames * c->block);
        if (frames) shza_write(c->stream, c->scratch, frames * c->block);
        c->holding = 0;
    }
    LeaveCriticalSection(&c->lock);
    return hr;
}

static const IAudioRenderClientVtbl render_vtbl = {
    .QueryInterface = rc_QueryInterface, .AddRef = rc_AddRef, .Release = rc_Release,
    .GetBuffer = rc_GetBuffer, .ReleaseBuffer = rc_ReleaseBuffer };

/* IAudioClock: the position counts frames */
static HRESULT WINAPI ck_QueryInterface(IAudioClock *t, REFIID iid, void **out) { return client_qi(FROM(t, clock), iid, out); }
static ULONG WINAPI ck_AddRef(IAudioClock *t) { return client_addref(FROM(t, clock)); }
static ULONG WINAPI ck_Release(IAudioClock *t) { return client_release(FROM(t, clock)); }

static HRESULT WINAPI ck_GetFrequency(IAudioClock *t, UINT64 *out)
{
    if (!out) return E_POINTER;
    *out = FROM(t, clock)->rate;
    return S_OK;
}

static HRESULT WINAPI ck_GetPosition(IAudioClock *t, UINT64 *pos, UINT64 *qpc)
{
    client_t *c = FROM(t, clock);
    if (!pos) return E_POINTER;
    EnterCriticalSection(&c->lock);
    *pos = shza_played(c->stream);
    LeaveCriticalSection(&c->lock);
    if (qpc) {
        LARGE_INTEGER n, f;
        QueryPerformanceCounter(&n);
        QueryPerformanceFrequency(&f);
        *qpc = (UINT64)(n.QuadPart / f.QuadPart) * 10000000u + (UINT64)(n.QuadPart % f.QuadPart) * 10000000u / (UINT64)f.QuadPart;
    }
    return S_OK;
}

static HRESULT WINAPI ck_GetCharacteristics(IAudioClock *t, DWORD *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ;
    return S_OK;
}

static const IAudioClockVtbl clock_vtbl = {
    .QueryInterface = ck_QueryInterface, .AddRef = ck_AddRef, .Release = ck_Release,
    .GetFrequency = ck_GetFrequency, .GetPosition = ck_GetPosition, .GetCharacteristics = ck_GetCharacteristics };

/* ISimpleAudioVolume of the program's session (what the Sound Manager shows for it) */
static HRESULT session_set(uint32_t pid, const float *level, const BOOL *mute)
{
    uint32_t v, m;
    if (level && !(*level >= 0 && *level <= 1)) return E_INVALIDARG;
    if (!shza_session_get(pid, &v, &m, 0)) return AUDCLNT_E_SERVICE_NOT_RUNNING;
    if (level) v = volume_fixed(*level);
    if (mute) m = *mute != 0;
    return shza_session_set(pid, v, m) ? S_OK : E_FAIL;
}

static HRESULT WINAPI sv_QueryInterface(ISimpleAudioVolume *t, REFIID iid, void **out) { return client_qi(FROM(t, volume), iid, out); }
static ULONG WINAPI sv_AddRef(ISimpleAudioVolume *t) { return client_addref(FROM(t, volume)); }
static ULONG WINAPI sv_Release(ISimpleAudioVolume *t) { return client_release(FROM(t, volume)); }
static HRESULT WINAPI sv_SetMasterVolume(ISimpleAudioVolume *t, float v, LPCGUID ctx) { (void)t; (void)ctx; return session_set(0, &v, 0); }

static HRESULT WINAPI sv_GetMasterVolume(ISimpleAudioVolume *t, float *out)
{
    uint32_t v;
    (void)t;
    if (!out) return E_POINTER;
    shza_session_get(0, &v, 0, 0);
    *out = volume_of(v);
    return S_OK;
}

static HRESULT WINAPI sv_SetMute(ISimpleAudioVolume *t, const BOOL m, LPCGUID ctx) { (void)t; (void)ctx; return session_set(0, 0, &m); }

static HRESULT WINAPI sv_GetMute(ISimpleAudioVolume *t, BOOL *out)
{
    uint32_t m;
    (void)t;
    if (!out) return E_POINTER;
    shza_session_get(0, 0, &m, 0);
    *out = m != 0;
    return S_OK;
}

static const ISimpleAudioVolumeVtbl volume_vtbl = {
    .QueryInterface = sv_QueryInterface, .AddRef = sv_AddRef, .Release = sv_Release, .SetMasterVolume = sv_SetMasterVolume,
    .GetMasterVolume = sv_GetMasterVolume, .SetMute = sv_SetMute, .GetMute = sv_GetMute };

/* IAudioStreamVolume: this stream's left and right */
static HRESULT WINAPI st_QueryInterface(IAudioStreamVolume *t, REFIID iid, void **out) { return client_qi(FROM(t, stream_volume), iid, out); }
static ULONG WINAPI st_AddRef(IAudioStreamVolume *t) { return client_addref(FROM(t, stream_volume)); }
static ULONG WINAPI st_Release(IAudioStreamVolume *t) { return client_release(FROM(t, stream_volume)); }

static HRESULT WINAPI st_GetChannelCount(IAudioStreamVolume *t, UINT32 *out)
{
    if (!out) return E_POINTER;
    *out = FROM(t, stream_volume)->channels;
    return S_OK;
}

static HRESULT WINAPI st_SetChannelVolume(IAudioStreamVolume *t, UINT32 i, const float v)
{
    client_t *c = FROM(t, stream_volume);
    uint32_t l, r;
    if (i >= c->channels || !(v >= 0 && v <= 1)) return E_INVALIDARG;
    EnterCriticalSection(&c->lock);
    shza_get_volume(c->stream, &l, &r);
    if (i == 0) l = volume_fixed(v);
    if (i == 1 || c->channels == 1) r = volume_fixed(v);
    shza_set_volume(c->stream, l, r);
    LeaveCriticalSection(&c->lock);
    return S_OK;
}

static HRESULT WINAPI st_GetChannelVolume(IAudioStreamVolume *t, UINT32 i, float *out)
{
    client_t *c = FROM(t, stream_volume);
    uint32_t l, r;
    if (!out) return E_POINTER;
    if (i >= c->channels) return E_INVALIDARG;
    EnterCriticalSection(&c->lock);
    shza_get_volume(c->stream, &l, &r);
    LeaveCriticalSection(&c->lock);
    *out = volume_of(i == 1 ? r : l);
    return S_OK;
}

static HRESULT WINAPI st_SetAllVolumes(IAudioStreamVolume *t, UINT32 count, const float *v)
{
    UINT32 i;
    HRESULT hr;
    if (!v) return E_POINTER;
    if (count != FROM(t, stream_volume)->channels) return E_INVALIDARG;
    for (i = 0; i < count && i < 2; ++i)
        if ((hr = st_SetChannelVolume(t, i, v[i])) != S_OK) return hr;
    return S_OK;
}

static HRESULT WINAPI st_GetAllVolumes(IAudioStreamVolume *t, UINT32 count, float *v)
{
    UINT32 i;
    if (!v) return E_POINTER;
    if (count != FROM(t, stream_volume)->channels) return E_INVALIDARG;
    for (i = 0; i < count; ++i) st_GetChannelVolume(t, i, &v[i]);
    return S_OK;
}

static const IAudioStreamVolumeVtbl stream_volume_vtbl = {
    .QueryInterface = st_QueryInterface, .AddRef = st_AddRef, .Release = st_Release, .GetChannelCount = st_GetChannelCount,
    .SetChannelVolume = st_SetChannelVolume, .GetChannelVolume = st_GetChannelVolume, .SetAllVolumes = st_SetAllVolumes,
    .GetAllVolumes = st_GetAllVolumes };

/* IAudioSessionControl2 of this program */
static HRESULT empty_string(LPWSTR *out)
{
    if (!out) return E_POINTER;
    *out = task_string(L"");
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI sc_QueryInterface(IAudioSessionControl2 *t, REFIID iid, void **out) { return client_qi(FROM(t, control), iid, out); }
static ULONG WINAPI sc_AddRef(IAudioSessionControl2 *t) { return client_addref(FROM(t, control)); }
static ULONG WINAPI sc_Release(IAudioSessionControl2 *t) { return client_release(FROM(t, control)); }

static HRESULT WINAPI sc_GetState(IAudioSessionControl2 *t, AudioSessionState *out)
{
    if (!out) return E_POINTER;
    *out = FROM(t, control)->started ? AudioSessionStateActive : AudioSessionStateInactive;
    return S_OK;
}

static HRESULT WINAPI sc_GetDisplayName(IAudioSessionControl2 *t, LPWSTR *out) { (void)t; return empty_string(out); }
static HRESULT WINAPI sc_SetDisplayName(IAudioSessionControl2 *t, LPCWSTR s, LPCGUID ctx) { (void)t; (void)ctx; return s ? S_OK : E_POINTER; }
static HRESULT WINAPI sc_GetIconPath(IAudioSessionControl2 *t, LPWSTR *out) { (void)t; return empty_string(out); }
static HRESULT WINAPI sc_SetIconPath(IAudioSessionControl2 *t, LPCWSTR s, LPCGUID ctx) { (void)t; (void)ctx; return s ? S_OK : E_POINTER; }

static HRESULT WINAPI sc_GetGroupingParam(IAudioSessionControl2 *t, GUID *out)
{
    (void)t;
    if (!out) return E_POINTER;
    memset(out, 0, sizeof *out);
    return S_OK;
}

static HRESULT WINAPI sc_SetGroupingParam(IAudioSessionControl2 *t, LPCGUID g, LPCGUID ctx) { (void)t; (void)ctx; return g ? S_OK : E_POINTER; }
static HRESULT WINAPI sc_Register(IAudioSessionControl2 *t, IAudioSessionEvents *e) { (void)t; return e ? S_OK : E_POINTER; }
static HRESULT WINAPI sc_Unregister(IAudioSessionControl2 *t, IAudioSessionEvents *e) { (void)t; return e ? S_OK : E_POINTER; }
static HRESULT WINAPI sc_GetSessionIdentifier(IAudioSessionControl2 *t, LPWSTR *out) { (void)t; return empty_string(out); }
static HRESULT WINAPI sc_GetSessionInstanceIdentifier(IAudioSessionControl2 *t, LPWSTR *out) { (void)t; return empty_string(out); }

static HRESULT WINAPI sc_GetProcessId(IAudioSessionControl2 *t, DWORD *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = GetCurrentProcessId();
    return S_OK;
}

static HRESULT WINAPI sc_IsSystemSoundsSession(IAudioSessionControl2 *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI sc_SetDuckingPreference(IAudioSessionControl2 *t, BOOL opt_out) { (void)t; (void)opt_out; return S_OK; }

static const IAudioSessionControl2Vtbl control_vtbl = {
    .QueryInterface = sc_QueryInterface, .AddRef = sc_AddRef, .Release = sc_Release, .GetState = sc_GetState,
    .GetDisplayName = sc_GetDisplayName, .SetDisplayName = sc_SetDisplayName, .GetIconPath = sc_GetIconPath,
    .SetIconPath = sc_SetIconPath, .GetGroupingParam = sc_GetGroupingParam, .SetGroupingParam = sc_SetGroupingParam,
    .RegisterAudioSessionNotification = sc_Register, .UnregisterAudioSessionNotification = sc_Unregister,
    .GetSessionIdentifier = sc_GetSessionIdentifier, .GetSessionInstanceIdentifier = sc_GetSessionInstanceIdentifier,
    .GetProcessId = sc_GetProcessId, .IsSystemSoundsSession = sc_IsSystemSoundsSession,
    .SetDuckingPreference = sc_SetDuckingPreference };

static HRESULT client_qi(client_t *c, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IAudioClient) || SAME(iid, &IID_IAudioClient2) || SAME(iid, &IID_IAudioClient3))
        *out = &c->client;
    else { *out = 0; return E_NOINTERFACE; }
    client_addref(c);
    return S_OK;
}

static HRESULT client_create(void **out, REFIID iid)
{
    client_t *c = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *c);
    HRESULT hr;
    if (!c) return E_OUTOFMEMORY;
    c->client.lpVtbl = (IAudioClient3Vtbl *)&client_vtbl;
    c->render.lpVtbl = (IAudioRenderClientVtbl *)&render_vtbl;
    c->clock.lpVtbl = (IAudioClockVtbl *)&clock_vtbl;
    c->volume.lpVtbl = (ISimpleAudioVolumeVtbl *)&volume_vtbl;
    c->stream_volume.lpVtbl = (IAudioStreamVolumeVtbl *)&stream_volume_vtbl;
    c->control.lpVtbl = (IAudioSessionControl2Vtbl *)&control_vtbl;
    c->refs = 1;
    InitializeCriticalSection(&c->lock);
    hr = client_qi(c, iid, out);
    client_release(c);
    return hr;
}

/* ---------------------------------------------------------------- the capture client */
/* The microphone is recorded (and shows as in use) from Start to Stop. A packet is one 10 ms period; what has not been
 * read yet waits in the service's ring, which holds a second. */
typedef struct {
    IAudioClient3 client;
    IAudioCaptureClient capture;
    IAudioClock clock;
    LONG refs;
    CRITICAL_SECTION lock;
    shza_capture *cap;                  /* only while started */
    uint32_t block, rate, channels, fmt, frames, period;
    DWORD flags;
    int initialized, started, holding, discontinuity;
    uint32_t fill, dropped;             /* frames in the packet; the service's drop count already reported */
    UINT64 delivered;                   /* frames released since the start or a reset */
    HANDLE app_event, thread;
    volatile LONG quit;
    BYTE *packet;
} recorder_t;

#define REC(p, field) ((recorder_t *)((char *)(p) - offsetof(recorder_t, field)))

static ULONG rec_addref(recorder_t *r) { return (ULONG)InterlockedIncrement(&r->refs); }

static ULONG rec_release(recorder_t *r)
{
    const ULONG left = (ULONG)InterlockedDecrement(&r->refs);
    if (left) return left;
    if (r->thread) {
        InterlockedExchange(&r->quit, 1);
        WaitForSingleObject(r->thread, INFINITE);
        CloseHandle(r->thread);
    }
    shza_capture_close(r->cap);
    DeleteCriticalSection(&r->lock);
    if (r->packet) HeapFree(GetProcessHeap(), 0, r->packet);
    HeapFree(GetProcessHeap(), 0, r);
    return 0;
}

static HRESULT rec_qi(recorder_t *r, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IAudioClient) || SAME(iid, &IID_IAudioClient2) || SAME(iid, &IID_IAudioClient3))
        *out = &r->client;
    else { *out = 0; return E_NOINTERFACE; }
    rec_addref(r);
    return S_OK;
}

/* lock held; completes the packet with what has arrived, 1 when it is whole */
static int rec_packet(recorder_t *r)
{
    if (r->cap && !r->holding && r->fill < r->period)
        r->fill += shza_capture_read(r->cap, r->packet + (size_t)r->fill * r->block, (r->period - r->fill) * r->block) / r->block;
    return r->fill == r->period;
}

static DWORD WINAPI rec_thread(void *arg)
{
    recorder_t *r = arg;
    while (!r->quit) {
        int ready;
        EnterCriticalSection(&r->lock);
        ready = r->started && rec_packet(r);
        if (ready && r->app_event) SetEvent(r->app_event);
        LeaveCriticalSection(&r->lock);
        Sleep(ready ? 10 : 3);
    }
    return 0;
}

static HRESULT WINAPI ra_QueryInterface(IAudioClient3 *t, REFIID iid, void **out) { return rec_qi(REC(t, client), iid, out); }
static ULONG WINAPI ra_AddRef(IAudioClient3 *t) { return rec_addref(REC(t, client)); }
static ULONG WINAPI ra_Release(IAudioClient3 *t) { return rec_release(REC(t, client)); }

static HRESULT rec_open_error(void)
{
    return GetLastError() == ERROR_ACCESS_DENIED ? E_ACCESSDENIED : AUDCLNT_E_DEVICE_INVALIDATED;
}

static HRESULT WINAPI ra_Initialize(IAudioClient3 *t, AUDCLNT_SHAREMODE mode, DWORD flags, REFERENCE_TIME duration,
                                    REFERENCE_TIME periodicity, const WAVEFORMATEX *f, LPCGUID session)
{
    recorder_t *r = REC(t, client);
    uint32_t fmt;
    HRESULT hr = S_OK;
    (void)periodicity; (void)session;
    if (!f) return E_POINTER;
    if (mode == AUDCLNT_SHAREMODE_EXCLUSIVE) return AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
    if (mode != AUDCLNT_SHAREMODE_SHARED || duration < 0) return E_INVALIDARG;
    if (flags & AUDCLNT_STREAMFLAGS_LOOPBACK) return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
    fmt = format_of(f);
    if (!fmt || f->nChannels > 2) return AUDCLNT_E_UNSUPPORTED_FORMAT;
    EnterCriticalSection(&r->lock);
    if (r->initialized) hr = AUDCLNT_E_ALREADY_INITIALIZED;
    else {
        const uint64_t want = ((uint64_t)duration * f->nSamplesPerSec + 9999999u) / 10000000u;
        shza_capture *probe = shza_capture_open(fmt, f->nChannels, f->nSamplesPerSec);   /* may this program record? */
        if (!probe) hr = rec_open_error();
        else {
            shza_capture_close(probe);
            r->period = f->nSamplesPerSec / 100;
            r->packet = HeapAlloc(GetProcessHeap(), 0, (size_t)r->period * f->nBlockAlign);
            if (!r->packet) hr = E_OUTOFMEMORY;
            else {
                r->frames = want > f->nSamplesPerSec ? f->nSamplesPerSec : (uint32_t)want;
                if (r->frames < r->period * 3) r->frames = r->period * 3;
                r->fmt = fmt;
                r->block = f->nBlockAlign;
                r->rate = f->nSamplesPerSec;
                r->channels = f->nChannels;
                r->flags = flags;
                r->initialized = 1;
            }
        }
    }
    LeaveCriticalSection(&r->lock);
    return hr;
}

#define NEED_INIT(r) if (!(r)->initialized) return AUDCLNT_E_NOT_INITIALIZED

static HRESULT WINAPI ra_GetBufferSize(IAudioClient3 *t, UINT32 *out)
{
    recorder_t *r = REC(t, client);
    if (!out) return E_POINTER;
    NEED_INIT(r);
    *out = r->frames;
    return S_OK;
}

static HRESULT WINAPI ra_GetStreamLatency(IAudioClient3 *t, REFERENCE_TIME *out)
{
    recorder_t *r = REC(t, client);
    if (!out) return E_POINTER;
    NEED_INIT(r);
    *out = 2 * PERIOD_HNS;
    return S_OK;
}

static HRESULT WINAPI ra_GetCurrentPadding(IAudioClient3 *t, UINT32 *out)
{
    recorder_t *r = REC(t, client);
    uint32_t have;
    if (!out) return E_POINTER;
    NEED_INIT(r);
    EnterCriticalSection(&r->lock);
    have = r->fill + (r->cap ? shza_capture_available(r->cap) : 0);
    *out = have > r->frames ? r->frames : have;
    LeaveCriticalSection(&r->lock);
    return S_OK;
}

static HRESULT WINAPI ra_IsFormatSupported(IAudioClient3 *t, AUDCLNT_SHAREMODE mode, const WAVEFORMATEX *f, WAVEFORMATEX **closest)
{
    const HRESULT hr = ac_IsFormatSupported(t, mode, f, closest);
    if (hr == S_OK && f->nChannels > 2) {
        if (!closest) return AUDCLNT_E_UNSUPPORTED_FORMAT;
        *closest = mix_format();
        return *closest ? S_FALSE : E_OUTOFMEMORY;
    }
    return hr;
}

static HRESULT WINAPI ra_Start(IAudioClient3 *t)
{
    recorder_t *r = REC(t, client);
    HRESULT hr = S_OK;
    NEED_INIT(r);
    EnterCriticalSection(&r->lock);
    if (r->started) hr = AUDCLNT_E_NOT_STOPPED;
    else if ((r->flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) && !r->app_event) hr = AUDCLNT_E_EVENTHANDLE_NOT_SET;
    else if (!(r->cap = shza_capture_open(r->fmt, r->channels, r->rate))) hr = rec_open_error();
    else {
        r->dropped = shza_capture_dropped(r->cap);
        r->started = 1;
    }
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI ra_Stop(IAudioClient3 *t)
{
    recorder_t *r = REC(t, client);
    HRESULT hr;
    NEED_INIT(r);
    EnterCriticalSection(&r->lock);
    hr = r->started ? S_OK : S_FALSE;
    r->started = 0;
    shza_capture_close(r->cap);
    r->cap = 0;
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI ra_Reset(IAudioClient3 *t)
{
    recorder_t *r = REC(t, client);
    HRESULT hr = S_OK;
    NEED_INIT(r);
    EnterCriticalSection(&r->lock);
    if (r->started) hr = AUDCLNT_E_NOT_STOPPED;
    else if (r->holding) hr = AUDCLNT_E_BUFFER_OPERATION_PENDING;
    else { r->fill = 0; r->delivered = 0; r->discontinuity = 0; }
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI ra_SetEventHandle(IAudioClient3 *t, HANDLE event)
{
    recorder_t *r = REC(t, client);
    HRESULT hr = S_OK;
    if (!event) return E_INVALIDARG;
    NEED_INIT(r);
    if (!(r->flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK)) return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    EnterCriticalSection(&r->lock);
    r->app_event = event;
    if (!r->thread) {
        r->thread = CreateThread(0, 0, rec_thread, r, 0, 0);
        if (!r->thread) hr = E_OUTOFMEMORY;
        else SetThreadPriority(r->thread, THREAD_PRIORITY_TIME_CRITICAL);
    }
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI ra_GetService(IAudioClient3 *t, REFIID iid, void **out)
{
    recorder_t *r = REC(t, client);
    if (!out) return E_POINTER;
    *out = 0;
    NEED_INIT(r);
    if (SAME(iid, &IID_IAudioCaptureClient)) *out = &r->capture;
    else if (SAME(iid, &IID_IAudioClock)) *out = &r->clock;
    else return E_NOINTERFACE;
    rec_addref(r);
    return S_OK;
}

static HRESULT WINAPI ra_InitializeSharedAudioStream(IAudioClient3 *t, DWORD flags, UINT32 period, const WAVEFORMATEX *f,
                                                     LPCGUID session)
{
    (void)period;
    return ra_Initialize(t, AUDCLNT_SHAREMODE_SHARED, flags, 0, 0, f, session);
}

static const IAudioClient3Vtbl recorder_vtbl = {
    .QueryInterface = ra_QueryInterface, .AddRef = ra_AddRef, .Release = ra_Release, .Initialize = ra_Initialize,
    .GetBufferSize = ra_GetBufferSize, .GetStreamLatency = ra_GetStreamLatency, .GetCurrentPadding = ra_GetCurrentPadding,
    .IsFormatSupported = ra_IsFormatSupported, .GetMixFormat = ac_GetMixFormat, .GetDevicePeriod = ac_GetDevicePeriod,
    .Start = ra_Start, .Stop = ra_Stop, .Reset = ra_Reset, .SetEventHandle = ra_SetEventHandle, .GetService = ra_GetService,
    .IsOffloadCapable = ac_IsOffloadCapable, .SetClientProperties = ac_SetClientProperties,
    .GetBufferSizeLimits = ac_GetBufferSizeLimits, .GetSharedModeEnginePeriod = ac_GetSharedModeEnginePeriod,
    .GetCurrentSharedModeEnginePeriod = ac_GetCurrentSharedModeEnginePeriod,
    .InitializeSharedAudioStream = ra_InitializeSharedAudioStream };

static HRESULT WINAPI cc_QueryInterface(IAudioCaptureClient *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IAudioCaptureClient)) { *out = t; rec_addref(REC(t, capture)); return S_OK; }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG WINAPI cc_AddRef(IAudioCaptureClient *t) { return rec_addref(REC(t, capture)); }
static ULONG WINAPI cc_Release(IAudioCaptureClient *t) { return rec_release(REC(t, capture)); }

static UINT64 qpc_hns(void)
{
    LARGE_INTEGER n, f;
    QueryPerformanceCounter(&n);
    QueryPerformanceFrequency(&f);
    return (UINT64)(n.QuadPart / f.QuadPart) * 10000000u + (UINT64)(n.QuadPart % f.QuadPart) * 10000000u / (UINT64)f.QuadPart;
}

static HRESULT WINAPI cc_GetBuffer(IAudioCaptureClient *t, BYTE **data, UINT32 *frames, DWORD *flags, UINT64 *devpos, UINT64 *qpc)
{
    recorder_t *r = REC(t, capture);
    HRESULT hr = S_OK;
    if (!data || !frames || !flags) return E_POINTER;
    *data = 0;
    *frames = 0;
    *flags = 0;
    EnterCriticalSection(&r->lock);
    if (r->holding) hr = AUDCLNT_E_OUT_OF_ORDER;
    else if (!rec_packet(r)) hr = AUDCLNT_S_BUFFER_EMPTY;
    else {
        const uint32_t dropped = r->cap ? shza_capture_dropped(r->cap) : r->dropped;
        if (dropped != r->dropped) { r->discontinuity = 1; r->dropped = dropped; }
        r->holding = 1;
        *data = r->packet;
        *frames = r->period;
        *flags = r->discontinuity ? AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY : 0;
        if (devpos) *devpos = r->delivered;
        if (qpc) *qpc = qpc_hns() - PERIOD_HNS;
    }
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI cc_ReleaseBuffer(IAudioCaptureClient *t, UINT32 frames)
{
    recorder_t *r = REC(t, capture);
    HRESULT hr = S_OK;
    EnterCriticalSection(&r->lock);
    if (!r->holding) hr = frames ? AUDCLNT_E_OUT_OF_ORDER : S_OK;
    else if (frames && frames != r->period) hr = AUDCLNT_E_INVALID_SIZE;
    else {
        if (frames) {
            r->delivered += frames;
            r->fill = 0;
            r->discontinuity = 0;
        }
        r->holding = 0;
    }
    LeaveCriticalSection(&r->lock);
    return hr;
}

static HRESULT WINAPI cc_GetNextPacketSize(IAudioCaptureClient *t, UINT32 *out)
{
    recorder_t *r = REC(t, capture);
    if (!out) return E_POINTER;
    EnterCriticalSection(&r->lock);
    *out = rec_packet(r) ? r->period : 0;
    LeaveCriticalSection(&r->lock);
    return S_OK;
}

static const IAudioCaptureClientVtbl capture_vtbl = {
    .QueryInterface = cc_QueryInterface, .AddRef = cc_AddRef, .Release = cc_Release, .GetBuffer = cc_GetBuffer,
    .ReleaseBuffer = cc_ReleaseBuffer, .GetNextPacketSize = cc_GetNextPacketSize };

static HRESULT WINAPI rk_QueryInterface(IAudioClock *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IAudioClock)) { *out = t; rec_addref(REC(t, clock)); return S_OK; }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG WINAPI rk_AddRef(IAudioClock *t) { return rec_addref(REC(t, clock)); }
static ULONG WINAPI rk_Release(IAudioClock *t) { return rec_release(REC(t, clock)); }

static HRESULT WINAPI rk_GetFrequency(IAudioClock *t, UINT64 *out)
{
    if (!out) return E_POINTER;
    *out = REC(t, clock)->rate;
    return S_OK;
}

static HRESULT WINAPI rk_GetPosition(IAudioClock *t, UINT64 *pos, UINT64 *qpc)
{
    recorder_t *r = REC(t, clock);
    if (!pos) return E_POINTER;
    EnterCriticalSection(&r->lock);
    *pos = r->delivered + r->fill + (r->cap ? shza_capture_available(r->cap) : 0);
    LeaveCriticalSection(&r->lock);
    if (qpc) *qpc = qpc_hns();
    return S_OK;
}

static const IAudioClockVtbl recorder_clock_vtbl = {
    .QueryInterface = rk_QueryInterface, .AddRef = rk_AddRef, .Release = rk_Release,
    .GetFrequency = rk_GetFrequency, .GetPosition = rk_GetPosition, .GetCharacteristics = ck_GetCharacteristics };

static HRESULT recorder_create(void **out, REFIID iid)
{
    recorder_t *r = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *r);
    HRESULT hr;
    if (!r) return E_OUTOFMEMORY;
    r->client.lpVtbl = (IAudioClient3Vtbl *)&recorder_vtbl;
    r->capture.lpVtbl = (IAudioCaptureClientVtbl *)&capture_vtbl;
    r->clock.lpVtbl = (IAudioClockVtbl *)&recorder_clock_vtbl;
    r->refs = 1;
    InitializeCriticalSection(&r->lock);
    hr = rec_qi(r, iid, out);
    rec_release(r);
    return hr;
}

/* The capture endpoint's level is the microphone level of the Sound Manager: 1.0 is the recorded signal unchanged. */
static HRESULT mic_get(float *level, BOOL *mute)
{
    uint32_t percent;
    BOOL m, in_use;
    if (!ShzSoundGetMic(&percent, &m, &in_use)) return AUDCLNT_E_DEVICE_INVALIDATED;
    if (level) *level = (float)(percent > 100 ? 100 : percent) / 100.0f;
    if (mute) *mute = m;
    return S_OK;
}

static HRESULT mic_set(const float *level, const BOOL *mute)
{
    uint32_t percent;
    BOOL m, in_use;
    if (!ShzSoundGetMic(&percent, &m, &in_use)) return AUDCLNT_E_DEVICE_INVALIDATED;
    if (level) {
        if (!(*level >= 0 && *level <= 1)) return E_INVALIDARG;
        percent = (uint32_t)(*level * 100.0f + 0.5f);
    }
    if (mute) m = *mute;
    return ShzSoundSetMic(percent, m) ? S_OK : E_ACCESSDENIED;
}

/* ---------------------------------------------------------------- endpoint volume and meter (one object each) */
static HRESULT WINAPI one_qi(void *self, REFIID iid, void **out, const GUID *a, const GUID *b)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, a) || (b && SAME(iid, b))) { *out = self; return S_OK; }
    *out = 0;
    return E_NOINTERFACE;
}

/* static objects: the count only has to be plausible */
static ULONG WINAPI st_addref_any(void *t) { (void)t; return 2; }
static ULONG WINAPI st_release_any(void *t) { (void)t; return 1; }

#define DB_FLOOR (-96.0f)
static float db_of(float s) { return s <= 0.0000159f ? DB_FLOOR : (float)(20.0 * log10(s)); }
static float scalar_of(float db) { return db <= DB_FLOOR ? 0 : db >= 0 ? 1 : (float)pow(10.0, db / 20.0); }

static HRESULT master_get(float *level, BOOL *mute)
{
    uint32_t percent;
    BOOL m;
    if (!ShzSoundGetMaster(&percent, &m)) return AUDCLNT_E_DEVICE_INVALIDATED;
    if (level) *level = (float)percent / 100.0f;
    if (mute) *mute = m;
    return S_OK;
}

static HRESULT master_set(const float *level, const BOOL *mute)
{
    float v;
    BOOL m;
    HRESULT hr = master_get(&v, &m);
    if (FAILED(hr)) return hr;
    if (level) {
        if (!(*level >= 0 && *level <= 1)) return E_INVALIDARG;
        v = *level;
    }
    if (mute) m = *mute;
    return ShzSoundSetMaster((uint32_t)(v * 100.0f + 0.5f), m) ? S_OK : E_ACCESSDENIED;
}

static IAudioEndpointVolume capture_volume;
static HRESULT level_get(const IAudioEndpointVolume *t, float *level, BOOL *mute)
{
    return t == &capture_volume ? mic_get(level, mute) : master_get(level, mute);
}
static HRESULT level_set(const IAudioEndpointVolume *t, const float *level, const BOOL *mute)
{
    return t == &capture_volume ? mic_set(level, mute) : master_set(level, mute);
}

static HRESULT WINAPI ev_QueryInterface(IAudioEndpointVolume *t, REFIID iid, void **out) { return one_qi(t, iid, out, &IID_IAudioEndpointVolume, 0); }
static HRESULT WINAPI ev_Register(IAudioEndpointVolume *t, IAudioEndpointVolumeCallback *cb) { (void)t; return cb ? S_OK : E_POINTER; }
static HRESULT WINAPI ev_Unregister(IAudioEndpointVolume *t, IAudioEndpointVolumeCallback *cb) { (void)t; return cb ? S_OK : E_POINTER; }

static HRESULT WINAPI ev_GetChannelCount(IAudioEndpointVolume *t, UINT *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 2;
    return S_OK;
}

static HRESULT WINAPI ev_SetMasterVolumeLevel(IAudioEndpointVolume *t, float db, LPCGUID ctx)
{
    const float v = scalar_of(db);
    (void)ctx;
    return db >= DB_FLOOR && db <= 0 ? level_set(t, &v, 0) : E_INVALIDARG;
}

static HRESULT WINAPI ev_SetMasterVolumeLevelScalar(IAudioEndpointVolume *t, float v, LPCGUID ctx) { (void)ctx; return level_set(t, &v, 0); }

static HRESULT WINAPI ev_GetMasterVolumeLevel(IAudioEndpointVolume *t, float *out)
{
    float v;
    HRESULT hr;
    if (!out) return E_POINTER;
    if (FAILED(hr = level_get(t, &v, 0))) return hr;
    *out = db_of(v);
    return S_OK;
}

static HRESULT WINAPI ev_GetMasterVolumeLevelScalar(IAudioEndpointVolume *t, float *out) { return out ? level_get(t, out, 0) : E_POINTER; }

/* the device has one level: the channels follow the master */
static HRESULT WINAPI ev_SetChannelVolumeLevel(IAudioEndpointVolume *t, UINT i, float db, LPCGUID ctx)
{
    return i < 2 ? ev_SetMasterVolumeLevel(t, db, ctx) : E_INVALIDARG;
}
static HRESULT WINAPI ev_SetChannelVolumeLevelScalar(IAudioEndpointVolume *t, UINT i, float v, LPCGUID ctx)
{
    return i < 2 ? ev_SetMasterVolumeLevelScalar(t, v, ctx) : E_INVALIDARG;
}
static HRESULT WINAPI ev_GetChannelVolumeLevel(IAudioEndpointVolume *t, UINT i, float *out)
{
    return i < 2 ? ev_GetMasterVolumeLevel(t, out) : E_INVALIDARG;
}
static HRESULT WINAPI ev_GetChannelVolumeLevelScalar(IAudioEndpointVolume *t, UINT i, float *out)
{
    return i < 2 ? ev_GetMasterVolumeLevelScalar(t, out) : E_INVALIDARG;
}

static HRESULT WINAPI ev_SetMute(IAudioEndpointVolume *t, BOOL m, LPCGUID ctx) { (void)ctx; return level_set(t, 0, &m); }
static HRESULT WINAPI ev_GetMute(IAudioEndpointVolume *t, BOOL *out) { return out ? level_get(t, 0, out) : E_POINTER; }

static HRESULT WINAPI ev_GetVolumeStepInfo(IAudioEndpointVolume *t, UINT *step, UINT *count)
{
    float v;
    HRESULT hr;
    if (!step && !count) return E_POINTER;
    if (FAILED(hr = level_get(t, &v, 0))) return hr;
    if (step) *step = (UINT)(v * 50.0f + 0.5f);
    if (count) *count = 51;
    return S_OK;
}

static HRESULT step_by(const IAudioEndpointVolume *t, int d)
{
    float v;
    HRESULT hr = level_get(t, &v, 0);
    if (FAILED(hr)) return hr;
    v += (float)d * 0.02f;
    v = v < 0 ? 0 : v > 1 ? 1 : v;
    return level_set(t, &v, 0);
}

static HRESULT WINAPI ev_VolumeStepUp(IAudioEndpointVolume *t, LPCGUID ctx) { (void)ctx; return step_by(t, 1); }
static HRESULT WINAPI ev_VolumeStepDown(IAudioEndpointVolume *t, LPCGUID ctx) { (void)ctx; return step_by(t, -1); }

static HRESULT WINAPI ev_QueryHardwareSupport(IAudioEndpointVolume *t, DWORD *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = ENDPOINT_HARDWARE_SUPPORT_VOLUME | ENDPOINT_HARDWARE_SUPPORT_MUTE;
    return S_OK;
}

static HRESULT WINAPI ev_GetVolumeRange(IAudioEndpointVolume *t, float *min, float *max, float *inc)
{
    (void)t;
    if (!min || !max || !inc) return E_POINTER;
    *min = DB_FLOOR;
    *max = 0;
    *inc = 0.5f;
    return S_OK;
}

static const IAudioEndpointVolumeVtbl endpoint_volume_vtbl = {
    .QueryInterface = ev_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .RegisterControlChangeNotify = ev_Register, .UnregisterControlChangeNotify = ev_Unregister,
    .GetChannelCount = ev_GetChannelCount, .SetMasterVolumeLevel = ev_SetMasterVolumeLevel,
    .SetMasterVolumeLevelScalar = ev_SetMasterVolumeLevelScalar, .GetMasterVolumeLevel = ev_GetMasterVolumeLevel,
    .GetMasterVolumeLevelScalar = ev_GetMasterVolumeLevelScalar, .SetChannelVolumeLevel = ev_SetChannelVolumeLevel,
    .SetChannelVolumeLevelScalar = ev_SetChannelVolumeLevelScalar, .GetChannelVolumeLevel = ev_GetChannelVolumeLevel,
    .GetChannelVolumeLevelScalar = ev_GetChannelVolumeLevelScalar, .SetMute = ev_SetMute, .GetMute = ev_GetMute,
    .GetVolumeStepInfo = ev_GetVolumeStepInfo, .VolumeStepUp = ev_VolumeStepUp, .VolumeStepDown = ev_VolumeStepDown,
    .QueryHardwareSupport = ev_QueryHardwareSupport, .GetVolumeRange = ev_GetVolumeRange };
static IAudioEndpointVolume endpoint_volume = { (IAudioEndpointVolumeVtbl *)&endpoint_volume_vtbl };
static IAudioEndpointVolume capture_volume = { (IAudioEndpointVolumeVtbl *)&endpoint_volume_vtbl };

static void peaks(float *l, float *r)
{
    uint32_t a = 0, b = 0;
    shza_meter(&a, &b);
    *l = volume_of(a > SHZA_UNITY ? SHZA_UNITY : a);
    *r = volume_of(b > SHZA_UNITY ? SHZA_UNITY : b);
}

static HRESULT WINAPI mt_QueryInterface(IAudioMeterInformation *t, REFIID iid, void **out) { return one_qi(t, iid, out, &IID_IAudioMeterInformation, 0); }

static HRESULT WINAPI mt_GetPeakValue(IAudioMeterInformation *t, float *out)
{
    float l, r;
    (void)t;
    if (!out) return E_POINTER;
    peaks(&l, &r);
    *out = l > r ? l : r;
    return S_OK;
}

static HRESULT WINAPI mt_GetMeteringChannelCount(IAudioMeterInformation *t, UINT *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 2;
    return S_OK;
}

static HRESULT WINAPI mt_GetChannelsPeakValues(IAudioMeterInformation *t, UINT32 count, float *v)
{
    (void)t;
    if (!v) return E_POINTER;
    if (count != 2) return E_INVALIDARG;
    peaks(&v[0], &v[1]);
    return S_OK;
}

static HRESULT WINAPI mt_QueryHardwareSupport(IAudioMeterInformation *t, DWORD *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 0;
    return S_OK;
}

static const IAudioMeterInformationVtbl meter_vtbl = {
    .QueryInterface = mt_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .GetPeakValue = mt_GetPeakValue, .GetMeteringChannelCount = mt_GetMeteringChannelCount,
    .GetChannelsPeakValues = mt_GetChannelsPeakValues, .QueryHardwareSupport = mt_QueryHardwareSupport };
static IAudioMeterInformation meter = { &meter_vtbl };

/* ---------------------------------------------------------------- properties of the endpoint */
static HRESULT WINAPI ps_QueryInterface(IPropertyStore *t, REFIID iid, void **out) { return one_qi(t, iid, out, &IID_IPropertyStore, 0); }

static const PROPERTYKEY *const keys[3] = { &PKEY_Device_FriendlyName, &PKEY_Device_DeviceDesc, &PKEY_DeviceInterface_FriendlyName };

static HRESULT WINAPI ps_GetCount(IPropertyStore *t, DWORD *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 3;
    return S_OK;
}

static HRESULT WINAPI ps_GetAt(IPropertyStore *t, DWORD i, PROPERTYKEY *out)
{
    (void)t;
    if (!out) return E_POINTER;
    if (i >= 3) return E_INVALIDARG;
    *out = *keys[i];
    return S_OK;
}

static IPropertyStore capture_properties;

static HRESULT WINAPI ps_GetValue(IPropertyStore *t, REFPROPERTYKEY key, PROPVARIANT *out)
{
    int i;
    if (!key || !out) return E_POINTER;
    memset(out, 0, sizeof *out);                                    /* VT_EMPTY for what is not kept */
    for (i = 0; i < 3; ++i)
        if (key->pid == keys[i]->pid && SAME(&key->fmtid, &keys[i]->fmtid)) {
            out->pwszVal = task_string(i == 2 ? L"ShizukuOS 오디오" : t == &capture_properties ? L"마이크" : L"스피커");
            if (!out->pwszVal) return E_OUTOFMEMORY;
            out->vt = VT_LPWSTR;
            break;
        }
    return S_OK;
}

static HRESULT WINAPI ps_SetValue(IPropertyStore *t, REFPROPERTYKEY key, REFPROPVARIANT v) { (void)t; (void)key; (void)v; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI ps_Commit(IPropertyStore *t) { (void)t; return S_OK; }

static const IPropertyStoreVtbl properties_vtbl = {
    .QueryInterface = ps_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .GetCount = ps_GetCount, .GetAt = ps_GetAt, .GetValue = ps_GetValue, .SetValue = ps_SetValue, .Commit = ps_Commit };
static IPropertyStore properties = { (IPropertyStoreVtbl *)&properties_vtbl };
static IPropertyStore capture_properties = { (IPropertyStoreVtbl *)&properties_vtbl };

/* ---------------------------------------------------------------- session manager: every program that plays */
typedef struct {
    IAudioSessionControl2 control;
    ISimpleAudioVolume volume;
    LONG refs;
    uint32_t pid;
    WCHAR name[SHZA_NAME_CHARS];
} other_t;

#define OTHER(p, field) ((other_t *)((char *)(p) - offsetof(other_t, field)))

static HRESULT other_qi(other_t *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IAudioSessionControl) || SAME(iid, &IID_IAudioSessionControl2)) *out = &o->control;
    else if (SAME(iid, &IID_ISimpleAudioVolume)) *out = &o->volume;
    else { *out = 0; return E_NOINTERFACE; }
    InterlockedIncrement(&o->refs);
    return S_OK;
}

static ULONG other_release(other_t *o)
{
    const ULONG left = (ULONG)InterlockedDecrement(&o->refs);
    if (!left) HeapFree(GetProcessHeap(), 0, o);
    return left;
}

static HRESULT WINAPI oc_QueryInterface(IAudioSessionControl2 *t, REFIID iid, void **out) { return other_qi(OTHER(t, control), iid, out); }
static ULONG WINAPI oc_AddRef(IAudioSessionControl2 *t) { return (ULONG)InterlockedIncrement(&OTHER(t, control)->refs); }
static ULONG WINAPI oc_Release(IAudioSessionControl2 *t) { return other_release(OTHER(t, control)); }

static HRESULT WINAPI oc_GetState(IAudioSessionControl2 *t, AudioSessionState *out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = AudioSessionStateActive;
    return S_OK;
}

static HRESULT WINAPI oc_GetDisplayName(IAudioSessionControl2 *t, LPWSTR *out)
{
    if (!out) return E_POINTER;
    *out = task_string(OTHER(t, control)->name);
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI oc_GetProcessId(IAudioSessionControl2 *t, DWORD *out)
{
    if (!out) return E_POINTER;
    *out = OTHER(t, control)->pid;
    return S_OK;
}

static const IAudioSessionControl2Vtbl other_control_vtbl = {
    .QueryInterface = oc_QueryInterface, .AddRef = oc_AddRef, .Release = oc_Release, .GetState = oc_GetState,
    .GetDisplayName = oc_GetDisplayName, .SetDisplayName = sc_SetDisplayName, .GetIconPath = sc_GetIconPath,
    .SetIconPath = sc_SetIconPath, .GetGroupingParam = sc_GetGroupingParam, .SetGroupingParam = sc_SetGroupingParam,
    .RegisterAudioSessionNotification = sc_Register, .UnregisterAudioSessionNotification = sc_Unregister,
    .GetSessionIdentifier = sc_GetSessionIdentifier, .GetSessionInstanceIdentifier = sc_GetSessionInstanceIdentifier,
    .GetProcessId = oc_GetProcessId, .IsSystemSoundsSession = sc_IsSystemSoundsSession,
    .SetDuckingPreference = sc_SetDuckingPreference };

static HRESULT WINAPI ov_QueryInterface(ISimpleAudioVolume *t, REFIID iid, void **out) { return other_qi(OTHER(t, volume), iid, out); }
static ULONG WINAPI ov_AddRef(ISimpleAudioVolume *t) { return (ULONG)InterlockedIncrement(&OTHER(t, volume)->refs); }
static ULONG WINAPI ov_Release(ISimpleAudioVolume *t) { return other_release(OTHER(t, volume)); }
static HRESULT WINAPI ov_SetMasterVolume(ISimpleAudioVolume *t, float v, LPCGUID ctx) { (void)ctx; return session_set(OTHER(t, volume)->pid, &v, 0); }

static HRESULT WINAPI ov_GetMasterVolume(ISimpleAudioVolume *t, float *out)
{
    uint32_t v;
    if (!out) return E_POINTER;
    shza_session_get(OTHER(t, volume)->pid, &v, 0, 0);
    *out = volume_of(v);
    return S_OK;
}

static HRESULT WINAPI ov_SetMute(ISimpleAudioVolume *t, const BOOL m, LPCGUID ctx) { (void)ctx; return session_set(OTHER(t, volume)->pid, 0, &m); }

static HRESULT WINAPI ov_GetMute(ISimpleAudioVolume *t, BOOL *out)
{
    uint32_t m;
    if (!out) return E_POINTER;
    shza_session_get(OTHER(t, volume)->pid, 0, &m, 0);
    *out = m != 0;
    return S_OK;
}

static const ISimpleAudioVolumeVtbl other_volume_vtbl = {
    .QueryInterface = ov_QueryInterface, .AddRef = ov_AddRef, .Release = ov_Release, .SetMasterVolume = ov_SetMasterVolume,
    .GetMasterVolume = ov_GetMasterVolume, .SetMute = ov_SetMute, .GetMute = ov_GetMute };

typedef struct {
    IAudioSessionEnumerator iface;
    LONG refs;
    int count;
    shza_session sessions[SHZA_MAX_SESSIONS];
} sessions_t;

static HRESULT WINAPI se_QueryInterface(IAudioSessionEnumerator *t, REFIID iid, void **out)
{
    const HRESULT hr = one_qi(t, iid, out, &IID_IAudioSessionEnumerator, 0);
    if (SUCCEEDED(hr)) InterlockedIncrement(&((sessions_t *)t)->refs);
    return hr;
}

static ULONG WINAPI se_AddRef(IAudioSessionEnumerator *t) { return (ULONG)InterlockedIncrement(&((sessions_t *)t)->refs); }

static ULONG WINAPI se_Release(IAudioSessionEnumerator *t)
{
    const ULONG left = (ULONG)InterlockedDecrement(&((sessions_t *)t)->refs);
    if (!left) HeapFree(GetProcessHeap(), 0, t);
    return left;
}

static HRESULT WINAPI se_GetCount(IAudioSessionEnumerator *t, int *out)
{
    if (!out) return E_POINTER;
    *out = ((sessions_t *)t)->count;
    return S_OK;
}

static HRESULT WINAPI se_GetSession(IAudioSessionEnumerator *t, int i, IAudioSessionControl **out)
{
    sessions_t *s = (sessions_t *)t;
    other_t *o;
    int k;
    if (!out) return E_POINTER;
    *out = 0;
    if (i < 0 || i >= s->count) return E_INVALIDARG;
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (!o) return E_OUTOFMEMORY;
    o->control.lpVtbl = (IAudioSessionControl2Vtbl *)&other_control_vtbl;
    o->volume.lpVtbl = (ISimpleAudioVolumeVtbl *)&other_volume_vtbl;
    o->refs = 1;
    o->pid = s->sessions[i].pid;
    for (k = 0; k + 1 < (int)SHZA_NAME_CHARS && s->sessions[i].name[k]; ++k) o->name[k] = (WCHAR)s->sessions[i].name[k];
    *out = (IAudioSessionControl *)&o->control;
    return S_OK;
}

static const IAudioSessionEnumeratorVtbl sessions_vtbl = {
    .QueryInterface = se_QueryInterface, .AddRef = se_AddRef, .Release = se_Release,
    .GetCount = se_GetCount, .GetSession = se_GetSession };

static HRESULT WINAPI sm_QueryInterface(IAudioSessionManager2 *t, REFIID iid, void **out)
{
    return one_qi(t, iid, out, &IID_IAudioSessionManager, &IID_IAudioSessionManager2);
}

/* the control and volume of this program's session, without a stream */
static other_t *own_session(void)
{
    other_t *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (!o) return 0;
    o->control.lpVtbl = (IAudioSessionControl2Vtbl *)&other_control_vtbl;
    o->volume.lpVtbl = (ISimpleAudioVolumeVtbl *)&other_volume_vtbl;
    o->refs = 1;
    o->pid = GetCurrentProcessId();
    return o;
}

static HRESULT WINAPI sm_GetAudioSessionControl(IAudioSessionManager2 *t, LPCGUID id, DWORD flags, IAudioSessionControl **out)
{
    other_t *o;
    (void)t; (void)id; (void)flags;
    if (!out) return E_POINTER;
    o = own_session();
    *out = o ? (IAudioSessionControl *)&o->control : 0;
    return o ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI sm_GetSimpleAudioVolume(IAudioSessionManager2 *t, LPCGUID id, DWORD flags, ISimpleAudioVolume **out)
{
    other_t *o;
    (void)t; (void)id; (void)flags;
    if (!out) return E_POINTER;
    o = own_session();
    *out = o ? &o->volume : 0;
    return o ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI sm_GetSessionEnumerator(IAudioSessionManager2 *t, IAudioSessionEnumerator **out)
{
    sessions_t *s;
    (void)t;
    if (!out) return E_POINTER;
    s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    *out = 0;
    if (!s) return E_OUTOFMEMORY;
    s->iface.lpVtbl = (IAudioSessionEnumeratorVtbl *)&sessions_vtbl;
    s->refs = 1;
    s->count = (int)shza_sessions(s->sessions, SHZA_MAX_SESSIONS);
    *out = &s->iface;
    return S_OK;
}

static HRESULT WINAPI sm_Register(IAudioSessionManager2 *t, IAudioSessionNotification *n) { (void)t; return n ? S_OK : E_POINTER; }
static HRESULT WINAPI sm_RegisterDuck(IAudioSessionManager2 *t, LPCWSTR id, IAudioVolumeDuckNotification *n) { (void)t; (void)id; return n ? S_OK : E_POINTER; }
static HRESULT WINAPI sm_UnregisterDuck(IAudioSessionManager2 *t, IAudioVolumeDuckNotification *n) { (void)t; return n ? S_OK : E_POINTER; }

static const IAudioSessionManager2Vtbl manager_vtbl = {
    .QueryInterface = sm_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .GetAudioSessionControl = sm_GetAudioSessionControl, .GetSimpleAudioVolume = sm_GetSimpleAudioVolume,
    .GetSessionEnumerator = sm_GetSessionEnumerator, .RegisterSessionNotification = sm_Register,
    .UnregisterSessionNotification = sm_Register, .RegisterDuckNotification = sm_RegisterDuck,
    .UnregisterDuckNotification = sm_UnregisterDuck };
static IAudioSessionManager2 manager = { (IAudioSessionManager2Vtbl *)&manager_vtbl };

/* ---------------------------------------------------------------- the endpoint, the collection, the enumerator */
static IMMDevice device, capture_device;
static IMMEndpoint endpoint, capture_endpoint;

static HRESULT WINAPI dv_QueryInterface(IMMDevice *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (SAME(iid, &IID_IMMEndpoint)) { *out = t == &capture_device ? &capture_endpoint : &endpoint; return S_OK; }
    return one_qi(t, iid, out, &IID_IMMDevice, 0);
}

static HRESULT WINAPI dv_Activate(IMMDevice *t, REFIID iid, DWORD ctx, PROPVARIANT *params, void **out)
{
    (void)ctx; (void)params;
    if (!out || !iid) return E_POINTER;
    *out = 0;
    if (t == &capture_device) {
        if (!shza_capture_present()) return AUDCLNT_E_DEVICE_INVALIDATED;
        if (SAME(iid, &IID_IAudioClient) || SAME(iid, &IID_IAudioClient2) || SAME(iid, &IID_IAudioClient3))
            return recorder_create(out, iid);
        if (SAME(iid, &IID_IAudioEndpointVolume)) { *out = &capture_volume; return S_OK; }
        return E_NOINTERFACE;
    }
    if (!shza_present()) return AUDCLNT_E_DEVICE_INVALIDATED;
    if (SAME(iid, &IID_IAudioClient) || SAME(iid, &IID_IAudioClient2) || SAME(iid, &IID_IAudioClient3)) return client_create(out, iid);
    if (SAME(iid, &IID_IAudioEndpointVolume)) { *out = &endpoint_volume; return S_OK; }
    if (SAME(iid, &IID_IAudioMeterInformation)) { *out = &meter; return S_OK; }
    if (SAME(iid, &IID_IAudioSessionManager) || SAME(iid, &IID_IAudioSessionManager2)) { *out = &manager; return S_OK; }
    return E_NOINTERFACE;
}

static HRESULT WINAPI dv_OpenPropertyStore(IMMDevice *t, DWORD access, IPropertyStore **out)
{
    (void)access;
    if (!out) return E_POINTER;
    *out = t == &capture_device ? &capture_properties : &properties;
    return S_OK;
}

static HRESULT WINAPI dv_GetId(IMMDevice *t, LPWSTR *out)
{
    if (!out) return E_POINTER;
    *out = task_string(t == &capture_device ? CAPTURE_ID : DEVICE_ID);
    return *out ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI dv_GetState(IMMDevice *t, DWORD *out)
{
    if (!out) return E_POINTER;
    *out = (t == &capture_device ? shza_capture_present() : shza_present()) ? DEVICE_STATE_ACTIVE : DEVICE_STATE_NOTPRESENT;
    return S_OK;
}

static const IMMDeviceVtbl device_vtbl = {
    .QueryInterface = dv_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .Activate = dv_Activate, .OpenPropertyStore = dv_OpenPropertyStore, .GetId = dv_GetId, .GetState = dv_GetState };
static IMMDevice device = { (IMMDeviceVtbl *)&device_vtbl };
static IMMDevice capture_device = { (IMMDeviceVtbl *)&device_vtbl };

static HRESULT WINAPI ep_QueryInterface(IMMEndpoint *t, REFIID iid, void **out)
{
    return dv_QueryInterface(t == &capture_endpoint ? &capture_device : &device, iid, out);
}

static HRESULT WINAPI ep_GetDataFlow(IMMEndpoint *t, EDataFlow *out)
{
    if (!out) return E_POINTER;
    *out = t == &capture_endpoint ? eCapture : eRender;
    return S_OK;
}

static const IMMEndpointVtbl endpoint_vtbl = {
    .QueryInterface = ep_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .GetDataFlow = ep_GetDataFlow };
static IMMEndpoint endpoint = { (IMMEndpointVtbl *)&endpoint_vtbl };
static IMMEndpoint capture_endpoint = { (IMMEndpointVtbl *)&endpoint_vtbl };

typedef struct {
    IMMDeviceCollection iface;
    LONG refs;
    UINT count;
    IMMDevice *items[2];
} collection_t;

static HRESULT WINAPI co_QueryInterface(IMMDeviceCollection *t, REFIID iid, void **out)
{
    const HRESULT hr = one_qi(t, iid, out, &IID_IMMDeviceCollection, 0);
    if (SUCCEEDED(hr)) InterlockedIncrement(&((collection_t *)t)->refs);
    return hr;
}

static ULONG WINAPI co_AddRef(IMMDeviceCollection *t) { return (ULONG)InterlockedIncrement(&((collection_t *)t)->refs); }

static ULONG WINAPI co_Release(IMMDeviceCollection *t)
{
    const ULONG left = (ULONG)InterlockedDecrement(&((collection_t *)t)->refs);
    if (!left) HeapFree(GetProcessHeap(), 0, t);
    return left;
}

static HRESULT WINAPI co_GetCount(IMMDeviceCollection *t, UINT *out)
{
    if (!out) return E_POINTER;
    *out = ((collection_t *)t)->count;
    return S_OK;
}

static HRESULT WINAPI co_Item(IMMDeviceCollection *t, UINT i, IMMDevice **out)
{
    if (!out) return E_POINTER;
    *out = i < ((collection_t *)t)->count ? ((collection_t *)t)->items[i] : 0;
    return *out ? S_OK : E_INVALIDARG;
}

static const IMMDeviceCollectionVtbl collection_vtbl = {
    .QueryInterface = co_QueryInterface, .AddRef = co_AddRef, .Release = co_Release, .GetCount = co_GetCount, .Item = co_Item };

static HRESULT WINAPI en_QueryInterface(IMMDeviceEnumerator *t, REFIID iid, void **out) { return one_qi(t, iid, out, &IID_IMMDeviceEnumerator, 0); }

static HRESULT WINAPI en_EnumAudioEndpoints(IMMDeviceEnumerator *t, EDataFlow flow, DWORD mask, IMMDeviceCollection **out)
{
    collection_t *c;
    (void)t;
    if (!out) return E_POINTER;
    *out = 0;
    if ((unsigned)flow > eAll || (mask & ~DEVICE_STATEMASK_ALL)) return E_INVALIDARG;
    c = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *c);
    if (!c) return E_OUTOFMEMORY;
    c->iface.lpVtbl = (IMMDeviceCollectionVtbl *)&collection_vtbl;
    c->refs = 1;
    if (mask & DEVICE_STATE_ACTIVE) {
        if ((flow == eRender || flow == eAll) && shza_present()) c->items[c->count++] = &device;
        if ((flow == eCapture || flow == eAll) && shza_capture_present()) c->items[c->count++] = &capture_device;
    }
    *out = &c->iface;
    return S_OK;
}

static HRESULT WINAPI en_GetDefaultAudioEndpoint(IMMDeviceEnumerator *t, EDataFlow flow, ERole role, IMMDevice **out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 0;
    if ((flow != eRender && flow != eCapture) || (unsigned)role > eCommunications) return E_INVALIDARG;
    if (flow == eRender ? !shza_present() : !shza_capture_present()) return E_NOTFOUND_;
    *out = flow == eRender ? &device : &capture_device;
    return S_OK;
}

static HRESULT WINAPI en_GetDevice(IMMDeviceEnumerator *t, LPCWSTR id, IMMDevice **out)
{
    (void)t;
    if (!id || !out) return E_POINTER;
    *out = 0;
    if (!lstrcmpiW(id, DEVICE_ID)) *out = &device;
    else if (!lstrcmpiW(id, CAPTURE_ID)) *out = &capture_device;
    else return E_NOTFOUND_;
    return S_OK;
}

static HRESULT WINAPI en_Register(IMMDeviceEnumerator *t, IMMNotificationClient *n) { (void)t; return n ? S_OK : E_POINTER; }
static HRESULT WINAPI en_Unregister(IMMDeviceEnumerator *t, IMMNotificationClient *n) { (void)t; return n ? S_OK : E_POINTER; }

static const IMMDeviceEnumeratorVtbl enumerator_vtbl = {
    .QueryInterface = en_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .EnumAudioEndpoints = en_EnumAudioEndpoints, .GetDefaultAudioEndpoint = en_GetDefaultAudioEndpoint,
    .GetDevice = en_GetDevice, .RegisterEndpointNotificationCallback = en_Register,
    .UnregisterEndpointNotificationCallback = en_Unregister };
static IMMDeviceEnumerator enumerator = { (IMMDeviceEnumeratorVtbl *)&enumerator_vtbl };

/* ---------------------------------------------------------------- the class factory ole32 asks for */
static HRESULT WINAPI cf_QueryInterface(IClassFactory *t, REFIID iid, void **out) { return one_qi(t, iid, out, &iid_classfactory, 0); }

static HRESULT WINAPI cf_CreateInstance(IClassFactory *t, IUnknown *outer, REFIID iid, void **out)
{
    (void)t;
    if (!out) return E_POINTER;
    *out = 0;
    if (outer) return CLASS_E_NOAGGREGATION;
    return en_QueryInterface(&enumerator, iid, out);
}

static HRESULT WINAPI cf_LockServer(IClassFactory *t, BOOL lock) { (void)t; (void)lock; return S_OK; }

static const IClassFactoryVtbl factory_vtbl = {
    .QueryInterface = cf_QueryInterface, .AddRef = (void *)st_addref_any, .Release = (void *)st_release_any,
    .CreateInstance = cf_CreateInstance, .LockServer = cf_LockServer };
static IClassFactory factory = { (IClassFactoryVtbl *)&factory_vtbl };

DLLAPI HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!clsid || !iid || !out) return E_POINTER;
    *out = 0;
    if (!SAME(clsid, &CLSID_MMDeviceEnumerator)) return CLASS_E_CLASSNOTAVAILABLE;
    return cf_QueryInterface(&factory, iid, out);
}

DLLAPI HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)reason; (void)res;
    return TRUE;
}
