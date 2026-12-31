/* SPDX-License-Identifier: GPL-2.0-only
 * dsound.dll: DirectSound over the ShizukuOS audio service. Each playing secondary buffer is one stream of the mixer,
 * fed about 40 ms ahead by one thread of the program. The play cursor follows what the device has played and the write
 * cursor is the first byte not yet handed to the mixer. 3D buffers get distance attenuation and left/right placement.
 * Not here: effects (SetFX), capture, hardware voice management. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <initguid.h>
#include <dsound.h>
#include <stdint.h>
#include <string.h>
#include "../../audio/shza_client.h"

#define DLLAPI __declspec(dllexport)

__declspec(dllimport) double __cdecl pow(double, double);
__declspec(dllimport) float __cdecl sqrtf(float);

static const GUID no_guid;
DEFINE_GUID(iid_unknown, 0x00000000, 0x0000, 0x0000, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
DEFINE_GUID(iid_classfactory, 0x00000001, 0x0000, 0x0000, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
DEFINE_GUID(subtype_pcm, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(subtype_float, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(device_guid, 0x5a0e7c52, 0x8d33, 0x4c55, 0x9e, 0x20, 0x53, 0x48, 0x5a, 0x41, 0x55, 0x44);

#define SAME(a, b) (!memcmp((a), (b), sizeof(GUID)))
#define LEAD_MS 40u
#define MAX_NOTIFY 64u

static CRITICAL_SECTION g_lock;                 /* all objects and their streams */

/* ---------------------------------------------------------------- objects */
typedef struct {
    LONG refs;
    DWORD bytes;
    BYTE data[];
} block_t;

typedef struct device_t device_t;

typedef struct buffer_t {
    IDirectSoundBuffer8 iface;
    IDirectSoundNotify notify;
    IDirectSound3DBuffer three_d;
    IDirectSound3DListener listener;
    LONG refs;
    struct buffer_t *next;
    device_t *dev;
    int primary;
    DWORD caps;
    block_t *mem;                               /* shared by duplicates */
    DWORD block, rate, channels;
    uint32_t fmt;
    LONG volume, pan;
    DWORD frequency;                            /* 0: the format's rate */
    /* playback */
    shza_stream *stream;
    int playing, looping;
    DWORD start;                                /* buffer offset the stream began at */
    DWORD feed;                                 /* next byte to hand to the mixer */
    uint64_t fed;                               /* bytes handed over since the stream began */
    int ended;                                  /* one-shot: everything has been handed over */
    DWORD last_play;                            /* for notifications */
    DSBPOSITIONNOTIFY marks[MAX_NOTIFY];
    DWORD mark_count;
    /* 3D */
    DS3DBUFFER p3;
} buffer_t;

struct device_t {
    IDirectSound8 iface;
    LONG refs, buffers;
    int initialised;
    DWORD level;
    buffer_t *primary;
    DS3DLISTENER l3;
};

static buffer_t *g_buffers;
static HANDLE g_thread, g_wake;

#define BUF(p, field) ((buffer_t *)((char *)(p) - offsetof(buffer_t, field)))

/* ---------------------------------------------------------------- formats and gains */
static uint32_t format_of(const WAVEFORMATEX *f)
{
    uint32_t tag, fmt = 0;
    if (!f) return 0;
    tag = f->wFormatTag;
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        const WAVEFORMATEXTENSIBLE *x = (const WAVEFORMATEXTENSIBLE *)f;
        if (f->cbSize < 22) return 0;
        tag = SAME(&x->SubFormat, &subtype_pcm) ? WAVE_FORMAT_PCM : SAME(&x->SubFormat, &subtype_float) ? WAVE_FORMAT_IEEE_FLOAT : 0;
    }
    if (tag == WAVE_FORMAT_IEEE_FLOAT && f->wBitsPerSample == 32) fmt = SHZA_FMT_F32;
    else if (tag == WAVE_FORMAT_PCM) fmt = f->wBitsPerSample == 8 ? SHZA_FMT_U8 : f->wBitsPerSample == 16 ? SHZA_FMT_S16
                                         : f->wBitsPerSample == 24 ? SHZA_FMT_S24 : f->wBitsPerSample == 32 ? SHZA_FMT_S32 : 0;
    if (!fmt || !shza_format_ok(fmt, f->nChannels, f->nSamplesPerSec) || f->nBlockAlign != f->nChannels * (f->wBitsPerSample / 8)) return 0;
    return fmt;
}

static float from_hundredths(LONG db) { return db <= DSBVOLUME_MIN ? 0.0f : (float)pow(10.0, db / 2000.0); }

static float dot(const D3DVECTOR *a, const D3DVECTOR *b) { return a->x * b->x + a->y * b->y + a->z * b->z; }

/* What the listener hears of a 3D buffer: a gain for each side. */
static void spatial_gains(const buffer_t *b, float *left, float *right)
{
    const DS3DLISTENER *l = &b->dev->l3;
    D3DVECTOR d, side;
    float dist, min = b->p3.flMinDistance, max = b->p3.flMaxDistance, attenuation, x, len;
    if (b->p3.dwMode == DS3DMODE_DISABLE) return;
    d = b->p3.vPosition;
    if (b->p3.dwMode != DS3DMODE_HEADRELATIVE) { d.x -= l->vPosition.x; d.y -= l->vPosition.y; d.z -= l->vPosition.z; }
    dist = sqrtf(dot(&d, &d));
    if (min < 0.000001f) min = 0.000001f;
    attenuation = dist > max ? max : dist < min ? min : dist;
    attenuation = min / (min + l->flRolloffFactor * (attenuation - min));
    side.x = l->vOrientTop.y * l->vOrientFront.z - l->vOrientTop.z * l->vOrientFront.y;     /* left-handed: up x front */
    side.y = l->vOrientTop.z * l->vOrientFront.x - l->vOrientTop.x * l->vOrientFront.z;
    side.z = l->vOrientTop.x * l->vOrientFront.y - l->vOrientTop.y * l->vOrientFront.x;
    len = sqrtf(dot(&side, &side));
    x = b->p3.dwMode == DS3DMODE_HEADRELATIVE ? d.x : len > 0 ? dot(&d, &side) / len : d.x;
    x = dist > 0.000001f ? x / dist : 0;                     /* -1 left .. 1 right */
    x = x < -1 ? -1 : x > 1 ? 1 : x;
    *left *= attenuation * (x > 0 ? 1.0f - 0.85f * x : 1.0f);
    *right *= attenuation * (x < 0 ? 1.0f + 0.85f * x : 1.0f);
}

/* lock held */
static void apply_gains(buffer_t *b)
{
    float l, r;
    if (!b->stream) return;
    l = r = from_hundredths(b->volume);
    if (b->pan > 0) l *= from_hundredths(-b->pan);
    if (b->pan < 0) r *= from_hundredths(b->pan);
    if (b->caps & DSBCAPS_CTRL3D) spatial_gains(b, &l, &r);
    shza_set_volume(b->stream, (uint32_t)((l > 1 ? 1 : l) * (float)SHZA_UNITY), (uint32_t)((r > 1 ? 1 : r) * (float)SHZA_UNITY));
    shza_set_rate_scale(b->stream, b->frequency ? (uint32_t)(((uint64_t)b->frequency << 16) / b->rate) : SHZA_UNITY);
}

/* ---------------------------------------------------------------- playback (all with the lock held) */
static DWORD play_cursor(buffer_t *b)
{
    uint64_t done;
    if (!b->playing || !b->stream) return b->start;
    done = shza_played(b->stream) * b->block;
    if (done > b->fed) done = b->fed;
    return (DWORD)((b->start + done) % b->mem->bytes);
}

static void signal_marks(buffer_t *b, DWORD from, DWORD to)
{
    DWORD i;
    for (i = 0; i < b->mark_count; ++i) {
        const DWORD at = b->marks[i].dwOffset;
        if (at == (DWORD)DSBPN_OFFSETSTOP) continue;
        if (from <= to ? at >= from && at < to : at >= from || at < to) SetEvent(b->marks[i].hEventNotify);
    }
}

static void signal_stop(buffer_t *b)
{
    DWORD i;
    for (i = 0; i < b->mark_count; ++i)
        if (b->marks[i].dwOffset == (DWORD)DSBPN_OFFSETSTOP) SetEvent(b->marks[i].hEventNotify);
}

static void feed(buffer_t *b)
{
    const DWORD size = b->mem->bytes;
    uint32_t room;
    uint64_t queued, limit;
    if (!b->playing || b->ended) return;
    room = shza_writable(b->stream);
    queued = shza_played(b->stream) * b->block;
    queued = b->fed > queued ? b->fed - queued : 0;
    limit = (uint64_t)b->rate * LEAD_MS / 1000u * b->block;
    if (b->frequency) limit = limit * b->frequency / b->rate;
    if (limit > size / 2) limit = size / 2;          /* never read further ahead than half a small ring */
    if (queued >= limit) return;
    if (room > limit - queued) room = (uint32_t)(limit - queued);
    while (room >= b->block) {
        uint32_t n = size - b->feed, took;
        if (n > room) n = room;
        n -= n % b->block;
        if (!n) break;
        took = shza_write(b->stream, b->mem->data + b->feed, n);
        if (!took) break;
        room -= took;
        b->fed += took;
        b->feed += took;
        if (b->feed >= size) {
            b->feed = 0;
            if (!b->looping) { b->ended = 1; break; }
        }
    }
}

static void stop_locked(buffer_t *b, DWORD position)
{
    if (b->playing) signal_stop(b);
    b->playing = b->looping = b->ended = 0;
    if (b->stream) {
        shza_pause(b->stream, 1);
        shza_reset(b->stream);
    }
    b->start = b->feed = position;
    b->fed = 0;
    b->last_play = position;
}

static void tick_buffer(buffer_t *b)
{
    DWORD now;
    if (!b->playing) return;
    feed(b);
    now = play_cursor(b);
    if (b->ended && shza_played(b->stream) * b->block >= b->fed) {       /* a one-shot reached its end */
        signal_marks(b, b->last_play, b->mem->bytes);
        stop_locked(b, 0);
        return;
    }
    if (now != b->last_play) { signal_marks(b, b->last_play, now); b->last_play = now; }
}

static DWORD WINAPI engine(void *arg)
{
    (void)arg;
    for (;;) {
        buffer_t *b;
        int busy = 0;
        EnterCriticalSection(&g_lock);
        for (b = g_buffers; b; b = b->next)
            if (b->playing) {
                busy = 1;
                shza_wait(b->stream, 0);
                tick_buffer(b);
            }
        LeaveCriticalSection(&g_lock);
        WaitForSingleObject(g_wake, busy ? 5 : INFINITE);
    }
    return 0;
}

/* ---------------------------------------------------------------- IDirectSoundBuffer8 */
static HRESULT buffer_qi(buffer_t *b, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = 0;
    if (SAME(iid, &iid_unknown) || SAME(iid, &IID_IDirectSoundBuffer) || (SAME(iid, &IID_IDirectSoundBuffer8) && !b->primary))
        *out = &b->iface;
    else if (SAME(iid, &IID_IDirectSoundNotify) && !b->primary && (b->caps & DSBCAPS_CTRLPOSITIONNOTIFY)) *out = &b->notify;
    else if (SAME(iid, &IID_IDirectSound3DBuffer) && !b->primary && (b->caps & DSBCAPS_CTRL3D)) *out = &b->three_d;
    else if (SAME(iid, &IID_IDirectSound3DListener) && b->primary && (b->caps & DSBCAPS_CTRL3D)) *out = &b->listener;
    else return E_NOINTERFACE;
    InterlockedIncrement(&b->refs);
    return S_OK;
}

static ULONG device_release(device_t *d);

static ULONG buffer_release(buffer_t *b)
{
    const ULONG left = (ULONG)InterlockedDecrement(&b->refs);
    buffer_t **pp;
    if (left) return left;
    EnterCriticalSection(&g_lock);
    for (pp = &g_buffers; *pp; pp = &(*pp)->next)
        if (*pp == b) { *pp = b->next; break; }
    if (b->dev->primary == b) b->dev->primary = 0;
    shza_close(b->stream);
    LeaveCriticalSection(&g_lock);
    if (b->mem && !InterlockedDecrement(&b->mem->refs)) HeapFree(GetProcessHeap(), 0, b->mem);
    InterlockedDecrement(&b->dev->buffers);
    if (!b->dev->refs && !b->dev->buffers) HeapFree(GetProcessHeap(), 0, b->dev);
    HeapFree(GetProcessHeap(), 0, b);
    return 0;
}

static HRESULT WINAPI sb_QueryInterface(IDirectSoundBuffer8 *t, REFIID iid, void **out) { return buffer_qi(BUF(t, iface), iid, out); }
static ULONG WINAPI sb_AddRef(IDirectSoundBuffer8 *t) { return (ULONG)InterlockedIncrement(&BUF(t, iface)->refs); }
static ULONG WINAPI sb_Release(IDirectSoundBuffer8 *t) { return buffer_release(BUF(t, iface)); }

static HRESULT WINAPI sb_GetCaps(IDirectSoundBuffer8 *t, LPDSBCAPS c)
{
    buffer_t *b = BUF(t, iface);
    if (!c || c->dwSize < sizeof *c) return DSERR_INVALIDPARAM;
    c->dwFlags = b->caps | DSBCAPS_LOCSOFTWARE;
    c->dwBufferBytes = b->mem ? b->mem->bytes : 0;
    c->dwUnlockTransferRate = 0;
    c->dwPlayCpuOverhead = 0;
    return DS_OK;
}

static HRESULT WINAPI sb_GetCurrentPosition(IDirectSoundBuffer8 *t, LPDWORD play, LPDWORD write)
{
    buffer_t *b = BUF(t, iface);
    DWORD p = 0, w = 0;
    if (b->primary) return DSERR_PRIOLEVELNEEDED;
    EnterCriticalSection(&g_lock);
    p = play_cursor(b);
    w = b->playing ? b->feed : p;
    LeaveCriticalSection(&g_lock);
    if (play) *play = p;
    if (write) *write = w;
    return DS_OK;
}

static HRESULT WINAPI sb_GetFormat(IDirectSoundBuffer8 *t, LPWAVEFORMATEX f, DWORD size, LPDWORD written)
{
    buffer_t *b = BUF(t, iface);
    WAVEFORMATEX w;
    memset(&w, 0, sizeof w);
    w.wFormatTag = b->fmt == SHZA_FMT_F32 ? WAVE_FORMAT_IEEE_FLOAT : WAVE_FORMAT_PCM;
    w.nChannels = (WORD)b->channels;
    w.nSamplesPerSec = b->rate;
    w.nBlockAlign = (WORD)b->block;
    w.nAvgBytesPerSec = b->rate * b->block;
    w.wBitsPerSample = (WORD)(b->block / b->channels * 8);
    if (!f) {
        if (!written) return DSERR_INVALIDPARAM;
        *written = sizeof w;
        return DS_OK;
    }
    if (size < sizeof(PCMWAVEFORMAT)) return DSERR_INVALIDPARAM;
    if (size > sizeof w) size = sizeof w;
    memcpy(f, &w, size);
    if (written) *written = size;
    return DS_OK;
}

static HRESULT WINAPI sb_GetVolume(IDirectSoundBuffer8 *t, LPLONG out)
{
    buffer_t *b = BUF(t, iface);
    if (!out) return DSERR_INVALIDPARAM;
    if (!(b->caps & DSBCAPS_CTRLVOLUME)) return DSERR_CONTROLUNAVAIL;
    *out = b->volume;
    return DS_OK;
}

static HRESULT WINAPI sb_GetPan(IDirectSoundBuffer8 *t, LPLONG out)
{
    buffer_t *b = BUF(t, iface);
    if (!out) return DSERR_INVALIDPARAM;
    if (!(b->caps & DSBCAPS_CTRLPAN)) return DSERR_CONTROLUNAVAIL;
    *out = b->pan;
    return DS_OK;
}

static HRESULT WINAPI sb_GetFrequency(IDirectSoundBuffer8 *t, LPDWORD out)
{
    buffer_t *b = BUF(t, iface);
    if (!out) return DSERR_INVALIDPARAM;
    if (!(b->caps & DSBCAPS_CTRLFREQUENCY)) return DSERR_CONTROLUNAVAIL;
    *out = b->frequency ? b->frequency : b->rate;
    return DS_OK;
}

static HRESULT WINAPI sb_GetStatus(IDirectSoundBuffer8 *t, LPDWORD out)
{
    buffer_t *b = BUF(t, iface);
    if (!out) return DSERR_INVALIDPARAM;
    EnterCriticalSection(&g_lock);
    tick_buffer(b);
    *out = b->playing ? DSBSTATUS_PLAYING | (b->looping ? DSBSTATUS_LOOPING : 0) : 0;
    LeaveCriticalSection(&g_lock);
    return DS_OK;
}

static HRESULT WINAPI sb_Initialize(IDirectSoundBuffer8 *t, LPDIRECTSOUND ds, LPCDSBUFFERDESC desc)
{
    (void)t; (void)ds; (void)desc;
    return DSERR_ALREADYINITIALIZED;
}

static HRESULT WINAPI sb_Lock(IDirectSoundBuffer8 *t, DWORD offset, DWORD bytes, LPVOID *p1, LPDWORD n1, LPVOID *p2, LPDWORD n2, DWORD flags)
{
    buffer_t *b = BUF(t, iface);
    DWORD size, first;
    if (b->primary) return DSERR_PRIOLEVELNEEDED;
    if (!p1 || !n1) return DSERR_INVALIDPARAM;
    size = b->mem->bytes;
    if (flags & DSBLOCK_FROMWRITECURSOR) sb_GetCurrentPosition(t, 0, &offset);
    if (flags & DSBLOCK_ENTIREBUFFER) bytes = size;
    if (offset >= size || !bytes || bytes > size) return DSERR_INVALIDPARAM;
    first = size - offset < bytes ? size - offset : bytes;
    *p1 = b->mem->data + offset;
    *n1 = first;
    if (p2) *p2 = bytes > first ? b->mem->data : 0;
    if (n2) *n2 = p2 ? bytes - first : 0;
    return DS_OK;
}

static HRESULT WINAPI sb_Play(IDirectSoundBuffer8 *t, DWORD reserved, DWORD priority, DWORD flags)
{
    buffer_t *b = BUF(t, iface);
    (void)reserved; (void)priority;
    if (b->primary) return DS_OK;                               /* the mixer always runs */
    EnterCriticalSection(&g_lock);
    if (!b->stream) {
        /* room for the lead at any frequency the program may set later */
        b->stream = shza_open(b->fmt, b->channels, b->rate, b->rate / 4u);
        if (!b->stream) { LeaveCriticalSection(&g_lock); return DSERR_NODRIVER; }
        shza_pause(b->stream, 1);
    }
    b->looping = (flags & DSBPLAY_LOOPING) != 0;
    if (!b->playing) {
        b->playing = 1;
        b->ended = 0;
        b->fed = 0;
        b->feed = b->start;
        b->last_play = b->start;
        apply_gains(b);
        feed(b);
        shza_pause(b->stream, 0);
    } else if (b->looping) b->ended = 0;
    LeaveCriticalSection(&g_lock);
    SetEvent(g_wake);
    return DS_OK;
}

static HRESULT WINAPI sb_SetCurrentPosition(IDirectSoundBuffer8 *t, DWORD position)
{
    buffer_t *b = BUF(t, iface);
    if (b->primary) return DSERR_INVALIDCALL;
    if (position >= b->mem->bytes) return DSERR_INVALIDPARAM;
    position -= position % b->block;
    EnterCriticalSection(&g_lock);
    if (b->playing) {
        shza_reset(b->stream);
        b->start = b->feed = b->last_play = position;
        b->fed = 0;
        b->ended = 0;
        feed(b);
    } else b->start = b->feed = b->last_play = position;
    LeaveCriticalSection(&g_lock);
    return DS_OK;
}

static HRESULT WINAPI sb_SetFormat(IDirectSoundBuffer8 *t, LPCWAVEFORMATEX f)
{
    buffer_t *b = BUF(t, iface);
    if (!b->primary) return DSERR_INVALIDCALL;
    if (b->dev->level < DSSCL_PRIORITY) return DSERR_PRIOLEVELNEEDED;
    if (!format_of(f)) return DSERR_BADFORMAT;
    b->rate = f->nSamplesPerSec;                                /* reported back; the mix itself stays 48 kHz */
    b->channels = f->nChannels;
    b->block = f->nBlockAlign;
    b->fmt = format_of(f);
    return DS_OK;
}

static HRESULT set_control(buffer_t *b, DWORD need, LONG *what, LONG value)
{
    if (!(b->caps & need)) return DSERR_CONTROLUNAVAIL;
    EnterCriticalSection(&g_lock);
    *what = value;
    apply_gains(b);
    LeaveCriticalSection(&g_lock);
    return DS_OK;
}

static HRESULT WINAPI sb_SetVolume(IDirectSoundBuffer8 *t, LONG v)
{
    buffer_t *b = BUF(t, iface);
    if (v < DSBVOLUME_MIN || v > DSBVOLUME_MAX) return DSERR_INVALIDPARAM;
    return set_control(b, DSBCAPS_CTRLVOLUME, &b->volume, v);
}

static HRESULT WINAPI sb_SetPan(IDirectSoundBuffer8 *t, LONG v)
{
    buffer_t *b = BUF(t, iface);
    if (v < DSBPAN_LEFT || v > DSBPAN_RIGHT) return DSERR_INVALIDPARAM;
    return set_control(b, DSBCAPS_CTRLPAN, &b->pan, v);
}

static HRESULT WINAPI sb_SetFrequency(IDirectSoundBuffer8 *t, DWORD v)
{
    buffer_t *b = BUF(t, iface);
    if (v != DSBFREQUENCY_ORIGINAL && (v < DSBFREQUENCY_MIN || v > DSBFREQUENCY_MAX)) return DSERR_INVALIDPARAM;
    if (!(b->caps & DSBCAPS_CTRLFREQUENCY) || b->primary) return DSERR_CONTROLUNAVAIL;
    EnterCriticalSection(&g_lock);
    b->frequency = v;
    apply_gains(b);
    LeaveCriticalSection(&g_lock);
    return DS_OK;
}

static HRESULT WINAPI sb_Stop(IDirectSoundBuffer8 *t)
{
    buffer_t *b = BUF(t, iface);
    if (b->primary) return DS_OK;
    EnterCriticalSection(&g_lock);
    if (b->playing) stop_locked(b, play_cursor(b));
    LeaveCriticalSection(&g_lock);
    return DS_OK;
}

static HRESULT WINAPI sb_Unlock(IDirectSoundBuffer8 *t, LPVOID p1, DWORD n1, LPVOID p2, DWORD n2)
{
    buffer_t *b = BUF(t, iface);
    (void)n1; (void)p2; (void)n2;
    if (b->primary || !p1) return DSERR_INVALIDPARAM;
    return (BYTE *)p1 >= b->mem->data && (BYTE *)p1 < b->mem->data + b->mem->bytes ? DS_OK : DSERR_INVALIDPARAM;
}

static HRESULT WINAPI sb_Restore(IDirectSoundBuffer8 *t) { (void)t; return DS_OK; }      /* buffers are never lost */

static HRESULT WINAPI sb_SetFX(IDirectSoundBuffer8 *t, DWORD count, LPDSEFFECTDESC fx, LPDWORD result)
{
    (void)t; (void)fx; (void)result;
    return count ? DSERR_CONTROLUNAVAIL : DS_OK;
}

static HRESULT WINAPI sb_AcquireResources(IDirectSoundBuffer8 *t, DWORD flags, DWORD count, LPDWORD result)
{
    (void)t; (void)flags; (void)result;
    return count ? DSERR_INVALIDPARAM : DS_OK;
}

static HRESULT WINAPI sb_GetObjectInPath(IDirectSoundBuffer8 *t, REFGUID o, DWORD i, REFGUID iid, LPVOID *out)
{
    (void)t; (void)o; (void)i; (void)iid;
    if (out) *out = 0;
    return DSERR_OBJECTNOTFOUND;
}

static const IDirectSoundBuffer8Vtbl buffer_vtbl = {
    .QueryInterface = sb_QueryInterface, .AddRef = sb_AddRef, .Release = sb_Release, .GetCaps = sb_GetCaps,
    .GetCurrentPosition = sb_GetCurrentPosition, .GetFormat = sb_GetFormat, .GetVolume = sb_GetVolume, .GetPan = sb_GetPan,
    .GetFrequency = sb_GetFrequency, .GetStatus = sb_GetStatus, .Initialize = sb_Initialize, .Lock = sb_Lock, .Play = sb_Play,
    .SetCurrentPosition = sb_SetCurrentPosition, .SetFormat = sb_SetFormat, .SetVolume = sb_SetVolume, .SetPan = sb_SetPan,
    .SetFrequency = sb_SetFrequency, .Stop = sb_Stop, .Unlock = sb_Unlock, .Restore = sb_Restore, .SetFX = sb_SetFX,
    .AcquireResources = sb_AcquireResources, .GetObjectInPath = sb_GetObjectInPath };

/* ---------------------------------------------------------------- IDirectSoundNotify */
static HRESULT WINAPI nt_QueryInterface(IDirectSoundNotify *t, REFIID iid, void **out) { return buffer_qi(BUF(t, notify), iid, out); }
static ULONG WINAPI nt_AddRef(IDirectSoundNotify *t) { return (ULONG)InterlockedIncrement(&BUF(t, notify)->refs); }
static ULONG WINAPI nt_Release(IDirectSoundNotify *t) { return buffer_release(BUF(t, notify)); }

static HRESULT WINAPI nt_SetNotificationPositions(IDirectSoundNotify *t, DWORD count, LPCDSBPOSITIONNOTIFY marks)
{
    buffer_t *b = BUF(t, notify);
    HRESULT hr = DS_OK;
    DWORD i;
    if (count > MAX_NOTIFY || (count && !marks)) return DSERR_INVALIDPARAM;
    EnterCriticalSection(&g_lock);
    if (b->playing) hr = DSERR_INVALIDCALL;
    else {
        for (i = 0; i < count; ++i)
            if (marks[i].dwOffset != (DWORD)DSBPN_OFFSETSTOP && marks[i].dwOffset >= b->mem->bytes) hr = DSERR_INVALIDPARAM;
        if (hr == DS_OK) {
            memcpy(b->marks, marks, count * sizeof *marks);
            b->mark_count = count;
        }
    }
    LeaveCriticalSection(&g_lock);
    return hr;
}

static const IDirectSoundNotifyVtbl notify_vtbl = {
    .QueryInterface = nt_QueryInterface, .AddRef = nt_AddRef, .Release = nt_Release,
    .SetNotificationPositions = nt_SetNotificationPositions };

/* ---------------------------------------------------------------- 3D: parameters take effect at once (deferred too) */
static HRESULT WINAPI b3_QueryInterface(IDirectSound3DBuffer *t, REFIID iid, void **out) { return buffer_qi(BUF(t, three_d), iid, out); }
static ULONG WINAPI b3_AddRef(IDirectSound3DBuffer *t) { return (ULONG)InterlockedIncrement(&BUF(t, three_d)->refs); }
static ULONG WINAPI b3_Release(IDirectSound3DBuffer *t) { return buffer_release(BUF(t, three_d)); }

static void moved(buffer_t *b)
{
    EnterCriticalSection(&g_lock);
    apply_gains(b);
    LeaveCriticalSection(&g_lock);
}

static HRESULT WINAPI b3_GetAllParameters(IDirectSound3DBuffer *t, LPDS3DBUFFER p)
{
    if (!p || p->dwSize < sizeof *p) return DSERR_INVALIDPARAM;
    *p = BUF(t, three_d)->p3;
    return DS_OK;
}
static HRESULT WINAPI b3_GetConeAngles(IDirectSound3DBuffer *t, LPDWORD in, LPDWORD out)
{
    if (!in || !out) return DSERR_INVALIDPARAM;
    *in = BUF(t, three_d)->p3.dwInsideConeAngle;
    *out = BUF(t, three_d)->p3.dwOutsideConeAngle;
    return DS_OK;
}
#define GET(name, type, field) \
    static HRESULT WINAPI name(IDirectSound3DBuffer *t, type *out) { if (!out) return DSERR_INVALIDPARAM; *out = BUF(t, three_d)->p3.field; return DS_OK; }
GET(b3_GetConeOrientation, D3DVECTOR, vConeOrientation)
GET(b3_GetConeOutsideVolume, LONG, lConeOutsideVolume)
GET(b3_GetMaxDistance, D3DVALUE, flMaxDistance)
GET(b3_GetMinDistance, D3DVALUE, flMinDistance)
GET(b3_GetMode, DWORD, dwMode)
GET(b3_GetPosition, D3DVECTOR, vPosition)
GET(b3_GetVelocity, D3DVECTOR, vVelocity)

static HRESULT WINAPI b3_SetAllParameters(IDirectSound3DBuffer *t, LPCDS3DBUFFER p, DWORD apply)
{
    (void)apply;
    if (!p || p->dwSize < sizeof *p) return DSERR_INVALIDPARAM;
    BUF(t, three_d)->p3 = *p;
    moved(BUF(t, three_d));
    return DS_OK;
}
static HRESULT WINAPI b3_SetConeAngles(IDirectSound3DBuffer *t, DWORD in, DWORD out, DWORD apply)
{
    (void)apply;
    BUF(t, three_d)->p3.dwInsideConeAngle = in;
    BUF(t, three_d)->p3.dwOutsideConeAngle = out;
    return DS_OK;
}
static HRESULT WINAPI b3_SetConeOrientation(IDirectSound3DBuffer *t, D3DVALUE x, D3DVALUE y, D3DVALUE z, DWORD apply)
{
    buffer_t *b = BUF(t, three_d);
    (void)apply;
    b->p3.vConeOrientation.x = x; b->p3.vConeOrientation.y = y; b->p3.vConeOrientation.z = z;
    return DS_OK;
}
static HRESULT WINAPI b3_SetConeOutsideVolume(IDirectSound3DBuffer *t, LONG v, DWORD apply) { (void)apply; BUF(t, three_d)->p3.lConeOutsideVolume = v; return DS_OK; }
static HRESULT WINAPI b3_SetMaxDistance(IDirectSound3DBuffer *t, D3DVALUE v, DWORD apply) { (void)apply; BUF(t, three_d)->p3.flMaxDistance = v; moved(BUF(t, three_d)); return DS_OK; }
static HRESULT WINAPI b3_SetMinDistance(IDirectSound3DBuffer *t, D3DVALUE v, DWORD apply) { (void)apply; BUF(t, three_d)->p3.flMinDistance = v; moved(BUF(t, three_d)); return DS_OK; }
static HRESULT WINAPI b3_SetMode(IDirectSound3DBuffer *t, DWORD v, DWORD apply) { (void)apply; BUF(t, three_d)->p3.dwMode = v; moved(BUF(t, three_d)); return DS_OK; }
static HRESULT WINAPI b3_SetPosition(IDirectSound3DBuffer *t, D3DVALUE x, D3DVALUE y, D3DVALUE z, DWORD apply)
{
    buffer_t *b = BUF(t, three_d);
    (void)apply;
    b->p3.vPosition.x = x; b->p3.vPosition.y = y; b->p3.vPosition.z = z;
    moved(b);
    return DS_OK;
}
static HRESULT WINAPI b3_SetVelocity(IDirectSound3DBuffer *t, D3DVALUE x, D3DVALUE y, D3DVALUE z, DWORD apply)
{
    buffer_t *b = BUF(t, three_d);
    (void)apply;
    b->p3.vVelocity.x = x; b->p3.vVelocity.y = y; b->p3.vVelocity.z = z;
    return DS_OK;
}

static const IDirectSound3DBufferVtbl three_d_vtbl = {
    .QueryInterface = b3_QueryInterface, .AddRef = b3_AddRef, .Release = b3_Release, .GetAllParameters = b3_GetAllParameters,
    .GetConeAngles = b3_GetConeAngles, .GetConeOrientation = b3_GetConeOrientation, .GetConeOutsideVolume = b3_GetConeOutsideVolume,
    .GetMaxDistance = b3_GetMaxDistance, .GetMinDistance = b3_GetMinDistance, .GetMode = b3_GetMode, .GetPosition = b3_GetPosition,
    .GetVelocity = b3_GetVelocity, .SetAllParameters = b3_SetAllParameters, .SetConeAngles = b3_SetConeAngles,
    .SetConeOrientation = b3_SetConeOrientation, .SetConeOutsideVolume = b3_SetConeOutsideVolume,
    .SetMaxDistance = b3_SetMaxDistance, .SetMinDistance = b3_SetMinDistance, .SetMode = b3_SetMode,
    .SetPosition = b3_SetPosition, .SetVelocity = b3_SetVelocity };

static HRESULT WINAPI ls_QueryInterface(IDirectSound3DListener *t, REFIID iid, void **out) { return buffer_qi(BUF(t, listener), iid, out); }
static ULONG WINAPI ls_AddRef(IDirectSound3DListener *t) { return (ULONG)InterlockedIncrement(&BUF(t, listener)->refs); }
static ULONG WINAPI ls_Release(IDirectSound3DListener *t) { return buffer_release(BUF(t, listener)); }

#define LISTENER(t) (&BUF(t, listener)->dev->l3)

static void listener_moved(device_t *d)
{
    buffer_t *b;
    EnterCriticalSection(&g_lock);
    for (b = g_buffers; b; b = b->next)
        if (b->dev == d && (b->caps & DSBCAPS_CTRL3D) && !b->primary) apply_gains(b);
    LeaveCriticalSection(&g_lock);
}

static HRESULT WINAPI ls_GetAllParameters(IDirectSound3DListener *t, LPDS3DLISTENER p)
{
    if (!p || p->dwSize < sizeof *p) return DSERR_INVALIDPARAM;
    *p = *LISTENER(t);
    return DS_OK;
}
#define LGET(name, type, field) \
    static HRESULT WINAPI name(IDirectSound3DListener *t, type *out) { if (!out) return DSERR_INVALIDPARAM; *out = LISTENER(t)->field; return DS_OK; }
LGET(ls_GetDistanceFactor, D3DVALUE, flDistanceFactor)
LGET(ls_GetDopplerFactor, D3DVALUE, flDopplerFactor)
LGET(ls_GetPosition, D3DVECTOR, vPosition)
LGET(ls_GetRolloffFactor, D3DVALUE, flRolloffFactor)
LGET(ls_GetVelocity, D3DVECTOR, vVelocity)
static HRESULT WINAPI ls_GetOrientation(IDirectSound3DListener *t, LPD3DVECTOR front, LPD3DVECTOR top)
{
    if (!front || !top) return DSERR_INVALIDPARAM;
    *front = LISTENER(t)->vOrientFront;
    *top = LISTENER(t)->vOrientTop;
    return DS_OK;
}
static HRESULT WINAPI ls_SetAllParameters(IDirectSound3DListener *t, LPCDS3DLISTENER p, DWORD apply)
{
    (void)apply;
    if (!p || p->dwSize < sizeof *p) return DSERR_INVALIDPARAM;
    *LISTENER(t) = *p;
    listener_moved(BUF(t, listener)->dev);
    return DS_OK;
}
static HRESULT WINAPI ls_SetDistanceFactor(IDirectSound3DListener *t, D3DVALUE v, DWORD apply) { (void)apply; LISTENER(t)->flDistanceFactor = v; return DS_OK; }
static HRESULT WINAPI ls_SetDopplerFactor(IDirectSound3DListener *t, D3DVALUE v, DWORD apply) { (void)apply; LISTENER(t)->flDopplerFactor = v; return DS_OK; }
static HRESULT WINAPI ls_SetOrientation(IDirectSound3DListener *t, D3DVALUE fx, D3DVALUE fy, D3DVALUE fz, D3DVALUE tx, D3DVALUE ty,
                                        D3DVALUE tz, DWORD apply)
{
    DS3DLISTENER *l = LISTENER(t);
    (void)apply;
    l->vOrientFront.x = fx; l->vOrientFront.y = fy; l->vOrientFront.z = fz;
    l->vOrientTop.x = tx; l->vOrientTop.y = ty; l->vOrientTop.z = tz;
    listener_moved(BUF(t, listener)->dev);
    return DS_OK;
}
static HRESULT WINAPI ls_SetPosition(IDirectSound3DListener *t, D3DVALUE x, D3DVALUE y, D3DVALUE z, DWORD apply)
{
    DS3DLISTENER *l = LISTENER(t);
    (void)apply;
    l->vPosition.x = x; l->vPosition.y = y; l->vPosition.z = z;
    listener_moved(BUF(t, listener)->dev);
    return DS_OK;
}
static HRESULT WINAPI ls_SetRolloffFactor(IDirectSound3DListener *t, D3DVALUE v, DWORD apply) { (void)apply; LISTENER(t)->flRolloffFactor = v; listener_moved(BUF(t, listener)->dev); return DS_OK; }
static HRESULT WINAPI ls_SetVelocity(IDirectSound3DListener *t, D3DVALUE x, D3DVALUE y, D3DVALUE z, DWORD apply)
{
    DS3DLISTENER *l = LISTENER(t);
    (void)apply;
    l->vVelocity.x = x; l->vVelocity.y = y; l->vVelocity.z = z;
    return DS_OK;
}
static HRESULT WINAPI ls_CommitDeferredSettings(IDirectSound3DListener *t) { (void)t; return DS_OK; }

static const IDirectSound3DListenerVtbl listener_vtbl = {
    .QueryInterface = ls_QueryInterface, .AddRef = ls_AddRef, .Release = ls_Release, .GetAllParameters = ls_GetAllParameters,
    .GetDistanceFactor = ls_GetDistanceFactor, .GetDopplerFactor = ls_GetDopplerFactor, .GetOrientation = ls_GetOrientation,
    .GetPosition = ls_GetPosition, .GetRolloffFactor = ls_GetRolloffFactor, .GetVelocity = ls_GetVelocity,
    .SetAllParameters = ls_SetAllParameters, .SetDistanceFactor = ls_SetDistanceFactor, .SetDopplerFactor = ls_SetDopplerFactor,
    .SetOrientation = ls_SetOrientation, .SetPosition = ls_SetPosition, .SetRolloffFactor = ls_SetRolloffFactor,
    .SetVelocity = ls_SetVelocity, .CommitDeferredSettings = ls_CommitDeferredSettings };

/* ---------------------------------------------------------------- IDirectSound8 */
static buffer_t *buffer_new(device_t *d)
{
    buffer_t *b = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *b);
    if (!b) return 0;
    b->iface.lpVtbl = (IDirectSoundBuffer8Vtbl *)&buffer_vtbl;
    b->notify.lpVtbl = (IDirectSoundNotifyVtbl *)&notify_vtbl;
    b->three_d.lpVtbl = (IDirectSound3DBufferVtbl *)&three_d_vtbl;
    b->listener.lpVtbl = (IDirectSound3DListenerVtbl *)&listener_vtbl;
    b->refs = 1;
    b->dev = d;
    b->p3.dwSize = sizeof b->p3;
    b->p3.dwInsideConeAngle = b->p3.dwOutsideConeAngle = 360;
    b->p3.vConeOrientation.z = 1;
    b->p3.flMinDistance = 1.0f;
    b->p3.flMaxDistance = 1000000000.0f;
    return b;
}

static void buffer_link(buffer_t *b)
{
    EnterCriticalSection(&g_lock);
    b->next = g_buffers;
    g_buffers = b;
    InterlockedIncrement(&b->dev->buffers);
    if (!g_thread) {
        LoadLibraryW(L"dsound.dll");                            /* the thread runs our code: never unload */
        g_wake = CreateEventW(0, FALSE, FALSE, 0);
        g_thread = CreateThread(0, 0, engine, 0, 0, 0);
        if (g_thread) SetThreadPriority(g_thread, THREAD_PRIORITY_TIME_CRITICAL);
    }
    LeaveCriticalSection(&g_lock);
}

static ULONG device_release(device_t *d)
{
    const ULONG left = (ULONG)InterlockedDecrement(&d->refs);
    buffer_t *b;
    if (left) return left;
    EnterCriticalSection(&g_lock);
    for (b = g_buffers; b; b = b->next)
        if (b->dev == d && b->playing) stop_locked(b, 0);
    LeaveCriticalSection(&g_lock);
    if (d->primary) buffer_release(d->primary);                /* frees the device with the last buffer */
    else if (!d->buffers) HeapFree(GetProcessHeap(), 0, d);
    return 0;
}

static HRESULT WINAPI ds_QueryInterface(IDirectSound8 *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (!SAME(iid, &iid_unknown) && !SAME(iid, &IID_IDirectSound) && !SAME(iid, &IID_IDirectSound8)) { *out = 0; return E_NOINTERFACE; }
    InterlockedIncrement(&((device_t *)t)->refs);
    *out = t;
    return S_OK;
}

static ULONG WINAPI ds_AddRef(IDirectSound8 *t) { return (ULONG)InterlockedIncrement(&((device_t *)t)->refs); }
static ULONG WINAPI ds_Release(IDirectSound8 *t) { return device_release((device_t *)t); }

#define NEED_INIT(d) if (!(d)->initialised) return DSERR_UNINITIALIZED

static HRESULT WINAPI ds_CreateSoundBuffer(IDirectSound8 *t, LPCDSBUFFERDESC desc, LPDIRECTSOUNDBUFFER *out, LPUNKNOWN outer)
{
    device_t *d = (device_t *)t;
    buffer_t *b;
    const WAVEFORMATEX *f;
    uint32_t fmt;
    DWORD bytes;
    NEED_INIT(d);
    if (!desc || !out || (desc->dwSize != sizeof(DSBUFFERDESC) && desc->dwSize != sizeof(DSBUFFERDESC1))) return DSERR_INVALIDPARAM;
    *out = 0;
    if (outer) return DSERR_NOAGGREGATION;
    if (desc->dwFlags & DSBCAPS_PRIMARYBUFFER) {
        if (desc->lpwfxFormat || desc->dwBufferBytes) return DSERR_INVALIDPARAM;
        if (d->primary) {
            InterlockedIncrement(&d->primary->refs);
            *out = (IDirectSoundBuffer *)&d->primary->iface;
            return DS_OK;
        }
        b = buffer_new(d);
        if (!b) return DSERR_OUTOFMEMORY;
        b->primary = 1;
        b->caps = desc->dwFlags;
        b->fmt = SHZA_FMT_S16; b->channels = 2; b->rate = SHZA_DEVICE_RATE; b->block = 4;
        buffer_link(b);
        d->primary = b;
        InterlockedIncrement(&b->refs);                         /* one for the device, one for the caller */
        *out = (IDirectSoundBuffer *)&b->iface;
        return DS_OK;
    }
    f = desc->lpwfxFormat;
    fmt = format_of(f);
    if (!fmt) return DSERR_BADFORMAT;
    bytes = desc->dwBufferBytes;
    if (bytes < DSBSIZE_MIN || bytes > DSBSIZE_MAX) return DSERR_INVALIDPARAM;
    bytes -= bytes % f->nBlockAlign;
    if (!bytes) return DSERR_INVALIDPARAM;
    b = buffer_new(d);
    if (!b) return DSERR_OUTOFMEMORY;
    b->mem = HeapAlloc(GetProcessHeap(), 0, sizeof *b->mem + (SIZE_T)bytes);
    if (!b->mem) { HeapFree(GetProcessHeap(), 0, b); return DSERR_OUTOFMEMORY; }
    b->mem->refs = 1;
    b->mem->bytes = bytes;
    memset(b->mem->data, fmt == SHZA_FMT_U8 ? 0x80 : 0, bytes);
    b->caps = desc->dwFlags;
    b->fmt = fmt;
    b->channels = f->nChannels;
    b->rate = f->nSamplesPerSec;
    b->block = f->nBlockAlign;
    buffer_link(b);
    *out = (IDirectSoundBuffer *)&b->iface;
    return DS_OK;
}

static HRESULT WINAPI ds_GetCaps(IDirectSound8 *t, LPDSCAPS c)
{
    device_t *d = (device_t *)t;
    DWORD size;
    NEED_INIT(d);
    if (!c || c->dwSize < sizeof *c) return DSERR_INVALIDPARAM;
    size = c->dwSize;
    memset(c, 0, sizeof *c);
    c->dwSize = size;
    c->dwFlags = DSCAPS_PRIMARYSTEREO | DSCAPS_PRIMARY16BIT | DSCAPS_SECONDARYSTEREO | DSCAPS_SECONDARYMONO |
                 DSCAPS_SECONDARY16BIT | DSCAPS_SECONDARY8BIT | DSCAPS_CONTINUOUSRATE;
    c->dwMinSecondarySampleRate = DSBFREQUENCY_MIN;
    c->dwMaxSecondarySampleRate = 192000;
    c->dwPrimaryBuffers = 1;
    return DS_OK;
}

static HRESULT WINAPI ds_DuplicateSoundBuffer(IDirectSound8 *t, LPDIRECTSOUNDBUFFER original, LPDIRECTSOUNDBUFFER *out)
{
    device_t *d = (device_t *)t;
    buffer_t *o, *b;
    NEED_INIT(d);
    if (!original || !out) return DSERR_INVALIDPARAM;
    *out = 0;
    o = BUF(original, iface);
    if (o->primary) return DSERR_INVALIDCALL;
    b = buffer_new(d);
    if (!b) return DSERR_OUTOFMEMORY;
    b->mem = o->mem;
    InterlockedIncrement(&b->mem->refs);
    b->caps = o->caps; b->fmt = o->fmt; b->channels = o->channels; b->rate = o->rate; b->block = o->block;
    b->volume = o->volume; b->pan = o->pan; b->frequency = o->frequency; b->p3 = o->p3;
    buffer_link(b);
    *out = (IDirectSoundBuffer *)&b->iface;
    return DS_OK;
}

static HRESULT WINAPI ds_SetCooperativeLevel(IDirectSound8 *t, HWND w, DWORD level)
{
    device_t *d = (device_t *)t;
    NEED_INIT(d);
    if (!w || level < DSSCL_NORMAL || level > DSSCL_WRITEPRIMARY) return DSERR_INVALIDPARAM;
    d->level = level;
    return DS_OK;
}

static HRESULT WINAPI ds_Compact(IDirectSound8 *t) { NEED_INIT((device_t *)t); return DS_OK; }

static HRESULT WINAPI ds_GetSpeakerConfig(IDirectSound8 *t, LPDWORD out)
{
    NEED_INIT((device_t *)t);
    if (!out) return DSERR_INVALIDPARAM;
    *out = DSSPEAKER_STEREO;
    return DS_OK;
}

static HRESULT WINAPI ds_SetSpeakerConfig(IDirectSound8 *t, DWORD config) { (void)config; NEED_INIT((device_t *)t); return DS_OK; }

static HRESULT WINAPI ds_Initialize(IDirectSound8 *t, LPCGUID guid)
{
    device_t *d = (device_t *)t;
    if (d->initialised) return DSERR_ALREADYINITIALIZED;
    if (guid && !SAME(guid, &no_guid) && !SAME(guid, &device_guid) && !SAME(guid, &DSDEVID_DefaultPlayback) &&
        !SAME(guid, &DSDEVID_DefaultVoicePlayback)) return DSERR_NODRIVER;
    if (!shza_present()) return DSERR_NODRIVER;
    d->initialised = 1;
    return DS_OK;
}

static HRESULT WINAPI ds_VerifyCertification(IDirectSound8 *t, LPDWORD out)
{
    NEED_INIT((device_t *)t);
    if (!out) return DSERR_INVALIDPARAM;
    *out = DS_UNCERTIFIED;
    return DS_OK;
}

static const IDirectSound8Vtbl device_vtbl = {
    .QueryInterface = ds_QueryInterface, .AddRef = ds_AddRef, .Release = ds_Release, .CreateSoundBuffer = ds_CreateSoundBuffer,
    .GetCaps = ds_GetCaps, .DuplicateSoundBuffer = ds_DuplicateSoundBuffer, .SetCooperativeLevel = ds_SetCooperativeLevel,
    .Compact = ds_Compact, .GetSpeakerConfig = ds_GetSpeakerConfig, .SetSpeakerConfig = ds_SetSpeakerConfig,
    .Initialize = ds_Initialize, .VerifyCertification = ds_VerifyCertification };

static device_t *device_new(void)
{
    device_t *d = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *d);
    if (!d) return 0;
    d->iface.lpVtbl = (IDirectSound8Vtbl *)&device_vtbl;
    d->refs = 1;
    d->level = DSSCL_NORMAL;
    d->l3.dwSize = sizeof d->l3;
    d->l3.vOrientFront.z = 1;
    d->l3.vOrientTop.y = 1;
    d->l3.flDistanceFactor = d->l3.flRolloffFactor = d->l3.flDopplerFactor = 1.0f;
    return d;
}

static HRESULT create(LPCGUID guid, IDirectSound8 **out, LPUNKNOWN outer)
{
    device_t *d;
    HRESULT hr;
    if (!out) return DSERR_INVALIDPARAM;
    *out = 0;
    if (outer) return DSERR_NOAGGREGATION;
    d = device_new();
    if (!d) return DSERR_OUTOFMEMORY;
    hr = ds_Initialize(&d->iface, guid);
    if (FAILED(hr)) { HeapFree(GetProcessHeap(), 0, d); return hr; }
    *out = &d->iface;
    return DS_OK;
}

DLLAPI HRESULT WINAPI DirectSoundCreate(LPCGUID guid, LPDIRECTSOUND *out, LPUNKNOWN outer) { return create(guid, (IDirectSound8 **)out, outer); }
DLLAPI HRESULT WINAPI DirectSoundCreate8(LPCGUID guid, LPDIRECTSOUND8 *out, LPUNKNOWN outer) { return create(guid, out, outer); }

DLLAPI HRESULT WINAPI DirectSoundEnumerateW(LPDSENUMCALLBACKW cb, LPVOID context)
{
    if (!cb) return DSERR_INVALIDPARAM;
    if (shza_present() && cb(0, L"Primary Sound Driver", L"", context))
        cb((LPGUID)&device_guid, L"스피커 (ShizukuOS)", L"shzaudio", context);
    return DS_OK;
}

DLLAPI HRESULT WINAPI DirectSoundEnumerateA(LPDSENUMCALLBACKA cb, LPVOID context)
{
    if (!cb) return DSERR_INVALIDPARAM;
    if (shza_present() && cb(0, "Primary Sound Driver", "", context)) cb((LPGUID)&device_guid, "Speakers (ShizukuOS)", "shzaudio", context);
    return DS_OK;
}

DLLAPI HRESULT WINAPI GetDeviceID(LPCGUID src, LPGUID out)
{
    if (!src || !out) return DSERR_INVALIDPARAM;
    if (SAME(src, &DSDEVID_DefaultPlayback) || SAME(src, &DSDEVID_DefaultVoicePlayback) || SAME(src, &device_guid)) *out = device_guid;
    else return DSERR_NODRIVER;
    return DS_OK;
}

/* recording is not here yet */
DLLAPI HRESULT WINAPI DirectSoundCaptureCreate(LPCGUID g, LPDIRECTSOUNDCAPTURE *out, LPUNKNOWN outer)
{
    (void)g; (void)outer;
    if (out) *out = 0;
    return DSERR_NODRIVER;
}
DLLAPI HRESULT WINAPI DirectSoundCaptureCreate8(LPCGUID g, LPDIRECTSOUNDCAPTURE8 *out, LPUNKNOWN outer)
{
    (void)g; (void)outer;
    if (out) *out = 0;
    return DSERR_NODRIVER;
}
DLLAPI HRESULT WINAPI DirectSoundCaptureEnumerateW(LPDSENUMCALLBACKW cb, LPVOID context) { (void)context; return cb ? DS_OK : DSERR_INVALIDPARAM; }
DLLAPI HRESULT WINAPI DirectSoundCaptureEnumerateA(LPDSENUMCALLBACKA cb, LPVOID context) { (void)context; return cb ? DS_OK : DSERR_INVALIDPARAM; }
DLLAPI HRESULT WINAPI DirectSoundFullDuplexCreate(LPCGUID capture, LPCGUID render, LPCDSCBUFFERDESC cd, LPCDSBUFFERDESC rd, HWND w,
                                                  DWORD level, LPDIRECTSOUNDFULLDUPLEX *full, LPDIRECTSOUNDCAPTUREBUFFER8 *cb,
                                                  LPDIRECTSOUNDBUFFER8 *rb, LPUNKNOWN outer)
{
    (void)capture; (void)render; (void)cd; (void)rd; (void)w; (void)level; (void)outer;
    if (full) *full = 0;
    if (cb) *cb = 0;
    if (rb) *rb = 0;
    return DSERR_NODRIVER;
}

/* ---------------------------------------------------------------- classes for CoCreateInstance */
typedef struct { IClassFactory iface; int eight; } factory_t;

static HRESULT WINAPI cf_QueryInterface(IClassFactory *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (!SAME(iid, &iid_unknown) && !SAME(iid, &iid_classfactory)) { *out = 0; return E_NOINTERFACE; }
    *out = t;
    return S_OK;
}
static ULONG WINAPI cf_AddRef(IClassFactory *t) { (void)t; return 2; }
static ULONG WINAPI cf_Release(IClassFactory *t) { (void)t; return 1; }
static HRESULT WINAPI cf_LockServer(IClassFactory *t, BOOL lock) { (void)t; (void)lock; return S_OK; }

static HRESULT WINAPI cf_CreateInstance(IClassFactory *t, IUnknown *outer, REFIID iid, void **out)
{
    device_t *d;
    HRESULT hr;
    (void)t;
    if (!out) return E_POINTER;
    *out = 0;
    if (outer) return CLASS_E_NOAGGREGATION;
    d = device_new();                                           /* the program calls Initialize */
    if (!d) return E_OUTOFMEMORY;
    hr = ds_QueryInterface(&d->iface, iid, out);
    device_release(d);
    return hr;
}

static const IClassFactoryVtbl factory_vtbl = {
    .QueryInterface = cf_QueryInterface, .AddRef = cf_AddRef, .Release = cf_Release,
    .CreateInstance = cf_CreateInstance, .LockServer = cf_LockServer };
static IClassFactory factory = { (IClassFactoryVtbl *)&factory_vtbl };

DLLAPI HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!clsid || !iid || !out) return E_POINTER;
    *out = 0;
    if (!SAME(clsid, &CLSID_DirectSound) && !SAME(clsid, &CLSID_DirectSound8)) return CLASS_E_CLASSNOTAVAILABLE;
    return cf_QueryInterface(&factory, iid, out);
}

DLLAPI HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH) InitializeCriticalSection(&g_lock);
    return TRUE;
}
