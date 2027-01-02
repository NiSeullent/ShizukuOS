/* SPDX-License-Identifier: GPL-2.0-only
 * winmm waveIn* over the ShizukuOS audio service (win64/audio/shza_client.h). Every program may record at once; the
 * service shares the one microphone stream. waveInGetNumDevs is 1 only while the Core reports a microphone or line
 * input. Recording (and the microphone "in use" state) lasts from waveInStart to waveInStop/Reset/Close.
 *
 * Each open device owns one worker thread that fills queued headers and completes them; WIM_DATA callbacks run on it.
 * CALLBACK_NULL, _EVENT, _FUNCTION and _WINDOW (needs user32) are supported; _THREAD/_TASK is MMSYSERR_NOTSUPPORTED.
 * Formats: PCM 8/16/24/32 bit and 32-bit float, mono or stereo, 8000..192000 Hz. Limits: 8 open devices per process,
 * 128 queued headers. */
#include "wavxp.h"
#include <string.h>

#define WI_SLOTS 8u
#define WI_QMAX 128u
#define WI_HDR_MAX (64u * 1024u * 1024u)
#define CALLBACK_TYPES_ (CALLBACK_WINDOW | CALLBACK_TASK | CALLBACK_FUNCTION | CALLBACK_EVENT)

typedef struct wistream {
    int used;
    unsigned slot;
    uint32_t gen;
    uint32_t format, channels, rate, block;
    shza_capture *c;                /* only while started */
    int started;
    DWORD cbtype; DWORD_PTR cb, inst;
    HANDLE wake, thread;
    HMODULE mod;
    DWORD thread_id;
    volatile LONG closing;
    WAVEHDR *q[WI_QMAX];
    uint32_t head, count;
    uint32_t done;                  /* headers from the head that are complete and wait for their callback */
    uint64_t frames;                /* recorded since start or reset */
} wistream;

static CRITICAL_SECTION g_il;
static wistream g_wi[WI_SLOTS];
static uint32_t g_igen = 1;

static HWAVEIN enc(unsigned slot, uint32_t gen) { return (HWAVEIN)(ULONG_PTR)(((ULONG_PTR)gen << 8) | (slot + 1)); }
static wistream *lookup(HWAVEIN h)
{
    ULONG_PTR v = (ULONG_PTR)h;
    unsigned slot = (unsigned)(v & 0xff);
    if (!slot || slot > WI_SLOTS || (v >> 8) == 0 || (v >> 8) > 0xffffffffu) return 0;
    if (!g_wi[slot - 1].used || g_wi[slot - 1].gen != (uint32_t)(v >> 8)) return 0;
    return &g_wi[slot - 1];
}

/* ---------------------------------------------------------------- queue (g_il held) */
static WAVEHDR *qat(wistream *s, uint32_t i) { return s->q[(s->head + i) % WI_QMAX]; }

static void complete(wistream *s)          /* the header being filled goes back */
{
    WAVEHDR *h = qat(s, s->done);
    h->dwFlags = (h->dwFlags & ~(DWORD)WHDR_INQUEUE) | WHDR_DONE;
    ++s->done;
}

/* Fills the headers with what has arrived. */
static void fill(wistream *s)
{
    while (s->c && s->done < s->count) {
        WAVEHDR *h = qat(s, s->done);
        const uint32_t room = (h->dwBufferLength - h->dwBytesRecorded) / s->block * s->block;
        const uint32_t n = room ? shza_capture_read(s->c, (BYTE *)h->lpData + h->dwBytesRecorded, room) : 0;
        h->dwBytesRecorded += n;
        s->frames += n / s->block;
        if (h->dwBufferLength - h->dwBytesRecorded < s->block) { complete(s); continue; }
        if (!n) break;
    }
}

static void stop_locked(wistream *s)
{
    if (!s->started) return;
    fill(s);
    if (s->done < s->count && qat(s, s->done)->dwBytesRecorded) complete(s);     /* what it has so far */
    shza_capture_close(s->c);
    s->c = 0;
    s->started = 0;
}

/* ---------------------------------------------------------------- notifications (called without g_il) */
static void notify(const wistream *s, UINT msg, DWORD_PTR p1)
{
    switch (s->cbtype) {
    case CALLBACK_EVENT: SetEvent((HANDLE)s->cb); break;
    case CALLBACK_FUNCTION: ((void (CALLBACK *)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))s->cb)(
                                (HANDLE)enc(s->slot, s->gen), msg, s->inst, p1, 0); break;
    case CALLBACK_WINDOW: {
        HMODULE u = GetModuleHandleW(L"user32.dll");
        BOOL (WINAPI *post)(HWND, UINT, WPARAM, LPARAM) = u ? (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))GetProcAddress(u, "PostMessageW") : 0;
        if (post) post((HWND)s->cb, msg, (WPARAM)enc(s->slot, s->gen), (LPARAM)p1);
        break; }
    default: break;
    }
}

static DWORD WINAPI wavein_thread(LPVOID p)
{
    wistream *s = p;
    for (;;) {
        WAVEHDR *ready = 0;
        shza_capture *c;
        EnterCriticalSection(&g_il);
        fill(s);
        if (s->done) {
            ready = s->q[s->head];
            s->head = (s->head + 1) % WI_QMAX;
            --s->count;
            --s->done;
        } else if (s->closing) { LeaveCriticalSection(&g_il); break; }
        c = s->started && s->count ? s->c : 0;
        LeaveCriticalSection(&g_il);
        if (ready) { notify(s, WIM_DATA, (DWORD_PTR)ready); continue; }
        WaitForSingleObject(s->wake, c ? 5 : 50);
    }
    xp_modexit(s->mod);
}

/* ---------------------------------------------------------------- API */
DLLAPI UINT WINAPI waveInGetNumDevs(void) { return shza_capture_present() ? 1u : 0u; }

static MMRESULT devcaps(UINT_PTR id, void *out, UINT cb, int wide)
{
    WAVEINCAPSW w;
    static const char name[] = "Microphone (ShizukuOS Audio)";
    unsigned i;
    if (!out || !cb) return MMSYSERR_INVALPARAM;
    if (!shza_capture_present()) return id == (UINT_PTR)WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    if (id != 0 && id != (UINT_PTR)WAVE_MAPPER) {
        int ok;
        EnterCriticalSection(&g_il);
        ok = lookup((HWAVEIN)id) != 0;
        LeaveCriticalSection(&g_il);
        if (!ok) return MMSYSERR_BADDEVICEID;
    }
    memset(&w, 0, sizeof w);
    w.vDriverVersion = 0x0200;
    for (i = 0; name[i] && i < MAXPNAMELEN - 1; ++i) w.szPname[i] = (WCHAR)name[i];
    w.dwFormats = 0x000fffff;
    w.wChannels = 2;
    if (wide) memcpy(out, &w, cb < sizeof w ? cb : sizeof w);
    else {
        WAVEINCAPSA a;
        memset(&a, 0, sizeof a);
        a.vDriverVersion = w.vDriverVersion; a.dwFormats = w.dwFormats; a.wChannels = w.wChannels;
        for (i = 0; name[i] && i < MAXPNAMELEN - 1; ++i) a.szPname[i] = name[i];
        memcpy(out, &a, cb < sizeof a ? cb : sizeof a);
    }
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI waveInGetDevCapsW(UINT_PTR id, LPWAVEINCAPSW caps, UINT cb) { return devcaps(id, caps, cb, 1); }
DLLAPI MMRESULT WINAPI waveInGetDevCapsA(UINT_PTR id, LPWAVEINCAPSA caps, UINT cb) { return devcaps(id, caps, cb, 0); }
DLLAPI MMRESULT WINAPI waveInGetErrorTextW(MMRESULT code, LPWSTR buf, UINT cch) { return waveOutGetErrorTextW(code, buf, cch); }
DLLAPI MMRESULT WINAPI waveInGetErrorTextA(MMRESULT code, LPSTR buf, UINT cch) { return waveOutGetErrorTextA(code, buf, cch); }

DLLAPI MMRESULT WINAPI waveInOpen(LPHWAVEIN phwi, UINT id, LPCWAVEFORMATEX fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    unsigned format, ch, rate, slot;
    MMRESULT mr;
    wistream *s;
    const DWORD cbtype = flags & CALLBACK_TYPES_;
    if (!fmt || (!phwi && !(flags & WAVE_FORMAT_QUERY))) return MMSYSERR_INVALPARAM;
    if (flags & ~(DWORD)(CALLBACK_TYPES_ | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT)) return MMSYSERR_INVALFLAG;
    if (phwi && !(flags & WAVE_FORMAT_QUERY)) *phwi = 0;
    if (!shza_capture_present()) return id == WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    if (id != 0 && id != WAVE_MAPPER) return MMSYSERR_BADDEVICEID;
    mr = shz_wave_format(fmt, &format, &ch, &rate);
    if (mr) return mr;
    if (ch > 2) return WAVERR_BADFORMAT;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;
    if (cbtype == CALLBACK_TASK) return MMSYSERR_NOTSUPPORTED;
    if (cbtype == CALLBACK_WINDOW && (!cb || !GetModuleHandleW(L"user32.dll"))) return MMSYSERR_NOTSUPPORTED;
    if ((cbtype == CALLBACK_FUNCTION || cbtype == CALLBACK_EVENT) && !cb) return MMSYSERR_INVALPARAM;

    EnterCriticalSection(&g_il);
    for (slot = 0; slot < WI_SLOTS && g_wi[slot].used; ++slot) ;
    if (slot == WI_SLOTS) { LeaveCriticalSection(&g_il); return MMSYSERR_ALLOCATED; }
    s = &g_wi[slot];
    memset(s, 0, sizeof *s);
    s->wake = CreateEventW(0, FALSE, FALSE, 0);
    if (!s->wake) { LeaveCriticalSection(&g_il); return MMSYSERR_NOMEM; }
    s->format = format; s->channels = ch; s->rate = rate; s->block = ch * (fmt->wBitsPerSample / 8u);
    s->cbtype = cbtype; s->cb = cb; s->inst = inst;
    s->gen = g_igen++; if (!g_igen || g_igen > 0xffffff) g_igen = 1;
    s->used = 1; s->slot = slot;
    s->mod = xp_modref();
    s->thread = s->mod ? CreateThread(0, 0, wavein_thread, s, 0, &s->thread_id) : 0;
    if (!s->thread) {
        xp_modunref(s->mod);
        CloseHandle(s->wake); memset(s, 0, sizeof *s);
        LeaveCriticalSection(&g_il);
        return MMSYSERR_NOMEM;
    }
    SetThreadPriority(s->thread, THREAD_PRIORITY_ABOVE_NORMAL);
    *phwi = enc(slot, s->gen);
    { wistream snap = *s; LeaveCriticalSection(&g_il); notify(&snap, WIM_OPEN, 0); }
    return MMSYSERR_NOERROR;
}

static MMRESULT with_stream(HWAVEIN h, wistream **out)
{
    *out = lookup(h);
    return *out ? ((*out)->closing ? MMSYSERR_HANDLEBUSY : MMSYSERR_NOERROR) : MMSYSERR_INVALHANDLE;
}

DLLAPI MMRESULT WINAPI waveInClose(HWAVEIN h)
{
    wistream *s;
    HANDLE thr, wake;
    EnterCriticalSection(&g_il);
    s = lookup(h);
    if (!s) { LeaveCriticalSection(&g_il); return MMSYSERR_INVALHANDLE; }
    if (GetCurrentThreadId() == s->thread_id) { LeaveCriticalSection(&g_il); return MMSYSERR_HANDLEBUSY; }
    if (s->count > s->done) { LeaveCriticalSection(&g_il); return WAVERR_STILLPLAYING; }   /* buffers still queued */
    stop_locked(s);
    InterlockedExchange((LONG *)&s->closing, 1);
    thr = s->thread; wake = s->wake;
    LeaveCriticalSection(&g_il);
    SetEvent(wake);
    if (WaitForSingleObject(thr, 10000) != WAIT_OBJECT_0) return MMSYSERR_HANDLEBUSY;
    EnterCriticalSection(&g_il);
    s = lookup(h);
    if (s) {
        wistream snap = *s;
        CloseHandle(s->thread); CloseHandle(s->wake);
        memset(s, 0, sizeof *s);
        LeaveCriticalSection(&g_il);
        notify(&snap, WIM_CLOSE, 0);
    } else LeaveCriticalSection(&g_il);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI waveInPrepareHeader(HWAVEIN h, LPWAVEHDR hdr, UINT cb)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr && (!hdr || cb < sizeof *hdr || !hdr->lpData || !hdr->dwBufferLength || hdr->dwBufferLength > WI_HDR_MAX))
        mr = MMSYSERR_INVALPARAM;
    if (!mr && !(hdr->dwFlags & WHDR_PREPARED)) hdr->dwFlags = WHDR_PREPARED;
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInUnprepareHeader(HWAVEIN h, LPWAVEHDR hdr, UINT cb)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr && (!hdr || cb < sizeof *hdr)) mr = MMSYSERR_INVALPARAM;
    if (!mr && (hdr->dwFlags & WHDR_INQUEUE)) mr = WAVERR_STILLPLAYING;
    if (!mr) hdr->dwFlags &= ~(DWORD)(WHDR_PREPARED | WHDR_DONE);
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInAddBuffer(HWAVEIN h, LPWAVEHDR hdr, UINT cb)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr && (!hdr || cb < sizeof *hdr)) mr = MMSYSERR_INVALPARAM;
    if (!mr) {
        if (!(hdr->dwFlags & WHDR_PREPARED)) mr = WAVERR_UNPREPARED;
        else if (hdr->dwFlags & WHDR_INQUEUE) mr = WAVERR_STILLPLAYING;
        else if (!hdr->lpData || hdr->dwBufferLength < s->block || hdr->dwBufferLength > WI_HDR_MAX) mr = MMSYSERR_INVALPARAM;
        else if (s->count >= WI_QMAX) mr = MMSYSERR_NOMEM;
    }
    if (!mr) {
        s->q[(s->head + s->count) % WI_QMAX] = hdr;
        hdr->dwBytesRecorded = 0;
        hdr->dwFlags = (hdr->dwFlags & ~(DWORD)WHDR_DONE) | WHDR_INQUEUE;
        ++s->count;
        SetEvent(s->wake);
    }
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInStart(HWAVEIN h)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr && !s->started) {
        s->c = shza_capture_open(s->format, s->channels, s->rate);
        if (!s->c) mr = GetLastError() == ERROR_ACCESS_DENIED ? MMSYSERR_NOTENABLED : MMSYSERR_ERROR;
        else { s->started = 1; SetEvent(s->wake); }
    }
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInStop(HWAVEIN h)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr) { stop_locked(s); SetEvent(s->wake); }
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInReset(HWAVEIN h)
{
    wistream *s; MMRESULT mr;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr) {
        stop_locked(s);
        while (s->done < s->count) complete(s);
        s->frames = 0;
        SetEvent(s->wake);
    }
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInGetPosition(HWAVEIN h, LPMMTIME t, UINT cb)
{
    wistream *s; MMRESULT mr;
    if (!t || cb < sizeof(MMTIME)) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr) {
        if (t->wType == TIME_MS) t->u.ms = (DWORD)(s->frames * 1000 / s->rate);
        else if (t->wType == TIME_SAMPLES) t->u.sample = (DWORD)s->frames;
        else { t->wType = TIME_BYTES; t->u.cb = (DWORD)(s->frames * s->block); }
    }
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInGetID(HWAVEIN h, LPUINT id)
{
    wistream *s; MMRESULT mr;
    if (!id) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_il);
    mr = with_stream(h, &s);
    if (!mr) *id = 0;
    LeaveCriticalSection(&g_il);
    return mr;
}

DLLAPI MMRESULT WINAPI waveInMessage(HWAVEIN h, UINT msg, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)msg; (void)p1; (void)p2;
    return MMSYSERR_NOTSUPPORTED;
}

void shz_wavein_attach(void) { InitializeCriticalSection(&g_il); }
void shz_wavein_detach(int dynamic_unload)
{
    unsigned i;
    if (!dynamic_unload) return;
    for (i = 0; i < WI_SLOTS; ++i) if (g_wi[i].used && g_wi[i].c) { shza_capture_close(g_wi[i].c); g_wi[i].c = 0; }
}
