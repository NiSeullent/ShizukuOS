/* SPDX-License-Identifier: GPL-2.0-only
 * winmm waveOut* over the ShizukuOS audio service (win64/audio/shza_client.h, mixed by SHZAUDIO.EXE).
 *
 * There is no emulated device. waveOutGetNumDevs is 1 only while the Core reports an initialised audio function or an
 * external output is connected, else 0. Every program may open its own streams; the service mixes them.
 * A WAVEHDR gets WHDR_DONE and WOM_DONE only when the service reports its last frame as consumed by the device, or after
 * waveOutReset; never from elapsed time.
 *
 * Each open stream owns one worker thread that copies queued headers into the stream ring (WHDR_BEGINLOOP/ENDLOOP
 * included) and completes them. Callbacks run on that worker: CALLBACK_NULL, CALLBACK_EVENT (SetEvent) and
 * CALLBACK_FUNCTION are supported; CALLBACK_WINDOW needs user32 already loaded (PostMessageW) and is otherwise
 * MMSYSERR_NOTSUPPORTED; CALLBACK_TASK is MMSYSERR_NOTSUPPORTED.
 * Formats: PCM 8/16/24/32 bit and 32-bit float, 1..8 channels (mixed down to stereo), 8000..192000 Hz.
 * Limits: 16 open streams per process, 128 queued headers per stream, header <= 64 MiB.
 */
#include "wavxp.h"
#include <string.h>

#define WO_SLOTS 16u
#define WO_QMAX 128u
#define WO_HDR_MAX (64u * 1024u * 1024u)
#define CALLBACK_TYPES_ (CALLBACK_WINDOW | CALLBACK_TASK | CALLBACK_FUNCTION | CALLBACK_EVENT)

typedef struct { WAVEHDR *hdr; uint32_t off; uint64_t end; } wq_t;

typedef struct wstream {
    int used;
    unsigned slot;
    uint32_t gen;
    shza_stream *s;
    unsigned rate, block;
    DWORD cbtype; DWORD_PTR cb, inst;
    HANDLE wake, thread;
    HMODULE mod;                /* loader reference owned by the worker */
    DWORD thread_id;
    volatile LONG closing;
    wq_t q[WO_QMAX];
    uint32_t head, count;
    uint32_t sent;              /* headers from the head that are completely in the ring */
    int looping;
    uint32_t loop_at, loop_left;        /* queue index (from head) of the loop start, passes still to send */
    uint32_t rate_scale;
    DWORD volume;
} wstream;

static CRITICAL_SECTION g_wl;
static int g_wl_init;
static wstream g_ws[WO_SLOTS];
static uint32_t g_gen = 1;
static DWORD g_volume = 0xffffffffu;    /* waveOutSetVolume by device id: this program's streams */

static HWAVEOUT enc(unsigned slot, uint32_t gen) { return (HWAVEOUT)(ULONG_PTR)(((ULONG_PTR)gen << 8) | (slot + 1)); }
/* caller holds g_wl */
static wstream *lookup(HWAVEOUT h)
{
    ULONG_PTR v = (ULONG_PTR)h;
    unsigned slot = (unsigned)(v & 0xff);
    if (!slot || slot > WO_SLOTS || (v >> 8) == 0 || (v >> 8) > 0xffffffffu) return 0;
    if (!g_ws[slot - 1].used || g_ws[slot - 1].gen != (uint32_t)(v >> 8)) return 0;
    return &g_ws[slot - 1];
}

static wq_t *qat(wstream *s, uint32_t i) { return &s->q[(s->head + i) % WO_QMAX]; }

static uint32_t half_gain(DWORD word) { return (uint32_t)(((uint64_t)(word & 0xffff) * SHZA_UNITY + 0x7fff) / 0xffff); }
static void apply_volume(wstream *s) { shza_set_volume(s->s, half_gain(s->volume), half_gain(s->volume >> 16)); }

/* ---------------------------------------------------------------- queue (g_wl held) */
static void finish(WAVEHDR *hdr) { hdr->dwFlags = (hdr->dwFlags & ~(DWORD)WHDR_INQUEUE) | WHDR_DONE; }

static void abort_all(wstream *s)
{
    uint32_t i;
    for (i = 0; i < s->count; ++i) finish(qat(s, i)->hdr);
    s->sent = s->count;
    s->looping = 0;
}

/* Copies as much of the queue into the ring as fits. */
static void pump(wstream *s)
{
    while (s->sent < s->count) {
        wq_t *e = qat(s, s->sent);
        const WAVEHDR *h = e->hdr;
        if (!s->looping && !e->off && (h->dwFlags & WHDR_BEGINLOOP)) {
            s->looping = 1;
            s->loop_at = s->sent;
            s->loop_left = h->dwLoops ? h->dwLoops : 1;
        }
        while (e->off < h->dwBufferLength) {
            const uint32_t n = shza_write(s->s, (const BYTE *)h->lpData + e->off, h->dwBufferLength - e->off);
            if (!n) return;
            e->off += n;
        }
        e->end = shza_written(s->s);
        if (s->looping && (h->dwFlags & WHDR_ENDLOOP)) {
            if (s->loop_left > 1) {
                uint32_t i;
                --s->loop_left;
                for (i = s->loop_at; i <= s->sent; ++i) qat(s, i)->off = 0;
                s->sent = s->loop_at;
                continue;
            }
            s->looping = 0;
        }
        ++s->sent;
    }
}

/* The oldest header, if the device has played all of it. */
static WAVEHDR *reap(wstream *s)
{
    wq_t *e;
    WAVEHDR *hdr;
    if (!s->count) return 0;
    e = qat(s, 0);
    hdr = e->hdr;
    if (!(hdr->dwFlags & WHDR_DONE)) {
        if (!s->sent || (s->looping && !s->loop_at) || shza_played(s->s) < e->end) return 0;
        finish(hdr);
    }
    s->head = (s->head + 1) % WO_QMAX;
    --s->count;
    if (s->sent) --s->sent;
    if (s->looping && s->loop_at) --s->loop_at;
    return hdr;
}

/* ---------------------------------------------------------------- notifications (called without g_wl) */
static void notify(wstream *s, UINT msg, DWORD_PTR p1)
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

static DWORD WINAPI wave_thread(LPVOID p)
{
    wstream *s = p;
    for (;;) {
        WAVEHDR *done;
        uint32_t queued;
        EnterCriticalSection(&g_wl);
        pump(s);
        done = reap(s);
        queued = s->count;
        if (!done && s->closing) { LeaveCriticalSection(&g_wl); break; }
        LeaveCriticalSection(&g_wl);
        if (done) { notify(s, WOM_DONE, (DWORD_PTR)done); continue; }
        if (queued) shza_wait(s->s, 5);
        else WaitForSingleObject(s->wake, 50);
    }
    xp_modexit(s->mod);         /* the slot is only cleared after this thread is signalled; s->mod is stable */
}

/* ---------------------------------------------------------------- API */
UINT shz_wave_numdevs(void) { return shza_present() ? 1u : 0u; }

DLLAPI UINT WINAPI waveOutGetNumDevs(void) { return shz_wave_numdevs(); }

static MMRESULT devcaps(UINT_PTR id, void *out, UINT cb, int wide)
{
    WAVEOUTCAPSW w;
    static const char name[] = "Speakers (ShizukuOS Audio)";
    unsigned i;
    if (!out || !cb) return MMSYSERR_INVALPARAM;
    if (!shza_present()) return id == (UINT_PTR)WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    if (id != 0 && id != (UINT_PTR)WAVE_MAPPER) {
        int ok;
        EnterCriticalSection(&g_wl);
        ok = lookup((HWAVEOUT)id) != 0;
        LeaveCriticalSection(&g_wl);
        if (!ok) return MMSYSERR_BADDEVICEID;
    }
    memset(&w, 0, sizeof w);
    w.vDriverVersion = 0x0200;                 /* ShizukuOS audio service v2; no vendor/product ids are invented */
    for (i = 0; name[i]; ++i) w.szPname[i] = (WCHAR)name[i];
    w.dwFormats = 0x000fffff;                  /* 11.025 to 96 kHz, mono and stereo, 8 and 16 bit */
    w.wChannels = 2;
    w.dwSupport = WAVECAPS_VOLUME | WAVECAPS_LRVOLUME | WAVECAPS_PLAYBACKRATE | WAVECAPS_SAMPLEACCURATE;
    if (wide) {
        memcpy(out, &w, cb < sizeof w ? cb : sizeof w);
    } else {
        WAVEOUTCAPSA a;
        memset(&a, 0, sizeof a);
        a.vDriverVersion = w.vDriverVersion; a.dwFormats = w.dwFormats; a.wChannels = w.wChannels; a.dwSupport = w.dwSupport;
        for (i = 0; name[i]; ++i) a.szPname[i] = name[i];
        memcpy(out, &a, cb < sizeof a ? cb : sizeof a);
    }
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI waveOutGetDevCapsW(UINT_PTR id, LPWAVEOUTCAPSW caps, UINT cb) { return devcaps(id, caps, cb, 1); }
DLLAPI MMRESULT WINAPI waveOutGetDevCapsA(UINT_PTR id, LPWAVEOUTCAPSA caps, UINT cb) { return devcaps(id, caps, cb, 0); }

static const struct { UINT code; const char *text; } g_err[] = {
    { MMSYSERR_NOERROR, "The specified command was carried out." }, { MMSYSERR_ERROR, "Undefined external error." },
    { MMSYSERR_BADDEVICEID, "A device ID has been used that is out of range for your system." },
    { MMSYSERR_NOTENABLED, "The driver was not enabled." }, { MMSYSERR_ALLOCATED, "The specified device is already in use." },
    { MMSYSERR_INVALHANDLE, "The specified device handle is invalid." }, { MMSYSERR_NODRIVER, "There is no driver installed on your system." },
    { MMSYSERR_NOMEM, "Not enough memory available for this task." }, { MMSYSERR_NOTSUPPORTED, "This function is not supported." },
    { MMSYSERR_BADERRNUM, "An error number was specified that is not defined in the system." },
    { MMSYSERR_INVALFLAG, "An invalid flag was passed to a system function." },
    { MMSYSERR_INVALPARAM, "An invalid parameter was passed to a system function." },
    { WAVERR_BADFORMAT, "The specified format is not supported or cannot be translated." },
    { WAVERR_STILLPLAYING, "The wave header is still queued; reset the device or wait for it to finish." },
    { WAVERR_UNPREPARED, "The wave header was not prepared." }, { WAVERR_SYNC, "The device is synchronous." } };

static const char *err_text(UINT code)
{
    unsigned i;
    for (i = 0; i < sizeof g_err / sizeof g_err[0]; ++i) if (g_err[i].code == code) return g_err[i].text;
    return 0;
}
DLLAPI MMRESULT WINAPI waveOutGetErrorTextW(MMRESULT code, LPWSTR buf, UINT cch)
{
    const char *t;
    UINT i;
    if (!buf || !cch) return MMSYSERR_INVALPARAM;
    t = err_text(code);
    if (!t) return MMSYSERR_BADERRNUM;
    for (i = 0; t[i] && i + 1 < cch; ++i) buf[i] = (WCHAR)(unsigned char)t[i];
    buf[i] = 0;
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI waveOutGetErrorTextA(MMRESULT code, LPSTR buf, UINT cch)
{
    const char *t;
    UINT i;
    if (!buf || !cch) return MMSYSERR_INVALPARAM;
    t = err_text(code);
    if (!t) return MMSYSERR_BADERRNUM;
    for (i = 0; t[i] && i + 1 < cch; ++i) buf[i] = t[i];
    buf[i] = 0;
    return MMSYSERR_NOERROR;
}

/* Extract and validate the format; returns 0 or WAVERR_BADFORMAT. Reads 16 bytes for PCM/float, 40 for EXTENSIBLE. */
MMRESULT shz_wave_format(const WAVEFORMATEX *f, unsigned *format, unsigned *ch, unsigned *rate)
{
    WORD tag = f->wFormatTag;
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        const BYTE *p = (const BYTE *)f;
        static const BYTE g[15] = { 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 };
        if (f->cbSize < 22 || memcmp(p + 25, g, 15) != 0 || *(const WORD *)(p + 18) > f->wBitsPerSample) return WAVERR_BADFORMAT;
        tag = p[24];                                        /* 1 = PCM, 3 = IEEE float */
    }
    if (tag == WAVE_FORMAT_PCM) {
        *format = f->wBitsPerSample == 8 ? SHZA_FMT_U8 : f->wBitsPerSample == 16 ? SHZA_FMT_S16 :
                  f->wBitsPerSample == 24 ? SHZA_FMT_S24 : f->wBitsPerSample == 32 ? SHZA_FMT_S32 : 0;
    } else if (tag == 3 /* WAVE_FORMAT_IEEE_FLOAT */) {
        *format = f->wBitsPerSample == 32 ? SHZA_FMT_F32 : 0;
    } else return WAVERR_BADFORMAT;
    if (!*format || !shza_format_ok(*format, f->nChannels, f->nSamplesPerSec)) return WAVERR_BADFORMAT;
    if (f->nBlockAlign != f->nChannels * (f->wBitsPerSample / 8u) || f->nAvgBytesPerSec != f->nSamplesPerSec * f->nBlockAlign) return WAVERR_BADFORMAT;
    *ch = f->nChannels; *rate = f->nSamplesPerSec;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI waveOutOpen(LPHWAVEOUT phwo, UINT id, LPCWAVEFORMATEX fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    unsigned format, ch, rate, slot;
    MMRESULT mr;
    shza_stream *stream;
    wstream *s;
    DWORD cbtype = flags & CALLBACK_TYPES_;
    if (!fmt || (!phwo && !(flags & WAVE_FORMAT_QUERY))) return MMSYSERR_INVALPARAM;
    if (flags & ~(DWORD)(CALLBACK_TYPES_ | WAVE_FORMAT_QUERY | WAVE_ALLOWSYNC | WAVE_MAPPED | WAVE_FORMAT_DIRECT)) return MMSYSERR_INVALFLAG;
    if (phwo && !(flags & WAVE_FORMAT_QUERY)) *phwo = 0;
    if (!shza_present()) return id == WAVE_MAPPER ? MMSYSERR_NODRIVER : MMSYSERR_BADDEVICEID;
    if (id != 0 && id != WAVE_MAPPER) return MMSYSERR_BADDEVICEID;
    mr = shz_wave_format(fmt, &format, &ch, &rate);
    if (mr) return mr;
    if (flags & WAVE_FORMAT_QUERY) return MMSYSERR_NOERROR;                 /* nothing is allocated or opened */
    if (cbtype == CALLBACK_TASK) return MMSYSERR_NOTSUPPORTED;
    if (cbtype == CALLBACK_WINDOW) { if (!cb || !GetModuleHandleW(L"user32.dll")) return MMSYSERR_NOTSUPPORTED; }
    if ((cbtype == CALLBACK_FUNCTION || cbtype == CALLBACK_EVENT) && !cb) return MMSYSERR_INVALPARAM;

    stream = shza_open(format, ch, rate, rate / 5);                         /* 200 ms of queue ahead */
    if (!stream) return xp_open_error();
    EnterCriticalSection(&g_wl);
    for (slot = 0; slot < WO_SLOTS && g_ws[slot].used; ++slot) ;
    if (slot == WO_SLOTS) { LeaveCriticalSection(&g_wl); shza_close(stream); return MMSYSERR_ALLOCATED; }
    s = &g_ws[slot];
    memset(s, 0, sizeof *s);
    s->wake = CreateEventW(0, FALSE, FALSE, 0);
    if (!s->wake) { LeaveCriticalSection(&g_wl); shza_close(stream); return MMSYSERR_NOMEM; }
    s->s = stream; s->rate = rate; s->block = ch * (fmt->wBitsPerSample / 8u);
    s->cbtype = cbtype; s->cb = cb; s->inst = inst;
    s->rate_scale = SHZA_UNITY;
    s->volume = g_volume;
    apply_volume(s);
    s->gen = g_gen++; if (!g_gen || g_gen > 0xffffff) g_gen = 1;
    s->used = 1; s->slot = slot;
    s->mod = xp_modref();                                                   /* module stays mapped until the worker exits */
    s->thread = s->mod ? CreateThread(0, 0, wave_thread, s, 0, &s->thread_id) : 0;
    if (!s->thread) {
        xp_modunref(s->mod);
        shza_close(stream); CloseHandle(s->wake); memset(s, 0, sizeof *s);
        LeaveCriticalSection(&g_wl);
        return MMSYSERR_NOMEM;
    }
    SetThreadPriority(s->thread, THREAD_PRIORITY_ABOVE_NORMAL);
    *phwo = enc(slot, s->gen);
    { wstream snap = *s; LeaveCriticalSection(&g_wl); notify(&snap, WOM_OPEN, 0); }
    return MMSYSERR_NOERROR;
}

/* Tear down a stream whose queue is empty. Called without g_wl. */
DLLAPI MMRESULT WINAPI waveOutClose(HWAVEOUT h)
{
    wstream *s;
    HANDLE thr, wake;
    uint32_t i;
    EnterCriticalSection(&g_wl);
    s = lookup(h);
    if (!s) { LeaveCriticalSection(&g_wl); return MMSYSERR_INVALHANDLE; }
    if (GetCurrentThreadId() == s->thread_id) { LeaveCriticalSection(&g_wl); return MMSYSERR_HANDLEBUSY; }
    for (i = 0; i < s->count; ++i)
        if (!(qat(s, i)->hdr->dwFlags & WHDR_DONE) &&
            !(i < s->sent && !(s->looping && i >= s->loop_at) && shza_played(s->s) >= qat(s, i)->end)) {
            LeaveCriticalSection(&g_wl);
            return WAVERR_STILLPLAYING;
        }
    InterlockedExchange((LONG *)&s->closing, 1);
    thr = s->thread; wake = s->wake;
    LeaveCriticalSection(&g_wl);
    SetEvent(wake);
    /* The worker delivers pending notifications and exits; it is never abandoned. */
    if (WaitForSingleObject(thr, 10000) != WAIT_OBJECT_0) return MMSYSERR_HANDLEBUSY;   /* stream stays valid, Close may be retried */
    EnterCriticalSection(&g_wl);
    s = lookup(h);
    if (s) {
        wstream snap = *s;
        shza_close(s->s);
        CloseHandle(s->thread); CloseHandle(s->wake);
        memset(s, 0, sizeof *s);
        LeaveCriticalSection(&g_wl);
        notify(&snap, WOM_CLOSE, 0);
    } else LeaveCriticalSection(&g_wl);
    return MMSYSERR_NOERROR;
}

static MMRESULT with_stream(HWAVEOUT h, wstream **out)
{
    *out = lookup(h);
    return *out ? ((*out)->closing ? MMSYSERR_HANDLEBUSY : MMSYSERR_NOERROR) : MMSYSERR_INVALHANDLE;
}

static MMRESULT set_paused(HWAVEOUT h, int paused)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) { shza_pause(s->s, paused); SetEvent(s->wake); }
    LeaveCriticalSection(&g_wl);
    return mr;
}
DLLAPI MMRESULT WINAPI waveOutPause(HWAVEOUT h) { return set_paused(h, 1); }
DLLAPI MMRESULT WINAPI waveOutRestart(HWAVEOUT h) { return set_paused(h, 0); }

DLLAPI MMRESULT WINAPI waveOutReset(HWAVEOUT h)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) {
        shza_pause(s->s, 0);                    /* reset also ends a pause */
        shza_reset(s->s);
        abort_all(s);
        SetEvent(s->wake);
    }
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutBreakLoop(HWAVEOUT h)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr && s->looping) s->loop_left = 1;
    LeaveCriticalSection(&g_wl);
    return mr;
}

static MMRESULT hdr_check(const WAVEHDR *hdr, UINT cb)
{
    if (!hdr || cb < sizeof(WAVEHDR)) return MMSYSERR_INVALPARAM;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI waveOutPrepareHeader(HWAVEOUT h, LPWAVEHDR hdr, UINT cb)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) mr = hdr_check(hdr, cb);
    if (!mr && (!hdr->lpData || !hdr->dwBufferLength || hdr->dwBufferLength > WO_HDR_MAX)) mr = MMSYSERR_INVALPARAM;
    if (!mr && !(hdr->dwFlags & WHDR_PREPARED)) hdr->dwFlags = (hdr->dwFlags & (WHDR_BEGINLOOP | WHDR_ENDLOOP)) | WHDR_PREPARED;
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutUnprepareHeader(HWAVEOUT h, LPWAVEHDR hdr, UINT cb)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) mr = hdr_check(hdr, cb);
    if (!mr && (hdr->dwFlags & WHDR_INQUEUE)) mr = WAVERR_STILLPLAYING;
    if (!mr) hdr->dwFlags &= ~(DWORD)(WHDR_PREPARED | WHDR_DONE);
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutWrite(HWAVEOUT h, LPWAVEHDR hdr, UINT cb)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) mr = hdr_check(hdr, cb);
    if (!mr) {
        if (!(hdr->dwFlags & WHDR_PREPARED)) mr = WAVERR_UNPREPARED;
        else if (hdr->dwFlags & WHDR_INQUEUE) mr = WAVERR_STILLPLAYING;
        else if (!hdr->lpData || !hdr->dwBufferLength || hdr->dwBufferLength > WO_HDR_MAX || hdr->dwBufferLength % s->block) mr = MMSYSERR_INVALPARAM;
        else if (s->count >= WO_QMAX) mr = MMSYSERR_NOMEM;
    }
    if (!mr) {
        wq_t *e = qat(s, s->count);
        e->hdr = hdr;
        e->off = 0;
        e->end = 0;
        hdr->dwFlags = (hdr->dwFlags & ~(DWORD)WHDR_DONE) | WHDR_INQUEUE;
        ++s->count;
        pump(s);
        SetEvent(s->wake);
    }
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutGetPosition(HWAVEOUT h, LPMMTIME t, UINT cb)
{
    wstream *s; MMRESULT mr;
    if (!t || cb < sizeof(MMTIME)) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) {
        const uint64_t frames = shza_played(s->s);
        if (t->wType == TIME_MS) t->u.ms = (DWORD)(frames * 1000 / s->rate);
        else if (t->wType == TIME_SAMPLES) t->u.sample = (DWORD)frames;
        else { t->wType = TIME_BYTES; t->u.cb = (DWORD)(frames * s->block); }
    }
    LeaveCriticalSection(&g_wl);
    return mr;
}

/* A handle sets that stream; a device id sets every stream of this program, present and future. */
DLLAPI MMRESULT WINAPI waveOutSetVolume(HWAVEOUT h, DWORD volume)
{
    wstream *s;
    MMRESULT mr = MMSYSERR_NOERROR;
    unsigned i;
    EnterCriticalSection(&g_wl);
    if ((ULONG_PTR)h == 0 || (ULONG_PTR)h == (ULONG_PTR)(UINT)WAVE_MAPPER) {
        g_volume = volume;
        for (i = 0; i < WO_SLOTS; ++i) if (g_ws[i].used) { g_ws[i].volume = volume; apply_volume(&g_ws[i]); }
    } else if (!(mr = with_stream(h, &s))) {
        s->volume = volume;
        apply_volume(s);
    }
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutGetVolume(HWAVEOUT h, LPDWORD volume)
{
    wstream *s;
    MMRESULT mr = MMSYSERR_NOERROR;
    if (!volume) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_wl);
    if ((ULONG_PTR)h == 0 || (ULONG_PTR)h == (ULONG_PTR)(UINT)WAVE_MAPPER) *volume = g_volume;
    else if (!(mr = with_stream(h, &s))) *volume = s->volume;
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutSetPlaybackRate(HWAVEOUT h, DWORD rate)
{
    wstream *s; MMRESULT mr;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) {
        if (rate < SHZA_UNITY / 16 || rate > SHZA_UNITY * 16) mr = MMSYSERR_INVALPARAM;
        else { s->rate_scale = rate; shza_set_rate_scale(s->s, rate); }
    }
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutGetPlaybackRate(HWAVEOUT h, LPDWORD rate)
{
    wstream *s; MMRESULT mr;
    if (!rate) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) *rate = s->rate_scale;
    LeaveCriticalSection(&g_wl);
    return mr;
}

DLLAPI MMRESULT WINAPI waveOutGetID(HWAVEOUT h, LPUINT id)
{
    wstream *s; MMRESULT mr;
    if (!id) return MMSYSERR_INVALPARAM;
    EnterCriticalSection(&g_wl);
    mr = with_stream(h, &s);
    if (!mr) *id = 0;
    LeaveCriticalSection(&g_wl);
    return mr;
}

/* ---------------------------------------------------------------- DllMain hooks */
void shz_wave_attach(void) { if (!g_wl_init) { InitializeCriticalSection(&g_wl); g_wl_init = 1; } }

/* DLL_PROCESS_DETACH by FreeLibrary: every open stream has a worker holding a loader reference, so none can exist here
 * except the one whose own FreeLibraryAndExitThread dropped the last reference (its closer is then inside code the
 * application no longer holds loaded: an application contract violation we cannot repair). No wait is made: waiting for
 * a worker under the loader lock cannot succeed (thread exit needs that lock). */
void shz_wave_detach(int dynamic_unload)
{
    unsigned i;
    if (!g_wl_init || !dynamic_unload) return;     /* at process exit the service notices and releases the streams */
    for (i = 0; i < WO_SLOTS; ++i) {
        shza_stream *stream = 0;
        EnterCriticalSection(&g_wl);
        if (g_ws[i].used && g_ws[i].thread_id != GetCurrentThreadId()) { stream = g_ws[i].s; g_ws[i].used = 0; }
        LeaveCriticalSection(&g_wl);
        if (stream) shza_close(stream);
    }
}
