/* SPDX-License-Identifier: GPL-2.0-only
 * midiOut and midiStream on the General MIDI SoundFont synthesizer (shzsynth.dll), and the engine that renders a
 * synthesizer into an audio service stream (also used by the MCI sequencer, mci_seq.c). */
#include "nt.h"
#include <stddef.h>
#include <string.h>
#define _WINMM_
#include <mmsystem.h>
#include "midi.h"
#include "midiport.h"
#include "wavxp.h"

#define RATE 48000u
#define BLOCK 256u
#define TARGET 2400u            /* frames queued ahead: 50 ms */

/* ---------------------------------------------------------------- the synthesizer */
static struct {
    shzsynth *(WINAPI *open)(const wchar_t *, uint32_t);
    void (WINAPI *close)(shzsynth *);
    void (WINAPI *message)(shzsynth *, uint32_t);
    void (WINAPI *sysex)(shzsynth *, const uint8_t *, uint32_t);
    void (WINAPI *reset)(shzsynth *);
    void (WINAPI *notes_off)(shzsynth *);
    void (WINAPI *render)(shzsynth *, float *, uint32_t);
    uint32_t (WINAPI *voices)(shzsynth *);
} Y;

static int synth_dll(void)
{
    static LONG ready;
    HMODULE dll;
    if (InterlockedCompareExchange(&ready, 0, 0)) return 1;
    dll = LoadLibraryW(L"shzsynth.dll");        /* kept for the life of the process */
    if (!dll) return 0;
#define GET(field, name) if (!(Y.field = (__typeof__(Y.field))(void *)GetProcAddress(dll, name))) return 0
    GET(open, "ShzSynthOpen"); GET(close, "ShzSynthClose"); GET(message, "ShzSynthMessage"); GET(sysex, "ShzSynthSysex");
    GET(reset, "ShzSynthReset"); GET(notes_off, "ShzSynthNotesOff"); GET(render, "ShzSynthRender"); GET(voices, "ShzSynthVoices");
#undef GET
    InterlockedExchange(&ready, 1);
    return 1;
}

int shz_midi_present(void)
{
    return shza_present() && GetFileAttributesW(SHZSYNTH_DEFAULT_FONT) != INVALID_FILE_ATTRIBUTES;
}

static int16_t clip(float x)
{
    float a = x < 0 ? -x : x;
    if (a > 0.9f) a = 0.9f + 0.1f * (a - 0.9f) / (a - 0.8f);     /* soft knee: never reaches 1.0 */
    return (int16_t)((x < 0 ? -a : a) * 32767.0f);
}

static uint32_t half_gain(DWORD word) { return (uint32_t)(((uint64_t)(word & 0xffff) * SHZA_UNITY + 0x7fff) / 0xffff); }

/* The stream is touched by this thread only; others set fields under e->lock. */
static DWORD WINAPI render_thread(LPVOID p)
{
    shz_engine *e = p;
    float mix[BLOCK * 2];
    int16_t pcm[BLOCK * 2];
    uint32_t silent = RATE;                      /* frames rendered with no voice; starts idle */
    DWORD volume = 0xffffffffu;
    int paused = 0;
    while (!InterlockedCompareExchange(&e->quit, 0, 0)) {
        uint32_t n = 0, i, voices;
        int want_pause, busy;
        DWORD want_volume;
        EnterCriticalSection(&e->lock);
        want_pause = e->paused;
        want_volume = e->volume;
        if (want_pause != paused) { shza_pause(e->stream, want_pause); paused = want_pause; }
        if (want_volume != volume) { shza_set_volume(e->stream, half_gain(want_volume), half_gain(want_volume >> 16)); volume = want_volume; }
        e->written = shza_written(e->stream);
        e->played = shza_played(e->stream);
        voices = Y.voices(e->synth);
        busy = e->busy ? e->busy(e->ctx) : 0;
        if (paused || (!voices && !busy && !e->poked && silent >= RATE / 2)) {
            LeaveCriticalSection(&e->lock);
            if (e->after) e->after(e->ctx);
            WaitForSingleObject(e->wake, paused ? 50 : 200);
            continue;
        }
        e->poked = 0;
        if (e->written - e->played >= TARGET) {
            LeaveCriticalSection(&e->lock);
            if (e->after) e->after(e->ctx);
            shza_wait(e->stream, 5);
            continue;
        }
        n = e->source ? e->source(e->ctx, BLOCK) : BLOCK;
        if (n > BLOCK) n = BLOCK;
        if (n) {
            Y.render(e->synth, mix, n);
            silent = Y.voices(e->synth) ? 0 : silent < RATE ? silent + n : silent;
            for (i = 0; i < n * 2; ++i) pcm[i] = clip(mix[i]);
            e->rendered += n;
        }
        LeaveCriticalSection(&e->lock);
        if (n) shza_write(e->stream, pcm, n * 4);        /* room is certain: less than TARGET is queued */
        if (e->after) e->after(e->ctx);
    }
    xp_modexit(e->mod);
}

shz_engine *shz_engine_create(void)
{
    shz_engine *e;
    if (!synth_dll()) return 0;
    e = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *e);
    if (!e) return 0;
    InitializeCriticalSection(&e->lock);
    e->volume = 0xffffffffu;
    e->synth = Y.open(0, RATE);
    e->stream = e->synth ? shza_open(SHZA_FMT_S16, 2, RATE, RATE / 5) : 0;
    e->wake = e->stream ? CreateEventW(0, FALSE, FALSE, 0) : 0;
    e->mod = e->wake ? xp_modref() : 0;
    e->thread = e->mod ? CreateThread(0, 0, render_thread, e, CREATE_SUSPENDED, &e->thread_id) : 0;
    if (!e->thread) {
        if (e->mod) xp_modunref(e->mod);
        if (e->wake) CloseHandle(e->wake);
        if (e->stream) shza_close(e->stream);
        if (e->synth) Y.close(e->synth);
        DeleteCriticalSection(&e->lock);
        HeapFree(GetProcessHeap(), 0, e);
        return 0;
    }
    return e;
}

void shz_engine_start(shz_engine *e)
{
    SetThreadPriority(e->thread, THREAD_PRIORITY_ABOVE_NORMAL);
    ResumeThread(e->thread);
}

/* Not from the engine's own thread (a callback): see shz_engine_in_thread. */
void shz_engine_stop(shz_engine *e)
{
    InterlockedExchange(&e->quit, 1);
    SetEvent(e->wake);
    ResumeThread(e->thread);                      /* never started: let it run and leave */
    WaitForSingleObject(e->thread, INFINITE);
}

void shz_engine_destroy(shz_engine *e)
{
    shz_engine_stop(e);
    CloseHandle(e->thread);
    CloseHandle(e->wake);
    shza_close(e->stream);
    Y.close(e->synth);
    DeleteCriticalSection(&e->lock);
    HeapFree(GetProcessHeap(), 0, e);
}

int shz_engine_in_thread(shz_engine *e) { return GetCurrentThreadId() == e->thread_id; }
void shz_engine_poke(shz_engine *e) { e->poked = 1; SetEvent(e->wake); }               /* lock held */
void shz_engine_message(shz_engine *e, uint32_t msg) { Y.message(e->synth, msg); }     /* lock held */
void shz_engine_sysex(shz_engine *e, const uint8_t *d, uint32_t n) { Y.sysex(e->synth, d, n); }
void shz_engine_reset(shz_engine *e) { Y.reset(e->synth); }
void shz_engine_notes_off(shz_engine *e) { Y.notes_off(e->synth); }

/* ---------------------------------------------------------------- midiOut / midiStream devices */
#define MIDI_SLOTS 8
#define STREAM_QMAX 64
#define PENDING_MAX 160         /* a reset can always add one per queued buffer */

typedef struct midi_dev {
    int used, stream, closing;
    uint32_t gen;
    shz_engine *engine;
    DWORD cbtype; DWORD_PTR cb, inst;
    uint8_t running;                            /* running status of short messages */
    /* midiStream */
    MIDIHDR *q[STREAM_QMAX];
    uint32_t head, count;
    uint32_t offset;                            /* in the head buffer */
    int have_event;                             /* the delta of the event at offset has been added to countdown */
    uint64_t countdown;                         /* 48.16 frames until that event */
    uint32_t timediv, tempo;
    uint64_t ticks;                             /* sum of the deltas of the events done */
    uint64_t start_frame;                       /* e->rendered when the position was last zeroed */
    struct { UINT msg; MIDIHDR *hdr; } pending[PENDING_MAX];
    uint32_t npending;
} midi_dev;

static CRITICAL_SECTION g_ml;
static midi_dev g_md[MIDI_SLOTS];
static uint32_t g_gen = 1;
static DWORD g_volume = 0xffffffffu;

static HMIDIOUT enc(unsigned slot, uint32_t gen) { return (HMIDIOUT)(ULONG_PTR)(((ULONG_PTR)gen << 8) | 0x80 | slot); }

/* g_ml held */
static midi_dev *lookup(const void *h)
{
    ULONG_PTR v = (ULONG_PTR)h;
    unsigned slot = (unsigned)(v & 0x7f);
    if (!(v & 0x80) || slot >= MIDI_SLOTS || (v >> 8) > 0xffffffffu) return 0;
    if (!g_md[slot].used || g_md[slot].closing || g_md[slot].gen != (uint32_t)(v >> 8)) return 0;
    return &g_md[slot];
}

/* Looks up and locks the engine; the device cannot close while the engine is locked. */
static midi_dev *acquire(const void *h)
{
    midi_dev *d;
    EnterCriticalSection(&g_ml);
    d = lookup(h);
    if (d) EnterCriticalSection(&d->engine->lock);
    LeaveCriticalSection(&g_ml);
    return d;
}
static void release(midi_dev *d) { LeaveCriticalSection(&d->engine->lock); }

typedef struct { DWORD cbtype; DWORD_PTR cb, inst; HMIDIOUT h; } callee;
static callee callee_of(midi_dev *d)
{
    callee c = { d->cbtype, d->cb, d->inst, enc((unsigned)(d - g_md), d->gen) };
    return c;
}

/* Called without locks. */
static void notify(callee c, UINT msg, MIDIHDR *hdr)
{
    switch (c.cbtype) {
    case CALLBACK_EVENT: SetEvent((HANDLE)c.cb); break;
    case CALLBACK_FUNCTION: ((void (CALLBACK *)(HMIDIOUT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR))c.cb)(c.h, msg, c.inst, (DWORD_PTR)hdr, 0); break;
    case CALLBACK_THREAD:
    case CALLBACK_WINDOW: {
        HMODULE u = GetModuleHandleW(L"user32.dll");
        BOOL (WINAPI *post)(HWND, UINT, WPARAM, LPARAM) = u ? (void *)GetProcAddress(u, c.cbtype == CALLBACK_WINDOW ? "PostMessageW" : "PostThreadMessageW") : 0;
        if (post) post((HWND)c.cb, msg, (WPARAM)c.h, (LPARAM)hdr);       /* PostThreadMessageW takes the id in the same place */
        break; }
    default: break;
    }
}

/* ---- stream sequencing (engine lock held) */
static uint64_t frames_per_tick(const midi_dev *d)          /* 48.16 */
{
    if (d->timediv & 0x8000) {
        uint32_t fps = (uint32_t)-(int8_t)(d->timediv >> 8), tpf = d->timediv & 0xff;
        if (fps == 29) fps = 30;
        return fps && tpf ? ((uint64_t)RATE << 16) / (fps * tpf) : 1u << 16;
    }
    return d->timediv ? (((uint64_t)RATE * d->tempo) << 16) / (1000000ull * d->timediv) : 1u << 16;
}

static void queue_note(midi_dev *d, UINT msg, MIDIHDR *hdr)
{
    d->pending[d->npending].msg = msg;
    d->pending[d->npending++].hdr = hdr;
}

static void finish_head(midi_dev *d)
{
    MIDIHDR *h = d->q[d->head];
    h->dwFlags = (h->dwFlags & ~(DWORD)MHDR_INQUEUE) | MHDR_DONE;
    queue_note(d, MOM_DONE, h);
    d->head = (d->head + 1) % STREAM_QMAX;
    --d->count;
    d->offset = 0;
}

/* One event of the buffer: DWORD delta, DWORD stream id, DWORD event [, parameters]. */
static uint32_t stream_source(void *ctx, uint32_t max)
{
    midi_dev *d = ctx;
    uint32_t budget = 1024;                     /* events per call: a buffer of zero-delta events cannot stall audio */
    while (d->count && d->npending + 2 <= PENDING_MAX - STREAM_QMAX && budget--) {
        MIDIHDR *h = d->q[d->head];
        const BYTE *p = (const BYTE *)h->lpData;
        uint32_t end = h->dwBytesRecorded <= h->dwBufferLength ? h->dwBytesRecorded : h->dwBufferLength;
        uint32_t delta, event, type, len, size;
        if (d->offset > end || end - d->offset < 12) { finish_head(d); d->have_event = 0; continue; }
        memcpy(&delta, p + d->offset, 4);
        memcpy(&event, p + d->offset + 8, 4);
        if (!d->have_event) {
            uint64_t add = frames_per_tick(d);
            add = delta && add > ((uint64_t)RATE * 3600 << 16) / delta ? (uint64_t)RATE * 3600 << 16 : add * delta;
            d->countdown += add;
            d->have_event = 1;
        }
        if (d->countdown >= (1u << 16)) {
            uint64_t n = d->countdown >> 16;
            if (n > max) n = max;
            d->countdown -= n << 16;
            return (uint32_t)n;
        }
        type = (event >> 24) & 0xbf;            /* without MEVT_F_CALLBACK */
        len = type & 0x80 ? event & 0xffffff : 0;
        size = 12 + ((len + 3) & ~3u);
        if (len > end - d->offset - 12) { finish_head(d); d->have_event = 0; continue; }     /* truncated event */
        if (type == MEVT_SHORTMSG) shz_engine_message(d->engine, event & 0xffffff);
        else if (type == MEVT_TEMPO) d->tempo = event & 0xffffff;
        else if (type == MEVT_LONGMSG && len && p[d->offset + 12] == 0xf0) shz_engine_sysex(d->engine, p + d->offset + 12, len);
        d->ticks += delta;
        h->dwOffset = d->offset;
        if (event & 0x40000000u) queue_note(d, MOM_POSITIONCB, h);
        d->offset += size;
        d->have_event = 0;
        if (d->offset >= end) finish_head(d);
    }
    return max;
}

static int stream_busy(void *ctx) { midi_dev *d = ctx; return d->count || d->npending; }

static void stream_after(void *ctx)
{
    midi_dev *d = ctx;
    struct { UINT msg; MIDIHDR *hdr; } out[PENDING_MAX];
    uint32_t i, n;
    callee c;
    EnterCriticalSection(&d->engine->lock);
    n = d->npending;
    memcpy(out, d->pending, n * sizeof out[0]);
    d->npending = 0;
    c = callee_of(d);
    LeaveCriticalSection(&d->engine->lock);
    for (i = 0; i < n; ++i) notify(c, out[i].msg, out[i].hdr);
}

/* ---- opening and closing */
static MMRESULT dev_open(HMIDIOUT *out, DWORD_PTR cb, DWORD_PTR inst, DWORD cbtype, int stream)
{
    unsigned slot;
    midi_dev *d;
    shz_engine *e;
    callee c;
    if (cbtype == CALLBACK_WINDOW && !GetModuleHandleW(L"user32.dll")) return MMSYSERR_NOTSUPPORTED;
    if (cbtype != CALLBACK_NULL && !cb) return MMSYSERR_INVALPARAM;
    e = shz_engine_create();
    if (!e) return MMSYSERR_NOMEM;
    EnterCriticalSection(&g_ml);
    for (slot = 0; slot < MIDI_SLOTS && g_md[slot].used; ++slot) ;
    if (slot == MIDI_SLOTS) { LeaveCriticalSection(&g_ml); shz_engine_destroy(e); return MMSYSERR_ALLOCATED; }
    d = &g_md[slot];
    memset(d, 0, sizeof *d);
    d->used = 1; d->stream = stream; d->engine = e;
    d->gen = g_gen++; if (g_gen > 0xffffff) g_gen = 1;
    d->cbtype = cbtype; d->cb = cb; d->inst = inst;
    d->timediv = 96; d->tempo = 500000;
    e->volume = g_volume;
    e->ctx = d;
    if (stream) { e->source = stream_source; e->busy = stream_busy; e->after = stream_after; e->paused = 1; }
    *out = enc(slot, d->gen);
    c = callee_of(d);
    LeaveCriticalSection(&g_ml);
    shz_engine_start(e);
    notify(c, MOM_OPEN, 0);
    return MMSYSERR_NOERROR;
}

static MMRESULT dev_close(const void *h, int stream_only)
{
    midi_dev *d;
    shz_engine *e;
    callee c;
    uint32_t i;
    EnterCriticalSection(&g_ml);
    d = lookup(h);
    if (!d || (stream_only && !d->stream)) { LeaveCriticalSection(&g_ml); return MMSYSERR_INVALHANDLE; }
    e = d->engine;
    if (shz_engine_in_thread(e)) { LeaveCriticalSection(&g_ml); return MMSYSERR_HANDLEBUSY; }
    EnterCriticalSection(&e->lock);
    if (d->count) { LeaveCriticalSection(&e->lock); LeaveCriticalSection(&g_ml); return MIDIERR_STILLPLAYING; }
    c = callee_of(d);
    d->closing = 1;                              /* no new calls reach it; the slot stays taken until the thread is gone */
    LeaveCriticalSection(&e->lock);
    LeaveCriticalSection(&g_ml);
    shz_engine_stop(e);
    for (i = 0; i < d->npending; ++i) notify(c, d->pending[i].msg, d->pending[i].hdr);
    shz_engine_destroy(e);
    EnterCriticalSection(&g_ml);
    d->used = 0;
    LeaveCriticalSection(&g_ml);
    notify(c, MOM_CLOSE, 0);
    return MMSYSERR_NOERROR;
}

/* ---------------------------------------------------------------- midiOut API */
/* Device ids: the synthesizer first (when there is one), then the USB output ports. */
static uint32_t synth_count(void) { return shz_midi_present() ? 1u : 0u; }

DLLAPI UINT WINAPI midiOutGetNumDevs(void) { return synth_count() + shz_port_out_count(); }

static int known_handle(const void *h)
{
    int ok;
    EnterCriticalSection(&g_ml);
    ok = lookup(h) != 0;
    LeaveCriticalSection(&g_ml);
    return ok;
}

static MMRESULT out_caps(UINT_PTR id, void *out, UINT cb, int wide)
{
    static const char name[] = "Shizuku GM Synthesizer";
    MIDIOUTCAPSW w;
    MIDIOUTCAPSA a;
    unsigned i;
    if (!out || !cb) return MMSYSERR_INVALPARAM;
    if (id > 0xff && shz_port_out_is((const void *)id)) return shz_port_out_caps(0, (const void *)id, out, cb, wide);
    if (!known_handle((const void *)id)) {
        const uint32_t synths = synth_count();
        if (id == (UINT_PTR)MIDI_MAPPER) { if (!synths) return shz_port_out_count() ? shz_port_out_caps(0, 0, out, cb, wide) : MMSYSERR_NODRIVER; }
        else if (id >= synths) return id - synths < 0x10000 ? shz_port_out_caps((uint32_t)(id - synths), 0, out, cb, wide) : MMSYSERR_BADDEVICEID;
    }
    memset(&w, 0, sizeof w);
    memset(&a, 0, sizeof a);
    w.vDriverVersion = a.vDriverVersion = 0x0100;
    w.wTechnology = a.wTechnology = MOD_SWSYNTH;
    w.wVoices = a.wVoices = 192; w.wNotes = a.wNotes = 192;
    w.wChannelMask = a.wChannelMask = 0xffff;
    w.dwSupport = a.dwSupport = MIDICAPS_VOLUME | MIDICAPS_LRVOLUME | MIDICAPS_STREAM;
    for (i = 0; name[i]; ++i) { w.szPname[i] = (WCHAR)name[i]; a.szPname[i] = name[i]; }
    if (wide) memcpy(out, &w, cb < sizeof w ? cb : sizeof w);
    else memcpy(out, &a, cb < sizeof a ? cb : sizeof a);
    return MMSYSERR_NOERROR;
}
DLLAPI MMRESULT WINAPI midiOutGetDevCapsW(UINT_PTR id, LPMIDIOUTCAPSW caps, UINT cb) { return out_caps(id, caps, cb, 1); }
DLLAPI MMRESULT WINAPI midiOutGetDevCapsA(UINT_PTR id, LPMIDIOUTCAPSA caps, UINT cb) { return out_caps(id, caps, cb, 0); }

DLLAPI MMRESULT WINAPI midiOutOpen(LPHMIDIOUT phmo, UINT id, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!phmo) return MMSYSERR_INVALPARAM;
    if (flags & ~(DWORD)(CALLBACK_TYPEMASK | MIDI_IO_STATUS)) return MMSYSERR_INVALFLAG;
    *phmo = 0;
    {
        const uint32_t synths = synth_count();
        if (synths && (id == 0 || id == MIDI_MAPPER)) return dev_open(phmo, cb, inst, flags & CALLBACK_TYPEMASK, 0);
        if (!synths && id == MIDI_MAPPER)
            return shz_port_out_count() ? shz_port_out_open(phmo, 0, cb, inst, flags & CALLBACK_TYPEMASK) : MIDIERR_NODEVICE;
        return shz_port_out_open(phmo, id - synths, cb, inst, flags & CALLBACK_TYPEMASK);
    }
}

DLLAPI MMRESULT WINAPI midiOutClose(HMIDIOUT h) { return shz_port_out_is(h) ? shz_port_out_close(h) : dev_close(h, 0); }

DLLAPI MMRESULT WINAPI midiOutShortMsg(HMIDIOUT h, DWORD msg)
{
    midi_dev *d = acquire(h);
    if (!d) return shz_port_out_is(h) ? shz_port_out_short(h, msg) : MMSYSERR_INVALHANDLE;
    if (msg & 0x80) d->running = (uint8_t)msg;
    else msg = d->running | msg << 8;           /* running status */
    if ((msg & 0xff) >= 0x80 && (msg & 0xff) < 0xf0) {
        shz_engine_message(d->engine, msg);
        shz_engine_poke(d->engine);
    }
    release(d);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutPrepareHeader(HMIDIOUT h, LPMIDIHDR hdr, UINT cb)
{
    if (!known_handle(h) && !shz_port_out_is(h)) return MMSYSERR_INVALHANDLE;
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData) return MMSYSERR_INVALPARAM;
    hdr->dwFlags = (hdr->dwFlags & ~(DWORD)MHDR_DONE) | MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutUnprepareHeader(HMIDIOUT h, LPMIDIHDR hdr, UINT cb)
{
    if (!known_handle(h) && !shz_port_out_is(h)) return MMSYSERR_INVALHANDLE;
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset)) return MMSYSERR_INVALPARAM;
    if (hdr->dwFlags & MHDR_INQUEUE) return MIDIERR_STILLPLAYING;
    hdr->dwFlags &= ~(DWORD)MHDR_PREPARED;
    return MMSYSERR_NOERROR;
}

/* Data bytes after a status byte. */
static uint32_t data_bytes(uint8_t status) { return status >= 0xc0 && status < 0xe0 ? 1u : 2u; }

DLLAPI MMRESULT WINAPI midiOutLongMsg(HMIDIOUT h, LPMIDIHDR hdr, UINT cb)
{
    midi_dev *d;
    const BYTE *p;
    uint32_t n, i = 0;
    callee c;
    if (shz_port_out_is(h)) return shz_port_out_long(h, hdr, cb);
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData) return known_handle(h) ? MMSYSERR_INVALPARAM : MMSYSERR_INVALHANDLE;
    d = acquire(h);
    if (!d) return MMSYSERR_INVALHANDLE;
    if (!(hdr->dwFlags & MHDR_PREPARED)) { release(d); return MIDIERR_UNPREPARED; }
    if (hdr->dwFlags & MHDR_INQUEUE) { release(d); return MIDIERR_STILLPLAYING; }
    p = (const BYTE *)hdr->lpData;
    n = hdr->dwBufferLength;
    while (i < n) {
        if (p[i] == 0xf0) {
            uint32_t end = i + 1;
            while (end < n && p[end] != 0xf7) ++end;
            if (end < n) shz_engine_sysex(d->engine, p + i, end + 1 - i);
            i = end + 1;
            d->running = 0;
        } else {
            uint8_t status = p[i] & 0x80 ? p[i++] : d->running;
            uint32_t k = data_bytes(status);
            if (status < 0x80 || status >= 0xf0 || n - i < k) { ++i; continue; }
            d->running = status;
            shz_engine_message(d->engine, status | (uint32_t)p[i] << 8 | (k > 1 ? (uint32_t)p[i + 1] << 16 : 0));
            i += k;
        }
    }
    shz_engine_poke(d->engine);
    hdr->dwFlags |= MHDR_DONE;
    c = callee_of(d);
    release(d);
    notify(c, MOM_DONE, hdr);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutReset(HMIDIOUT h)
{
    midi_dev *d = acquire(h);
    if (!d) return shz_port_out_is(h) ? shz_port_out_reset(h) : MMSYSERR_INVALHANDLE;
    while (d->count && d->npending < PENDING_MAX) finish_head(d);
    d->have_event = 0; d->countdown = 0; d->running = 0;
    shz_engine_notes_off(d->engine);
    shz_engine_reset(d->engine);
    shz_engine_poke(d->engine);
    release(d);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutSetVolume(HMIDIOUT h, DWORD volume)
{
    midi_dev *d = acquire(h);
    if (d) {
        d->engine->volume = volume;
        shz_engine_poke(d->engine);
        release(d);
        return MMSYSERR_NOERROR;
    }
    if (shz_port_out_is(h)) return MMSYSERR_NOTSUPPORTED;
    if (!shz_midi_present() || ((UINT_PTR)h != 0 && (UINT_PTR)h != (UINT_PTR)MIDI_MAPPER)) return MMSYSERR_INVALHANDLE;
    g_volume = volume;                          /* by device id: this program's devices */
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutGetVolume(HMIDIOUT h, LPDWORD volume)
{
    midi_dev *d;
    if (!volume) return MMSYSERR_INVALPARAM;
    d = acquire(h);
    if (d) { *volume = d->engine->volume; release(d); return MMSYSERR_NOERROR; }
    if (shz_port_out_is(h)) return MMSYSERR_NOTSUPPORTED;
    if (!shz_midi_present() || ((UINT_PTR)h != 0 && (UINT_PTR)h != (UINT_PTR)MIDI_MAPPER)) return MMSYSERR_INVALHANDLE;
    *volume = g_volume;
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiOutGetID(HMIDIOUT h, LPUINT id)
{
    if (!id) return MMSYSERR_INVALPARAM;
    if (shz_port_out_is(h)) {
        uint32_t index = 0;
        const MMRESULT mr = shz_port_out_index(h, &index);
        if (!mr) *id = synth_count() + index;
        return mr;
    }
    if (!known_handle(h)) return MMSYSERR_INVALHANDLE;
    *id = 0;
    return MMSYSERR_NOERROR;
}

/* ---------------------------------------------------------------- midiStream API */
DLLAPI MMRESULT WINAPI midiStreamOpen(LPHMIDISTRM phms, LPUINT pid, DWORD count, DWORD_PTR cb, DWORD_PTR inst, DWORD flags)
{
    if (!phms || !pid || count != 1) return MMSYSERR_INVALPARAM;
    if (flags & ~(DWORD)(CALLBACK_TYPEMASK | MIDI_IO_STATUS)) return MMSYSERR_INVALFLAG;
    *phms = 0;
    if (!shz_midi_present()) return MMSYSERR_BADDEVICEID;
    if (*pid != 0 && *pid != MIDI_MAPPER) return MMSYSERR_BADDEVICEID;
    return dev_open((HMIDIOUT *)phms, cb, inst, flags & CALLBACK_TYPEMASK, 1);
}

DLLAPI MMRESULT WINAPI midiStreamClose(HMIDISTRM h) { return dev_close(h, 1); }

static midi_dev *acquire_stream(HMIDISTRM h)
{
    midi_dev *d = acquire(h);
    if (d && !d->stream) { release(d); return 0; }
    return d;
}

DLLAPI MMRESULT WINAPI midiStreamProperty(HMIDISTRM h, LPBYTE data, DWORD prop)
{
    midi_dev *d = acquire_stream(h);
    DWORD *v = (DWORD *)data;                   /* MIDIPROPTIMEDIV / MIDIPROPTEMPO: { cbStruct, value } */
    MMRESULT r = MMSYSERR_NOERROR;
    if (!d) return MMSYSERR_INVALHANDLE;
    if (!data || v[0] < 8 || ((prop & MIDIPROP_SET) != 0) == ((prop & MIDIPROP_GET) != 0)) r = MMSYSERR_INVALPARAM;
    else if (prop & MIDIPROP_TIMEDIV) {
        if (prop & MIDIPROP_GET) v[1] = d->timediv;
        else if (!(v[1] & 0xffff)) r = MMSYSERR_INVALPARAM;
        else d->timediv = v[1] & 0xffff;
    } else if (prop & MIDIPROP_TEMPO) {
        if (prop & MIDIPROP_GET) v[1] = d->tempo;
        else d->tempo = v[1] & 0xffffff;
    } else r = MMSYSERR_INVALPARAM;
    release(d);
    return r;
}

DLLAPI MMRESULT WINAPI midiStreamOut(HMIDISTRM h, LPMIDIHDR hdr, UINT cb)
{
    midi_dev *d = acquire_stream(h);
    MMRESULT r = MMSYSERR_NOERROR;
    if (!d) return MMSYSERR_INVALHANDLE;
    if (!hdr || cb < offsetof(MIDIHDR, dwOffset) || !hdr->lpData || hdr->dwBytesRecorded > hdr->dwBufferLength) r = MMSYSERR_INVALPARAM;
    else if (!(hdr->dwFlags & MHDR_PREPARED)) r = MIDIERR_UNPREPARED;
    else if (hdr->dwFlags & MHDR_INQUEUE) r = MIDIERR_STILLPLAYING;
    else if (d->count == STREAM_QMAX) r = MMSYSERR_NOMEM;
    else {
        hdr->dwFlags = (hdr->dwFlags & ~(DWORD)MHDR_DONE) | MHDR_INQUEUE;
        d->q[(d->head + d->count++) % STREAM_QMAX] = hdr;
        shz_engine_poke(d->engine);
    }
    release(d);
    return r;
}

DLLAPI MMRESULT WINAPI midiStreamRestart(HMIDISTRM h)
{
    midi_dev *d = acquire_stream(h);
    if (!d) return MMSYSERR_INVALHANDLE;
    d->engine->paused = 0;
    shz_engine_poke(d->engine);
    release(d);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiStreamPause(HMIDISTRM h)
{
    midi_dev *d = acquire_stream(h);
    if (!d) return MMSYSERR_INVALHANDLE;
    d->engine->paused = 1;
    shz_engine_poke(d->engine);
    release(d);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiStreamStop(HMIDISTRM h)
{
    midi_dev *d = acquire_stream(h);
    if (!d) return MMSYSERR_INVALHANDLE;
    while (d->count && d->npending < PENDING_MAX) finish_head(d);
    d->have_event = 0; d->countdown = 0; d->ticks = 0;
    d->start_frame = d->engine->rendered;
    d->engine->paused = 1;
    shz_engine_notes_off(d->engine);
    shz_engine_poke(d->engine);
    release(d);
    return MMSYSERR_NOERROR;
}

DLLAPI MMRESULT WINAPI midiStreamPosition(HMIDISTRM h, LPMMTIME t, UINT cb)
{
    midi_dev *d = acquire_stream(h);
    uint64_t frames, ms;
    if (!d) return MMSYSERR_INVALHANDLE;
    if (!t || cb < sizeof *t) { release(d); return MMSYSERR_INVALPARAM; }
    /* frames heard since the last stop: rendered minus what is still queued in the audio stream */
    frames = d->engine->rendered - d->start_frame;
    { uint64_t queued = d->engine->written - d->engine->played; frames = frames > queued ? frames - queued : 0; }
    ms = frames * 1000 / RATE;
    switch (t->wType) {
    case TIME_TICKS: t->u.ticks = (DWORD)d->ticks; break;
    case TIME_MIDI:
        t->u.midi.songptrpos = (DWORD)(d->timediv & 0x8000 || !d->timediv ? 0 : d->ticks * 4 / d->timediv);
        break;
    default: t->wType = TIME_MS; t->u.ms = (DWORD)ms; break;
    }
    release(d);
    return MMSYSERR_NOERROR;
}

void shz_midi_attach(void) { InitializeCriticalSection(&g_ml); shz_midiport_attach(); }

/* FreeLibrary: every open device has a render thread holding a loader reference, so none can be open here. */
void shz_midi_detach(void) { }
