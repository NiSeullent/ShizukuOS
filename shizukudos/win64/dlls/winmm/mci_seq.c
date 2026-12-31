/* SPDX-License-Identifier: GPL-2.0-only
 * The MCI "sequencer" device (.mid, .midi, .rmi) behind mci.c: the file is read by smf.c and played on the software
 * synthesizer through the engine in midi.c. */
#include "nt.h"
#include <string.h>
#define _WINMM_
#include <mmsystem.h>
#include "mci.h"
#include "midi.h"
#include "../../midi/smf.h"

typedef struct {
    shz_engine *e;
    smf_song song;
    uint8_t *file;
    uint32_t next;                      /* event */
    uint32_t base_ms, end_ms;           /* song time playing started at, and stops at */
    uint64_t start_frame;               /* e->rendered when playing started */
    int playing, paused, muted;
    int released;                       /* everything up to end_ms has been rendered and the keys let go */
    uint32_t stop_ms;                   /* position while not playing */
    DWORD format, volume;               /* volume 0..1000 */
} sequence;

static void *take(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
static void give_back(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static void apply(sequence *q, const smf_event *ev)
{
    if (ev->status == SMF_TEMPO) return;                    /* already in the event times */
    if (ev->status == SMF_SYSEX) {
        uint8_t head[64];
        if (!ev->len || ev->len >= sizeof head) return;     /* resets and volume are short; sample dumps are ignored */
        head[0] = 0xf0;
        memcpy(head + 1, q->file + ev->data, ev->len);
        shz_engine_sysex(q->e, head, ev->len + 1);
    } else if (ev->status >= 0x80 && ev->status < 0xf0)
        shz_engine_message(q->e, ev->status | (uint32_t)ev->d1 << 8 | (uint32_t)ev->d2 << 16);
}

/* engine lock held */
static uint32_t source(void *ctx, uint32_t max)
{
    sequence *q = ctx;
    uint64_t done, next;
    if (!q->playing) return max;
    done = q->e->rendered - q->start_frame;
    for (;;) {
        uint32_t ms = q->next < q->song.count ? q->song.ev[q->next].ms : q->song.length_ms;
        if (ms >= q->end_ms || q->next >= q->song.count) break;
        next = (uint64_t)(ms - q->base_ms) * 48u;
        if (next > done) return next - done < max ? (uint32_t)(next - done) : max;
        apply(q, &q->song.ev[q->next++]);
    }
    next = (uint64_t)(q->end_ms - q->base_ms) * 48u;
    if (next > done) return next - done < max ? (uint32_t)(next - done) : max;
    if (!q->released) { shz_engine_notes_off(q->e); q->released = 1; }
    return max;                                             /* past the end: the tail rings out */
}

static int busy(void *ctx) { sequence *q = ctx; return q->playing && !q->released; }

/* engine lock held: the song time being heard */
static uint32_t now(sequence *q)
{
    uint64_t frames, queued;
    uint32_t ms;
    if (!q->playing) return q->stop_ms;
    frames = q->e->rendered - q->start_frame;
    queued = q->e->written - q->e->played;
    frames = frames > queued ? frames - queued : 0;
    ms = q->base_ms + (uint32_t)(frames / 48u);
    if (ms >= q->end_ms) {                                  /* heard to the end: stopped there */
        q->playing = 0;
        q->stop_ms = q->end_ms;
        if (!q->released) { shz_engine_notes_off(q->e); q->released = 1; }
        return q->stop_ms;
    }
    return ms;
}

static uint32_t to_ms(const sequence *q, DWORD v)
{
    if (q->format == MCI_SEQ_FORMAT_SONGPTR && q->song.division)
        v = smf_tick_to_ms(&q->song, v > 0xffffffu ? 0xffffffffu : v * q->song.division / 4u);
    return v > q->song.length_ms ? q->song.length_ms : v;
}

static DWORD from_ms(const sequence *q, uint32_t ms)
{
    if (q->format == MCI_SEQ_FORMAT_SONGPTR && q->song.division)
        return (DWORD)((uint64_t)smf_ms_to_tick(&q->song, ms) * 4u / q->song.division);
    return ms;
}

/* engine lock held: every channel as it would be at `ms`, without the notes */
static void chase(sequence *q, uint32_t ms)
{
    shz_engine_reset(q->e);
    for (q->next = 0; q->next < q->song.count && q->song.ev[q->next].ms < ms; ++q->next) {
        const smf_event *ev = &q->song.ev[q->next];
        const uint8_t kind = ev->status & 0xf0;
        if (kind != 0x80 && kind != 0x90) apply(q, ev);
    }
}

static MCIERROR seq_open(const WCHAR *element, void **instance)
{
    sequence *q;
    HANDLE f;
    LARGE_INTEGER size;
    DWORD got = 0;
    int bad;
    if (!shz_midi_present()) return MCIERR_CANNOT_LOAD_DRIVER;
    f = CreateFileW(element, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return MCIERR_FILE_NOT_FOUND;
    q = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *q);
    if (!q || !GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > SMF_MAX_BYTES ||
        !(q->file = take((size_t)size.QuadPart))) {
        CloseHandle(f);
        give_back(q);
        return MCIERR_INVALID_FILE;
    }
    bad = !ReadFile(f, q->file, (DWORD)size.QuadPart, &got, 0) || got != (DWORD)size.QuadPart ||
          smf_parse(q->file, got, &q->song, take, give_back);
    CloseHandle(f);
    if (!bad) q->e = shz_engine_create();
    if (bad || !q->e) {
        smf_free(&q->song, give_back);
        give_back(q->file);
        give_back(q);
        return bad ? MCIERR_INVALID_FILE : MCIERR_OUT_OF_MEMORY;
    }
    q->format = MCI_FORMAT_MILLISECONDS;
    q->volume = 1000;
    q->e->ctx = q;
    q->e->source = source;
    q->e->busy = busy;
    shz_engine_start(q->e);
    *instance = q;
    return 0;
}

static void seq_close(void *instance)
{
    sequence *q = instance;
    shz_engine_destroy(q->e);
    smf_free(&q->song, give_back);
    give_back(q->file);
    give_back(q);
}

static MCIERROR seq_play(void *instance, DWORD from, DWORD to)
{
    sequence *q = instance;
    uint32_t start, end;
    EnterCriticalSection(&q->e->lock);
    start = from != MCI_POS_NONE ? to_ms(q, from) : now(q);
    end = to != MCI_POS_NONE ? to_ms(q, to) : q->song.length_ms;
    if (from == MCI_POS_NONE && !q->playing && start >= q->song.length_ms) start = 0;
    if (end < start) { LeaveCriticalSection(&q->e->lock); return MCIERR_OUTOFRANGE; }
    chase(q, start);
    q->base_ms = start;
    q->end_ms = end;
    q->start_frame = q->e->rendered;
    q->playing = 1;
    q->paused = 0;
    q->released = 0;
    q->e->paused = 0;
    shz_engine_poke(q->e);
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

/* engine lock held */
static void halt(sequence *q, uint32_t at)
{
    q->playing = 0;
    q->paused = 0;
    q->stop_ms = at;
    q->e->paused = 0;
    shz_engine_notes_off(q->e);
    shz_engine_reset(q->e);
    shz_engine_poke(q->e);
}

static MCIERROR seq_stop(void *instance)
{
    sequence *q = instance;
    EnterCriticalSection(&q->e->lock);
    halt(q, now(q));
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

static MCIERROR seq_pause(void *instance)
{
    sequence *q = instance;
    EnterCriticalSection(&q->e->lock);
    if (q->playing) { q->paused = 1; q->e->paused = 1; shz_engine_poke(q->e); }
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

static MCIERROR seq_resume(void *instance)
{
    sequence *q = instance;
    EnterCriticalSection(&q->e->lock);
    if (q->paused) { q->paused = 0; q->e->paused = 0; shz_engine_poke(q->e); }
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

static MCIERROR seq_seek(void *instance, DWORD to)
{
    sequence *q = instance;
    EnterCriticalSection(&q->e->lock);
    halt(q, to_ms(q, to));
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

static DWORD seq_position(void *instance)
{
    sequence *q = instance;
    DWORD v;
    EnterCriticalSection(&q->e->lock);
    v = from_ms(q, now(q));
    LeaveCriticalSection(&q->e->lock);
    return v;
}

static DWORD seq_length(void *instance) { sequence *q = instance; return from_ms(q, q->song.length_ms); }

static DWORD seq_mode(void *instance)
{
    sequence *q = instance;
    DWORD mode;
    EnterCriticalSection(&q->e->lock);
    now(q);                                                  /* notices the end */
    mode = q->paused ? MCI_MODE_PAUSE : q->playing ? MCI_MODE_PLAY : MCI_MODE_STOP;
    LeaveCriticalSection(&q->e->lock);
    return mode;
}

static MCIERROR seq_set_time_format(void *instance, DWORD format)
{
    sequence *q = instance;
    if (format != MCI_FORMAT_MILLISECONDS && format != MCI_SEQ_FORMAT_SONGPTR) return MCIERR_BAD_TIME_FORMAT;
    if (format == MCI_SEQ_FORMAT_SONGPTR && !q->song.division) return MCIERR_BAD_TIME_FORMAT;
    q->format = format;
    return 0;
}

static MCIERROR seq_set_volume(void *instance, DWORD volume, BOOL muted)
{
    sequence *q = instance;
    DWORD half;
    if (volume > 1000) return MCIERR_OUTOFRANGE;
    EnterCriticalSection(&q->e->lock);
    q->volume = volume;
    q->muted = muted;
    half = muted ? 0 : (volume * 0xffffu + 500u) / 1000u;
    q->e->volume = half | half << 16;
    shz_engine_poke(q->e);
    LeaveCriticalSection(&q->e->lock);
    return 0;
}

static DWORD seq_volume(void *instance) { return ((sequence *)instance)->volume; }

static const WCHAR *const extensions[] = { L".mid", L".midi", L".rmi", NULL };

const mci_driver shz_mci_sequencer = {
    L"sequencer", MCI_DEVTYPE_SEQUENCER, extensions,
    seq_open, seq_close, seq_play, seq_stop, seq_pause, seq_resume, seq_seek, seq_position, seq_length, seq_mode,
    seq_set_time_format, seq_set_volume, seq_volume, NULL, NULL, NULL,
};
