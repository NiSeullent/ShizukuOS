/* SPDX-License-Identifier: GPL-2.0-only
 * SHZAUDIO.EXE - the ShizukuOS audio service. It owns the one Core playback stream (NtShzSound) and mixes every program's
 * audio into it: per-stream format conversion and resampling, stream and per-program volume, a limiter, and external output
 * devices (Bluetooth). Clients talk to it through shared memory (audio/shza_proto.h, audio/shza_client.c), start it on
 * demand and restart it if it dies; it exits after ten idle seconds. */
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "../../audio/shza_proto.h"
#include "../../audio/shza_mix.c"
#include "../../audio/shza_fx.c"
#include "../../audio/shza_profile.c"
#include "../../../abi/shz_audio.h"

long NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);

#define BLOCK 480u                              /* 10 ms at 48 kHz; fits one Core descriptor */
#define HIST (SHZA_TAPS / 2u)
#define IN_CAP 8192u
#define MAX_STEP 16.0
#define SEGS 96u
#define QUEUE_MIN 4u                            /* blocks kept at the device */
#define QUEUE_MAX 16u
#define IDLE_DEVICE_MS 3000u
#define IDLE_EXIT_MS 10000u

typedef struct { uint64_t start; uint32_t len; double src0, src1; } segment;

typedef struct {
    int used;
    uint32_t pid, serial;
    HANDLE map, event, proc;
    shza_stream_hdr *h;
    const uint8_t *data;
    uint32_t ring, block, format, channels, rate, session;
    shza_filter filter;
    uint32_t ch;                                /* channels kept in in[]: 2, or 8 for multichannel sources */
    float in[IN_CAP * SHZA_BUS];
    uint32_t in_count;
    double pos;                                 /* next output time in in[] */
    uint64_t src_read;                          /* source frames taken from the ring since reset */
    float gain_l, gain_r;
    int started, fed;                           /* fed: it was audible in the last block */
    segment seg[SEGS];
    uint32_t seg_head, seg_count;
    double played;
} stream_t;

typedef struct {
    int used;
    uint32_t pid, serial;
    HANDLE map, event, proc;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t ring;
} output_t;

static shza_control *ctl;
static HANDLE g_lock, g_wake;
static stream_t *streams[SHZA_MAX_STREAMS];
static output_t outputs[SHZA_MAX_OUTPUTS];

/* the sink currently in use */
static uint32_t sink_id;                        /* 0 = Core device, else external output index + 1 */
static uint64_t dev_handle;
static uint64_t sink_written, sink_played;      /* frames since the sink was opened */
static uint32_t sink_queued;                    /* blocks not yet consumed */
static uint32_t queue_target = QUEUE_MIN;
static uint64_t cookie;
static float limiter_gain = 1.0f;
static shza_fx fx, fx_old;                      /* fx_old: the previous settings, faded out over one block */
static uint32_t fx_seen;
static int fx_fading;

/* ---------------------------------------------------------------- sound processing settings */
static const uint16_t speakers_name[SHZA_NAME_CHARS] = { 'S', 'p', 'e', 'a', 'k', 'e', 'r', 's', 0 };

/* lock held: the settings saved for the output now in use */
static void load_profile(void)
{
    shza_fx_params p;
    shza_fx_defaults(&p);
    shza_profile_load(sink_id ? ctl->outputs[sink_id - 1].name : speakers_name, &p);
    ctl->fx = p;
    SHZA_STORE(&ctl->fx_seq, ctl->fx_seq + 1u);
}

static void apply_fx(void)
{
    const uint32_t seq = SHZA_LOAD(&ctl->fx_seq);
    shza_fx_params p;
    if (seq == fx_seen) return;
    fx_seen = seq;
    p = ctl->fx;
    if (p.size != sizeof p) shza_fx_defaults(&p);
    fx_old = fx;
    fx_fading = fx.p.size != 0;
    shza_fx_set(&fx, &p);
}

/* ---------------------------------------------------------------- Core device */
static long core(ULONG op, void *in, ULONG in_len, void *out, ULONG out_len)
{
    ULONG ret = 0;
    return NtShzSound(op, in, in_len, out, out_len, &ret);
}

static int device_open(void)
{
    shz_snd_open_in in;
    shz_snd_open_out out;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.size = sizeof in; in.channels = 2; in.bits = 16; in.rate = SHZA_DEVICE_RATE;
    in.volume_left = in.volume_right = 0xffff;
    out.size = sizeof out;
    if (core(SHZ_SND_OP_OPEN, &in, sizeof in, &out, sizeof out) < 0 || !out.handle) return 0;
    dev_handle = out.handle;
    return 1;
}

static void device_close(void)
{
    shz_snd_handle_in in;
    if (!dev_handle) return;
    memset(&in, 0, sizeof in);
    in.size = sizeof in; in.handle = dev_handle;
    core(SHZ_SND_OP_CLOSE, &in, sizeof in, 0, 0);
    dev_handle = 0;
}

/* ---------------------------------------------------------------- the sink */
static void positions_reset(void)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_STREAMS; ++i) {
        stream_t *s = streams[i];
        if (!s || !s->used) continue;
        if (s->seg_count) s->played = s->seg[(s->seg_head + s->seg_count - 1) % SEGS].src1;    /* whatever was queued is gone */
        s->seg_head = s->seg_count = 0;
    }
    sink_written = sink_played = 0;
    sink_queued = 0;
}

static void sink_close(void)
{
    if (!sink_id) device_close();
    positions_reset();
}

static int sink_ready(void)
{
    if (sink_id) return outputs[sink_id - 1].used;
    if (dev_handle) return 1;
    if (device_open()) { ctl->device_ok = 1; return 1; }
    ctl->device_ok = 0;
    return 0;
}

/* Learns how much of what was submitted has been consumed. */
static void sink_poll(void)
{
    if (sink_id) {
        output_t *o = &outputs[sink_id - 1];
        uint64_t got, lat;
        if (!o->used) return;
        got = SHZA_LOAD(&o->h->read_bytes) / 4u;
        lat = SHZA_LOAD(&o->h->latency_frames);
        if (lat > SHZA_DEVICE_RATE) lat = SHZA_DEVICE_RATE;
        if (got > sink_written) got = sink_written;
        sink_queued = (uint32_t)((sink_written - got + BLOCK - 1) / BLOCK);
        sink_played = got > lat ? got - lat : 0;
        return;
    }
    if (dev_handle) {
        static shz_snd_status st;
        shz_snd_handle_in in;
        int round;
        memset(&in, 0, sizeof in);
        in.size = sizeof in; in.handle = dev_handle;
        for (round = 0; round < 4; ++round) {                    /* cookies must be drained or writes back up */
            st.size = sizeof st;
            if (core(SHZ_SND_OP_STATUS, &in, sizeof in, &st, sizeof st) < 0 || (st.flags & SHZ_SND_STF_FAULT)) {
                ctl->device_ok = 0;
                sink_close();
                return;
            }
            if (!(st.flags & SHZ_SND_STF_MORE_COOKIES)) break;
        }
        if ((st.flags & SHZ_SND_STF_UNDERRUN) && sink_queued) {
            uint32_t i, playing = 0;
            for (i = 0; i < SHZA_MAX_STREAMS; ++i) if (streams[i] && streams[i]->used && streams[i]->fed) playing = 1;
            if (playing) {                                        /* we were late: keep more queued from now on */
                ++ctl->underruns;
                if (queue_target < QUEUE_MAX) ++queue_target;
            }
        }
        sink_played = st.played_bytes / 4u;
        sink_queued = st.queued_slots;
    }
}

static int sink_write(const int16_t *pcm)
{
    if (sink_id) {
        output_t *o = &outputs[sink_id - 1];
        const uint64_t w = o->h->write_bytes;
        const uint32_t bytes = BLOCK * 4u, at = (uint32_t)(w % o->ring);
        uint32_t first = o->ring - at;
        if (w - SHZA_LOAD(&o->h->read_bytes) + bytes > o->ring) return 0;
        if (first > bytes) first = bytes;
        memcpy(o->data + at, pcm, first);
        memcpy(o->data, (const uint8_t *)pcm + first, bytes - first);
        SHZA_STORE(&o->h->write_bytes, w + bytes);
        SetEvent(o->event);
    } else {
        shz_snd_write_in in;
        shz_snd_write_out out;
        long r;
        memset(&in, 0, sizeof in);
        memset(&out, 0, sizeof out);
        in.size = sizeof in; in.handle = dev_handle;
        in.data = (uint64_t)(ULONG_PTR)pcm; in.length = BLOCK * 4u; in.cookie = ++cookie;
        out.size = sizeof out;
        r = core(SHZ_SND_OP_WRITE, &in, sizeof in, &out, sizeof out);
        if (r < 0 || out.accepted_bytes != BLOCK * 4u) {
            if (r != (long)0x80000011 /* STATUS_DEVICE_BUSY */) { ctl->device_ok = 0; sink_close(); }
            return 0;
        }
    }
    sink_written += BLOCK;
    ++sink_queued;
    return 1;
}

/* ---------------------------------------------------------------- attaching clients */
static void object_name(WCHAR *out, const WCHAR *prefix, uint32_t pid, uint32_t serial)
{
    uint32_t v[2] = { pid, serial }, k;
    unsigned n = 0;
    while (prefix[n]) { out[n] = prefix[n]; ++n; }
    for (k = 0; k < 2; ++k) {
        WCHAR digits[12];
        unsigned d = 0;
        uint32_t x = v[k];
        do { digits[d++] = (WCHAR)(L'0' + x % 10); x /= 10; } while (x);
        if (k) out[n++] = L'.';
        while (d) out[n++] = digits[--d];
    }
    out[n] = 0;
}

static int lock(void)
{
    const DWORD w = WaitForSingleObject(g_lock, 1000);
    return w == WAIT_OBJECT_0 || w == WAIT_ABANDONED;
}

static int process_gone(HANDLE proc) { return proc && WaitForSingleObject(proc, 0) == WAIT_OBJECT_0; }

static void *map_section(const WCHAR *name, HANDLE *map, SIZE_T *size)
{
    MEMORY_BASIC_INFORMATION mi;
    void *v;
    *map = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name);
    if (!*map) return 0;
    v = MapViewOfFile(*map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    if (!v || !VirtualQuery(v, &mi, sizeof mi)) {
        if (v) UnmapViewOfFile(v);
        CloseHandle(*map);
        *map = 0;
        return 0;
    }
    *size = mi.RegionSize;
    return v;
}

static void stream_drop(uint32_t i)
{
    stream_t *s = streams[i];
    if (!s || !s->used) return;
    UnmapViewOfFile(s->h);
    CloseHandle(s->map);
    CloseHandle(s->event);
    if (s->proc) CloseHandle(s->proc);
    s->used = 0;
}

static void stream_rewind(stream_t *s)
{
    memset(s->in, 0, HIST * s->ch * sizeof(float));
    s->in_count = HIST;
    s->pos = HIST;
    s->src_read = 0;
    s->seg_head = s->seg_count = 0;
    s->played = 0;
    s->fed = 0;
}

static int stream_attach(uint32_t i, uint32_t pid, uint32_t serial)
{
    stream_t *s = streams[i];
    WCHAR name[64];
    shza_stream_hdr *h;
    SIZE_T size = 0;
    if (!s) {
        s = streams[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
        if (!s) return 0;
    }
    memset(s, 0, sizeof *s);
    s->pid = pid;
    s->serial = serial;
    s->proc = OpenProcess(SYNCHRONIZE, FALSE, pid);
    object_name(name, SHZA_NAME_STREAM, pid, serial);
    h = map_section(name, &s->map, &size);
    if (!h) goto fail;
    object_name(name, SHZA_NAME_STREAM_EVENT, pid, serial);
    s->event = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, name);
    s->h = h;
    s->format = h->format;
    s->channels = h->channels;
    s->rate = h->rate;
    s->ring = h->ring_bytes;
    s->session = h->session;
    s->block = shza_sample_bytes(s->format) * s->channels;
    s->ch = s->channels > 2 ? SHZA_BUS : 2u;
    if (!s->event || h->size != sizeof *h || h->version != SHZA_VERSION || !s->block || s->channels > 8 ||
        s->rate < 8000 || s->rate > 192000 || h->block_align != s->block || s->ring < s->block || s->ring % s->block ||
        s->ring > SHZA_RING_MAX || (SIZE_T)SHZA_DATA_OFFSET + s->ring > size || s->session >= SHZA_MAX_SESSIONS) goto fail;
    s->data = (const uint8_t *)h + SHZA_DATA_OFFSET;
    stream_rewind(s);
    /* After a restart of this service the client's ring still holds unheard audio; positions carry on from there. */
    s->src_read = SHZA_LOAD(&h->read_bytes) / s->block;
    s->played = (double)SHZA_LOAD(&h->played_frames);
    s->used = 1;
    return 1;
fail:
    if (h) UnmapViewOfFile(h);
    if (s->map) CloseHandle(s->map);
    if (s->event) CloseHandle(s->event);
    if (s->proc) CloseHandle(s->proc);
    s->used = 0;
    return 0;
}

static void output_drop(uint32_t i)
{
    output_t *o = &outputs[i];
    if (!o->used) return;
    if (sink_id == i + 1) { sink_close(); sink_id = 0; }
    UnmapViewOfFile(o->h);
    CloseHandle(o->map);
    CloseHandle(o->event);
    if (o->proc) CloseHandle(o->proc);
    o->used = 0;
}

static int output_attach(uint32_t i, uint32_t pid, uint32_t serial)
{
    output_t *o = &outputs[i];
    WCHAR name[64];
    SIZE_T size = 0;
    memset(o, 0, sizeof *o);
    o->pid = pid;
    o->serial = serial;
    o->proc = OpenProcess(SYNCHRONIZE, FALSE, pid);
    object_name(name, SHZA_NAME_OUTPUT, pid, serial);
    o->h = map_section(name, &o->map, &size);
    if (!o->h) goto fail;
    object_name(name, SHZA_NAME_OUTPUT_EVENT, pid, serial);
    o->event = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, name);
    o->ring = o->h->ring_bytes;
    if (!o->event || o->h->size != sizeof *o->h || o->h->version != SHZA_VERSION || o->ring < BLOCK * 16u || o->ring % 4u ||
        o->ring > SHZA_RING_MAX || (SIZE_T)SHZA_DATA_OFFSET + o->ring > size) goto fail;
    o->data = (uint8_t *)o->h + SHZA_DATA_OFFSET;
    /* start empty: the provider plays what is mixed from now on */
    SHZA_STORE(&o->h->write_bytes, SHZA_LOAD(&o->h->read_bytes));
    o->used = 1;
    return 1;
fail:
    if (o->h) UnmapViewOfFile(o->h);
    if (o->map) CloseHandle(o->map);
    if (o->event) CloseHandle(o->event);
    if (o->proc) CloseHandle(o->proc);
    return 0;
}

/* Attaches new slots, releases closed ones and those of dead processes. Returns the number of slots in use. */
static uint32_t scan(int check_processes)
{
    uint32_t i, live = 0;
    if (!lock()) return 1;
    for (i = 0; i < SHZA_MAX_STREAMS; ++i) {
        shza_slot *slot = &ctl->streams[i];
        const int32_t st = SHZA_LOAD(&slot->state);
        stream_t *s = streams[i];
        const int same = s && s->used && s->pid == slot->pid && s->serial == slot->serial;
        if (s && s->used && !same) stream_drop(i);
        if (st == SHZA_SLOT_FREE) { stream_drop(i); continue; }
        if (st == SHZA_SLOT_CLOSING) { stream_drop(i); SHZA_STORE(&slot->state, SHZA_SLOT_FREE); continue; }
        if (st != SHZA_SLOT_READY && st != SHZA_SLOT_OPEN) continue;
        if (!streams[i] || !streams[i]->used) {
            if (stream_attach(i, slot->pid, slot->serial)) SHZA_STORE(&slot->state, SHZA_SLOT_OPEN);
            else { SHZA_STORE(&slot->state, SHZA_SLOT_FREE); continue; }
        } else if (check_processes && process_gone(streams[i]->proc)) {
            stream_drop(i);
            SHZA_STORE(&slot->state, SHZA_SLOT_FREE);
            continue;
        }
        ++live;
    }
    for (i = 0; i < SHZA_MAX_OUTPUTS; ++i) {
        shza_slot *slot = &ctl->outputs[i].slot;
        const int32_t st = SHZA_LOAD(&slot->state);
        output_t *o = &outputs[i];
        if (o->used && (o->pid != slot->pid || o->serial != slot->serial)) output_drop(i);
        if (st == SHZA_SLOT_FREE) { output_drop(i); continue; }
        if (st == SHZA_SLOT_CLOSING) { output_drop(i); SHZA_STORE(&slot->state, SHZA_SLOT_FREE); continue; }
        if (st != SHZA_SLOT_READY && st != SHZA_SLOT_OPEN) continue;
        if (!o->used) {
            if (output_attach(i, slot->pid, slot->serial)) SHZA_STORE(&slot->state, SHZA_SLOT_OPEN);
            else { SHZA_STORE(&slot->state, SHZA_SLOT_FREE); continue; }
        } else if (check_processes && process_gone(o->proc)) {
            output_drop(i);
            if (ctl->selected_output == i + 1) ctl->selected_output = 0;
            SHZA_STORE(&slot->state, SHZA_SLOT_FREE);
            continue;
        }
        ++live;
    }
    if (check_processes)                                           /* forget the sessions of programs that ended */
        for (i = 0; i < SHZA_MAX_SESSIONS; ++i) {
            shza_session *se = &ctl->sessions[i];
            HANDLE p;
            uint32_t k, used = 0;
            if (!se->pid) continue;
            p = OpenProcess(SYNCHRONIZE, FALSE, se->pid);
            if (p && !process_gone(p)) { CloseHandle(p); continue; }
            if (p) CloseHandle(p);
            for (k = 0; k < SHZA_MAX_STREAMS; ++k)
                if (ctl->streams[k].state != SHZA_SLOT_FREE && ctl->streams[k].pid == se->pid) used = 1;
            if (!used) { se->pid = 0; se->refs = 0; }
        }
    ReleaseMutex(g_lock);
    return live;
}

/* ---------------------------------------------------------------- mixing */
static uint64_t ring_frames(const stream_t *s)
{
    const uint64_t bytes = SHZA_LOAD(&s->h->write_bytes) - s->h->read_bytes;
    return bytes > s->ring ? 0 : bytes / s->block;
}

static double step_of(const stream_t *s)
{
    double step = (double)s->rate / SHZA_DEVICE_RATE * ((double)SHZA_LOAD(&s->h->rate_scale) / SHZA_UNITY);
    if (step > MAX_STEP) step = MAX_STEP;
    if (step < 1.0 / 64) step = 1.0 / 64;
    return step;
}

/* source frames still to be turned into output */
static double pending(const stream_t *s) { return (double)ring_frames(s) + ((double)s->in_count - s->pos); }

static void handle_reset(stream_t *s)
{
    const uint32_t req = SHZA_LOAD(&s->h->reset_req);
    if (req == s->h->reset_ack) return;
    SHZA_STORE(&s->h->read_bytes, SHZA_LOAD(&s->h->write_bytes));
    stream_rewind(s);
    SHZA_STORE(&s->h->played_frames, 0);
    SHZA_STORE(&s->h->reset_ack, req);
    SetEvent(s->event);
}

static void feed(stream_t *s, uint32_t want)
{
    uint64_t r = s->h->read_bytes;
    uint64_t avail = ring_frames(s);
    uint32_t drop;
    const uint32_t first_needed = (uint32_t)s->pos;
    if (first_needed > HIST) {                                  /* forget what the filter no longer looks at */
        drop = first_needed - HIST;
        if (drop > s->in_count) drop = s->in_count;
        memmove(s->in, s->in + s->ch * drop, (s->in_count - drop) * s->ch * sizeof(float));
        s->in_count -= drop;
        s->pos -= drop;
        want = want > drop ? want - drop : 0;
    }
    if (want > IN_CAP) want = IN_CAP;
    while (avail && s->in_count < want) {
        const uint32_t at = (uint32_t)(r % s->ring);
        uint32_t n = want - s->in_count;
        if (n > avail) n = (uint32_t)avail;
        if (n > (s->ring - at) / s->block) n = (s->ring - at) / s->block;
        if (!n) break;
        shza_convert(s->in + s->ch * s->in_count, s->ch, s->data + at, s->format, s->channels, n);
        s->in_count += n;
        s->src_read += n;
        r += (uint64_t)n * s->block;
        avail -= n;
    }
    SHZA_STORE(&s->h->read_bytes, r);
}

static double source_position(const stream_t *s) { return (double)s->src_read - ((double)s->in_count - s->pos); }

/* One block into the sink. Returns 0 when there is nothing worth sending yet. */
static int mix_block(void)
{
    static float bus[BLOCK * SHZA_BUS], tmp[BLOCK * SHZA_BUS], acc[BLOCK * 2], old[BLOCK * 2];
    static int16_t pcm[BLOCK * 2];
    const int urgent = sink_queued <= 1;
    uint32_t i, any = 0, all_full = 1;
    float peak_l = 0, peak_r = 0;
    int multichannel = 0;

    for (i = 0; i < SHZA_MAX_STREAMS; ++i) {
        stream_t *s = streams[i];
        double have;
        if (!s || !s->used || SHZA_LOAD(&s->h->paused)) continue;
        have = pending(s);
        if (have <= 0.0) continue;
        any = 1;
        if (have < BLOCK * step_of(s) + HIST) all_full = 0;
    }
    if (!any || (!urgent && !all_full) || !sink_ready()) return 0;

    memset(bus, 0, sizeof bus);
    for (i = 0; i < SHZA_MAX_SESSIONS; ++i) ctl->sessions[i].peak = 0;
    for (i = 0; i < SHZA_MAX_STREAMS; ++i) {
        stream_t *s = streams[i];
        double step, src0;
        uint32_t n, want;
        const shza_session *se;
        float gl, gr, peak, master;
        if (!s || !s->used) continue;
        s->fed = 0;
        if (SHZA_LOAD(&s->h->paused) || pending(s) <= 0.0) continue;
        step = step_of(s);
        if (step != s->filter.step) shza_filter_build(&s->filter, step);
        want = (uint32_t)(s->pos + (BLOCK - 1) * step) + HIST + 2u;
        feed(s, want);
        src0 = source_position(s);
        n = shza_resample(&s->filter, s->in, s->ch, s->in_count, &s->pos, step, tmp, BLOCK, urgent && !ring_frames(s));
        if (!n) continue;
        se = &ctl->sessions[s->session];
        master = se->pid == s->pid ? (se->mute ? 0.0f : (float)se->volume / SHZA_UNITY) : 1.0f;
        gl = master * (float)SHZA_LOAD(&s->h->vol_l) / SHZA_UNITY;
        gr = master * (float)SHZA_LOAD(&s->h->vol_r) / SHZA_UNITY;
        if (!s->started) { s->gain_l = gl; s->gain_r = gr; s->started = 1; }
        peak = shza_add(bus, tmp, s->ch, n, s->gain_l, s->gain_r, gl, gr);
        if (s->ch == SHZA_BUS) multichannel = 1;
        s->gain_l = gl;
        s->gain_r = gr;
        s->fed = 1;
        if (se->pid == s->pid) {
            const uint32_t q = peak >= 1.0f ? SHZA_UNITY : (uint32_t)(peak * SHZA_UNITY);
            if (q > se->peak) ctl->sessions[s->session].peak = q;
        }
        if (s->seg_count == SEGS) { s->seg_head = (s->seg_head + 1) % SEGS; --s->seg_count; }
        {
            segment *g = &s->seg[(s->seg_head + s->seg_count) % SEGS];
            g->start = sink_written;
            g->len = n;
            g->src0 = src0;
            g->src1 = source_position(s);
            ++s->seg_count;
        }
    }
    shza_fx_process(&fx, bus, acc, BLOCK, multichannel);
    if (fx_fading) {                                        /* new settings: cross-fade so that nothing clicks */
        shza_fx_process(&fx_old, bus, old, BLOCK, multichannel);
        for (i = 0; i < BLOCK * 2u; ++i) {
            const float t = (float)(i / 2u + 1u) / BLOCK;
            acc[i] = old[i] + (acc[i] - old[i]) * t;
        }
        fx_fading = 0;
    }
    shza_limit_s16(pcm, acc, BLOCK, &limiter_gain);
    for (i = 0; i < BLOCK; ++i) {
        const float l = pcm[2 * i] < 0 ? -(float)pcm[2 * i] : pcm[2 * i];
        const float r = pcm[2 * i + 1] < 0 ? -(float)pcm[2 * i + 1] : pcm[2 * i + 1];
        if (l > peak_l) peak_l = l;
        if (r > peak_r) peak_r = r;
    }
    ctl->peak_left = (uint32_t)(peak_l * 2.0f);
    ctl->peak_right = (uint32_t)(peak_r * 2.0f);
    return sink_write(pcm);
}

/* Publishes how far each stream has been heard and wakes its client. */
static void publish(void)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_STREAMS; ++i) {
        stream_t *s = streams[i];
        double played;
        if (!s || !s->used) continue;
        played = s->played;
        while (s->seg_count) {
            const segment *g = &s->seg[s->seg_head];
            if (sink_played >= g->start + g->len) {
                played = g->src1;
                s->seg_head = (s->seg_head + 1) % SEGS;
                --s->seg_count;
                continue;
            }
            if (sink_played > g->start) played = g->src0 + (g->src1 - g->src0) * (double)(sink_played - g->start) / g->len;
            break;
        }
        if (played > s->played) s->played = played;
        if (SHZA_LOAD(&s->h->reset_req) == s->h->reset_ack) {
            const uint64_t p = (uint64_t)(s->played + 0.001);
            if (p != s->h->played_frames) {
                SHZA_STORE(&s->h->played_frames, p);
                SetEvent(s->event);
            }
        }
    }
}

int main(void)
{
    HANDLE instance, map;
    uint64_t idle_since, silent_since, last_check = 0;
    DWORD w;
    uint32_t i;

    instance = CreateMutexW(0, FALSE, SHZA_NAME_SERVER);
    if (!instance) return 1;
    w = WaitForSingleObject(instance, 0);
    if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) return 0;                        /* another mixer is running */
    g_lock = CreateMutexW(0, FALSE, SHZA_NAME_LOCK);
    g_wake = CreateEventW(0, FALSE, FALSE, SHZA_NAME_WAKE);
    map = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, sizeof *ctl, SHZA_NAME_CONTROL);
    ctl = map ? MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof *ctl) : 0;
    if (!g_lock || !g_wake || !ctl || !lock()) return 1;
    if (!ctl->size) { ctl->version = SHZA_VERSION; ctl->size = sizeof *ctl; }
    if (ctl->size != sizeof *ctl || ctl->version != SHZA_VERSION) return 1;
    ctl->device_ok = 1;
    SHZA_STORE(&ctl->heartbeat_ms, GetTickCount64());
    SHZA_STORE(&ctl->server_pid, GetCurrentProcessId());
    fx_seen = SHZA_LOAD(&ctl->fx_seq);
    load_profile();
    ReleaseMutex(g_lock);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

    idle_since = silent_since = GetTickCount64();
    for (;;) {
        const uint64_t now = GetTickCount64();
        const int check = now - last_check >= 250u;
        const uint32_t live = scan(check);
        uint32_t want, n;
        int playing = 0;
        if (check) last_check = now;
        SHZA_STORE(&ctl->heartbeat_ms, now);

        want = ctl->selected_output;
        if (want > SHZA_MAX_OUTPUTS || (want && !outputs[want - 1].used)) want = 0;
        if (want != sink_id && lock()) { sink_close(); sink_id = want; queue_target = QUEUE_MIN; load_profile(); ReleaseMutex(g_lock); }
        apply_fx();

        for (i = 0; i < SHZA_MAX_STREAMS; ++i) if (streams[i] && streams[i]->used) handle_reset(streams[i]);
        sink_poll();
        for (n = 0; sink_queued < queue_target && n < QUEUE_MAX; ++n)
            if (!mix_block()) break;
        sink_poll();
        publish();

        for (i = 0; i < SHZA_MAX_STREAMS; ++i)
            if (streams[i] && streams[i]->used && !streams[i]->h->paused && pending(streams[i]) > 0.0) playing = 1;
        if (playing || sink_queued) silent_since = now;
        else {
            ctl->peak_left = ctl->peak_right = 0;
            if (dev_handle && now - silent_since >= IDLE_DEVICE_MS) { sink_close(); queue_target = QUEUE_MIN; }
        }
        if (live) idle_since = now;
        else if (now - idle_since >= IDLE_EXIT_MS && lock()) {
            uint32_t used = 0;
            for (i = 0; i < SHZA_MAX_STREAMS; ++i) if (ctl->streams[i].state != SHZA_SLOT_FREE) used = 1;
            for (i = 0; i < SHZA_MAX_OUTPUTS; ++i) if (ctl->outputs[i].slot.state != SHZA_SLOT_FREE) used = 1;
            if (!used) {
                sink_close();
                SHZA_STORE(&ctl->server_pid, 0);
                ReleaseMutex(g_lock);
                break;
            }
            ReleaseMutex(g_lock);
            idle_since = now;
        }
        WaitForSingleObject(g_wake, playing || sink_queued ? 3 : 50);
    }
    ReleaseMutex(instance);
    return 0;
}
