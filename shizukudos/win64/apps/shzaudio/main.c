/* SPDX-License-Identifier: GPL-2.0-only
 * SHZAUDIO.EXE - the ShizukuOS audio service. It owns the one Core playback stream (NtShzSound) and mixes every program's
 * audio into it: per-stream format conversion and resampling, stream and per-program volume, sound processing, a limiter
 * and external output devices and microphones (Bluetooth). shzlaunchd starts it on the first message to "shz.audio"
 * (win64/services/shzaudio.ini); clients talk to it through that port and through shared memory (audio/shza_proto.h).
 * It exits after ten seconds without clients, and shzlaunchd starts it again when one comes back. */
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include "shzport.h"
#include "../../audio/shza_proto.h"
#include "../../audio/shza_mix.c"
#include "../../audio/shza_fx.c"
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
#define PROBE_MS 500u                           /* how often clients are checked for being alive */

typedef struct { uint64_t start; uint32_t len; double src0, src1; } segment;

typedef struct {
    int used;
    uint32_t pid;
    uint64_t instance;
    HANDLE life;                                /* send right of a port the client holds while it lives */
    uint16_t name[SHZA_NAME_CHARS];
} client_t;

typedef struct {
    int used;
    uint32_t serial, client;
    HANDLE map, event;
    shza_stream_hdr *h;
    const uint8_t *data;
    uint32_t ring, block, format, channels, rate, session;
    uint64_t rd;                                /* bytes consumed: the mixer's own copy of h->read_bytes */
    uint32_t acked;                             /* the same for h->reset_ack */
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
    uint32_t serial, client;
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint64_t wr, base;                          /* bytes written; where the current use as a sink began */
    uint64_t drained_at;                        /* when the reader had taken everything written, or 0 */
} output_t;

static shza_control *ctl;
static HANDLE g_ctlmap, g_ctl_ro, g_wake, g_wake_dup;
static client_t clients[SHZA_MAX_CLIENTS];
static stream_t *streams[SHZA_MAX_STREAMS];
static output_t outputs[SHZA_MAX_OUTPUTS];
static uint32_t next_serial, ring_total;

typedef struct {                                /* one recording program */
    int used;
    uint32_t serial, client;
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint64_t wr;
} capture_t;
static capture_t captures[SHZA_MAX_CAPTURES];
static uint64_t cap_handle, cap_retry_at;       /* the Core recording stream, open while somebody records */
typedef struct {                                /* an external microphone: used instead of the Core one */
    int used;
    uint32_t serial, client;
    HANDLE map, event;
    shza_stream_hdr *h;
    const uint8_t *data;
    uint64_t rd;
} input_t;
static input_t input;
static void capture_drop(uint32_t i);
static uint32_t selected, fx_uid;

/* the sink currently in use */
static uint32_t sink_id;                        /* 0 = Core device, else external output index + 1 */
static uint64_t dev_handle;
static uint64_t sink_written, sink_played;      /* frames since the sink was opened */
static uint32_t sink_queued;                    /* blocks not yet consumed */
static uint32_t queue_target = QUEUE_MIN;
static uint64_t cookie;
static float limiter_gain = 1.0f;
static shza_fx fx, fx_old;                      /* fx_old: the previous settings, faded out over one block */
static int fx_fading;

/* ---------------------------------------------------------------- sound processing settings */
static void apply_fx(const shza_fx_params *p)
{
    fx_old = fx;
    fx_fading = fx.p.size != 0;
    shza_fx_set(&fx, p);
    SHZA_STORE(&ctl->fx_seq, ctl->fx_seq + 1u);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    ctl->fx = fx.p;                             /* the clamped values are what clients see */
    SHZA_STORE(&ctl->fx_seq, ctl->fx_seq + 1u);
}

static void default_fx(void)
{
    shza_fx_params p;
    shza_fx_defaults(&p);
    apply_fx(&p);
    SHZA_STORE(&ctl->profile_wanted, 1u);       /* a client sends the saved ones */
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
        got = SHZA_LOAD(&o->h->read_bytes);
        got = got > o->base ? (got - o->base) / 4u : 0;
        lat = SHZA_LOAD(&o->h->latency_frames);
        if (lat > SHZA_DEVICE_RATE) lat = SHZA_DEVICE_RATE;
        if (got > sink_written) got = sink_written;
        sink_queued = (uint32_t)((sink_written - got + BLOCK - 1) / BLOCK);
        /* Once everything is taken and nothing follows, the last `lat` frames are heard by the clock alone: without
         * this a finished sound would never count as played. */
        if (got < sink_written || !got) o->drained_at = 0;
        else if (!o->drained_at) o->drained_at = GetTickCount64();
        if (!(o->drained_at && GetTickCount64() - o->drained_at >= lat * 1000u / SHZA_DEVICE_RATE))
            got = got > lat ? got - lat : 0;
        if (got > sink_played) sink_played = got;       /* positions never go back */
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
        const uint32_t bytes = BLOCK * 4u, at = (uint32_t)(o->wr % SHZA_OUTPUT_RING);
        uint32_t first = SHZA_OUTPUT_RING - at;
        if (o->wr - SHZA_LOAD(&o->h->read_bytes) + bytes > SHZA_OUTPUT_RING) return 0;
        if (first > bytes) first = bytes;
        memcpy(o->data + at, pcm, first);
        memcpy(o->data, (const uint8_t *)pcm + first, bytes - first);
        o->wr += bytes;
        SHZA_STORE(&o->h->write_bytes, o->wr);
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

/* ---------------------------------------------------------------- sessions: one per process that plays */
static int session_of(uint32_t pid, const uint16_t *name, int create)
{
    uint32_t i;
    int free_at = -1, idle_at = -1;
    for (i = 0; i < SHZA_MAX_SESSIONS; ++i) {
        const shza_session *se = &ctl->sessions[i];
        if (se->pid == pid) return (int)i;
        if (!se->pid && free_at < 0) free_at = (int)i;
        else if (se->pid && !se->refs && idle_at < 0) idle_at = (int)i;
    }
    if (!create) return -1;
    if (free_at < 0) free_at = idle_at;
    if (free_at < 0) return -1;
    memset(&ctl->sessions[free_at], 0, sizeof ctl->sessions[0]);
    if (name) memcpy(ctl->sessions[free_at].name, name, sizeof ctl->sessions[0].name);
    ctl->sessions[free_at].volume = SHZA_UNITY;
    ctl->sessions[free_at].pid = pid;
    return free_at;
}

/* ---------------------------------------------------------------- streams and outputs */
/* A new unnamed section holding a stream header and a ring. */
static shza_stream_hdr *new_section(uint32_t ring, HANDLE *map)
{
    shza_stream_hdr *h;
    *map = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, SHZA_DATA_OFFSET + ring, 0);
    if (!*map) return 0;
    h = MapViewOfFile(*map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + ring);
    if (!h) {
        CloseHandle(*map);
        return 0;
    }
    h->size = sizeof *h;
    h->version = SHZA_VERSION;
    h->ring_bytes = ring;
    h->vol_l = h->vol_r = SHZA_UNITY;
    h->rate_scale = SHZA_UNITY;
    return h;
}

static void stream_drop(uint32_t i)
{
    stream_t *s = streams[i];
    if (!s || !s->used) return;
    if (s->session < SHZA_MAX_SESSIONS && ctl->sessions[s->session].pid == clients[s->client].pid && ctl->sessions[s->session].refs)
        --ctl->sessions[s->session].refs;
    ring_total -= s->ring;
    UnmapViewOfFile(s->h);
    CloseHandle(s->map);
    CloseHandle(s->event);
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

static DWORD stream_open(uint32_t c, const shza_stream_req *q, HANDLE event, shza_reply *a, HANDLE *map)
{
    const uint32_t block = shza_sample_bytes(q->format) * q->channels;
    stream_t *s;
    uint32_t i;
    int session;
    if (!block || q->channels < 1 || q->channels > 8 || q->rate < 8000 || q->rate > 192000 || !q->ring_bytes ||
        q->ring_bytes % block || q->ring_bytes > SHZA_RING_MAX) return ERROR_INVALID_PARAMETER;
    if (q->ring_bytes > SHZA_RINGS_TOTAL_MAX - ring_total) return ERROR_NOT_ENOUGH_MEMORY;
    for (i = 0; i < SHZA_MAX_STREAMS && streams[i] && streams[i]->used; ++i) { }
    if (i == SHZA_MAX_STREAMS) return ERROR_TOO_MANY_OPEN_FILES;
    if (!streams[i]) streams[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    s = streams[i];
    session = s ? session_of(clients[c].pid, clients[c].name, 1) : -1;
    if (session < 0) return ERROR_NOT_ENOUGH_MEMORY;
    memset(s, 0, sizeof *s);
    s->h = new_section(q->ring_bytes, &s->map);
    if (!s->h) return ERROR_NOT_ENOUGH_MEMORY;
    s->h->format = s->format = q->format;
    s->h->channels = s->channels = q->channels;
    s->h->rate = s->rate = q->rate;
    s->h->block_align = s->block = block;
    s->ring = q->ring_bytes;
    s->data = (const uint8_t *)s->h + SHZA_DATA_OFFSET;
    s->ch = s->channels > 2 ? SHZA_BUS : 2u;
    s->client = c;
    s->session = (uint32_t)session;
    s->event = event;
    s->serial = ++next_serial;
    s->used = 1;
    stream_rewind(s);
    ++ctl->sessions[session].refs;
    ring_total += s->ring;
    a->slot = i;
    a->serial = s->serial;
    a->ring_bytes = s->ring;
    *map = s->map;
    return 0;
}

static void select_output(uint32_t id)
{
    if (id == selected) return;
    selected = id;
    SHZA_STORE(&ctl->selected_output, id);
    default_fx();
}

static void output_drop(uint32_t i)
{
    output_t *o = &outputs[i];
    if (!o->used) return;
    if (sink_id == i + 1) { sink_close(); sink_id = 0; }
    if (selected == i + 1) select_output(0);
    ctl->outputs[i].present = 0;
    UnmapViewOfFile(o->h);
    CloseHandle(o->map);
    CloseHandle(o->event);
    o->used = 0;
}

static DWORD output_open(uint32_t c, const shza_hello *q, HANDLE event, shza_reply *a, HANDLE *map)
{
    output_t *o;
    uint32_t i, k;
    for (i = 0; i < SHZA_MAX_OUTPUTS && outputs[i].used; ++i) { }
    if (i == SHZA_MAX_OUTPUTS) return ERROR_TOO_MANY_OPEN_FILES;
    o = &outputs[i];
    memset(o, 0, sizeof *o);
    o->h = new_section(SHZA_OUTPUT_RING, &o->map);
    if (!o->h) return ERROR_NOT_ENOUGH_MEMORY;
    o->h->format = SHZA_FMT_S16;
    o->h->channels = 2;
    o->h->rate = SHZA_DEVICE_RATE;
    o->h->block_align = 4;
    o->data = (uint8_t *)o->h + SHZA_DATA_OFFSET;
    o->client = c;
    o->event = event;
    o->serial = ++next_serial;
    o->used = 1;
    for (k = 0; k + 1 < SHZA_NAME_CHARS && q->name[k]; ++k) ctl->outputs[i].name[k] = q->name[k];
    for (; k < SHZA_NAME_CHARS; ++k) ctl->outputs[i].name[k] = 0;
    ctl->outputs[i].present = 1;
    select_output(i + 1);                       /* a newly connected device takes over, as headphones do */
    a->slot = i;
    a->serial = o->serial;
    a->ring_bytes = SHZA_OUTPUT_RING;
    *map = o->map;
    return 0;
}

/* ---------------------------------------------------------------- clients */
/* ---------------------------------------------------------------- an external microphone */
static DWORD input_open(uint32_t c, HANDLE event, shza_reply *a, HANDLE *map)
{
    if (input.used) return ERROR_TOO_MANY_OPEN_FILES;
    memset(&input, 0, sizeof input);
    input.h = new_section(SHZA_INPUT_RING, &input.map);
    if (!input.h) return ERROR_NOT_ENOUGH_MEMORY;
    input.h->format = SHZA_FMT_S16;
    input.h->channels = 2;
    input.h->rate = SHZA_DEVICE_RATE;
    input.h->block_align = 4;
    input.h->paused = 1;                        /* until somebody records */
    input.data = (const uint8_t *)input.h + SHZA_DATA_OFFSET;
    input.client = c;
    input.event = event;
    input.serial = ++next_serial;
    input.used = 1;
    SHZA_STORE(&ctl->input_present, 1u);
    a->slot = 0;
    a->serial = input.serial;
    a->ring_bytes = SHZA_INPUT_RING;
    *map = input.map;
    return 0;
}

static void input_drop(void)
{
    if (!input.used) return;
    UnmapViewOfFile(input.h);
    CloseHandle(input.map);
    CloseHandle(input.event);
    input.used = 0;
    SHZA_STORE(&ctl->input_present, 0u);
}

/* Tells the microphone whether anybody listens; what it recorded before somebody did is not theirs. */
static void input_wanted(int wanted)
{
    if (!input.used || input.h->paused == (wanted ? 0u : 1u)) return;
    if (wanted) {
        input.rd = SHZA_LOAD(&input.h->write_bytes);
        SHZA_STORE(&input.h->read_bytes, input.rd);
    }
    SHZA_STORE(&input.h->paused, wanted ? 0u : 1u);
    SetEvent(input.event);
}

static void client_drop(uint32_t c)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_STREAMS; ++i) if (streams[i] && streams[i]->used && streams[i]->client == c) stream_drop(i);
    for (i = 0; i < SHZA_MAX_OUTPUTS; ++i) if (outputs[i].used && outputs[i].client == c) output_drop(i);
    for (i = 0; i < SHZA_MAX_CAPTURES; ++i) if (captures[i].used && captures[i].client == c) capture_drop(i);
    if (input.used && input.client == c) input_drop();
    CloseHandle(clients[c].life);
    clients[c].used = 0;
}

/* Forgets clients whose port has no receiver any more (their process ended), and sessions nobody is left for. A call that
 * does not wait is taken back at once, so nothing piles up on a living client's port. */
static void probe_clients(void)
{
    uint32_t i, c;
    for (c = 0; c < SHZA_MAX_CLIENTS; ++c) {
        shz_port_msg q, r;
        LARGE_INTEGER zero;
        if (!clients[c].used) continue;
        memset(&q, 0, sizeof q);
        memset(&r, 0, sizeof r);
        q.size = r.size = sizeof q;
        zero.QuadPart = 0;
        if ((uint32_t)NtShzPortCall(clients[c].life, &q, &r, &zero) == 0xC0000037u) client_drop(c);
    }
    for (i = 0; i < SHZA_MAX_SESSIONS; ++i) {
        int alive = 0;
        if (!ctl->sessions[i].pid) continue;
        for (c = 0; c < SHZA_MAX_CLIENTS; ++c) if (clients[c].used && clients[c].pid == ctl->sessions[i].pid) alive = 1;
        if (!alive) { ctl->sessions[i].pid = 0; ctl->sessions[i].refs = 0; }
    }
}

static DWORD client_hello(const shz_port_msg *m, const shza_hello *q, HANDLE life)
{
    uint32_t c, free_at = SHZA_MAX_CLIENTS;
    if (q->size != sizeof *q || q->version != SHZA_VERSION) return ERROR_REVISION_MISMATCH;
    for (c = 0; c < SHZA_MAX_CLIENTS; ++c)         /* it connects again: what it had before is stale */
        if (clients[c].used && clients[c].pid == m->sender_pid && clients[c].instance == q->instance) client_drop(c);
    for (c = 0; c < SHZA_MAX_CLIENTS; ++c) if (!clients[c].used) { free_at = c; break; }
    if (free_at == SHZA_MAX_CLIENTS) return ERROR_TOO_MANY_OPEN_FILES;
    c = free_at;
    clients[c].used = 1;
    clients[c].pid = (uint32_t)m->sender_pid;
    clients[c].instance = q->instance;
    clients[c].life = life;
    memcpy(clients[c].name, q->name, sizeof clients[c].name);
    clients[c].name[SHZA_NAME_CHARS - 1] = 0;
    if (m->sender_uid != fx_uid) SHZA_STORE(&ctl->profile_wanted, 1u);
    return 0;
}

/* the hello of this copy of the client library, or (instance 0) any of this process' */
static int client_of(uint32_t pid, uint64_t instance)
{
    uint32_t c;
    for (c = 0; c < SHZA_MAX_CLIENTS; ++c)
        if (clients[c].used && clients[c].pid == pid && (!instance || clients[c].instance == instance)) return (int)c;
    return -1;
}

/* ---------------------------------------------------------------- recording: one microphone, any number of listeners */
static DWORD capture_open(uint32_t c, HANDLE event, shza_reply *a, HANDLE *map_out)
{
    uint32_t i;
    capture_t *cp;
    for (i = 0; i < SHZA_MAX_CAPTURES && captures[i].used; ++i) ;
    if (i == SHZA_MAX_CAPTURES) return ERROR_TOO_MANY_OPEN_FILES;
    cp = &captures[i];
    memset(cp, 0, sizeof *cp);
    cp->map = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, SHZA_DATA_OFFSET + SHZA_CAPTURE_RING, 0);
    cp->h = cp->map ? MapViewOfFile(cp->map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : 0;
    if (!cp->h) {
        if (cp->map) CloseHandle(cp->map);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    cp->h->size = sizeof *cp->h;
    cp->h->version = SHZA_VERSION;
    cp->h->format = SHZA_FMT_S16;
    cp->h->channels = 2;
    cp->h->rate = SHZA_DEVICE_RATE;
    cp->h->block_align = 4;
    cp->h->ring_bytes = SHZA_CAPTURE_RING;
    cp->data = (uint8_t *)cp->h + SHZA_DATA_OFFSET;
    cp->event = event;
    cp->client = c;
    cp->serial = ++next_serial;
    cp->used = 1;
    cap_retry_at = 0;
    a->slot = i;
    a->serial = cp->serial;
    a->ring_bytes = SHZA_CAPTURE_RING;
    *map_out = cp->map;
    return 0;
}

static void capture_drop(uint32_t i)
{
    capture_t *cp = &captures[i];
    if (!cp->used) return;
    UnmapViewOfFile(cp->h);
    CloseHandle(cp->map);
    CloseHandle(cp->event);
    cp->used = 0;
}

static void capture_stop(void)
{
    shz_snd_handle_in in;
    if (!cap_handle) return;
    memset(&in, 0, sizeof in);
    in.size = sizeof in; in.handle = cap_handle;
    core(SHZ_SND_OP_CAPTURE_CLOSE, &in, sizeof in, 0, 0);
    cap_handle = 0;
}

static int capture_stop_if_unused(void)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_CAPTURES; ++i) if (captures[i].used) return 0;
    capture_stop();
    input_wanted(0);
    return 1;
}

/* Hands recorded frames to every recording program. */
static void capture_deliver(const int16_t *pcm, uint32_t bytes)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_CAPTURES; ++i) {
        capture_t *cp = &captures[i];
        uint32_t at, first;
        uint64_t used;
        if (!cp->used) continue;
        used = cp->wr - SHZA_LOAD(&cp->h->read_bytes);
        if (used > SHZA_CAPTURE_RING || SHZA_CAPTURE_RING - used < bytes) { ++cp->h->underruns; continue; }
        at = (uint32_t)(cp->wr % SHZA_CAPTURE_RING);
        first = SHZA_CAPTURE_RING - at;
        if (first > bytes) first = bytes;
        memcpy(cp->data + at, pcm, first);
        memcpy(cp->data, (const uint8_t *)pcm + first, bytes - first);
        cp->wr += bytes;
        SHZA_STORE(&cp->h->write_bytes, cp->wr);
        SetEvent(cp->event);
    }
}

/* What the external microphone's provider has written. Its positions are its own claim: anything impossible is dropped. */
static void input_pump(int16_t *pcm, uint32_t room)
{
    const uint64_t w = SHZA_LOAD(&input.h->write_bytes);
    uint64_t avail = w - input.rd;
    uint32_t bytes, at, first;
    if (avail > SHZA_INPUT_RING || (avail & 3u)) { input.rd = w & ~(uint64_t)3; avail = 0; }
    while (avail) {
        bytes = avail > room ? room : (uint32_t)avail;
        at = (uint32_t)(input.rd % SHZA_INPUT_RING);
        first = SHZA_INPUT_RING - at;
        if (first > bytes) first = bytes;
        memcpy(pcm, input.data + at, first);
        memcpy((uint8_t *)pcm + first, input.data, bytes - first);
        input.rd += bytes;
        avail -= bytes;
        capture_deliver(pcm, bytes);
    }
    SHZA_STORE(&input.h->read_bytes, input.rd);
}

/* Moves what the microphone recorded to every recording program; returns 1 while anybody records. */
static int capture_pump(void)
{
    static int16_t pcm[2048 * 2];
    uint32_t round;
    if (capture_stop_if_unused()) return 0;
    if (input.used) {
        capture_stop();                                     /* one microphone at a time */
        cap_retry_at = 0;
        input_wanted(1);
        input_pump(pcm, sizeof pcm);
        return 1;
    }
    if (!cap_handle) {
        shz_snd_capture_open_in in;
        shz_snd_capture_open_out out;
        const uint64_t now = GetTickCount64();
        if (now < cap_retry_at) return 1;
        cap_retry_at = now + 500u;
        memset(&in, 0, sizeof in);
        memset(&out, 0, sizeof out);
        in.size = sizeof in;
        out.size = sizeof out;
        if (core(SHZ_SND_OP_CAPTURE_OPEN, &in, sizeof in, &out, sizeof out) < 0) return 1;
        cap_handle = out.handle;
    }
    for (round = 0; round < 24; ++round) {                  /* at most the whole kernel ring */
        shz_snd_capture_read_in in;
        shz_snd_capture_read_out out;
        memset(&in, 0, sizeof in);
        memset(&out, 0, sizeof out);
        in.size = sizeof in; in.handle = cap_handle;
        in.data = (uint64_t)(ULONG_PTR)pcm; in.length = sizeof pcm;
        out.size = sizeof out;
        if (core(SHZ_SND_OP_CAPTURE_READ, &in, sizeof in, &out, sizeof out) < 0) { capture_stop(); break; }
        if (!out.bytes || out.bytes > sizeof pcm) break;
        capture_deliver(pcm, out.bytes);
        if (out.bytes < sizeof pcm) break;
    }
    return 1;
}

/* ---------------------------------------------------------------- the port */
static void serve_one(const shz_port_msg *m, const unsigned char *data)
{
    const uint32_t pid = (uint32_t)m->sender_pid;
    const int restricted = (m->sender_flags & (SHZ_PORT_SENDER_SANDBOXED | SHZ_PORT_SENDER_UNKNOWN)) != 0;
    HANDLE given = m->handle_count ? (HANDLE)(uintptr_t)m->handles[0] : 0;
    shz_port_msg r;
    shza_reply a;
    DWORD err = ERROR_INVALID_PARAMETER;
    uint32_t i;
    int c;

    memset(&r, 0, sizeof r);
    r.size = sizeof r;
    memset(&a, 0, sizeof a);
    for (i = 1; i < m->handle_count && i < SHZ_PORT_MAX_HANDLES; ++i) CloseHandle((HANDLE)(uintptr_t)m->handles[i]);
    if (m->type == SHZA_MSG_HELLO) {
        if (given && m->data_length == sizeof(shza_hello)) {
            err = client_hello(m, (const shza_hello *)data, given);
            if (!err) {
                given = 0;
                r.handle_count = 2;
                r.handles[0] = (uint64_t)(uintptr_t)g_ctl_ro;
                r.handles[1] = (uint64_t)(uintptr_t)g_wake_dup;
            }
        }
    } else if ((c = client_of(pid, 0)) < 0) {
        err = ERROR_ACCESS_DENIED;              /* everything else follows a hello */
    } else if (m->type == SHZA_MSG_STREAM_OPEN || m->type == SHZA_MSG_OUTPUT_OPEN) {
        HANDLE map = 0;
        const int output = m->type == SHZA_MSG_OUTPUT_OPEN;
        if (given && !output && m->data_length == sizeof(shza_stream_req)) {
            const shza_stream_req *q = (const shza_stream_req *)data;
            c = client_of(pid, q->instance);
            err = c < 0 ? ERROR_ACCESS_DENIED : stream_open((uint32_t)c, q, given, &a, &map);
        } else if (given && output && m->data_length == sizeof(shza_hello)) {
            const shza_hello *q = (const shza_hello *)data;
            c = client_of(pid, q->instance);
            err = restricted || c < 0 ? ERROR_ACCESS_DENIED : output_open((uint32_t)c, q, given, &a, &map);
        }
        if (!err) {
            given = 0;
            r.handle_count = 1;
            r.handles[0] = (uint64_t)(uintptr_t)map;
        }
    } else if (m->type == SHZA_MSG_CAPTURE_OPEN) {
        HANDLE map = 0;
        if (given && m->data_length == sizeof(shza_capture_req)) {
            const shza_capture_req *q = (const shza_capture_req *)data;
            c = client_of(pid, q->instance);
            err = restricted || c < 0 ? ERROR_ACCESS_DENIED : capture_open((uint32_t)c, given, &a, &map);
        }
        if (!err) {
            given = 0;
            r.handle_count = 1;
            r.handles[0] = (uint64_t)(uintptr_t)map;
        }
    } else if (m->type == SHZA_MSG_CAPTURE_CLOSE && m->data_length == sizeof(shza_ref)) {
        const shza_ref *q = (const shza_ref *)data;
        if (q->slot < SHZA_MAX_CAPTURES && captures[q->slot].used && captures[q->slot].serial == q->serial &&
            clients[captures[q->slot].client].pid == pid) {
            capture_drop(q->slot);
            capture_stop_if_unused();              /* the microphone is off when the close call returns */
            err = 0;
        }
    } else if (m->type == SHZA_MSG_INPUT_OPEN) {
        HANDLE map = 0;
        if (given && m->data_length == sizeof(shza_hello)) {
            const shza_hello *q = (const shza_hello *)data;
            c = client_of(pid, q->instance);
            err = restricted || c < 0 ? ERROR_ACCESS_DENIED : input_open((uint32_t)c, given, &a, &map);
        }
        if (!err) {
            given = 0;
            r.handle_count = 1;
            r.handles[0] = (uint64_t)(uintptr_t)map;
        }
    } else if (m->type == SHZA_MSG_INPUT_CLOSE && m->data_length == sizeof(shza_ref)) {
        const shza_ref *q = (const shza_ref *)data;
        if (input.used && input.serial == q->serial && clients[input.client].pid == pid) {
            input_drop();
            err = 0;
        }
    } else if (m->type == SHZA_MSG_STREAM_CLOSE && m->data_length == sizeof(shza_ref)) {
        const shza_ref *q = (const shza_ref *)data;
        if (q->slot < SHZA_MAX_STREAMS && streams[q->slot] && streams[q->slot]->used && streams[q->slot]->serial == q->serial &&
            clients[streams[q->slot]->client].pid == pid) {
            stream_drop(q->slot);
            err = 0;
        }
    } else if (m->type == SHZA_MSG_OUTPUT_CLOSE && m->data_length == sizeof(shza_ref)) {
        const shza_ref *q = (const shza_ref *)data;
        if (q->slot < SHZA_MAX_OUTPUTS && outputs[q->slot].used && outputs[q->slot].serial == q->serial &&
            clients[outputs[q->slot].client].pid == pid) {
            output_drop(q->slot);
            err = 0;
        }
    } else if (m->type == SHZA_MSG_SESSION_SET && m->data_length == sizeof(shza_session_req)) {
        const shza_session_req *q = (const shza_session_req *)data;
        const int s = restricted && q->pid != pid ? -1 : session_of(q->pid, clients[c].name, q->pid == pid);
        err = restricted && q->pid != pid ? ERROR_ACCESS_DENIED : ERROR_NOT_FOUND;
        if (s >= 0) {
            ctl->sessions[s].volume = q->volume > SHZA_UNITY ? SHZA_UNITY : q->volume;
            ctl->sessions[s].mute = q->mute ? 1u : 0u;
            err = 0;
        }
    } else if ((m->type == SHZA_MSG_FX_SET || m->type == SHZA_MSG_OUTPUT_SELECT) && m->data_length == sizeof(shza_fx_req)) {
        shza_fx_req q;
        memcpy(&q, data, sizeof q);
        if (restricted) err = ERROR_ACCESS_DENIED;
        else if (q.have_fx && q.fx.size != sizeof q.fx) err = ERROR_REVISION_MISMATCH;
        else if (m->type == SHZA_MSG_OUTPUT_SELECT &&
                 (q.output > SHZA_MAX_OUTPUTS || (q.output && !outputs[q.output - 1].used))) err = ERROR_NOT_FOUND;
        else {
            if (m->type == SHZA_MSG_OUTPUT_SELECT) select_output(q.output);
            if (q.have_fx && (!q.from_profile || ctl->profile_wanted)) {
                apply_fx(&q.fx);
                fx_uid = m->sender_uid;
                SHZA_STORE(&ctl->profile_wanted, 0u);
            }
            err = 0;
        }
    }
    if (given) CloseHandle(given);
    a.error = err;
    r.data = (uint64_t)(uintptr_t)&a;
    r.data_length = sizeof a;
    if (m->reply) NtShzPortReply((HANDLE)(uintptr_t)m->reply, &r);
}

static void serve_port(HANDLE port)
{
    static union { unsigned char bytes[SHZ_PORT_MAX_DATA]; uint64_t align; } in;
    int n;
    for (n = 0; n < 64; ++n) {                  /* a flood of requests must not starve the audio */
        shz_port_msg m;
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        memset(&m, 0, sizeof m);
        m.size = sizeof m;
        m.data = (uint64_t)(uintptr_t)in.bytes;
        m.data_capacity = sizeof in.bytes;
        if (NtShzPortReceive(port, &m, &zero) != 0) return;
        serve_one(&m, in.bytes);
    }
}

/* ---------------------------------------------------------------- mixing */
static uint64_t ring_frames(const stream_t *s)
{
    const uint64_t bytes = SHZA_LOAD(&s->h->write_bytes) - s->rd;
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
    if (req == s->acked) return;
    s->rd = SHZA_LOAD(&s->h->write_bytes);
    SHZA_STORE(&s->h->read_bytes, s->rd);
    stream_rewind(s);
    SHZA_STORE(&s->h->played_frames, 0);
    s->acked = req;
    SHZA_STORE(&s->h->reset_ack, req);
    SetEvent(s->event);
}

static void feed(stream_t *s, uint32_t want)
{
    uint64_t r = s->rd;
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
    s->rd = r;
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
        uint32_t pid;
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
        pid = clients[s->client].pid;
        master = se->pid == pid ? (se->mute ? 0.0f : (float)se->volume / SHZA_UNITY) : 1.0f;
        gl = master * (float)SHZA_LOAD(&s->h->vol_l) / SHZA_UNITY;
        gr = master * (float)SHZA_LOAD(&s->h->vol_r) / SHZA_UNITY;
        if (!s->started) { s->gain_l = gl; s->gain_r = gr; s->started = 1; }
        peak = shza_add(bus, tmp, s->ch, n, s->gain_l, s->gain_r, gl, gr);
        if (s->ch == SHZA_BUS) multichannel = 1;
        s->gain_l = gl;
        s->gain_r = gr;
        s->fed = 1;
        if (se->pid == pid) {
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
        if (SHZA_LOAD(&s->h->reset_req) == s->acked) {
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
    HANDLE port, wait[2];
    uint64_t idle_since, silent_since, last_probe = 0;
    uint32_t i;
    int recording = 0;

    if (shz_service_checkin(SHZA_PORT, &port) < 0) return 1;      /* only shzlaunchd's instance serves */
    g_wake = CreateEventW(0, FALSE, FALSE, 0);
    g_ctlmap = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, sizeof *ctl, 0);
    ctl = g_ctlmap ? MapViewOfFile(g_ctlmap, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof *ctl) : 0;
    /* what clients get: the control section to read, the wake event to set */
    if (!g_wake || !ctl ||
        !DuplicateHandle(GetCurrentProcess(), g_ctlmap, GetCurrentProcess(), &g_ctl_ro, FILE_MAP_READ, FALSE, 0) ||
        !DuplicateHandle(GetCurrentProcess(), g_wake, GetCurrentProcess(), &g_wake_dup, EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, 0))
        return 1;
    ctl->version = SHZA_VERSION;
    ctl->size = sizeof *ctl;
    ctl->device_ok = 1;
    default_fx();
    SHZA_STORE(&ctl->heartbeat_ms, GetTickCount64());
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

    wait[0] = port;
    wait[1] = g_wake;
    idle_since = silent_since = GetTickCount64();
    for (;;) {
        const uint64_t now = GetTickCount64();
        uint32_t want, n, live = 0;
        int playing = 0;
        SHZA_STORE(&ctl->heartbeat_ms, now);
        serve_port(port);
        if (now - last_probe >= PROBE_MS) { last_probe = now; probe_clients(); }

        want = selected;
        if (want != sink_id) {
            sink_close();
            sink_id = want;
            queue_target = QUEUE_MIN;
            if (want) {                                  /* an external output starts from where its reader is */
                output_t *o = &outputs[want - 1];
                o->wr = o->base = SHZA_LOAD(&o->h->read_bytes);
                SHZA_STORE(&o->h->write_bytes, o->wr);
            }
        }

        for (i = 0; i < SHZA_MAX_STREAMS; ++i) if (streams[i] && streams[i]->used) handle_reset(streams[i]);
        sink_poll();
        for (n = 0; sink_queued < queue_target && n < QUEUE_MAX; ++n)
            if (!mix_block()) break;
        sink_poll();
        publish();
        recording = capture_pump();

        for (i = 0; i < SHZA_MAX_STREAMS; ++i)
            if (streams[i] && streams[i]->used && !streams[i]->h->paused && pending(streams[i]) > 0.0) playing = 1;
        if (playing || sink_queued) silent_since = now;
        else {
            ctl->peak_left = ctl->peak_right = 0;
            if (dev_handle && now - silent_since >= IDLE_DEVICE_MS) { sink_close(); queue_target = QUEUE_MIN; }
        }
        for (i = 0; i < SHZA_MAX_CLIENTS; ++i) live += clients[i].used != 0;
        if (live) idle_since = now;
        else if (now - idle_since >= IDLE_EXIT_MS) break;       /* a request arriving now waits on the port */
        WaitForMultipleObjects(2, wait, FALSE, playing || sink_queued ? 3 : recording ? 5 : 50);
    }
    capture_stop();
    sink_close();
    SHZA_STORE(&ctl->heartbeat_ms, 0);
    return 0;
}
