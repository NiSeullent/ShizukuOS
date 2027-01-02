/* SPDX-License-Identifier: GPL-2.0-only
 * See shza_client.h and shza_proto.h. The mixer's death shows as a stale heartbeat in the control section: the next call
 * connects again (shzlaunchd has started a new one by then or starts it for the request) and open streams move over with
 * the audio the old mixer had not read yet. External outputs: the mixer keeps the output ring a few blocks ahead and no
 * further, so the rate at which the provider calls shza_output_read() is the playback clock. */
#include "shza_client.h"
#include <string.h>
#include "shzport.h"

long NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);
#include "../../abi/shz_audio.h"
#include "shza_profile.c"

#define SERVER_STALE_MS 750u                /* the mixer beats every 50 ms or less */
#define CALL_TIMEOUT_MS 8000u
#define RETRY_MS 500u                       /* between attempts to reach a mixer that will not start */
#define ST_PORT_DISCONNECTED 0xC0000037u

static SRWLOCK g_lock = SRWLOCK_INIT;       /* exclusive: (re)connecting; shared: using what is below */
static HANDLE g_port;                       /* send right of shz.audio */
static HANDLE g_life_recv, g_life_send;     /* held while this process lives: how the mixer learns that it ended */
static HANDLE g_ctlmap, g_wake;
static const shza_control *g_ctl;
static uint32_t g_gen;                      /* counts connections; a stream of an older one must reattach */
static uint64_t g_retry_at;

struct shza_stream {
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t slot, serial, gen, ring, block, format, channels, rate;
    uint64_t written;                       /* source frames since open or reset */
    uint64_t base;                          /* frames already consumed by mixers before this one */
};

struct shza_input {
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t slot, serial, gen;
    uint16_t name[SHZA_NAME_CHARS];
};

struct shza_output {
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t slot, serial, gen;
    uint16_t name[SHZA_NAME_CHARS];
};

static const uint16_t speakers_name[SHZA_NAME_CHARS] = { 'S', 'p', 'e', 'a', 'k', 'e', 'r', 's', 0 };

/* ---------------------------------------------------------------- connection */
static int ctl_alive(void) { return g_ctl && GetTickCount64() - SHZA_LOAD(&g_ctl->heartbeat_ms) < SERVER_STALE_MS; }

static void exe_name(uint16_t out[SHZA_NAME_CHARS])
{
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(0, path, MAX_PATH), i, start = 0, j;
    if (n >= MAX_PATH) n = MAX_PATH - 1;
    path[n] = 0;
    for (i = 0; i < n; ++i) if (path[i] == L'\\' || path[i] == L'/') start = i + 1;
    for (j = 0; j + 1 < SHZA_NAME_CHARS && path[start + j] && path[start + j] != L'.'; ++j) out[j] = (uint16_t)path[start + j];
    for (; j < SHZA_NAME_CHARS; ++j) out[j] = 0;
}

/* One request and its answer; returns a Win32 error. `give` travels with the request; exactly `want` handles must come
 * back in got[]. Lock held, either way. */
static DWORD call(uint32_t type, const void *in, uint32_t n, HANDLE give, shza_reply *rep, HANDLE *got, uint32_t want)
{
    shz_port_msg q, r;
    shza_reply a;
    LARGE_INTEGER t;
    long st;
    uint32_t i;
    memset(&q, 0, sizeof q);
    memset(&r, 0, sizeof r);
    memset(&a, 0, sizeof a);
    q.size = r.size = sizeof q;
    q.type = type;
    q.data = (uint64_t)(uintptr_t)in;
    q.data_length = n;
    if (give) {
        q.handle_count = 1;
        q.handles[0] = (uint64_t)(uintptr_t)give;
    }
    r.data = (uint64_t)(uintptr_t)&a;
    r.data_capacity = sizeof a;
    t.QuadPart = -(LONGLONG)CALL_TIMEOUT_MS * 10000;
    st = NtShzPortCall(g_port, &q, &r, &t);
    if (st < 0) return (uint32_t)st == ST_PORT_DISCONNECTED ? ERROR_SERVICE_NOT_ACTIVE : ERROR_SERVICE_REQUEST_TIMEOUT;
    if (r.data_length != sizeof a) a.error = ERROR_INVALID_DATA;
    else if (!a.error && r.handle_count < want) a.error = ERROR_ACCESS_DENIED;     /* handles do not cross a sandbox box */
    for (i = 0; i < r.handle_count && i < SHZ_PORT_MAX_HANDLES; ++i) {
        if (!a.error && i < want) got[i] = (HANDLE)(uintptr_t)r.handles[i];
        else CloseHandle((HANDLE)(uintptr_t)r.handles[i]);
    }
    if (rep) *rep = a;
    return a.error;
}

/* lock held exclusively */
static DWORD connect_locked(void)
{
    shza_hello hello;
    HANDLE got[2] = { 0, 0 };
    const shza_control *view;
    DWORD err = 0;
    int tries;
    if (ctl_alive()) return 0;
    if (GetTickCount64() < g_retry_at) return ERROR_SERVICE_NOT_ACTIVE;
    if (!g_port && NtShzPortOpen(&g_port, SHZA_PORT, 0) < 0) {
        g_port = 0;
        return ERROR_SERVICE_DOES_NOT_EXIST;
    }
    if (!g_life_send && NtShzPortCreate(&g_life_recv, 0, &g_life_send, 0) < 0) {
        g_life_recv = g_life_send = 0;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    memset(&hello, 0, sizeof hello);
    hello.size = sizeof hello;
    hello.version = SHZA_VERSION;
    hello.instance = (uint64_t)(uintptr_t)&g_lock;
    exe_name(hello.name);
    for (tries = 0; tries < 2; ++tries) {           /* a mixer that exits just now drops the call; the next one serves it */
        err = call(SHZA_MSG_HELLO, &hello, sizeof hello, g_life_send, 0, got, 2);
        if (err != ERROR_SERVICE_NOT_ACTIVE) break;
    }
    if (err) {
        g_retry_at = GetTickCount64() + RETRY_MS;
        return err;
    }
    view = MapViewOfFile(got[0], FILE_MAP_READ, 0, 0, sizeof *view);
    if (!view || view->size != sizeof *view || view->version != SHZA_VERSION) {
        if (view) UnmapViewOfFile(view);
        CloseHandle(got[0]);
        CloseHandle(got[1]);
        g_retry_at = GetTickCount64() + RETRY_MS;
        return ERROR_REVISION_MISMATCH;
    }
    if (g_ctl) UnmapViewOfFile(g_ctl);
    if (g_ctlmap) CloseHandle(g_ctlmap);
    if (g_wake) CloseHandle(g_wake);
    g_ctl = view;
    g_ctlmap = got[0];
    g_wake = got[1];
    ++g_gen;
    return 0;
}

/* lock held: the name of the output in use */
static const uint16_t *output_name(uint32_t id, uint16_t copy[SHZA_NAME_CHARS])
{
    uint32_t k;
    if (!id || id > SHZA_MAX_OUTPUTS || !g_ctl) return speakers_name;
    for (k = 0; k + 1 < SHZA_NAME_CHARS; ++k) copy[k] = g_ctl->outputs[id - 1].name[k];
    copy[k] = 0;
    return copy;
}

/* lock held: the mixer started without settings for this output; send this user's, if there are any */
static void send_profile(void)
{
    shza_fx_req q;
    uint16_t copy[SHZA_NAME_CHARS];
    if (!g_ctl || !g_ctl->profile_wanted) return;
    memset(&q, 0, sizeof q);
    shza_fx_defaults_params(&q.fx);
    if (!shza_profile_load(output_name(g_ctl->selected_output, copy), &q.fx)) return;
    q.have_fx = q.from_profile = 1;
    call(SHZA_MSG_FX_SET, &q, sizeof q, 0, 0, 0, 0);
}

/* Takes the lock shared with a live connection; 0 (and no lock) when there is no mixer to be had. */
static int use(void)
{
    AcquireSRWLockShared(&g_lock);
    if (ctl_alive()) return 1;
    ReleaseSRWLockShared(&g_lock);
    AcquireSRWLockExclusive(&g_lock);
    if (!connect_locked()) send_profile();
    ReleaseSRWLockExclusive(&g_lock);
    AcquireSRWLockShared(&g_lock);
    if (ctl_alive()) return 1;
    ReleaseSRWLockShared(&g_lock);
    return 0;
}
static void done(void) { ReleaseSRWLockShared(&g_lock); }

static void poke(void)
{
    AcquireSRWLockShared(&g_lock);
    if (g_wake) SetEvent(g_wake);
    ReleaseSRWLockShared(&g_lock);
}

/* ---------------------------------------------------------------- availability */
static int builtin_present(void)
{
    shz_snd_caps c;
    ULONG ret = 0;
    long st;
    memset(&c, 0, sizeof c);
    c.size = sizeof c;
    st = NtShzSound(SHZ_SND_OP_QUERY, 0, 0, &c, sizeof c, &ret);
    return st >= 0 && ret >= sizeof c && c.present == 1 && !(c.flags & SHZ_SND_CAPF_FAULTED);
}

int shza_present(void)
{
    uint32_t i;
    int found = 0;
    if (builtin_present()) return 1;
    if (!use()) return 0;
    for (i = 0; i < SHZA_MAX_OUTPUTS; ++i) found |= g_ctl->outputs[i].present != 0;
    done();
    return found;
}

int shza_format_ok(uint32_t format, uint32_t channels, uint32_t rate)
{
    return shza_sample_bytes(format) && channels >= 1 && channels <= 8 && rate >= 8000 && rate <= 192000;
}

/* ---------------------------------------------------------------- streams */
/* lock held exclusively: a fresh slot and ring in the connected mixer. s is changed only on success. */
static DWORD attach_stream(shza_stream *s)
{
    shza_stream_req q;
    shza_reply a;
    HANDLE map = 0;
    shza_stream_hdr *h;
    DWORD err;
    q.instance = (uint64_t)(uintptr_t)&g_lock;
    q.format = s->format;
    q.channels = s->channels;
    q.rate = s->rate;
    q.ring_bytes = s->ring;
    memset(&a, 0, sizeof a);
    err = call(SHZA_MSG_STREAM_OPEN, &q, sizeof q, s->event, &a, &map, 1);
    if (err) return err;
    h = MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + s->ring);
    if (!h || a.ring_bytes != s->ring) {
        shza_ref ref = { a.slot, a.serial };
        if (h) UnmapViewOfFile(h);
        CloseHandle(map);
        call(SHZA_MSG_STREAM_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    s->map = map;
    s->h = h;
    s->data = (uint8_t *)h + SHZA_DATA_OFFSET;
    s->slot = a.slot;
    s->serial = a.serial;
    s->gen = g_gen;
    return 0;
}

/* 1 when the stream is attached to a live mixer, moving it to a new one if the old one died. */
static int stream_check(shza_stream *s)
{
    int ok;
    AcquireSRWLockShared(&g_lock);
    ok = s->gen == g_gen && ctl_alive();
    ReleaseSRWLockShared(&g_lock);
    if (ok) return 1;
    AcquireSRWLockExclusive(&g_lock);
    ok = !connect_locked();
    if (ok && s->gen != g_gen) {
        const shza_stream old = *s;
        ok = !attach_stream(s);
        if (ok) {
            const uint64_t w = old.h->write_bytes;
            uint64_t r = SHZA_LOAD(&old.h->read_bytes);
            uint32_t n, at, first;
            if (r > w || w - r > s->ring) r = w;
            n = (uint32_t)(w - r);
            at = (uint32_t)(r % s->ring);
            first = s->ring - at < n ? s->ring - at : n;
            memcpy(s->data, old.data + at, first);
            memcpy(s->data + first, old.data, n - first);
            s->h->paused = old.h->paused;
            s->h->vol_l = old.h->vol_l;
            s->h->vol_r = old.h->vol_r;
            s->h->rate_scale = old.h->rate_scale;
            SHZA_STORE(&s->h->write_bytes, (uint64_t)n);
            s->base = old.base + r / s->block;
            UnmapViewOfFile(old.h);
            CloseHandle(old.map);
            send_profile();
            SetEvent(g_wake);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

shza_stream *shza_open(uint32_t format, uint32_t channels, uint32_t rate, uint32_t ring_frames)
{
    shza_stream *s;
    uint32_t block;
    DWORD err;

    if (!shza_format_ok(format, channels, rate)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!shza_present()) { SetLastError(ERROR_BAD_UNIT); return 0; }
    block = shza_sample_bytes(format) * channels;
    if (ring_frames < 1024) ring_frames = 1024;
    if (ring_frames > SHZA_RING_MAX / block) ring_frames = SHZA_RING_MAX / block;

    s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (!s) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    s->format = format;
    s->channels = channels;
    s->rate = rate;
    s->block = block;
    s->ring = ring_frames * block;
    s->event = CreateEventW(0, FALSE, FALSE, 0);
    if (!s->event) { HeapFree(GetProcessHeap(), 0, s); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    AcquireSRWLockExclusive(&g_lock);
    err = connect_locked();
    if (!err) {
        send_profile();
        err = attach_stream(s);
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (err) {
        CloseHandle(s->event);
        HeapFree(GetProcessHeap(), 0, s);
        SetLastError(err);
        return 0;
    }
    return s;
}

void shza_close(shza_stream *s)
{
    if (!s) return;
    AcquireSRWLockShared(&g_lock);
    if (s->gen == g_gen && ctl_alive()) {
        const shza_ref ref = { s->slot, s->serial };
        call(SHZA_MSG_STREAM_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
    }
    ReleaseSRWLockShared(&g_lock);
    UnmapViewOfFile(s->h);
    CloseHandle(s->map);
    CloseHandle(s->event);
    HeapFree(GetProcessHeap(), 0, s);
}

uint32_t shza_writable(shza_stream *s)
{
    const uint64_t used = s->h->write_bytes - SHZA_LOAD(&s->h->read_bytes);
    return used >= s->ring ? 0 : (uint32_t)(s->ring - used) / s->block * s->block;
}

uint32_t shza_write(shza_stream *s, const void *data, uint32_t bytes)
{
    uint64_t w;
    uint32_t room, at, first;
    if (!stream_check(s)) return 0;
    w = s->h->write_bytes;
    room = shza_writable(s);
    if (bytes > room) bytes = room;
    bytes -= bytes % s->block;
    if (!bytes) return 0;
    at = (uint32_t)(w % s->ring);
    first = s->ring - at;
    if (first > bytes) first = bytes;
    memcpy(s->data + at, data, first);
    memcpy(s->data, (const uint8_t *)data + first, bytes - first);
    SHZA_STORE(&s->h->write_bytes, w + bytes);
    s->written += bytes / s->block;
    poke();
    return bytes;
}

uint64_t shza_written(shza_stream *s) { return s->written; }

uint64_t shza_played(shza_stream *s)
{
    const uint64_t p = s->base + SHZA_LOAD(&s->h->played_frames);
    return p > s->written ? s->written : p;
}

void shza_pause(shza_stream *s, int paused)
{
    SHZA_STORE(&s->h->paused, paused ? 1u : 0u);
    poke();
}

void shza_reset(shza_stream *s)
{
    const uint32_t req = s->h->reset_req + 1u;
    const uint64_t t0 = GetTickCount64();
    SHZA_STORE(&s->h->reset_req, req);
    poke();
    while (SHZA_LOAD(&s->h->reset_ack) != req) {
        int alive;
        AcquireSRWLockShared(&g_lock);
        alive = s->gen == g_gen && ctl_alive();
        ReleaseSRWLockShared(&g_lock);
        if (!alive || GetTickCount64() - t0 > 1000u) {                 /* no mixer to race with: do it here */
            SHZA_STORE(&s->h->read_bytes, s->h->write_bytes);
            SHZA_STORE(&s->h->played_frames, 0);
            SHZA_STORE(&s->h->reset_ack, req);
            break;
        }
        WaitForSingleObject(s->event, 2);
    }
    s->written = 0;
    s->base = 0;
}

void shza_set_volume(shza_stream *s, uint32_t left, uint32_t right)
{
    SHZA_STORE(&s->h->vol_l, left > SHZA_UNITY ? SHZA_UNITY : left);
    SHZA_STORE(&s->h->vol_r, right > SHZA_UNITY ? SHZA_UNITY : right);
}

void shza_get_volume(shza_stream *s, uint32_t *left, uint32_t *right)
{
    *left = SHZA_LOAD(&s->h->vol_l);
    *right = SHZA_LOAD(&s->h->vol_r);
}

void shza_set_rate_scale(shza_stream *s, uint32_t scale)
{
    if (scale < SHZA_UNITY / 16) scale = SHZA_UNITY / 16;
    if (scale > SHZA_UNITY * 16) scale = SHZA_UNITY * 16;
    SHZA_STORE(&s->h->rate_scale, scale);
}

HANDLE shza_wake_event(shza_stream *s) { return s->event; }

void shza_wait(shza_stream *s, uint32_t ms)
{
    WaitForSingleObject(s->event, ms);
    stream_check(s);
}

/* ---------------------------------------------------------------- volume mixer */
int shza_session_get(uint32_t pid, uint32_t *volume, uint32_t *mute, uint32_t *peak)
{
    uint32_t i;
    if (!pid) pid = GetCurrentProcessId();
    if (volume) *volume = SHZA_UNITY;
    if (mute) *mute = 0;
    if (peak) *peak = 0;
    if (!use()) return 0;
    for (i = 0; i < SHZA_MAX_SESSIONS; ++i) {
        const shza_session *e = &g_ctl->sessions[i];
        if (e->pid != pid) continue;
        if (volume) *volume = e->volume;
        if (mute) *mute = e->mute;
        if (peak) *peak = e->peak;
        break;
    }
    done();
    return 1;
}

int shza_session_set(uint32_t pid, uint32_t volume, uint32_t mute)
{
    shza_session_req q;
    DWORD err;
    q.pid = pid ? pid : GetCurrentProcessId();
    q.volume = volume;
    q.mute = mute;
    if (!use()) return 0;
    err = call(SHZA_MSG_SESSION_SET, &q, sizeof q, 0, 0, 0, 0);
    done();
    if (err) SetLastError(err);
    return !err;
}

uint32_t shza_sessions(shza_session *out, uint32_t max)
{
    uint32_t i, n = 0;
    if (!use()) return 0;
    for (i = 0; i < SHZA_MAX_SESSIONS && n < max; ++i)
        if (g_ctl->sessions[i].pid) out[n++] = g_ctl->sessions[i];
    done();
    return n;
}

void shza_meter(uint32_t *left, uint32_t *right)
{
    *left = *right = 0;
    AcquireSRWLockShared(&g_lock);          /* reading meters does not start a mixer */
    if (ctl_alive()) {
        *left = g_ctl->peak_left;
        *right = g_ctl->peak_right;
    }
    ReleaseSRWLockShared(&g_lock);
}

/* ---------------------------------------------------------------- sound processing */
void shza_fx_defaults_params(shza_fx_params *p)
{
    memset(p, 0, sizeof *p);
    p->size = sizeof *p;
    p->enabled = 1;
    p->spatial_amount = 0.7f;
}

int shza_fx_get(shza_fx_params *p)
{
    int tries;
    shza_fx_defaults_params(p);
    if (!use()) {
        shza_profile_load(speakers_name, p);
        return 0;
    }
    for (tries = 0; tries < 100; ++tries) {
        const uint32_t seq = SHZA_LOAD(&g_ctl->fx_seq);
        shza_fx_params q = g_ctl->fx;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (!(seq & 1u) && SHZA_LOAD(&g_ctl->fx_seq) == seq) {
            if (q.size == sizeof q) *p = q;
            break;
        }
        Sleep(1);
    }
    done();
    return 1;
}

int shza_fx_set_params(const shza_fx_params *p)
{
    shza_fx_req q;
    uint16_t copy[SHZA_NAME_CHARS];
    DWORD err;
    int ok = 0;
    if (p->size != sizeof *p || !use()) return 0;
    memset(&q, 0, sizeof q);
    q.have_fx = 1;
    q.fx = *p;
    err = call(SHZA_MSG_FX_SET, &q, sizeof q, 0, 0, 0, 0);
    if (!err) ok = shza_profile_save(output_name(g_ctl->selected_output, copy), p);
    done();
    if (err) SetLastError(err);
    return ok;
}

/* ---------------------------------------------------------------- outputs */
uint32_t shza_outputs(uint32_t *ids, uint16_t (*names)[SHZA_NAME_CHARS], uint32_t max)
{
    uint32_t i, n = 0;
    if (n < max && builtin_present()) {
        ids[n] = 0;
        memcpy(names[n], speakers_name, sizeof names[n]);
        ++n;
    }
    if (!use()) return n;
    for (i = 0; i < SHZA_MAX_OUTPUTS && n < max; ++i) {
        uint16_t copy[SHZA_NAME_CHARS];
        if (!g_ctl->outputs[i].present) continue;
        ids[n] = i + 1;
        memcpy(names[n], output_name(i + 1, copy), sizeof names[n]);
        ++n;
    }
    done();
    return n;
}

uint32_t shza_selected_output(void)
{
    uint32_t id;
    if (!use()) return 0;
    id = g_ctl->selected_output;
    done();
    return id;
}

int shza_select_output(uint32_t id)
{
    shza_fx_req q;
    uint16_t copy[SHZA_NAME_CHARS];
    DWORD err;
    if (id > SHZA_MAX_OUTPUTS || !use()) return 0;
    memset(&q, 0, sizeof q);
    q.output = id;
    shza_fx_defaults_params(&q.fx);
    q.have_fx = (uint32_t)shza_profile_load(output_name(id, copy), &q.fx);
    err = call(SHZA_MSG_OUTPUT_SELECT, &q, sizeof q, 0, 0, 0, 0);
    done();
    if (err) SetLastError(err);
    return !err;
}

/* lock held exclusively */
static DWORD attach_output(shza_output *o)
{
    shza_hello q;
    shza_reply a;
    HANDLE map = 0;
    shza_stream_hdr *h;
    DWORD err;
    memset(&q, 0, sizeof q);
    q.size = sizeof q;
    q.version = SHZA_VERSION;
    memcpy(q.name, o->name, sizeof q.name);
    memset(&a, 0, sizeof a);
    err = call(SHZA_MSG_OUTPUT_OPEN, &q, sizeof q, o->event, &a, &map, 1);
    if (err) return err;
    h = MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + SHZA_OUTPUT_RING);
    if (!h) {
        const shza_ref ref = { a.slot, a.serial };
        CloseHandle(map);
        call(SHZA_MSG_OUTPUT_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (o->h) UnmapViewOfFile(o->h);
    if (o->map) CloseHandle(o->map);
    o->map = map;
    o->h = h;
    o->data = (uint8_t *)h + SHZA_DATA_OFFSET;
    o->slot = a.slot;
    o->serial = a.serial;
    o->gen = g_gen;
    return 0;
}

static int output_check(shza_output *o)
{
    int ok;
    AcquireSRWLockShared(&g_lock);
    ok = o->gen == g_gen && ctl_alive();
    ReleaseSRWLockShared(&g_lock);
    if (ok) return 1;
    AcquireSRWLockExclusive(&g_lock);
    ok = !connect_locked() && (o->gen == g_gen || !attach_output(o));
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

shza_output *shza_output_register(const wchar_t *device_name)
{
    shza_output *o;
    uint32_t k;
    DWORD err;
    if (!device_name) return 0;
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (!o) return 0;
    for (k = 0; k + 1 < SHZA_NAME_CHARS && device_name[k]; ++k) o->name[k] = (uint16_t)device_name[k];
    o->event = CreateEventW(0, FALSE, FALSE, 0);
    if (!o->event) { HeapFree(GetProcessHeap(), 0, o); return 0; }
    AcquireSRWLockExclusive(&g_lock);
    err = connect_locked();
    if (!err) err = attach_output(o);
    ReleaseSRWLockExclusive(&g_lock);
    if (err) {
        CloseHandle(o->event);
        HeapFree(GetProcessHeap(), 0, o);
        SetLastError(err);
        return 0;
    }
    return o;
}

uint32_t shza_output_read(shza_output *o, int16_t *pcm, uint32_t frames, uint32_t timeout_ms)
{
    const uint64_t t0 = GetTickCount64();
    for (;;) {
        if (output_check(o)) {
            const uint64_t r = o->h->read_bytes, avail = SHZA_LOAD(&o->h->write_bytes) - r;
            if (avail >= 4 && avail <= SHZA_OUTPUT_RING) {
                uint32_t bytes = frames * 4u, at = (uint32_t)(r % SHZA_OUTPUT_RING), first;
                if (bytes > avail) bytes = (uint32_t)avail & ~3u;
                first = SHZA_OUTPUT_RING - at;
                if (first > bytes) first = bytes;
                memcpy(pcm, o->data + at, first);
                memcpy((uint8_t *)pcm + first, o->data, bytes - first);
                SHZA_STORE(&o->h->read_bytes, r + bytes);
                poke();
                return bytes / 4u;
            }
        }
        if (GetTickCount64() - t0 >= timeout_ms) return 0;
        poke();
        WaitForSingleObject(o->event, 5);
    }
}

void shza_output_set_latency(shza_output *o, uint32_t frames) { SHZA_STORE(&o->h->latency_frames, frames); }

void shza_output_close(shza_output *o)
{
    if (!o) return;
    AcquireSRWLockShared(&g_lock);
    if (o->gen == g_gen && ctl_alive()) {
        const shza_ref ref = { o->slot, o->serial };
        call(SHZA_MSG_OUTPUT_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
    }
    ReleaseSRWLockShared(&g_lock);
    UnmapViewOfFile(o->h);
    CloseHandle(o->map);
    CloseHandle(o->event);
    HeapFree(GetProcessHeap(), 0, o);
}

/* ---------------------------------------------------------------- external microphone */
static DWORD attach_input(shza_input *i)
{
    shza_hello q;
    shza_reply a;
    HANDLE map = 0;
    shza_stream_hdr *h;
    DWORD err;
    memset(&q, 0, sizeof q);
    q.size = sizeof q;
    q.version = SHZA_VERSION;
    memcpy(q.name, i->name, sizeof q.name);
    memset(&a, 0, sizeof a);
    err = call(SHZA_MSG_INPUT_OPEN, &q, sizeof q, i->event, &a, &map, 1);
    if (err) return err;
    h = MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + SHZA_INPUT_RING);
    if (!h) {
        const shza_ref ref = { a.slot, a.serial };
        CloseHandle(map);
        call(SHZA_MSG_INPUT_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (i->h) UnmapViewOfFile(i->h);
    if (i->map) CloseHandle(i->map);
    i->map = map;
    i->h = h;
    i->data = (uint8_t *)h + SHZA_DATA_OFFSET;
    i->slot = a.slot;
    i->serial = a.serial;
    i->gen = g_gen;
    return 0;
}

static int input_check(shza_input *i)
{
    int ok;
    AcquireSRWLockShared(&g_lock);
    ok = i->gen == g_gen && ctl_alive();
    ReleaseSRWLockShared(&g_lock);
    if (ok) return 1;
    AcquireSRWLockExclusive(&g_lock);
    ok = !connect_locked() && (i->gen == g_gen || !attach_input(i));
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}

shza_input *shza_input_register(const wchar_t *device_name)
{
    shza_input *i;
    uint32_t k;
    DWORD err;
    if (!device_name) return 0;
    i = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *i);
    if (!i) return 0;
    for (k = 0; k + 1 < SHZA_NAME_CHARS && device_name[k]; ++k) i->name[k] = (uint16_t)device_name[k];
    i->event = CreateEventW(0, FALSE, FALSE, 0);
    if (!i->event) { HeapFree(GetProcessHeap(), 0, i); return 0; }
    AcquireSRWLockExclusive(&g_lock);
    err = connect_locked();
    if (!err) err = attach_input(i);
    ReleaseSRWLockExclusive(&g_lock);
    if (err) {
        CloseHandle(i->event);
        HeapFree(GetProcessHeap(), 0, i);
        SetLastError(err);
        return 0;
    }
    return i;
}

int shza_input_wanted(shza_input *i) { return input_check(i) && !SHZA_LOAD(&i->h->paused); }

uint32_t shza_input_write(shza_input *i, const int16_t *pcm, uint32_t frames)
{
    uint64_t w, used;
    uint32_t bytes, at, first;
    if (!shza_input_wanted(i)) return 0;
    w = i->h->write_bytes;
    used = w - SHZA_LOAD(&i->h->read_bytes);
    if (used >= SHZA_INPUT_RING) return 0;
    bytes = (uint32_t)(SHZA_INPUT_RING - used) & ~3u;
    if (frames < bytes / 4u) bytes = frames * 4u;
    at = (uint32_t)(w % SHZA_INPUT_RING);
    first = SHZA_INPUT_RING - at;
    if (first > bytes) first = bytes;
    memcpy(i->data + at, pcm, first);
    memcpy(i->data, (const uint8_t *)pcm + first, bytes - first);
    SHZA_STORE(&i->h->write_bytes, w + bytes);
    poke();
    return bytes / 4u;
}

void shza_input_close(shza_input *i)
{
    if (!i) return;
    AcquireSRWLockShared(&g_lock);
    if (i->gen == g_gen && ctl_alive()) {
        const shza_ref ref = { i->slot, i->serial };
        call(SHZA_MSG_INPUT_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
    }
    ReleaseSRWLockShared(&g_lock);
    UnmapViewOfFile(i->h);
    CloseHandle(i->map);
    CloseHandle(i->event);
    HeapFree(GetProcessHeap(), 0, i);
}
