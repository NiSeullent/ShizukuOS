/* SPDX-License-Identifier: GPL-2.0-only
 * See shza_client.h. External outputs: the mixer keeps the output ring a few blocks ahead and no further, so the rate at
 * which the provider calls shza_output_read() is the playback clock. */
#include "shza_client.h"
#include <string.h>

long NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);
#include "../../abi/shz_audio.h"
#include "shza_profile.c"

#define SERVER_STALE_MS 2000u
#define SERVER_START_MS 8000u

static HANDLE g_lock, g_wake, g_ctlmap;
static shza_control *g_ctl;
static volatile LONG g_attach_state;        /* 0 none, 1 attaching, 2 ready */

struct shza_stream {
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t slot, ring, block;
    uint64_t written;                       /* source frames since open or reset */
};

struct shza_output {
    HANDLE map, event;
    shza_stream_hdr *h;
    uint8_t *data;
    uint32_t slot, ring;
};

/* ---------------------------------------------------------------- connection */
static int attach(void)
{
    if (g_attach_state == 2) return 1;
    while (InterlockedCompareExchange(&g_attach_state, 1, 0) != 0) {
        if (g_attach_state == 2) return 1;
        Sleep(1);
    }
    g_lock = CreateMutexW(0, FALSE, SHZA_NAME_LOCK);
    g_wake = CreateEventW(0, FALSE, FALSE, SHZA_NAME_WAKE);
    g_ctlmap = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, sizeof(shza_control), SHZA_NAME_CONTROL);
    g_ctl = g_ctlmap ? MapViewOfFile(g_ctlmap, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(shza_control)) : 0;
    if (!g_lock || !g_wake || !g_ctl) {
        if (g_ctl) UnmapViewOfFile(g_ctl);
        if (g_ctlmap) CloseHandle(g_ctlmap);
        if (g_wake) CloseHandle(g_wake);
        if (g_lock) CloseHandle(g_lock);
        g_ctl = 0; g_ctlmap = g_wake = g_lock = 0;
        InterlockedExchange(&g_attach_state, 0);
        return 0;
    }
    InterlockedExchange(&g_attach_state, 2);
    return 1;
}

static int lock(void)
{
    const DWORD w = WaitForSingleObject(g_lock, 5000);
    if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) return 0;
    if (!g_ctl->size) {                     /* first user since boot: the section starts zero filled */
        g_ctl->version = SHZA_VERSION;
        g_ctl->size = sizeof *g_ctl;
    }
    if (g_ctl->size != sizeof *g_ctl || g_ctl->version != SHZA_VERSION) { ReleaseMutex(g_lock); return 0; }
    return 1;
}
static void unlock(void) { ReleaseMutex(g_lock); }

static int server_alive(void)
{
    const uint64_t beat = SHZA_LOAD(&g_ctl->heartbeat_ms);
    return SHZA_LOAD(&g_ctl->server_pid) && GetTickCount64() - beat < SERVER_STALE_MS;
}

static void spawn_server(void)
{
    static const WCHAR tail[] = L"\\SHZAUDIO.EXE";
    WCHAR path[MAX_PATH + 16], cmd[MAX_PATH + 16];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    UINT i;
    if (!n || n >= MAX_PATH) return;
    for (i = 0; i < sizeof tail / sizeof tail[0]; ++i) path[n + i] = tail[i];
    for (i = 0; (cmd[i] = path[i]) != 0; ++i) { }
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    /* Outside the caller's job when the job allows it, so that closing one program does not silence the others. */
    if (!CreateProcessW(path, cmd, 0, 0, FALSE, CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB, 0, 0, &si, &pi)) {
        for (i = 0; (cmd[i] = path[i]) != 0; ++i) { }
        if (!CreateProcessW(path, cmd, 0, 0, FALSE, CREATE_NO_WINDOW, 0, 0, &si, &pi)) return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static int ensure_server(void)
{
    const uint64_t t0 = GetTickCount64();
    uint64_t spawned = 0;
    for (;;) {
        if (server_alive()) return 1;
        if (!spawned || GetTickCount64() - spawned > 2500u) {
            spawned = GetTickCount64();
            spawn_server();
        }
        if (GetTickCount64() - t0 > SERVER_START_MS) return 0;
        Sleep(5);
    }
}

/* ---------------------------------------------------------------- names */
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

/* lock held. The session of `pid`, creating this process' one (and reusing a dead one) when asked. */
static int find_session(uint32_t pid, int create)
{
    uint32_t i;
    int free_at = -1, idle_at = -1;
    for (i = 0; i < SHZA_MAX_SESSIONS; ++i) {
        const shza_session *s = &g_ctl->sessions[i];
        if (s->pid == pid) return (int)i;
        if (!s->pid && free_at < 0) free_at = (int)i;
        else if (s->pid && !s->refs && idle_at < 0) idle_at = (int)i;
    }
    if (!create) return -1;
    if (free_at < 0) free_at = idle_at;
    if (free_at < 0) return -1;
    memset(&g_ctl->sessions[free_at], 0, sizeof g_ctl->sessions[0]);
    exe_name(g_ctl->sessions[free_at].name);
    g_ctl->sessions[free_at].volume = SHZA_UNITY;
    g_ctl->sessions[free_at].pid = pid;
    return free_at;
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

static int external_present(void)
{
    uint32_t i;
    for (i = 0; i < SHZA_MAX_OUTPUTS; ++i) {
        const int32_t st = SHZA_LOAD(&g_ctl->outputs[i].slot.state);
        if (st == SHZA_SLOT_READY || st == SHZA_SLOT_OPEN) return 1;
    }
    return 0;
}

int shza_present(void)
{
    if (builtin_present()) return 1;
    return attach() && external_present();
}

int shza_format_ok(uint32_t format, uint32_t channels, uint32_t rate)
{
    return shza_sample_bytes(format) && channels >= 1 && channels <= 8 && rate >= 8000 && rate <= 192000;
}

/* ---------------------------------------------------------------- streams */
shza_stream *shza_open(uint32_t format, uint32_t channels, uint32_t rate, uint32_t ring_frames)
{
    shza_stream *s;
    WCHAR name[64];
    uint32_t i, block, ring, serial, pid = GetCurrentProcessId();
    int session;
    DWORD err = ERROR_NOT_ENOUGH_MEMORY;

    if (!shza_format_ok(format, channels, rate)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    if (!attach() || !shza_present()) { SetLastError(ERROR_BAD_UNIT); return 0; }
    block = shza_sample_bytes(format) * channels;
    if (ring_frames < 1024) ring_frames = 1024;
    if (ring_frames > SHZA_RING_MAX / block) ring_frames = SHZA_RING_MAX / block;
    ring = ring_frames * block;

    s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (!s) { SetLastError(err); return 0; }
    s->ring = ring;
    s->block = block;
    s->event = 0;
    if (!ensure_server()) { err = ERROR_SERVICE_REQUEST_TIMEOUT; goto fail; }
    if (!lock()) { err = ERROR_TIMEOUT; goto fail; }
    for (i = 0; i < SHZA_MAX_STREAMS && g_ctl->streams[i].state != SHZA_SLOT_FREE; ++i) { }
    session = i < SHZA_MAX_STREAMS ? find_session(pid, 1) : -1;
    if (session < 0) { unlock(); err = ERROR_TOO_MANY_OPEN_FILES; goto fail; }
    serial = ++g_ctl->next_serial;
    object_name(name, SHZA_NAME_STREAM, pid, serial);
    s->map = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, SHZA_DATA_OFFSET + ring, name);
    s->h = s->map ? MapViewOfFile(s->map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + ring) : 0;
    object_name(name, SHZA_NAME_STREAM_EVENT, pid, serial);
    s->event = CreateEventW(0, FALSE, FALSE, name);
    if (!s->h || !s->event) { unlock(); goto fail; }
    s->data = (uint8_t *)s->h + SHZA_DATA_OFFSET;
    s->h->size = sizeof *s->h;
    s->h->version = SHZA_VERSION;
    s->h->format = format;
    s->h->channels = channels;
    s->h->rate = rate;
    s->h->block_align = block;
    s->h->ring_bytes = ring;
    s->h->session = (uint32_t)session;
    s->h->vol_l = s->h->vol_r = SHZA_UNITY;
    s->h->rate_scale = SHZA_UNITY;
    ++g_ctl->sessions[session].refs;
    s->slot = i;
    g_ctl->streams[i].pid = pid;
    g_ctl->streams[i].serial = serial;
    SHZA_STORE(&g_ctl->streams[i].state, SHZA_SLOT_READY);
    unlock();
    SetEvent(g_wake);
    return s;
fail:
    if (s->h) UnmapViewOfFile(s->h);
    if (s->map) CloseHandle(s->map);
    if (s->event) CloseHandle(s->event);
    HeapFree(GetProcessHeap(), 0, s);
    SetLastError(err);
    return 0;
}

void shza_close(shza_stream *s)
{
    if (!s) return;
    if (lock()) {
        shza_slot *slot = &g_ctl->streams[s->slot];
        const uint32_t session = s->h->session;
        if (session < SHZA_MAX_SESSIONS && g_ctl->sessions[session].pid == GetCurrentProcessId() && g_ctl->sessions[session].refs)
            --g_ctl->sessions[session].refs;
        SHZA_STORE(&slot->state, server_alive() ? SHZA_SLOT_CLOSING : SHZA_SLOT_FREE);
        unlock();
    }
    SetEvent(g_wake);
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
    const uint64_t w = s->h->write_bytes;
    uint32_t room = shza_writable(s), at, first;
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
    SetEvent(g_wake);
    return bytes;
}

uint64_t shza_written(shza_stream *s) { return s->written; }

uint64_t shza_played(shza_stream *s)
{
    const uint64_t p = SHZA_LOAD(&s->h->played_frames);
    return p > s->written ? s->written : p;
}

void shza_pause(shza_stream *s, int paused)
{
    SHZA_STORE(&s->h->paused, paused ? 1u : 0u);
    SetEvent(g_wake);
}

void shza_reset(shza_stream *s)
{
    const uint32_t req = s->h->reset_req + 1u;
    const uint64_t t0 = GetTickCount64();
    SHZA_STORE(&s->h->reset_req, req);
    SetEvent(g_wake);
    while (SHZA_LOAD(&s->h->reset_ack) != req) {
        if (!server_alive() || GetTickCount64() - t0 > 1000u) {         /* no mixer to race with: do it here */
            SHZA_STORE(&s->h->read_bytes, s->h->write_bytes);
            SHZA_STORE(&s->h->played_frames, 0);
            SHZA_STORE(&s->h->reset_ack, req);
            break;
        }
        WaitForSingleObject(s->event, 2);
    }
    s->written = 0;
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
    if (!server_alive()) ensure_server();   /* the new mixer finds the slot and carries on from read_bytes */
}

/* ---------------------------------------------------------------- volume mixer */
int shza_session_get(uint32_t pid, uint32_t *volume, uint32_t *mute, uint32_t *peak)
{
    int i;
    if (!pid) pid = GetCurrentProcessId();
    if (!attach() || !lock()) return 0;
    i = find_session(pid, 0);
    if (i >= 0) {
        if (volume) *volume = g_ctl->sessions[i].volume;
        if (mute) *mute = g_ctl->sessions[i].mute;
        if (peak) *peak = g_ctl->sessions[i].peak;
    } else {
        if (volume) *volume = SHZA_UNITY;
        if (mute) *mute = 0;
        if (peak) *peak = 0;
    }
    unlock();
    return 1;
}

int shza_session_set(uint32_t pid, uint32_t volume, uint32_t mute)
{
    int i;
    if (!pid) pid = GetCurrentProcessId();
    if (!attach() || !lock()) return 0;
    i = find_session(pid, pid == GetCurrentProcessId());
    if (i >= 0) {
        g_ctl->sessions[i].volume = volume > SHZA_UNITY ? SHZA_UNITY : volume;
        g_ctl->sessions[i].mute = mute ? 1u : 0u;
    }
    unlock();
    SetEvent(g_wake);
    return i >= 0;
}

uint32_t shza_sessions(shza_session *out, uint32_t max)
{
    uint32_t i, n = 0;
    if (!attach() || !lock()) return 0;
    for (i = 0; i < SHZA_MAX_SESSIONS && n < max; ++i)
        if (g_ctl->sessions[i].pid) out[n++] = g_ctl->sessions[i];
    unlock();
    return n;
}

void shza_meter(uint32_t *left, uint32_t *right)
{
    *left = *right = 0;
    if (!attach() || !server_alive()) return;
    *left = g_ctl->peak_left;
    *right = g_ctl->peak_right;
}

/* ---------------------------------------------------------------- sound processing */
static const uint16_t speakers_name[SHZA_NAME_CHARS] = { 'S', 'p', 'e', 'a', 'k', 'e', 'r', 's', 0 };

void shza_fx_defaults_params(shza_fx_params *p)
{
    memset(p, 0, sizeof *p);
    p->size = sizeof *p;
    p->enabled = 1;
    p->spatial_amount = 0.7f;
}

int shza_fx_get(shza_fx_params *p)
{
    shza_fx_defaults_params(p);
    if (!attach() || !lock()) return 0;
    if (server_alive() && g_ctl->fx.size == sizeof *p) *p = g_ctl->fx;
    else shza_profile_load(speakers_name, p);
    unlock();
    return 1;
}

int shza_fx_set_params(const shza_fx_params *p)
{
    uint32_t id;
    int ok;
    if (p->size != sizeof *p || !attach() || !lock()) return 0;
    g_ctl->fx = *p;
    SHZA_STORE(&g_ctl->fx_seq, g_ctl->fx_seq + 1u);
    id = g_ctl->selected_output;
    ok = shza_profile_save(id && id <= SHZA_MAX_OUTPUTS ? g_ctl->outputs[id - 1].name : speakers_name, p);
    unlock();
    SetEvent(g_wake);
    return ok;
}

/* ---------------------------------------------------------------- outputs */
uint32_t shza_outputs(uint32_t *ids, uint16_t (*names)[SHZA_NAME_CHARS], uint32_t max)
{
    static const uint16_t builtin[SHZA_NAME_CHARS] = { 'S', 'p', 'e', 'a', 'k', 'e', 'r', 's', 0 };
    uint32_t i, n = 0;
    if (n < max && builtin_present()) {
        ids[n] = 0;
        memcpy(names[n], builtin, sizeof builtin);
        ++n;
    }
    if (!attach() || !lock()) return n;
    for (i = 0; i < SHZA_MAX_OUTPUTS && n < max; ++i) {
        const int32_t st = g_ctl->outputs[i].slot.state;
        if (st != SHZA_SLOT_READY && st != SHZA_SLOT_OPEN) continue;
        ids[n] = i + 1;
        memcpy(names[n], g_ctl->outputs[i].name, sizeof names[n]);
        ++n;
    }
    unlock();
    return n;
}

uint32_t shza_selected_output(void) { return attach() ? g_ctl->selected_output : 0; }

int shza_select_output(uint32_t id)
{
    int ok;
    if (!attach() || !lock()) return 0;
    ok = !id || (id <= SHZA_MAX_OUTPUTS && (g_ctl->outputs[id - 1].slot.state == SHZA_SLOT_READY ||
                                            g_ctl->outputs[id - 1].slot.state == SHZA_SLOT_OPEN));
    if (ok) g_ctl->selected_output = id;
    unlock();
    SetEvent(g_wake);
    return ok;
}

shza_output *shza_output_register(const wchar_t *device_name)
{
    const uint32_t ring = 8192u * 4u, pid = GetCurrentProcessId();
    shza_output *o;
    WCHAR name[64];
    uint32_t i, k, serial;
    if (!device_name || !attach()) return 0;
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (!o) return 0;
    o->ring = ring;
    if (!ensure_server() || !lock()) goto fail;
    for (i = 0; i < SHZA_MAX_OUTPUTS && g_ctl->outputs[i].slot.state != SHZA_SLOT_FREE; ++i) { }
    if (i == SHZA_MAX_OUTPUTS) { unlock(); goto fail; }
    serial = ++g_ctl->next_serial;
    object_name(name, SHZA_NAME_OUTPUT, pid, serial);
    o->map = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, SHZA_DATA_OFFSET + ring, name);
    o->h = o->map ? MapViewOfFile(o->map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + ring) : 0;
    object_name(name, SHZA_NAME_OUTPUT_EVENT, pid, serial);
    o->event = CreateEventW(0, FALSE, FALSE, name);
    if (!o->h || !o->event) { unlock(); goto fail; }
    o->data = (uint8_t *)o->h + SHZA_DATA_OFFSET;
    o->h->size = sizeof *o->h;
    o->h->version = SHZA_VERSION;
    o->h->format = SHZA_FMT_S16;
    o->h->channels = 2;
    o->h->rate = SHZA_DEVICE_RATE;
    o->h->block_align = 4;
    o->h->ring_bytes = ring;
    for (k = 0; k + 1 < SHZA_NAME_CHARS && device_name[k]; ++k) g_ctl->outputs[i].name[k] = (uint16_t)device_name[k];
    for (; k < SHZA_NAME_CHARS; ++k) g_ctl->outputs[i].name[k] = 0;
    o->slot = i;
    g_ctl->outputs[i].slot.pid = pid;
    g_ctl->outputs[i].slot.serial = serial;
    SHZA_STORE(&g_ctl->outputs[i].slot.state, SHZA_SLOT_READY);
    g_ctl->selected_output = i + 1;             /* a newly connected device takes over, as headphones do */
    unlock();
    SetEvent(g_wake);
    return o;
fail:
    if (o->h) UnmapViewOfFile(o->h);
    if (o->map) CloseHandle(o->map);
    if (o->event) CloseHandle(o->event);
    HeapFree(GetProcessHeap(), 0, o);
    return 0;
}

uint32_t shza_output_read(shza_output *o, int16_t *pcm, uint32_t frames, uint32_t timeout_ms)
{
    const uint64_t t0 = GetTickCount64();
    for (;;) {
        const uint64_t r = o->h->read_bytes, avail = SHZA_LOAD(&o->h->write_bytes) - r;
        if (avail >= 4 && avail <= o->ring) {
            uint32_t bytes = frames * 4u, at = (uint32_t)(r % o->ring), first;
            if (bytes > avail) bytes = (uint32_t)avail & ~3u;
            first = o->ring - at;
            if (first > bytes) first = bytes;
            memcpy(pcm, o->data + at, first);
            memcpy((uint8_t *)pcm + first, o->data, bytes - first);
            SHZA_STORE(&o->h->read_bytes, r + bytes);
            SetEvent(g_wake);
            return bytes / 4u;
        }
        if (GetTickCount64() - t0 >= timeout_ms) return 0;
        SetEvent(g_wake);
        WaitForSingleObject(o->event, 5);
        if (!server_alive()) ensure_server();
    }
}

void shza_output_set_latency(shza_output *o, uint32_t frames) { SHZA_STORE(&o->h->latency_frames, frames); }

void shza_output_close(shza_output *o)
{
    if (!o) return;
    if (lock()) {
        if (g_ctl->selected_output == o->slot + 1) g_ctl->selected_output = 0;
        SHZA_STORE(&g_ctl->outputs[o->slot].slot.state, server_alive() ? SHZA_SLOT_CLOSING : SHZA_SLOT_FREE);
        unlock();
    }
    SetEvent(g_wake);
    UnmapViewOfFile(o->h);
    CloseHandle(o->map);
    CloseHandle(o->event);
    HeapFree(GetProcessHeap(), 0, o);
}
