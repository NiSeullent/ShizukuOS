/* SPDX-License-Identifier: GPL-2.0-only
 * The recording side of the audio service client, for modules that record (winmm, mmdevapi). It is the whole client:
 * list this file instead of shza_client.c. */
#include "shza_client.c"
#include "shza_mix.c"
#include "shza_cap.c"

struct shza_capture {
    HANDLE map, event;
    shza_stream_hdr *h;
    const uint8_t *data;
    uint32_t slot, serial, gen, rate;
    uint64_t read;
    shza_capconv conv;
};

int shza_capture_present(void)
{
    shz_snd_capture_caps c;
    ULONG ret = 0;
    memset(&c, 0, sizeof c);
    c.size = sizeof c;
    if (NtShzSound(SHZ_SND_OP_CAPTURE_QUERY, 0, 0, &c, sizeof c, &ret) >= 0 && ret >= sizeof c && c.present == 1)
        return 1;
    {                                               /* or a headset's, which the mixer knows about */
        int external = 0;
        if (use()) {
            external = g_ctl->input_present != 0;
            done();
        }
        return external;
    }
}

/* lock held exclusively, connected */
static DWORD attach_capture(shza_capture *c)
{
    shza_capture_req q;
    shza_reply a;
    HANDLE got[1] = { 0 };
    shza_stream_hdr *h;
    DWORD err;
    q.instance = (uint64_t)(uintptr_t)&g_lock;
    memset(&a, 0, sizeof a);
    err = call(SHZA_MSG_CAPTURE_OPEN, &q, sizeof q, c->event, &a, got, 1);
    if (err) return err;
    h = MapViewOfFile(got[0], FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SHZA_DATA_OFFSET + SHZA_CAPTURE_RING);
    if (!h || h->size != sizeof *h || h->version != SHZA_VERSION || h->ring_bytes != SHZA_CAPTURE_RING) {
        if (h) UnmapViewOfFile(h);
        CloseHandle(got[0]);
        return ERROR_REVISION_MISMATCH;
    }
    if (c->h) UnmapViewOfFile(c->h);
    if (c->map) CloseHandle(c->map);
    c->h = h;
    c->map = got[0];
    c->data = (const uint8_t *)h + SHZA_DATA_OFFSET;
    c->slot = a.slot;
    c->serial = a.serial;
    c->gen = g_gen;
    c->read = SHZA_LOAD(&h->write_bytes);
    SHZA_STORE(&h->read_bytes, c->read);
    return 0;
}

/* 1 when attached to the running mixer; reconnects (at most every RETRY_MS) after it died */
static int capture_check(shza_capture *c)
{
    DWORD err = 1;
    AcquireSRWLockShared(&g_lock);
    if (c->gen == g_gen && ctl_alive()) { ReleaseSRWLockShared(&g_lock); return 1; }
    ReleaseSRWLockShared(&g_lock);
    AcquireSRWLockExclusive(&g_lock);
    if (!connect_locked()) err = c->gen == g_gen ? 0 : attach_capture(c);
    ReleaseSRWLockExclusive(&g_lock);
    return !err;
}

shza_capture *shza_capture_open(uint32_t format, uint32_t channels, uint32_t rate)
{
    shza_capture *c;
    DWORD err;
    c = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *c);
    if (!c) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!shza_capconv_init(&c->conv, format, channels, rate, 0)) { err = ERROR_BAD_FORMAT; goto fail; }
    if (!shza_capture_present()) { err = ERROR_DEV_NOT_EXIST; goto fail; }
    c->rate = rate;
    c->event = CreateEventW(0, FALSE, FALSE, 0);
    if (!c->event) { err = ERROR_NOT_ENOUGH_MEMORY; goto fail; }
    AcquireSRWLockExclusive(&g_lock);
    err = connect_locked();
    if (!err) err = attach_capture(c);
    ReleaseSRWLockExclusive(&g_lock);
    if (err) { CloseHandle(c->event); goto fail; }
    return c;
fail:
    HeapFree(GetProcessHeap(), 0, c);
    SetLastError(err);
    return 0;
}

uint32_t shza_capture_read(shza_capture *c, void *data, uint32_t bytes)
{
    const uint32_t want = bytes / c->conv.block_align;
    uint32_t done = 0;
    if (!capture_check(c)) return 0;
    while (done < want) {
        const uint64_t avail = SHZA_LOAD(&c->h->write_bytes) - c->read;
        const uint32_t at = (uint32_t)(c->read % SHZA_CAPTURE_RING);
        uint32_t contig, taken = 0, got;
        if (avail > SHZA_CAPTURE_RING) { c->read = SHZA_LOAD(&c->h->write_bytes); break; }
        contig = SHZA_CAPTURE_RING - at;
        if (contig > avail) contig = (uint32_t)avail;
        got = shza_capconv_run(&c->conv, (const int16_t *)(c->data + at), contig / 4u, &taken,
                               (uint8_t *)data + done * c->conv.block_align, want - done);
        c->read += (uint64_t)taken * 4u;
        done += got;
        if (!got && !taken) break;
    }
    SHZA_STORE(&c->h->read_bytes, c->read);
    return done * c->conv.block_align;
}

uint32_t shza_capture_available(shza_capture *c)
{
    uint64_t bytes;
    if (!capture_check(c)) return 0;
    bytes = SHZA_LOAD(&c->h->write_bytes) - c->read;
    if (bytes > SHZA_CAPTURE_RING) return 0;
    return (uint32_t)(bytes / 4u * c->rate / SHZA_DEVICE_RATE);
}

uint32_t shza_capture_dropped(shza_capture *c)
{
    return capture_check(c) ? c->h->underruns : 0;
}

void shza_capture_flush(shza_capture *c)
{
    if (!capture_check(c)) return;
    c->read = SHZA_LOAD(&c->h->write_bytes);
    SHZA_STORE(&c->h->read_bytes, c->read);
}

void shza_capture_wait(shza_capture *c, uint32_t ms)
{
    if (!capture_check(c)) { Sleep(ms); return; }
    WaitForSingleObject(c->event, ms);
}

void shza_capture_close(shza_capture *c)
{
    if (!c) return;
    AcquireSRWLockShared(&g_lock);
    if (c->gen == g_gen && ctl_alive()) {
        const shza_ref ref = { c->slot, c->serial };
        call(SHZA_MSG_CAPTURE_CLOSE, &ref, sizeof ref, 0, 0, 0, 0);
    }
    ReleaseSRWLockShared(&g_lock);
    UnmapViewOfFile(c->h);
    CloseHandle(c->map);
    CloseHandle(c->event);
    HeapFree(GetProcessHeap(), 0, c);
}
