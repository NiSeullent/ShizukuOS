/* SPDX-License-Identifier: GPL-2.0-only
 * See hda_ring.h. No hardware access and no kernel dependency: audio_hda.c and host/test_audio_hda.c link this object.
 */
#include "hda_ring.h"

/* copy `len` bytes (src == 0: silence) to stream position `at` of the cyclic buffer */
static void ring_put(hda_ring *r, uint64_t at, const uint8_t *src, uint32_t len)
{
    uint32_t off = (uint32_t)(at % HDA_RING_BYTES);
    while (len) {
        uint8_t *d = r->page[off / HDA_PAGE_BYTES] + off % HDA_PAGE_BYTES;
        uint32_t n = HDA_PAGE_BYTES - off % HDA_PAGE_BYTES, i;
        if (n > len) n = len;
        if (src) { for (i = 0; i < n; ++i) d[i] = src[i]; src += n; }
        else for (i = 0; i < n; ++i) d[i] = 0;
        len -= n;
        off = (off + n) % HDA_RING_BYTES;
    }
}

static hda_ring_entry *entry(hda_ring *r, unsigned i) { return &r->q[(r->q_head + i) % AUDIO_RING_SLOTS]; }

static void append(hda_ring *r, hda_ring_entry *e)
{
    const uint32_t len = e->bytes - e->skip;
    e->start = r->wr;
    ring_put(r, r->wr, r->ops->slot_cpu(r->ctx, e->slot) + e->skip, len);
    r->wr += len;
}

static int halt(hda_ring *r)
{
    if (r->ops->halt(r->ctx)) return -1;
    r->dma = 0;
    return 0;
}

/* Restart from a reset stream: the queue moves to the start of the ring. */
static int arm(hda_ring *r)
{
    unsigned i;
    if (halt(r)) return -1;
    ring_put(r, 0, 0, HDA_RING_BYTES);
    r->rd = r->wr = r->zeroed = 0;
    r->last_lpib = 0;
    for (i = 0; i < r->q_count; ++i) append(r, entry(r, i));
    if (r->ops->run(r->ctx)) return -1;
    r->dma = 1;
    r->last_ms = r->ops->now_ms(r->ctx);
    r->state = HDA_RING_RUNNING;
    return 0;
}

/* Follows the link position: silences consumed bytes and, while playing, drops consumed slots. */
static void advance(hda_ring *r)
{
    uint32_t pos, delta;
    uint64_t now;
    if (!r->dma) return;
    pos = r->ops->lpib(r->ctx) % HDA_RING_BYTES;
    now = r->ops->now_ms(r->ctx);
    delta = (pos + HDA_RING_BYTES - r->last_lpib) % HDA_RING_BYTES;
    r->last_lpib = pos;
    r->rd += delta;
    /* Not serviced for longer than one turn of the ring: the position alone is ambiguous, but everything written has
     * necessarily gone out by now. A whole turn is added so that rd keeps naming the same ring offset. */
    if (now - r->last_ms >= HDA_RING_BYTES / HDA_RING_BYTES_PER_MS && r->rd < r->wr) r->rd += HDA_RING_BYTES;
    r->last_ms = now;
    if (r->rd > r->zeroed) {
        uint64_t n = r->rd - r->zeroed;
        ring_put(r, r->zeroed, 0, n > HDA_RING_BYTES ? HDA_RING_BYTES : (uint32_t)n);
        r->zeroed = r->rd;
    }
    while (r->state == HDA_RING_RUNNING && r->q_count) {
        const hda_ring_entry *e = entry(r, 0);
        if (r->rd < e->start + (e->bytes - e->skip)) break;
        r->q_head = (r->q_head + 1u) % AUDIO_RING_SLOTS;
        --r->q_count;
    }
}

void hda_ring_service(hda_ring *r)
{
    advance(r);
    if (r->dma && (r->state == HDA_RING_PAUSED || !r->q_count) && r->rd >= r->wr + HDA_RING_DRAIN &&
        !halt(r) && r->state == HDA_RING_RUNNING)            /* an unproven halt stays running: stop() reports it */
        r->state = HDA_RING_DRAINED;
}

/* Copies the last `n` queued slots behind the data already in the ring of the running engine. */
static void publish(hda_ring *r, unsigned n)
{
    unsigned i;
    /* too close to (or behind) the link position: leave a little more silence rather than lose samples */
    if (r->wr < r->rd + HDA_RING_GUARD) r->wr = (r->rd + HDA_RING_GUARD + 3u) & ~3ull;
    for (i = r->q_count - n; i < r->q_count; ++i) append(r, entry(r, i));
}

void hda_ring_init(hda_ring *r, const hda_ring_ops *ops, void *ctx)
{
    unsigned i;
    r->ops = ops;
    r->ctx = ctx;
    r->q_head = r->q_count = 0;
    r->last_lvi = AUDIO_RING_SLOTS - 1u;
    r->state = HDA_RING_STOPPED;
    r->dma = 0;
    r->rd = r->wr = r->zeroed = 0;
    r->last_lpib = 0;
    r->last_ms = 0;
    for (i = 0; i < AUDIO_RING_SLOTS; ++i) r->slot_bytes[i] = 0;
}

void hda_ring_slot_program(hda_ring *r, unsigned slot, uint32_t samples16)
{
    if (slot < AUDIO_RING_SLOTS && samples16 <= AUDIO_SLOT_BYTES / 2u) r->slot_bytes[slot] = samples16 * 2u;
}

/* Takes over the slots after last_lvi up to `lvi`; returns how many. */
static unsigned take(hda_ring *r, unsigned lvi)
{
    const unsigned n = (lvi + AUDIO_RING_SLOTS - r->last_lvi) % AUDIO_RING_SLOTS;
    unsigned i;
    for (i = 0; i < n && r->q_count < AUDIO_RING_SLOTS; ++i) {
        const unsigned s = (r->last_lvi + 1u) % AUDIO_RING_SLOTS;
        hda_ring_entry *e = entry(r, r->q_count++);
        e->slot = (uint8_t)s;
        e->bytes = r->slot_bytes[s];
        e->skip = 0;
        e->start = ~0ull;                                   /* not in the ring yet */
        r->last_lvi = s;
    }
    return i;
}

int hda_ring_start(hda_ring *r, unsigned lvi)
{
    if (lvi >= AUDIO_RING_SLOTS) return -1;
    r->q_head = r->q_count = 0;
    r->last_lvi = AUDIO_RING_SLOTS - 1u;                    /* a stream always starts at slot 0 */
    r->state = HDA_RING_STOPPED;
    (void)take(r, lvi);
    /* a full queue never ends at slot 31 (at most 31 slots are in flight), so 0..lvi is exact */
    return arm(r);
}

int hda_ring_extend(hda_ring *r, unsigned lvi)
{
    unsigned added;
    if (lvi >= AUDIO_RING_SLOTS) return -1;
    if (r->state == HDA_RING_STOPPED) return -1;
    hda_ring_service(r);
    added = take(r, lvi);
    if (!added) return 0;
    if (r->state == HDA_RING_DRAINED) return arm(r);
    if (r->state == HDA_RING_RUNNING) publish(r, added);
    return 0;                                               /* paused: copied on resume */
}

void hda_ring_position(hda_ring *r, audio_hw_pos *p)
{
    hda_ring_service(r);
    if (r->q_count) {
        const hda_ring_entry *e = entry(r, 0);
        uint64_t done = e->skip;
        if (r->rd > e->start) done += r->rd - e->start;
        if (done > e->bytes) done = e->bytes;
        p->sr = r->state == HDA_RING_RUNNING ? 0 : AUDIO_SR_DCH;
        p->civ = e->slot;
        p->picb = (e->bytes - (uint32_t)done) / 2u;
    } else {
        /* Everything taken over is consumed, so the current slot is the one after it. Reporting that (not the last
         * consumed one) keeps audio.c from retiring slots it has queued but not yet handed over (while paused). */
        p->sr = AUDIO_SR_DCH | AUDIO_SR_CELV;               /* out of data, even while silence still drains */
        p->civ = (r->last_lvi + 1u) % AUDIO_RING_SLOTS;
        p->picb = r->slot_bytes[p->civ] / 2u;
    }
}

int hda_ring_pause(hda_ring *r, int pause)
{
    unsigned i;
    if (r->state == HDA_RING_STOPPED) return -1;
    if (pause) {
        hda_ring_service(r);
        if (r->state == HDA_RING_PAUSED) return 0;
        for (i = 0; i < r->q_count; ++i) {                  /* keep what the engine has not fetched; unpublish it */
            hda_ring_entry *e = entry(r, i);
            if (r->rd > e->start) {
                uint64_t done = r->rd - e->start;
                if (done > e->bytes - e->skip) done = e->bytes - e->skip;
                e->skip += (uint32_t)done & ~3u;            /* whole stereo frames */
            }
            e->start = ~0ull;
        }
        if (r->dma && r->wr > r->rd) {
            ring_put(r, r->rd, 0, (uint32_t)(r->wr - r->rd));
            r->wr = r->rd;
        }
        r->state = HDA_RING_PAUSED;
        return 0;
    }
    if (r->state != HDA_RING_PAUSED) return 0;
    hda_ring_service(r);
    if (!r->dma) {
        if (!r->q_count) { r->state = HDA_RING_DRAINED; return 0; }
        return arm(r);
    }
    r->state = HDA_RING_RUNNING;
    publish(r, r->q_count);
    return 0;
}

int hda_ring_stop(hda_ring *r)
{
    if (halt(r)) return -1;
    r->state = HDA_RING_STOPPED;
    r->q_head = r->q_count = 0;
    r->last_lvi = AUDIO_RING_SLOTS - 1u;
    r->rd = r->wr = r->zeroed = 0;
    return 0;
}
