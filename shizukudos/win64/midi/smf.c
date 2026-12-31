/* SPDX-License-Identifier: GPL-2.0-only
 * See smf.h. */
#include "smf.h"

#define DEFAULT_TEMPO 500000u           /* 120 quarter notes a minute */

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t be16(const uint8_t *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }

/* a variable length quantity of at most four bytes */
static int vlq(const uint8_t *p, uint32_t end, uint32_t *at, uint32_t *v)
{
    uint32_t n = 0, i;
    for (i = 0; i < 4; ++i) {
        if (*at >= end) return 0;
        n = n << 7 | (p[*at] & 0x7fu);
        if (!(p[(*at)++] & 0x80u)) { *v = n; return 1; }
    }
    return 0;
}

/* One track from p[at..end). With out == 0 only counts. Returns the number of events, or -1 when it is malformed.
 * A track that stops in the middle of an event keeps what came before (files cut short are common). */
static long track(const uint8_t *p, uint32_t at, uint32_t end, smf_event *out, uint32_t max, uint32_t *end_tick)
{
    uint32_t tick = 0, running = 0, n = 0;
    while (at < end) {
        uint32_t delta, len, status;
        smf_event e = { 0, 0, 0, 0, 0, 0, 0, 0 };
        if (!vlq(p, end, &at, &delta) || at >= end) break;
        if (delta > 0x7fffffffu - tick) return -1;
        tick += delta;
        status = p[at];
        if (status & 0x80u) ++at;
        else if (running) status = running;
        else return -1;
        e.tick = tick;
        if (status == 0xffu) {                                  /* meta event */
            uint32_t type;
            if (at >= end) break;
            type = p[at++];
            if (!vlq(p, end, &at, &len) || len > end - at) break;
            running = 0;
            if (type == 0x2f) break;                            /* end of track */
            if (type != 0x51 || len != 3) { at += len; continue; }
            e.status = SMF_TEMPO;
            e.data = (uint32_t)p[at] << 16 | (uint32_t)p[at + 1] << 8 | p[at + 2];
            at += len;
            if (!e.data) continue;
        } else if (status == 0xf0u || status == 0xf7u) {
            if (!vlq(p, end, &at, &len) || len > end - at) break;
            running = 0;
            if (status == 0xf7u) { at += len; continue; }       /* escaped or continued data: not sent on */
            e.status = SMF_SYSEX;
            e.data = at;
            e.len = len;
            at += len;
        } else if (status >= 0xf0u) {
            return -1;                                          /* system messages have no place in a file */
        } else {
            const uint32_t two = (status & 0xe0u) != 0xc0u;     /* all but program change and channel pressure */
            if (at + 1u + two > end) break;
            running = status;
            e.status = (uint8_t)status;
            e.d1 = p[at++] & 0x7fu;
            if (two) e.d2 = p[at++] & 0x7fu;
        }
        if (n >= max) return -1;
        if (out) out[n] = e;
        ++n;
    }
    if (tick > *end_tick) *end_tick = tick;
    return (long)n;
}

/* stable merge sort by tick: events of one tick keep their track order */
static void sort(smf_event *a, smf_event *tmp, uint32_t n)
{
    uint32_t w, i;
    for (w = 1; w < n; w *= 2) {
        for (i = 0; i < n; i += 2 * w) {
            uint32_t l = i, m = i + w < n ? i + w : n, r = i + 2 * w < n ? i + 2 * w : n, j = m, k = l;
            while (l < m && j < r) tmp[k++] = a[j].tick < a[l].tick ? a[j++] : a[l++];
            while (l < m) tmp[k++] = a[l++];
            while (j < r) tmp[k++] = a[j++];
        }
        for (i = 0; i < n; ++i) a[i] = tmp[i];
    }
}

static uint32_t clamp_ms(uint64_t us) { return us / 1000u > 0xfffffff0u ? 0xfffffff0u : (uint32_t)(us / 1000u); }

int smf_parse(const uint8_t *file, size_t size, smf_song *song, void *(*alloc)(size_t), void (*release)(void *))
{
    uint32_t base = 0, end, at, i, tracks, division, total = 0, last_tick = 0, tempo = DEFAULT_TEMPO;
    uint64_t us = 0;
    smf_event *tmp;
    int pass;

    song->ev = 0;
    song->count = song->end_tick = song->length_ms = song->ticks_per_second = 0;
    if (size < 14 || size > SMF_MAX_BYTES) return -1;
    end = (uint32_t)size;
    if (be32(file) == 0x52494646u) {                            /* "RIFF" .... "RMID" "data" */
        uint32_t c = 12;
        if (size < 20 || be32(file + 8) != 0x524d4944u) return -1;
        while (c + 8 <= end) {
            const uint32_t len = le32(file + c + 4);
            if (len > end - c - 8) return -1;
            if (be32(file + c) == 0x64617461u) { base = c + 8; end = base + len; break; }
            c += 8 + len + (len & 1u);
            if (c > (uint32_t)size) return -1;
        }
        if (!base) return -1;
    }
    if (end - base < 14 || be32(file + base) != 0x4d546864u) return -1;   /* "MThd" */
    if (be32(file + base + 4) < 6 || be32(file + base + 4) > end - base - 8) return -1;
    song->format = be16(file + base + 8);
    tracks = be16(file + base + 10);
    division = be16(file + base + 12);
    if (song->format > 2 || !tracks || tracks > 1024) return -1;
    if (division & 0x8000u) {
        const uint32_t fps = 256u - (division >> 8), per = division & 0xffu;
        if ((fps != 24 && fps != 25 && fps != 29 && fps != 30) || !per) return -1;
        song->division = 0;
        song->ticks_per_second = fps * per;
    } else if (!division) return -1;
    else song->division = division;
    song->tracks = tracks;

    for (pass = 0; pass < 2; ++pass) {
        uint32_t n = 0, found = 0;
        at = base + 8 + be32(file + base + 4);
        while (at + 8 <= end && found < tracks) {
            const uint32_t id = be32(file + at);
            uint32_t len = be32(file + at + 4);
            if (len > end - at - 8) len = end - at - 8;          /* a cut file */
            if (id == 0x4d54726bu) {                             /* "MTrk" */
                const long got = track(file, at + 8, at + 8 + len, pass ? song->ev + n : 0,
                                       (pass ? total : SMF_MAX_EVENTS) - n, &song->end_tick);
                if (got < 0) goto fail;
                n += (uint32_t)got;
                ++found;
            }
            at += 8 + len;
        }
        if (!found) goto fail;
        if (!pass) {
            total = n;
            song->ev = alloc((total ? total : 1) * sizeof *song->ev);
            if (!song->ev) return -1;
        }
    }
    song->count = total;
    if (total > 1) {
        tmp = alloc(total * sizeof *tmp);
        if (!tmp) goto fail;
        sort(song->ev, tmp, total);
        release(tmp);
    }
    for (i = 0; i < total; ++i) {
        smf_event *e = &song->ev[i];
        if (song->division) us += (uint64_t)(e->tick - last_tick) * tempo / song->division;
        else us = (uint64_t)e->tick * 1000000u / song->ticks_per_second;
        last_tick = e->tick;
        e->ms = clamp_ms(us);
        if (e->status == SMF_TEMPO) tempo = e->data;
    }
    if (song->division) us += (uint64_t)(song->end_tick - last_tick) * tempo / song->division;
    else us = (uint64_t)song->end_tick * 1000000u / song->ticks_per_second;
    song->length_ms = clamp_ms(us);
    return 0;
fail:
    if (song->ev) release(song->ev);
    song->ev = 0;
    song->count = 0;
    return -1;
}

void smf_free(smf_song *song, void (*release)(void *))
{
    if (song->ev) release(song->ev);
    song->ev = 0;
    song->count = 0;
}

uint32_t smf_find_ms(const smf_song *song, uint32_t ms)
{
    uint32_t lo = 0, hi = song->count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        if (song->ev[mid].ms < ms) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* the tempo in force at event index i (exclusive) and where it began */
static void tempo_before(const smf_song *song, uint32_t i, uint32_t *tempo, uint32_t *tick, uint32_t *ms)
{
    *tempo = DEFAULT_TEMPO;
    *tick = *ms = 0;
    while (i--) {
        if (song->ev[i].status != SMF_TEMPO) continue;
        *tempo = song->ev[i].data;
        *tick = song->ev[i].tick;
        *ms = song->ev[i].ms;
        return;
    }
}

uint32_t smf_tick_to_ms(const smf_song *song, uint32_t tick)
{
    uint32_t lo = 0, hi = song->count, tempo, from, ms;
    if (!song->division) return clamp_ms((uint64_t)tick * 1000000u / song->ticks_per_second);
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        if (song->ev[mid].tick <= tick) lo = mid + 1;
        else hi = mid;
    }
    tempo_before(song, lo, &tempo, &from, &ms);
    return clamp_ms((uint64_t)ms * 1000u + (uint64_t)(tick - from) * tempo / song->division);
}

uint32_t smf_ms_to_tick(const smf_song *song, uint32_t ms)
{
    uint32_t tempo, from, at;
    uint64_t t;
    if (!song->division) return (uint32_t)((uint64_t)ms * song->ticks_per_second / 1000u);
    tempo_before(song, smf_find_ms(song, ms + 1u), &tempo, &from, &at);
    t = from + (uint64_t)(ms - at) * 1000u * song->division / tempo;
    return t > 0x7fffffffu ? 0x7fffffffu : (uint32_t)t;
}
