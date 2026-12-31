/* SPDX-License-Identifier: GPL-2.0-only
 * Music's two text formats, playlists (M3U/M3U8) and synchronised lyrics (LRC). Both come from files people download,
 * so the parsers only look inside the given bytes and hand back offsets into them. Pure C; tests/test_music_list.c
 * fuzzes them on the host. */
#ifndef MUSIC_LIST_H
#define MUSIC_LIST_H
#include <stddef.h>
#include <string.h>

typedef struct ml_span { size_t off, len; } ml_span;
typedef struct ml_lyric { long long ms; size_t off, len; } ml_lyric;

/* One line of [*at, n): returns 0 at the end. *off and *len exclude CR/LF. */
static inline int ml_line(const char *d, size_t n, size_t *at, size_t *off, size_t *len)
{
    size_t i = *at;
    if (i >= n) return 0;
    *off = i;
    while (i < n && d[i] != '\n' && d[i] != '\r') ++i;
    *len = i - *off;
    if (i < n && d[i] == '\r') ++i;
    if (i < n && d[i] == '\n') ++i;
    *at = i;
    return 1;
}

static inline size_t ml_bom(const char *d, size_t n)
{
    return n >= 3 && (unsigned char)d[0] == 0xEF && (unsigned char)d[1] == 0xBB && (unsigned char)d[2] == 0xBF ? 3 : 0;
}

/* The file entries of a playlist, in order. Comments, empty lines, addresses ("scheme://") and lines holding a NUL
 * are left out. Returns how many were written to out (at most cap). */
static inline int ml_m3u(const char *d, size_t n, ml_span *out, int cap)
{
    size_t at = ml_bom(d, n), off, len, i;
    int count = 0;
    while (count < cap && ml_line(d, n, &at, &off, &len)) {
        int skip = 0;
        while (len && (d[off] == ' ' || d[off] == '\t')) { ++off; --len; }
        while (len && (d[off + len - 1] == ' ' || d[off + len - 1] == '\t')) --len;
        if (!len || d[off] == '#') continue;
        for (i = 0; i < len; ++i)
            if (!d[off + i] || (i + 2 < len && d[off + i] == ':' && d[off + i + 1] == '/' && d[off + i + 2] == '/')) skip = 1;
        if (skip) continue;
        out[count].off = off;
        out[count].len = len;
        ++count;
    }
    return count;
}

/* "[mm:ss]", "[mm:ss.x]" .. "[mm:ss.xxx]" at d[*i]; advances *i past it. */
static inline int ml_stamp(const char *d, size_t end, size_t *i, long long *ms)
{
    size_t p = *i;
    long long min = 0, sec = 0, frac = 0;
    int digits = 0, scale = 100;
    if (p >= end || d[p] != '[') return 0;
    for (++p; p < end && d[p] >= '0' && d[p] <= '9' && digits < 4; ++p, ++digits) min = min * 10 + d[p] - '0';
    if (!digits || p >= end || d[p] != ':') return 0;
    for (++p, digits = 0; p < end && d[p] >= '0' && d[p] <= '9' && digits < 2; ++p, ++digits) sec = sec * 10 + d[p] - '0';
    if (!digits || sec > 59) return 0;
    if (p < end && (d[p] == '.' || d[p] == ':'))
        for (++p, digits = 0; p < end && d[p] >= '0' && d[p] <= '9' && digits < 3; ++p, ++digits, scale /= 10)
            frac += (long long)(d[p] - '0') * scale;
    if (p >= end || d[p] != ']') return 0;
    *i = p + 1;
    *ms = (min * 60 + sec) * 1000 + frac;
    return 1;
}

/* Lyrics sorted by time. A line may carry several stamps; [offset:n] moves every time n ms earlier. Other tags are
 * ignored. Returns how many lines were written to out (at most cap). */
static inline int ml_lrc(const char *d, size_t n, ml_lyric *out, int cap)
{
    size_t at = ml_bom(d, n), off, len;
    long long offset = 0;
    int count = 0, i, j;
    while (ml_line(d, n, &at, &off, &len)) {
        size_t end = off + len, p = off, first;
        long long stamps[16], ms;
        int k = 0;
        if (len > 9 && !memcmp(d + off, "[offset:", 8)) {
            size_t q = off + 8;
            int neg = 0, digits = 0;
            long long v = 0;
            while (q < end && d[q] == ' ') ++q;
            if (q < end && (d[q] == '-' || d[q] == '+')) neg = d[q++] == '-';
            for (; q < end && d[q] >= '0' && d[q] <= '9' && digits < 7; ++q, ++digits) v = v * 10 + d[q] - '0';
            if (q < end && d[q] == ']') offset = neg ? -v : v;
            continue;
        }
        while (k < 16 && ml_stamp(d, end, &p, &ms)) stamps[k++] = ms;
        first = p;
        for (i = 0; i < k && count < cap; ++i) {
            out[count].ms = stamps[i];
            out[count].off = first;
            out[count].len = end - first;
            ++count;
        }
    }
    for (i = 0; i < count; ++i) out[i].ms = out[i].ms > offset ? out[i].ms - offset : 0;
    for (i = 1; i < count; ++i) {                          /* insertion sort: stable, and lyrics are nearly sorted */
        ml_lyric x = out[i];
        for (j = i; j > 0 && out[j - 1].ms > x.ms; --j) out[j] = out[j - 1];
        out[j] = x;
    }
    return count;
}

/* Shuffle: a song not yet played in this round, chosen by r; current counts as played. With every song played, wrap
 * starts a new round, otherwise -1. played[] has count entries and count > 0, 0 <= current < count. */
static inline int ml_shuffle_next(unsigned char *played, int count, int current, int wrap, unsigned r)
{
    int i, left = 0, k;
    played[current] = 1;
    for (i = 0; i < count; ++i) left += !played[i];
    if (!left) {
        if (!wrap) return -1;
        if (count < 2) return current;
        memset(played, 0, (size_t)count);
        played[current] = 1;
        left = count - 1;
    }
    k = (int)(r % (unsigned)left);
    for (i = 0; i < count; ++i)
        if (!played[i] && !k--) return i;
    return -1;
}

/* The line being sung at ms, or -1 before the first. */
static inline int ml_at(const ml_lyric *l, int count, long long ms)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (l[mid].ms <= ms) lo = mid + 1;
        else hi = mid;
    }
    return lo - 1;
}
#endif
