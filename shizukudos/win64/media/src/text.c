/* SPDX-License-Identifier: GPL-2.0-only
 * Text of media files: encodings and subtitle markup. All input is untrusted; every read is bounded. */
#include <string.h>
#include "text.h"
#include "cp949_tab.h"

/* one UTF-8 sequence at s (n bytes left): its length and code point, or 0 when ill-formed */
static int utf8_next(const unsigned char *s, size_t n, uint32_t *cp)
{
    uint32_t c = s[0];
    int len, i;

    if (c < 0x80) { *cp = c; return 1; }
    if (c >= 0xC2 && c <= 0xDF) { len = 2; c &= 0x1F; }
    else if ((c & 0xF0) == 0xE0) { len = 3; c &= 0x0F; }
    else if (c >= 0xF0 && c <= 0xF4) { len = 4; c &= 0x07; }
    else return 0;
    if ((size_t)len > n) return 0;
    for (i = 1; i < len; ++i) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        c = (c << 6) | (s[i] & 0x3F);
    }
    if ((len == 3 && (c < 0x800 || (c >= 0xD800 && c <= 0xDFFF))) || (len == 4 && (c < 0x10000 || c > 0x10FFFF)))
        return 0;
    *cp = c;
    return len;
}

int tx_is_utf8(const unsigned char *s, size_t n)
{
    size_t i = 0;
    uint32_t cp;
    while (i < n) {
        int len = utf8_next(s + i, n - i, &cp);
        if (!len) return 0;
        i += (size_t)len;
    }
    return 1;
}

/* output sink: counts always, writes while a whole sequence plus the terminator still fits */
typedef struct { char *out; size_t cap, len, need; } sink;

static void put(sink *k, uint32_t cp)
{
    char b[4];
    size_t n;
    if (cp < 0x80) { b[0] = (char)cp; n = 1; }
    else if (cp < 0x800) { b[0] = (char)(0xC0 | (cp >> 6)); b[1] = (char)(0x80 | (cp & 0x3F)); n = 2; }
    else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12)); b[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[2] = (char)(0x80 | (cp & 0x3F)); n = 3;
    } else {
        b[0] = (char)(0xF0 | (cp >> 18)); b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (char)(0x80 | (cp & 0x3F)); n = 4;
    }
    k->need += n;
    if (k->cap && k->len == k->need - n && k->len + n < k->cap) {
        memcpy(k->out + k->len, b, n);
        k->len += n;
    }
}

static size_t done(sink *k)
{
    if (k->cap) k->out[k->len] = 0;
    return k->cap ? k->len : k->need + 1;
}

/* CP949 -> code points; counts Hangul and the pairs typical of Korean text. Returns 0 if any byte does not fit. */
static int cp949(const unsigned char *s, size_t n, sink *k, int *hangul, int *low_pairs, int *pairs)
{
    size_t i = 0;
    int bad = 0;
    while (i < n) {
        unsigned c = s[i];
        unsigned u = 0;
        if (c < 0x80) { u = c; ++i; }
        else if (c >= 0x81 && c <= 0xFE && i + 1 < n && s[i + 1] >= 0x41 && s[i + 1] <= 0xFE &&
                 (u = cp949_tab[c - 0x81][s[i + 1] - 0x41]) != 0) {
            if (hangul && u >= 0xAC00 && u <= 0xD7A3) ++*hangul;
            if (low_pairs && s[i + 1] < 0xA1) ++*low_pairs;
            if (pairs) ++*pairs;
            i += 2;
        } else { bad = 1; u = 0xFFFD; ++i; }
        if (k) put(k, u);
    }
    return !bad;
}

size_t tx_to_utf8(const unsigned char *s, size_t n, char *out, size_t cap)
{
    sink k = { out, cap, 0, 0 };
    size_t i;

    if (n >= 2 && ((s[0] == 0xFF && s[1] == 0xFE) || (s[0] == 0xFE && s[1] == 0xFF))) {
        int big = s[0] == 0xFE;
        for (i = 2; i + 1 < n; i += 2) {
            uint32_t u = big ? (uint32_t)(s[i] << 8 | s[i + 1]) : (uint32_t)(s[i + 1] << 8 | s[i]);
            if (u >= 0xD800 && u <= 0xDBFF && i + 3 < n) {
                uint32_t v = big ? (uint32_t)(s[i + 2] << 8 | s[i + 3]) : (uint32_t)(s[i + 3] << 8 | s[i + 2]);
                if (v >= 0xDC00 && v <= 0xDFFF) { put(&k, 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00)); i += 2; continue; }
            }
            put(&k, u >= 0xD800 && u <= 0xDFFF ? 0xFFFD : u);
        }
        return done(&k);
    }
    if (n >= 3 && s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF) { s += 3; n -= 3; }
    if (tx_is_utf8(s, n)) {
        uint32_t cp;
        for (i = 0; i < n; ) {
            i += (size_t)utf8_next(s + i, n - i, &cp);
            put(&k, cp);
        }
        return done(&k);
    }
    {
        int hangul = 0, low = 0, pairs = 0;
        int whole = cp949(s, n, NULL, &hangul, &low, &pairs);
        /* a mostly Korean file with a few damaged bytes is still Korean */
        if (whole || (hangul > 8 && hangul > pairs / 2)) cp949(s, n, &k, NULL, NULL, NULL);
        else for (i = 0; i < n; ++i) put(&k, s[i]);
    }
    return done(&k);
}

size_t tx_tag(const char *text, char *out, size_t cap)
{
    const unsigned char *s = (const unsigned char *)text;
    size_t n = strlen(text), i = 0;
    unsigned char raw[1024];
    size_t r = 0;
    uint32_t cp;
    int high = 0;

    if (!tx_is_utf8(s, n)) return tx_to_utf8(s, n, out, cap);
    while (i < n) {
        i += (size_t)utf8_next(s + i, n - i, &cp);
        if (cp > 0xFF || r >= sizeof raw) goto keep;
        if (cp >= 0x80) high = 1;
        raw[r++] = (unsigned char)cp;
    }
    if (high) {
        int hangul = 0, low = 0, pairs = 0;
        if (cp949(raw, r, NULL, &hangul, &low, &pairs) && hangul > 0 && low * 2 <= pairs && low < pairs) {
            sink k = { out, cap, 0, 0 };
            cp949(raw, r, &k, NULL, NULL, NULL);
            return done(&k);
        }
    }
keep:
    {
        sink k = { out, cap, 0, 0 };
        for (i = 0; i < n; ) {
            i += (size_t)utf8_next(s + i, n - i, &cp);
            put(&k, cp);
        }
        return done(&k);
    }
}

size_t tx_utf16(const char *text, uint16_t *out, size_t cap)
{
    const unsigned char *s = (const unsigned char *)text;
    size_t n = strlen(text), i = 0, w = 0;
    uint32_t cp;

    if (!cap) return 0;
    while (i < n) {
        int len = utf8_next(s + i, n - i, &cp);
        if (!len) { cp = 0xFFFD; len = 1; }
        i += (size_t)len;
        if (cp < 0x10000) {
            if (w + 1 >= cap) break;
            out[w++] = (uint16_t)cp;
        } else {
            if (w + 2 >= cap) break;
            cp -= 0x10000;
            out[w++] = (uint16_t)(0xD800 | (cp >> 10));
            out[w++] = (uint16_t)(0xDC00 | (cp & 0x3FF));
        }
    }
    out[w] = 0;
    return w;
}

size_t tx_ass_text(const char *event, char *out, size_t cap)
{
    const char *p = event;
    size_t w = 0;
    int commas = 0, drawing = 0;

    if (!cap) return 0;
    while (*p && commas < 8) if (*p++ == ',') ++commas;
    while (*p && w + 1 < cap) {
        if (*p == '{') {
            const char *end = strchr(p, '}'), *q;
            if (end) {
                /* {\p1} ... {\p0} is vector drawing, not text */
                for (q = p; q + 2 < end; ++q)
                    if (q[0] == '\\' && q[1] == 'p' && q[2] >= '0' && q[2] <= '9') drawing = q[2] != '0';
                p = end + 1;
                continue;
            }
        }
        if (p[0] == '\\' && (p[1] == 'N' || p[1] == 'n' || p[1] == 'h')) {
            if (!drawing) out[w++] = p[1] == 'h' ? ' ' : '\n';
            p += 2;
            continue;
        }
        if (*p == '\r') { ++p; continue; }
        if (!drawing) out[w++] = *p;
        ++p;
    }
    /* never cut a UTF-8 sequence in half */
    if (*p && w) {
        size_t back = w;
        while (back && ((unsigned char)out[back - 1] & 0xC0) == 0x80) --back;
        if (back && (unsigned char)out[back - 1] >= 0xC0) w = back - 1;
    }
    while (w && (out[w - 1] == '\n' || out[w - 1] == ' ')) --w;
    out[w] = 0;
    return w;
}
