/* SPDX-License-Identifier: GPL-2.0-only
 * IdnToAscii / IdnToUnicode: RFC 3490 label splitting and RFC 3492 Punycode. Name preparation is limited to lower-casing
 * (LCMapStringW); there are no Unicode normalisation tables here, so input that needs NFKC is encoded as written. */
#pragma GCC diagnostic ignored "-Wattributes"    /* winnls.h declares the Idn functions dllimport */
#include "k32.h"
#include <winnls.h>

#define IDN_MAX 512                     /* code points of one label while converting */

static unsigned adapt(unsigned delta, unsigned points, int first)
{
    unsigned k = 0;
    delta = first ? delta / 700 : delta / 2;
    delta += delta / points;
    while (delta > 455) { delta /= 35; k += 36; }
    return k + 36 * delta / (delta + 38);
}

static char digit_char(unsigned d) { return (char)(d < 26 ? 'a' + d : '0' + d - 26); }

/* code points -> Punycode (without the "xn--"); returns the length or -1 */
static int puny_encode(const unsigned *cp, int n, WCHAR *out, int cap)
{
    unsigned code = 128, delta = 0, bias = 72;
    int i, len = 0, done, basic;
    for (i = 0; i < n; ++i)
        if (cp[i] < 128) { if (len >= cap) return -1; out[len++] = (WCHAR)cp[i]; }
    basic = done = len;
    if (basic) { if (len >= cap) return -1; out[len++] = '-'; }
    while (done < n) {
        unsigned next = 0xffffffffu;
        for (i = 0; i < n; ++i)
            if (cp[i] >= code && cp[i] < next) next = cp[i];
        if (next - code > (0xffffffffu - delta) / (unsigned)(done + 1)) return -1;
        delta += (next - code) * (unsigned)(done + 1);
        code = next;
        for (i = 0; i < n; ++i) {
            if (cp[i] < code) ++delta;
            if (cp[i] == code) {
                unsigned q = delta, k;
                for (k = 36;; k += 36) {
                    unsigned t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
                    if (q < t) break;
                    if (len >= cap) return -1;
                    out[len++] = digit_char(t + (q - t) % (36 - t));
                    q = (q - t) / (36 - t);
                }
                if (len >= cap) return -1;
                out[len++] = digit_char(q);
                bias = adapt(delta, (unsigned)done + 1, done == basic);
                delta = 0;
                ++done;
            }
        }
        ++delta;
        ++code;
    }
    return len;
}

static int puny_decode(const WCHAR *in, int n, unsigned *cp, int cap)
{
    unsigned code = 128, i = 0, bias = 72;
    int count = 0, basic = 0, p, j;
    for (p = 0; p < n; ++p)
        if (in[p] == '-') basic = p;
    for (p = 0; p < basic; ++p) {
        if (in[p] >= 128 || count >= cap) return -1;
        cp[count++] = in[p];
    }
    for (p = basic ? basic + 1 : 0; p < n;) {
        unsigned old = i, w = 1, k;
        for (k = 36;; k += 36) {
            unsigned d, t;
            WCHAR c;
            if (p >= n) return -1;
            c = in[p++];
            d = c >= '0' && c <= '9' ? c - '0' + 26u : c >= 'a' && c <= 'z' ? (unsigned)(c - 'a')
                : c >= 'A' && c <= 'Z' ? (unsigned)(c - 'A') : 36u;
            if (d >= 36 || d > (0xffffffffu - i) / w) return -1;
            i += d * w;
            t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
            if (d < t) break;
            if (w > 0xffffffffu / (36 - t)) return -1;
            w *= 36 - t;
        }
        bias = adapt(i - old, (unsigned)count + 1, old == 0);
        if (i / (unsigned)(count + 1) > 0x10ffffu - code) return -1;
        code += i / (unsigned)(count + 1);
        i %= (unsigned)(count + 1);
        if (count >= cap) return -1;
        for (j = count; j > (int)i; --j) cp[j] = cp[j - 1];
        cp[i++] = code;
        ++count;
    }
    return count;
}

static int is_dot(WCHAR c) { return c == '.' || c == 0x3002 || c == 0xff0e || c == 0xff61; }

static int std3_ok(const unsigned *cp, int n)
{
    int i;
    for (i = 0; i < n; ++i)
        if (cp[i] < 128 && !((cp[i] >= 'a' && cp[i] <= 'z') || (cp[i] >= 'A' && cp[i] <= 'Z') ||
                             (cp[i] >= '0' && cp[i] <= '9') || cp[i] == '-'))
            return 0;
    return !n || (cp[0] != '-' && cp[n - 1] != '-');
}

/* Converts one label; returns the number of code units written to out, or -1 for an invalid label. */
static int convert_label(const WCHAR *s, int n, int to_ascii, DWORD flags, WCHAR *out, int cap)
{
    unsigned cp[IDN_MAX];
    WCHAR low[IDN_MAX];
    int count = 0, i, ascii = 1, len = 0;
    if (n > IDN_MAX) return -1;
    if (to_ascii) {
        for (i = 0; i < n; ++i)
            if (s[i] >= 128) ascii = 0;
        if (!ascii) {
            if (LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, s, n, low, IDN_MAX) != n) return -1;
            s = low;
        }
        for (i = 0; i < n; ++i) {
            unsigned c = s[i];
            if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000)
                c = 0x10000 + ((c - 0xd800) << 10) + (s[++i] - 0xdc00);
            else if (c >= 0xd800 && c < 0xe000) return -1;
            if (c < 0x20 || c == 0x7f) return -1;
            cp[count++] = c;
        }
        if ((flags & IDN_USE_STD3_ASCII_RULES) && !std3_ok(cp, count)) return -1;
        if (ascii) {
            if (count > 63 || count > cap) return -1;
            for (i = 0; i < count; ++i) out[i] = (WCHAR)cp[i];
            return count;
        }
        if (cap < 4) return -1;
        out[0] = 'x'; out[1] = 'n'; out[2] = '-'; out[3] = '-';
        len = puny_encode(cp, count, out + 4, cap - 4);
        return len < 0 || len + 4 > 63 ? -1 : len + 4;
    }
    for (i = 0; i < n; ++i)
        if (s[i] >= 128 || s[i] < 0x20 || s[i] == 0x7f) return -1;
    if (n > 4 && (s[0] == 'x' || s[0] == 'X') && (s[1] == 'n' || s[1] == 'N') && s[2] == '-' && s[3] == '-') {
        count = puny_decode(s + 4, n - 4, cp, IDN_MAX);
        if (count <= 0) return -1;
    } else {
        for (i = 0; i < n; ++i) cp[count++] = s[i];
    }
    if ((flags & IDN_USE_STD3_ASCII_RULES) && !std3_ok(cp, count)) return -1;
    for (i = 0; i < count; ++i) {
        if (cp[i] >= 0x10000) {
            if (len + 2 > cap) return -1;
            out[len++] = (WCHAR)(0xd800 + ((cp[i] - 0x10000) >> 10));
            out[len++] = (WCHAR)(0xdc00 + ((cp[i] - 0x10000) & 0x3ff));
        } else {
            if (len >= cap) return -1;
            out[len++] = (WCHAR)cp[i];
        }
    }
    return len;
}

static int idn_convert(DWORD flags, const WCHAR *src, int n, WCHAR *dst, int cap, int to_ascii)
{
    WCHAR label[IDN_MAX];
    int start = 0, i, len = 0, nul = 0;
    if (!src || n < -1 || !n || cap < 0 || (cap && !dst) || (flags & ~(IDN_ALLOW_UNASSIGNED | IDN_USE_STD3_ASCII_RULES))) {
        SetLastError(flags & ~(IDN_ALLOW_UNASSIGNED | IDN_USE_STD3_ASCII_RULES) ? ERROR_INVALID_FLAGS
                                                                                 : ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (n == -1) { for (n = 0; src[n]; ++n) ; nul = 1; }
    else if (!src[n - 1]) { --n; nul = 1; }
    for (i = 0; i <= n; ++i) {
        int got, j, dot = i < n && is_dot(src[i]);
        if (i < n && !dot) continue;
        if (i == start) {
            /* an empty label is only allowed after the last dot ("example.com.") */
            if (i < n || !start) goto invalid;
            break;
        }
        got = convert_label(src + start, i - start, to_ascii, flags, label, IDN_MAX);
        if (got < 0) goto invalid;
        if (cap && len + got + dot > cap) goto small;
        for (j = 0; cap && j < got; ++j) dst[len + j] = label[j];
        len += got;
        if (dot) { if (cap) dst[len] = '.'; ++len; }
        start = i + 1;
    }
    if (len > 255 + nul) goto invalid;
    if (nul) {
        if (cap && len + 1 > cap) goto small;
        if (cap) dst[len] = 0;
        ++len;
    }
    return len;
invalid:
    SetLastError(ERROR_INVALID_NAME);
    return 0;
small:
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
}

K32API int WINAPI IdnToAscii(DWORD flags, LPCWSTR src, int n, LPWSTR dst, int cap)
{
    return idn_convert(flags, src, n, dst, cap, 1);
}

K32API int WINAPI IdnToUnicode(DWORD flags, LPCWSTR src, int n, LPWSTR dst, int cap)
{
    return idn_convert(flags, src, n, dst, cap, 0);
}
