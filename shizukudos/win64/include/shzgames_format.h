/* SPDX-License-Identifier: GPL-2.0-only
 * The on-disk line format of the shared game library (%USERPROFILE%\Games.lst, UTF-16LE, one game per line) and the
 * rules for what in a games folder counts as a game. Plain C with no system headers so it can be tested on the host.
 *
 *   g1 <TAB> path <TAB> title <TAB> args <TAB> cover <TAB> flags <TAB> last-used <TAB> seconds <TAB> launches
 *
 * A game is identified by path and args together, so one program can hold several games ("POPION.EXE --play neon").
 * flags: F favourite, M added by hand, W run in a window, H hidden. last-used is a FILETIME; numbers are decimal. */
#ifndef SHZGAMES_FORMAT_H
#define SHZGAMES_FORMAT_H
#include <stdint.h>

#ifdef _WIN32
typedef wchar_t shzg_ch;
#else
typedef uint16_t shzg_ch;
#endif

#define SHZG_PATH 260
#define SHZG_TITLE 96
#define SHZG_ARGS 128
#define SHZG_LINE (2 * SHZG_PATH + SHZG_TITLE + SHZG_ARGS + 96)

typedef struct shzg_record {
    shzg_ch path[SHZG_PATH];
    shzg_ch title[SHZG_TITLE];
    shzg_ch args[SHZG_ARGS];
    shzg_ch cover[SHZG_PATH];
    int favourite, manual, windowed, hidden;
    uint64_t last_used, seconds;
    uint32_t launches;
} shzg_record;

/* one tab-separated field; returns the position after it, NULL when the text does not fit or a field is missing */
static inline const shzg_ch *shzg_field(const shzg_ch *s, shzg_ch *out, int cap)
{
    int n = 0;
    if (!s) return 0;
    while (*s && *s != '\t' && *s != '\n' && *s != '\r') {
        if (n + 1 >= cap) return 0;
        out[n++] = *s++;
    }
    out[n] = 0;
    if (*s == '\t') return s + 1;
    return s;
}

static inline uint64_t shzg_number(const shzg_ch *s)
{
    uint64_t v = 0;
    for (; *s >= '0' && *s <= '9'; ++s) {
        if (v > (UINT64_MAX - 9) / 10) return UINT64_MAX;
        v = v * 10 + (uint64_t)(*s - '0');
    }
    return v;
}

/* 1 when the line is a game with a path */
static inline int shzg_parse_line(const shzg_ch *line, shzg_record *r)
{
    shzg_ch tag[4], flags[16], number[24];
    const shzg_ch *s;
    int i;
    for (i = 0; i < (int)(sizeof *r); ++i) ((unsigned char *)r)[i] = 0;
    for (i = 0, s = line; *s && *s != '\n'; ++s) i += *s == '\t';
    if (i < 8) return 0;                                    /* a cut line must not pass as a game with no history */
    s = shzg_field(line, tag, 4);
    if (!s || tag[0] != 'g' || tag[1] != '1' || tag[2]) return 0;
    s = shzg_field(s, r->path, SHZG_PATH);
    s = shzg_field(s, r->title, SHZG_TITLE);
    s = shzg_field(s, r->args, SHZG_ARGS);
    s = shzg_field(s, r->cover, SHZG_PATH);
    s = shzg_field(s, flags, 16);
    if (!s || !r->path[0]) return 0;
    for (i = 0; flags[i]; ++i) {
        if (flags[i] == 'F') r->favourite = 1;
        else if (flags[i] == 'M') r->manual = 1;
        else if (flags[i] == 'W') r->windowed = 1;
        else if (flags[i] == 'H') r->hidden = 1;
    }
    s = shzg_field(s, number, 24);
    if (!s) return 0;
    r->last_used = shzg_number(number);
    s = shzg_field(s, number, 24);
    if (!s) return 0;
    r->seconds = shzg_number(number);
    s = shzg_field(s, number, 24);
    if (!s) return 0;
    r->launches = (uint32_t)shzg_number(number);
    return 1;
}

static inline int shzg_put(shzg_ch *out, int cap, int n, const shzg_ch *s)
{
    if (n < 0) return -1;
    for (; *s; ++s) {
        if (n + 1 >= cap) return -1;
        out[n++] = (*s == '\t' || *s == '\n' || *s == '\r') ? (shzg_ch)' ' : *s;   /* never break the line format */
    }
    return n;
}

static inline int shzg_put_char(shzg_ch *out, int cap, int n, char c)
{
    if (n < 0 || n + 1 >= cap) return -1;
    out[n++] = (shzg_ch)c;
    return n;
}

static inline int shzg_put_number(shzg_ch *out, int cap, int n, uint64_t v)
{
    char digits[24];
    int k = 0;
    do { digits[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k) n = shzg_put_char(out, cap, n, digits[--k]);
    return n;
}

/* length written including the newline, -1 when it does not fit */
static inline int shzg_format_line(const shzg_record *r, shzg_ch *out, int cap)
{
    int n = 0;
    n = shzg_put_char(out, cap, n, 'g');
    n = shzg_put_char(out, cap, n, '1');
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put(out, cap, n, r->path);
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put(out, cap, n, r->title);
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put(out, cap, n, r->args);
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put(out, cap, n, r->cover);
    n = shzg_put_char(out, cap, n, '\t');
    if (r->favourite) n = shzg_put_char(out, cap, n, 'F');
    if (r->manual) n = shzg_put_char(out, cap, n, 'M');
    if (r->windowed) n = shzg_put_char(out, cap, n, 'W');
    if (r->hidden) n = shzg_put_char(out, cap, n, 'H');
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put_number(out, cap, n, r->last_used);
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put_number(out, cap, n, r->seconds);
    n = shzg_put_char(out, cap, n, '\t');
    n = shzg_put_number(out, cap, n, r->launches);
    return shzg_put_char(out, cap, n, '\n');
}

static inline shzg_ch shzg_low(shzg_ch c) { return c >= 'A' && c <= 'Z' ? (shzg_ch)(c + 32) : c; }

static inline int shzg_starts(const shzg_ch *s, const char *prefix)
{
    for (; *prefix; ++prefix, ++s)
        if (shzg_low(*s) != (shzg_ch)*prefix) return 0;
    return 1;
}

/* A .exe inside a games folder that is not the game: installers, uninstallers, redistributables, crash reporters. */
static inline int shzg_helper_exe(const shzg_ch *name)
{
    static const char *const prefix[] = {"unins", "setup", "install", "vc_redist", "vcredist", "dxsetup", "dotnet",
                                         "crashhandler", "crashreport", "unitycrashhandler", "updater"};
    unsigned i;
    for (i = 0; i < sizeof prefix / sizeof prefix[0]; ++i)
        if (shzg_starts(name, prefix[i])) return 1;
    return 0;
}

/* "1시간 5분", "12분", "1분 미만"; the Korean words are passed in so this file stays ASCII-only for the host test */
static inline int shzg_play_time(uint64_t seconds, shzg_ch *out, int cap, const shzg_ch *hours,
                                 const shzg_ch *minutes, const shzg_ch *under)
{
    int n = 0;
    uint64_t m = seconds / 60;
    if (!seconds) { if (cap) out[0] = 0; return 0; }
    if (!m) n = shzg_put(out, cap, n, under);
    else {
        if (m >= 60) {
            n = shzg_put_number(out, cap, n, m / 60);
            n = shzg_put(out, cap, n, hours);
            if (m % 60) n = shzg_put_char(out, cap, n, ' ');
        }
        if (m % 60) {
            n = shzg_put_number(out, cap, n, m % 60);
            n = shzg_put(out, cap, n, minutes);
        }
    }
    if (n < 0) { if (cap) out[0] = 0; return 0; }
    out[n] = 0;
    return n;
}
#endif
