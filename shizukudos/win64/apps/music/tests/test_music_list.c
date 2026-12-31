/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../music_list.h"

static int same(const char *d, ml_span s, const char *want)
{
    return s.len == strlen(want) && !memcmp(d + s.off, want, s.len);
}

int main(void)
{
    const char *m3u = "\xEF\xBB\xBF#EXTM3U\r\n#EXTINF:1,a\r\nsong one.mp3\r\n\r\n  D:\\b.flac  \nhttp://x/y.mp3\nlast.ogg";
    const char *lrc = "[ar:someone]\n[offset:500]\n[00:12.50]second\n[00:01.5][01:00]both\n[00:61]bad\n[00:20.123]third";
    ml_span s[8];
    ml_lyric l[8];
    int n, i, round;
    n = ml_m3u(m3u, strlen(m3u), s, 8);
    assert(n == 3 && same(m3u, s[0], "song one.mp3") && same(m3u, s[1], "D:\\b.flac") && same(m3u, s[2], "last.ogg"));
    assert(ml_m3u(m3u, strlen(m3u), s, 1) == 1);
    n = ml_lrc(lrc, strlen(lrc), l, 8);
    assert(n == 4 && l[0].ms == 1000 && l[1].ms == 12000 && l[2].ms == 19623 && l[3].ms == 59500);
    assert(l[0].len == 4 && !memcmp(lrc + l[0].off, "both", 4));
    assert(ml_at(l, n, 0) == -1 && ml_at(l, n, 1000) == 0 && ml_at(l, n, 12001) == 1 && ml_at(l, n, 999999) == 3);
    {                                                       /* shuffle: each song once a round, then stop or restart */
        unsigned char played[5] = {0};
        int current = 2, seen = 1 << 2, k;
        for (k = 0; k < 4; ++k) {
            current = ml_shuffle_next(played, 5, current, 0, (unsigned)(k * 2654435761u));
            assert(current >= 0 && current < 5 && !(seen & (1 << current)));
            seen |= 1 << current;
        }
        assert(ml_shuffle_next(played, 5, current, 0, 7) == -1);
        i = ml_shuffle_next(played, 5, current, 1, 7);
        assert(i >= 0 && i < 5 && i != current);
        played[0] = 0;
        assert(ml_shuffle_next(played, 1, 0, 0, 3) == -1 && ml_shuffle_next(played, 1, 0, 1, 3) == 0);
    }
    srand(1);
    for (round = 0; round < 300000; ++round) {              /* exact-size buffers so ASan sees any overrun */
        static const char alphabet[] = "[]:.0123456789offset#/\\\r\n \t-+a\xEF\xBB\xBF";
        size_t len = (size_t)(rand() % 64), k;
        char *d = malloc(len ? len : 1);
        for (k = 0; k < len; ++k) d[k] = rand() % 16 ? alphabet[rand() % (sizeof alphabet - 1)] : (char)rand();
        n = ml_m3u(d, len, s, 4);
        for (i = 0; i < n; ++i) assert(s[i].off + s[i].len <= len && s[i].len);
        n = ml_lrc(d, len, l, 4);
        for (i = 0; i < n; ++i) assert(l[i].off + l[i].len <= len && l[i].ms >= 0 && (!i || l[i - 1].ms <= l[i].ms));
        free(d);
    }
    puts("music list host tests: PASS");
    return 0;
}
