/* SPDX-License-Identifier: GPL-2.0-only
 * Host controls for user32_hangul.h (the composer TranslateMessage runs). Source-level only; NOT guest or IME
 * acceptance.
 *
 *   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -I.. user32_hangul_host.c -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include "user32_hangul.h"

static int g_fail, g_checks;

/* type a key sequence ('<' = backspace, ' ' = commit) into a UTF-16 buffer the way an edit control would */
static int type(const char *keys, unsigned short *text)
{
    shz_hangul_t s;
    int n = 0, i;
    memset(&s, 0, sizeof s);
    for (; *keys; ++keys) {
        shz_hangul_step_t r;
        if (*keys == ' ') { shz_hangul_reset(&s); text[n++] = ' '; continue; }
        if (*keys == '<') {
            if (!shz_hangul_composing(&s)) { if (n) --n; continue; }
            r = shz_hangul_backspace(&s);
        } else {
            unsigned short jamo = shz_hangul_key(*keys, *keys >= 'A' && *keys <= 'Z');
            if (!jamo) { shz_hangul_reset(&s); text[n++] = (unsigned char)*keys; continue; }
            r = shz_hangul_input(&s, jamo);
        }
        if (r.erase && n) --n;
        for (i = 0; i < r.n; ++i) text[n++] = r.out[i];
    }
    return n;
}

static void expect(const char *keys, const unsigned short *want)
{
    unsigned short got[128];
    int n = type(keys, got), m = 0, i;
    while (want[m]) ++m;
    ++g_checks;
    if (n != m || memcmp(got, want, (size_t)n * sizeof *got)) {
        ++g_fail;
        printf("FAIL \"%s\": got", keys);
        for (i = 0; i < n; ++i) printf(" U+%04X", got[i]);
        printf("\n");
    }
}

#define U(...) ((const unsigned short[]){ __VA_ARGS__, 0 })

int main(void)
{
    shz_hangul_t s;
    int c, v, f;
    expect("dkssudgktpdy", U(0xC548, 0xB155, 0xD558, 0xC138, 0xC694));      /* 안녕하세요 */
    expect("gksrmf", U(0xD55C, 0xAE00));                                     /* 한글 */
    expect("eogksalsrnr", U(0xB300, 0xD55C, 0xBBFC, 0xAD6D));               /* 대한민국 */
    expect("Tmtm", U(0xC4F0, 0xC2A4));                                       /* 쓰스 */
    expect("dhkdnj", U(0xC640, 0xC6CC));                                     /* 와워: final moves on a vowel */
    expect("dhkddnj", U(0xC655, 0xC6CC));                                    /* 왕워 */
    expect("dmlwk", U(0xC758, 0xC790));                                      /* 의자 */
    expect("ekfr", U(0xB2ED));                                               /* 닭 */
    expect("ekfrdl", U(0xB2ED, 0xC774));                                     /* 닭이 */
    expect("ekfrk", U(0xB2EC, 0xAC00));                                      /* 달가: compound final splits */
    expect("djqt", U(0xC5C6));                                               /* 없 */
    expect("rkrk", U(0xAC00, 0xAC00));                                       /* 가가: final moves */
    expect("rr", U(0x3131, 0x3131));                                         /* ㄱㄱ, no invented tense consonant */
    expect("kkk", U(0x314F, 0x314F, 0x314F));
    expect("dkE", U(0xC544, 0x3138));                                        /* ㄸ cannot be a final */
    expect("ekfr<", U(0xB2EC));                                              /* 닭 -> 달 */
    expect("ekfr<<", U(0xB2E4));                                             /* -> 다 */
    expect("ekfr<<<", U(0x3137));                                            /* -> ㄷ */
    {
        unsigned short got[16];
        ++g_checks;
        if (type("ekfr<<<<", got) != 0) { ++g_fail; printf("FAIL full erase\n"); }
    }
    expect("dnj<<", U(0x3147));                                              /* compound vowel unwinds */
    expect("gks <", U(0xD55C));                                              /* commit ends composition */
    expect("gks1rmf", U(0xD55C, '1', 0xAE00));

    /* every syllable block that can be typed is in range and backspaces to nothing in bounded steps */
    memset(&s, 0, sizeof s);
    for (c = 0; c < 19; ++c)
        for (v = 0; v < 21; ++v)
            for (f = 0; f < 28; ++f) {
                int steps = 0;
                unsigned short ch;
                s.cho = (signed char)(c + 1); s.jung = (signed char)(v + 1); s.jong = (signed char)f;
                ch = shz_hangul_current(&s);
                if (ch < 0xAC00 || ch > 0xD7A3) { ++g_fail; printf("FAIL range %d %d %d\n", c, v, f); }
                while (shz_hangul_composing(&s) && steps < 8) { (void)shz_hangul_backspace(&s); ++steps; }
                if (steps > 5) { ++g_fail; printf("FAIL unwind %d %d %d\n", c, v, f); }
            }
    ++g_checks;
    printf("user32_hangul: %d controls, %d failures; composer only, not guest input acceptance\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
