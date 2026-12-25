/* SPDX-License-Identifier: GPL-2.0-only
 * Two-set (dubeolsik) Hangul composition: the standard Korean keyboard layout. Portable, no OS headers, so the same
 * code TranslateMessage runs is host-tested (host_tests/user32_hangul_host.c).
 *
 * The caller owns the text: each step says whether the previously emitted composing character has to be removed
 * (one backspace) and which characters follow. A zeroed state is "nothing is being composed". */
#ifndef SHZ_USER32_HANGUL_H
#define SHZ_USER32_HANGUL_H

typedef struct {
    signed char cho;            /* initial consonant index + 1, 0 = none */
    signed char jung;           /* vowel index + 1, 0 = none */
    signed char jong;           /* final consonant index, 0 = none */
} shz_hangul_t;

typedef struct {
    int erase;                  /* 1: remove the composing character emitted before */
    int n;                      /* 0..2 characters in out */
    unsigned short out[2];
} shz_hangul_step_t;

/* compatibility jamo (U+3131..U+3163) for a Latin letter key of the two-set layout; 0 if the key has none */
static inline unsigned short shz_hangul_key(char letter, int shift)
{
    static const unsigned short plain[26] = {
        /* a */ 0x3141, 0x3160, 0x314A, 0x3147, 0x3137, 0x3139, 0x314E, 0x3157, 0x3151, 0x3153, 0x314F, 0x3163,
        /* m */ 0x3161, 0x315C, 0x3150, 0x3154, 0x3142, 0x3131, 0x3134, 0x3145, 0x3155, 0x314D, 0x3148, 0x314C,
        /* y */ 0x315B, 0x314B };
    int i = letter >= 'a' && letter <= 'z' ? letter - 'a' : letter >= 'A' && letter <= 'Z' ? letter - 'A' : -1;
    if (i < 0) return 0;
    if (shift) switch ('a' + i) {
        case 'q': return 0x3143; case 'w': return 0x3149; case 'e': return 0x3138; case 'r': return 0x3132;
        case 't': return 0x3146; case 'o': return 0x3152; case 'p': return 0x3156;
    }
    return plain[i];
}

static const unsigned short shz_hangul_cho[19] = { 0x3131, 0x3132, 0x3134, 0x3137, 0x3138, 0x3139, 0x3141, 0x3142,
    0x3143, 0x3145, 0x3146, 0x3147, 0x3148, 0x3149, 0x314A, 0x314B, 0x314C, 0x314D, 0x314E };
static const unsigned short shz_hangul_jong[28] = { 0, 0x3131, 0x3132, 0x3133, 0x3134, 0x3135, 0x3136, 0x3137,
    0x3139, 0x313A, 0x313B, 0x313C, 0x313D, 0x313E, 0x313F, 0x3140, 0x3141, 0x3142, 0x3144, 0x3145, 0x3146, 0x3147,
    0x3148, 0x314A, 0x314B, 0x314C, 0x314D, 0x314E };

static inline int shz_hangul_cho_of(unsigned short c)
{
    int i;
    for (i = 0; i < 19; ++i) if (shz_hangul_cho[i] == c) return i;
    return -1;
}
static inline int shz_hangul_jong_of(unsigned short c)
{
    int i;
    for (i = 1; i < 28; ++i) if (shz_hangul_jong[i] == c) return i;
    return 0;
}
/* {first, second, combined} */
static const signed char shz_hangul_vowels[7][3] = { {8,0,9}, {8,1,10}, {8,20,11}, {13,4,14}, {13,5,15},
                                                    {13,20,16}, {18,20,19} };
static const signed char shz_hangul_finals[11][3] = { {1,19,3}, {4,22,5}, {4,27,6}, {8,1,9}, {8,16,10}, {8,17,11},
                                                     {8,19,12}, {8,25,13}, {8,26,14}, {8,27,15}, {17,19,18} };

static inline unsigned short shz_hangul_current(const shz_hangul_t *s)
{
    if (s->cho && s->jung) return (unsigned short)(0xAC00 + ((s->cho - 1) * 21 + (s->jung - 1)) * 28 + s->jong);
    if (s->cho) return shz_hangul_cho[s->cho - 1];
    if (s->jung) return (unsigned short)(0x314F + s->jung - 1);
    return 0;
}

static inline int shz_hangul_composing(const shz_hangul_t *s) { return s->cho || s->jung; }
static inline void shz_hangul_reset(shz_hangul_t *s) { s->cho = s->jung = s->jong = 0; }

static inline void shz_hangul_emit(shz_hangul_step_t *r, unsigned short c) { if (c && r->n < 2) r->out[r->n++] = c; }

/* Feed one jamo from shz_hangul_key. */
static inline shz_hangul_step_t shz_hangul_input(shz_hangul_t *s, unsigned short jamo)
{
    shz_hangul_step_t r = { 0, 0, { 0, 0 } };
    int i, cho = shz_hangul_cho_of(jamo);
    if (jamo >= 0x314F && jamo <= 0x3163) {                     /* vowel */
        int v = jamo - 0x314F;
        if (s->jong) {                                          /* the (last) final moves to a new syllable */
            int keep = 0, moved = s->jong;
            for (i = 0; i < 11; ++i)
                if (shz_hangul_finals[i][2] == s->jong) { keep = shz_hangul_finals[i][0]; moved = shz_hangul_finals[i][1]; }
            s->jong = (signed char)keep;
            r.erase = 1;
            shz_hangul_emit(&r, shz_hangul_current(s));
            s->cho = (signed char)(shz_hangul_cho_of(shz_hangul_jong[moved]) + 1);
            s->jung = (signed char)(v + 1); s->jong = 0;
            shz_hangul_emit(&r, shz_hangul_current(s));
            return r;
        }
        if (s->jung) {
            for (i = 0; i < 7; ++i)
                if (shz_hangul_vowels[i][0] == s->jung - 1 && shz_hangul_vowels[i][1] == v) {
                    s->jung = (signed char)(shz_hangul_vowels[i][2] + 1);
                    r.erase = 1;
                    shz_hangul_emit(&r, shz_hangul_current(s));
                    return r;
                }
        } else if (s->cho) {
            s->jung = (signed char)(v + 1);
            r.erase = 1;
            shz_hangul_emit(&r, shz_hangul_current(s));
            return r;
        }
        s->cho = 0; s->jung = (signed char)(v + 1); s->jong = 0;
        shz_hangul_emit(&r, shz_hangul_current(s));
        return r;
    }
    if (cho < 0) return r;                                      /* not a jamo this layout produces */
    if (s->cho && s->jung) {
        int jong = shz_hangul_jong_of(jamo);
        if (!s->jong && jong) {
            s->jong = (signed char)jong;
            r.erase = 1;
            shz_hangul_emit(&r, shz_hangul_current(s));
            return r;
        }
        for (i = 0; jong && i < 11; ++i)
            if (shz_hangul_finals[i][0] == s->jong && shz_hangul_finals[i][1] == jong) {
                s->jong = shz_hangul_finals[i][2];
                r.erase = 1;
                shz_hangul_emit(&r, shz_hangul_current(s));
                return r;
            }
    }
    s->cho = (signed char)(cho + 1); s->jung = 0; s->jong = 0;   /* what was there stays; a new syllable starts */
    shz_hangul_emit(&r, shz_hangul_current(s));
    return r;
}

/* Backspace while composing removes the last jamo. Returns n=0, erase=0 when nothing is being composed. */
static inline shz_hangul_step_t shz_hangul_backspace(shz_hangul_t *s)
{
    shz_hangul_step_t r = { 0, 0, { 0, 0 } };
    int i;
    if (!shz_hangul_composing(s)) return r;
    r.erase = 1;
    if (s->jong) {
        int to = 0;
        for (i = 0; i < 11; ++i) if (shz_hangul_finals[i][2] == s->jong) to = shz_hangul_finals[i][0];
        s->jong = (signed char)to;
    } else if (s->jung) {
        int to = 0;
        for (i = 0; i < 7; ++i) if (shz_hangul_vowels[i][2] == s->jung - 1) to = shz_hangul_vowels[i][0] + 1;
        s->jung = (signed char)to;
    } else s->cho = 0;
    shz_hangul_emit(&r, shz_hangul_current(s));
    return r;
}

#endif
