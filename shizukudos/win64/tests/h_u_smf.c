/* SPDX-License-Identifier: GPL-2.0-only
 * Host check and mutation fuzz of the MIDI file reader (win64/midi/smf.c).
 *   cc -O1 -g -fsanitize=address,undefined -o h_smf h_u_smf.c ../midi/smf.c && ./h_smf */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../midi/smf.h"

static int fails;
#define CK(n, c) do { const int ok_ = (c); if (!ok_) ++fails; printf("%s: %s\n", ok_ ? "PASS" : "FAIL", n); } while (0)

/* format 1, 480 ticks a quarter: a tempo track (120 bpm, then 60 bpm after one quarter) and a note track that uses
 * running status and a sysex */
static const unsigned char two_tracks[] = {
    'M','T','h','d', 0,0,0,6, 0,1, 0,2, 0x01,0xe0,
    'M','T','r','k', 0,0,0,19,
        0x00, 0xff,0x51,0x03, 0x07,0xa1,0x20,
        0x83,0x60, 0xff,0x51,0x03, 0x0f,0x42,0x40,
        0x00, 0xff,0x2f,0x00,
    'M','T','r','k', 0,0,0,28,
        0x00, 0xc0,0x05,
        0x00, 0xf0,0x05, 0x7e,0x7f,0x09,0x01,0xf7,
        0x00, 0x90,0x3c,0x64,
        0x83,0x60, 0x3c,0x00,          /* running status: note off after one quarter */
        0x00, 0x40,0x50,
        0x83,0x60, 0x40,0x00,
        0x00, 0xff,0x2f,0x00,
};

int main(void)
{
    smf_song s;
    unsigned i, k;

    CK("parses a two track file", !smf_parse(two_tracks, sizeof two_tracks, &s, malloc, free));
    CK("event count", s.count == 8 && s.tracks == 2 && s.division == 480);
    CK("tracks merged in time order", s.ev[0].status == SMF_TEMPO && s.ev[1].status == 0xc0 && s.ev[2].status == SMF_SYSEX &&
       s.ev[3].status == 0x90 && s.ev[3].d2 == 0x64);
    CK("sysex points at its bytes", s.ev[2].len == 5 && two_tracks[s.ev[2].data] == 0x7e);
    CK("tempo changes apply: 0.5 s then 1 s per quarter", s.ev[4].tick == 480 && s.ev[4].ms == 500 && s.length_ms == 1500);
    CK("running status", s.ev[5].status == 0x90 && s.ev[5].d1 == 0x3c && s.ev[5].d2 == 0);
    CK("tick to time and back", smf_tick_to_ms(&s, 240) == 250 && smf_tick_to_ms(&s, 720) == 1000 &&
       smf_ms_to_tick(&s, 1000) == 720 && smf_ms_to_tick(&s, 250) == 240);
    CK("seek", smf_find_ms(&s, 0) == 0 && s.ev[smf_find_ms(&s, 501)].tick == 960);
    smf_free(&s, free);

    {   /* the same inside RIFF RMID */
        unsigned char r[sizeof two_tracks + 20] = { 'R','I','F','F', 0,0,0,0, 'R','M','I','D', 'd','a','t','a' };
        r[16] = sizeof two_tracks;
        memcpy(r + 20, two_tracks, sizeof two_tracks);
        CK("RMID wrapper", !smf_parse(r, sizeof r, &s, malloc, free) && s.count == 8 && r[s.ev[2].data] == 0x7e);
        smf_free(&s, free);
    }
    CK("an empty buffer is refused", smf_parse(two_tracks, 0, &s, malloc, free) != 0);
    CK("a header without tracks is refused", smf_parse(two_tracks, 14, &s, malloc, free) != 0);

    /* every cut and many random mutations: never a crash, never an event outside the file (ASan and UBSan watch) */
    srand(1);
    for (i = 0; i <= sizeof two_tracks; ++i) {
        unsigned char *p = malloc(i ? i : 1);
        memcpy(p, two_tracks, i);
        if (!smf_parse(p, i, &s, malloc, free)) smf_free(&s, free);
        free(p);
    }
    for (k = 0; k < 200000; ++k) {
        const size_t n = 14 + rand() % (sizeof two_tracks - 13);
        unsigned char *p = malloc(n);
        int m;
        memcpy(p, two_tracks, n);
        for (m = rand() % 6; m >= 0; --m) p[rand() % n] = (unsigned char)rand();
        if (!smf_parse(p, n, &s, malloc, free)) {
            for (i = 0; i < s.count; ++i) {
                if (s.ev[i].status == SMF_SYSEX && (s.ev[i].data > n || s.ev[i].len > n - s.ev[i].data)) ++fails;
                if (i && (s.ev[i].tick < s.ev[i - 1].tick || s.ev[i].ms < s.ev[i - 1].ms)) ++fails;
            }
            if (s.count) { smf_tick_to_ms(&s, s.ev[s.count - 1].tick); smf_ms_to_tick(&s, s.length_ms); }
            smf_free(&s, free);
        }
        free(p);
    }
    CK("200000 mutated files: nothing out of bounds or out of order", !fails);
    printf("%d failure(s)\n", fails);
    return fails != 0;
}
