/* SPDX-License-Identifier: GPL-2.0-only
 * Host checks of the MIDI input stream parser (midi/inparse.c).
 *   gcc -O2 -Wall -Wextra h_u_midiin.c ../midi/inparse.c -o out && ./out */
#include <stdio.h>
#include <string.h>
#include "../midi/inparse.h"

static int fails, checks;
#define CHECK(x) do { ++checks; if (!(x)) { ++fails; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

static uint32_t msgs[64], nmsg;
static uint8_t sx[64];
static uint32_t nsx, ends, aborts;

static void feed(shz_midiparse *p, const uint8_t *b, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; ++i) {
        uint32_t m = 0, f = shz_midiparse_byte(p, b[i], &m);
        if (f & SHZ_MIDIP_SYSEX_ABORT) ++aborts;
        if (f & SHZ_MIDIP_SHORT) msgs[nmsg++] = m;
        if (f & (SHZ_MIDIP_SYSEX | SHZ_MIDIP_SYSEX_END)) sx[nsx++] = b[i];
        if (f & SHZ_MIDIP_SYSEX_END) ++ends;
    }
}
static void reset(shz_midiparse *p) { memset(p, 0, sizeof *p); nmsg = nsx = ends = aborts = 0; }

int main(void)
{
    shz_midiparse p;
    {   /* channel messages and running status */
        const uint8_t in[] = { 0x90, 60, 100, 62, 101, 60, 0, 0xc2, 5, 7, 0xe1, 1, 2 };
        reset(&p); feed(&p, in, sizeof in);
        CHECK(nmsg == 6);
        CHECK(msgs[0] == 0x643c90 && msgs[1] == 0x653e90 && msgs[2] == 0x003c90);
        CHECK(msgs[3] == 0x05c2 && msgs[4] == 0x07c2 && msgs[5] == 0x0201e1);
    }
    {   /* real time inside a note and inside a system exclusive message */
        const uint8_t in[] = { 0x90, 0xf8, 60, 0xfe, 100, 0xf0, 1, 0xf8, 2, 0xf7 };
        reset(&p); feed(&p, in, sizeof in);
        CHECK(nmsg == 4 && msgs[0] == 0xf8 && msgs[1] == 0xfe && msgs[2] == 0x643c90 && msgs[3] == 0xf8);
        CHECK(nsx == 4 && !memcmp(sx, "\xf0\x01\x02\xf7", 4) && ends == 1 && !aborts);
    }
    {   /* a status cuts a system exclusive message; system common has no running status */
        const uint8_t in[] = { 0xf0, 1, 0x80, 60, 0, 0xf2, 3, 4, 5, 6, 0xf6, 0xf1, 9, 9 };
        reset(&p); feed(&p, in, sizeof in);
        CHECK(aborts == 1 && ends == 0 && nsx == 2);
        CHECK(nmsg == 4 && msgs[0] == 0x003c80 && msgs[1] == 0x0403f2 && msgs[2] == 0xf6 && msgs[3] == 0x09f1);
    }
    {   /* joining in the middle: data without a status, a stray end of exclusive */
        const uint8_t in[] = { 1, 2, 0xf7, 3, 0xf4, 4, 0xb0, 7, 90 };
        reset(&p); feed(&p, in, sizeof in);
        CHECK(nmsg == 1 && msgs[0] == 0x5a07b0 && !nsx && !ends);
    }
    CHECK(shz_midi_data_bytes(0x90) == 2 && shz_midi_data_bytes(0xc0) == 1 && shz_midi_data_bytes(0xd5) == 1 &&
          shz_midi_data_bytes(0xf2) == 2 && shz_midi_data_bytes(0xf8) == 0);
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
