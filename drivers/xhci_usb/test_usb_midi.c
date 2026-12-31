/* SPDX-License-Identifier: GPL-2.0-only -- host checks of the USB-MIDI packet code. */
#include "usb_midi.h"
#include <stdio.h>
#include <string.h>

static unsigned checks, failed;
#define CHECK(c) do { ++checks; if (!(c)) { ++failed; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static uint32_t encode(struct shzum_encoder *e, const uint8_t *bytes, uint32_t n, uint8_t cable, uint8_t (*out)[4])
{
    uint32_t i, count = 0;
    for (i = 0; i < n; ++i) if (shzum_encode(e, cable, bytes[i], out[count])) ++count;
    return count;
}
#define PACKETS(in, cable, ...) do { \
    static const uint8_t want[][4] = { __VA_ARGS__ }; \
    struct shzum_encoder e; uint8_t got[64][4]; uint32_t n; \
    memset(&e, 0, sizeof e); \
    n = encode(&e, in, sizeof in, cable, got); \
    CHECK(n == sizeof want / 4u && !memcmp(got, want, sizeof want)); \
} while (0)

int main(void)
{
    /* USB MIDI 1.0, table 4-1: the code index number follows the message */
    static const uint8_t channel[] = { 0x80, 1, 2, 0x91, 3, 4, 0xa2, 5, 6, 0xb3, 7, 8, 0xc4, 9, 0xd5, 10, 0xe6, 11, 12 };
    static const uint8_t running[] = { 0x90, 60, 100, 62, 101, 0xc0, 5, 6 };
    static const uint8_t system[] = { 0xf1, 1, 0xf2, 2, 3, 0xf3, 4, 0xf6, 0xf8, 0xfe };
    static const uint8_t sysex1[] = { 0xf0, 0xf7 };
    static const uint8_t sysex2[] = { 0xf0, 1, 0xf7 };
    static const uint8_t sysex4[] = { 0xf0, 1, 2, 0xf8, 0xf7 };
    static const uint8_t sysex7[] = { 0xf0, 1, 2, 3, 4, 5, 0xf7 };
    static const uint8_t dropped[] = { 1, 2, 0x90, 60, 100, 0xf6, 61, 100, 0xf4, 9, 0xf7 };
    static const uint8_t cut[] = { 0xf0, 1, 2, 3, 0x90, 60, 100 };
    PACKETS(channel, 0, {0x08,0x80,1,2}, {0x09,0x91,3,4}, {0x0a,0xa2,5,6}, {0x0b,0xb3,7,8}, {0x0c,0xc4,9,0},
            {0x0d,0xd5,10,0}, {0x0e,0xe6,11,12});
    PACKETS(running, 3, {0x39,0x90,60,100}, {0x39,0x90,62,101}, {0x3c,0xc0,5,0}, {0x3c,0xc0,6,0});
    PACKETS(system, 0, {0x02,0xf1,1,0}, {0x03,0xf2,2,3}, {0x02,0xf3,4,0}, {0x05,0xf6,0,0}, {0x0f,0xf8,0,0},
            {0x0f,0xfe,0,0});
    PACKETS(sysex1, 0, {0x06,0xf0,0xf7,0});
    PACKETS(sysex2, 0, {0x07,0xf0,1,0xf7});
    PACKETS(sysex4, 0, {0x04,0xf0,1,2}, {0x0f,0xf8,0,0}, {0x05,0xf7,0,0});
    PACKETS(sysex7, 15, {0xf4,0xf0,1,2}, {0xf4,3,4,5}, {0xf5,0xf7,0,0});
    PACKETS(dropped, 0, {0x09,0x90,60,100}, {0x05,0xf6,0,0});           /* a system message ends running status */
    PACKETS(cut, 0, {0x04,0xf0,1,2}, {0x09,0x90,60,100});

    /* decoding gives the bytes back */
    {
        static const uint8_t lengths[16] = {0,0,2,3,3,1,2,3,3,3,3,3,2,2,3,1};
        unsigned cin;
        for (cin = 0; cin < 16; ++cin) {
            const uint8_t packet[4] = { (uint8_t)(0x20u | cin), 0x11, 0x22, 0x33 };
            uint8_t cable = 0, out[3] = {0, 0, 0};
            const uint32_t n = shzum_decode(packet, &cable, out);
            CHECK(cable == 2 && n == lengths[cin] && !memcmp(out, packet + 1, n));
        }
    }
    /* any stream: every packet stays on its cable and decodes to at most three bytes, never past the array */
    {
        struct shzum_encoder e;
        uint32_t seed = 1, i;
        memset(&e, 0, sizeof e);
        for (i = 0; i < 200000; ++i) {
            uint8_t packet[4], cable, out[3];
            seed = seed * 1103515245u + 12345u;
            if (shzum_encode(&e, 5, (uint8_t)(seed >> 16), packet)) {
                const uint32_t n = shzum_decode(packet, &cable, out);
                if (!(cable == 5 && n >= 1 && n <= 3)) { CHECK(0); break; }
            }
            if (e.have > 3) { CHECK(0); break; }
        }
    }
    {
        static const uint8_t config[] = {
            9, 2, 0, 0, 1, 1, 0, 0x80, 50,
            9, 4, 1, 0, 2, 1, 3, 0, 0,
            7, 0x24, 1, 0, 1, 7, 0,
            7, 5, 0x01, 2, 64, 0, 0,  6, 0x25, 1, 2, 1, 2,
            7, 5, 0x81, 2, 64, 0, 0,  5, 0x25, 1, 1, 3,
            7, 5, 0x02, 2, 64, 0, 0,  5, 0x25, 1, 99, 3,
        };
        uint32_t cut_at;
        CHECK(shzum_cables(config, sizeof config, 1, 0x01) == 2);
        CHECK(shzum_cables(config, sizeof config, 1, 0x81) == 1);
        CHECK(shzum_cables(config, sizeof config, 1, 0x02) == 1);       /* 99 jacks is not believed */
        CHECK(shzum_cables(config, sizeof config, 0, 0x01) == 1);       /* another interface */
        for (cut_at = 0; cut_at <= sizeof config; ++cut_at) CHECK(shzum_cables(config, cut_at, 1, 0x01) <= 2);
    }
    printf("usb midi: %u checks, %u failed\n", checks, failed);
    return failed != 0;
}
