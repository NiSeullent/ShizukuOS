/* SPDX-License-Identifier: GPL-2.0-only -- host checks of the USB audio descriptor reader and sample conversion. */
#include "usb_audio.h"
#include <stdio.h>
#include <string.h>

static unsigned checks, failed;
#define CHECK(c) do { ++checks; if (!(c)) { ++failed; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

/* A headset: AudioControl with a speaker feature unit, a playback interface (mono 16 kHz, then stereo 44.1 and 48 kHz)
 * and a microphone interface. */
static const uint8_t headset[] = {
    9, 2, 0, 0, 3, 1, 0, 0x80, 50,
    9, 4, 0, 0, 0, 1, 1, 0, 0,
    10, 0x24, 1, 0x00, 0x01, 40, 0, 2, 1, 2,
    12, 0x24, 2, 1, 0x01, 0x01, 0, 2, 3, 0, 0, 0,               /* USB streaming terminal 1 */
    9, 0x24, 6, 5, 1, 1, 0x03, 0x00, 0,                          /* feature unit 5 on terminal 1: mute, volume */
    9, 0x24, 3, 3, 0x02, 0x03, 0, 5, 0,
    9, 4, 1, 0, 0, 1, 2, 0, 0,                                   /* playback, alternate 0 */
    9, 4, 1, 1, 1, 1, 2, 0, 0,                                   /* alternate 1: mono 16 kHz */
    7, 0x24, 1, 1, 1, 1, 0,
    11, 0x24, 2, 1, 1, 2, 16, 1, 0x80, 0x3e, 0x00,
    9, 5, 0x01, 0x09, 32, 0, 1, 0, 0,
    7, 0x25, 1, 0, 0, 0, 0,
    9, 4, 1, 2, 1, 1, 2, 0, 0,                                   /* alternate 2: stereo 44.1 kHz */
    7, 0x24, 1, 1, 1, 1, 0,
    11, 0x24, 2, 1, 2, 2, 16, 1, 0x44, 0xac, 0x00,
    9, 5, 0x01, 0x09, 180, 0, 1, 0, 0,
    7, 0x25, 1, 1, 0, 0, 0,
    9, 4, 1, 3, 1, 1, 2, 0, 0,                                   /* alternate 3: stereo, 44.1 and 48 kHz */
    7, 0x24, 1, 1, 1, 1, 0,
    14, 0x24, 2, 1, 2, 2, 16, 2, 0x44, 0xac, 0x00, 0x80, 0xbb, 0x00,
    9, 5, 0x01, 0x09, 192, 0, 1, 0, 0,
    7, 0x25, 1, 1, 0, 0, 0,
    9, 4, 2, 1, 1, 1, 2, 0, 0,                                   /* microphone */
    7, 0x24, 1, 3, 1, 1, 0,
    11, 0x24, 2, 1, 1, 2, 16, 1, 0x80, 0xbb, 0x00,
    9, 5, 0x82, 0x05, 96, 0, 1, 0, 0,
};

/* A webcam microphone: input terminal 4, selector 8, feature unit 6 (mute), USB streaming output terminal 7.
 * Alternates: 16 kHz mono, 32 kHz stereo, 48 kHz stereo in too small a packet. */
static const uint8_t webcam_mic[] = {
    9, 2, 0, 0, 2, 1, 0, 0x80, 50,
    9, 4, 2, 0, 0, 1, 1, 0, 0,
    9, 0x24, 1, 0x00, 0x01, 44, 0, 1, 3,
    12, 0x24, 2, 4, 0x01, 0x02, 0, 2, 3, 0, 0, 0,
    8, 0x24, 6, 6, 4, 1, 0x01, 0x00,
    7, 0x24, 5, 8, 1, 6, 0,
    9, 0x24, 3, 7, 0x01, 0x01, 0, 8, 0,
    9, 4, 3, 0, 0, 1, 2, 0, 0,
    9, 4, 3, 1, 1, 1, 2, 0, 0,
    7, 0x24, 1, 7, 1, 1, 0,
    11, 0x24, 2, 1, 1, 2, 16, 1, 0x80, 0x3e, 0x00,
    9, 5, 0x83, 0x05, 34, 0, 4, 0, 0,
    7, 0x25, 1, 1, 0, 0, 0,
    9, 4, 3, 2, 1, 1, 2, 0, 0,
    7, 0x24, 1, 7, 1, 1, 0,
    11, 0x24, 2, 1, 2, 2, 16, 1, 0x00, 0x7d, 0x00,
    9, 5, 0x83, 0x05, 132, 0, 4, 0, 0,
    9, 4, 3, 3, 1, 1, 2, 0, 0,
    7, 0x24, 1, 7, 1, 1, 0,
    11, 0x24, 2, 1, 2, 2, 16, 1, 0x80, 0xbb, 0x00,
    9, 5, 0x83, 0x05, 96, 0, 4, 0, 0,
};
struct sink { int16_t frames[2 * 2048]; unsigned count; };
static void push(void *context, const int16_t frame[2])
{
    struct sink *s = context;
    if (s->count >= 2048) return;
    s->frames[s->count * 2] = frame[0];
    s->frames[s->count * 2 + 1] = frame[1];
    ++s->count;
}
static void microphones(void)
{
    struct shzua_input in;
    struct shzua_capture c;
    static struct sink s;
    uint8_t data[640], junk[sizeof headset];
    unsigned i, k, n, seed = 7;

    CHECK(shzua_parse_input(webcam_mic, sizeof webcam_mic, 3, 8, &in));
    CHECK(in.alternate == 2 && in.endpoint == 0x83 && in.rate == 32000 && in.channels == 2 && in.interval == 4);
    CHECK(in.ac_interface == 2 && in.feature_unit == 6 && in.has_mute && in.max_packet == 132);
    CHECK(!shzua_parse_input(webcam_mic, sizeof webcam_mic, 2, 8, &in));
    CHECK(shzua_parse_input(headset, sizeof headset, 2, 1, &in) && in.alternate == 1 && in.channels == 1 &&
          in.rate == 48000 && in.endpoint == 0x82);
    CHECK(!shzua_parse_input(headset, sizeof headset, 1, 1, &in));            /* playback only */
    CHECK(!shzua_parse_input(0, 10, 2, 1, &in) && !shzua_parse_input(headset, sizeof headset, 2, 3, &in));

    for (i = 0; i < 160; ++i) {                                                /* 10 ms of 16 kHz mono ramp */
        data[i * 2] = (uint8_t)(i * 100);
        data[i * 2 + 1] = (uint8_t)(i * 100 >> 8);
    }
    shzua_capture_init(&c, 16000, 1);
    s.count = 0;
    shzua_capture_bytes(&c, data, 320, push, &s);
    CHECK(s.count >= 479 && s.count <= 481);
    CHECK(s.frames[0] == 0 && s.frames[1] == 0 && s.frames[2 * 303] == s.frames[2 * 303 + 1]);
    for (i = 1; i < s.count; ++i) CHECK(s.frames[i * 2] >= s.frames[i * 2 - 2]);
    CHECK(s.frames[2 * (s.count - 1)] > 15500);
    shzua_capture_init(&c, 48000, 2);                                          /* unchanged, one frame late */
    s.count = 0;
    shzua_capture_bytes(&c, data, 162, push, &s);                             /* 40 frames and half a frame */
    CHECK(s.count == 40 && s.frames[2] == 0 && s.frames[3] == 100 && s.frames[4] == 200 && s.frames[5] == 300);
    shzua_capture_init(&c, 44100, 2);                                          /* 44.1 kHz keeps its time */
    n = 0;
    for (i = 0; i < 100; ++i) {
        s.count = 0;
        shzua_capture_bytes(&c, data, i % 10 == 9 ? 45 * 4 : 44 * 4, push, &s);
        n += s.count;
    }
    CHECK(n >= 4799 && n <= 4801);

    for (i = 0; i < 100000; ++i) {
        const uint8_t *from = i & 1 ? webcam_mic : headset;
        const unsigned size = i & 1 ? sizeof webcam_mic : sizeof headset;
        memcpy(junk, from, size);
        for (k = 0; k < 6; ++k) { seed = seed * 1103515245u + 12345u; junk[(seed >> 8) % size] = (uint8_t)seed; }
        seed = seed * 1103515245u + 12345u;
        n = i & 2 ? size : (seed >> 8) % size;
        if (shzua_parse_input(junk, n, i & 1 ? 3 : 2, i & 4 ? 8u : 1u, &in))
            CHECK(in.alternate && (in.endpoint & 0x80) && in.channels >= 1 && in.channels <= 8 &&
                  in.rate >= 8000 && in.rate <= 48000 && in.max_packet && in.max_packet <= 1024);
    }
}

struct source { const int16_t *frames; unsigned count, at; };
static int pull(void *context, int16_t frame[2])
{
    struct source *s = context;
    if (s->at >= s->count) return 0;
    frame[0] = s->frames[s->at * 2];
    frame[1] = s->frames[s->at * 2 + 1];
    ++s->at;
    return 1;
}
static int16_t at(const uint8_t *p, unsigned i) { return (int16_t)(p[i * 2] | p[i * 2 + 1] << 8); }

int main(void)
{
    struct shzua_format f;
    struct shzua_convert c;
    int16_t ramp[2 * 480];
    uint8_t out[4 * 480], junk[512];
    unsigned i, total, seed = 1;
    uint32_t remainder = 0;

    CHECK(shzua_parse(headset, sizeof headset, 1, 1, &f) == 1);
    CHECK(f.alternate == 3 && f.rate == 48000 && f.channels == 2 && f.endpoint == 1 && f.max_packet == 192);
    CHECK(f.interval == 1 && f.rate_control == 1 && f.ac_interface == 0 && f.feature_unit == 5 && f.has_mute == 1);
    CHECK(shzua_parse(headset, sizeof headset, 2, 1, &f) == 0);              /* the microphone has no OUT endpoint */
    CHECK(shzua_parse(headset, sizeof headset, 7, 1, &f) == 0);
    CHECK(shzua_parse(headset, 9, 1, 1, &f) == 0);
    CHECK(shzua_parse(0, 0, 1, 1, &f) == 0);

    shzua_convert_init(&c, 48000, 2);
    for (i = 0; i < 480; ++i) { ramp[i * 2] = (int16_t)(i * 10); ramp[i * 2 + 1] = (int16_t)-(int)(i * 10); }
    {
        struct source s = { ramp, 480, 0 };
        CHECK(shzua_render(&c, out, 480, pull, &s) == 480);
        CHECK(at(out, 0) == 0 && at(out, 2) == 10 && at(out, 3) == -10 && at(out, 958) == 4790);   /* unchanged */
        CHECK(shzua_render(&c, out, 8, pull, &s) == 0 && at(out, 0) == 0 && at(out, 15) == 0);       /* dry */
        s.at = 0;
        CHECK(shzua_render(&c, out, 8, pull, &s) >= 6 && at(out, 14) > 0);                           /* resumes */
    }
    shzua_convert_init(&c, 44100, 1);
    {
        struct source s = { ramp, 480, 0 };
        CHECK(shzua_render(&c, out, 441, pull, &s) == 441);                  /* 10 ms of each */
        CHECK(s.at >= 479 && at(out, 100) == 0);                             /* left and right cancel in mono */
    }
    for (total = 0, i = 0; i < 1000; ++i) total += shzua_due(44100, 1000, &remainder);
    CHECK(total == 44100);
    remainder = 0;
    CHECK(shzua_due(48000, 1000, &remainder) == 48 && shzua_due(48000, 125, &remainder) == 6);

    for (i = 0; i < 100000; ++i) {
        unsigned k, n;
        memcpy(junk, headset, sizeof headset);
        for (k = 0; k < 6; ++k) { seed = seed * 1103515245u + 12345u; junk[(seed >> 8) % sizeof headset] = (uint8_t)seed; }
        seed = seed * 1103515245u + 12345u;
        n = i & 1 ? sizeof headset : (seed >> 8) % sizeof headset;
        if (shzua_parse(junk, n, 1, i & 2 ? 8u : 1u, &f))
            CHECK(f.alternate && f.endpoint && (f.channels == 1 || f.channels == 2));
    }
    microphones();
    printf("USB audio: %u checks, %u failed\n", checks, failed);
    return failed != 0;
}
