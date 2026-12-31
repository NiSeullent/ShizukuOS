/* SPDX-License-Identifier: GPL-2.0-only -- host checks of usb_video.c: descriptor reading, frame assembly and random
 * input (run under ASan/UBSan by test.py). */
#include "usb_video.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, failed;
#define CHECK(c) do { ++checks; if (!(c)) { ++failed; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static uint8_t config[1024];
static uint32_t used;
static void put(const uint8_t *d, unsigned n) { memcpy(config + used, d, n); used += n; }
static void interface(uint8_t number, uint8_t alternate, uint8_t class_id, uint8_t subclass)
{
    const uint8_t d[9] = {9, 4, number, alternate, 1, class_id, subclass, 0, 0};
    put(d, 9);
}
static void frame(uint8_t subtype, uint8_t index, uint16_t w, uint16_t h, uint32_t max, uint32_t interval)
{
    uint8_t d[30] = {30, 0x24, subtype, index, 0};
    d[5] = (uint8_t)w; d[6] = (uint8_t)(w >> 8); d[7] = (uint8_t)h; d[8] = (uint8_t)(h >> 8);
    memcpy(d + 17, &max, 4);
    memcpy(d + 21, &interval, 4);
    d[25] = 1;
    put(d, 30);
}
static void endpoint(uint8_t address, uint16_t packet, uint8_t interval)
{
    const uint8_t d[7] = {7, 5, address, 0x05, (uint8_t)packet, (uint8_t)(packet >> 8), interval};
    put(d, 7);
}
static void build(void)
{
    const uint8_t head[9] = {9, 2, 0, 0, 2, 1, 0, 0x80, 50};
    const uint8_t vc_header[13] = {13, 0x24, 1, 0x10, 0x01, 13, 0, 0, 0, 0, 0, 1, 1};
    const uint8_t input_header[14] = {14, 0x24, 1, 2, 0, 0, 0x81, 0, 2, 0, 0, 0, 1, 0};
    uint8_t yuy2[27] = {27, 0x24, 4, 1, 1, 'Y','U','Y','2',0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71, 16, 1};
    const uint8_t mjpeg[11] = {11, 0x24, 6, 2, 1, 0, 1, 0, 0, 0, 0};
    used = 0;
    put(head, 9);
    interface(0, 0, 0x0e, 1);
    put(vc_header, 13);
    interface(1, 0, 0x0e, 2);
    put(input_header, 14);
    put(yuy2, 27);
    frame(5, 1, 640, 480, 1, 333333);           /* a wrong size in the descriptor */
    frame(5, 2, 160, 120, 38400, 0);
    frame(5, 3, 0, 120, 38400, 333333);         /* refused */
    frame(5, 4, 161, 120, 38640, 333333);       /* refused: odd width */
    put(mjpeg, 11);
    frame(7, 1, 1280, 720, 1843200, 333333);
    interface(1, 1, 0x0e, 2);
    endpoint(0x81, 512, 1);
    interface(1, 2, 0x0e, 2);
    endpoint(0x81, 0x1400, 1);                  /* 1024 bytes, three per microframe */
    interface(1, 3, 0x0e, 2);
    endpoint(0x82, 1024, 1);                    /* not the streaming endpoint */
}

static void descriptors(void)
{
    static struct shzuv_device d;
    build();
    CHECK(shzuv_parse(config, used, 1, 3072, &d));
    CHECK(d.version == 0x110 && shzuv_probe_length(&d) == 34);
    CHECK(d.modes == 3);
    CHECK(d.mode[0].kind == SHZUV_YUY2 && d.mode[0].width == 640 && d.mode[0].max_frame == 614400);
    CHECK(d.mode[1].frame_index == 2 && d.mode[1].interval == 333333);
    CHECK(d.mode[2].kind == SHZUV_MJPEG && d.mode[2].format_index == 2 && d.mode[2].max_frame == 1843200);
    CHECK(d.alternates == 2);
    CHECK(d.alternate[0].payload == 512 && d.alternate[1].payload == 3072 && d.alternate[1].burst == 2);
    CHECK(shzuv_alternate_for(&d, 100) == 0 && shzuv_alternate_for(&d, 513) == 1);
    CHECK(shzuv_alternate_for(&d, 100000) == 1);            /* nothing carries it: the largest */
    CHECK(shzuv_parse(config, used, 1, 1024, &d) && d.alternates == 1);
    CHECK(!shzuv_parse(config, used, 1, 100, &d));
    CHECK(!shzuv_parse(config, used, 3, 3072, &d));
    d.version = 0x100; CHECK(shzuv_probe_length(&d) == 26);
    d.version = 0x150; CHECK(shzuv_probe_length(&d) == 48);
}

static uint32_t send(struct shzuv_assembler *a, uint8_t flags, const uint8_t *data, unsigned n, uint8_t *out,
                     uint32_t capacity, uint32_t exact)
{
    static uint8_t payload[4096];
    payload[0] = 2;
    payload[1] = flags;
    memcpy(payload + 2, data, n);
    return shzuv_payload(a, payload, n + 2, out, capacity, exact);
}

static void assembly(void)
{
    static uint8_t data[64], out[16], jpeg[64] = {0xff, 0xd8, 1, 2, 0xff, 0xd9};
    struct shzuv_assembler a;
    unsigned i;
    for (i = 0; i < 64; ++i) data[i] = (uint8_t)i;
    memset(&a, 0, sizeof a);
    CHECK(send(&a, 0, data, 8, out, 16, 16) == 0);
    CHECK(send(&a, 0, data + 8, 0, out, 16, 16) == 0);
    CHECK(send(&a, 0, data + 8, 8, out, 16, 16) == 16 && !memcmp(out, data, 16));      /* complete by size */
    CHECK(send(&a, 2, data, 0, out, 16, 16) == 0);                                     /* the EOF after it */
    CHECK(send(&a, 1, data, 8, out, 16, 16) == 0);
    CHECK(send(&a, 3, data + 8, 4, out, 16, 16) == 0);                                 /* short image dropped */
    CHECK(send(&a, 0, data, 16, out, 16, 16) == 16);
    CHECK(send(&a, 1 | 0x40, data, 8, out, 16, 16) == 0);
    CHECK(send(&a, 1, data + 8, 8, out, 16, 16) == 0);                                 /* a frame with ERR */
    CHECK(send(&a, 0, data, 20, out, 16, 16) == 0);                                    /* too much */
    CHECK(send(&a, 1, data, 16, out, 16, 16) == 16);
    memset(&a, 0, sizeof a);
    CHECK(send(&a, 2, jpeg, 6, out, 16, 0) == 6 && out[0] == 0xff && out[5] == 0xd9);
    CHECK(send(&a, 1, jpeg, 3, out, 16, 0) == 0);
    CHECK(send(&a, 3, jpeg + 3, 3, out, 16, 0) == 6);
    CHECK(send(&a, 2, data, 6, out, 16, 0) == 0);                                      /* no SOI */
    {
        uint8_t bad[4] = {13, 0, 1, 2};
        CHECK(shzuv_payload(&a, bad, 4, out, 16, 0) == 0);
        CHECK(shzuv_payload(&a, bad, 1, out, 16, 0) == 0);
    }
}

static void fuzz(void)
{
    static struct shzuv_device d;
    struct shzuv_assembler a;
    uint8_t *frame_buffer = malloc(100);
    unsigned round, i;
    build();
    memset(&a, 0, sizeof a);
    srand(1);
    for (round = 0; round < 20000; ++round) {
        const uint32_t n = 1u + (uint32_t)rand() % used;
        uint8_t *copy = malloc(n), payload[64];
        memcpy(copy, config, n);
        for (i = 0; i < 6; ++i) copy[(uint32_t)rand() % n] = (uint8_t)rand();
        if (shzuv_parse(copy, n, 1, 3072, &d)) {
            CHECK(d.modes <= SHZUV_MODES && d.alternates <= SHZUV_ALTERNATES);
            CHECK(shzuv_alternate_for(&d, (uint32_t)rand() % 4000u) < d.alternates);
        }
        free(copy);
        for (i = 0; i < sizeof payload; ++i) payload[i] = (uint8_t)rand();
        if (round & 1) payload[0] = 2;
        CHECK(shzuv_payload(&a, payload, (uint32_t)rand() % sizeof payload, frame_buffer, 100,
                            (round & 4) ? 100u : 0u) <= 100u);
        CHECK(a.have <= 100u);
    }
    free(frame_buffer);
}

int main(void)
{
    descriptors();
    assembly();
    fuzz();
    printf("%s usb video %u checks, %u failed\n", failed ? "FAIL" : "PASS", checks, failed);
    return failed != 0;
}
