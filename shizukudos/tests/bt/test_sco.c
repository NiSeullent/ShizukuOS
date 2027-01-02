/* SPDX-License-Identifier: GPL-2.0-only
 * Host tests and fuzzer of kernel64/bt_sco.h, what the kernel reads of a headset adapter: the alternate settings of its
 * voice interface and the voice packets cut into USB frames. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../kernel64/bt_sco.h"

static unsigned packets;
static uint8_t last[BT_SCO_PACKET_MAX];
static uint32_t last_length;

static void emit(void *context, const uint8_t *p, uint32_t n)
{
    assert(n >= BT_SCO_HEADER && n <= BT_SCO_PACKET_MAX && n == BT_SCO_HEADER + p[2]);
    assert((((uint32_t)p[0] | ((uint32_t)p[1] << 8)) & 0x0fffu) == *(const uint16_t *)context && p[2]);
    ++packets;
    memcpy(last, p, n);
    last_length = n;
}

/* Feeds an exact-size copy, so that AddressSanitizer sees any read past a frame. */
static void feed(struct bt_sco_gather *g, uint16_t handle, const uint8_t *p, uint32_t n)
{
    uint8_t *exact = malloc(n ? n : 1);
    assert(exact);
    memcpy(exact, p, n);
    bt_sco_gather_add(g, handle, exact, n, emit, &handle);
    free(exact);
}

static void packet(uint8_t *p, uint16_t handle, uint8_t first)
{
    unsigned i;
    p[0] = (uint8_t)handle;
    p[1] = (uint8_t)(handle >> 8);
    p[2] = 48;
    for (i = 0; i < 48; ++i) p[3 + i] = (uint8_t)(first + i);
}

static void gathering(void)
{
    struct bt_sco_gather g = {0};
    uint8_t stream[51 * 8];
    unsigned i, at;
    for (i = 0; i < 8; ++i) packet(stream + 51 * i, 0x0103, (uint8_t)(i * 10));
    packets = 0;
    for (at = 0; at < sizeof stream; at += 17) feed(&g, 0x0103, stream + at, 17);
    assert(packets == 8 && last_length == 51 && last[3] == 70);
    /* A lost frame costs at most two packets, and the rest line up again. */
    packets = 0;
    g.length = 0;
    for (at = 0; at < sizeof stream; at += 17)
        if (at != 17 * 4) feed(&g, 0x0103, stream + at, 17);
    assert(packets >= 6 && last_length == 51 && last[3] == 70);
    /* Packets of another connection are not taken. */
    packets = 0;
    g.length = 0;
    feed(&g, 0x0004, stream, sizeof stream);
    assert(!packets && g.length < BT_SCO_HEADER);
}

/* The voice interface of a full speed adapter: alternate settings 0 to 2 with 0, 9 and 17 byte pipes, and a device
 * that has nothing of the kind. */
static void alternates(void)
{
#define INTERFACE(number, alt, n) 9, 4, number, alt, n, 0xe0, 0x01, 0x01, 0
#define ENDPOINT(address, mps) 7, 5, address, 0x01, mps, 0, 1
    static const uint8_t config[] = {
        9, 2, 0, 0, 2, 1, 0, 0xc0, 50,
        INTERFACE(0, 0, 3), 7, 5, 0x81, 0x03, 16, 0, 1, 7, 5, 0x02, 0x02, 64, 0, 0, 7, 5, 0x82, 0x02, 64, 0, 0,
        INTERFACE(1, 0, 2), ENDPOINT(0x03, 0), ENDPOINT(0x83, 0),
        INTERFACE(1, 1, 2), ENDPOINT(0x03, 9), ENDPOINT(0x83, 9),
        INTERFACE(1, 2, 2), ENDPOINT(0x03, 17), ENDPOINT(0x83, 17),
        INTERFACE(1, 3, 2), ENDPOINT(0x03, 25), ENDPOINT(0x83, 25) };
    struct bt_sco_alt a;
    bt_sco_find_alt(config, sizeof config, 1, &a);
    assert(a.alternate == 2 && a.out == 0x03 && a.in == 0x83 && a.out_mps == 17 && a.in_mps == 17 && a.out_interval == 1);
    bt_sco_find_alt(config, sizeof config, 0, &a);
    assert(!a.alternate);
    bt_sco_find_alt(config, 9, 1, &a);
    assert(!a.alternate);
}

#ifdef LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
#else
static int one(const uint8_t *data, size_t size)
#endif
{
    struct bt_sco_gather g = {0};
    struct bt_sco_alt a;
    uint8_t *exact = malloc(size ? size : 1);
    size_t at = 0;
    assert(exact);
    memcpy(exact, data, size);
    bt_sco_find_alt(exact, (uint32_t)size, size ? (uint8_t)(data[0] & 1) : 0, &a);
    assert(!a.alternate || (a.out_mps >= BT_SCO_MPS_MIN && a.out_mps <= BT_SCO_MPS_MAX && a.in && a.out));
    free(exact);
    while (at < size) {
        const uint32_t n = (uint32_t)(data[at] % 66u);
        const uint32_t have = (uint32_t)(size - at - 1u) < n ? (uint32_t)(size - at - 1u) : n;
        feed(&g, 0x0103, data + at + 1, have);
        assert(g.length < BT_SCO_PACKET_MAX);
        at += 1u + have;
    }
    return 0;
}

#ifndef LIBFUZZER
int main(void)
{
    static uint8_t in[700];
    uint32_t r = 99;
    unsigned i, j;
    gathering();
    alternates();
    for (i = 0; i < 20000; ++i) {
        const unsigned size = i % sizeof in;
        for (j = 0; j < size; ++j) {
            r = r * 1103515245u + 12345u;
            in[j] = (uint8_t)(r >> 16);
            if (!(r >> 28)) in[j] = (uint8_t)"\x09\x04\x07\x05\x01\x03\x83\x11\x30"[(r >> 8) % 9u];
        }
        (void)one(in, size);
    }
    printf("PASS bluetooth voice packets: gathering, alternate settings, 20000 random inputs\n");
    return 0;
}
#endif
