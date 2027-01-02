/* SPDX-License-Identifier: GPL-2.0-only
 * What the USB transport has to read to carry a headset's voice (bt_usb.c): the configuration descriptor that names
 * the adapter's isochronous alternate setting, and the HCI synchronous data packets that arrive cut into one piece per
 * USB frame. Both are device input. Portable, so that tests/bt/fuzz_sco.c can run them on the host. */
#ifndef K64_BT_SCO_H
#define K64_BT_SCO_H
#include <stdint.h>

#define BT_SCO_HEADER 3u
#define BT_SCO_PACKET_MAX (BT_SCO_HEADER + 255u)
#define BT_SCO_MPS_MIN 17u                      /* one 16-bit 8 kHz channel (USB transport, alternate setting 2) */
#define BT_SCO_MPS_MAX 64u

struct bt_sco_alt {
    uint8_t alternate;                          /* 0: the adapter has none that fits */
    uint8_t in, out, in_interval, out_interval;
    uint16_t in_mps, out_mps;
};

/* The smallest alternate setting of `interface` with an isochronous pipe in each direction that fits the voice. */
static inline void bt_sco_find_alt(const uint8_t *config, uint32_t length, uint8_t interface, struct bt_sco_alt *best)
{
    struct bt_sco_alt a = {0, 0, 0, 0, 0, 0, 0};
    uint32_t at = 0;
    int mine = 0;
    *best = a;
    for (;;) {
        const uint8_t *d = config + at;
        const uint32_t left = length - at;
        const int end = left < 2u || d[0] < 2u || d[0] > left;
        if (end || d[1] == 4u) {                /* a new interface descriptor closes the setting read so far */
            if (mine && a.alternate && a.in && a.out && (!best->alternate || a.out_mps < best->out_mps)) *best = a;
            if (end) return;
            a.alternate = 0; a.in = a.out = 0;
            mine = d[0] >= 9u && d[2] == interface;
            if (mine) a.alternate = d[3];
        } else if (mine && d[1] == 5u && d[0] >= 7u && (d[3] & 3u) == 1u && (d[2] & 15u)) {
            const uint16_t mps = (uint16_t)(((uint32_t)d[4] | ((uint32_t)d[5] << 8)) & 0x7ffu);
            if (mps >= BT_SCO_MPS_MIN && mps <= BT_SCO_MPS_MAX) {
                if (d[2] & 0x80u) { a.in = d[2]; a.in_mps = mps; a.in_interval = d[6]; }
                else { a.out = d[2]; a.out_mps = mps; a.out_interval = d[6]; }
            }
        }
        at += d[0];
    }
}

struct bt_sco_gather {
    uint32_t length;
    uint8_t data[BT_SCO_PACKET_MAX];
};

/* Appends what one USB frame brought and hands over every completed packet of the connection `handle`. A frame lost on
 * the bus leaves the packets out of step; bytes that cannot start a packet of this connection are skipped one by one
 * until they line up again. */
static inline void bt_sco_gather_add(struct bt_sco_gather *g, uint16_t handle, const uint8_t *data, uint32_t length,
                                     void (*emit)(void *context, const uint8_t *packet, uint32_t n), void *context)
{
    uint32_t i, k;
    for (i = 0; i < length; ++i) {
        if (g->length >= BT_SCO_PACKET_MAX) g->length = 0;
        g->data[g->length++] = data[i];
        while (g->length >= BT_SCO_HEADER &&
               ((((uint32_t)g->data[0] | ((uint32_t)g->data[1] << 8)) & 0x0fffu) != handle || !g->data[2])) {
            --g->length;
            for (k = 0; k < g->length; ++k) g->data[k] = g->data[k + 1u];
        }
        if (g->length >= BT_SCO_HEADER && g->length == BT_SCO_HEADER + (uint32_t)g->data[2]) {
            emit(context, g->data, g->length);
            g->length = 0;
        }
    }
}
#endif
