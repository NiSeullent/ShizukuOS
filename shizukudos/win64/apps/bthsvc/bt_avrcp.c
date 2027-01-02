/* SPDX-License-Identifier: GPL-2.0-only
 * AVRCP target, pass-through commands only: the play, next and volume buttons on headphones become media keys. They
 * arrive as AV/C frames over AVCTP (L2CAP PSM 0x17) and leave as reports of a virtual consumer-control HID device, so
 * the system treats them like the media keys of a keyboard. The frames are radio input: lengths are checked before
 * every read, and the channel only exists on an encrypted link to a bonded device (bt_l2cap.c). */
#include "bt_int.h"

#define PID_AVRCP 0x110Eu
#define AVRCP_DELAY_MS 1000u                    /* the headphones usually open the channel themselves */
#define FRAME_MAX 64u                           /* how much of an unknown command is echoed back */

enum { CTYPE_CONTROL = 0x0, CTYPE_STATUS = 0x1 };
enum { RSP_NOT_IMPLEMENTED = 0x8, RSP_ACCEPTED = 0x9, RSP_STABLE = 0xC };
enum { OPCODE_UNIT_INFO = 0x30, OPCODE_SUBUNIT_INFO = 0x31, OPCODE_PASS_THROUGH = 0x7C };
#define SUBUNIT_PANEL 0x48u

/* One bit per key, in the order of the report below. */
static const uint8_t consumer_descriptor[] = {
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01,         /* Consumer Control */
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x07,
    0x09, 0xCD,                                 /* play/pause */
    0x09, 0xB5, 0x09, 0xB6, 0x09, 0xB7,         /* next, previous, stop */
    0x09, 0xE9, 0x09, 0xEA, 0x09, 0xE2,         /* volume up, down, mute */
    0x81, 0x02, 0x95, 0x01, 0x81, 0x01, 0xC0
};

/* AV/C operation to key bit; play and pause are one key here. */
static uint8_t key_of(uint8_t operation)
{
    switch (operation) {
    case 0x44: case 0x46: return 0x01;
    case 0x4B: return 0x02;
    case 0x4C: return 0x04;
    case 0x45: return 0x08;
    case 0x41: return 0x10;
    case 0x42: return 0x20;
    case 0x43: return 0x40;
    default: return 0;
    }
}

static uint32_t hid_id(const struct bt_link *l) { return l->id | 0x80000000u; }

/* Audio started: open the channel shortly, unless the headphones do it first. */
void bt_avrcp_expect(struct bt_stack *s, struct bt_link *l)
{
    l->avrcp_at = s->port.now_ms(s->port.context) + AVRCP_DELAY_MS;
}

void bt_avrcp_tick(struct bt_stack *s)
{
    const uint64_t t = s->port.now_ms(s->port.context);
    unsigned i;
    for (i = 0; i < BT_MAX_LINKS; ++i) {
        struct bt_link *l = &s->link[i];
        if (!l->used || !l->avrcp_at || t < l->avrcp_at) continue;
        l->avrcp_at = 0;
        if (l->closing || !l->encrypted || bt_chan_find(s, l, OWN_AVCTP)) continue;
        (void)bt_l2cap_connect(s, l, PSM_AVCTP, OWN_AVCTP);
    }
}

void bt_avrcp_opened(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_link *l = c->link;
    if (l->avrcp_attached || !s->port.hid_attach) return;
    l->avrcp_attached = 1;
    l->avrcp_keys = 0;
    s->port.hid_attach(s->port.context, hid_id(l), consumer_descriptor, sizeof consumer_descriptor,
                       l->dev ? l->dev->bond.vendor : 0, l->dev ? l->dev->bond.product : 0);
}

void bt_avrcp_closed(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_link *l = c->link;
    if (!l->avrcp_attached || bt_chan_find(s, l, OWN_AVCTP)) return;
    l->avrcp_attached = 0;
    if (s->port.hid_detach) s->port.hid_detach(s->port.context, hid_id(l));   /* releases what is held */
}

static void pass_through(struct bt_stack *s, struct bt_link *l, const uint8_t *f, uint32_t n, uint8_t *response)
{
    uint8_t key, held;
    *response = RSP_NOT_IMPLEMENTED;
    if (n < 5 || (f[0] & 0x0F) != CTYPE_CONTROL || f[1] != SUBUNIT_PANEL || f[4] > n - 5u) return;
    key = key_of(f[3] & 0x7F);
    if (!key) return;
    *response = RSP_ACCEPTED;
    held = (uint8_t)((f[3] & 0x80) ? l->avrcp_keys & ~key : l->avrcp_keys | key);
    if (held == l->avrcp_keys) return;
    l->avrcp_keys = held;
    if (l->avrcp_attached && l->encrypted && s->port.hid_input) s->port.hid_input(s->port.context, hid_id(l), &held, 1);
}

void bt_avrcp_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    static const uint8_t panel_info[8] = { RSP_STABLE, 0xFF, 0, 0x07, SUBUNIT_PANEL, 0xFF, 0xFF, 0xFF };
    uint8_t r[3 + FRAME_MAX];
    const uint8_t *f = p + 3;
    uint32_t length;
    if (n < 3 || (p[0] & 0x0E)) return;         /* only whole commands: not fragments, not responses */
    r[0] = (uint8_t)((p[0] & 0xF0) | 0x02);
    r[1] = p[1];
    r[2] = p[2];
    if (rd16be(p + 1) != PID_AVRCP) {           /* a profile we do not have */
        r[0] |= 0x01;
        (void)bt_l2cap_send(s, c, r, 3);
        return;
    }
    if (n < 6 || (f[0] & 0xF0)) return;
    length = (uint32_t)n - 3u;
    if (length > FRAME_MAX) length = FRAME_MAX;
    memcpy(r + 3, f, length);
    if (f[2] == OPCODE_PASS_THROUGH) {
        pass_through(s, c->link, f, (uint32_t)n - 3u, r + 3);
    } else if ((f[2] == OPCODE_UNIT_INFO || f[2] == OPCODE_SUBUNIT_INFO) && f[0] == CTYPE_STATUS) {
        memcpy(r + 3, panel_info, sizeof panel_info);
        r[5] = f[2];
        length = sizeof panel_info;
    } else {
        r[3] = RSP_NOT_IMPLEMENTED;
    }
    (void)bt_l2cap_send(s, c, r, (uint16_t)(3 + length));
}
