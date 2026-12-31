/* SPDX-License-Identifier: GPL-2.0-only
 * SDP: the client reads the HID and PnP records of a device; the server answers that this host publishes no records.
 * Everything here is radio input, so every data element is length-checked before use. */
#include "bt_int.h"

#define UUID_HID 0x1124
#define UUID_PNP 0x1200

enum { DE_UINT = 1, DE_UUID = 3, DE_TEXT = 4, DE_SEQ = 6, DE_ALT = 7 };

/* One data element at p[0..n): type, payload and total size. 0 on malformed input. */
static int element(const uint8_t *p, uint32_t n, uint8_t *type, const uint8_t **data, uint32_t *len, uint32_t *total)
{
    uint32_t hdr = 1, l;
    uint8_t size;
    if (!n) return 0;
    *type = p[0] >> 3;
    size = p[0] & 7;
    if (size < 5) l = *type ? 1u << size : 0;
    else if (size == 5) { if (n < 2) return 0; l = p[1]; hdr = 2; }
    else if (size == 6) { if (n < 3) return 0; l = rd16be(p + 1); hdr = 3; }
    else { if (n < 5) return 0; l = rd32be(p + 1); hdr = 5; }
    if (l > n - hdr) return 0;
    *data = p + hdr;
    *len = l;
    *total = hdr + l;
    return 1;
}

/* The value of attribute `id` in the first record that has it. `list` is the AttributeLists sequence. */
static const uint8_t *attribute(const uint8_t *list, uint32_t n, uint16_t id, uint32_t *out_len)
{
    uint8_t type, t2;
    const uint8_t *body, *rec, *v;
    uint32_t len, total, rlen, rtotal, vlen, vtotal;
    if (!element(list, n, &type, &body, &len, &total) || type != DE_SEQ) return 0;
    while (len) {
        uint32_t left;
        if (!element(body, len, &type, &rec, &rlen, &rtotal) || type != DE_SEQ) return 0;
        body += rtotal; len -= rtotal;
        left = rlen;
        while (left) {
            const uint8_t *idp;
            uint32_t ilen, itotal;
            if (!element(rec, left, &type, &idp, &ilen, &itotal) || type != DE_UINT || ilen != 2) return 0;
            rec += itotal; left -= itotal;
            if (!element(rec, left, &t2, &v, &vlen, &vtotal)) return 0;
            if (rd16be(idp) == id) { *out_len = vtotal; return rec; }
            rec += vtotal; left -= vtotal;
        }
    }
    return 0;
}

static uint32_t uint_attribute(const uint8_t *list, uint32_t n, uint16_t id)
{
    uint8_t type;
    const uint8_t *v, *d;
    uint32_t vlen, len, total;
    v = attribute(list, n, id, &vlen);
    if (!v || !element(v, vlen, &type, &d, &len, &total) || type != DE_UINT || len != 2) return 0;
    return rd16be(d);
}

/* HIDDescriptorList: sequence of (class descriptor type, descriptor string); 0x22 is the report descriptor. */
static void take_descriptor(struct bt_sdp *q)
{
    uint8_t type;
    const uint8_t *v, *body, *entry, *d;
    uint32_t vlen, len, total, elen, etotal, dlen, dtotal;
    q->hid_length = 0;
    v = attribute(q->data, q->length, 0x0206, &vlen);
    if (!v || !element(v, vlen, &type, &body, &len, &total) || type != DE_SEQ) return;
    while (len) {
        uint32_t kind;
        if (!element(body, len, &type, &entry, &elen, &etotal) || type != DE_SEQ) return;
        body += etotal; len -= etotal;
        if (!element(entry, elen, &type, &d, &dlen, &dtotal) || type != DE_UINT || dlen != 1) return;
        kind = d[0];
        entry += dtotal; elen -= dtotal;
        if (!element(entry, elen, &type, &d, &dlen, &dtotal) || type != DE_TEXT) return;
        if (kind == 0x22 && dlen && dlen <= BT_HID_DESC_MAX) {
            memcpy(q->hid_desc, d, dlen);
            q->hid_length = dlen;
            return;
        }
    }
}

static void request(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_sdp *q = &s->sdp;
    uint8_t p[5 + 3 + 3 + 2 + 5 + 17];
    uint16_t n = 5;
    const uint16_t uuid = q->stage == 1 ? UUID_HID : UUID_PNP;
    p[0] = 0x06;                                                      /* ServiceSearchAttributeRequest */
    wr16be(p + 1, ++q->tid);
    p[n++] = 0x35; p[n++] = 3; p[n++] = 0x19; wr16be(p + n, uuid); n += 2;
    wr16be(p + n, 0x0400); n += 2;                                    /* max attribute bytes per response */
    p[n++] = 0x35; p[n++] = 5; p[n++] = 0x0a; wr16be(p + n, 0x0000); n += 2; wr16be(p + n, 0xffff); n += 2;
    memcpy(p + n, q->cont, 1u + q->cont[0]);
    n = (uint16_t)(n + 1 + q->cont[0]);
    wr16be(p + 3, (uint16_t)(n - 5));
    (void)bt_l2cap_send(s, c, p, n);
}

void bt_sdp_start(struct bt_stack *s, struct bt_link *l)
{
    if (s->sdp.stage) return;                                         /* one query at a time */
    s->sdp.link = l;
    s->sdp.stage = 1;
    s->sdp.hid_length = 0;
    if (!bt_l2cap_connect(s, l, 0x0001, OWN_SDP_CLIENT)) { s->sdp.stage = 0; bt_classic_sdp_done(s, l, 0); }
}

void bt_sdp_open(struct bt_stack *s, struct bt_chan *c)
{
    s->sdp.length = 0;
    s->sdp.cont[0] = 0;
    request(s, c);
}

static void finish(struct bt_stack *s, struct bt_chan *c, int ok)
{
    struct bt_link *l = s->sdp.link;
    s->sdp.stage = 0;
    s->sdp.link = 0;
    bt_l2cap_disconnect(s, c);
    if (l) bt_classic_sdp_done(s, l, ok);
}

void bt_sdp_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    struct bt_sdp *q = &s->sdp;
    uint16_t plen, count;
    const uint8_t *cont;
    if (!q->stage || q->link != c->link) return;
    if (n < 5 || rd16be(p + 1) != q->tid) return;
    plen = rd16be(p + 3);
    if (p[0] != 0x07 || plen != n - 5 || plen < 3) { finish(s, c, 0); return; }
    count = rd16be(p + 5);
    if ((uint32_t)count + 3u > plen || count > BT_SDP_MAX - q->length) { finish(s, c, 0); return; }
    memcpy(q->data + q->length, p + 7, count);
    q->length += count;
    cont = p + 7 + count;
    if (cont[0] > 16 || (uint32_t)count + 3u + cont[0] != plen) { finish(s, c, 0); return; }
    if (cont[0]) {
        if (!count) { finish(s, c, 0); return; }                      /* no progress: stop instead of looping */
        memcpy(q->cont, cont, 1u + cont[0]);
        request(s, c);
        return;
    }
    if (q->stage == 1) {
        take_descriptor(q);
        q->stage = 2;
        q->length = 0;
        q->cont[0] = 0;
        request(s, c);
        return;
    }
    if (q->link->dev) {
        q->link->dev->bond.vendor = (uint16_t)uint_attribute(q->data, q->length, 0x0201);
        q->link->dev->bond.product = (uint16_t)uint_attribute(q->data, q->length, 0x0202);
    }
    finish(s, c, 1);
}

void bt_sdp_closed(struct bt_stack *s, struct bt_chan *c)
{
    struct bt_link *l = s->sdp.link;
    if (!s->sdp.stage || l != c->link) return;
    s->sdp.stage = 0;
    s->sdp.link = 0;
    if (l && l->used) bt_classic_sdp_done(s, l, 0);
}

/* We publish nothing yet: answer searches with empty results so peers do not stall on us. */
void bt_sdp_server_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    uint8_t r[16];
    uint16_t len = 0;
    if (n < 5) return;
    r[1] = p[1]; r[2] = p[2];
    switch (p[0]) {
    case 0x02: r[0] = 0x03; memset(r + 5, 0, 5); len = 5; break;          /* no record handles */
    case 0x06: r[0] = 0x07; wr16be(r + 5, 2); r[7] = 0x35; r[8] = 0; r[9] = 0; len = 5; break;
    default: r[0] = 0x01; wr16be(r + 5, 0x0002); len = 2; break;           /* invalid record handle */
    }
    wr16be(r + 3, len);
    (void)bt_l2cap_send(s, c, r, (uint16_t)(5 + len));
}
