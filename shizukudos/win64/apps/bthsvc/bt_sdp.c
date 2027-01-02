/* SPDX-License-Identifier: GPL-2.0-only
 * SDP: the client reads the HID and PnP records of a device; the server publishes what this host offers.
 * Everything here is radio input, so every data element is length-checked before use. */
#include "bt_int.h"

#define UUID_HID 0x1124
#define UUID_PNP 0x1200
#define UUID_RFCOMM 0x0003
#define UUID_OPP 0x1105
#define UUID_HANDSFREE 0x111E
#define UUID_HANDSFREE_AG 0x111F
#define UUID_GENERIC_AUDIO 0x1203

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

/* The 16-bit value of a UUID data element, or 0 for one outside the Bluetooth base UUID. */
static uint16_t short_uuid(const uint8_t *d, uint32_t len)
{
    static const uint8_t base[12] = { 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
    if (len == 2) return rd16be(d);
    if ((len != 4 && len != 16) || rd16be(d) || (len == 16 && memcmp(d + 4, base, sizeof base))) return 0;
    return rd16be(d + 2);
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
    const uint16_t uuid = q->stage == 1 ? UUID_HID : q->stage == 2 ? UUID_PNP : q->stage == 3 ? UUID_OPP
                                                                                              : UUID_HANDSFREE;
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

/* ProtocolDescriptorList: sequence of { protocol UUID, parameters }; RFCOMM's parameter is the server channel. */
static uint8_t rfcomm_channel(const struct bt_sdp *q)
{
    uint8_t type;
    const uint8_t *v, *body, *entry, *d;
    uint32_t vlen, len, total, elen, etotal, dlen, dtotal;
    v = attribute(q->data, q->length, 0x0004, &vlen);
    if (!v || !element(v, vlen, &type, &body, &len, &total) || type != DE_SEQ) return 0;
    while (len) {
        if (!element(body, len, &type, &entry, &elen, &etotal) || type != DE_SEQ) return 0;
        body += etotal; len -= etotal;
        if (!element(entry, elen, &type, &d, &dlen, &dtotal) || type != DE_UUID) return 0;
        if (short_uuid(d, dlen) != UUID_RFCOMM) continue;
        entry += dtotal; elen -= dtotal;
        if (!element(entry, elen, &type, &d, &dlen, &dtotal) || type != DE_UINT || dlen != 1) return 0;
        return d[0];
    }
    return 0;
}

/* The RFCOMM channel of one service of a peer (stage 3: file transfer, 4: hands-free). */
static void channel_found(struct bt_stack *s, struct bt_link *l, uint8_t stage, uint8_t channel)
{
    if (stage == 3) bt_obex_channel(s, l, channel);
    else bt_hfp_channel(s, l, channel);
}

static void query(struct bt_stack *s, struct bt_link *l, uint8_t stage)
{
    if (s->sdp.stage) return;
    s->sdp.link = l;
    s->sdp.stage = stage;
    if (!bt_l2cap_connect(s, l, 0x0001, OWN_SDP_CLIENT)) { s->sdp.stage = 0; channel_found(s, l, stage, 0); }
}

void bt_sdp_query_opp(struct bt_stack *s, struct bt_link *l) { query(s, l, 3); }
void bt_sdp_query_hfp(struct bt_stack *s, struct bt_link *l) { query(s, l, 4); }

static void finish(struct bt_stack *s, struct bt_chan *c, int ok)
{
    struct bt_link *l = s->sdp.link;
    const uint8_t stage = s->sdp.stage;
    const uint8_t channel = stage >= 3 && ok ? rfcomm_channel(&s->sdp) : 0;
    s->sdp.stage = 0;
    s->sdp.link = 0;
    bt_l2cap_disconnect(s, c);
    if (l && stage >= 3) channel_found(s, l, stage, channel);
    else if (l) bt_classic_sdp_done(s, l, ok);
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
    if (q->stage >= 3) { finish(s, c, 1); return; }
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
    const uint8_t stage = s->sdp.stage;
    if (!stage || l != c->link) return;
    s->sdp.stage = 0;
    s->sdp.link = 0;
    if (l && l->used && stage >= 3) channel_found(s, l, stage, 0);
    else if (l && l->used) bt_classic_sdp_done(s, l, 0);
}

/* ---------------------------------------------------------------- the server
 * Four records: the audio source (headphones look for it), the AVRCP target (where their buttons go), the file
 * transfer server (phones look for it before they send) and the hands-free audio gateway (headsets with a microphone).
 * Only ServiceSearchAttribute, which is what such devices ask with, returns them; the other requests find nothing. */
#define U16(v) 0x09, (uint8_t)((v) >> 8), (uint8_t)(v)
#define UUID16(v) 0x19, (uint8_t)((v) >> 8), (uint8_t)(v)
#define RECORD(handle, class_id, psm, protocol, version, profile, profile_version) {                             \
    0x35, 0x40,                                                                                                  \
    U16(0x0000), 0x0A, 0x00, 0x01, 0x00, (handle),                                                               \
    U16(0x0001), 0x35, 0x03, UUID16(class_id),                                                                   \
    U16(0x0004), 0x35, 0x10, 0x35, 0x06, UUID16(0x0100), U16(psm), 0x35, 0x06, UUID16(protocol), U16(version),  \
    U16(0x0005), 0x35, 0x03, UUID16(0x1002),                                                                     \
    U16(0x0009), 0x35, 0x08, 0x35, 0x06, UUID16(profile), U16(profile_version),                                  \
    U16(0x0311), U16(0x0001) }
#define RECORD_BYTES 70u                        /* the longest record */

static const struct {
    uint16_t uuid[6];                          /* what a search pattern may name */
    uint8_t length, record[RECORD_BYTES];
} records[] = {
    { { 0x110A, 0x110D, 0x0019, 0x0100, 0x1002 }, 66,
      RECORD(0x01, 0x110A, 0x0019, 0x0019, 0x0103, 0x110D, 0x0103) },
    /* Version 1.0: pass-through only, none of the later metadata commands. */
    { { 0x110C, 0x110E, 0x0017, 0x0100, 0x1002 }, 66,
      RECORD(0x02, 0x110C, PSM_AVCTP, 0x0017, 0x0100, 0x110E, 0x0100) },
    /* Object Push over RFCOMM, any kind of file. */
    { { 0x1105, 0x0003, 0x0008, 0x0100, 0x1002 }, 68,
      { 0x35, 0x42,
        U16(0x0000), 0x0A, 0x00, 0x01, 0x00, 0x03,
        U16(0x0001), 0x35, 0x03, UUID16(UUID_OPP),
        U16(0x0004), 0x35, 0x11, 0x35, 0x03, UUID16(0x0100), 0x35, 0x05, UUID16(UUID_RFCOMM), 0x08, BT_OPP_CHANNEL,
        0x35, 0x03, UUID16(0x0008),
        U16(0x0005), 0x35, 0x03, UUID16(0x1002),
        U16(0x0009), 0x35, 0x08, 0x35, 0x06, UUID16(UUID_OPP), U16(0x0100),
        U16(0x0303), 0x35, 0x02, 0x08, 0xFF } },
    /* Hands-free audio gateway, profile 1.8, with no optional feature. */
    { { UUID_HANDSFREE_AG, UUID_HANDSFREE, UUID_GENERIC_AUDIO, 0x0003, 0x0100, 0x1002 }, 70,
      { 0x35, 0x44,
        U16(0x0000), 0x0A, 0x00, 0x01, 0x00, 0x04,
        U16(0x0001), 0x35, 0x06, UUID16(UUID_HANDSFREE_AG), UUID16(UUID_GENERIC_AUDIO),
        U16(0x0004), 0x35, 0x0C, 0x35, 0x03, UUID16(0x0100), 0x35, 0x05, UUID16(UUID_RFCOMM), 0x08, BT_HFP_CHANNEL,
        U16(0x0005), 0x35, 0x03, UUID16(0x1002),
        U16(0x0009), 0x35, 0x08, 0x35, 0x06, UUID16(UUID_HANDSFREE), U16(0x0108),
        U16(0x0301), 0x08, 0x01,
        U16(0x0311), U16(0x0000) } },
};
#define RECORDS (sizeof records / sizeof records[0])

/* Which records name every UUID of the pattern; a bit per record. */
static uint32_t matching(const uint8_t *p, uint32_t n)
{
    uint32_t found = (1u << RECORDS) - 1u, len, total;
    const uint8_t *d;
    uint8_t type;
    unsigned r, k;
    if (!n) return 0;
    while (n) {
        uint16_t uuid;
        uint32_t with = 0;
        if (!element(p, n, &type, &d, &len, &total) || type != DE_UUID) return 0;
        uuid = short_uuid(d, len);
        for (r = 0; r < RECORDS; ++r)
            for (k = 0; uuid && k < 6; ++k)
                if (records[r].uuid[k] == uuid) with |= 1u << r;
        found &= with;
        p += total;
        n -= total;
    }
    return found;
}

static void sdp_reply(struct bt_stack *s, struct bt_chan *c, uint8_t *r, uint8_t pdu, const uint8_t *request,
                      uint16_t length)
{
    r[0] = pdu;
    r[1] = request[1];
    r[2] = request[2];
    wr16be(r + 3, length);
    (void)bt_l2cap_send(s, c, r, (uint16_t)(5 + length));
}

static void sdp_error(struct bt_stack *s, struct bt_chan *c, const uint8_t *request, uint16_t code)
{
    uint8_t r[7];
    wr16be(r + 5, code);
    sdp_reply(s, c, r, 0x01, request, 2);
}

static void search_attribute(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    uint8_t lists[3 + RECORDS * RECORD_BYTES], r[5 + 2 + sizeof lists + 3], type;
    const uint8_t *q = p + 5, *d;
    uint32_t left = (uint32_t)n - 5u, len, total, found, size = 3, most, offset = 0, chunk, start = 0;
    unsigned i;
    /* pattern, byte limit, attribute list, continuation state */
    if (!element(q, left, &type, &d, &len, &total) || type != DE_SEQ) { sdp_error(s, c, p, 0x0003); return; }
    found = matching(d, len);
    q += total;
    left -= total;
    if (left < 2) { sdp_error(s, c, p, 0x0003); return; }
    most = rd16be(q);
    q += 2;
    left -= 2;
    if (most < 7 || !element(q, left, &type, &d, &len, &total) || type != DE_SEQ) { sdp_error(s, c, p, 0x0003); return; }
    q += total;
    left -= total;
    if (!left || left != 1u + q[0] || (q[0] && q[0] != 2)) { sdp_error(s, c, p, 0x0005); return; }
    if (q[0]) offset = rd16be(q + 1);

    for (i = 0; i < RECORDS; ++i)
        if (found & (1u << i)) {
            memcpy(lists + size, records[i].record, records[i].length);
            size += records[i].length;
        }
    if (size - 3u > 255u) {                          /* the sequence of records needs a two-byte length */
        lists[0] = 0x36;
        wr16be(lists + 1, (uint16_t)(size - 3u));
    } else {
        start = 1;
        lists[1] = 0x35;
        lists[2] = (uint8_t)(size - 3u);
    }
    size -= start;
    if (offset >= size) { sdp_error(s, c, p, 0x0005); return; }
    chunk = size - offset;
    if (chunk > most) chunk = most;
    if (c->remote_mtu < 48) { sdp_error(s, c, p, 0x0004); return; }
    if (chunk > c->remote_mtu - 10u) chunk = c->remote_mtu - 10u;
    wr16be(r + 5, (uint16_t)chunk);
    memcpy(r + 7, lists + start + offset, chunk);
    len = 2 + chunk;
    offset += chunk;
    if (offset < size) {
        r[5 + len] = 2;
        wr16be(r + 6 + len, (uint16_t)offset);
        len += 3;
    } else {
        r[5 + len] = 0;
        len += 1;
    }
    sdp_reply(s, c, r, 0x07, p, (uint16_t)len);
}

void bt_sdp_server_data(struct bt_stack *s, struct bt_chan *c, const uint8_t *p, uint16_t n)
{
    uint8_t r[16];
    if (n < 5 || rd16be(p + 3) != n - 5) return;
    switch (p[0]) {
    case 0x02: memset(r + 5, 0, 5); sdp_reply(s, c, r, 0x03, p, 5); break;     /* no record handles */
    case 0x06: search_attribute(s, c, p, n); break;
    default: sdp_error(s, c, p, 0x0002); break;                                 /* invalid record handle */
    }
}
