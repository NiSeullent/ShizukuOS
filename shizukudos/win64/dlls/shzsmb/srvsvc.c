/* SPDX-License-Identifier: GPL-2.0-only
 * See srvsvc.h.
 */
#include "srvsvc.h"

#define MAX_SHARES 4096u
#define MAX_REPLY (512u * 1024u)
#define FSCTL_PIPE_TRANSCEIVE 0x0011C017u

/* NDR cursor over the response stub; every read is checked, `bad` sticks. */
typedef struct { const uint8_t *p; size_t n, at; int bad; } ndr;

static uint32_t u32(ndr *d)
{
    d->at = (d->at + 3) & ~(size_t)3;
    if (d->bad || !smb_in(d->n, d->at, 4)) { d->bad = 1; return 0; }
    d->at += 4;
    return smb_le32(d->p + d->at - 4);
}

/* conformant varying string; returns a terminated copy */
static uint16_t *str(ndr *d)
{
    const uint32_t max = u32(d), offset = u32(d), actual = u32(d);
    uint16_t *s;
    uint32_t i;
    if (d->bad || offset || actual > max || actual > 4096 || !smb_in(d->n, d->at, (size_t)actual * 2)) { d->bad = 1; return 0; }
    s = (uint16_t *)smb_alloc(((size_t)actual + 1) * 2);
    if (!s) { d->bad = 1; return 0; }
    for (i = 0; i < actual; ++i) s[i] = smb_le16(d->p + d->at + 2 * i);
    s[actual] = 0;
    d->at += (size_t)actual * 2;
    return s;
}

uint32_t srvsvc_parse(const uint8_t *stub, size_t n, void (*share)(void *ctx, const smb_share_info *s), void *ctx)
{
    ndr d = { stub, n, 0, 0 };
    uint32_t level, count = 0, i;
    struct ref { uint32_t name, type, remark; } *refs = 0;
    static const uint16_t empty[1] = { 0 };
    uint32_t rc = SMB_E_RPC;

    level = u32(&d);
    if (u32(&d) != 1 || level != 1) return SMB_E_RPC;
    if (u32(&d)) {                                                /* the container */
        count = u32(&d);
        if (u32(&d)) {                                            /* the array */
            const uint32_t max = u32(&d);
            if (d.bad || max != count || count > MAX_SHARES || !smb_in(n, d.at, (size_t)count * 12)) return SMB_E_RPC;
            refs = (struct ref *)smb_alloc(((size_t)count + 1) * sizeof *refs);
            if (!refs) return SMB_E_NOMEM;
            for (i = 0; i < count; ++i) { refs[i].name = u32(&d); refs[i].type = u32(&d); refs[i].remark = u32(&d); }
            for (i = 0; i < count && !d.bad; ++i) {
                uint16_t *name = refs[i].name ? str(&d) : 0, *remark = refs[i].remark ? str(&d) : 0;
                if (!d.bad && name) {
                    smb_share_info s;
                    s.name = name;
                    s.remark = remark ? remark : empty;
                    s.type = refs[i].type;
                    share(ctx, &s);
                }
                smb_free(name);
                smb_free(remark);
            }
        } else if (count) return SMB_E_RPC;
    }
    u32(&d);                                                      /* TotalEntries */
    if (u32(&d)) u32(&d);                                         /* ResumeHandle */
    {
        const uint32_t status = u32(&d);                          /* NET_API_STATUS */
        if (!d.bad && status == 0) rc = SMB_OK;
        else if (!d.bad && status == 5) rc = SMB_STATUS_ACCESS_DENIED;
    }
    smb_free(refs);
    return rc;
}

/* Reads until one whole PDU is in buf (the first piece came from the transceive). */
static uint32_t whole_pdu(smb_conn *c, const smb_tree *t, const smb_file *f, uint8_t *buf, size_t cap, size_t *have, size_t *len)
{
    unsigned rounds = 0;
    for (;;) {
        uint32_t got = 0, st;
        size_t want;
        if (*have >= 16) {
            *len = smb_le16(buf + 8);
            if (*len < 16 || *len > cap) return SMB_E_RPC;
            if (*have >= *len) return SMB_OK;
            want = *len - *have;
        } else want = 16 - *have;
        if (++rounds > 256) return SMB_E_RPC;
        st = smb2_read(c, t, f, 0, buf + *have, (uint32_t)want, &got);
        if (st && st != SMB_STATUS_BUFFER_OVERFLOW) return st;
        if (!got) return SMB_E_RPC;
        *have += got;
    }
}

uint32_t srvsvc_enum(smb_conn *c, const smb_tree *ipc, const uint16_t *server,
                     void (*share)(void *ctx, const smb_share_info *s), void *ctx)
{
    static const uint16_t pipe[] = { 's', 'r', 'v', 's', 'v', 'c', 0 };
    static const uint8_t bind[72] = {
        5, 0, 11, 3, 0x10, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0,
        0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0,
        0, 0, 1, 0,                                              /* context 0, one transfer syntax */
        0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0,
        0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0
    };
    uint8_t *q = 0, *pdu = 0, *stub = 0;
    size_t name_len = smb_wlen(server), q_len, at, have, len, stub_len = 0;
    smb_file f;
    uint32_t st, got = 0;
    unsigned frags;

    if (!name_len || name_len > 255) return SMB_E_ARGUMENT;
    st = smb2_create(c, ipc, pipe, 0x0012019Fu, 0, 3, 1, 0, &f);
    if (st) return st;
    q = (uint8_t *)smb_alloc(1024);
    pdu = (uint8_t *)smb_alloc(65536);
    stub = (uint8_t *)smb_alloc(MAX_REPLY);
    if (!q || !pdu || !stub) { st = SMB_E_NOMEM; goto out; }

    st = smb2_ioctl(c, ipc, f.id, FSCTL_PIPE_TRANSCEIVE, bind, sizeof bind, pdu, 4280, &got);
    if (st && st != SMB_STATUS_BUFFER_OVERFLOW) goto out;
    have = got;
    st = whole_pdu(c, ipc, &f, pdu, 65536, &have, &len);
    if (st) goto out;
    if (pdu[0] != 5 || pdu[2] != 12) { st = SMB_E_RPC; goto out; }           /* bind_ack */

    /* request header + ServerName [unique] + InfoStruct + PreferedMaximumLength + ResumeHandle */
    at = 24;
    smb_p32(q + at, 0x00020000u); at += 4;
    smb_p32(q + at, (uint32_t)name_len + 3); smb_p32(q + at + 4, 0); smb_p32(q + at + 8, (uint32_t)name_len + 3); at += 12;
    smb_p16(q + at, '\\'); smb_p16(q + at + 2, '\\'); at += 4;
    memcpy(q + at, server, name_len * 2); at += name_len * 2;
    smb_p16(q + at, 0); at += 2;
    at = (at + 3) & ~(size_t)3;
    smb_p32(q + at, 1); smb_p32(q + at + 4, 1); smb_p32(q + at + 8, 0x00020004u); at += 12;
    smb_p32(q + at, 0); smb_p32(q + at + 4, 0); at += 8;
    smb_p32(q + at, 0xffffffffu); at += 4;
    smb_p32(q + at, 0x00020008u); smb_p32(q + at + 4, 0); at += 8;
    q_len = at;
    q[0] = 5; q[2] = 0; q[3] = 3; q[4] = 0x10;
    smb_p16(q + 8, (uint16_t)q_len);
    smb_p32(q + 12, 2);
    smb_p32(q + 16, (uint32_t)(q_len - 24));
    smb_p16(q + 22, 15);                                                      /* NetrShareEnum */

    st = smb2_ioctl(c, ipc, f.id, FSCTL_PIPE_TRANSCEIVE, q, (uint32_t)q_len, pdu, 4280, &got);
    if (st && st != SMB_STATUS_BUFFER_OVERFLOW) goto out;
    have = got;
    for (frags = 0;; ++frags) {
        uint16_t auth;
        if (frags > 1024) { st = SMB_E_RPC; goto out; }
        st = whole_pdu(c, ipc, &f, pdu, 65536, &have, &len);
        if (st) goto out;
        auth = smb_le16(pdu + 10);
        if (pdu[0] != 5 || pdu[2] != 2 || pdu[4] != 0x10 || auth || len < 24 || len - 24 > MAX_REPLY - stub_len) {
            st = SMB_E_RPC;
            goto out;
        }
        memcpy(stub + stub_len, pdu + 24, len - 24);
        stub_len += len - 24;
        if (pdu[3] & 2) break;                                                /* PFC_LAST_FRAG */
        memmove(pdu, pdu + len, have - len);
        have -= len;
    }
    st = srvsvc_parse(stub, stub_len, share, ctx);
out:
    smb_free(q);
    smb_free(pdu);
    smb_free(stub);
    if (!c->dead) smb2_close(c, ipc, &f);
    return st;
}
