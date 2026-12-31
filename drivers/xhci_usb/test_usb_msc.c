/* SPDX-License-Identifier: GPL-2.0-only -- host model of a Bulk-Only disk for usb_msc.c. No USB device is touched. */
#include "usb_msc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, failed;
#define CHECK(c) do { ++checks; if (!(c)) { ++failed; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

enum fault { NONE, BAD_SIGNATURE, BAD_TAG, PHASE_ERROR, SHORT_DATA, STALL_DATA, STALL_STATUS_ONCE, DEAD, LYING_RESIDUE };

struct model {
    uint8_t *disk;                  /* 64 blocks of 512 bytes */
    uint64_t blocks;                /* reported capacity */
    enum fault fault;
    int stage;                      /* 0 = CBW, 1 = data, 2 = status */
    uint32_t tag, length;
    uint8_t cdb[16], in, status, key, asc, protect, no_medium, attention, fuzz;
    unsigned resets, commands, writes;
    uint32_t rng;
};

static uint32_t rnd(struct model *m) { m->rng = m->rng * 1103515245u + 12345u; return m->rng >> 8; }
static void be32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static void refuse(struct model *m, uint8_t key, uint8_t asc) { m->status = 1; m->key = key; m->asc = asc; }

static uint32_t answer(struct model *m, uint8_t *data, uint32_t length)
{
    const uint8_t op = m->cdb[0];
    uint8_t reply[192];
    uint32_t n = 0, lba, count;
    memset(reply, 0, sizeof reply);
    if (op != 0x03 && op != 0x12) {
        if (m->attention) { refuse(m, 6, m->attention); m->attention = 0; return 0; }
        if (m->no_medium) { refuse(m, 2, 0x3a); return 0; }
    }
    switch (op) {
    case 0x00: break;
    case 0x03: reply[0] = 0x70; reply[2] = m->key; reply[12] = m->asc; n = 18; m->key = m->asc = 0; break;
    case 0x12: reply[1] = 0x80; memcpy(reply + 8, "Test    Flash   Disk    1.00", 28); n = 36; break;
    case 0x25: be32(reply, m->blocks > 0xffffffffu ? 0xffffffffu : (uint32_t)(m->blocks - 1)); be32(reply + 4, 512); n = 8; break;
    case 0x9e: be32(reply, (uint32_t)((m->blocks - 1) >> 32)); be32(reply + 4, (uint32_t)(m->blocks - 1)); be32(reply + 8, 512); n = 32; break;
    case 0x1a: reply[0] = 3; reply[2] = m->protect ? 0x80 : 0; n = 4; break;
    case 0x35: break;
    case 0x28: case 0x2a:
        lba = get32(m->cdb + 2); count = (uint32_t)m->cdb[7] << 8 | m->cdb[8];
        if (lba >= 64 || count > 64 - lba || length < count * 512u) { refuse(m, 5, 0x21); return 0; }
        if (op == 0x28) memcpy(data, m->disk + lba * 512u, count * 512u);
        else { memcpy(m->disk + lba * 512u, data, count * 512u); ++m->writes; }
        return count * 512u;
    default: refuse(m, 5, 0x20); return 0;
    }
    if (n > length) n = length;
    if (n) memcpy(data, reply, n);
    return n;
}

static uint32_t done_bytes;
static int bulk(void *context, int in, void *data, uint32_t length, uint32_t *actual)
{
    struct model *m = context;
    uint8_t *b = data;
    uint32_t i;
    if (m->fault == DEAD) return -1;
    if (m->fuzz) {                              /* anything at all */
        if (rnd(m) % 7 == 0) return -1;
        *actual = length ? rnd(m) % (length + 1u) : 0;
        if (in) {
            for (i = 0; i < *actual; ++i) b[i] = (uint8_t)rnd(m);
            if (length == 13 && rnd(m) % 2) {       /* a status that looks right */
                memcpy(b, "USBS", 4); memcpy(b + 4, &m->tag, 4); memset(b + 8, 0, 5);
                b[8] = (uint8_t)(rnd(m) % 3 ? 0 : rnd(m)); b[12] = (uint8_t)(rnd(m) % 3); *actual = 13;
            }
        } else if (length == 31) memcpy(&m->tag, b + 4, 4);
        return 0;
    }
    if (m->stage == 0) {
        if (in || length != 31 || memcmp(b, "USBC", 4)) return -1;
        memcpy(&m->tag, b + 4, 4);
        memcpy(&m->length, b + 8, 4);
        m->in = b[12] >> 7;
        memcpy(m->cdb, b + 15, 16);
        ++m->commands;
        m->status = 0; done_bytes = 0;
        m->stage = m->length ? 1 : 2;
        if (!m->length) (void)answer(m, 0, 0);
        *actual = 31;
        return 0;
    }
    if (m->stage == 1) {
        m->stage = 2;
        if (m->fault == STALL_DATA) { refuse(m, 3, 0x11); return -1; }
        done_bytes = answer(m, b, length);
        if (m->fault == SHORT_DATA && done_bytes > 512) done_bytes -= 512;
        *actual = in ? done_bytes : length;
        if (!in) done_bytes = m->status ? 0 : length;
        return 0;
    }
    if (m->fault == STALL_STATUS_ONCE) { m->fault = NONE; return -1; }
    m->stage = 0;
    if (!in || length != 13) return -1;
    memcpy(b, "USBS", 4);
    memcpy(b + 4, &m->tag, 4);
    i = m->length - done_bytes;
    if (m->fault == SHORT_DATA || m->fault == LYING_RESIDUE) i = 0;      /* claims everything was moved */
    b[8] = (uint8_t)i; b[9] = (uint8_t)(i >> 8); b[10] = (uint8_t)(i >> 16); b[11] = (uint8_t)(i >> 24);
    b[12] = m->status;
    if (m->fault == BAD_SIGNATURE) b[0] = 'X';
    if (m->fault == BAD_TAG) b[4] ^= 1;
    if (m->fault == PHASE_ERROR) b[12] = 2;
    *actual = 13;
    return 0;
}
static void reset(void *context) { struct model *m = context; ++m->resets; m->stage = 0; }

int main(void)
{
    static uint8_t disk[64 * 512], out[8 * 512], in[8 * 512];
    struct model m;
    struct shzmsc s;
    const struct shzmsc_io io = { &m, bulk, reset };
    unsigned i, f;
    memset(&m, 0, sizeof m);
    m.disk = disk; m.blocks = 64;
    for (i = 0; i < sizeof disk; ++i) disk[i] = (uint8_t)(i * 7u + i / 512u);
    shzmsc_init(&s, &io, 0);

    CHECK(shzmsc_inquiry(&s) == SHZMSC_OK);
    CHECK(s.type == 0 && s.removable == 1 && !strcmp(s.model, "Test Flash Disk"));
    m.attention = 0x29;                                     /* power on: refused once, then fine */
    CHECK(shzmsc_ready(&s) == SHZMSC_CHECK && s.sense_key == 6 && s.asc == 0x29);
    CHECK(shzmsc_ready(&s) == SHZMSC_OK);
    CHECK(shzmsc_capacity(&s) == SHZMSC_OK && s.blocks == 64 && s.block_size == 512);
    shzmsc_write_protect(&s);
    CHECK(!s.write_protected);

    CHECK(shzmsc_read(&s, 3, 8, in) == SHZMSC_OK && !memcmp(in, disk + 3 * 512, sizeof in));
    for (i = 0; i < sizeof out; ++i) out[i] = (uint8_t)(255u - i);
    CHECK(shzmsc_write(&s, 10, 8, out) == SHZMSC_OK && !memcmp(disk + 10 * 512, out, sizeof out));
    CHECK(shzmsc_flush(&s) == SHZMSC_OK);
    CHECK(shzmsc_read(&s, 60, 8, in) == SHZMSC_INVALID);    /* past the end: never sent */
    CHECK(shzmsc_read(&s, 0, 0, in) == SHZMSC_INVALID);
    CHECK(shzmsc_read(&s, 0, 129, in) == SHZMSC_INVALID);

    /* a passing unit attention is retried; an exchanged medium is never written to */
    m.attention = 0x29;
    CHECK(shzmsc_write(&s, 20, 1, out) == SHZMSC_OK);
    m.attention = 0x28; m.writes = 0;
    CHECK(shzmsc_write(&s, 21, 1, out) == SHZMSC_CHANGED && m.writes == 0);
    m.no_medium = 1;
    CHECK(shzmsc_read(&s, 0, 1, in) == SHZMSC_CHECK && shzmsc_no_medium(&s));
    CHECK(shzmsc_ready(&s) == SHZMSC_CHECK && shzmsc_no_medium(&s));
    m.no_medium = 0;

    /* every broken answer is an error, never a success */
    for (f = BAD_SIGNATURE; f <= DEAD; ++f) {
        if (f == STALL_STATUS_ONCE) continue;
        m.fault = (enum fault)f; m.stage = 0; m.resets = 0;
        CHECK(shzmsc_read(&s, 0, 4, in) != SHZMSC_OK);
        if (f != SHORT_DATA) CHECK(shzmsc_write(&s, 30, 4, out) != SHZMSC_OK);    /* short is a read fault */
        if (f == BAD_SIGNATURE || f == BAD_TAG || f == PHASE_ERROR || f == DEAD) CHECK(m.resets > 0);
    }
    m.fault = STALL_STATUS_ONCE; m.stage = 0;
    CHECK(shzmsc_read(&s, 0, 4, in) == SHZMSC_OK);
    m.fault = LYING_RESIDUE; m.stage = 0;                   /* residue 0 with all data moved is simply right */
    CHECK(shzmsc_read(&s, 0, 4, in) == SHZMSC_OK);
    m.fault = NONE; m.stage = 0;

    m.protect = 1;
    shzmsc_write_protect(&s);
    m.writes = 0;
    CHECK(s.write_protected && shzmsc_write(&s, 0, 1, out) == SHZMSC_INVALID && m.writes == 0);
    m.protect = 0;
    shzmsc_write_protect(&s);

    m.blocks = 0x123456789ull;                              /* READ CAPACITY(16) */
    CHECK(shzmsc_capacity(&s) == SHZMSC_OK && s.blocks == 0x123456789ull);
    CHECK(shzmsc_read(&s, 0x100000000ull, 1, in) == SHZMSC_CHECK);      /* 16-byte command, unknown to the model */
    CHECK(m.cdb[0] == 0x03 || m.cdb[0] == 0x88);
    m.blocks = 1;
    CHECK(shzmsc_capacity(&s) == SHZMSC_INVALID && s.blocks == 0);
    CHECK(shzmsc_read(&s, 0, 1, in) == SHZMSC_INVALID);

    /* a hostile device: random bytes, lengths and failures */
    m.fuzz = 1;
    for (i = 0; i < 200000; ++i) {
        m.rng = i;
        s.block_size = 512; s.blocks = 64;
        switch (i % 7u) {
        case 0: (void)shzmsc_inquiry(&s); break;
        case 1: (void)shzmsc_ready(&s); break;
        case 2: if (shzmsc_capacity(&s) == SHZMSC_OK) CHECK(s.blocks > 1 && s.block_size >= 512 && s.block_size <= 4096); break;
        case 3: shzmsc_write_protect(&s); s.write_protected = 0; break;
        case 4: (void)shzmsc_read(&s, rnd(&m) % 56u, 1u + rnd(&m) % 8u, in); break;
        case 5: (void)shzmsc_write(&s, rnd(&m) % 56u, 1u + rnd(&m) % 8u, out); break;
        default: (void)shzmsc_flush(&s); break;
        }
    }
    printf("usb_msc: %u checks, %u failed\n", checks, failed);
    return failed ? 1 : 0;
}
