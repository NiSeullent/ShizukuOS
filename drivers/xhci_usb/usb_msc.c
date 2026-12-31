/* SPDX-License-Identifier: GPL-2.0-only -- see usb_msc.h. */
#include "usb_msc.h"

#define CBW_SIGNATURE 0x43425355u
#define CSW_SIGNATURE 0x53425355u
#define TRANSFER_LIMIT 65536u

static void zero(void *p, uint32_t n) { uint8_t *b = p; while (n--) *b++ = 0; }
static void le32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get_le32(const uint8_t *p)
{ return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void be32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t get_be32(const uint8_t *p)
{ return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3]; }

void shzmsc_init(struct shzmsc *m, const struct shzmsc_io *io, uint8_t lun)
{
    zero(m, sizeof *m);
    m->io = *io;
    m->lun = lun;
}

/* CBW, data, CSW. No sense handling: shzmsc_command adds it. */
static int transport(struct shzmsc *m, const uint8_t *cdb, uint32_t cdb_length, void *data, uint32_t length, int in,
                     uint32_t *residue)
{
    uint8_t cbw[31], csw[13];
    uint32_t i, actual = 0, moved = 0, left;
    if (!cdb || !cdb_length || cdb_length > 16u || length > TRANSFER_LIMIT || (length && !data)) return SHZMSC_INVALID;
    zero(cbw, sizeof cbw);
    le32(cbw, CBW_SIGNATURE);
    le32(cbw + 4, ++m->tag);
    le32(cbw + 8, length);
    cbw[12] = in ? 0x80u : 0u;
    cbw[13] = m->lun;
    cbw[14] = (uint8_t)cdb_length;
    for (i = 0; i < cdb_length; ++i) cbw[15 + i] = cdb[i];
    if (m->io.bulk(m->io.context, 0, cbw, sizeof cbw, &actual) || actual != sizeof cbw) goto broken;
    if (length) {
        /* A failed data stage (the pipe stalled) is still followed by the status. */
        if (!m->io.bulk(m->io.context, in, data, length, &moved) && moved > length) goto broken;
    }
    zero(csw, sizeof csw);
    actual = 0;
    if (m->io.bulk(m->io.context, 1, csw, sizeof csw, &actual) || actual != sizeof csw) {
        actual = 0;                                             /* one more try after a stalled status */
        if (m->io.bulk(m->io.context, 1, csw, sizeof csw, &actual) || actual != sizeof csw) goto broken;
    }
    left = get_le32(csw + 8);
    if (get_le32(csw) != CSW_SIGNATURE || get_le32(csw + 4) != m->tag || csw[12] > 1u || left > length) goto broken;
    /* What the device says it left out and what actually arrived must both be believed: take the worse. */
    if (length - moved > left) left = length - moved;
    if (residue) *residue = left;
    return csw[12] ? SHZMSC_CHECK : SHZMSC_OK;
broken:
    if (m->io.reset) m->io.reset(m->io.context);
    return SHZMSC_TRANSPORT;
}

static int request_sense(struct shzmsc *m)
{
    uint8_t cdb[6] = { 0x03, 0, 0, 0, 18, 0 }, data[18];
    uint32_t left = 0;
    int r;
    zero(data, sizeof data);
    r = transport(m, cdb, sizeof cdb, data, sizeof data, 1, &left);
    if (r != SHZMSC_OK) return r == SHZMSC_TRANSPORT ? r : SHZMSC_TRANSPORT;
    m->sense_key = left <= 15u ? data[2] & 0x0fu : 0u;
    m->asc = left <= 5u ? data[12] : 0u;
    m->ascq = left <= 4u ? data[13] : 0u;
    return SHZMSC_OK;
}

int shzmsc_command(struct shzmsc *m, const uint8_t *cdb, uint32_t cdb_length, void *data, uint32_t length, int in,
                   uint32_t *residue)
{
    int r = transport(m, cdb, cdb_length, data, length, in, residue), s;
    if (r != SHZMSC_CHECK) return r;
    if ((s = request_sense(m)) != SHZMSC_OK) return s;
    if (m->sense_key == 0x06u && m->asc == 0x28u) return SHZMSC_CHANGED;      /* not ready to ready change */
    return SHZMSC_CHECK;
}

int shzmsc_no_medium(const struct shzmsc *m) { return m->sense_key == 0x02u && m->asc == 0x3au; }

int shzmsc_inquiry(struct shzmsc *m)
{
    uint8_t cdb[6] = { 0x12, 0, 0, 0, 36, 0 }, data[36];
    uint32_t left = 0, i, n = 0;
    int r;
    zero(data, sizeof data);
    r = shzmsc_command(m, cdb, sizeof cdb, data, sizeof data, 1, &left);
    if (r != SHZMSC_OK) return r;
    if (left > 31u) return SHZMSC_INVALID;                      /* type and removable bit must be there */
    m->type = data[0] & 0x1fu;
    m->removable = (data[1] & 0x80u) != 0u;
    for (i = 8; i < 32u && i < 36u - left; ++i) {
        const uint8_t c = data[i] >= 0x20u && data[i] < 0x7fu ? data[i] : (uint8_t)' ';
        if (c == ' ' && (!n || m->model[n - 1] == ' ')) continue;            /* one space between words */
        m->model[n++] = (char)c;
    }
    while (n && m->model[n - 1] == ' ') --n;
    m->model[n] = 0;
    return SHZMSC_OK;
}

int shzmsc_ready(struct shzmsc *m)
{
    const uint8_t cdb[6] = { 0 };
    return shzmsc_command(m, cdb, sizeof cdb, 0, 0, 0, 0);
}

int shzmsc_capacity(struct shzmsc *m)
{
    uint8_t cdb10[10] = { 0x25 }, cdb16[16] = { 0x9e, 0x10 }, data[32];
    uint32_t left = 0, size;
    uint64_t last;
    int r;
    m->blocks = 0;
    zero(data, sizeof data);
    r = shzmsc_command(m, cdb10, sizeof cdb10, data, 8, 1, &left);
    if (r != SHZMSC_OK) return r;
    if (left) return SHZMSC_INVALID;
    last = get_be32(data);
    size = get_be32(data + 4);
    if (last == 0xffffffffu) {                                  /* more than 2^32 blocks */
        cdb16[13] = 32;
        zero(data, sizeof data);
        r = shzmsc_command(m, cdb16, sizeof cdb16, data, 32, 1, &left);
        if (r != SHZMSC_OK) return r;
        if (left > 20u) return SHZMSC_INVALID;
        last = (uint64_t)get_be32(data) << 32 | get_be32(data + 4);
        size = get_be32(data + 8);
    }
    if ((size != 512u && size != 1024u && size != 2048u && size != 4096u) || last >= ((uint64_t)1 << 48) || !last)
        return SHZMSC_INVALID;
    m->block_size = size;
    m->blocks = last + 1u;
    return SHZMSC_OK;
}

void shzmsc_write_protect(struct shzmsc *m)
{
    uint8_t cdb[6] = { 0x1a, 0, 0x3f, 0, 192, 0 }, data[192];
    uint32_t left = 0;
    m->write_protected = 0;
    zero(data, sizeof data);
    if (shzmsc_command(m, cdb, sizeof cdb, data, sizeof data, 1, &left) == SHZMSC_OK && left <= sizeof data - 4u)
        m->write_protected = (data[2] & 0x80u) != 0u;
}

static int blocks(struct shzmsc *m, int write, uint64_t lba, uint32_t count, void *data)
{
    uint8_t cdb[16];
    uint32_t left = 0, n, attempt, length;
    int r = SHZMSC_TRANSPORT;
    if (!data || !count || !m->block_size || count > TRANSFER_LIMIT / m->block_size || lba >= m->blocks ||
        count > m->blocks - lba) return SHZMSC_INVALID;
    length = count * m->block_size;
    zero(cdb, sizeof cdb);
    if (lba + count - 1u <= 0xffffffffu) {
        cdb[0] = write ? 0x2au : 0x28u;
        be32(cdb + 2, (uint32_t)lba);
        cdb[7] = (uint8_t)(count >> 8);
        cdb[8] = (uint8_t)count;
        n = 10;
    } else {
        cdb[0] = write ? 0x8au : 0x88u;
        be32(cdb + 2, (uint32_t)(lba >> 32));
        be32(cdb + 6, (uint32_t)lba);
        be32(cdb + 10, count);
        n = 16;
    }
    /* Reading and writing the same blocks again is harmless, so a passing condition gets another try. */
    for (attempt = 0; attempt < 3u; ++attempt) {
        r = shzmsc_command(m, cdb, n, data, length, !write, &left);
        if (r == SHZMSC_OK) return left ? SHZMSC_TRANSPORT : SHZMSC_OK;
        if (r == SHZMSC_CHANGED || r == SHZMSC_INVALID) break;
        if (r == SHZMSC_CHECK && m->sense_key != 0x06u && m->sense_key != 0x0bu &&
            !(m->sense_key == 0x02u && m->asc == 0x04u)) break;              /* UNIT ATTENTION, ABORTED, BECOMING READY */
    }
    return r;
}

int shzmsc_read(struct shzmsc *m, uint64_t lba, uint32_t count, void *data) { return blocks(m, 0, lba, count, data); }
int shzmsc_write(struct shzmsc *m, uint64_t lba, uint32_t count, const void *data)
{
    if (m->write_protected) return SHZMSC_INVALID;
    return blocks(m, 1, lba, count, (void *)(uintptr_t)data);
}

int shzmsc_flush(struct shzmsc *m)
{
    const uint8_t cdb[10] = { 0x35 };
    const int r = shzmsc_command(m, cdb, sizeof cdb, 0, 0, 0, 0);
    if (r == SHZMSC_CHECK && m->sense_key == 0x05u) return SHZMSC_OK;         /* ILLEGAL REQUEST: no write cache */
    return r;
}
