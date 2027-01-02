/* SPDX-License-Identifier: GPL-2.0-only
 * The simulated phone, part of sim.c: it takes files (SDP record, RFCOMM and OBEX server) and sends them (client). It
 * shares the headphones' link (address, pairing); sim.phone turns it on. Unless fuzzing, it asserts that the host's
 * frames are well formed, keep to the credits and frame size, and carry the right check sequence. */

#define PH_SDP_CID 0x74
#define PH_IN_CID 0x75                          /* the RFCOMM channel the host opens */
#define PH_OUT_CID 0x76                         /* the one the phone opens */
#define PH_CHANNEL 12u
#define PH_FRAME 127u                           /* small, so that packets need many frames */
#define PH_PEER_FRAME 500u

uint8_t sim_pattern(uint32_t i) { return (uint8_t)(i * 7u + (i >> 8)); }

static uint8_t ph_crc(const uint8_t *p, unsigned n, uint8_t crc)
{
    unsigned i;
    while (n--) {
        crc ^= *p++;
        for (i = 0; i < 8; ++i) crc = (uint8_t)((crc & 1) ? (crc >> 1) ^ 0xE0 : crc >> 1);
    }
    return crc;
}

static void ph_frame(struct sim *m, uint8_t dlci, uint8_t control, int command, const uint8_t *data, uint16_t n,
                     int credits)
{
    uint8_t f[600];
    unsigned at = 2, header;
    const unsigned cr = command ? m->ph_initiator : !m->ph_initiator;
    f[0] = (uint8_t)(1 | (cr << 1) | (dlci << 2));
    f[1] = control;
    if (n < 128) f[at++] = (uint8_t)((n << 1) | 1);
    else { f[at++] = (uint8_t)(n << 1); f[at++] = (uint8_t)(n >> 7); }
    header = at;
    if (credits >= 0) f[at++] = (uint8_t)credits;
    if (n) memcpy(f + at, data, n);
    at += n;
    f[at] = (uint8_t)(0xFF - ph_crc(f, (control & ~0x10) == 0xEF ? 2 : header, 0xFF));
    l2cap(m, HS_HANDLE, m->ph_rf_peer, f, (uint16_t)(at + 1));
}

static void ph_message(struct sim *m, uint8_t type, const uint8_t *v, uint8_t n)
{
    uint8_t b[20];
    b[0] = type; b[1] = (uint8_t)((n << 1) | 1);
    memcpy(b + 2, v, n);
    ph_frame(m, 0, 0xEF, 1, b, (uint16_t)(2 + n), -1);
}

static void ph_pump(struct sim *m)
{
    while (m->ph_open && m->ph_out_off < m->ph_out_len && (m->ph_credits || !m->ph_cfc)) {
        uint32_t n = m->ph_out_len - m->ph_out_off;
        const uint32_t most = (m->ph_host_frame < PH_PEER_FRAME ? m->ph_host_frame : PH_PEER_FRAME) - 1u;
        if (n > most) n = most;
        ph_frame(m, m->ph_dlci, 0xEF, 1, m->ph_out + m->ph_out_off, (uint16_t)n, -1);
        m->ph_out_off += n;
        if (m->ph_cfc) --m->ph_credits;
    }
}

static void ph_obex(struct sim *m, uint8_t code, uint32_t n)
{
    m->ph_out[0] = code;
    wr16be(m->ph_out + 1, (uint16_t)n);
    m->ph_out_len = n;
    m->ph_out_off = 0;
    ph_pump(m);
}

static void ph_obex_connect(struct sim *m, uint8_t code, uint16_t most)
{
    m->ph_out[3] = 0x10; m->ph_out[4] = 0;
    wr16be(m->ph_out + 5, most);
    ph_obex(m, code, 7);
}

/* The next packet of the file the phone sends. */
static void ph_put(struct sim *m)
{
    uint8_t *o = m->ph_out;
    uint32_t at = 3, n, i, room;
    if (!m->ph_sent) {
        o[at] = 0x01;
        wr16be(o + at + 1, (uint16_t)(3 + m->ph_name_length));
        memcpy(o + at + 3, m->ph_name_utf16, m->ph_name_length);
        at += 3 + m->ph_name_length;
        o[at] = 0xC3;
        wr16be(o + at + 1, (uint16_t)(m->ph_size >> 16));
        wr16be(o + at + 3, (uint16_t)m->ph_size);
        at += 5;
    }
    room = m->ph_host_max - at - 3u;
    n = m->ph_size - m->ph_sent < room ? m->ph_size - m->ph_sent : room;
    m->ph_client = m->ph_sent + n == m->ph_size ? 3 : 2;
    o[at] = m->ph_client == 3 ? 0x49 : 0x48;
    wr16be(o + at + 1, (uint16_t)(n + 3));
    for (i = 0; i < n; ++i) o[at + 3 + i] = sim_pattern(m->ph_sent + i);
    m->ph_sent += n;
    ph_obex(m, m->ph_client == 3 ? 0x82 : 0x02, at + 3 + n);
}

static void ph_packet(struct sim *m, const uint8_t *p, uint32_t n)
{
    uint32_t at = 3;
    ++m->ph_packets;
    if (m->ph_silent) return;
    if (m->ph_client) {                                   /* answers to what the phone sends */
        m->ph_result = p[0];
        if (m->ph_client == 1 && p[0] == 0xA0 && n >= 7) {
            m->ph_host_max = rd16be(p + 5);
            if (m->ph_host_max > sizeof m->ph_out - 1) m->ph_host_max = sizeof m->ph_out - 1;
            ph_put(m);
        } else if (m->ph_client == 2 && p[0] == 0x90) {
            ph_put(m);
        } else if (m->ph_client == 3 && p[0] == 0xA0) {
            m->ph_client = 4;
            ph_obex(m, 0x81, 3);
        } else if (m->ph_client == 4) {
            m->ph_result = 0xA0;
            m->ph_client = 0;
            ph_frame(m, m->ph_dlci, 0x53, 1, 0, 0, -1);   /* DISC */
            ph_frame(m, 0, 0x53, 1, 0, 0, -1);
            m->ph_mux = m->ph_open = 0;
        }
        return;
    }
    if (p[0] == 0x80) { ph_obex_connect(m, 0xA0, 512); return; }
    if (p[0] == 0x81) { ph_obex(m, 0xA0, 3); return; }
    if (p[0] != 0x02 && p[0] != 0x82) { ph_obex(m, 0xD1, 3); return; }
    if (m->ph_reject) { ph_obex(m, 0xC3, 3); return; }
    while (at + 3 <= n) {
        const uint8_t id = p[at];
        const uint32_t size = (id & 0xC0) == 0xC0 ? 5 : rd16be(p + at + 1);
        uint32_t i;
        assert(m->fuzzing || (size >= 3 && size <= n - at));
        if (size < 3 || size > n - at) return;
        if (id == 0x01)
            for (i = 0; i + 1 < size - 3 && i / 2 < sizeof m->ph_name - 1; i += 2) m->ph_name[i / 2] = (char)p[at + 4 + i];
        else if (id == 0xC3) m->ph_length = ((uint32_t)rd16be(p + at + 1) << 16) | rd16be(p + at + 3);
        else if (id == 0x48 || id == 0x49) {
            assert(m->fuzzing || m->ph_file_length + size - 3 <= sizeof m->ph_file);
            if (m->ph_file_length + size - 3 > sizeof m->ph_file) return;
            memcpy(m->ph_file + m->ph_file_length, p + at + 3, size - 3);
            m->ph_file_length += size - 3;
            if (id == 0x49) m->ph_file_done = 1;
        }
        at += size;
    }
    ph_obex(m, p[0] == 0x82 ? 0xA0 : 0x90, 3);
}

static void ph_bytes(struct sim *m, const uint8_t *p, uint32_t n)
{
    while (n--) {
        if (m->ph_in_len < sizeof m->ph_in) m->ph_in[m->ph_in_len++] = *p;
        ++p;
        if (m->ph_in_len >= 3 && m->ph_in_len >= rd16be(m->ph_in + 1)) {
            const uint32_t length = m->ph_in_len;
            assert(m->fuzzing || rd16be(m->ph_in + 1) == length);
            m->ph_in_len = 0;
            ph_packet(m, m->ph_in, length);
        }
    }
}

static void ph_control(struct sim *m, const uint8_t *p, uint32_t n)
{
    while (n >= 2 && (uint32_t)(p[1] >> 1) <= n - 2) {
        const uint8_t type = p[0], length = p[1] >> 1;
        const uint8_t *v = p + 2;
        uint8_t r[8];
        if (type == 0x83 && length == 8) {                /* PN: we take files */
            assert(m->fuzzing || (v[0] == PH_CHANNEL * 2 && (v[1] & 0xF0) == 0xF0));
            m->ph_dlci = v[0] & 0x3F;
            m->ph_cfc = 1;
            m->ph_credits = v[7] & 7;
            m->ph_granted = 2;
            m->ph_host_frame = rd16(v + 4);
            memcpy(r, v, 8); r[1] = 0xE0; wr16(r + 4, PH_FRAME); r[7] = 2;
            ph_message(m, 0x81, r, 8);
        } else if (type == 0x81 && length == 8) {         /* PN answer: we send one */
            m->ph_cfc = (v[1] & 0xF0) == 0xE0;
            m->ph_credits = v[7] & 7;
            m->ph_granted = 1;
            m->ph_host_frame = rd16(v + 4);
            ph_frame(m, m->ph_dlci, 0x3F, 1, 0, 0, -1);   /* SABM */
        } else if (type == 0xE3 && length >= 2 && length <= 8) {
            ph_message(m, 0xE1, v, length);
            if (m->ph_initiator && !m->ph_client) { m->ph_client = 1; m->ph_open = 1; ph_obex_connect(m, 0x80, 4096); }
        }
        p += 2 + length;
        n -= 2u + length;
    }
}

static void ph_msc(struct sim *m)
{
    const uint8_t v[2] = { (uint8_t)(3 | (m->ph_dlci << 2)), 0x8D };
    ph_message(m, 0xE3, v, 2);
}

static void ph_rfcomm(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint8_t dlci, type, credits = 0;
    uint32_t length, header = 3;
    if (n < 4) return;
    dlci = p[0] >> 2;
    type = p[1] & (uint8_t)~0x10;
    length = p[2] >> 1;
    if (!(p[2] & 1)) { length |= (uint32_t)p[3] << 7; header = 4; }
    if (type == 0xEF && (p[1] & 0x10) && dlci && m->ph_cfc) credits = 1;
    assert(m->fuzzing || header + credits + length + 1 == n);
    if (header + credits + length + 1 != n) return;
    assert(m->fuzzing || ph_crc(p + n - 1, 1, ph_crc(p, type == 0xEF ? 2 : header, 0xFF)) == 0xCF);
    /* The host's C/R bit: ours is ph_initiator, so the host is the initiator when we are not. */
    assert(m->fuzzing || ((p[0] >> 1) & 1) == (type == 0x63 || type == 0x0F ? m->ph_initiator : !m->ph_initiator));
    switch (type) {
    case 0x2F:                                            /* SABM */
        ph_frame(m, dlci, 0x73, 0, 0, 0, -1);
        if (dlci) { assert(m->fuzzing || dlci == m->ph_dlci); m->ph_open = 1; ph_msc(m); }
        break;
    case 0x63:                                            /* UA */
        ++m->ph_uas;
        if (!m->ph_initiator) break;
        if (!dlci && !m->ph_mux) {
            const uint8_t v[8] = { 18, 0xF0, 7, 0, PH_PEER_FRAME & 0xFF, PH_PEER_FRAME >> 8, 0, 1 };
            m->ph_mux = 1;
            m->ph_dlci = 18;
            ph_message(m, 0x83, v, 8);
        } else if (dlci && !m->ph_open) {
            ph_msc(m);
        }
        break;
    case 0x43:                                            /* DISC */
        ++m->ph_discs;
        ph_frame(m, dlci, 0x73, 0, 0, 0, -1);
        if (!dlci) m->ph_mux = 0;
        m->ph_open = 0;
        break;
    case 0xEF:
        if (!dlci) { ph_control(m, p + header, length); break; }
        if (credits) { m->ph_credits = (uint8_t)(m->ph_credits + p[header]); m->ph_open = 1; }
        if (length) {
            assert(m->fuzzing || (m->ph_granted && length <= (m->ph_initiator ? PH_PEER_FRAME : PH_FRAME)));
            if (m->ph_cfc && m->ph_granted) --m->ph_granted;
            if (m->ph_cfc && !m->ph_granted) {
                m->ph_granted = 2;
                ph_frame(m, dlci, 0xFF, 1, 0, 0, 2);      /* two more */
            }
            ph_bytes(m, p + header + credits, length);
        }
        ph_pump(m);
        break;
    default:
        break;
    }
}

/* The phone's SDP server: Object Push on channel PH_CHANNEL; nothing else is published. */
static void ph_sdp(struct sim *m, const uint8_t *p, uint16_t n)
{
    static const uint8_t opp[] = {
        0x35, 0x18, 0x35, 0x16, 0x09, 0x00, 0x04, 0x35, 0x11, 0x35, 0x03, 0x19, 0x01, 0x00, 0x35, 0x05, 0x19, 0x00,
        0x03, 0x08, PH_CHANNEL, 0x35, 0x03, 0x19, 0x00, 0x08 };
    uint8_t r[64] = { 0x07 };
    const int found = n >= 10 && rd16be(p + 8) == 0x1105;
    const uint16_t count = found ? sizeof opp : 2;
    if (n < 10 || p[0] != 0x06) return;
    r[1] = p[1]; r[2] = p[2];
    wr16be(r + 3, (uint16_t)(count + 3));
    wr16be(r + 5, count);
    if (found) memcpy(r + 7, opp, sizeof opp);
    else { r[7] = 0x35; r[8] = 0; }
    l2cap(m, HS_HANDLE, m->ph_sdp_peer, r, (uint16_t)(8 + count));
}

static void ph_reset(struct sim *m)
{
    m->ph_mux = m->ph_open = m->ph_client = 0;
    m->ph_uas = 0;
    m->ph_in_len = m->ph_out_len = m->ph_out_off = 0;
}
