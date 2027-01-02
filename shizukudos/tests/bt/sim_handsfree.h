/* SPDX-License-Identifier: GPL-2.0-only
 * The headphones' hands-free side, part of sim.c: its SDP record, an RFCOMM server and client, the AT commands a
 * headset sends and the voice link of the controller. sim.handsfree turns it on; without it the headphones refuse the
 * host's queries, as before. Unless fuzzing, it asserts that the host's frames and voice packets are well formed. */

#define HF_RF_CID 0x77                          /* the RFCOMM channel the host opens */
#define HF_SDP_CID 0x78
#define HF_OUT_CID 0x79                         /* the one the headset opens */
#define HF_CHANNEL 7u                           /* the headset's own server channel */
#define HF_AG_DLCI 6u                           /* the host's channel 3, when the headset opens the session */

static void hf_frame(struct sim *m, uint8_t dlci, uint8_t control, int command, const uint8_t *data, uint16_t n,
                     int credits)
{
    uint8_t f[300];
    unsigned at = 2, header;
    const unsigned cr = command ? m->hf_initiator : !m->hf_initiator;
    f[0] = (uint8_t)(1 | (cr << 1) | (dlci << 2));
    f[1] = control;
    if (n < 128) f[at++] = (uint8_t)((n << 1) | 1);
    else { f[at++] = (uint8_t)(n << 1); f[at++] = (uint8_t)(n >> 7); }
    header = at;
    if (credits >= 0) f[at++] = (uint8_t)credits;
    if (n) memcpy(f + at, data, n);
    at += n;
    f[at] = (uint8_t)(0xFF - ph_crc(f, (control & ~0x10) == 0xEF ? 2 : header, 0xFF));
    l2cap(m, HS_HANDLE, m->hf_rf_peer, f, (uint16_t)(at + 1));
}

static void hf_message(struct sim *m, uint8_t type, const uint8_t *v, uint8_t n)
{
    uint8_t b[20];
    b[0] = type; b[1] = (uint8_t)((n << 1) | 1);
    memcpy(b + 2, v, n);
    hf_frame(m, 0, 0xEF, 1, b, (uint16_t)(2 + n), -1);
}

static void hf_msc(struct sim *m)
{
    const uint8_t v[2] = { (uint8_t)(3 | (m->hf_dlci << 2)), 0x8D };
    hf_message(m, 0xE3, v, 2);
}

void sim_headset_at(struct sim *m, const char *text)
{
    const size_t n = strlen(text);
    if (n > 200 || !m->hf_open) return;
    hf_frame(m, m->hf_dlci, 0xEF, 1, (const uint8_t *)text, (uint16_t)n, -1);
}

/* The service level connection, one command per answer. */
static void hf_next(struct sim *m)
{
    switch (++m->hf_stage) {
    case 1: sim_headset_at(m, "AT+BRSF=127\r"); break;
    case 2: sim_headset_at(m, "AT+CIND=?\r"); break;
    case 3: sim_headset_at(m, "at+cind?\r"); break;
    case 4: sim_headset_at(m, "AT+CMER=3,0,0,1\r"); break;
    case 5: m->hf_slc = 1; break;
    default: break;
    }
}

static void hf_text(struct sim *m, const uint8_t *p, uint32_t n)
{
    while (n--) {
        const char c = (char)*p++;
        if (m->hf_text_length + 1 < sizeof m->hf_text) m->hf_text[m->hf_text_length++] = c;
        if (c == '\n') {
            if (m->hf_line_length >= 2 && (!strcmp(m->hf_line, "OK\r") || !strcmp(m->hf_line, "ERROR\r"))) {
                if (m->hf_line[0] == 'E') ++m->hf_errors;
                if (m->hf_stage && m->hf_stage < 5 && !m->hf_manual) hf_next(m);
            }
            m->hf_line_length = 0;
            m->hf_line[0] = 0;
        } else if (m->hf_line_length + 1 < sizeof m->hf_line) {
            m->hf_line[m->hf_line_length++] = c;
            m->hf_line[m->hf_line_length] = 0;
        }
    }
}

static void hf_control(struct sim *m, const uint8_t *p, uint32_t n)
{
    while (n >= 2 && (uint32_t)(p[1] >> 1) <= n - 2) {
        const uint8_t type = p[0], length = p[1] >> 1;
        const uint8_t *v = p + 2;
        uint8_t r[8];
        if (type == 0x83 && length == 8) {                /* PN for our server channel */
            assert(m->fuzzing || (v[0] == HF_CHANNEL * 2 && (v[1] & 0xF0) == 0xF0));
            m->hf_dlci = v[0] & 0x3F;
            m->hf_credits = v[7] & 7;
            memcpy(r, v, 8); r[1] = 0xE0; wr16(r + 4, 127); r[7] = 7;
            hf_message(m, 0x81, r, 8);
        } else if (type == 0x81 && length == 8) {         /* PN answer: we opened the session */
            m->hf_credits = v[7] & 7;
            hf_frame(m, m->hf_dlci, 0x3F, 1, 0, 0, -1);   /* SABM */
        } else if (type == 0xE3 && length >= 2 && length <= 8) {
            hf_message(m, 0xE1, v, length);
            if (!m->hf_open) { m->hf_open = 1; if (!m->hf_manual) hf_next(m); }
        }
        p += 2 + length;
        n -= 2u + length;
    }
}

static void hf_rfcomm(struct sim *m, const uint8_t *p, uint16_t n)
{
    uint8_t dlci, type, credits = 0;
    uint32_t length, header = 3;
    if (n < 4) return;
    dlci = p[0] >> 2;
    type = p[1] & (uint8_t)~0x10;
    length = p[2] >> 1;
    if (!(p[2] & 1)) { length |= (uint32_t)p[3] << 7; header = 4; }
    if (type == 0xEF && (p[1] & 0x10) && dlci) credits = 1;
    assert(m->fuzzing || header + credits + length + 1 == n);
    if (header + credits + length + 1 != n) return;
    assert(m->fuzzing || ph_crc(p + n - 1, 1, ph_crc(p, type == 0xEF ? 2 : header, 0xFF)) == 0xCF);
    switch (type) {
    case 0x2F:                                            /* SABM */
        hf_frame(m, dlci, 0x73, 0, 0, 0, -1);
        if (dlci) { assert(m->fuzzing || dlci == m->hf_dlci); hf_msc(m); }
        break;
    case 0x63:                                            /* UA */
        if (!m->hf_initiator) break;
        if (!dlci && !m->hf_mux) {
            const uint8_t v[8] = { HF_AG_DLCI, 0xF0, 7, 0, 127, 0, 0, 7 };
            m->hf_mux = 1;
            m->hf_dlci = HF_AG_DLCI;
            hf_message(m, 0x83, v, 8);
        } else if (dlci) {
            hf_msc(m);
        }
        break;
    case 0x0F:                                            /* DM */
        ++m->hf_refused;
        break;
    case 0x43:                                            /* DISC */
        hf_frame(m, dlci, 0x73, 0, 0, 0, -1);
        m->hf_open = m->hf_slc = 0;
        break;
    case 0xEF:
        if (!dlci) { hf_control(m, p + header, length); break; }
        if (credits) m->hf_credits = (uint8_t)(m->hf_credits + p[header]);
        if (length) {
            hf_frame(m, dlci, 0xFF, 1, 0, 0, 1);          /* one more for each taken */
            hf_text(m, p + header + credits, length);
        }
        break;
    default:
        break;
    }
}

/* The headset's SDP server: Hands-Free on channel HF_CHANNEL; nothing else is published. */
static void hf_sdp(struct sim *m, const uint8_t *p, uint16_t n)
{
    static const uint8_t record[] = {
        0x35, 0x13, 0x35, 0x11, 0x09, 0x00, 0x04, 0x35, 0x0C, 0x35, 0x03, 0x19, 0x01, 0x00, 0x35, 0x05, 0x19, 0x00,
        0x03, 0x08, HF_CHANNEL };
    uint8_t r[64] = { 0x07 };
    const int found = n >= 10 && rd16be(p + 8) == 0x111E;
    const uint16_t count = found ? sizeof record : 2;
    if (n < 10 || p[0] != 0x06) return;
    r[1] = p[1]; r[2] = p[2];
    wr16be(r + 3, (uint16_t)(count + 3));
    wr16be(r + 5, count);
    if (found) memcpy(r + 7, record, sizeof record);
    else { r[7] = 0x35; r[8] = 0; }
    l2cap(m, HS_HANDLE, m->hf_sdp_peer, r, (uint16_t)(8 + count));
}

static void hf_reset(struct sim *m)
{
    m->hf_mux = m->hf_open = m->hf_slc = 0;
    m->hf_stage = 0;
    m->hf_line_length = 0;
}

void sim_headset_connects_handsfree(struct sim *m)
{
    uint8_t q[4];
    hf_reset(m);
    m->hf_initiator = 1;
    wr16(q, 0x0003); wr16(q + 2, HF_OUT_CID);
    sig(m, HS_HANDLE, 2, HF_OUT_CID, q, 4);
}

/* ---- the controller's voice link */
static void sco_complete(struct sim *m)
{
    uint8_t e[17] = {0};
    e[0] = (uint8_t)(m->sco_fail ? 0x0D : 0);
    wr16(e + 1, SIM_SCO_HANDLE);
    memcpy(e + 3, SIM_HEADSET, 6);
    e[9] = 2;                                             /* eSCO */
    e[16] = 2;                                            /* CVSD */
    sim_event(m, 0x2c, e, 17);
    if (!m->sco_fail) m->sco_up = 1;
}

/* Link commands of the voice link. 0: not one of them. */
static int sco_command(struct sim *m, uint16_t op, const uint8_t *a)
{
    switch (op) {
    case 0x0428:
        assert(m->fuzzing || (rd16(a) == HS_HANDLE && rd16(a + 12) == 0x0060));
        status(m, op);
        ++m->sco_setups;
        sco_complete(m);
        return 1;
    case 0x0429:
        assert(m->fuzzing || !memcmp(a, SIM_HEADSET, 6));
        status(m, op);
        ++m->sco_accepts;
        sco_complete(m);
        return 1;
    case 0x042a:
        status(m, op);
        ++m->sco_rejects;
        return 1;
    case 0x0406: {
        uint8_t b[4] = { 0, 0, 0, 0x16 };
        if (rd16(a) != SIM_SCO_HANDLE) return 0;
        status(m, op);
        wr16(b + 1, SIM_SCO_HANDLE);
        m->sco_up = 0;
        ++m->sco_disconnects;
        sim_event(m, 0x05, b, 4);
        return 1;
    }
    default:
        return 0;
    }
}

static void sco_from_host(struct sim *m, const uint8_t *p, uint32_t n)
{
    uint32_t i;
    assert(m->fuzzing || (m->sco_up && m->pipes_open && n >= 3 && rd16(p) == SIM_SCO_HANDLE && p[2] == n - 3));
    if (n < 3) return;
    ++m->sco_packets;
    for (i = 0; i + 1 < n - 3; i += 2) {
        const int v = (int16_t)rd16(p + 3 + i);
        if (v > m->sco_peak) m->sco_peak = v;
        if (-v > m->sco_peak) m->sco_peak = -v;
    }
}

void sim_headset_asks_voice(struct sim *m)
{
    uint8_t e[10] = {0};
    memcpy(e, SIM_HEADSET, 6);
    e[6] = 0x04; e[7] = 0x04; e[8] = 0x24; e[9] = 2;
    sim_event(m, 0x04, e, 10);
}

void sim_headset_ends_voice(struct sim *m)
{
    uint8_t b[4] = { 0, 0, 0, 0x13 };
    wr16(b + 1, SIM_SCO_HANDLE);
    m->sco_up = 0;
    sim_event(m, 0x05, b, 4);
}

/* A 1 kHz tone from the microphone, 24 samples a packet. */
void sim_headset_speaks(struct sim *m, unsigned packets, int amplitude)
{
    static const int wave[8] = { 0, 707, 1000, 707, 0, -707, -1000, -707 };
    uint8_t p[3 + 48];
    unsigned i;
    if (!m->sco_up) return;
    while (packets--) {
        wr16(p, SIM_SCO_HANDLE);
        p[2] = 48;
        for (i = 0; i < 24; ++i) wr16(p + 3 + 2 * i, (uint16_t)(int16_t)(wave[(m->sco_phase++) & 7] * amplitude / 1000));
        push(m, BT_PKT_SCO, p, sizeof p);
    }
}
