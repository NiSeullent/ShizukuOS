/* SPDX-License-Identifier: GPL-2.0-only
 * Host tests of the Bluetooth stack: published crypto vectors, then pairing, reconnection and input with the simulated
 * keyboard and mouse, then the refusals a hostile device must get. HOST_TESTED only. */
#include "sim.h"

static int checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

/* ---------------------------------------------------------------- vectors (FIPS 197, RFC 4493, Core Vol 3 Part H) */
static void vectors(void)
{
    uint8_t out[16], mac[16], ltk[16], mk[16];
    {
        static const uint8_t k[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
        static const uint8_t p[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff };
        static const uint8_t c[16] = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a };
        bt_aes128(k, p, out);
        CHECK(!memcmp(out, c, 16));
    }
    {
        static const uint8_t k[16] = { 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c };
        static const uint8_t m[40] = { 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
            0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
            0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11 };
        static const uint8_t e0[16] = { 0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46 };
        static const uint8_t e16[16] = { 0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c };
        static const uint8_t e40[16] = { 0xdf,0xa6,0x67,0x47,0xde,0x9a,0xe6,0x30,0x30,0xca,0x32,0x61,0x14,0x97,0xc8,0x27 };
        bt_aes_cmac(k, m, 0, mac); CHECK(!memcmp(mac, e0, 16));
        bt_aes_cmac(k, m, 16, mac); CHECK(!memcmp(mac, e16, 16));
        bt_aes_cmac(k, m, 40, mac); CHECK(!memcmp(mac, e40, 16));
    }
    {
        static const uint8_t k[16] = {0};
        static const uint8_t r[16] = { 0xe0,0x2e,0x70,0xc6,0x4e,0x27,0x88,0x63,0x0e,0x6f,0xad,0x56,0x21,0xd5,0x83,0x57 };
        static const uint8_t preq[7] = { 0x01,0x01,0x00,0x00,0x10,0x07,0x07 }, pres[7] = { 0x02,0x03,0x00,0x00,0x08,0x00,0x05 };
        static const uint8_t ra[6] = { 0xb6,0xb5,0xb4,0xb3,0xb2,0xb1 }, ia[6] = { 0xa6,0xa5,0xa4,0xa3,0xa2,0xa1 };
        static const uint8_t c1[16] = { 0x86,0x3b,0xf1,0xbe,0xc5,0x4d,0xa7,0xd2,0xea,0x88,0x89,0x87,0xef,0x3f,0x1e,0x1e };
        static const uint8_t r1[16] = { 0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11 };
        static const uint8_t r2[16] = { 0x00,0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99 };
        static const uint8_t s1[16] = { 0x62,0xa0,0x6d,0x79,0xae,0x16,0x42,0x5b,0x9b,0xf4,0xb0,0xe8,0xf0,0xe1,0x1f,0x9a };
        bt_smp_c1(k, r, preq, pres, 0x01, ia, 0x00, ra, out); CHECK(!memcmp(out, c1, 16));
        bt_smp_s1(k, r1, r2, out); CHECK(!memcmp(out, s1, 16));
    }
    {
        static const uint8_t irk[16] = { 0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec };
        static const uint8_t r[3] = { 0x94,0x81,0x70 }, want[3] = { 0xaa,0xfb,0x0d };
        uint8_t h[3];
        bt_smp_ah(irk, r, h); CHECK(!memcmp(h, want, 3));
    }
    {
        static const uint8_t u[32] = { 0xe6,0x9d,0x35,0x0e,0x48,0x01,0x03,0xcc,0xdb,0xfd,0xf4,0xac,0x11,0x91,0xf4,0xef,
            0xb9,0xa5,0xf9,0xe9,0xa7,0x83,0x2c,0x5e,0x2c,0xbe,0x97,0xf2,0xd2,0x03,0xb0,0x20 };
        static const uint8_t v[32] = { 0xfd,0xc5,0x7f,0xf4,0x49,0xdd,0x4f,0x6b,0xfb,0x7c,0x9d,0xf1,0xc2,0x9a,0xcb,0x59,
            0x2a,0xe7,0xd4,0xee,0xfb,0xfc,0x0a,0x90,0x9a,0xbb,0xf6,0x32,0x3d,0x8b,0x18,0x55 };
        static const uint8_t x[16] = { 0xab,0xae,0x2b,0x71,0xec,0xb2,0xff,0xff,0x3e,0x73,0x77,0xd1,0x54,0x84,0xcb,0xd5 };
        static const uint8_t y[16] = { 0xcf,0xc4,0x3d,0xff,0xf7,0x83,0x65,0x21,0x6e,0x5f,0xa7,0x25,0xcc,0xe7,0xe8,0xa6 };
        static const uint8_t f4[16] = { 0x2d,0x87,0x74,0xa9,0xbe,0xa1,0xed,0xf1,0x1c,0xbd,0xa9,0x07,0xf1,0x16,0xc9,0xf2 };
        static const uint8_t w[32] = { 0x98,0xa6,0xbf,0x73,0xf3,0x34,0x8d,0x86,0xf1,0x66,0xf8,0xb4,0x13,0x6b,0x79,0x99,
            0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec };
        static const uint8_t a1[7] = { 0xce,0xbf,0x37,0x37,0x12,0x56,0x00 }, a2[7] = { 0xc1,0xcf,0x2d,0x70,0x13,0xa7,0x00 };
        static const uint8_t eltk[16] = { 0x38,0x0a,0x75,0x94,0xb5,0x22,0x05,0x98,0x23,0xcd,0xd7,0x69,0x11,0x79,0x86,0x69 };
        static const uint8_t emk[16] = { 0x20,0x6e,0x63,0xce,0x20,0x6a,0x3f,0xfd,0x02,0x4a,0x08,0xa1,0x76,0xf1,0x65,0x29 };
        static const uint8_t r[16] = { 0xc8,0x0f,0x2d,0x0c,0xd2,0x42,0xda,0x08,0x54,0xbb,0x53,0xb4,0x3b,0x34,0xa3,0x12 };
        static const uint8_t io[3] = { 0x02,0x01,0x01 };
        static const uint8_t f6[16] = { 0x61,0x8f,0x95,0xda,0x09,0x0b,0x6c,0xd2,0xc5,0xe8,0xd0,0x9c,0x98,0x73,0xc4,0xe3 };
        bt_smp_f4(u, v, x, 0, out); CHECK(!memcmp(out, f4, 16));
        bt_smp_f5(w, x, y, a1, a2, mk, ltk); CHECK(!memcmp(mk, emk, 16) && !memcmp(ltk, eltk, 16));
        bt_smp_f6(emk, x, y, r, io, a1, a2, out); CHECK(!memcmp(out, f6, 16));
        CHECK(bt_smp_g2(u, v, x, y) == 0x2f9ed5bau % 1000000u);
    }
}

/* ---------------------------------------------------------------- helpers */
static struct sim sim;
static struct bt_stack *stack;

static void power_on(void)
{
    CHECK(bt_power(stack, 1) == BT_OK);
    sim_run(&sim, 3);
    { struct bt_adapter_info a; bt_get_adapter(stack, &a); CHECK(a.state == BT_STATE_ON && a.le_supported); }
}

static int find(const char *name, struct bt_device_info *out)
{
    uint32_t i;
    for (i = 0; bt_get_device(stack, i, out) == BT_OK; ++i)
        if (!strcmp(out->name, name)) return 1;
    return 0;
}

static void fresh(void)
{
    sim_init(&sim, stack);
}

/* ---------------------------------------------------------------- keyboard */
static void keyboard(void)
{
    struct bt_device_info d;
    struct bt_prompt p;
    uint8_t blob[BT_KEYS_MAX];
    size_t n;
    fresh();
    power_on();
    CHECK(bt_scan(stack, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(find("Keyboard", &d));
    CHECK((d.flags & BT_DEV_HID) && (d.flags & BT_DEV_KEYBOARD) && !(d.flags & BT_DEV_BONDED));
    CHECK(bt_pair(stack, &d.addr) == BT_OK);
    sim_run(&sim, 8);
    CHECK(find("Keyboard", &d));
    CHECK((d.flags & BT_DEV_BONDED) && (d.flags & BT_DEV_CONNECTED) && (d.flags & BT_DEV_ENCRYPTED));
    CHECK(bt_last_error(stack, &d.addr) == BT_OK);
    bt_get_prompt(stack, &p);
    CHECK(p.kind == BT_PROMPT_NONE);                     /* cleared once paired */
    CHECK(sim.attached == 1 && sim.hid_desc_len == 45);
    CHECK(sim.blob_len > 8 && sim.key_saves > 0);
    sim_keyboard_types(&sim, 4);
    sim_run(&sim, 1);
    CHECK(sim.inputs == 1 && sim.last_report_len == 8 && sim.last_report[2] == 4);
    {
        const uint8_t leds[2] = { 0, 2 };                /* Caps Lock */
        CHECK(sim.attach_id && bt_hid_output(stack, sim.attach_id, leds, 2) == BT_OK);
        CHECK(sim.kb_outputs == 1 && sim.kb_output[1] == 2);
        CHECK(bt_hid_output(stack, sim.attach_id + 1000u, leds, 2) == BT_E_NOT_FOUND);
    }
    /* The keyboard sleeps: its input device disappears. */
    sim_keyboard_disconnects(&sim);
    sim_run(&sim, 2);
    CHECK(sim.detached == 1);
    /* Restart: keys come from storage, and the keyboard reconnects by itself. */
    n = sim.blob_len;
    memcpy(blob, sim.blob, n);
    {
        const int has = sim.kb_has_key;
        uint8_t key[16];
        memcpy(key, sim.kb_key, 16);
        fresh();
        sim.kb_has_key = has;
        memcpy(sim.kb_key, key, 16);
    }
    CHECK(bt_keys_import(stack, blob, n) == BT_OK);
    CHECK(bt_power(stack, 1) == BT_OK);
    sim.accepted = 0;
    sim_run(&sim, 10);                                   /* the host also tries to reach its bonded keyboard once */
    sim_keyboard_disconnects(&sim);                      /* drop the host's own reconnect attempt, if any */
    sim_run(&sim, 2);
    sim.attached = 0;
    sim_keyboard_reconnects(&sim);
    sim_run(&sim, 10);
    CHECK(sim.accepted == 1 && sim.attached == 1);
    sim_keyboard_types(&sim, 5);
    sim_run(&sim, 1);
    CHECK(sim.last_report[2] == 5);
    CHECK(find("Keyboard", &d));
    CHECK(bt_forget(stack, &d.addr) == BT_OK);
    sim_run(&sim, 3);
    CHECK(sim.blob_len == 8);                            /* no bonds left */
    CHECK(!find("Keyboard", &d));
    /* A forgotten keyboard may not come back on its own. */
    sim.accepted = sim.rejected = 0;
    sim_keyboard_reconnects(&sim);
    sim_run(&sim, 3);
    CHECK(sim.accepted == 0 && sim.rejected == 1);
}

static void refusals(void)
{
    struct bt_device_info d;
    /* A stranger may not connect, and may not start pairing. */
    fresh(); power_on();
    sim_keyboard_reconnects(&sim);
    sim_run(&sim, 3);
    CHECK(sim.rejected == 1 && sim.accepted == 0 && sim.attached == 0);
    sim_event(&sim, 0x31, SIM_KB, 6);                    /* IO capability request out of the blue */
    sim_run(&sim, 2);
    CHECK(sim.iocap_refused == 1);
    /* A key too short to be safe. */
    fresh(); power_on();
    sim.key_size = 1;
    bt_scan(stack, 1); sim_run(&sim, 2);
    CHECK(find("Keyboard", &d));
    bt_pair(stack, &d.addr);
    sim_run(&sim, 8);
    CHECK(sim.attached == 0 && bt_last_error(stack, &d.addr) == BT_E_AUTH && !sim.encrypted_kb);
    /* A debug key from the controller is never stored. */
    fresh(); power_on();
    sim.debug_key = 1;
    bt_scan(stack, 1); sim_run(&sim, 2);
    CHECK(find("Keyboard", &d));
    bt_pair(stack, &d.addr);
    sim_run(&sim, 8);
    CHECK(sim.attached == 0 && find("Keyboard", &d) && !(d.flags & BT_DEV_BONDED));
}

/* ---------------------------------------------------------------- LE mouse */
static void mouse(int legacy)
{
    struct bt_device_info d;
    uint8_t blob[BT_KEYS_MAX];
    size_t n;
    fresh();
    sim.legacy_le = legacy;
    power_on();
    bt_scan(stack, 1);
    sim_run(&sim, 1);
    sim_mouse_advertises(&sim);
    sim_run(&sim, 1);
    CHECK(find("Mouse", &d));
    CHECK((d.flags & BT_DEV_LE) && (d.flags & BT_DEV_POINTER));
    CHECK(bt_pair(stack, &d.addr) == BT_OK);
    sim_run(&sim, 20);
    CHECK(find("Mouse", &d));
    CHECK((d.flags & BT_DEV_BONDED) && (d.flags & BT_DEV_CONNECTED));
    CHECK(!memcmp(d.addr.b, SIM_MOUSE_IDENTITY, 6));     /* stored under its identity address */
    CHECK(sim.attached == 1 && sim.ccc_on && sim.hid_desc_len == 52);
    sim_mouse_moves(&sim, 3, -2);
    sim_run(&sim, 1);
    CHECK(sim.inputs == 1 && sim.last_report_len == 4 && sim.last_report[0] == 2 && sim.last_report[2] == 3);
    /* Restart, then the mouse advertises with a private address. */
    n = sim.blob_len;
    memcpy(blob, sim.blob, n);
    sim_mouse_disconnects(&sim);
    sim_run(&sim, 2);
    CHECK(sim.detached == 1);
    CHECK(bt_power(stack, 0) == BT_OK);
    sim_run(&sim, 2);
    {
        struct sim keep = sim;
        fresh();
        sim.legacy_le = legacy; sim.sc_active = keep.sc_active; sim.m_bonded = 1;
        memcpy(sim.m_ltk, keep.m_ltk, 16); memcpy(sim.sc_ltk, keep.sc_ltk, 16); sim.m_ediv = keep.m_ediv;
    }
    CHECK(bt_keys_import(stack, blob, n) == BT_OK);
    power_on();
    sim_run(&sim, 2);
    sim_mouse_advertises(&sim);
    sim_run(&sim, 20);
    CHECK(sim.encrypted_mouse && sim.attached == 1);
    sim_mouse_moves(&sim, 1, 1);
    sim_run(&sim, 1);
    CHECK(sim.inputs == 1);
}

static void le_refusals(void)
{
    struct bt_device_info d;
    fresh();
    sim.reflect_key = 1;                                  /* peer echoes our public key back */
    power_on();
    bt_scan(stack, 1); sim_run(&sim, 1); sim_mouse_advertises(&sim); sim_run(&sim, 1);
    CHECK(find("Mouse", &d));
    bt_pair(stack, &d.addr);
    sim_run(&sim, 10);
    CHECK(sim.attached == 0 && bt_last_error(stack, &d.addr) == BT_E_AUTH);
    fresh();
    sim.key_size = 5;
    power_on();
    bt_scan(stack, 1); sim_run(&sim, 1); sim_mouse_advertises(&sim); sim_run(&sim, 1);
    CHECK(find("Mouse", &d));
    bt_pair(stack, &d.addr);
    sim_run(&sim, 10);
    CHECK(sim.attached == 0 && bt_last_error(stack, &d.addr) == BT_E_AUTH);
}

static void storage(void)
{
    uint8_t bad[200];
    fresh();
    memcpy(bad, "SHZB\x01\x00\x01\x00", 8);
    CHECK(bt_keys_import(stack, bad, 8) == BT_E_INVALID);          /* count does not match the length */
    memset(bad + 8, 0xff, sizeof bad - 8);
    CHECK(bt_keys_import(stack, bad, 8 + 152) == BT_E_INVALID);    /* unknown address type */
    CHECK(bt_keys_import(stack, bad, 3) == BT_E_INVALID);
}

/* ---------------------------------------------------------------- headphones */
static void play(uint32_t frames)
{
    int16_t pcm[480 * 2];
    uint32_t i;
    for (i = 0; i < 480 * 2; ++i) pcm[i] = (int16_t)((i / 2 % 100) < 50 ? 4000 : -4000);
    while (frames >= 480) {
        CHECK(bt_audio_write(stack, sim.audio_id, pcm, 480) == 480);
        sim_run(&sim, 1);
        frames -= 480;
    }
}

/* The headphones' buttons arrive as reports of a consumer-control device; one bit per key. */
static void buttons(void)
{
    static const uint8_t unit_info[11] = { 0x20, 0x11, 0x0e, 0x01, 0xff, 0x30, 0xff, 0xff, 0xff, 0xff, 0xff };
    static const uint8_t vendor[10] = { 0x30, 0x11, 0x0e, 0x01, 0x48, 0x00, 0x00, 0x19, 0x58, 0x10 };
    static const uint8_t other_profile[4] = { 0x40, 0x12, 0x34, 0x00 };
    static const struct { uint8_t operation, report, response; } press[] = {
        { 0x44, 0x01, 0x09 }, { 0xc4, 0x00, 0x09 }, { 0x46, 0x01, 0x09 }, { 0xc6, 0x00, 0x09 },
        { 0x4b, 0x02, 0x09 }, { 0xcb, 0x00, 0x09 }, { 0x4c, 0x04, 0x09 }, { 0xcc, 0x00, 0x09 },
        { 0x45, 0x08, 0x09 }, { 0x41, 0x18, 0x09 }, { 0xc5, 0x10, 0x09 }, { 0xc1, 0x00, 0x09 },
        { 0x42, 0x20, 0x09 }, { 0xc2, 0x00, 0x09 }, { 0x43, 0x40, 0x09 }, { 0xc3, 0x00, 0x09 },
    };
    unsigned i;
    int inputs;
    CHECK(sim.hs_avctp_open && sim.attached == 1 && sim.hid_desc_len > 20);
    for (i = 0; i < sizeof press / sizeof press[0]; ++i) {
        sim_headset_button(&sim, press[i].operation);
        sim_run(&sim, 1);
        CHECK(sim.inputs == (int)i + 1 && sim.last_report_len == 1 && sim.last_report[0] == press[i].report);
        CHECK(sim.hs_responses == i + 1 && sim.hs_response_length == 8 && sim.hs_response[0] == 0x02 &&
              sim.hs_response[3] == press[i].response && sim.hs_response[6] == press[i].operation);
    }
    inputs = sim.inputs;
    sim_headset_button(&sim, 0x30);                      /* a key we have no use for */
    sim_run(&sim, 1);
    CHECK(sim.inputs == inputs && sim.hs_response[3] == 0x08);
    sim_headset_command(&sim, unit_info, sizeof unit_info);
    sim_run(&sim, 1);
    CHECK(sim.hs_response[0] == 0x22 && sim.hs_response[3] == 0x0c && sim.hs_response[5] == 0x30 &&
          sim.hs_response[7] == 0x48);
    sim_headset_command(&sim, vendor, sizeof vendor);    /* metadata: not offered */
    sim_run(&sim, 1);
    CHECK(sim.hs_response[0] == 0x32 && sim.hs_response[3] == 0x08);
    sim_headset_command(&sim, other_profile, sizeof other_profile);
    sim_run(&sim, 1);
    CHECK(sim.hs_response_length == 3 && sim.hs_response[0] == 0x43 && sim.inputs == inputs);
}

static int contains(const uint8_t *p, uint32_t n, const uint8_t *q, uint32_t k)
{
    uint32_t i;
    for (i = 0; i + k <= n; ++i)
        if (!memcmp(p + i, q, k)) return 1;
    return 0;
}

static void headphones(void)
{
    struct bt_device_info d;
    uint8_t blob[BT_KEYS_MAX];
    int16_t silent[2] = {0};
    size_t n;
    fresh();
    sim.headset = 1;
    power_on();
    CHECK(bt_scan(stack, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(find("Headphones", &d) && (d.flags & BT_DEV_AUDIO));
    CHECK(bt_pair(stack, &d.addr) == BT_OK);
    sim_run(&sim, 30);                                   /* pairing, then the stream set up */
    CHECK(find("Headphones", &d) && (d.flags & BT_DEV_BONDED) && (d.flags & BT_DEV_ENCRYPTED));
    CHECK(sim.hs_configured && sim.hs_started && sim.audio_starts == 1 && sim.audio_id);
    CHECK(bt_audio_write(stack, sim.audio_id + 1000u, silent, 1) == 0);
    play(48000);                                         /* one second */
    CHECK(sim.media_packets >= 70 && sim.sbc_frames >= 370 && sim.sbc_frames <= 375);
    sim_headset_suspends(&sim);
    sim_run(&sim, 1);
    CHECK(sim.audio_stops == 1 && bt_audio_write(stack, sim.audio_id, silent, 1) == 0);
    buttons();                                           /* this time the host opened the channel */
    CHECK(bt_disconnect(stack, &d.addr) == BT_OK);
    sim_run(&sim, 3);
    CHECK(sim.detached == 1);
    /* After a restart the stored key is used and the stream comes back. */
    n = sim.blob_len;
    CHECK(n > 8);
    memcpy(blob, sim.blob, n);
    fresh();
    sim.headset = sim.hs_has_key = 1;
    CHECK(bt_keys_import(stack, blob, n) == BT_OK);
    power_on();
    CHECK(find("Headphones", &d) && (d.flags & BT_DEV_AUDIO) && (d.flags & BT_DEV_BONDED));
    CHECK(bt_connect(stack, &d.addr) == BT_OK);
    for (n = 0; n < 30 && !sim.hs_started; ++n) sim_run(&sim, 1);
    sim_headset_searches(&sim);                          /* and this time the headphones do, after looking */
    sim_headset_opens_buttons(&sim);
    sim_run(&sim, 30);
    CHECK(sim.hs_started && sim.audio_starts == 1);
    CHECK(sim.hs_sdp_done && sim.hs_sdp_parts > 1);
    {
        static const uint8_t target[] = { 0x19, 0x11, 0x0c }, psm[] = { 0x19, 0x01, 0x00, 0x09, 0x00, 0x17 };
        static const uint8_t source[] = { 0x19, 0x11, 0x0a };
        CHECK(contains(sim.hs_sdp, sim.hs_sdp_length, target, sizeof target));
        CHECK(contains(sim.hs_sdp, sim.hs_sdp_length, psm, sizeof psm));
        CHECK(!contains(sim.hs_sdp, sim.hs_sdp_length, source, sizeof source));   /* not asked for */
        CHECK(sim.hs_sdp[0] == 0x35 && sim.hs_sdp[1] + 2u == sim.hs_sdp_length);
    }
    CHECK(sim.hs_avctp_open && sim.attached == 1);
    sim_headset_button(&sim, 0x44);
    sim_run(&sim, 1);
    CHECK(sim.inputs == 1 && sim.last_report[0] == 1);
    CHECK(bt_power(stack, 0) == BT_OK);                  /* switching the radio off ends the stream */
    sim_run(&sim, 2);
    CHECK(sim.audio_stops == 1 && sim.detached == 1);
}

/* ------------------------------------------------------------------ files, to and from a phone */
static uint8_t file_bytes[40000];

static struct bt_file_info file_now(void)
{
    struct bt_file_info f;
    bt_get_file(stack, &f);
    return f;
}

/* Feeds the file as the stack takes it, until the transfer ends (or the rounds run out). */
static void feed(uint32_t size, unsigned rounds, int stop_feeding)
{
    uint32_t offset = 0;
    while (rounds-- && file_now().state != BT_FILE_DONE && file_now().state != BT_FILE_FAILED) {
        if (!stop_feeding && offset < size)
            offset += bt_file_write(stack, file_bytes + offset, size - offset > 3000 ? 3000 : size - offset);
        sim_run(&sim, 1);
    }
}

static uint32_t drain(uint32_t size, unsigned rounds)
{
    uint8_t piece[1000];
    uint32_t got = 0, n, i;
    while (rounds--) {
        const struct bt_file_info f = file_now();
        if (f.state == BT_FILE_FAILED || (f.state == BT_FILE_DONE && !f.buffered)) break;
        n = bt_file_read(stack, piece, sizeof piece);
        for (i = 0; i < n; ++i) CHECK(got + i < size && piece[i] == sim_pattern(got + i));
        got += n;
        sim_run(&sim, 1);
    }
    return got;
}

static void files(void)
{
    /* "../photos/<U+BD04>.jpg": the folder part must not survive. */
    static const uint8_t name[] = { 0,'.', 0,'.', 0,'/', 0,'p', 0,'/', 0xbd,0x04, 0,'.', 0,'j', 0,'p', 0,'g', 0,0 };
    struct bt_device_info d;
    struct bt_addr nobody = { { 9, 9, 9, 9, 9, 9 }, 0 };
    uint32_t i;
    for (i = 0; i < sizeof file_bytes; ++i) file_bytes[i] = sim_pattern(i);
    fresh();
    sim.headset = sim.phone = 1;
    power_on();
    CHECK(bt_scan(stack, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(find("Phone", &d) && !(d.flags & BT_DEV_AUDIO));
    CHECK(bt_file_send(stack, &d.addr, "a.txt", 1) == BT_E_AUTH);         /* not paired yet */
    CHECK(bt_file_send(stack, &nobody, "a.txt", 1) == BT_E_NOT_FOUND);
    CHECK(bt_pair(stack, &d.addr) == BT_OK);
    sim_run(&sim, 30);
    CHECK(find("Phone", &d) && (d.flags & BT_DEV_BONDED));

    /* The phone looks up where to send, as one does. */
    sim_phone_searches(&sim);
    sim_run(&sim, 10);
    {
        static const uint8_t opp[] = { 0x19, 0x11, 0x05 }, channel[] = { 0x19, 0x00, 0x03, 0x08, 0x09 };
        CHECK(sim.hs_sdp_done && contains(sim.hs_sdp, sim.hs_sdp_length, opp, sizeof opp) &&
              contains(sim.hs_sdp, sim.hs_sdp_length, channel, sizeof channel));
    }

    CHECK(bt_file_send(stack, &d.addr, "report.pdf", 20000) == BT_OK);
    CHECK(bt_file_send(stack, &d.addr, "b.txt", 1) == BT_E_BUSY && bt_file_receive(stack) == BT_E_BUSY);
    feed(20000, 600, 0);
    CHECK(file_now().state == BT_FILE_DONE && file_now().done == 20000);
    CHECK(sim.ph_file_done && sim.ph_file_length == 20000 && sim.ph_length == 20000 && !strcmp(sim.ph_name, "report.pdf"));
    CHECK(!memcmp(sim.ph_file, file_bytes, 20000));
    sim_run(&sim, 5);
    CHECK(sim.ph_discs >= 1 && !sim.ph_mux);                              /* the session was closed properly */

    /* An empty file, with a name outside ASCII. */
    sim.ph_file_length = sim.ph_file_done = 0;
    CHECK(bt_file_send(stack, &d.addr, "\xeb\xb4\x84.txt", 0) == BT_OK);
    feed(0, 100, 0);
    CHECK(file_now().state == BT_FILE_DONE && sim.ph_file_done && sim.ph_file_length == 0);

    /* The phone does not connect while nobody waits for a file. */
    sim_phone_sends(&sim, name, sizeof name, 100);
    sim_run(&sim, 5);
    CHECK(sim.ph_refused == 1 && !sim.ph_result);

    CHECK(bt_file_receive(stack) == BT_OK && file_now().state == BT_FILE_WAITING);
    sim_phone_sends(&sim, name, sizeof name, 30000);
    sim_run(&sim, 40);                                                    /* nobody takes the bytes: it waits */
    CHECK(file_now().state == BT_FILE_RECEIVING && file_now().buffered > 0 && file_now().buffered <= 12288);
    CHECK(sim.ph_client == 2 && sim.ph_sent < 30000);
    CHECK(file_now().size == 30000 && !strcmp(file_now().name, "\xeb\xb4\x84.jpg"));
    CHECK(drain(30000, 600) == 30000);
    CHECK(file_now().state == BT_FILE_DONE && file_now().done == 30000);
    sim_run(&sim, 10);
    CHECK(sim.ph_result == 0xa0 && sim.ph_uas == 4);                      /* both DISCs were answered */

    /* A refusal, silence, a program that stops, and a cancellation each end the transfer. */
    sim.ph_reject = 1;
    CHECK(bt_file_send(stack, &d.addr, "x", 5000) == BT_OK);
    feed(5000, 100, 0);
    CHECK(file_now().state == BT_FILE_FAILED && file_now().error == BT_E_REJECTED);
    sim.ph_reject = 0;
    sim.ph_silent = 1;
    CHECK(bt_file_send(stack, &d.addr, "x", 5000) == BT_OK);
    feed(5000, 1200, 0);
    CHECK(file_now().state == BT_FILE_FAILED && file_now().error == BT_E_TIMEOUT);
    sim.ph_silent = 0;
    sim_run(&sim, 5);
    CHECK(bt_file_send(stack, &d.addr, "x", 5000) == BT_OK);
    feed(5000, 400, 1);
    CHECK(file_now().state == BT_FILE_FAILED && file_now().error == BT_E_TIMEOUT);
    sim_run(&sim, 5);
    CHECK(bt_file_receive(stack) == BT_OK);
    sim_phone_sends(&sim, name, sizeof name, 30000);
    sim_run(&sim, 20);
    CHECK(file_now().state == BT_FILE_RECEIVING);
    CHECK(bt_file_cancel(stack) == BT_OK && file_now().state == BT_FILE_FAILED && !file_now().buffered);
    sim_run(&sim, 5);
    {
        static const uint8_t device[] = { 0,'C', 0,'O', 0,'M', 0,'1', 0,'.', 0,'t', 0,0 };
        CHECK(bt_file_receive(stack) == BT_OK);
        sim_phone_sends(&sim, device, sizeof device, 10);
        sim_run(&sim, 20);
        CHECK(!strcmp(file_now().name, "_COM1.t") && drain(10, 100) == 10 && file_now().state == BT_FILE_DONE);
        sim_run(&sim, 5);
    }
    CHECK(bt_file_send(stack, &d.addr, "x", 30000) == BT_OK);
    sim_run(&sim, 10);
    CHECK(bt_power(stack, 0) == BT_OK && file_now().state == BT_FILE_FAILED);
    sim_run(&sim, 2);
}

/* Plays `frames` of a square wave of `amplitude` through the headset, ten milliseconds at a time, while it sends the
 * voice packets of the same time (3 ms each) that clock out ours. */
static void talk(uint32_t frames, int amplitude, int mic_level)
{
    static int16_t pcm[2 * 480];
    uint32_t i, done;
    for (i = 0; i < 480; ++i) pcm[2 * i] = pcm[2 * i + 1] = (int16_t)((i / 24) & 1 ? amplitude : -amplitude);
    for (done = 0; done < frames; done += 480) {
        CHECK(bt_audio_write(stack, sim.audio_id ? sim.audio_id : sim.voice_id, pcm, 480) == 480);
        sim_headset_speaks(&sim, 3, mic_level);
        sim_run(&sim, 1);
    }
}

static void pair_handsfree(struct bt_device_info *d)
{
    unsigned i;
    fresh();
    sim.headset = sim.handsfree = 1;
    power_on();
    CHECK(bt_scan(stack, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(find("Headphones", d) && (d->flags & BT_DEV_AUDIO));
    CHECK(bt_pair(stack, &d->addr) == BT_OK);
    for (i = 0; i < 80 && !sim.hf_slc; ++i) sim_run(&sim, 1);
    sim_run(&sim, 2);
}

static void handsfree(void)
{
    struct bt_device_info d;
    uint32_t id, packets;
    unsigned i;
    pair_handsfree(&d);
    /* The host found the headset's channel, opened the session and answered the commands. */
    CHECK(sim.hf_slc && sim.voice_readies == 1 && sim.voice_id && !sim.hf_errors);
    CHECK(sim.hs_started && sim.audio_id == sim.voice_id);
    CHECK(strstr(sim.hf_text, "+BRSF: 0\r\n") && strstr(sim.hf_text, "\"callsetup\",(0-3)"));
    CHECK(strstr(sim.hf_text, "+CIND: 1,0,0,0,5,0,5\r\n"));
    CHECK(!sim.sco_setups);                              /* A2DP plays; no voice link yet */
    id = sim.voice_id;
    play(9600);
    packets = sim.media_packets;
    CHECK(packets > 0 && !sim.sco_setups);
    /* The other commands a headset may send. */
    sim_headset_at(&sim, "AT+VGS=9\r");
    sim_headset_at(&sim, "AT+CHLD=?\r");
    sim_headset_at(&sim, "AT+COPS?\r");
    sim_headset_at(&sim, "ATD123;\r");
    sim_run(&sim, 2);
    CHECK(sim.hf_errors == 2 && strstr(sim.hf_text, "+COPS: 0"));
    {
        char longest[200];                               /* a line longer than the host keeps */
        memset(longest, 'A', sizeof longest - 2);
        longest[sizeof longest - 2] = '\r';
        longest[sizeof longest - 1] = 0;
        sim_headset_at(&sim, longest);
        sim_run(&sim, 2);
        CHECK(sim.hf_errors == 3);
    }

    /* Recording: the music stream is suspended, the voice link opens and carries both ways. */
    CHECK(bt_voice_mic(stack, id + 100u, 1) == BT_E_NOT_FOUND);
    CHECK(bt_voice_mic(stack, id, 1) == BT_OK);
    sim_run(&sim, 3);
    CHECK(sim.sco_setups == 1 && sim.sco_up && sim.pipes_open && !sim.hs_started && sim.audio_stops == 0);
    CHECK(strstr(sim.hf_text, "+CIEV: 2,1\r\n"));
    talk(48000, 12000, 9000);
    CHECK(sim.media_packets == packets);                 /* nothing went to the suspended stream */
    CHECK(sim.sco_packets >= 290 && sim.sco_peak > 9000 && sim.sco_peak < 16000);
    CHECK(sim.mic_frames >= 300u * 24u * 6u && sim.mic_peak > 7000 && sim.mic_peak < 10000);
    CHECK(bt_voice_mic(stack, id, 0) == BT_OK);
    sim_run(&sim, 5);
    CHECK(sim.sco_disconnects == 1 && !sim.sco_up && !sim.pipes_open && strstr(sim.hf_text, "+CIEV: 2,0\r\n"));
    CHECK(sim.hs_started);                               /* the music stream runs again */
    play(9600);
    CHECK(sim.media_packets > packets);

    /* The headset may ask for the voice link itself; left silent it is closed again. */
    sim_headset_asks_voice(&sim);
    sim_run(&sim, 2);
    CHECK(sim.sco_accepts == 1 && sim.sco_up && sim.pipes_open);
    sim_headset_ends_voice(&sim);
    sim_run(&sim, 2);
    CHECK(!sim.pipes_open && sim.hs_started);
    sim_headset_asks_voice(&sim);
    sim_run(&sim, 80);
    CHECK(sim.sco_accepts == 2 && sim.sco_disconnects == 2 && !sim.sco_up && sim.hs_started);

    /* A failed set-up is tried again while a program still records. */
    sim.sco_fail = 1;
    CHECK(bt_voice_mic(stack, id, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(sim.sco_setups == 2 && !sim.sco_up);
    sim.sco_fail = 0;
    sim_run(&sim, 40);
    CHECK(sim.sco_setups == 3 && sim.sco_up && sim.pipes_open);
    CHECK(bt_disconnect(stack, &d.addr) == BT_OK);
    sim_run(&sim, 5);
    CHECK(sim.voice_gones == 1 && !sim.pipes_open);
    CHECK(bt_voice_mic(stack, id, 1) == BT_E_NOT_FOUND);

    /* The headset comes back by itself and opens the session; and one without A2DP plays over the voice link. */
    fresh();
    sim.headset = sim.handsfree = 1;
    power_on();
    CHECK(bt_scan(stack, 1) == BT_OK);
    sim_run(&sim, 2);
    CHECK(find("Headphones", &d) && bt_pair(stack, &d.addr) == BT_OK);
    sim_run(&sim, 6);                                    /* before the host looks for its channel */
    sim_headset_connects_handsfree(&sim);
    for (i = 0; i < 80 && !sim.hf_slc; ++i) sim_run(&sim, 1);
    CHECK(sim.hf_slc && sim.voice_readies == 1 && !sim.hf_refused);

    /* An adapter that cannot carry voice takes the microphone away instead of pretending. */
    pair_handsfree(&d);
    sim.pipes_fail = 1;
    CHECK(bt_voice_mic(stack, sim.voice_id, 1) == BT_OK);
    sim_run(&sim, 5);
    CHECK(sim.voice_gones == 1 && !sim.sco_up && sim.sco_disconnects == 1 && sim.hs_started);
    CHECK(bt_voice_mic(stack, sim.voice_id, 1) == BT_E_NOT_FOUND);
}

int main(void)
{
    stack = malloc(bt_stack_size());
    assert(stack);
    vectors();
    keyboard();
    headphones();
    handsfree();
    files();
    refusals();
    mouse(0);
    mouse(1);
    le_refusals();
    storage();
    free(stack);
    printf("PASS bluetooth stack: %d checks\n", checks);
    return 0;
}
