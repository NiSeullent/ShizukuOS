/* SPDX-License-Identifier: GPL-2.0-only
 * Fuzzer of the Bluetooth stack: the simulated devices run a real pairing while the input rewrites, truncates, repeats
 * and invents the packets the stack receives, so the mutations reach every protocol state.
 *   clang -fsanitize=fuzzer,address,undefined fuzz.c sim.c ../../win64/apps/bthsvc/bt_*.c
 * or, without libFuzzer, -DFUZZ_STANDALONE runs a fixed pseudo-random campaign. */
#include "sim.h"

struct feed { const uint8_t *p; size_t n, at; unsigned skip; };

static unsigned take(struct feed *f) { return f->at < f->n ? f->p[f->at++] : 0; }

static void mutate(struct sim *m, struct sim_pkt *k)
{
    struct feed *f = m->mutate_context;
    unsigned op;
    if (f->at >= f->n) return;
    if (f->skip) { --f->skip; return; }
    op = take(f);
    f->skip = take(f) & 15;
    switch (op % 8) {
    case 0: if (k->n) k->data[take(f) % k->n] ^= (uint8_t)take(f); break;
    case 1: if (k->n) k->n = (uint16_t)(take(f) % k->n); break;                         /* truncate */
    case 2: {                                                                           /* extend */
        unsigned add = take(f);
        while (add-- && k->n < sizeof k->data) k->data[k->n++] = (uint8_t)take(f);
        break;
    }
    case 3: {                                                                           /* overwrite a run */
        unsigned at = k->n ? take(f) % k->n : 0, len = take(f) & 31;
        while (len-- && at < k->n) k->data[at++] = (uint8_t)take(f);
        break;
    }
    case 4: {                                                                           /* invent an event */
        uint8_t b[64];
        unsigned i, len = take(f) % sizeof b;
        static const uint8_t codes[] = { 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x0e,0x0f,0x13,0x16,0x17,0x18,0x22,0x2f,
                                         0x30,0x31,0x32,0x33,0x34,0x36,0x3b,0x3e };
        const uint8_t code = codes[take(f) % sizeof codes];
        for (i = 0; i < len; ++i) b[i] = (uint8_t)take(f);
        if (len >= 6 && (take(f) & 1)) memcpy(b, SIM_KB, 6);
        sim_event(m, code, b, (uint8_t)len);
        break;
    }
    case 5: if (k->type == BT_PKT_ACL && k->n > 8) {                                    /* keep headers, change payload */
        unsigned at = 8 + take(f) % (k->n - 8u);
        k->data[at] = (uint8_t)take(f);
    } break;
    case 6: if (m->count < SIM_QUEUE - 1) m->q[(m->head + m->count++) % SIM_QUEUE] = *k; break;   /* duplicate */
    default: k->n = 0; break;                                                           /* lose it */
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct sim sim;
    struct bt_stack *stack = malloc(bt_stack_size());
    struct feed f = { data, size, 0, 0 };
    struct bt_device_info d;
    unsigned scenario, i, round;
    assert(stack);
    sim_init(&sim, stack);
    sim.fuzzing = 1;
    scenario = take(&f);
    sim.legacy_le = scenario & 1;
    sim.headset = !!(scenario & 16);                     /* headphones instead of the keyboard: the AVDTP parsers */
    sim.phone = !!(scenario & 64) && sim.headset;        /* a phone on that link: RFCOMM and OBEX */
    sim.handsfree = !!(scenario & 128) && sim.headset && !sim.phone;     /* or a microphone: RFCOMM, AT, voice */
    sim.mutate = mutate;
    sim.mutate_context = &f;
    f.skip = take(&f) & 63;
    if (scenario & 8) {                                   /* stored keys from an untrusted blob */
        uint8_t blob[8 + 152 * 2] = { 'S', 'H', 'Z', 'B', 1, 0, 2, 0 };
        for (i = 8; i < sizeof blob; ++i) blob[i] = (uint8_t)take(&f);
        (void)bt_keys_import(stack, blob, sizeof blob);
    }
    bt_power(stack, 1);
    sim_run(&sim, 3);
    if (scenario & 2) bt_set_discoverable(stack, 1);
    bt_scan(stack, 1);
    sim_run(&sim, 2);
    sim_mouse_advertises(&sim);
    sim_run(&sim, 2);
    for (i = 0; bt_get_device(stack, i, &d) == BT_OK; ++i)
        if ((d.addr.type != BT_ADDR_BREDR) == !!(scenario & 4)) { bt_pair(stack, &d.addr); break; }
    for (round = 0; round < 30; ++round) {
        struct bt_prompt p;
        sim_run(&sim, 1);
        bt_get_prompt(stack, &p);
        if (sim.headset && sim.audio_id) {
            static const int16_t pcm[2 * 160];
            (void)bt_audio_write(stack, sim.audio_id, pcm, 160);
            if (round == 16) sim_headset_suspends(&sim);
        }
        if (sim.phone && round >= 8) {
            static const uint8_t name[] = { 0,'a', 0,'/', 0,'b', 0,0 };
            uint8_t piece[700];
            if (round == 8) {
                if (scenario & 32) { (void)bt_file_receive(stack); sim_phone_sends(&sim, name, sizeof name, 9000); }
                else if (bt_get_device(stack, 0, &d) == BT_OK) (void)bt_file_send(stack, &d.addr, "f", 9000);
            }
            memset(piece, (int)round, sizeof piece);
            for (i = 0; i < 8; ++i) {
                (void)bt_file_write(stack, piece, sizeof piece);
                (void)bt_file_read(stack, piece, sizeof piece);
                sim_run(&sim, 1);
            }
        }
        if (sim.handsfree && round >= 6) {
            static const char *const commands[] = { "AT+BRSF=1\r", "AT+CIND=?\r", "AT+CIND?\r", "AT+CMER=3,0,0,1\r",
                                                    "AT+CHLD=?\r", "AT+CKPD=200\r", "\r\r", "AT" };
            const unsigned op = take(&f);
            if (round == 12 && (op & 128)) sim_headset_connects_handsfree(&sim);
            switch (op % 8) {
            case 0: sim_headset_at(&sim, commands[take(&f) % 8]); break;
            case 1: {
                char text[64];
                unsigned j, length = take(&f) % (sizeof text - 1);
                for (j = 0; j < length; ++j) text[j] = (char)take(&f);
                text[length] = 0;
                sim_headset_at(&sim, text);
                break;
            }
            case 2: if (sim.voice_id) (void)bt_voice_mic(stack, sim.voice_id, take(&f) & 1); break;
            case 3: sim_headset_asks_voice(&sim); break;
            case 4: sim_headset_ends_voice(&sim); break;
            case 5: sim.pipes_fail = !(take(&f) & 15); sim.sco_fail = take(&f) & 1; break;
            default: sim_headset_speaks(&sim, 1 + (take(&f) & 3), 3000); break;
            }
        }
        if (sim.headset) {
            if (round == 6 && (scenario & 32)) { sim_headset_searches(&sim); sim_headset_opens_buttons(&sim); }
            if (round >= 18 && round < 24 && sim.hs_avctp_open) {
                uint8_t frame[24];
                unsigned j, length = take(&f) % sizeof frame;
                for (j = 0; j < length; ++j) frame[j] = (uint8_t)take(&f);
                if (round & 1) sim_headset_button(&sim, (uint8_t)take(&f));
                else sim_headset_command(&sim, frame, (uint16_t)length);
            }
        }
        if (p.kind && (round & 3) == 3) bt_answer(stack, p.serial, take(&f) & 1, take(&f));
        if (round == 14) { sim_keyboard_types(&sim, 4); sim_mouse_moves(&sim, 1, 1); }
        if (round == 18) { sim_keyboard_disconnects(&sim); sim_mouse_disconnects(&sim); }
        if (round == 20) { sim_keyboard_reconnects(&sim); sim_mouse_advertises(&sim); }
        if (round == 26 && bt_get_device(stack, 0, &d) == BT_OK) {
            if (take(&f) & 1) bt_disconnect(stack, &d.addr); else bt_forget(stack, &d.addr);
        }
    }
    bt_power(stack, 0);
    sim_run(&sim, 2);
    free(stack);
    return 0;
}

#ifdef FUZZ_STANDALONE
int main(int argc, char **argv)
{
    const unsigned long iterations = argc > 1 ? strtoul(argv[1], 0, 10) : 2000;
    unsigned long i;
    uint32_t r = 12345;
    static uint8_t in[512];
    for (i = 0; i < iterations; ++i) {
        unsigned j;
        for (j = 0; j < sizeof in; ++j) { r = r * 1103515245u + 12345u; in[j] = (uint8_t)(r >> 16); }
        LLVMFuzzerTestOneInput(in, sizeof in);
    }
    printf("PASS bluetooth fuzz: %lu mutated sessions\n", iterations);
    return 0;
}
#endif
