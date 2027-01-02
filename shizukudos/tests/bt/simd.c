/* SPDX-License-Identifier: GPL-2.0-only
 * The simulated controller and keyboard or headphones of sim.c as a filter, for the guest test (../run_k64_bluetooth.py), which
 * puts it behind an emulated USB adapter. Frames on stdin and stdout: type, length (16 bit little endian), bytes.
 * Type 1 and 2 are HCI command and ACL packets from the host, 4 and 2 events and ACL data towards it, and 0xf0 on
 * stdin makes the keyboard send one input report with the given key code, 0xf1 presses and releases the button with the
 * given AV/C operation on the headphones, 0xf2 makes the phone send a file of 30000 bytes, 0xf3 makes the headset's
 * microphone send the given number of voice packets (type 3, both ways, is voice). Without arguments the peer is the
 * keyboard. With a file name it is the headphones, and the SBC frames they receive are appended to that file; a second
 * argument "handsfree" gives them a microphone and appends the voice samples they receive to the file name plus ".sco".
 * With a second argument "phone" the peer is a phone, and the file it receives is written to the first. */
#include <unistd.h>
#include "sim.h"

static struct sim sim;
static FILE *media_file, *voice_file;

static void media(struct sim *m, const uint8_t *sbc, uint32_t length)
{
    (void)m;
    if (fwrite(sbc, 1, length, media_file) != length || fflush(media_file)) exit(1);
}

static int exact(int fd, void *buf, size_t n, int out)
{
    uint8_t *p = buf;
    while (n) {
        const ssize_t k = out ? write(fd, p, n) : read(fd, p, n);
        if (k <= 0) return 0;
        p += k; n -= (size_t)k;
    }
    return 1;
}

int main(int argc, char **argv)
{
    static uint8_t data[4096];
    struct bt_stack *unused = calloc(1, bt_stack_size());
    if (!unused) return 1;
    sim_init(&sim, unused);
    if (argc > 1) {
        media_file = fopen(argv[1], "wb");
        if (!media_file) return 1;
        sim.headset = 1;
        sim.media = media;
        sim.phone = argc > 2 && !strcmp(argv[2], "phone");
        if (argc > 2 && !strcmp(argv[2], "handsfree")) {
            char path[4096];
            if (snprintf(path, sizeof path, "%s.sco", argv[1]) >= (int)sizeof path) return 1;
            voice_file = fopen(path, "wb");
            if (!voice_file) return 1;
            sim.handsfree = sim.pipes_open = 1;
        }
    }
    for (;;) {
        uint8_t head[3];
        uint16_t n;
        if (!exact(0, head, 3, 0)) return 0;
        n = (uint16_t)(head[1] | (head[2] << 8));
        if (n > sizeof data || !exact(0, data, n, 0)) return 1;
        if (head[0] == 0xf0) { if (n) sim_keyboard_types(&sim, data[0]); }
        else if (head[0] == 0xf1) {
            if (n) { sim_headset_button(&sim, data[0]); sim_headset_button(&sim, (uint8_t)(data[0] | 0x80)); }
        }
        else if (head[0] == 0xf2) {
            static const uint8_t name[] = { 0,'h', 0,'e', 0,'l', 0,'l', 0,'o', 0,'.', 0,'b', 0,'i', 0,'n', 0,0 };
            sim_phone_sends(&sim, name, sizeof name, 30000);
        }
        else if (head[0] == 0xf3) { if (n) sim_headset_speaks(&sim, data[0], 10000); }
        else if (head[0] == 3) {
            /* A packet still on its way when the link closed is lost on a real controller too. */
            if (sim.sco_up && n >= 3) {
                if (voice_file && (fwrite(data + 3, 1, n - 3u, voice_file) != n - 3u || fflush(voice_file))) return 1;
                sim_send_from_host(&sim, 3, data, n);
            }
        }
        else sim_send_from_host(&sim, head[0], data, n);
        if (sim.phone && sim.ph_file_done) {
            media(&sim, sim.ph_file, sim.ph_file_length);
            sim.ph_file_done = 0;
        }
        while (sim.count) {
            const struct sim_pkt *k = &sim.q[sim.head];
            uint8_t h[3] = { k->type, (uint8_t)k->n, (uint8_t)(k->n >> 8) };
            if (!exact(1, h, 3, 1) || !exact(1, (void *)k->data, k->n, 1)) return 1;
            sim.head = (sim.head + 1) % SIM_QUEUE;
            --sim.count;
        }
    }
}
