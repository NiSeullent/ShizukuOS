/* SPDX-License-Identifier: GPL-2.0-only
 * A simulated Bluetooth controller with two remote devices (a BR/EDR keyboard and an LE mouse) for the host tests of
 * win64/apps/bthsvc. It is a test model written from the specifications, not evidence about any real hardware. */
#ifndef SHZ_BT_SIM_H
#define SHZ_BT_SIM_H
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../win64/apps/bthsvc/bt_int.h"

#define SIM_QUEUE 512
struct sim_pkt { uint8_t type; uint16_t n; uint8_t data[1100]; };

struct sim {
    struct bt_stack *stack;
    struct sim_pkt q[SIM_QUEUE];
    unsigned head, count;
    uint64_t ms;
    uint32_t rng;
    /* behaviour switches */
    int legacy_le, key_size, debug_key, reflect_key, keyboard_forgot;
    /* Fuzzing: may rewrite or add packets on their way to the stack; the model then tolerates a confused host. */
    int fuzzing;
    void (*mutate)(struct sim *, struct sim_pkt *);
    void *mutate_context;
    /* observations */
    int kb_connected, mouse_connected, encrypted_kb, encrypted_mouse;
    int accepted, rejected, iocap_refused, l2cap_refused;
    int attached, detached, inputs, key_saves, kb_outputs;
    uint8_t kb_output[2];
    uint32_t last_passkey, attach_id;
    uint8_t last_report[64];
    uint32_t last_report_len, hid_desc_len;
    uint8_t blob[BT_KEYS_MAX];
    size_t blob_len;
    uint8_t kb_key[16];
    int kb_has_key;
    /* LE peer state */
    uint8_t m_ltk[16], m_rand_dist[8], preq[7], pres[7], tk[16], mrand[16], srand[16], mconfirm[16];
    uint16_t m_ediv;
    int m_bonded, sc_active, passkey_mode, round, scan_on, ccc_on;
    uint8_t pk_host[64], pk_peer[64], dhkey[32], mackey[16], sc_ltk[16], na[16], nb[16];
    uint16_t peer_cid[8], host_cid[8], psm[8];
};

extern const uint8_t SIM_KB[6], SIM_MOUSE[6], SIM_LOCAL[6], SIM_MOUSE_IRK[16], SIM_MOUSE_IDENTITY[6];
void sim_init(struct sim *, struct bt_stack *);
void sim_send_from_host(struct sim *, uint8_t type, const uint8_t *p, uint32_t n);
/* Delivers everything queued; advances the clock a little and ticks the stack. */
void sim_run(struct sim *, unsigned rounds);
void sim_event(struct sim *, uint8_t code, const void *p, uint8_t n);
void sim_keyboard_types(struct sim *, uint8_t keycode);
void sim_keyboard_reconnects(struct sim *);
void sim_keyboard_disconnects(struct sim *);
void sim_mouse_moves(struct sim *, int dx, int dy);
void sim_mouse_advertises(struct sim *);
void sim_mouse_disconnects(struct sim *);
#endif
