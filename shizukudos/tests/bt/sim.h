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
    /* The peer is a pair of headphones instead of the keyboard (and there is no mouse). */
    int headset;
    int hs_has_key, hs_configured, hs_started, hs_cids;
    uint16_t hs_cid[2], hs_peer[2];              /* AVDTP signalling and media channels */
    /* The buttons: the AVCTP channel (either end opens it) and the SDP query that precedes it on real headphones. */
    uint16_t hs_avctp_peer, hs_sdp_peer;
    int hs_avctp_open;
    uint32_t hs_responses;                       /* AVCTP responses from the host */
    uint8_t hs_response[80];
    uint32_t hs_response_length;
    uint8_t hs_sdp[200];                         /* attribute lists of the search, reassembled */
    uint32_t hs_sdp_length, hs_sdp_parts;
    int hs_sdp_done;
    uint16_t hs_search_uuid;
    /* A phone instead (with `headset` set: same link and pairing): see sim_phone.h. */
    int phone, ph_reject, ph_silent, ph_initiator, ph_mux, ph_open, ph_cfc, ph_client, ph_file_done;
    uint16_t ph_sdp_peer, ph_rf_peer, ph_host_frame, ph_host_max;
    uint8_t ph_dlci, ph_credits, ph_granted, ph_result;
    uint32_t ph_packets, ph_discs, ph_uas, ph_refused, ph_size, ph_sent, ph_name_length, ph_length, ph_file_length;
    uint32_t ph_in_len, ph_out_len, ph_out_off;
    uint8_t ph_name_utf16[128], ph_in[4200], ph_out[4200], ph_file[40000];
    char ph_name[64];
    /* The headphones' hands-free side (with `headset` set): see sim_handsfree.h. */
    int handsfree, hf_manual, hf_initiator, hf_mux, hf_open, hf_slc, hf_stage, hf_errors, hf_refused;
    uint16_t hf_rf_peer, hf_sdp_peer;
    uint8_t hf_dlci, hf_credits;
    char hf_text[4096], hf_line[256];           /* everything the host said, and the line being read */
    uint32_t hf_text_length, hf_line_length;
    int sco_up, sco_fail, sco_setups, sco_accepts, sco_rejects, sco_disconnects, sco_peak;
    uint32_t sco_packets, sco_phase;
    /* the port's voice callbacks */
    int voice_readies, voice_gones, pipes_open, pipes_fail;
    uint32_t voice_id;
    uint64_t mic_frames;
    int mic_peak;
    uint32_t media_packets, sbc_frames;
    uint16_t media_sequence;
    void (*media)(struct sim *, const uint8_t *sbc, uint32_t length);
    /* Fuzzing: may rewrite or add packets on their way to the stack; the model then tolerates a confused host. */
    int fuzzing;
    void (*mutate)(struct sim *, struct sim_pkt *);
    void *mutate_context;
    /* observations */
    int kb_connected, mouse_connected, encrypted_kb, encrypted_mouse;
    int accepted, rejected, iocap_refused, l2cap_refused;
    int attached, detached, inputs, key_saves, kb_outputs, audio_starts, audio_stops;
    uint32_t audio_id;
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

extern const uint8_t SIM_HEADSET[6], SIM_KB[6], SIM_MOUSE[6], SIM_LOCAL[6], SIM_MOUSE_IRK[16], SIM_MOUSE_IDENTITY[6];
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
/* The headphones end the stream (SUSPEND), as when they are taken off. */
void sim_headset_suspends(struct sim *);
/* The headphones look up the remote-control service, and open the channel for their buttons. */
void sim_headset_searches(struct sim *);
void sim_headset_opens_buttons(struct sim *);
void sim_headset_command(struct sim *, const uint8_t *frame, uint16_t length);
/* AV/C pass-through: operation 0x44 play, 0x46 pause, 0x4B next; 0x80 set means released. */
void sim_headset_button(struct sim *, uint8_t operation);
/* The phone sends `size` bytes of sim_pattern under a name (UTF-16BE with terminator); and looks up our record. */
void sim_phone_sends(struct sim *, const uint8_t *name_utf16, uint32_t name_length, uint32_t size);
void sim_phone_searches(struct sim *);
uint8_t sim_pattern(uint32_t i);
#define SIM_SCO_HANDLE 0x0003
/* Hands-free: the headset sends an AT command (with its carriage return), connects or asks for the voice link itself,
 * ends it, and sends `packets` voice packets of a tone. */
void sim_headset_at(struct sim *, const char *text);
void sim_headset_connects_handsfree(struct sim *);
void sim_headset_asks_voice(struct sim *);
void sim_headset_ends_voice(struct sim *);
void sim_headset_speaks(struct sim *, unsigned packets, int amplitude);
#endif
