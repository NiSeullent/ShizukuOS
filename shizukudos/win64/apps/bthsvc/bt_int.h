/* SPDX-License-Identifier: GPL-2.0-only -- internal state of the ShizukuOS Bluetooth host stack. */
#ifndef SHZ_BT_INT_H
#define SHZ_BT_INT_H
#include <string.h>
#include "bt.h"
#include "bt_sbc.h"

#define BT_MAX_LINKS 8
#define BT_MAX_CHANNELS 32
#define BT_CMDQ 24
#define BT_TXQ 24
#define BT_TX_PDU 1100                        /* largest L2CAP PDU we send, header included */
#define BT_RX_PDU 2048                        /* largest L2CAP PDU we accept, header included */
#define BT_L2CAP_MTU 1024                     /* incoming MTU advertised on every dynamic channel */
#define BT_SDP_MAX 4096
#define BT_PAIR_TIMEOUT_MS 40000u
#define BT_PROMPT_TIMEOUT_MS 30000u
#define BT_CONNECT_TIMEOUT_MS 20000u

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint16_t rd16be(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32be(const uint8_t *p) { return ((uint32_t)rd16be(p) << 16) | rd16be(p + 2); }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void wr16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* ---- stored per-device secrets */
struct bt_bond {
    uint8_t has_link_key, link_key_type, has_ltk, has_irk, sc, key_size, pad[2];
    uint8_t link_key[16];
    uint8_t ltk[16], rand[8], irk[16];
    uint16_t ediv, vendor, product;
};

enum { DEV_IDLE = 0, DEV_CONNECTING, DEV_CONNECTED };

struct bt_dev {
    uint8_t used, phase, want_connect, pairing, user_disconnected, legacy_pin;
    struct bt_addr addr;                      /* identity address */
    struct bt_addr rpa;                       /* LE: address last advertised */
    uint8_t rpa_valid, page_scan_mode, name_requested;
    uint16_t clock_offset;
    uint32_t cod;
    uint16_t appearance;
    int8_t rssi;
    uint8_t profiles;                         /* BT_DEV_HID | BT_DEV_AUDIO etc (low byte of flags >> 4) */
    uint32_t flags;                           /* BT_DEV_SEEN and class bits */
    int last_error;
    uint64_t seen_ms, retry_ms, deadline;
    char name[BT_NAME_MAX];
    struct bt_bond bond;
};

enum { SMP_IDLE = 0, SMP_WAIT_RSP, SMP_WAIT_PUBKEY_LOCAL, SMP_WAIT_PUBKEY_PEER, SMP_WAIT_CONFIRM,
       SMP_WAIT_USER, SMP_WAIT_RANDOM, SMP_WAIT_DHKEY, SMP_WAIT_CHECK, SMP_WAIT_ENCRYPT, SMP_WAIT_KEYS, SMP_DONE };

struct bt_smp {
    uint8_t state, method, sc, passkey_round, have_dhkey, have_passkey, confirm_sent, peer_keys, got_keys;
    uint8_t preq[7], pres[7];
    uint8_t tk[16];                           /* legacy TK, or passkey for SC */
    uint8_t local_rand[16], peer_rand[16], peer_confirm[16];
    uint8_t local_pk[64], peer_pk[64], dhkey[32];
    uint8_t mackey[16], ltk[16], peer_check[16];
    uint8_t have_peer_check, user_ok, got_random;
    uint32_t passkey;
    uint64_t deadline;
};

/* GATT client discovery (HID over GATT) */
#define BT_GATT_REPORTS 24
struct bt_report_char { uint16_t value, end, ccc, ref; uint8_t id, type, props; };
enum { GATT_IDLE = 0, GATT_MTU, GATT_SERVICES, GATT_CHARS, GATT_DESCS, GATT_REFS, GATT_MAP, GATT_PNP, GATT_NOTIFY, GATT_READY };
struct bt_gatt {
    uint8_t state, report_count, cursor, dis_found, pending;
    uint16_t mtu, hid_start, hid_end, dis_start, dis_end, next, map_handle, pnp_handle, last_decl;
    struct bt_report_char report[BT_GATT_REPORTS];
    uint64_t deadline;
};

struct bt_link {
    uint8_t used, le, initiator, encrypted, key_size_ok, auth_requested, closing, hid_attached;
    uint8_t peer_addr_type, own_addr_type;
    uint16_t handle;
    struct bt_dev *dev;
    struct bt_addr peer;                      /* on-air address */
    uint32_t id;                              /* never reused; names the HID device */
    uint64_t opened_ms, deadline;
    uint16_t rx_len, rx_need;
    uint8_t rx[BT_RX_PDU];
    uint16_t in_flight;
    uint8_t remote_io, authenticated;
    uint16_t hid_length;
    uint8_t hid_desc[BT_HID_DESC_MAX];         /* classic: SDP record; LE: report map */
    struct bt_smp smp;
    struct bt_gatt gatt;
    uint64_t audio_at;                        /* classic audio device: when to set up its stream */
    uint64_t hfp_at;                          /* and when to set up hands-free */
    uint64_t avrcp_at;                        /* when to open the buttons' channel */
    uint8_t avrcp_attached, avrcp_keys;       /* the virtual consumer device and the keys held on it */
};

enum { CH_FREE = 0, CH_WAIT_CONNECT, CH_WAIT_SECURITY, CH_CONFIG, CH_OPEN, CH_WAIT_DISCONNECT };
enum { OWN_NONE = 0, OWN_SDP_CLIENT, OWN_SDP_SERVER, OWN_HID_CONTROL, OWN_HID_INTERRUPT, OWN_AVDTP_SIGNAL, OWN_AVDTP_MEDIA,
       OWN_AVCTP, OWN_RFCOMM };
#define PSM_AVCTP 0x0017
#define PSM_RFCOMM 0x0003
#define BT_OPP_CHANNEL 9u                     /* our RFCOMM server channel for received files (see the SDP record) */
#define BT_HFP_CHANNEL 3u                     /* and for headsets (the hands-free audio gateway) */
#define BT_OBEX_MAX 4096u
#define BT_FILE_BUFFER (3u * BT_OBEX_MAX)
struct bt_chan {
    uint8_t state, owner, local_done, remote_done, ident, initiator;
    uint16_t scid, dcid, psm, remote_mtu;
    struct bt_link *link;
    uint64_t deadline;
};

struct bt_sdp {
    struct bt_link *link;
    uint16_t tid, uuid;
    uint32_t length;
    uint8_t stage;                            /* 0 idle, 1 HID, 2 PnP, 3 file transfer, 4 hands-free record */
    uint8_t cont[17];
    uint8_t data[BT_SDP_MAX];
    uint32_t hid_length;
    uint8_t hid_desc[BT_HID_DESC_MAX];
};

enum { A2DP_IDLE = 0, A2DP_CONFIGURED, A2DP_MEDIA, A2DP_SUSPENDED, A2DP_STREAMING };
struct bt_a2dp {
    struct bt_link *link;                     /* NULL: no audio device */
    uint8_t state, pending, label, remote_seid, sep[8], sep_count, sep_next, bitpool, frames;
    uint16_t sequence, fill;
    uint32_t timestamp, packet_length, dropped;
    uint8_t held;                             /* suspended by us while the headset's voice link is in use */
    uint64_t deadline;
    struct bt_sbc sbc;
    int16_t pcm[2 * BT_SBC_SAMPLES];
    uint8_t packet[BT_TX_PDU - 4];
};

enum { DLC_CLOSED = 0, DLC_PN, DLC_SABM, DLC_MSC, DLC_OPEN };
enum { RF_NONE = 0, RF_OPP, RF_HFP };         /* what a session's data channel carries */
#define BT_RFCOMM_SESSIONS 2                  /* one for a file, one for a headset */
struct bt_rfcomm {
    struct bt_link *link;                     /* NULL: no session */
    uint8_t initiator, mux, dlci, dlc, cfc, tx_credits, rx_credits, service;
    uint16_t frame_size;
};

/* Hands-free (we are the audio gateway) */
#define BT_HFP_LINE 96u                       /* longest AT command taken */
#define BT_HFP_REPLY 512u
#define BT_VOICE_RING 480u                    /* 60 ms of 8 kHz voice waiting for the radio */
#define BT_VOICE_TAPS 48u
enum { SCO_NONE = 0, SCO_SETUP, SCO_UP, SCO_CLOSING };
struct bt_hfp {
    struct bt_link *link;                     /* NULL: no headset */
    uint8_t slc, mic, sco, output, overlong, no_voice, query_failed;
    uint16_t sco_handle, line_length, reply_head, reply_count;
    char line[BT_HFP_LINE];
    uint8_t reply[BT_HFP_REPLY];
    uint64_t output_at, quiet_at, deadline;
    int16_t ring[BT_VOICE_RING];
    uint16_t ring_head, ring_count;
    int16_t down[BT_VOICE_TAPS];              /* the decimator's history of what is played */
    uint8_t down_at, down_phase;
    int16_t up[8];                            /* the interpolator's history of the microphone */
};

struct bt_opp {
    uint8_t state, sending, step, waiting, final, started, reply_due;
    int error;
    uint32_t id, sent;
    struct bt_addr peer;
    uint64_t size, done, deadline;
    uint16_t peer_max, tx_length, tx_offset, rx_length;
    uint32_t head, count;
    char name[BT_FILE_NAME];
    uint8_t tx[BT_OBEX_MAX], rx[BT_OBEX_MAX], data[BT_FILE_BUFFER];
};

struct bt_cmd { uint16_t opcode, length; uint8_t data[3 + 255]; };
struct bt_tx { uint16_t handle, length, offset; uint8_t le; uint8_t data[BT_TX_PDU]; };

struct bt_stack {
    struct bt_port port;
    struct bt_adapter_info adapter;
    char local_name[BT_NAME_MAX];
    uint8_t want_on, init_step, scanning, discoverable, inquiry_active, le_scan_active, le_connecting;
    uint8_t features[8], le_features[8], commands[64];
    uint16_t acl_mtu, acl_credits, le_mtu, le_credits, le_shared;
    struct bt_cmd cmdq[BT_CMDQ];
    uint8_t cmd_head, cmd_count, cmd_credits, cmd_waiting;
    uint16_t cmd_waiting_opcode;
    uint64_t cmd_deadline, scan_deadline, le_connect_deadline;
    struct bt_tx txq[BT_TXQ];
    uint8_t tx_head, tx_count;
    struct bt_dev dev[BT_MAX_DEVICES];
    struct bt_link link[BT_MAX_LINKS];
    struct bt_chan chan[BT_MAX_CHANNELS];
    struct bt_sdp sdp;
    struct bt_a2dp a2dp;
    struct bt_rfcomm rfcomm[BT_RFCOMM_SESSIONS];
    struct bt_hfp hfp;
    struct bt_opp opp;
    struct bt_prompt prompt;
    uint64_t prompt_deadline;
    uint32_t next_id, next_serial;
    uint8_t next_ident;
    struct bt_dev *le_target;                 /* LE_Create_Connection in progress */
    struct bt_dev *name_target;
};

/* bt_hci.c */
void bt_cmd(struct bt_stack *, uint16_t opcode, const void *params, uint8_t length);
void bt_cmd_bdaddr(struct bt_stack *, uint16_t opcode, const uint8_t addr[6]);
int  bt_acl_send(struct bt_stack *, struct bt_link *, uint16_t cid, const void *data, uint16_t length);
void bt_changed(struct bt_stack *);
struct bt_dev *bt_dev_find(struct bt_stack *, const uint8_t addr[6], int le, int type);
struct bt_dev *bt_dev_get(struct bt_stack *, const uint8_t addr[6], int le, int type);
struct bt_link *bt_link_by_handle(struct bt_stack *, uint16_t handle);
struct bt_link *bt_link_of(struct bt_stack *, const struct bt_dev *);
void bt_link_drop(struct bt_stack *, struct bt_link *, uint8_t reason);   /* asks the controller to disconnect */
void bt_fail(struct bt_stack *, struct bt_dev *, int error);
void bt_prompt_set(struct bt_stack *, uint32_t kind, const struct bt_dev *, uint32_t number);
void bt_prompt_clear(struct bt_stack *, const struct bt_dev *);
void bt_paired(struct bt_stack *, struct bt_dev *);                       /* a bond is complete */
void bt_scan_update(struct bt_stack *);
/* bt_l2cap.c */
void bt_l2cap_receive(struct bt_stack *, struct bt_link *, const uint8_t *pdu, uint16_t length);
struct bt_chan *bt_l2cap_connect(struct bt_stack *, struct bt_link *, uint16_t psm, uint8_t owner);
void bt_l2cap_disconnect(struct bt_stack *, struct bt_chan *);
int  bt_l2cap_send(struct bt_stack *, struct bt_chan *, const void *data, uint16_t length);
void bt_l2cap_link_down(struct bt_stack *, struct bt_link *);
void bt_l2cap_security_changed(struct bt_stack *, struct bt_link *);
void bt_l2cap_tick(struct bt_stack *);
struct bt_chan *bt_chan_find(struct bt_stack *, struct bt_link *, uint8_t owner);
/* bt_sdp.c */
void bt_sdp_start(struct bt_stack *, struct bt_link *);
void bt_sdp_open(struct bt_stack *, struct bt_chan *);
void bt_sdp_data(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
void bt_sdp_closed(struct bt_stack *, struct bt_chan *);
void bt_sdp_query_opp(struct bt_stack *, struct bt_link *);
void bt_sdp_query_hfp(struct bt_stack *, struct bt_link *);
void bt_sdp_server_data(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
/* bt_classic.c */
void bt_classic_event(struct bt_stack *, uint8_t code, const uint8_t *, uint8_t);
void bt_classic_command(struct bt_stack *, uint16_t opcode, const uint8_t *, uint8_t);
uint32_t bt_class_flags(uint32_t cod, uint16_t appearance);
void bt_classic_secure(struct bt_stack *, struct bt_link *);
void bt_classic_sdp_done(struct bt_stack *, struct bt_link *, int ok);
int  bt_classic_connect(struct bt_stack *, struct bt_dev *);
void bt_hid_opened(struct bt_stack *, struct bt_chan *);
void bt_hid_data(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
void bt_hid_closed(struct bt_stack *, struct bt_chan *);
/* bt_a2dp.c */
int  bt_a2dp_accept(struct bt_stack *, struct bt_link *);                  /* 0: audio is busy with another device */
void bt_a2dp_link_ready(struct bt_stack *, struct bt_link *);
void bt_a2dp_opened(struct bt_stack *, struct bt_chan *);
void bt_a2dp_signal(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
void bt_a2dp_closed(struct bt_stack *, struct bt_chan *);
void bt_a2dp_tick(struct bt_stack *);
void bt_a2dp_hold(struct bt_stack *, const struct bt_link *);              /* make room for the voice link */
void bt_a2dp_release(struct bt_stack *);
/* bt_avrcp.c */
void bt_avrcp_expect(struct bt_stack *, struct bt_link *);
void bt_avrcp_opened(struct bt_stack *, struct bt_chan *);
void bt_avrcp_data(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
void bt_avrcp_closed(struct bt_stack *, struct bt_chan *);
void bt_avrcp_tick(struct bt_stack *);
/* bt_rfcomm.c */
int  bt_rfcomm_open(struct bt_stack *, struct bt_link *, uint8_t server_channel, uint8_t service);
struct bt_rfcomm *bt_rfcomm_of(struct bt_stack *, uint8_t service);
int  bt_rfcomm_accept(struct bt_stack *, struct bt_link *);
void bt_rfcomm_opened(struct bt_stack *, struct bt_chan *);
void bt_rfcomm_data(struct bt_stack *, struct bt_chan *, const uint8_t *, uint16_t);
void bt_rfcomm_closed(struct bt_stack *, struct bt_chan *);
void bt_rfcomm_close(struct bt_stack *, uint8_t service);
uint16_t bt_rfcomm_write(struct bt_stack *, uint8_t service, const uint8_t *, uint16_t);
/* bt_hfp.c */
void bt_hfp_link_ready(struct bt_stack *, struct bt_link *);
int  bt_hfp_wants(struct bt_stack *, const struct bt_link *);              /* may this device be the headset? */
int  bt_hfp_claim(struct bt_stack *, struct bt_link *);
void bt_hfp_channel(struct bt_stack *, struct bt_link *, uint8_t server_channel);
void bt_hfp_up(struct bt_stack *);
void bt_hfp_down(struct bt_stack *);
void bt_hfp_receive(struct bt_stack *, const uint8_t *, uint16_t);
void bt_hfp_pump(struct bt_stack *);
void bt_hfp_event(struct bt_stack *, uint8_t code, const uint8_t *, uint8_t);
void bt_hfp_command_failed(struct bt_stack *);
int  bt_hfp_disconnected(struct bt_stack *, uint16_t handle);              /* 1: it was the voice link */
void bt_hfp_link_down(struct bt_stack *, const struct bt_link *);
void bt_hfp_sco(struct bt_stack *, const uint8_t *, uint32_t);
int  bt_hfp_takes_audio(const struct bt_stack *, uint32_t id);
uint32_t bt_hfp_audio_write(struct bt_stack *, const int16_t *pcm, uint32_t frames);
void bt_hfp_reset(struct bt_stack *);
void bt_hfp_tick(struct bt_stack *);
/* bt_obex.c */
int  bt_obex_listening(const struct bt_stack *);
void bt_obex_up(struct bt_stack *);
void bt_obex_down(struct bt_stack *);
void bt_obex_receive(struct bt_stack *, const uint8_t *, uint16_t);
void bt_obex_channel(struct bt_stack *, struct bt_link *, uint8_t server_channel);
void bt_obex_pump(struct bt_stack *);
void bt_obex_tick(struct bt_stack *);
/* bt_le.c */
void bt_le_event(struct bt_stack *, const uint8_t *, uint8_t);
int  bt_le_connect(struct bt_stack *, struct bt_dev *);
void bt_le_encryption(struct bt_stack *, struct bt_link *, int ok);
void bt_le_smp(struct bt_stack *, struct bt_link *, const uint8_t *, uint16_t);
void bt_le_att(struct bt_stack *, struct bt_link *, const uint8_t *, uint16_t);
void bt_le_answer(struct bt_stack *, struct bt_link *, int accept, uint32_t passkey);
void bt_le_tick(struct bt_stack *);
void bt_le_link_down(struct bt_stack *, struct bt_link *);
/* bt_crypto.c : all byte arrays least-significant octet first, as on the air */
void bt_aes128(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);      /* FIPS-197 byte order */
void bt_aes_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]); /* RFC 4493 order */
void bt_smp_c1(const uint8_t k[16], const uint8_t r[16], const uint8_t preq[7], const uint8_t pres[7], uint8_t iat,
               const uint8_t ia[6], uint8_t rat, const uint8_t ra[6], uint8_t out[16]);
void bt_smp_s1(const uint8_t k[16], const uint8_t r1[16], const uint8_t r2[16], uint8_t out[16]);
void bt_smp_ah(const uint8_t irk[16], const uint8_t r[3], uint8_t out[3]);
void bt_smp_f4(const uint8_t u[32], const uint8_t v[32], const uint8_t x[16], uint8_t z, uint8_t out[16]);
void bt_smp_f5(const uint8_t w[32], const uint8_t n1[16], const uint8_t n2[16], const uint8_t a1[7],
               const uint8_t a2[7], uint8_t mackey[16], uint8_t ltk[16]);
void bt_smp_f6(const uint8_t w[16], const uint8_t n1[16], const uint8_t n2[16], const uint8_t r[16],
               const uint8_t iocap[3], const uint8_t a1[7], const uint8_t a2[7], uint8_t out[16]);
uint32_t bt_smp_g2(const uint8_t u[32], const uint8_t v[32], const uint8_t x[16], const uint8_t y[16]);
#endif
