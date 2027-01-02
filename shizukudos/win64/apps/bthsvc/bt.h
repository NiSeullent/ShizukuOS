/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Bluetooth host stack: portable core used by the BTHSVC service and the host tests.
 *
 * Original implementation written against the Bluetooth Core, HID, HOGP, SDP and SMP specifications. No OS calls: the
 * owner feeds HCI packets in with bt_receive(), calls bt_tick() regularly and provides the bt_port callbacks. Single
 * threaded; every entry point must be called from the same thread. No dynamic memory.
 *
 * All radio input is untrusted. Every parser checks lengths before reading; incoming profile connections are only
 * accepted from bonded devices over an encrypted link with a key of at least BT_MIN_KEY_SIZE bytes. */
#ifndef SHZ_BT_H
#define SHZ_BT_H
#include <stddef.h>
#include <stdint.h>

#define BT_MAX_DEVICES 32
#define BT_NAME_MAX 64
#define BT_HID_DESC_MAX 2048
#define BT_MIN_KEY_SIZE 7

enum { BT_PKT_CMD = 1, BT_PKT_ACL = 2, BT_PKT_SCO = 3, BT_PKT_EVT = 4 };
enum { BT_ADDR_BREDR = 0, BT_ADDR_LE_PUBLIC = 1, BT_ADDR_LE_RANDOM = 2 };

struct bt_addr { uint8_t b[6]; uint8_t type; };

/* bt_device_info.flags */
#define BT_DEV_BONDED     0x0001u
#define BT_DEV_CONNECTED  0x0002u
#define BT_DEV_BUSY       0x0004u      /* connecting or pairing */
#define BT_DEV_SEEN       0x0008u      /* found by the current or last scan */
#define BT_DEV_HID        0x0010u      /* keyboard, mouse or gamepad */
#define BT_DEV_AUDIO      0x0020u
#define BT_DEV_ENCRYPTED  0x0040u
#define BT_DEV_KEYBOARD   0x0080u
#define BT_DEV_POINTER    0x0100u
#define BT_DEV_GAMEPAD    0x0200u
#define BT_DEV_LE         0x0400u

struct bt_device_info {
    struct bt_addr addr;
    uint32_t flags, cod;
    uint16_t appearance;
    int8_t rssi;
    char name[BT_NAME_MAX];                  /* UTF-8, may be empty */
};

/* One outstanding question for the person in front of the machine. */
enum {
    BT_PROMPT_NONE = 0,
    BT_PROMPT_CONFIRM_NUMBER = 1,            /* both sides show `number`; answer yes or no */
    BT_PROMPT_SHOW_PASSKEY = 2,              /* type `number` on the other device, then Enter */
    BT_PROMPT_ENTER_PASSKEY = 3,             /* the other device shows a number: answer with it */
    BT_PROMPT_CONFIRM_PAIR = 4               /* the other device asks to pair; answer yes or no */
};
struct bt_prompt { uint32_t kind, number, serial; struct bt_addr addr; };

/* bt_adapter_info.state */
enum { BT_STATE_OFF = 0, BT_STATE_STARTING = 1, BT_STATE_ON = 2, BT_STATE_FAILED = 3 };
struct bt_adapter_info {
    uint32_t state;
    uint8_t address[6];
    uint8_t hci_version, le_supported;
    uint16_t manufacturer;
    uint8_t scanning, discoverable;
    char name[BT_NAME_MAX];
};

/* Results of the last operation on a device, for the UI. */
enum {
    BT_OK = 0, BT_E_INVALID = -1, BT_E_BUSY = -2, BT_E_NOT_FOUND = -3, BT_E_NOT_READY = -4, BT_E_TIMEOUT = -5,
    BT_E_AUTH = -6, BT_E_FAILED = -7, BT_E_FULL = -8, BT_E_REJECTED = -9, BT_E_UNSUPPORTED = -10
};

/* ---- one file at a time, either way (OBEX Object Push) ---- */
#define BT_FILE_NAME 256                      /* UTF-8, zero terminated */
enum { BT_FILE_IDLE = 0, BT_FILE_CONNECTING, BT_FILE_SENDING, BT_FILE_WAITING, BT_FILE_RECEIVING, BT_FILE_DONE,
       BT_FILE_FAILED };
struct bt_file_info {
    uint32_t state, id;                       /* id changes with every transfer */
    int error;                                /* BT_E_* when failed */
    uint64_t size, done;                      /* size 0 while unknown; done: sent, or taken with bt_file_read */
    uint32_t buffered;                        /* bytes held for bt_file_read, or not yet sent */
    uint8_t sending;
    struct bt_addr peer;
    char name[BT_FILE_NAME];                  /* of a received file: one path component, safe for a file name */
};

struct bt_port {
    void *context;
    int  (*send)(void *context, uint8_t type, const uint8_t *packet, uint32_t length);   /* 0 = accepted */
    uint64_t (*now_ms)(void *context);
    void (*random)(void *context, uint8_t *out, uint32_t length);                        /* cryptographic */
    void (*hid_attach)(void *context, uint32_t id, const uint8_t *descriptor, uint32_t length,
                       uint16_t vendor, uint16_t product);
    void (*hid_input)(void *context, uint32_t id, const uint8_t *report, uint32_t length);
    void (*hid_detach)(void *context, uint32_t id);
    void (*keys_changed)(void *context);      /* bt_keys_export() has new content */
    void (*changed)(void *context);           /* adapter, device list or prompt changed */
    /* Headphones or a speaker started or stopped playing; while it plays, feed bt_audio_write. */
    void (*audio_start)(void *context, uint32_t id, const char *name);
    void (*audio_stop)(void *context, uint32_t id);
    /* A headset with a microphone connected or went away; see bt_voice_mic. Any of these four may be NULL, which
     * turns hands-free off. */
    void (*voice_ready)(void *context, uint32_t id, const char *name);
    void (*voice_gone)(void *context, uint32_t id);
    /* What the headset's microphone heard: 48 kHz stereo frames. */
    void (*voice_input)(void *context, uint32_t id, const int16_t *pcm, uint32_t frames);
    /* Carry (on != 0) or stop carrying the packets of the synchronous connection `handle`, which then arrive at
     * bt_receive as BT_PKT_SCO and leave through send. 0, or -1 when the adapter cannot. */
    int  (*voice_pipes)(void *context, uint16_t handle, int on);
};

struct bt_stack;                              /* opaque; bt_stack_size() bytes of caller storage */
size_t bt_stack_size(void);
void bt_init(struct bt_stack *, const struct bt_port *, const char *local_name);
/* Restores bonds written by bt_keys_export. Call before bt_power(1). Rejects malformed input. */
int  bt_keys_import(struct bt_stack *, const uint8_t *blob, size_t length);
size_t bt_keys_export(const struct bt_stack *, uint8_t *blob, size_t capacity);
#define BT_KEYS_MAX (16u + BT_MAX_DEVICES * 160u)

void bt_receive(struct bt_stack *, uint8_t type, const uint8_t *packet, uint32_t length);
void bt_tick(struct bt_stack *);

int bt_power(struct bt_stack *, int on);
int bt_scan(struct bt_stack *, int on);
int bt_set_discoverable(struct bt_stack *, int on);
int bt_pair(struct bt_stack *, const struct bt_addr *);
int bt_connect(struct bt_stack *, const struct bt_addr *);
int bt_disconnect(struct bt_stack *, const struct bt_addr *);
int bt_forget(struct bt_stack *, const struct bt_addr *);
int bt_answer(struct bt_stack *, uint32_t prompt_serial, int accept, uint32_t passkey);

void bt_get_adapter(const struct bt_stack *, struct bt_adapter_info *);
/* Sends an output report (keyboard LEDs, rumble) to the HID device named `id` by hid_attach. The report ID comes
 * first when the device's descriptor numbers its reports. */
int bt_hid_output(struct bt_stack *, uint32_t id, const uint8_t *report, uint32_t length);
/* 48 kHz stereo samples for the device named `id` by audio_start, at the rate they are to be heard. Returns the
 * frames taken (0: not playing). What the radio cannot carry in time is dropped. */
uint32_t bt_audio_write(struct bt_stack *, uint32_t id, const int16_t *pcm, uint32_t frames);
/* Records (on != 0) or stops recording from the headset named `id` by voice_ready. While it records, what is played
 * goes to the headset over the same narrow voice link. */
int bt_voice_mic(struct bt_stack *, uint32_t id, int on);
/* Sends `size` bytes under `name` to a paired device; feed them with bt_file_write as it takes them. */
int bt_file_send(struct bt_stack *, const struct bt_addr *, const char *name, uint64_t size);
uint32_t bt_file_write(struct bt_stack *, const uint8_t *data, uint32_t length);     /* bytes taken */
/* Waits for a paired device to send one file; take its bytes with bt_file_read until the state is done. */
int bt_file_receive(struct bt_stack *);
uint32_t bt_file_read(struct bt_stack *, uint8_t *data, uint32_t capacity);
int bt_file_cancel(struct bt_stack *);
void bt_get_file(const struct bt_stack *, struct bt_file_info *);
/* index 0.. until BT_E_NOT_FOUND */
int  bt_get_device(const struct bt_stack *, uint32_t index, struct bt_device_info *);
void bt_get_prompt(const struct bt_stack *, struct bt_prompt *);
/* Last failure for a device (BT_OK after a success). */
int  bt_last_error(const struct bt_stack *, const struct bt_addr *);
#endif
