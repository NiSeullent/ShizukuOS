/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Bluetooth for programs: the port protocol between BTHSVC.EXE and its clients, and the two calls
 * bluetoothapis.dll exports on top of the Windows API so that a settings page can do everything: a snapshot of the
 * radio, the devices and the question waiting for an answer, and one control call.
 *
 * A settings page polls ShzBluetoothSnapshot() about once a second and calls ShzBluetoothControl() for buttons. When
 * no adapter or no service exists, the snapshot call fails with ERROR_DEVICE_NOT_CONNECTED or succeeds with
 * `present` 0.
 */
#ifndef SHZBT_API_H
#define SHZBT_API_H
#include <stdint.h>

/* A call on the port (docs/SERVICES.md): type SHZBT_MSG, data a shzbt_request; the reply data is a shzbt_snapshot. */
#define SHZBT_PORT "shz.bluetooth"
#define SHZBT_MSG 1u
#define SHZBT_PROTOCOL 1u
#define SHZBT_DEVICES 32u
#define SHZBT_NAME 64u                  /* UTF-8, zero terminated */

/* shzbt_request.op */
#define SHZBT_OP_SNAPSHOT 0u
#define SHZBT_OP_POWER 1u               /* arg 0 / 1; remembered across restarts */
#define SHZBT_OP_SCAN 2u                /* arg 0 / 1 */
#define SHZBT_OP_DISCOVERABLE 3u        /* arg 0 / 1 */
#define SHZBT_OP_PAIR 4u                /* address */
#define SHZBT_OP_CONNECT 5u             /* address */
#define SHZBT_OP_DISCONNECT 6u          /* address */
#define SHZBT_OP_FORGET 7u              /* address */
#define SHZBT_OP_ANSWER 8u              /* serial, arg = accept, passkey */

/* shzbt_device.flags */
#define SHZBT_PAIRED 0x0001u
#define SHZBT_CONNECTED 0x0002u
#define SHZBT_BUSY 0x0004u
#define SHZBT_FOUND 0x0008u
#define SHZBT_INPUT 0x0010u
#define SHZBT_AUDIO 0x0020u
#define SHZBT_ENCRYPTED 0x0040u
#define SHZBT_KEYBOARD 0x0080u
#define SHZBT_POINTER 0x0100u
#define SHZBT_GAMEPAD 0x0200u
#define SHZBT_LOW_ENERGY 0x0400u

/* shzbt_snapshot.state */
#define SHZBT_STATE_OFF 0u
#define SHZBT_STATE_STARTING 1u
#define SHZBT_STATE_ON 2u
#define SHZBT_STATE_FAILED 3u

/* shzbt_snapshot.prompt */
#define SHZBT_PROMPT_NONE 0u
#define SHZBT_PROMPT_CONFIRM_NUMBER 1u  /* both sides show `number`: answer yes or no */
#define SHZBT_PROMPT_SHOW_PASSKEY 2u    /* the person types `number` on the other device, then Enter */
#define SHZBT_PROMPT_ENTER_PASSKEY 3u   /* the other device shows a number: answer with it */
#define SHZBT_PROMPT_CONFIRM_PAIR 4u    /* the other device asks to pair: answer yes or no */

typedef struct {
    uint32_t size, protocol, op, arg;
    uint8_t address[6], address_type, reserved;
    uint32_t serial, passkey;
} shzbt_request;

typedef struct {
    uint8_t address[6], address_type;
    int8_t rssi;
    uint32_t flags, class_of_device;
    uint16_t appearance;
    int16_t last_error;                 /* 0 or a negative code of the stack; -6 = the pairing was refused */
    char name[SHZBT_NAME];
} shzbt_device;

typedef struct {
    uint32_t size, protocol;
    int32_t status;                     /* of the request: 0 or a negative code */
    uint32_t present, enabled, state;
    uint8_t address[6], scanning, discoverable;
    uint16_t manufacturer;
    uint8_t hci_version, low_energy;
    uint32_t keys_persist;              /* 0: pairings are forgotten at shutdown (no installed system volume) */
    uint32_t prompt, prompt_number, prompt_serial;
    uint8_t prompt_address[6], reserved2[2];
    char name[SHZBT_NAME];
    uint32_t count;
    shzbt_device device[SHZBT_DEVICES];
} shzbt_snapshot;

/* One file at a time, either way (OBEX Object Push). A call of type SHZBT_FILE_MSG with a shzbt_file_request gets a
 * shzbt_file_reply. The service never opens files: the program feeds a file it sends with SHZBT_FILE_DATA and takes a
 * received one with SHZBT_FILE_READ, and the transfer waits for it (and fails if it stops for 30 seconds). */
#define SHZBT_FILE_MSG 2u
#define SHZBT_FILE_CHUNK 8192u
#define SHZBT_FILE_NAME 256u            /* UTF-8, zero terminated */

/* shzbt_file_request.op */
#define SHZBT_FILE_STATUS 0u
#define SHZBT_FILE_SEND 1u              /* address, name, file_size; then SHZBT_FILE_DATA until all are accepted */
#define SHZBT_FILE_DATA 2u              /* id, length bytes of data; the reply says how many were accepted */
#define SHZBT_FILE_RECEIVE 3u           /* wait (3 minutes) for a paired device to send a file */
#define SHZBT_FILE_READ 4u              /* id; the reply's data are the next bytes of the received file */
#define SHZBT_FILE_CANCEL 5u            /* id */

/* shzbt_file_reply.state */
#define SHZBT_FILE_IDLE 0u
#define SHZBT_FILE_CONNECTING 1u
#define SHZBT_FILE_SENDING 2u
#define SHZBT_FILE_WAITING 3u
#define SHZBT_FILE_RECEIVING 4u
#define SHZBT_FILE_DONE 5u              /* received: once `buffered` is 0 the file is complete */
#define SHZBT_FILE_FAILED 6u

typedef struct {
    uint32_t size, protocol, op, id;
    uint8_t address[6], address_type, reserved;
    uint64_t file_size;
    uint32_t length, reserved2;
    char name[SHZBT_FILE_NAME];
    uint8_t data[SHZBT_FILE_CHUNK];
} shzbt_file_request;

typedef struct {
    uint32_t size, protocol;
    int32_t status;                     /* of the request: 0 or a negative code */
    uint32_t state, id;                 /* of the latest transfer */
    int32_t error;                      /* why it failed */
    uint32_t accepted, length;          /* bytes taken by SHZBT_FILE_DATA; bytes of `data` */
    uint64_t file_size, done;           /* file_size 0 while unknown */
    uint32_t buffered;
    uint8_t sending, address[6], reserved;
    char name[SHZBT_FILE_NAME];         /* a received name is one path component */
    uint8_t data[SHZBT_FILE_CHUNK];
} shzbt_file_reply;

/* Programs not written in C (the Settings app) read these at fixed offsets. */
_Static_assert(sizeof(shzbt_device) == 84 && sizeof(shzbt_snapshot) == 2816, "shzbt layout changed");
_Static_assert(sizeof(shzbt_file_request) == 8488 && sizeof(shzbt_file_reply) == 8512, "shzbt file layout changed");

#if defined(_WIN32) && !defined(SHZBT_NO_API)
#include <windows.h>
/* Win32 error codes; ERROR_SUCCESS when the service answered. */
DWORD WINAPI ShzBluetoothSnapshot(shzbt_snapshot *out);
DWORD WINAPI ShzBluetoothControl(uint32_t op, const uint8_t address[6], uint8_t address_type, uint32_t arg,
                                 uint32_t serial, uint32_t passkey, shzbt_snapshot *out);
/* Fill op and its fields; size and protocol are set here. The result is in out->status. */
DWORD WINAPI ShzBluetoothFile(shzbt_file_request *request, shzbt_file_reply *out);
#endif
#endif
