/* SPDX-License-Identifier: GPL-2.0-only
 * NtShzBluetooth(op, shz_bt_call *): the Bluetooth service's window into Kernel64 (kernel64/bthci.c). The protocol
 * stack is BTHSVC.EXE; the kernel only carries HCI packets to the adapter, feeds paired HID devices into the input
 * system and keeps the pairing record where user paths cannot read it. BTHSVC.EXE is started by shzlaunchd
 * (win64/services/bluetooth.ini). SHZ_BT_OPEN must present the receive right of the port "shz.bluetooth", which only
 * that process can hold; every other caller of every operation gets STATUS_ACCESS_DENIED.
 */
#ifndef SHZ_ABI_BT_H
#define SHZ_ABI_BT_H
#include <stdint.h>

#define SHZ_BT_ABI_VERSION 1u
#define SHZ_BT_DATA_MAX 2048u       /* one HCI packet, or one HID report descriptor */
#define SHZ_BT_KEYS_MAX 8192u       /* the pairing record */
#define SHZ_BT_WAIT_MAX_MS 1000u

/* op */
#define SHZ_BT_PORT "shz.bluetooth"
#define SHZ_BT_OPEN 1u          /* data = the receive handle of SHZ_BT_PORT; out: vendor, product, id = 1 with an adapter */
#define SHZ_BT_WAIT 2u          /* in: timeout_ms, data/capacity; out: kind, type, id, length */
#define SHZ_BT_SEND 3u          /* type = HCI packet type (1 command, 2 ACL data, 3 voice), data/length */
#define SHZ_BT_HID_ATTACH 4u    /* data = report descriptor, vendor, product; out: id */
#define SHZ_BT_HID_INPUT 5u     /* id, data = one input report */
#define SHZ_BT_HID_DETACH 6u    /* id */
#define SHZ_BT_KEYS_LOAD 7u     /* data/capacity; out: length (0: nothing stored) */
#define SHZ_BT_KEYS_SAVE 8u     /* data/length; STATUS_MEDIA_WRITE_PROTECTED when there is no installed system volume */
#define SHZ_BT_SCO 9u           /* type = 1: carry voice of the synchronous connection handle id; 0: stop.
                                 * STATUS_NOT_SUPPORTED when the adapter has no pipes for voice. */

/* kind, returned by SHZ_BT_WAIT */
#define SHZ_BT_EVENT_NONE 0u            /* timed out */
#define SHZ_BT_EVENT_PACKET 1u          /* type = HCI packet type, data = the packet */
#define SHZ_BT_EVENT_ADAPTER 2u         /* an adapter appeared: vendor, product */
#define SHZ_BT_EVENT_ADAPTER_GONE 3u
#define SHZ_BT_EVENT_HID_OUTPUT 4u      /* id = HID device, data = output report (keyboard LEDs, rumble) */

typedef struct shz_bt_call {
    uint32_t size;          /* sizeof(shz_bt_call) */
    uint32_t version;       /* SHZ_BT_ABI_VERSION */
    uint32_t type;
    uint32_t kind;
    int32_t id;
    uint16_t vendor, product;
    uint32_t timeout_ms;
    uint32_t length;        /* bytes of data: in for SEND/HID_ATTACH/HID_INPUT/KEYS_SAVE, out for WAIT/KEYS_LOAD */
    uint32_t capacity;      /* size of the data buffer for outputs */
    uint32_t reserved;      /* 0 */
    uint64_t data;          /* user pointer (SHZ_BT_OPEN: a handle) */
} shz_bt_call;
_Static_assert(sizeof(shz_bt_call) == 48, "shz_bt_call layout");
#endif
