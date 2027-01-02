/* SPDX-License-Identifier: GPL-2.0-only
 * The kernel side of Bluetooth (bthci.c): an HCI transport (USB today) registers the adapter here and exchanges raw
 * HCI packets; everything above HCI runs in BTHSVC.EXE.
 */
#ifndef K64_BTHCI_H
#define K64_BTHCI_H
#include <stdint.h>

struct k64_bt_transport {
    void *context;
    /* Queue one HCI packet (type 1 command, 2 ACL data, 3 voice) for the adapter; must not block. 0, or -1 when
     * full. */
    int (*send)(void *context, uint8_t type, const uint8_t *data, uint32_t length);
    uint16_t vendor, product;
    /* Open the voice pipes for a synchronous connection handle, or close them (-1). NULL or -1: no voice. */
    int (*sco)(void *context, int handle);
};
/* One adapter at a time: 0, or -1 when another one is already registered. Thread context. */
int k64_bt_adapter_add(const struct k64_bt_transport *transport);
/* One complete HCI packet from the adapter (type 2 ACL data, 3 voice, 4 event). Thread context. */
void k64_bt_adapter_packet(uint8_t type, const uint8_t *data, uint32_t length);
void k64_bt_adapter_remove(void);
/* Key repeat and output reports (keyboard lights, rumble) of the HID devices: the transport's thread calls this every
 * few milliseconds while an adapter is registered. */
void k64_bt_poll(void);
#endif
