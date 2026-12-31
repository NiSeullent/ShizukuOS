/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 HID device input, independent of the bus: USB gamepads and Bluetooth HID devices enter here. Keyboards,
 * mice and gamepads are recognised from the report descriptor and feed the gin input routing and the game controller
 * slots (pad.h). Thread context; one transport thread serializes the calls for its own devices.
 */
#ifndef K64_HID_INPUT_H
#define K64_HID_INPUT_H
#include <stdint.h>

struct k64_hid_transport {
    void *context;
    /* Sends an output report (report ID first when the descriptor numbers its reports): keyboard LEDs, rumble.
     * Called only from inside k64_hid_poll, on the caller's thread. Optional. */
    int (*output)(void *context, const uint8_t *report, uint32_t length);
};
/* A device id > 0, or -1 when the descriptor holds no supported input or no slot is free. */
int k64_hid_attach(const uint8_t *report_descriptor, uint32_t length, uint16_t vendor, uint16_t product,
                   const struct k64_hid_transport *transport);
/* One input report as the device sent it (report ID first when numbered). */
void k64_hid_input(int id, const uint8_t *report, uint32_t length);
/* Key repeat and pending output reports; call every few milliseconds. */
void k64_hid_poll(int id);
/* Releases everything the device holds down. */
void k64_hid_detach(int id);
/* For transports: whether the device numbers its reports (output report framing). */
int k64_hid_numbered(int id);
/* Mouse buttons held on all devices attached here. */
uint8_t k64_hid_buttons(void);
#endif
