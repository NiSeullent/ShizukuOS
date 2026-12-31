/* SPDX-License-Identifier: GPL-2.0-only -- USB-MIDI 1.0 event packets (4 bytes: cable and code index number, then up
 * to three MIDI bytes) to and from a plain MIDI byte stream. Pure functions; test_usb_midi.c checks them. */
#ifndef SHZ_USB_MIDI_H
#define SHZ_USB_MIDI_H
#include <stdint.h>

struct shzum_encoder {
    uint8_t status;             /* running status of channel messages; 0 none */
    uint8_t message[3];
    uint8_t have,need;          /* bytes collected and wanted of the current message */
    uint8_t sysex;
};
/* Feeds one byte of the outgoing stream. Returns 1 when `packet` was filled. Bytes that belong to no message (data
 * without a status, an undefined status) are dropped. */
int shzum_encode(struct shzum_encoder *,uint8_t cable,uint8_t byte,uint8_t packet[4]);
/* The MIDI bytes of one received packet: their count (0 to 3) copied to `out`, and the cable. */
uint32_t shzum_decode(const uint8_t packet[4],uint8_t *cable,uint8_t out[3]);
/* Jacks behind the bulk endpoint `address` of MIDIStreaming interface `interface` (its class-specific endpoint
 * descriptor), 1 to 16; 1 when the descriptor does not say. */
uint32_t shzum_cables(const uint8_t *config,uint32_t length,uint8_t interface,uint8_t address);
#endif
