/* SPDX-License-Identifier: GPL-2.0-only
 * Turns the raw byte stream of a MIDI port into messages: running status, real-time bytes anywhere (also inside a
 * system exclusive message) and system exclusive messages that arrive in pieces. Pure code, tested on the host. */
#ifndef SHZ_MIDI_INPARSE_H
#define SHZ_MIDI_INPARSE_H
#include <stdint.h>

typedef struct shz_midiparse {
    uint8_t status;                 /* of the message being assembled, or the running status; 0 none */
    uint8_t data[2], have;
    uint8_t sysex;                  /* inside F0 ... F7 */
} shz_midiparse;

#define SHZ_MIDIP_SHORT       1u    /* *msg is a whole short message: status | data1 << 8 | data2 << 16 */
#define SHZ_MIDIP_SYSEX       2u    /* the byte belongs to a system exclusive message (F0 included) */
#define SHZ_MIDIP_SYSEX_END   4u    /* the byte is the F7 that ends it */
#define SHZ_MIDIP_SYSEX_ABORT 8u    /* a status byte cut the system exclusive message short, before this byte */

/* Takes one byte; returns SHZ_MIDIP_* flags. */
uint32_t shz_midiparse_byte(shz_midiparse *p, uint8_t byte, uint32_t *msg);
/* Data bytes that follow a status byte below F0, or of F1, F2, F3. */
uint32_t shz_midi_data_bytes(uint8_t status);

#endif
