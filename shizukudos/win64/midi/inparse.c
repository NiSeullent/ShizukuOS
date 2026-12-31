/* SPDX-License-Identifier: GPL-2.0-only */
#include "inparse.h"

uint32_t shz_midi_data_bytes(uint8_t status)
{
    if (status < 0xf0) return status >= 0xc0 && status < 0xe0 ? 1u : 2u;
    return status == 0xf2 ? 2u : status == 0xf1 || status == 0xf3 ? 1u : 0u;
}

uint32_t shz_midiparse_byte(shz_midiparse *p, uint8_t byte, uint32_t *msg)
{
    uint32_t r = 0;
    if (byte >= 0xf8) { *msg = byte; return SHZ_MIDIP_SHORT; }     /* real time: leaves everything as it is */
    if (byte & 0x80) {
        if (p->sysex) {
            p->sysex = 0;
            if (byte == 0xf7) return SHZ_MIDIP_SYSEX_END;
            r = SHZ_MIDIP_SYSEX_ABORT;
        }
        p->have = 0;
        p->status = 0;
        if (byte == 0xf0) { p->sysex = 1; return r | SHZ_MIDIP_SYSEX; }
        if (byte == 0xf6) { *msg = byte; return r | SHZ_MIDIP_SHORT; }
        if (byte < 0xf4) p->status = byte;                          /* F4, F5 and a stray F7 are ignored */
        return r;
    }
    if (p->sysex) return SHZ_MIDIP_SYSEX;
    if (!p->status) return 0;                                       /* data without a status: joined in the middle */
    p->data[p->have++] = byte;
    if (p->have < shz_midi_data_bytes(p->status)) return 0;
    *msg = p->status | (uint32_t)p->data[0] << 8 | (p->have > 1 ? (uint32_t)p->data[1] << 16 : 0);
    p->have = 0;
    if (p->status >= 0xf0) p->status = 0;                           /* only channel messages have running status */
    return SHZ_MIDIP_SHORT;
}
