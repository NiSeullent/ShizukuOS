/* SPDX-License-Identifier: GPL-2.0-only
 * Standard MIDI File reader (formats 0, 1 and 2, also inside a RIFF RMID wrapper). The file is untrusted input: every
 * length is checked against what is left of it. Events of all tracks come out merged in playing order with their time. */
#ifndef SHZ_SMF_H
#define SHZ_SMF_H
#include <stddef.h>
#include <stdint.h>

#define SMF_MAX_BYTES (16u * 1024u * 1024u)
#define SMF_MAX_EVENTS 600000u
#define SMF_TEMPO 0xffu                 /* smf_event.status of a tempo change; data = microseconds per quarter note */
#define SMF_SYSEX 0xf0u                 /* data = offset in the file of the bytes after F0, len = their number */

typedef struct {
    uint32_t tick;
    uint32_t ms;                        /* from the start, with every tempo change before it applied */
    uint32_t data;
    uint32_t len;
    uint8_t status, d1, d2, reserved;
} smf_event;

typedef struct {
    smf_event *ev;
    uint32_t count;
    uint32_t format, tracks;
    uint32_t division;                  /* ticks per quarter note; 0 for SMPTE time */
    uint32_t ticks_per_second;          /* SMPTE time only */
    uint32_t end_tick, length_ms;
} smf_song;

/* 0 on success. alloc/release must behave like malloc/free. The song keeps no pointer into `file`. */
int smf_parse(const uint8_t *file, size_t size, smf_song *song, void *(*alloc)(size_t), void (*release)(void *));
/* File offsets of sysex events refer to the bytes that were passed to smf_parse (the wrapper included). */
void smf_free(smf_song *song, void (*release)(void *));
/* Index of the first event at or after `ms`. */
uint32_t smf_find_ms(const smf_song *song, uint32_t ms);
/* Time of a tick (also between events), and the tick playing at a time. */
uint32_t smf_tick_to_ms(const smf_song *song, uint32_t tick);
uint32_t smf_ms_to_tick(const smf_song *song, uint32_t ms);
#endif
