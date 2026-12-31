/* SPDX-License-Identifier: GPL-2.0-only
 * Software MIDI inside winmm: midi.c (midiOut, midiStream and the render engine) and mci_seq.c (MCI sequencer). */
#ifndef SHZ_WINMM_MIDI_H
#define SHZ_WINMM_MIDI_H

#include <windows.h>
#include <stdint.h>
#include <shzsynth.h>

struct shza_stream;

/* A synthesizer rendered into an audio stream by its own thread. `source` (engine lock held) applies the events that
 * are due and returns how many frames to render before the next one; `busy` keeps the thread rendering through rests;
 * `after` (no lock) delivers notifications. */
typedef struct shz_engine {
    CRITICAL_SECTION lock;
    shzsynth *synth;
    struct shza_stream *stream;
    HANDLE wake, thread;
    DWORD thread_id;
    HMODULE mod;
    volatile LONG quit;
    int paused, poked;                  /* set under the lock */
    DWORD volume;                       /* as midiOutSetVolume */
    uint64_t rendered;                  /* frames since creation */
    uint64_t written, played;           /* the audio stream's counters, as of the last pass */
    void *ctx;
    uint32_t (*source)(void *ctx, uint32_t max);
    int (*busy)(void *ctx);
    void (*after)(void *ctx);
} shz_engine;

int shz_midi_present(void);
shz_engine *shz_engine_create(void);    /* set the callbacks, then start */
void shz_engine_start(shz_engine *e);
void shz_engine_stop(shz_engine *e);      /* ends the render thread */
void shz_engine_destroy(shz_engine *e);   /* stops it too */
int shz_engine_in_thread(shz_engine *e);
/* The following need the engine lock. */
void shz_engine_poke(shz_engine *e);
void shz_engine_message(shz_engine *e, uint32_t msg);
void shz_engine_sysex(shz_engine *e, const uint8_t *data, uint32_t length);
void shz_engine_reset(shz_engine *e);
void shz_engine_notes_off(shz_engine *e);

void shz_midi_attach(void);
void shz_midi_detach(void);

#endif
