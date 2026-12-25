/* SPDX-License-Identifier: GPL-2.0-only
 * The audio.h slot contract on top of an HDA stream, without any hardware access.
 *
 * audio.c queues up to 31 slots of varying length and expects the engine to play them back to back and to halt after
 * the last valid one (the AC97 descriptor model). An HDA stream instead loops over a fixed cyclic buffer: its BDL and
 * length must not change while it runs, and it never halts by itself. So the DMA buffer here is one fixed ring of
 * pages and the slots are copied into it as a continuous byte stream; consumed bytes are overwritten with silence and
 * the link position says which slots were consumed.
 *
 * Halting a stream throws away whatever the controller and codec have fetched but not yet played. So neither an underrun
 * nor a pause halts at once: the ring holds silence from there on, and the stream is halted only after HDA_RING_DRAIN
 * bytes of it went out. No path relies on a controller resuming mid-buffer: a halted stream restarts from reset with
 * the unplayed remainder at the start of the ring.
 *
 * The caller serialises all calls on one object, and calls hda_ring_service() every few milliseconds while
 * hda_ring_running() is true.
 */
#ifndef K64_HDA_RING_H
#define K64_HDA_RING_H
#include "audio.h"

#define HDA_RING_PAGES 32u                             /* 128 KiB: above the 31 slots audio.c keeps in flight */
#define HDA_PAGE_BYTES 4096u
#define HDA_RING_BYTES (HDA_RING_PAGES * HDA_PAGE_BYTES)
#define HDA_RING_BYTES_PER_MS 192u                     /* 48 kHz stereo 16-bit */
#define HDA_RING_GUARD 768u                            /* least lead of new data over the link position */
#define HDA_RING_DRAIN 16384u                          /* silence played before halting: above any playback delay */

typedef struct {
    int (*run)(void *ctx);                             /* reset the stream, program BDL/CBL/format, set RUN; 0 ok */
    int (*halt)(void *ctx);                            /* clear RUN; 0 only once the engine is proven stopped */
    uint32_t (*lpib)(void *ctx);                       /* link position in the cyclic buffer, bytes */
    uint64_t (*now_ms)(void *ctx);
    uint8_t *(*slot_cpu)(void *ctx, unsigned slot);
} hda_ring_ops;

enum { HDA_RING_STOPPED = 0, HDA_RING_RUNNING, HDA_RING_PAUSED, HDA_RING_DRAINED };

typedef struct {
    uint8_t slot;
    uint32_t bytes, skip;                              /* skip: bytes of the slot played before the last restart */
    uint64_t start;                                    /* stream position of the slot's byte `skip` */
} hda_ring_entry;

typedef struct {
    const hda_ring_ops *ops;
    void *ctx;
    uint8_t *page[HDA_RING_PAGES];                     /* the DMA buffer */
    uint32_t slot_bytes[AUDIO_RING_SLOTS];
    hda_ring_entry q[AUDIO_RING_SLOTS];
    unsigned q_head, q_count;
    unsigned last_lvi;                                 /* newest slot taken over from audio.c */
    int state;
    int dma;                                           /* the engine runs (also on silence: draining, paused) */
    uint64_t rd, wr, zeroed;                           /* bytes since the last restart */
    uint32_t last_lpib;
    uint64_t last_ms;
} hda_ring;

void hda_ring_init(hda_ring *r, const hda_ring_ops *ops, void *ctx);   /* page[] is set by the caller */
void hda_ring_slot_program(hda_ring *r, unsigned slot, uint32_t samples16);
int hda_ring_start(hda_ring *r, unsigned lvi);
int hda_ring_extend(hda_ring *r, unsigned lvi);
void hda_ring_position(hda_ring *r, audio_hw_pos *p);
int hda_ring_pause(hda_ring *r, int pause);
int hda_ring_stop(hda_ring *r);
void hda_ring_service(hda_ring *r);
static inline int hda_ring_running(const hda_ring *r) { return r->dma; }   /* hda_ring_service() is needed */
#endif
