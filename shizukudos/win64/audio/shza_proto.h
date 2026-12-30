/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS audio service protocol v1: what the mixer (apps/shzaudio, SHZAUDIO.EXE) and its clients (shza_client.c, inside
 * winmm, mmdevapi, dsound, xaudio2 and the Bluetooth service) share. Everything is named shared memory and events; there
 * is no kernel part beyond NtShzSound, which only the mixer uses for playback.
 *
 *   control section  SHZA_NAME_CONTROL   one per system: slots of the streams and external outputs, per-process sessions
 *   stream section   SHZA_NAME_STREAM    one per stream: header + a single-producer (client) single-consumer (mixer) ring
 *   output section   SHZA_NAME_OUTPUT    one per external output: the same, with the mixer as producer
 *
 * Both sides treat every shared field as untrusted: sizes are fixed at open time, positions are checked before use.
 */
#ifndef SHZA_PROTO_H
#define SHZA_PROTO_H
#include <stdint.h>

#define SHZA_VERSION 1u
#define SHZA_DEVICE_RATE 48000u
#define SHZA_UNITY 0x10000u                 /* volume and rate-scale fixed point (16.16) */
#define SHZA_MAX_STREAMS 48u
#define SHZA_MAX_SESSIONS 32u
#define SHZA_MAX_OUTPUTS 4u
#define SHZA_NAME_CHARS 40u
#define SHZA_RING_MAX (4u * 1024u * 1024u)
#define SHZA_DATA_OFFSET 128u

#define SHZA_NAME_CONTROL L"ShzAudio.v1.Control"
#define SHZA_NAME_LOCK L"ShzAudio.v1.Lock"
#define SHZA_NAME_WAKE L"ShzAudio.v1.Wake"
#define SHZA_NAME_SERVER L"ShzAudio.v1.Server"
/* + L"<pid>.<serial>" */
#define SHZA_NAME_STREAM L"ShzAudio.v1.S"
#define SHZA_NAME_STREAM_EVENT L"ShzAudio.v1.E"
#define SHZA_NAME_OUTPUT L"ShzAudio.v1.O"
#define SHZA_NAME_OUTPUT_EVENT L"ShzAudio.v1.P"

enum { SHZA_FMT_U8 = 1, SHZA_FMT_S16, SHZA_FMT_S24, SHZA_FMT_S32, SHZA_FMT_F32 };

enum {
    SHZA_SLOT_FREE = 0,
    SHZA_SLOT_SETUP,        /* a client is filling it (under the lock) */
    SHZA_SLOT_READY,        /* published: the mixer has not attached yet */
    SHZA_SLOT_OPEN,         /* the mixer is attached */
    SHZA_SLOT_CLOSING       /* the client is gone: the mixer detaches and frees it */
};

typedef struct {
    volatile int32_t state;
    uint32_t pid, serial;
} shza_slot;

typedef struct {
    uint32_t pid;                           /* 0: free */
    uint32_t refs;                          /* open streams of this process */
    volatile uint32_t volume;               /* 0..SHZA_UNITY */
    volatile uint32_t mute;
    volatile uint32_t peak;                 /* 0..SHZA_UNITY, written by the mixer */
    uint16_t name[SHZA_NAME_CHARS];         /* executable base name */
} shza_session;

typedef struct {
    shza_slot slot;
    uint16_t name[SHZA_NAME_CHARS];         /* shown to the user */
} shza_output_slot;

typedef struct {
    uint32_t size, version;
    volatile uint32_t server_pid;           /* 0: no mixer is running */
    volatile uint64_t heartbeat_ms;         /* GetTickCount64 of the mixer's last loop turn */
    volatile uint32_t device_ok;            /* the built-in device accepted the last operation */
    volatile uint32_t selected_output;      /* 0 = built-in device, else 1 + index into outputs[] */
    volatile uint32_t next_serial;
    volatile uint32_t peak_left, peak_right;
    volatile uint32_t underruns;            /* times the device ran dry while streams were playing */
    shza_slot streams[SHZA_MAX_STREAMS];
    shza_output_slot outputs[SHZA_MAX_OUTPUTS];
    shza_session sessions[SHZA_MAX_SESSIONS];
} shza_control;

typedef struct {
    uint32_t size, version;
    uint32_t format, channels, rate, block_align;
    uint32_t ring_bytes;                    /* a multiple of block_align */
    uint32_t session;                       /* index into sessions[] */
    volatile uint32_t paused;
    volatile uint32_t reset_req, reset_ack; /* client bumps req; the mixer empties the stream and copies it to ack */
    volatile uint32_t vol_l, vol_r;         /* stream volume, 0..SHZA_UNITY */
    volatile uint32_t rate_scale;           /* playback rate multiplier, SHZA_UNITY = 1.0 */
    volatile uint32_t underruns;
    volatile uint32_t latency_frames;       /* outputs only: delay behind what was read, at SHZA_DEVICE_RATE */
    volatile uint64_t write_bytes;          /* producer position, monotonic */
    volatile uint64_t read_bytes;           /* consumer position, monotonic */
    volatile uint64_t played_frames;        /* source frames heard since the last reset (streams only) */
} shza_stream_hdr;

_Static_assert(sizeof(shza_stream_hdr) <= SHZA_DATA_OFFSET, "ring data offset");

#define SHZA_LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define SHZA_STORE(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

static inline uint32_t shza_sample_bytes(uint32_t fmt)
{
    return fmt == SHZA_FMT_U8 ? 1u : fmt == SHZA_FMT_S16 ? 2u : fmt == SHZA_FMT_S24 ? 3u : fmt == SHZA_FMT_S32 || fmt == SHZA_FMT_F32 ? 4u : 0u;
}
#endif
