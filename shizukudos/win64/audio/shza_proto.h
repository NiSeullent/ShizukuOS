/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS audio service protocol v2: what the mixer (apps/shzaudio, SHZAUDIO.EXE) and its clients (shza_client.c, inside
 * winmm, mmdevapi, dsound, xaudio2 and the Bluetooth service) share. There is no kernel part beyond NtShzSound, which only
 * the mixer uses for playback.
 *
 * Control goes over the port "shz.audio" (docs/SERVICES.md; shzlaunchd starts the mixer on the first message). Audio goes
 * through shared memory whose sections the mixer creates and hands out in its replies, so nothing has a public name:
 *
 *   control section  one per mixer, read only for clients: meters, sessions, outputs, the sound settings in use
 *   stream section   one per stream: header + a single-producer (client) single-consumer (mixer) ring
 *   output section   one per external output: the same, with the mixer as producer
 *   input section    one per external microphone: the same again, with the provider as producer
 *
 * The mixer treats every field a client can write as untrusted: formats and sizes are fixed by the open request, never
 * read back from shared memory, and positions are checked before use. Who is asking comes from the kernel (sender_pid,
 * sender_flags), never from the message.
 */
#ifndef SHZA_PROTO_H
#define SHZA_PROTO_H
#include <stdint.h>

#define SHZA_VERSION 2u
#define SHZA_DEVICE_RATE 48000u
#define SHZA_UNITY 0x10000u                 /* volume and rate-scale fixed point (16.16) */
#define SHZA_MAX_STREAMS 48u
#define SHZA_MAX_SESSIONS 32u
#define SHZA_MAX_CLIENTS 32u
#define SHZA_MAX_OUTPUTS 4u
#define SHZA_NAME_CHARS 40u
#define SHZA_RING_MAX (4u * 1024u * 1024u)
#define SHZA_RINGS_TOTAL_MAX (32u * 1024u * 1024u)   /* all stream rings together */
#define SHZA_OUTPUT_RING (8192u * 4u)
#define SHZA_DATA_OFFSET 128u
#define SHZA_MAX_CAPTURES 8u
#define SHZA_CAPTURE_RING (48000u * 4u)     /* one second */
#define SHZA_INPUT_RING (9600u * 4u)        /* external microphone: 200 ms */
#define SHZA_PORT "shz.audio"

enum { SHZA_FMT_U8 = 1, SHZA_FMT_S16, SHZA_FMT_S24, SHZA_FMT_S32, SHZA_FMT_F32 };

/* ---- sound processing settings (shza_fx.h) */
#define SHZA_EQ_BANDS 10u               /* 31 62 125 250 500 1k 2k 4k 8k 16k Hz */
#define SHZA_PEQ_BANDS 16u
enum { SHZA_PEQ_PEAK = 1, SHZA_PEQ_LOWSHELF, SHZA_PEQ_HIGHSHELF, SHZA_PEQ_LOWPASS, SHZA_PEQ_HIGHPASS, SHZA_PEQ_NOTCH };
enum { SHZA_SPATIAL_OFF = 0, SHZA_SPATIAL_HEADPHONES, SHZA_SPATIAL_SPEAKERS };

typedef struct {
    uint32_t type;                      /* SHZA_PEQ_* */
    float hz, gain_db, q;
} shza_band;

typedef struct {
    uint32_t size;
    uint32_t enabled;                   /* 0: everything bypassed (A/B comparison); surround sources are still downmixed */
    float preamp_db;                    /* -24..+12 */
    uint32_t eq_on;
    float eq_db[SHZA_EQ_BANDS];         /* -12..+12 */
    uint32_t peq_count;                 /* parametric bands, also used for headphone/room correction */
    shza_band peq[SHZA_PEQ_BANDS];
    float bass_db;                      /* 0..12, low shelf */
    float bass_harmonics;               /* 0..1: adds overtones so small speakers seem to reach lower */
    float treble_db;                    /* 0..12, high shelf */
    float dialogue;                     /* 0..1: voice band of the centre */
    float leveler;                      /* 0..1: evens out loudness between programmes, towards -18 LUFS */
    float night;                        /* 0..1: compresses the dynamic range */
    uint32_t spatial_mode;              /* SHZA_SPATIAL_* */
    float spatial_amount;               /* 0..1 */
    uint32_t upmix;                     /* derive centre and surrounds from stereo when spatial is on */
    float balance;                      /* -1 (left) .. 1 (right) */
    uint32_t mono;
} shza_fx_params;

typedef struct {
    uint32_t pid;                           /* 0: free */
    uint32_t refs;                          /* open streams of this process */
    uint32_t volume;                        /* 0..SHZA_UNITY */
    uint32_t mute;
    uint32_t peak;                          /* 0..SHZA_UNITY */
    uint16_t name[SHZA_NAME_CHARS];         /* executable base name */
} shza_session;

typedef struct {
    uint32_t present;
    uint16_t name[SHZA_NAME_CHARS];         /* shown to the user */
} shza_output_info;

typedef struct {                            /* written by the mixer only */
    uint32_t size, version;
    volatile uint64_t heartbeat_ms;         /* GetTickCount64 of the mixer's last loop turn; 0 once it has gone */
    volatile uint32_t device_ok;            /* the built-in device accepted the last operation */
    volatile uint32_t selected_output;      /* 0 = built-in device, else 1 + index into outputs[] */
    volatile uint32_t peak_left, peak_right;
    volatile uint32_t underruns;            /* times the device ran dry while streams were playing */
    volatile uint32_t profile_wanted;       /* no saved settings were sent for the output now in use */
    volatile uint32_t fx_seq;               /* odd while fx is being written */
    shza_fx_params fx;                      /* settings in use */
    shza_output_info outputs[SHZA_MAX_OUTPUTS];
    shza_session sessions[SHZA_MAX_SESSIONS];
    volatile uint32_t input_present;        /* an external microphone is connected and records instead of the built-in */
} shza_control;

/* ---- port messages (shz_port_msg.type); every one is a call, answered with shza_reply */
enum {
    SHZA_MSG_HELLO = 1,         /* shza_hello; handles[0]: send right of a port the client keeps open while it lives.
                                   reply handles: control section (read only), the mixer's wake event */
    SHZA_MSG_STREAM_OPEN,       /* shza_stream_req; handles[0]: progress event. reply handles[0]: stream section */
    SHZA_MSG_STREAM_CLOSE,      /* shza_ref */
    SHZA_MSG_SESSION_SET,       /* shza_session_req */
    SHZA_MSG_FX_SET,            /* shza_fx_req */
    SHZA_MSG_OUTPUT_SELECT,     /* shza_fx_req: the output and, when the client has one, its saved settings */
    SHZA_MSG_OUTPUT_OPEN,       /* shza_hello (the name of the device); handles[0]: data event. reply handles[0]: section */
    SHZA_MSG_OUTPUT_CLOSE,      /* shza_ref */
    SHZA_MSG_CAPTURE_OPEN,      /* shza_capture_req; handles[0]: data event. reply handles[0]: capture section: the
                                   header of a stream section, then SHZA_CAPTURE_RING bytes of 48 kHz stereo s16 the
                                   mixer writes while the client is open */
    SHZA_MSG_CAPTURE_CLOSE,     /* shza_ref */
    SHZA_MSG_INPUT_OPEN,        /* shza_hello (the name of the microphone); handles[0]: event the mixer sets when `paused`
                                   changes. reply handles[0]: input section, SHZA_INPUT_RING bytes of 48 kHz stereo s16
                                   the provider writes; paused = 1 while nobody records. One external microphone */
    SHZA_MSG_INPUT_CLOSE        /* shza_ref */
};

typedef struct {
    uint32_t size, version;
    uint64_t instance;          /* distinguishes two copies of the client library in one process */
    uint16_t name[SHZA_NAME_CHARS];
} shza_hello;

typedef struct { uint64_t instance; uint32_t format, channels, rate, ring_bytes; } shza_stream_req;
typedef struct { uint32_t slot, serial; } shza_ref;
typedef struct { uint64_t instance; } shza_capture_req;
typedef struct { uint32_t pid, volume, mute; } shza_session_req;
typedef struct {
    uint32_t output;            /* OUTPUT_SELECT: the output to use; FX_SET: ignored */
    uint32_t have_fx;
    uint32_t from_profile;      /* FX_SET answering profile_wanted: ignored if somebody else already answered */
    shza_fx_params fx;
} shza_fx_req;

typedef struct {
    uint32_t error;             /* 0, or a Win32 error code */
    uint32_t slot, serial;
    uint32_t ring_bytes;
} shza_reply;

typedef struct {
    uint32_t size, version;
    uint32_t format, channels, rate, block_align;
    uint32_t ring_bytes;                    /* a multiple of block_align */
    uint32_t reserved;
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
