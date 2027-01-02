/* SPDX-License-Identifier: GPL-2.0-only
 * Client of the ShizukuOS audio service (shza_proto.h). Built into each module that plays sound (winmm, mmdevapi, dsound,
 * xaudio2) and into services that provide an output device (Bluetooth). shzlaunchd starts the mixer on the first request
 * and again if it dies; open streams reconnect and carry on. All calls on one stream must be serialised by the caller;
 * different streams are independent. */
#ifndef SHZA_CLIENT_H
#define SHZA_CLIENT_H
#include <windows.h>
#include <stdint.h>
#include "shza_proto.h"

typedef struct shza_stream shza_stream;
typedef struct shza_output shza_output;

/* 1 when something can play: the built-in audio device or a connected external output. */
int shza_present(void);
/* 1 when channels 1..8, rate 8000..192000 and a SHZA_FMT_* format. */
int shza_format_ok(uint32_t format, uint32_t channels, uint32_t rate);

/* ring_frames: how much audio the client may queue ahead (clamped to 1024..SHZA_RING_MAX bytes). NULL on failure with
 * the Win32 last error set. */
shza_stream *shza_open(uint32_t format, uint32_t channels, uint32_t rate, uint32_t ring_frames);
void shza_close(shza_stream *s);

/* Takes whole frames; returns the bytes accepted (0 when the ring is full). */
uint32_t shza_write(shza_stream *s, const void *data, uint32_t bytes);
uint32_t shza_writable(shza_stream *s);                 /* bytes */
uint64_t shza_written(shza_stream *s);                  /* source frames since open or reset */
uint64_t shza_played(shza_stream *s);                   /* source frames heard since open or reset */
void shza_pause(shza_stream *s, int paused);
void shza_reset(shza_stream *s);                        /* drops what is queued; positions restart at 0 */
void shza_set_volume(shza_stream *s, uint32_t left, uint32_t right);          /* 0..SHZA_UNITY */
void shza_get_volume(shza_stream *s, uint32_t *left, uint32_t *right);
void shza_set_rate_scale(shza_stream *s, uint32_t scale);                    /* 16.16, 1/16x..16x */
/* Waits until the mixer made progress or `ms` passed, and reconnects if the mixer died. */
void shza_wait(shza_stream *s, uint32_t ms);
HANDLE shza_wake_event(shza_stream *s);                 /* auto-reset, signalled on progress */

/* ---- volume mixer: sessions are per process (pid 0 = this process) */
int shza_session_get(uint32_t pid, uint32_t *volume, uint32_t *mute, uint32_t *peak);
int shza_session_set(uint32_t pid, uint32_t volume, uint32_t mute);          /* creates this process' session if needed */
uint32_t shza_sessions(shza_session *out, uint32_t max);                     /* live sessions */
void shza_meter(uint32_t *left, uint32_t *right);       /* 0..SHZA_UNITY */

/* ---- output devices: index 0 is the built-in device, 1.. are external outputs */
uint32_t shza_outputs(uint32_t *ids, uint16_t (*names)[SHZA_NAME_CHARS], uint32_t max);
uint32_t shza_selected_output(void);
int shza_select_output(uint32_t id);

/* ---- sound processing of the output now in use; setting also saves it as that device's profile of this user
 * (the mixer itself keeps nothing on disk: it runs as a system service). */
void shza_fx_defaults_params(shza_fx_params *p);
int shza_fx_get(shza_fx_params *p);
int shza_fx_set_params(const shza_fx_params *p);

/* ---- providing an external output (48 kHz stereo signed 16-bit; see the pace rule in the .c file) */
shza_output *shza_output_register(const wchar_t *device_name);
uint32_t shza_output_read(shza_output *o, int16_t *pcm, uint32_t frames, uint32_t timeout_ms);
void shza_output_set_latency(shza_output *o, uint32_t frames);
void shza_output_close(shza_output *o);

/* ---- providing an external microphone (48 kHz stereo signed 16-bit). While one is registered it is what programs record.
 * All calls from one thread. */
typedef struct shza_input shza_input;
shza_input *shza_input_register(const wchar_t *device_name);      /* NULL on failure (also: another one is there) */
int shza_input_wanted(shza_input *i);                   /* 1 while somebody records; reconnects after the mixer died */
uint32_t shza_input_write(shza_input *i, const int16_t *pcm, uint32_t frames);     /* never waits; returns frames taken */
void shza_input_close(shza_input *i);

/* ---- recording (modules that build shza_capclient.c instead of shza_client.c) */
typedef struct shza_capture shza_capture;
int shza_capture_present(void);                         /* 1 when a microphone or line input can be recorded */
/* Channels 1..2, rate 8000..192000, SHZA_FMT_*. NULL with the Win32 last error set (ERROR_ACCESS_DENIED: sandboxed). */
shza_capture *shza_capture_open(uint32_t format, uint32_t channels, uint32_t rate);
uint32_t shza_capture_read(shza_capture *c, void *data, uint32_t bytes);     /* never waits; returns whole frames */
void shza_capture_flush(shza_capture *c);               /* drops what is waiting */
void shza_capture_wait(shza_capture *c, uint32_t ms);   /* until more arrived or `ms` passed; reconnects */
uint32_t shza_capture_available(shza_capture *c);       /* frames (at the capture's rate) waiting to be read */
uint32_t shza_capture_dropped(shza_capture *c);         /* counts the times the reader was too slow */
void shza_capture_close(shza_capture *c);
#endif
