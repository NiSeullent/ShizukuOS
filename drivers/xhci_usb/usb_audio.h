/* SPDX-License-Identifier: GPL-2.0-only -- USB Audio Class 1 playback: the configuration descriptor and the sample
 * conversion. Pure functions; shizukudos/kernel64/usb_audio.c drives the device and test_usb_audio.c checks these on
 * the host. UAC2 and UAC3 devices are not recognised. */
#ifndef SHZ_USB_AUDIO_H
#define SHZ_USB_AUDIO_H
#include <stdint.h>

struct shzua_format {
    uint8_t ac_interface;           /* AudioControl interface, for feature unit requests */
    uint8_t alternate;              /* AudioStreaming alternate setting to select */
    uint8_t endpoint,interval;      /* isochronous OUT endpoint and its bInterval */
    uint8_t channels;               /* 1 or 2, 16 bits each */
    uint8_t rate_control;           /* the endpoint takes SET_CUR sampling frequency */
    uint8_t feature_unit,has_mute;  /* unit fed by the streaming terminal; 0: none */
    uint16_t max_packet;
    uint32_t rate;                  /* 48000 or 44100 */
};
/* Picks the playback format of AudioStreaming interface `as_interface` from a whole configuration descriptor:
 * PCM, 16 bit, 48000 before 44100 Hz, stereo before mono. period_scale: 8 for a high speed device (bInterval counts
 * microframes), 1 for full speed. Returns 1 when an alternate setting is usable, 0 otherwise. */
int shzua_parse(const uint8_t *config,uint32_t length,uint8_t as_interface,uint32_t period_scale,
                struct shzua_format *out);

/* Converts the kernel mixer's 48 kHz stereo 16-bit frames to the device's format by linear interpolation. */
struct shzua_convert {
    uint32_t step,phase;            /* source frames per output frame, 16.16 */
    int16_t current[2],next[2];
    uint8_t current_real,next_real,channels;
};
/* 1 and a frame, or 0 when the source has nothing now. */
typedef int (*shzua_pull)(void *context,int16_t frame[2]);
void shzua_convert_init(struct shzua_convert *,uint32_t rate,uint32_t channels);
/* Writes `frames` device frames (little endian); silence where the source ran dry. Returns how many carried audio. */
uint32_t shzua_render(struct shzua_convert *,uint8_t *out,uint32_t frames,shzua_pull,void *context);
/* Frames due in one service interval of `period_us`, keeping the fraction in *remainder (44100 Hz: 44 or 45). */
uint32_t shzua_due(uint32_t rate,uint32_t period_us,uint32_t *remainder);

/* Microphones. */
struct shzua_input {
    uint8_t ac_interface,alternate,endpoint,interval;   /* isochronous IN endpoint */
    uint8_t channels;               /* 1..8, 16 bits each; the first two are recorded */
    uint8_t rate_control,feature_unit,has_mute;
    uint16_t max_packet;
    uint32_t rate;                  /* 8000..48000 */
};
/* As shzua_parse, for the recording direction: PCM, 16 bit, the highest rate up to 48000 Hz. */
int shzua_parse_input(const uint8_t *config,uint32_t length,uint8_t as_interface,uint32_t period_scale,
                      struct shzua_input *out);
/* Device frames to the recorder's 48 kHz stereo, by linear interpolation. */
struct shzua_capture {
    uint32_t step,phase;            /* source frames per output frame, 16.16 */
    int16_t previous[2];
    uint8_t channels,primed;
};
typedef void (*shzua_push)(void *context,const int16_t frame[2]);
void shzua_capture_init(struct shzua_capture *,uint32_t rate,uint32_t channels);
/* `bytes` of little-endian device frames; a trailing part frame is dropped. */
void shzua_capture_bytes(struct shzua_capture *,const uint8_t *data,uint32_t bytes,shzua_push,void *context);
#endif
