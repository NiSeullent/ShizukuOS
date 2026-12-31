/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS media engine (shzmedia.dll, win64/media): plays the video and music files of an ordinary person.
 * Containers and codecs come from FFmpeg (LGPL) and dav1d; sound goes out through winmm waveOut; pictures are CPU
 * scaled to 32-bit BGRA. Link with -lshzmedia, or load it with LoadLibrary.
 *
 * A player runs on its own threads. The calls below may be made from any thread and do not block on decoding.
 * Notifications are posted to cfg.notify as `cfg.message` with wParam = SHZM_EV_*, lParam = the player. */
#ifndef SHZMEDIA_H
#define SHZMEDIA_H

#include <windows.h>
#include <stdint.h>

#ifdef BUILDING_SHZMEDIA
#define SHZM_API __declspec(dllexport)
#else
#define SHZM_API __declspec(dllimport)
#endif

#define SHZM_TEXT 200

enum { SHZM_KIND_NONE, SHZM_KIND_AUDIO, SHZM_KIND_VIDEO };

typedef struct shzm_info {
    uint32_t size;                 /* = sizeof(shzm_info), set by the caller */
    int has_video, has_audio;
    int width, height;             /* as shown: pixel aspect and rotation applied */
    int frame_rate_milli;          /* 29970 = 29.97 fps; 0 unknown */
    int64_t duration_ms;           /* 0 unknown */
    int sample_rate, channels;
    int audio_tracks, subtitle_tracks;
    int has_cover;                 /* an embedded picture */
    int year, track;
    wchar_t container[24], video_codec[24], audio_codec[24];
    wchar_t title[SHZM_TEXT], artist[SHZM_TEXT], album[SHZM_TEXT], album_artist[SHZM_TEXT], genre[64];
} shzm_info;

/* SHZM_KIND_* from the file name's extension (no file access) */
SHZM_API int shzm_kind(const wchar_t *path);
/* 1 = a media file the engine can open; fills info */
SHZM_API int shzm_probe(const wchar_t *path, shzm_info *info);
/* the embedded cover picture, still encoded (JPEG/PNG/...). 1 = found; release with shzm_free */
SHZM_API int shzm_cover(const wchar_t *path, void **data, uint32_t *bytes);
/* a video frame (about a tenth in) or the cover art, scaled to fit max_w x max_h, top-down BGRA; shzm_free */
SHZM_API int shzm_thumbnail(const wchar_t *path, int max_w, int max_h, uint32_t **pixels, int *w, int *h);
SHZM_API void shzm_free(void *p);

typedef struct shzm_player shzm_player;

enum { SHZM_PLAYING = 1, SHZM_PAUSED, SHZM_ENDED, SHZM_FAILED };
enum {
    SHZM_EV_STATE = 1,             /* playing / paused / ended / failed changed */
    SHZM_EV_FRAME,                 /* a new picture: shzm_frame_acquire */
};
#define SHZM_NO_VIDEO     0x1u
#define SHZM_NO_AUDIO     0x2u
#define SHZM_START_PAUSED 0x4u
#define SHZM_NO_SUBTITLES 0x8u

typedef struct shzm_config {
    uint32_t size;                 /* = sizeof(shzm_config) */
    uint32_t flags;                /* SHZM_NO_* */
    HWND notify;                   /* may be NULL */
    UINT message;
    int video_width, video_height; /* largest picture wanted; 0 = the file's own size */
    int64_t start_ms;
} shzm_config;

/* NULL on failure; shzm_last_error() says why (Korean). Playback starts at once unless SHZM_START_PAUSED. */
SHZM_API shzm_player *shzm_open(const wchar_t *path, const shzm_config *cfg);
SHZM_API void shzm_close(shzm_player *p);
SHZM_API const wchar_t *shzm_last_error(void);
/* why a player is SHZM_FAILED, or a warning such as "no audio device"; "" if nothing */
SHZM_API const wchar_t *shzm_error(shzm_player *p);
SHZM_API void shzm_get_info(shzm_player *p, shzm_info *info);

SHZM_API void shzm_play(shzm_player *p);          /* from the start when ended */
SHZM_API void shzm_pause(shzm_player *p);
SHZM_API void shzm_seek(shzm_player *p, int64_t ms);
SHZM_API int shzm_state(shzm_player *p);
SHZM_API int64_t shzm_position(shzm_player *p);
SHZM_API int64_t shzm_duration(shzm_player *p);
SHZM_API void shzm_set_volume(shzm_player *p, int volume /* 0..100 */, int muted);

/* The picture that is due now. 1 = *pixels (top-down BGRA, stride w*4) stays valid until shzm_frame_release. */
SHZM_API void shzm_set_video_size(shzm_player *p, int max_w, int max_h);
SHZM_API int shzm_frame_acquire(shzm_player *p, const uint32_t **pixels, int *w, int *h);
SHZM_API void shzm_frame_release(shzm_player *p);

/* tracks: audio 0..n-1; subtitles 0..n-1 or -1 for off. Names are for a menu. */
SHZM_API int shzm_audio_count(shzm_player *p);
SHZM_API int shzm_audio_current(shzm_player *p);
SHZM_API void shzm_audio_name(shzm_player *p, int index, wchar_t *out, int cap);
SHZM_API void shzm_audio_select(shzm_player *p, int index);
SHZM_API int shzm_subtitle_count(shzm_player *p);
SHZM_API int shzm_subtitle_current(shzm_player *p);
SHZM_API void shzm_subtitle_name(shzm_player *p, int index, wchar_t *out, int cap);
SHZM_API void shzm_subtitle_select(shzm_player *p, int index);
SHZM_API int shzm_subtitle_load(shzm_player *p, const wchar_t *path);   /* .srt .smi .ass .ssa .vtt; selects it */
/* the text on screen now ("" if none). Returns a number that changes whenever the text changes. */
SHZM_API unsigned shzm_subtitle_text(shzm_player *p, wchar_t *out, int cap);

/* A child window of `parent` that shows the player's pictures and subtitles by itself (MCI, DirectShow, simple
 * programs). It belongs to the calling thread, which must pump messages. Destroyed by shzm_close. */
SHZM_API HWND shzm_window_create(shzm_player *p, HWND parent, int x, int y, int w, int h);
#endif
