/* SPDX-License-Identifier: GPL-2.0-only
 * Internal interface of shzmedia.dll. */
#ifndef SHZM_ENGINE_H
#define SHZM_ENGINE_H

#include <windows.h>
#include <stdint.h>
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/avutil.h>
#include <libswscale/swscale.h>
#include <libswresample/swresample.h>
#include "shzmedia.h"
#include "text.h"

#define SHZM_MAX_PIXELS (8192 * 4352)

/* ---- io.c: files and memory blocks through FFmpeg's AVIO; no FFmpeg protocol is built in */
typedef struct shzm_input {
    AVFormatContext *fmt;
    AVIOContext *io;
    HANDLE file;                   /* INVALID_HANDLE_VALUE for memory input */
    const uint8_t *mem;
    int64_t size, pos;
} shzm_input;

int shzm_input_open(shzm_input *in, const wchar_t *path);                       /* 1 ok; streams are analysed */
int shzm_input_open_mem(shzm_input *in, const uint8_t *data, size_t n, const char *name);
void shzm_input_close(shzm_input *in);
void shzm_utf8_of(const wchar_t *w, char *out, int cap);
const wchar_t *shzm_extension(const wchar_t *path);                             /* ".mp4" or L"" */

/* ---- meta.c */
int shzm_video_stream(AVFormatContext *f);                                      /* a real one, not cover art; -1 */
int shzm_cover_stream(AVFormatContext *f);
int shzm_rotation(const AVStream *st);                                          /* clockwise 0/90/180/270 */
void shzm_fill_info(AVFormatContext *f, shzm_info *info);
AVCodecContext *shzm_open_decoder(AVStream *st, int threads);

/* a picture as top-down BGRA scaled to fit */
typedef struct shzm_picture {
    uint32_t *px;
    int w, h;
    size_t cap;                    /* pixels allocated in px */
} shzm_picture;
typedef struct shzm_scaler {
    struct SwsContext *sws;
    int key[7];
    uint32_t *tmp;                 /* before rotation */
    size_t tmp_cap;
} shzm_scaler;
int shzm_scale(shzm_scaler *s, const AVFrame *f, AVRational sar, int rotation, int max_w, int max_h, shzm_picture *out);
void shzm_scaler_free(shzm_scaler *s);

/* ---- subs.c */
typedef struct shzm_subs shzm_subs;
shzm_subs *shzm_subs_new(void);
void shzm_subs_free(shzm_subs *s);
void shzm_subs_add_streams(shzm_subs *s, AVFormatContext *f);
void shzm_subs_packet(shzm_subs *s, AVFormatContext *f, const AVPacket *pkt, int64_t start_offset_ms);
int shzm_subs_load(shzm_subs *s, const wchar_t *path);                          /* track index or -1 */
void shzm_subs_load_siblings(shzm_subs *s, const wchar_t *media_path);
int shzm_subs_count(shzm_subs *s);
int shzm_subs_default(shzm_subs *s);
void shzm_subs_name(shzm_subs *s, int index, wchar_t *out, int cap);
int shzm_subs_text(shzm_subs *s, int index, int64_t ms, wchar_t *out, int cap);

/* ---- player.c */
void shzm_set_error(const wchar_t *text);
void shzm_player_set_window(shzm_player *p, HWND window);
HWND shzm_player_window(shzm_player *p);

#define SHZM_WM_REFRESH (WM_USER + 0x71)
#endif
