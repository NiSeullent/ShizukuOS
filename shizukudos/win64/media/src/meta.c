/* SPDX-License-Identifier: GPL-2.0-only
 * What a media file is: streams, tags, cover art, thumbnails; and the CPU picture conversion every consumer shares. */
#include <stdlib.h>
#include <string.h>
#include <libavutil/display.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libavutil/pixdesc.h>
#include "engine.h"

SHZM_API void shzm_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

SHZM_API int shzm_kind(const wchar_t *path)
{
    static const wchar_t *const video[] = { L"mp4", L"m4v", L"mkv", L"webm", L"avi", L"mov", L"wmv", L"asf", L"flv",
        L"mpg", L"mpeg", L"ts", L"m2ts", L"mts", L"vob", L"ogv", L"3gp", L"3g2", L"divx", L"rm", L"rmvb", NULL };
    static const wchar_t *const audio[] = { L"mp3", L"m4a", L"aac", L"flac", L"ogg", L"oga", L"opus", L"wav", L"wma",
        L"aiff", L"aif", L"ape", L"wv", L"tta", L"mka", L"ac3", L"dts", L"amr", L"au", L"mp2", L"mpc", NULL };
    const wchar_t *ext = shzm_extension(path);
    int i;

    if (!*ext) return SHZM_KIND_NONE;
    ++ext;
    for (i = 0; video[i]; ++i) if (!lstrcmpiW(ext, video[i])) return SHZM_KIND_VIDEO;
    for (i = 0; audio[i]; ++i) if (!lstrcmpiW(ext, audio[i])) return SHZM_KIND_AUDIO;
    return SHZM_KIND_NONE;
}

int shzm_video_stream(AVFormatContext *f)
{
    unsigned i;
    int best = av_find_best_stream(f, AVMEDIA_TYPE_VIDEO, -1, -1, NULL, 0);
    if (best >= 0 && !(f->streams[best]->disposition & AV_DISPOSITION_ATTACHED_PIC)) return best;
    for (i = 0; i < f->nb_streams; ++i)
        if (f->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_VIDEO &&
            !(f->streams[i]->disposition & AV_DISPOSITION_ATTACHED_PIC)) return (int)i;
    return -1;
}

int shzm_cover_stream(AVFormatContext *f)
{
    unsigned i;
    for (i = 0; i < f->nb_streams; ++i)
        if ((f->streams[i]->disposition & AV_DISPOSITION_ATTACHED_PIC) && f->streams[i]->attached_pic.size > 0) return (int)i;
    return -1;
}

int shzm_rotation(const AVStream *st)
{
    const AVPacketSideData *sd = av_packet_side_data_get(st->codecpar->coded_side_data, st->codecpar->nb_coded_side_data,
                                                         AV_PKT_DATA_DISPLAYMATRIX);
    double turn;
    int quarter;

    if (!sd || sd->size < 9 * sizeof(int32_t)) return 0;
    turn = -av_display_rotation_get((const int32_t *)sd->data);
    if (turn != turn) return 0;
    quarter = (int)((turn + (turn < 0 ? -45.0 : 45.0)) / 90.0) % 4;
    if (quarter < 0) quarter += 4;
    return quarter * 90;
}

static void tag(AVFormatContext *f, const char *key, const char *other, wchar_t *out, int cap)
{
    const AVDictionaryEntry *e = NULL;
    char utf8[1024];
    int audio;
    unsigned i;

    e = av_dict_get(f->metadata, key, NULL, 0);
    if (!e && other) e = av_dict_get(f->metadata, other, NULL, 0);
    /* Ogg keeps its comments on the stream */
    audio = av_find_best_stream(f, AVMEDIA_TYPE_AUDIO, -1, -1, NULL, 0);
    for (i = 0; !e && i < f->nb_streams; ++i)
        if ((int)i == audio) e = av_dict_get(f->streams[i]->metadata, key, NULL, 0);
    out[0] = 0;
    if (!e) return;
    tx_tag(e->value, utf8, sizeof utf8);
    tx_utf16(utf8, (uint16_t *)out, (size_t)cap);
}

static void widen(const char *s, wchar_t *out, int cap)
{
    int i;
    for (i = 0; i + 1 < cap && s && s[i] && s[i] != ','; ++i) out[i] = (wchar_t)(unsigned char)s[i];
    out[i] = 0;
}

void shzm_fill_info(AVFormatContext *f, shzm_info *info)
{
    int v = shzm_video_stream(f), a = av_find_best_stream(f, AVMEDIA_TYPE_AUDIO, -1, -1, NULL, 0);
    wchar_t number[64];
    unsigned i;
    uint32_t size = info->size;

    memset(info, 0, sizeof *info);
    info->size = size;
    widen(f->iformat->name, info->container, 24);
    if (f->duration != AV_NOPTS_VALUE && f->duration > 0) info->duration_ms = f->duration / (AV_TIME_BASE / 1000);
    if (v >= 0) {
        AVStream *st = f->streams[v];
        AVRational sar = av_guess_sample_aspect_ratio(f, st, NULL), rate = av_guess_frame_rate(f, st, NULL);
        int w = st->codecpar->width, h = st->codecpar->height, turn = shzm_rotation(st);
        info->has_video = 1;
        if (sar.num > 0 && sar.den > 0) w = (int)av_rescale(w, sar.num, sar.den);
        info->width = turn % 180 ? h : w;
        info->height = turn % 180 ? w : h;
        if (rate.num > 0 && rate.den > 0) info->frame_rate_milli = (int)av_rescale(rate.num, 1000, rate.den);
        widen(avcodec_get_name(st->codecpar->codec_id), info->video_codec, 24);
    }
    if (a >= 0) {
        AVCodecParameters *par = f->streams[a]->codecpar;
        info->has_audio = 1;
        info->sample_rate = par->sample_rate;
        info->channels = par->ch_layout.nb_channels;
        widen(avcodec_get_name(par->codec_id), info->audio_codec, 24);
    }
    for (i = 0; i < f->nb_streams; ++i) {
        const AVCodecDescriptor *d;
        if (f->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_AUDIO) ++info->audio_tracks;
        if (f->streams[i]->codecpar->codec_type != AVMEDIA_TYPE_SUBTITLE) continue;
        d = avcodec_descriptor_get(f->streams[i]->codecpar->codec_id);
        if (d && (d->props & AV_CODEC_PROP_TEXT_SUB)) ++info->subtitle_tracks;
    }
    info->has_cover = shzm_cover_stream(f) >= 0;
    tag(f, "title", NULL, info->title, SHZM_TEXT);
    tag(f, "artist", "author", info->artist, SHZM_TEXT);
    tag(f, "album", NULL, info->album, SHZM_TEXT);
    tag(f, "album_artist", NULL, info->album_artist, SHZM_TEXT);
    tag(f, "genre", NULL, info->genre, 64);
    tag(f, "date", "year", number, 64);
    info->year = number[0] ? _wtoi(number) : 0;
    tag(f, "track", NULL, number, 64);
    info->track = number[0] ? _wtoi(number) : 0;
}

AVCodecContext *shzm_open_decoder(AVStream *st, int threads)
{
    const AVCodec *codec = NULL;
    AVCodecContext *c;

    /* FFmpeg's own AV1 decoder only drives hardware: take dav1d */
    if (st->codecpar->codec_id == AV_CODEC_ID_AV1) codec = avcodec_find_decoder_by_name("libdav1d");
    if (!codec) codec = avcodec_find_decoder(st->codecpar->codec_id);
    if (!codec) return NULL;
    c = avcodec_alloc_context3(codec);
    if (!c) return NULL;
    if (avcodec_parameters_to_context(c, st->codecpar) < 0) goto fail;
    c->pkt_timebase = st->time_base;
    c->max_pixels = SHZM_MAX_PIXELS;
    c->thread_count = threads;
    c->thread_type = FF_THREAD_FRAME | FF_THREAD_SLICE;
    if (avcodec_open2(c, codec, NULL) < 0) goto fail;
    return c;
fail:
    avcodec_free_context(&c);
    return NULL;
}

static int grow(uint32_t **px, size_t *cap, size_t n)
{
    uint32_t *to;
    if (*cap >= n) return 1;
    /* swscale may write a little past the row end with SIMD */
    to = *px ? HeapReAlloc(GetProcessHeap(), 0, *px, n * 4 + 256) : HeapAlloc(GetProcessHeap(), 0, n * 4 + 256);
    if (!to) return 0;
    *px = to;
    *cap = n;
    return 1;
}

int shzm_scale(shzm_scaler *s, const AVFrame *f, AVRational sar, int rotation, int max_w, int max_h, shzm_picture *out)
{
    int64_t dw = f->width, dh = f->height;
    int w, h, sw, sh, key[7], range, x, y;
    uint8_t *dst[4] = { 0 };
    int stride[4] = { 0 };
    uint32_t *into;

    if (f->width <= 0 || f->height <= 0 || f->format < 0) return 0;
    if (sar.num > 0 && sar.den > 0 && sar.num < sar.den * 16 && sar.den < sar.num * 16) dw = av_rescale(dw, sar.num, sar.den);
    if (rotation % 180) { int64_t t = dw; dw = dh; dh = t; }
    if (max_w <= 0 || max_h <= 0) { max_w = (int)dw; max_h = (int)dh; }
    if (max_w > 4096) max_w = 4096;
    if (max_h > 4096) max_h = 4096;
    w = max_w;
    h = (int)(dh * w / (dw > 0 ? dw : 1));
    if (h > max_h) { h = max_h; w = (int)(dw * h / (dh > 0 ? dh : 1)); }
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    sw = rotation % 180 ? h : w;              /* size before rotating */
    sh = rotation % 180 ? w : h;
    range = f->color_range == AVCOL_RANGE_JPEG;
    key[0] = f->width; key[1] = f->height; key[2] = f->format; key[3] = sw; key[4] = sh;
    key[5] = f->colorspace; key[6] = range;
    if (!s->sws || memcmp(key, s->key, sizeof key)) {
        int matrix = f->colorspace == AVCOL_SPC_BT709 ? SWS_CS_ITU709 :
                     f->colorspace == AVCOL_SPC_BT2020_NCL || f->colorspace == AVCOL_SPC_BT2020_CL ? SWS_CS_BT2020 :
                     f->colorspace == AVCOL_SPC_UNSPECIFIED && f->height >= 720 ? SWS_CS_ITU709 : SWS_CS_ITU601;
        sws_freeContext(s->sws);
        s->sws = sws_getContext(f->width, f->height, f->format, sw, sh, AV_PIX_FMT_BGRA,
                                SWS_FAST_BILINEAR, NULL, NULL, NULL);
        if (!s->sws) return 0;
        sws_setColorspaceDetails(s->sws, sws_getCoefficients(matrix), range,
                                 sws_getCoefficients(SWS_CS_DEFAULT), 1, 0, 1 << 16, 1 << 16);
        memcpy(s->key, key, sizeof key);
    }
    if (!grow(&out->px, &out->cap, (size_t)w * h)) return 0;
    if (rotation) {
        if (!grow(&s->tmp, &s->tmp_cap, (size_t)sw * sh)) return 0;
        into = s->tmp;
    } else {
        into = out->px;
    }
    dst[0] = (uint8_t *)into;
    stride[0] = sw * 4;
    if (sws_scale(s->sws, (const uint8_t *const *)f->data, f->linesize, 0, f->height, dst, stride) <= 0) return 0;
    out->w = w;
    out->h = h;
    if (rotation == 90)
        for (y = 0; y < h; ++y) for (x = 0; x < w; ++x) out->px[y * w + x] = into[(sh - 1 - x) * sw + y];
    else if (rotation == 180)
        for (y = 0; y < h; ++y) for (x = 0; x < w; ++x) out->px[y * w + x] = into[(sh - 1 - y) * sw + (sw - 1 - x)];
    else if (rotation == 270)
        for (y = 0; y < h; ++y) for (x = 0; x < w; ++x) out->px[y * w + x] = into[x * sw + (sw - 1 - y)];
    return 1;
}

void shzm_scaler_free(shzm_scaler *s)
{
    sws_freeContext(s->sws);
    shzm_free(s->tmp);
    memset(s, 0, sizeof *s);
}

SHZM_API int shzm_probe(const wchar_t *path, shzm_info *info)
{
    shzm_input in;
    int ok;

    if (!path || !info || info->size != sizeof *info || !shzm_input_open(&in, path)) return 0;
    shzm_fill_info(in.fmt, info);
    ok = info->has_audio || info->has_video;
    shzm_input_close(&in);
    return ok;
}

SHZM_API int shzm_cover(const wchar_t *path, void **data, uint32_t *bytes)
{
    shzm_input in;
    int i, ok = 0;

    if (!path || !data || !bytes || !shzm_input_open(&in, path)) return 0;
    i = shzm_cover_stream(in.fmt);
    if (i >= 0) {
        const AVPacket *p = &in.fmt->streams[i]->attached_pic;
        void *copy = p->size > 0 && p->size <= (16 << 20) ? HeapAlloc(GetProcessHeap(), 0, (size_t)p->size) : NULL;
        if (copy) {
            memcpy(copy, p->data, (size_t)p->size);
            *data = copy;
            *bytes = (uint32_t)p->size;
            ok = 1;
        }
    }
    shzm_input_close(&in);
    return ok;
}

/* the first picture decodable from stream `index`, after an optional seek */
static int first_frame(AVFormatContext *f, int index, AVCodecContext *c, AVFrame *frame)
{
    AVPacket *pkt = av_packet_alloc();
    int tries = 0, got = 0;

    if (!pkt) return 0;
    if (f->streams[index]->disposition & AV_DISPOSITION_ATTACHED_PIC) {
        if (avcodec_send_packet(c, &f->streams[index]->attached_pic) >= 0) {
            avcodec_send_packet(c, NULL);
            got = avcodec_receive_frame(c, frame) >= 0;
        }
    } else {
        while (!got && tries < 600) {
            int r = av_read_frame(f, pkt);
            if (r < 0) {
                avcodec_send_packet(c, NULL);
                got = avcodec_receive_frame(c, frame) >= 0;
                break;
            }
            if (pkt->stream_index == index) {
                ++tries;
                avcodec_send_packet(c, pkt);
                got = avcodec_receive_frame(c, frame) >= 0;
            }
            av_packet_unref(pkt);
        }
    }
    av_packet_free(&pkt);
    return got;
}

SHZM_API int shzm_thumbnail(const wchar_t *path, int max_w, int max_h, uint32_t **pixels, int *w, int *h)
{
    shzm_input in;
    shzm_scaler s = { 0 };
    shzm_picture pic = { 0 };
    AVCodecContext *c = NULL;
    AVFrame *frame = NULL;
    int index, cover, ok = 0;

    if (!path || !pixels || !w || !h || max_w <= 0 || max_h <= 0 || !shzm_input_open(&in, path)) return 0;
    index = shzm_video_stream(in.fmt);
    cover = shzm_cover_stream(in.fmt);
    /* music shows its cover; a video with a poster attached shows that too */
    if (cover >= 0) index = cover;
    if (index < 0) goto out;
    c = shzm_open_decoder(in.fmt->streams[index], 1);
    frame = av_frame_alloc();
    if (!c || !frame) goto out;
    if (index != cover && in.fmt->duration > 3 * AV_TIME_BASE) {
        int64_t at = in.fmt->duration / 10;
        if (at > 120 * (int64_t)AV_TIME_BASE) at = 120 * (int64_t)AV_TIME_BASE;
        if (in.fmt->start_time != AV_NOPTS_VALUE) at += in.fmt->start_time;
        av_seek_frame(in.fmt, -1, at, AVSEEK_FLAG_BACKWARD);
    }
    if (!first_frame(in.fmt, index, c, frame)) goto out;
    if (!shzm_scale(&s, frame, index == cover ? (AVRational){ 1, 1 } :
                    av_guess_sample_aspect_ratio(in.fmt, in.fmt->streams[index], frame),
                    index == cover ? 0 : shzm_rotation(in.fmt->streams[index]), max_w, max_h, &pic)) goto out;
    *pixels = pic.px;
    *w = pic.w;
    *h = pic.h;
    pic.px = NULL;
    ok = 1;
out:
    shzm_free(pic.px);
    shzm_scaler_free(&s);
    av_frame_free(&frame);
    avcodec_free_context(&c);
    shzm_input_close(&in);
    return ok;
}
