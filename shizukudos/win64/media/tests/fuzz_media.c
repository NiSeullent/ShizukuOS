/* SPDX-License-Identifier: GPL-2.0-only
 * libFuzzer harness for what the media engine does with a file: open from memory (as media/src/io.c), find the
 * streams, decode sound, pictures and subtitles, seek, convert. Run through tests/fuzz.py, which builds the pinned
 * FFmpeg natively with ASan and UBSan. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/channel_layout.h>
#include <libswresample/swresample.h>
#include <libswscale/swscale.h>

#define PACKETS 80
#define PIXELS_MAX (2048 * 2048)

typedef struct mem { const uint8_t *data; int64_t size, pos; } mem;

static int read_mem(void *o, uint8_t *buf, int n)
{
    mem *m = o;
    int64_t left = m->size - m->pos;
    if (left <= 0) return AVERROR_EOF;
    if (n > left) n = (int)left;
    memcpy(buf, m->data + m->pos, n);
    m->pos += n;
    return n;
}

static int64_t seek_mem(void *o, int64_t at, int whence)
{
    mem *m = o;
    if (whence & AVSEEK_SIZE) return m->size;
    whence &= ~AVSEEK_FORCE;
    if (whence == SEEK_CUR) at += m->pos;
    else if (whence == SEEK_END) at += m->size;
    if (at < 0 || at > m->size) return AVERROR(EINVAL);
    return m->pos = at;
}

static AVCodecContext *decoder(AVStream *st)
{
    const AVCodec *codec = avcodec_find_decoder(st->codecpar->codec_id);
    AVCodecContext *c;
    if (!codec) return NULL;
    c = avcodec_alloc_context3(codec);
    if (!c) return NULL;
    if (avcodec_parameters_to_context(c, st->codecpar) < 0) { avcodec_free_context(&c); return NULL; }
    c->thread_count = 1;
    c->max_pixels = PIXELS_MAX;
    c->pkt_timebase = st->time_base;
    if (avcodec_open2(c, codec, NULL) < 0) { avcodec_free_context(&c); return NULL; }
    return c;
}

static void picture(const AVFrame *f)
{
    static struct SwsContext *sws;
    uint8_t *dst[4] = { 0 };
    int stride[4] = { 0 }, w = 64, h = 36;
    static uint8_t out[64 * 36 * 4 + 64];

    if (f->width <= 0 || f->height <= 0 || f->format < 0) return;
    sws = sws_getCachedContext(sws, f->width, f->height, f->format, w, h, AV_PIX_FMT_BGRA, SWS_BILINEAR, NULL, NULL, NULL);
    if (!sws) return;
    dst[0] = out;
    stride[0] = w * 4;
    sws_scale(sws, (const uint8_t *const *)f->data, f->linesize, 0, f->height, dst, stride);
}

static void sound(const AVFrame *f)
{
    SwrContext *swr = NULL;
    AVChannelLayout stereo = AV_CHANNEL_LAYOUT_STEREO;
    static int16_t out[2 * 16384];
    uint8_t *to = (uint8_t *)out;

    if (f->sample_rate <= 0 || f->nb_samples <= 0 || f->ch_layout.nb_channels <= 0) return;
    if (swr_alloc_set_opts2(&swr, &stereo, AV_SAMPLE_FMT_S16, 48000, &f->ch_layout, f->format, f->sample_rate, 0, NULL) >= 0 &&
        swr_init(swr) >= 0)
        swr_convert(swr, &to, 16384, (const uint8_t **)f->extended_data, f->nb_samples);
    swr_free(&swr);
}

static void drain(AVCodecContext *c, AVPacket *pkt, AVFrame *frame)
{
    int n = 0;
    if (avcodec_send_packet(c, pkt) < 0) return;
    while (n++ < 16 && avcodec_receive_frame(c, frame) >= 0) {
        if (c->codec_type == AVMEDIA_TYPE_VIDEO) picture(frame);
        else sound(frame);
        av_frame_unref(frame);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mem m = { data, (int64_t)size, 0 };
    AVIOContext *io;
    AVFormatContext *fmt;
    AVCodecContext *dec[64] = { 0 };
    AVPacket *pkt = av_packet_alloc();
    AVFrame *frame = av_frame_alloc();
    unsigned char *buffer = av_malloc(32768);
    static int quiet;
    unsigned i;
    int n;

    if (!quiet) { av_log_set_level(AV_LOG_QUIET); quiet = 1; }
    io = avio_alloc_context(buffer, 32768, 0, &m, read_mem, NULL, seek_mem);
    fmt = avformat_alloc_context();
    fmt->pb = io;
    fmt->flags |= AVFMT_FLAG_CUSTOM_IO;
    fmt->max_streams = 64;
    if (avformat_open_input(&fmt, "input", NULL, NULL) >= 0) {
        fmt->max_analyze_duration = 5 * AV_TIME_BASE;
        if (avformat_find_stream_info(fmt, NULL) >= 0) {
            for (i = 0; i < fmt->nb_streams && i < 64; ++i)
                if (fmt->streams[i]->codecpar->codec_type != AVMEDIA_TYPE_SUBTITLE) dec[i] = decoder(fmt->streams[i]);
            for (n = 0; n < PACKETS && av_read_frame(fmt, pkt) >= 0; ++n) {
                unsigned s = pkt->stream_index;
                if (s < 64 && s < fmt->nb_streams) {
                    AVStream *st = fmt->streams[s];
                    if (st->codecpar->codec_type == AVMEDIA_TYPE_SUBTITLE) {
                        AVCodecContext *c = decoder(st);
                        AVSubtitle sub;
                        int got = 0;
                        if (c && avcodec_decode_subtitle2(c, &sub, &got, pkt) >= 0 && got) avsubtitle_free(&sub);
                        avcodec_free_context(&c);
                    } else if (dec[s]) {
                        drain(dec[s], pkt, frame);
                    }
                }
                av_packet_unref(pkt);
                if (n == PACKETS / 2) av_seek_frame(fmt, -1, 0, AVSEEK_FLAG_BACKWARD);
            }
        }
        for (i = 0; i < 64; ++i) avcodec_free_context(&dec[i]);
        avformat_close_input(&fmt);
    }
    av_freep(&io->buffer);
    avio_context_free(&io);
    av_frame_free(&frame);
    av_packet_free(&pkt);
    return 0;
}
