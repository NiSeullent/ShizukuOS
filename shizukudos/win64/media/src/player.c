/* SPDX-License-Identifier: GPL-2.0-only
 * The player: one thread demuxes into packet queues, one decodes and plays sound, one decodes and scales pictures.
 *
 * Time. The sound card is the clock while there is sound: waveOutGetPosition says what has really been consumed, and
 * pictures wait for it. Without sound (no track, no device, or the track has ended) the performance counter is used.
 * A seek raises `serial`; each consumer notices, flushes its decoder and drops everything before the target. */
#include <stdlib.h>
#include <string.h>
#include <libavutil/opt.h>
#include <libavutil/channel_layout.h>
#include <libavutil/mathematics.h>
#include <libavutil/avstring.h>
#include "engine.h"
#include <mmsystem.h>

#define OUT_RATE 48000
#define OUT_BUFFERS 12
#define OUT_FRAMES 2048
#define QUEUE_BYTES (12 << 20)
#define QUEUE_HARD_BYTES (64 << 20)
#define QUEUE_PACKETS 48

typedef struct node { struct node *next; AVPacket *pkt; } node;    /* pkt NULL: end of stream, drain */
typedef struct queue { node *head, *tail; int count; int64_t bytes; } queue;

struct shzm_player {
    CRITICAL_SECTION lock;
    CONDITION_VARIABLE cv;         /* anything changed */
    shzm_input in;
    int vstream, astream, rotation;
    queue vq, aq;
    HANDLE reader, audio, video, wave_event;
    shzm_info info;
    int64_t origin_ms;             /* the file's first timestamp */

    int quit, paused, failed, ended, eof;
    int audio_done, video_done;
    unsigned serial;
    int seek_pending;
    int64_t seek_to, target_ms;
    int seeking;                     /* the reader is moving to seek_going: the clock still shows the old place */
    int64_t seek_going;

    /* clock: at counter value clock_qpc the position was clock_ms */
    int64_t clock_ms;
    LONGLONG clock_qpc, qpc_hz;
    int clock_running, clock_audio;

    int volume, muted;
    wchar_t error[128];

    HWND notify, window;
    UINT message;

    shzm_subs *subs;
    int sub_track;
    wchar_t sub_shown[512];
    unsigned sub_serial;

    CRITICAL_SECTION frame_lock;
    shzm_picture front, back;
    int frame_posted;
    int max_w, max_h, size_changed;
};

static const wchar_t *g_error = L"";

void shzm_set_error(const wchar_t *text) { g_error = text; }
SHZM_API const wchar_t *shzm_last_error(void) { return g_error; }

/* ---------------------------------------------------------------- notifications and clock (lock held) */

static void post(shzm_player *p, int event)
{
    if (p->notify) PostMessageW(p->notify, p->message, (WPARAM)event, (LPARAM)p);
    if (p->window) PostMessageW(p->window, SHZM_WM_REFRESH, (WPARAM)event, (LPARAM)p);
}

static LONGLONG now_qpc(void)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

static int64_t clock_get(shzm_player *p)
{
    int64_t ahead;
    if (!p->clock_running || p->paused) return p->clock_ms;
    ahead = (now_qpc() - p->clock_qpc) * 1000 / p->qpc_hz;
    /* a sound card that stopped taking data must not let the pictures run away */
    if (p->clock_audio && ahead > 120) ahead = 120;
    return p->clock_ms + ahead;
}

static void clock_set(shzm_player *p, int64_t ms)
{
    p->clock_ms = ms;
    p->clock_qpc = now_qpc();
}

static void fail(shzm_player *p, const wchar_t *why)
{
    lstrcpynW(p->error, why, 128);
    p->failed = 1;
    post(p, SHZM_EV_STATE);
    WakeAllConditionVariable(&p->cv);
}

/* ---------------------------------------------------------------- packet queues (lock held) */

static int push(queue *q, AVPacket *pkt)
{
    node *n = HeapAlloc(GetProcessHeap(), 0, sizeof *n);
    if (!n) return 0;
    n->next = NULL;
    n->pkt = pkt;
    if (q->tail) q->tail->next = n;
    else q->head = n;
    q->tail = n;
    ++q->count;
    if (pkt) q->bytes += pkt->size;
    return 1;
}

static int pop(queue *q, AVPacket **pkt)
{
    node *n = q->head;
    if (!n) return 0;
    q->head = n->next;
    if (!q->head) q->tail = NULL;
    --q->count;
    if (n->pkt) q->bytes -= n->pkt->size;
    *pkt = n->pkt;
    HeapFree(GetProcessHeap(), 0, n);
    return 1;
}

static void flush(queue *q)
{
    AVPacket *pkt;
    while (pop(q, &pkt)) av_packet_free(&pkt);
}

/* ---------------------------------------------------------------- demuxer */

static int queues_full(shzm_player *p)
{
    int64_t bytes = p->vq.bytes + p->aq.bytes;
    int audio_has = p->astream < 0 || p->audio_done || p->aq.count >= QUEUE_PACKETS;
    int video_has = p->vstream < 0 || p->video_done || p->vq.count >= QUEUE_PACKETS;
    if (bytes >= QUEUE_HARD_BYTES) return 1;
    return bytes >= QUEUE_BYTES || (audio_has && video_has);
}

static void do_seek(shzm_player *p)                              /* lock held, released inside */
{
    int64_t to = p->seek_to, stamp = (to + p->origin_ms) * 1000;
    p->seek_pending = 0;
    p->seeking = 1;
    p->seek_going = to;
    LeaveCriticalSection(&p->lock);
    /* land on or before the target so it can be reached exactly by decoding forward */
    if (avformat_seek_file(p->in.fmt, -1, INT64_MIN, stamp, stamp, 0) < 0)
        av_seek_frame(p->in.fmt, -1, stamp, AVSEEK_FLAG_ANY);
    EnterCriticalSection(&p->lock);
    p->seeking = 0;
    if (p->seek_pending) return;                 /* a newer one arrived meanwhile */
    flush(&p->vq);
    flush(&p->aq);
    ++p->serial;
    p->target_ms = to;
    p->eof = p->audio_done = p->video_done = 0;
    p->ended = 0;
    p->clock_running = 0;
    p->clock_audio = 0;
    clock_set(p, to);
    WakeAllConditionVariable(&p->cv);
    SetEvent(p->wave_event);
    post(p, SHZM_EV_STATE);
}

static DWORD WINAPI reader_thread(LPVOID arg)
{
    shzm_player *p = arg;
    AVPacket *pkt = av_packet_alloc();

    EnterCriticalSection(&p->lock);
    while (!p->quit && pkt) {
        int r, astream = p->astream, finished;

        if (p->seek_pending) { do_seek(p); continue; }
        finished = p->eof && (p->astream < 0 || p->audio_done) && (p->vstream < 0 || p->video_done);
        if (finished && !p->ended) {
            p->ended = 1;
            clock_set(p, p->info.duration_ms ? p->info.duration_ms : clock_get(p));
            p->clock_running = 0;
            post(p, SHZM_EV_STATE);
        }
        if (p->eof || queues_full(p)) {
            SleepConditionVariableCS(&p->cv, &p->lock, 20);
            continue;
        }
        LeaveCriticalSection(&p->lock);
        r = av_read_frame(p->in.fmt, pkt);
        if (r >= 0 && pkt->stream_index != p->vstream && pkt->stream_index != astream)
            shzm_subs_packet(p->subs, p->in.fmt, pkt, p->origin_ms);
        EnterCriticalSection(&p->lock);
        if (p->seek_pending) { if (r >= 0) av_packet_unref(pkt); continue; }
        if (r < 0) {
            /* end of file, or damage the demuxer cannot pass: play what was read */
            if (p->vstream >= 0) push(&p->vq, NULL);
            if (p->astream >= 0) push(&p->aq, NULL);
            p->eof = 1;
        } else {
            queue *q = pkt->stream_index == p->vstream ? &p->vq : pkt->stream_index == p->astream ? &p->aq : NULL;
            if (q) {
                AVPacket *keep = av_packet_alloc();
                if (keep) {
                    av_packet_move_ref(keep, pkt);
                    if (!push(q, keep)) av_packet_free(&keep);
                }
            }
            av_packet_unref(pkt);
        }
        WakeAllConditionVariable(&p->cv);
    }
    LeaveCriticalSection(&p->lock);
    av_packet_free(&pkt);
    return 0;
}

/* ---------------------------------------------------------------- sound */

typedef struct sound {
    HWAVEOUT out;
    WAVEHDR hdr[OUT_BUFFERS];
    int16_t data[OUT_BUFFERS][OUT_FRAMES * 2];
    int16_t *fifo;                 /* converted, not yet handed to winmm; interleaved stereo */
    int fifo_cap, fifo_len;        /* in frames */
    AVCodecContext *dec;
    int stream;
    SwrContext *swr;
    AVChannelLayout in_layout;
    int in_rate, in_format;
    int64_t base_ms;               /* media time of the first sample after the last reset */
    DWORD base_pos;
    int based;
    int64_t next_ms;               /* media time of the sample after the fifo */
    int drained;
} sound;

static int fifo_room(sound *s, int frames)
{
    int need = s->fifo_len + frames;
    if (need > s->fifo_cap) {
        int16_t *to = av_realloc_array(s->fifo, (size_t)need + OUT_FRAMES, 4);
        if (!to) return 0;
        s->fifo = to;
        s->fifo_cap = need + OUT_FRAMES;
    }
    return 1;
}

/* one decoded frame -> 48 kHz stereo into the fifo, leaving out what precedes the seek target */
static void convert(shzm_player *p, sound *s, AVFrame *f, int64_t target)
{
    AVRational base = p->in.fmt->streams[s->stream]->time_base;
    int64_t pts = f->best_effort_timestamp, at;
    int got, room;
    uint8_t *out;

    if (f->sample_rate <= 0 || f->nb_samples <= 0 || f->ch_layout.nb_channels <= 0) return;
    at = pts == AV_NOPTS_VALUE ? s->next_ms : av_rescale_q(pts, base, (AVRational){ 1, 1000 }) - p->origin_ms;
    if (!s->swr || f->sample_rate != s->in_rate || f->format != s->in_format || av_channel_layout_compare(&f->ch_layout, &s->in_layout)) {
        AVChannelLayout stereo = AV_CHANNEL_LAYOUT_STEREO, in = { 0 };
        swr_free(&s->swr);
        if (f->ch_layout.order == AV_CHANNEL_ORDER_UNSPEC) av_channel_layout_default(&in, f->ch_layout.nb_channels);
        else av_channel_layout_copy(&in, &f->ch_layout);
        if (swr_alloc_set_opts2(&s->swr, &stereo, AV_SAMPLE_FMT_S16, OUT_RATE, &in, f->format, f->sample_rate, 0, NULL) < 0 ||
            swr_init(s->swr) < 0) {
            swr_free(&s->swr);
            av_channel_layout_uninit(&in);
            return;
        }
        av_channel_layout_uninit(&in);
        av_channel_layout_copy(&s->in_layout, &f->ch_layout);
        s->in_rate = f->sample_rate;
        s->in_format = f->format;
    }
    room = swr_get_out_samples(s->swr, f->nb_samples);
    if (room <= 0 || !fifo_room(s, room)) return;
    out = (uint8_t *)(s->fifo + s->fifo_len * 2);
    got = swr_convert(s->swr, &out, room, (const uint8_t **)f->extended_data, f->nb_samples);
    if (got <= 0) return;
    if (!s->based) {
        int64_t skip = at < target ? (target - at) * OUT_RATE / 1000 : 0;
        if (skip >= got) { s->next_ms = at + got * 1000 / OUT_RATE; return; }
        if (skip) memmove(s->fifo + s->fifo_len * 2, s->fifo + (s->fifo_len + skip) * 2, (size_t)(got - skip) * 4);
        got -= (int)skip;
        s->base_ms = at + skip * 1000 / OUT_RATE;
        s->based = 1;
    }
    s->fifo_len += got;
    s->next_ms = at + (int64_t)f->nb_samples * 1000 / f->sample_rate;
}

static void sound_reset(sound *s)
{
    MMTIME t = { 0 };
    if (s->out) {
        waveOutReset(s->out);
        t.wType = TIME_SAMPLES;
        s->base_pos = waveOutGetPosition(s->out, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_SAMPLES ? t.u.sample : 0;
    }
    if (s->dec) avcodec_flush_buffers(s->dec);
    swr_free(&s->swr);
    s->fifo_len = 0;
    s->based = 0;
    s->drained = 0;
}

static int sound_busy(sound *s)
{
    int i, n = 0;
    for (i = 0; i < OUT_BUFFERS; ++i) if (s->hdr[i].dwUser && !(s->hdr[i].dwFlags & WHDR_DONE)) ++n;
    return n;
}

static void apply_volume(int16_t *d, int frames, int volume, int muted)
{
    int i, gain = muted ? 0 : volume * volume;          /* 0..10000: closer to how loudness is heard */
    if (gain == 10000) return;
    for (i = 0; i < frames * 2; ++i) d[i] = (int16_t)(d[i] * gain / 10000);
}

static DWORD WINAPI audio_thread(LPVOID arg)
{
    shzm_player *p = arg;
    sound *s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    AVFrame *frame = av_frame_alloc();
    unsigned serial = 0;
    int64_t target = 0;
    int paused = 0, i, dev_paused = 0;
    DWORD retry_at = 0;
    WAVEFORMATEX fmt = { WAVE_FORMAT_PCM, 2, OUT_RATE, OUT_RATE * 4, 4, 16, 0 };

    if (!s || !frame) goto out;
    s->stream = -1;
    EnterCriticalSection(&p->lock);
    serial = p->serial - 1;
    while (!p->quit) {
        int changed = serial != p->serial, stream = p->astream, volume = p->volume, muted = p->muted, wrote = 0;
        if (changed) { serial = p->serial; target = p->target_ms; }
        paused = p->paused;
        LeaveCriticalSection(&p->lock);

        if (stream != s->stream) {
            avcodec_free_context(&s->dec);
            s->stream = stream;
            s->dec = shzm_open_decoder(p->in.fmt->streams[stream], 1);
        }
        if (!s->out && GetTickCount() >= retry_at) {
            MMRESULT r = waveOutOpen(&s->out, WAVE_MAPPER, &fmt, (DWORD_PTR)p->wave_event, 0, CALLBACK_EVENT);
            if (r != MMSYSERR_NOERROR) {
                s->out = NULL;
                retry_at = GetTickCount() + 1000;
                EnterCriticalSection(&p->lock);
                lstrcpynW(p->error, r == MMSYSERR_ALLOCATED ? L"다른 앱이 소리를 쓰고 있습니다" : L"소리를 낼 장치가 없습니다", 128);
                LeaveCriticalSection(&p->lock);
            } else {
                for (i = 0; i < OUT_BUFFERS; ++i) {
                    s->hdr[i].lpData = (LPSTR)s->data[i];
                    s->hdr[i].dwBufferLength = sizeof s->data[i];
                    s->hdr[i].dwUser = 0;
                    waveOutPrepareHeader(s->out, &s->hdr[i], sizeof s->hdr[i]);
                }
                dev_paused = 0;
                EnterCriticalSection(&p->lock);
                p->error[0] = 0;
                LeaveCriticalSection(&p->lock);
            }
        }
        if (changed) sound_reset(s);
        if (s->out && paused != dev_paused) {
            if (paused) waveOutPause(s->out); else waveOutRestart(s->out);
            dev_paused = paused;
        }

        /* decode until there is a buffer's worth */
        while (s->dec && !s->drained && s->fifo_len < OUT_FRAMES) {
            int r = avcodec_receive_frame(s->dec, frame);
            if (r >= 0) { convert(p, s, frame, target); av_frame_unref(frame); continue; }
            if (r == AVERROR_EOF) { s->drained = 1; break; }
            {
                AVPacket *pkt = NULL;
                int have;
                EnterCriticalSection(&p->lock);
                have = serial == p->serial && pop(&p->aq, &pkt);
                if (have) WakeAllConditionVariable(&p->cv);
                LeaveCriticalSection(&p->lock);
                if (!have) break;
                r = avcodec_send_packet(s->dec, pkt);       /* a damaged packet is skipped */
                av_packet_free(&pkt);
            }
        }
        if (!s->dec) {                                      /* no decoder for this track: discard it */
            AVPacket *pkt = NULL;
            EnterCriticalSection(&p->lock);
            while (serial == p->serial && pop(&p->aq, &pkt)) { if (!pkt) s->drained = 1; av_packet_free(&pkt); }
            LeaveCriticalSection(&p->lock);
        }

        /* hand full buffers to the device */
        for (i = 0; s->out && i < OUT_BUFFERS; ++i) {
            int n = s->fifo_len < OUT_FRAMES ? s->fifo_len : OUT_FRAMES;
            if (s->hdr[i].dwUser && !(s->hdr[i].dwFlags & WHDR_DONE)) continue;
            if (n <= 0 || (n < OUT_FRAMES && !s->drained)) break;
            memcpy(s->data[i], s->fifo, (size_t)n * 4);
            apply_volume(s->data[i], n, volume, muted);
            s->hdr[i].dwBufferLength = (DWORD)n * 4;
            s->hdr[i].dwFlags &= ~(DWORD)WHDR_DONE;
            s->hdr[i].dwUser = 1;
            if (waveOutWrite(s->out, &s->hdr[i], sizeof s->hdr[i]) != MMSYSERR_NOERROR) { s->hdr[i].dwUser = 0; break; }
            s->fifo_len -= n;
            memmove(s->fifo, s->fifo + n * 2, (size_t)s->fifo_len * 4);
            wrote = 1;
        }
        if (!s->out) s->fifo_len = 0;                       /* silent: the pictures run on the counter */

        EnterCriticalSection(&p->lock);
        if (serial == p->serial) {
            if (s->out && s->based) {
                MMTIME t = { 0 };
                t.wType = TIME_SAMPLES;
                if (waveOutGetPosition(s->out, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_SAMPLES) {
                    int64_t at = s->base_ms + (int64_t)(DWORD)(t.u.sample - s->base_pos) * 1000 / OUT_RATE;
                    if (sound_busy(s)) {
                        p->clock_audio = 1;
                        p->clock_running = 1;
                        if (!p->paused) clock_set(p, at);
                    }
                }
            }
            if (s->drained && (!s->out || (!s->fifo_len && !sound_busy(s)))) {
                if (!p->audio_done) {
                    p->audio_done = 1;
                    /* a longer picture track continues on the counter */
                    if (p->clock_audio) { p->clock_audio = 0; clock_set(p, p->clock_ms); }
                    else if (!p->clock_running) p->clock_running = 1, clock_set(p, p->clock_ms);
                    WakeAllConditionVariable(&p->cv);
                }
            } else if (!s->out && !p->clock_running) {
                p->clock_running = 1;
                clock_set(p, p->clock_ms);
            }
        }
        if (!p->quit && serial == p->serial) {
            /* without a device, audio-only files still advance and end */
            if (!s->out && p->vstream < 0) fail(p, p->error);
            LeaveCriticalSection(&p->lock);
            if (!wrote) WaitForSingleObject(p->wave_event, 10);
            EnterCriticalSection(&p->lock);
        }
        if (p->failed) break;
    }
    LeaveCriticalSection(&p->lock);
out:
    if (s) {
        if (s->out) {
            waveOutReset(s->out);
            for (i = 0; i < OUT_BUFFERS; ++i)
                if (s->hdr[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(s->out, &s->hdr[i], sizeof s->hdr[i]);
            waveOutClose(s->out);
        }
        swr_free(&s->swr);
        av_channel_layout_uninit(&s->in_layout);
        avcodec_free_context(&s->dec);
        av_free(s->fifo);
        HeapFree(GetProcessHeap(), 0, s);
    }
    av_frame_free(&frame);
    return 0;
}

/* ---------------------------------------------------------------- pictures */

static void show(shzm_player *p, shzm_scaler *sc, const AVFrame *f)
{
    AVRational sar = av_guess_sample_aspect_ratio(p->in.fmt, p->in.fmt->streams[p->vstream], (AVFrame *)f);
    int w, h;
    shzm_picture swap;

    EnterCriticalSection(&p->lock);
    w = p->max_w;
    h = p->max_h;
    p->size_changed = 0;
    LeaveCriticalSection(&p->lock);
    if (!shzm_scale(sc, f, sar, p->rotation, w, h, &p->back)) return;
    EnterCriticalSection(&p->frame_lock);
    swap = p->front;
    p->front = p->back;
    p->back = swap;
    LeaveCriticalSection(&p->frame_lock);
    EnterCriticalSection(&p->lock);
    if (!p->frame_posted) {
        p->frame_posted = 1;
        post(p, SHZM_EV_FRAME);
    }
    LeaveCriticalSection(&p->lock);
}

static DWORD WINAPI video_thread(LPVOID arg)
{
    shzm_player *p = arg;
    AVStream *st = p->in.fmt->streams[p->vstream];
    AVFrame *frame = av_frame_alloc(), *kept = av_frame_alloc();
    AVCodecContext *dec;
    shzm_scaler sc = { 0 };
    SYSTEM_INFO si;
    unsigned serial;
    int64_t target = 0, last_pts = 0, last_shown = 0;
    int first = 1, threads;

    GetSystemInfo(&si);
    threads = si.dwNumberOfProcessors < 2 ? 1 : si.dwNumberOfProcessors > 4 ? 4 : (int)si.dwNumberOfProcessors;
    dec = shzm_open_decoder(st, threads);
    EnterCriticalSection(&p->lock);
    if (!dec) {
        lstrcpynW(p->error, L"이 동영상 코덱은 지원하지 않습니다", 128);
        if (p->astream < 0) fail(p, p->error);
    }
    serial = p->serial - 1;
    while (!p->quit && !p->failed && frame && kept) {
        AVPacket *pkt = NULL;
        int64_t pts, late;
        int r;

        if (serial != p->serial) {
            serial = p->serial;
            target = p->target_ms;
            first = 1;
            LeaveCriticalSection(&p->lock);
            if (dec) avcodec_flush_buffers(dec);
            EnterCriticalSection(&p->lock);
            continue;
        }
        if (p->size_changed && kept->buf[0]) {          /* resized while paused or between frames */
            LeaveCriticalSection(&p->lock);
            show(p, &sc, kept);
            EnterCriticalSection(&p->lock);
            continue;
        }
        if (!dec) {
            while (pop(&p->vq, &pkt)) { if (!pkt) p->video_done = 1; av_packet_free(&pkt); }
            WakeAllConditionVariable(&p->cv);
            SleepConditionVariableCS(&p->cv, &p->lock, 20);
            continue;
        }
        if (p->video_done) { SleepConditionVariableCS(&p->cv, &p->lock, 20); continue; }
        LeaveCriticalSection(&p->lock);
        r = avcodec_receive_frame(dec, frame);
        EnterCriticalSection(&p->lock);
        if (serial != p->serial) { av_frame_unref(frame); continue; }
        if (r == AVERROR_EOF) {
            p->video_done = 1;
            WakeAllConditionVariable(&p->cv);
            continue;
        }
        if (r < 0) {
            if (!pop(&p->vq, &pkt)) { SleepConditionVariableCS(&p->cv, &p->lock, 10); continue; }
            WakeAllConditionVariable(&p->cv);
            LeaveCriticalSection(&p->lock);
            avcodec_send_packet(dec, pkt);              /* a damaged packet is skipped */
            av_packet_free(&pkt);
            EnterCriticalSection(&p->lock);
            continue;
        }
        pts = frame->best_effort_timestamp == AV_NOPTS_VALUE ? last_pts + 33 :
              av_rescale_q(frame->best_effort_timestamp, st->time_base, (AVRational){ 1, 1000 }) - p->origin_ms;
        last_pts = pts;
        if (first && pts + 40 < target && !(p->eof && !p->vq.count)) { av_frame_unref(frame); continue; }
        /* wait for the clock; the first picture after a seek is shown at once, as a preview */
        while (!first && !p->quit && serial == p->serial && !p->size_changed) {
            int64_t ahead = pts - clock_get(p);
            if (p->clock_running && !p->paused && ahead <= 4) break;
            SleepConditionVariableCS(&p->cv, &p->lock, !p->paused && p->clock_running && ahead < 12 ? (DWORD)(ahead > 1 ? ahead : 1) : 12);
        }
        if (p->quit || serial != p->serial) { av_frame_unref(frame); continue; }
        if (p->size_changed && kept->buf[0] && !first) {
            LeaveCriticalSection(&p->lock);
            show(p, &sc, kept);
            EnterCriticalSection(&p->lock);
        }
        late = first ? 0 : clock_get(p) - pts;
        if (first && p->astream < 0) {
            clock_set(p, pts > target ? pts : target);
            p->clock_running = 1;
        }
        first = 0;
        /* too slow for this file: give up pictures (and decoder polish) rather than sound */
        if (late > 300) { dec->skip_frame = AVDISCARD_NONREF; dec->skip_loop_filter = AVDISCARD_ALL; }
        else if (late < 30) { dec->skip_frame = AVDISCARD_DEFAULT; dec->skip_loop_filter = AVDISCARD_DEFAULT; }
        av_frame_unref(kept);
        av_frame_move_ref(kept, frame);
        if (late > 90 && p->vq.count > 2 && clock_get(p) - last_shown < 500) continue;
        last_shown = clock_get(p);
        LeaveCriticalSection(&p->lock);
        show(p, &sc, kept);
        EnterCriticalSection(&p->lock);
    }
    LeaveCriticalSection(&p->lock);
    shzm_scaler_free(&sc);
    avcodec_free_context(&dec);
    av_frame_free(&frame);
    av_frame_free(&kept);
    return 0;
}

/* ---------------------------------------------------------------- interface */

SHZM_API shzm_player *shzm_open(const wchar_t *path, const shzm_config *cfg)
{
    shzm_player *p;
    LARGE_INTEGER hz;
    shzm_config c = { 0 };

    g_error = L"";
    if (cfg) {
        if (cfg->size != sizeof *cfg) { g_error = L"잘못된 요청입니다"; return NULL; }
        c = *cfg;
    }
    p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *p);
    if (!p || !path) { if (p) HeapFree(GetProcessHeap(), 0, p); g_error = L"메모리가 부족합니다"; return NULL; }
    if (!shzm_input_open(&p->in, path)) {
        g_error = GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES ? L"파일을 찾을 수 없습니다" :
                                                                        L"재생할 수 없는 형식이거나 손상된 파일입니다";
        HeapFree(GetProcessHeap(), 0, p);
        return NULL;
    }
    p->info.size = sizeof p->info;
    shzm_fill_info(p->in.fmt, &p->info);
    p->vstream = c.flags & SHZM_NO_VIDEO ? -1 : shzm_video_stream(p->in.fmt);
    p->astream = c.flags & SHZM_NO_AUDIO ? -1 : av_find_best_stream(p->in.fmt, AVMEDIA_TYPE_AUDIO, -1, p->vstream, NULL, 0);
    if (p->astream < 0) p->astream = -1;
    if (p->vstream < 0 && p->astream < 0) {
        g_error = L"재생할 소리나 영상이 없습니다";
        shzm_input_close(&p->in);
        HeapFree(GetProcessHeap(), 0, p);
        return NULL;
    }
    if (p->vstream >= 0) p->rotation = shzm_rotation(p->in.fmt->streams[p->vstream]);
    p->origin_ms = p->in.fmt->start_time == AV_NOPTS_VALUE ? 0 : p->in.fmt->start_time / 1000;
    InitializeCriticalSection(&p->lock);
    InitializeCriticalSection(&p->frame_lock);
    InitializeConditionVariable(&p->cv);
    QueryPerformanceFrequency(&hz);
    p->qpc_hz = hz.QuadPart;
    p->wave_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    p->volume = 100;
    p->paused = !!(c.flags & SHZM_START_PAUSED);
    p->notify = c.notify;
    p->message = c.message;
    p->max_w = c.video_width;
    p->max_h = c.video_height;
    p->subs = shzm_subs_new();
    p->sub_track = -1;
    if (p->subs && p->vstream >= 0 && !(c.flags & SHZM_NO_SUBTITLES)) {
        shzm_subs_add_streams(p->subs, p->in.fmt);
        shzm_subs_load_siblings(p->subs, path);
        p->sub_track = shzm_subs_default(p->subs);
    }
    if (c.start_ms > 0) { p->seek_pending = 1; p->seek_to = c.start_ms; }
    if (!p->wave_event || !p->subs) goto fail;
    p->reader = CreateThread(NULL, 0, reader_thread, p, 0, NULL);
    if (!p->reader) goto fail;
    if (p->astream >= 0 && !(p->audio = CreateThread(NULL, 0, audio_thread, p, 0, NULL))) goto fail;
    if (p->astream >= 0) SetThreadPriority(p->audio, THREAD_PRIORITY_ABOVE_NORMAL);
    if (p->vstream >= 0 && !(p->video = CreateThread(NULL, 0, video_thread, p, 0, NULL))) goto fail;
    return p;
fail:
    g_error = L"재생을 시작할 수 없습니다";
    shzm_close(p);
    return NULL;
}

SHZM_API void shzm_close(shzm_player *p)
{
    HWND window;
    if (!p) return;
    EnterCriticalSection(&p->lock);
    p->quit = 1;
    window = p->window;
    p->window = NULL;
    p->notify = NULL;
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->lock);
    if (window) DestroyWindow(window);
    if (p->wave_event) SetEvent(p->wave_event);
    if (p->reader) { WaitForSingleObject(p->reader, INFINITE); CloseHandle(p->reader); }
    if (p->audio) { SetEvent(p->wave_event); WaitForSingleObject(p->audio, INFINITE); CloseHandle(p->audio); }
    if (p->video) { WaitForSingleObject(p->video, INFINITE); CloseHandle(p->video); }
    flush(&p->vq);
    flush(&p->aq);
    shzm_subs_free(p->subs);
    shzm_free(p->front.px);
    shzm_free(p->back.px);
    if (p->wave_event) CloseHandle(p->wave_event);
    shzm_input_close(&p->in);
    DeleteCriticalSection(&p->lock);
    DeleteCriticalSection(&p->frame_lock);
    HeapFree(GetProcessHeap(), 0, p);
}

SHZM_API const wchar_t *shzm_error(shzm_player *p) { return p ? p->error : L""; }
SHZM_API void shzm_get_info(shzm_player *p, shzm_info *info) { if (p && info && info->size == sizeof *info) *info = p->info; }

SHZM_API void shzm_seek(shzm_player *p, int64_t ms)
{
    if (!p) return;
    EnterCriticalSection(&p->lock);
    if (p->info.duration_ms && ms > p->info.duration_ms - 200) ms = p->info.duration_ms - 200;
    if (ms < 0) ms = 0;
    p->seek_to = ms;
    p->seek_pending = 1;
    p->ended = 0;
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->lock);
}

SHZM_API void shzm_play(shzm_player *p)
{
    int again;
    if (!p) return;
    EnterCriticalSection(&p->lock);
    again = p->ended;
    if (p->paused) {
        p->paused = 0;
        p->clock_qpc = now_qpc();
        post(p, SHZM_EV_STATE);
    }
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->lock);
    SetEvent(p->wave_event);
    if (again) shzm_seek(p, 0);
}

SHZM_API void shzm_pause(shzm_player *p)
{
    if (!p) return;
    EnterCriticalSection(&p->lock);
    if (!p->paused) {
        clock_set(p, clock_get(p));
        p->paused = 1;
        post(p, SHZM_EV_STATE);
    }
    WakeAllConditionVariable(&p->cv);
    LeaveCriticalSection(&p->lock);
    SetEvent(p->wave_event);
}

SHZM_API int shzm_state(shzm_player *p)
{
    int state;
    if (!p) return 0;
    EnterCriticalSection(&p->lock);
    state = p->failed ? SHZM_FAILED : p->ended ? SHZM_ENDED : p->paused ? SHZM_PAUSED : SHZM_PLAYING;
    LeaveCriticalSection(&p->lock);
    return state;
}

SHZM_API int64_t shzm_position(shzm_player *p)
{
    int64_t ms;
    if (!p) return 0;
    EnterCriticalSection(&p->lock);
    ms = p->seek_pending ? p->seek_to : p->seeking ? p->seek_going : clock_get(p);
    if (ms < 0) ms = 0;
    if (p->info.duration_ms && ms > p->info.duration_ms) ms = p->info.duration_ms;
    LeaveCriticalSection(&p->lock);
    return ms;
}

SHZM_API int64_t shzm_duration(shzm_player *p) { return p ? p->info.duration_ms : 0; }

SHZM_API void shzm_set_volume(shzm_player *p, int volume, int muted)
{
    if (!p) return;
    EnterCriticalSection(&p->lock);
    p->volume = volume < 0 ? 0 : volume > 100 ? 100 : volume;
    p->muted = !!muted;
    LeaveCriticalSection(&p->lock);
}

SHZM_API void shzm_set_video_size(shzm_player *p, int w, int h)
{
    if (!p) return;
    EnterCriticalSection(&p->lock);
    if (p->max_w != w || p->max_h != h) {
        p->max_w = w;
        p->max_h = h;
        p->size_changed = 1;
        WakeAllConditionVariable(&p->cv);
    }
    LeaveCriticalSection(&p->lock);
}

SHZM_API int shzm_frame_acquire(shzm_player *p, const uint32_t **pixels, int *w, int *h)
{
    if (!p || !pixels || !w || !h) return 0;
    EnterCriticalSection(&p->lock);
    p->frame_posted = 0;
    LeaveCriticalSection(&p->lock);
    EnterCriticalSection(&p->frame_lock);
    if (!p->front.px || !p->front.w) { LeaveCriticalSection(&p->frame_lock); return 0; }
    *pixels = p->front.px;
    *w = p->front.w;
    *h = p->front.h;
    return 1;
}

SHZM_API void shzm_frame_release(shzm_player *p) { if (p) LeaveCriticalSection(&p->frame_lock); }

/* ---- tracks */

static int audio_stream_of(shzm_player *p, int index)
{
    unsigned i;
    for (i = 0; i < p->in.fmt->nb_streams; ++i)
        if (p->in.fmt->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_AUDIO && !index--) return (int)i;
    return -1;
}

SHZM_API int shzm_audio_count(shzm_player *p) { return p ? p->info.audio_tracks : 0; }

SHZM_API int shzm_audio_current(shzm_player *p)
{
    int i, stream;
    if (!p) return -1;
    EnterCriticalSection(&p->lock);
    stream = p->astream;
    LeaveCriticalSection(&p->lock);
    for (i = 0; i < p->info.audio_tracks; ++i) if (audio_stream_of(p, i) == stream) return i;
    return -1;
}

SHZM_API void shzm_audio_name(shzm_player *p, int index, wchar_t *out, int cap)
{
    int stream;
    const AVDictionaryEntry *title, *lang;
    char text[256];

    if (cap <= 0) return;
    out[0] = 0;
    if (!p || (stream = audio_stream_of(p, index)) < 0) return;
    title = av_dict_get(p->in.fmt->streams[stream]->metadata, "title", NULL, 0);
    lang = av_dict_get(p->in.fmt->streams[stream]->metadata, "language", NULL, 0);
    if (title) tx_tag(title->value, text, sizeof text);
    else if (lang) av_strlcpy(text, !strcmp(lang->value, "kor") ? "한국어" : !strcmp(lang->value, "eng") ? "English" :
                                    !strcmp(lang->value, "jpn") ? "日本語" : lang->value, sizeof text);
    else { av_strlcpy(text, "오디오 ", sizeof text); av_strlcatf(text, sizeof text, "%d", index + 1); }
    tx_utf16(text, (uint16_t *)out, (size_t)cap);
}

SHZM_API void shzm_audio_select(shzm_player *p, int index)
{
    int stream;
    int64_t at;
    if (!p || !p->audio || (stream = audio_stream_of(p, index)) < 0) return;
    at = shzm_position(p);
    EnterCriticalSection(&p->lock);
    p->astream = stream;
    LeaveCriticalSection(&p->lock);
    shzm_seek(p, at);
}

SHZM_API int shzm_subtitle_count(shzm_player *p) { return p ? shzm_subs_count(p->subs) : 0; }
SHZM_API int shzm_subtitle_current(shzm_player *p) { return p ? p->sub_track : -1; }
SHZM_API void shzm_subtitle_name(shzm_player *p, int index, wchar_t *out, int cap)
{
    if (cap <= 0) return;
    out[0] = 0;
    if (p) shzm_subs_name(p->subs, index, out, cap);
}

SHZM_API void shzm_subtitle_select(shzm_player *p, int index)
{
    if (p) p->sub_track = index >= 0 && index < shzm_subs_count(p->subs) ? index : -1;
}

SHZM_API int shzm_subtitle_load(shzm_player *p, const wchar_t *path)
{
    int index;
    if (!p || !path) return 0;
    index = shzm_subs_load(p->subs, path);
    if (index < 0) return 0;
    p->sub_track = index;
    return 1;
}

SHZM_API unsigned shzm_subtitle_text(shzm_player *p, wchar_t *out, int cap)
{
    wchar_t text[512];
    unsigned serial;

    if (cap > 0) out[0] = 0;
    if (!p) return 0;
    shzm_subs_text(p->subs, p->sub_track, shzm_position(p), text, 512);
    EnterCriticalSection(&p->lock);
    if (lstrcmpW(text, p->sub_shown)) {
        lstrcpynW(p->sub_shown, text, 512);
        ++p->sub_serial;
    }
    serial = p->sub_serial;
    if (cap > 0) lstrcpynW(out, p->sub_shown, cap);
    LeaveCriticalSection(&p->lock);
    return serial;
}

void shzm_player_set_window(shzm_player *p, HWND window)
{
    EnterCriticalSection(&p->lock);
    p->window = window;
    LeaveCriticalSection(&p->lock);
}

HWND shzm_player_window(shzm_player *p) { return p->window; }
