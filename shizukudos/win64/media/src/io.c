/* SPDX-License-Identifier: GPL-2.0-only
 * Media input: CreateFileW (so every Windows path works) or a memory block, handed to FFmpeg as an AVIOContext.
 * FFmpeg is built without any protocol, so a media file cannot make the player open other files or addresses. */
#include <stdlib.h>
#include <string.h>
#include "engine.h"

#define IO_BUFFER 65536

static int io_read(void *ctx, uint8_t *buf, int n)
{
    shzm_input *in = ctx;
    if (in->mem) {
        int64_t left = in->size - in->pos;
        if (left <= 0) return AVERROR_EOF;
        if (n > left) n = (int)left;
        memcpy(buf, in->mem + in->pos, (size_t)n);
    } else {
        DWORD got = 0;
        if (!ReadFile(in->file, buf, (DWORD)n, &got, NULL)) return AVERROR(EIO);
        if (!got) return AVERROR_EOF;
        n = (int)got;
    }
    in->pos += n;
    return n;
}

static int64_t io_seek(void *ctx, int64_t off, int whence)
{
    shzm_input *in = ctx;
    int64_t to;
    LARGE_INTEGER li;

    if (whence & AVSEEK_SIZE) return in->size;
    whence &= ~AVSEEK_FORCE;
    to = whence == SEEK_SET ? off : whence == SEEK_CUR ? in->pos + off : whence == SEEK_END ? in->size + off : -1;
    if (to < 0) return AVERROR(EINVAL);
    if (!in->mem) {
        li.QuadPart = to;
        if (!SetFilePointerEx(in->file, li, NULL, FILE_BEGIN)) return AVERROR(EIO);
    }
    in->pos = to;
    return to;
}

void shzm_utf8_of(const wchar_t *w, char *out, int cap)
{
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL)) out[0] = 0;
    out[cap - 1] = 0;
}

const wchar_t *shzm_extension(const wchar_t *path)
{
    const wchar_t *dot = NULL, *p;
    for (p = path; *p; ++p) {
        if (*p == L'.') dot = p;
        else if (*p == L'\\' || *p == L'/') dot = NULL;
    }
    return dot ? dot : L"";
}

static int finish_open(shzm_input *in, const char *name)
{
    unsigned char *buffer = av_malloc(IO_BUFFER);
    static int quiet;

    if (!quiet) { av_log_set_level(AV_LOG_QUIET); quiet = 1; }
    if (!buffer) return 0;
    in->io = avio_alloc_context(buffer, IO_BUFFER, 0, in, io_read, NULL, io_seek);
    if (!in->io) { av_free(buffer); return 0; }
    in->fmt = avformat_alloc_context();
    if (!in->fmt) return 0;
    in->fmt->pb = in->io;
    in->fmt->flags |= AVFMT_FLAG_CUSTOM_IO;
    in->fmt->max_streams = 64;
    if (avformat_open_input(&in->fmt, name, NULL, NULL) < 0) { in->fmt = NULL; return 0; }   /* frees fmt on failure */
    in->fmt->max_analyze_duration = 5 * AV_TIME_BASE;
    return avformat_find_stream_info(in->fmt, NULL) >= 0;
}

int shzm_input_open(shzm_input *in, const wchar_t *path)
{
    char name[1024];
    LARGE_INTEGER size;

    memset(in, 0, sizeof *in);
    in->file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (in->file == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(in->file, &size)) { shzm_input_close(in); return 0; }
    in->size = size.QuadPart;
    shzm_utf8_of(path, name, sizeof name);
    if (!finish_open(in, name)) { shzm_input_close(in); return 0; }
    return 1;
}

int shzm_input_open_mem(shzm_input *in, const uint8_t *data, size_t n, const char *name)
{
    memset(in, 0, sizeof *in);
    in->file = INVALID_HANDLE_VALUE;
    in->mem = data;
    in->size = (int64_t)n;
    if (!finish_open(in, name)) { shzm_input_close(in); return 0; }
    return 1;
}

void shzm_input_close(shzm_input *in)
{
    if (in->fmt) avformat_close_input(&in->fmt);
    if (in->io) {
        av_freep(&in->io->buffer);
        avio_context_free(&in->io);
    }
    if (in->file && in->file != INVALID_HANDLE_VALUE) CloseHandle(in->file);
    in->file = INVALID_HANDLE_VALUE;
}
