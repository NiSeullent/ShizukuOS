/* SPDX-License-Identifier: GPL-2.0-only
 * Subtitles: text tracks inside the file and SRT / SAMI / ASS / WebVTT files next to it, decoded by FFmpeg into a
 * list of timed lines. Bitmap subtitles (PGS, VobSub) are not shown. */
#include <stdlib.h>
#include <string.h>
#include <libavutil/avstring.h>
#include "engine.h"

#define TRACKS 24
#define CUES_MAX 60000
#define FILE_MAX (8u << 20)

typedef struct cue { int64_t start, end; char *text; } cue;

typedef struct track {
    int stream;                    /* -1: an external file */
    AVCodecContext *dec;
    cue *cues;
    int count, cap;
    int korean, is_default;
    wchar_t name[96];
} track;

struct shzm_subs {
    CRITICAL_SECTION lock;
    track t[TRACKS];
    int count;
};

shzm_subs *shzm_subs_new(void)
{
    shzm_subs *s = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (s) InitializeCriticalSection(&s->lock);
    return s;
}

static void track_free(track *t)
{
    int i;
    for (i = 0; i < t->count; ++i) av_free(t->cues[i].text);
    av_free(t->cues);
    avcodec_free_context(&t->dec);
    memset(t, 0, sizeof *t);
}

void shzm_subs_free(shzm_subs *s)
{
    int i;
    if (!s) return;
    for (i = 0; i < s->count; ++i) track_free(&s->t[i]);
    DeleteCriticalSection(&s->lock);
    HeapFree(GetProcessHeap(), 0, s);
}

/* kept sorted by start; a seek re-reads lines that are already here */
static void add(track *t, int64_t start, int64_t end, const char *text)
{
    int at = t->count;
    char *copy;

    if (!*text || t->count >= CUES_MAX) return;
    while (at > 0 && t->cues[at - 1].start > start) --at;
    {
        int k = at;
        while (k > 0 && t->cues[k - 1].start == start) {
            if (!strcmp(t->cues[k - 1].text, text)) return;
            --k;
        }
    }
    if (t->count == t->cap) {
        int cap = t->cap ? t->cap * 2 : 256;
        cue *to = av_realloc_array(t->cues, (size_t)cap, sizeof *to);
        if (!to) return;
        t->cues = to;
        t->cap = cap;
    }
    copy = av_strdup(text);
    if (!copy) return;
    memmove(t->cues + at + 1, t->cues + at, (size_t)(t->count - at) * sizeof *t->cues);
    t->cues[at].start = start;
    t->cues[at].end = end;
    t->cues[at].text = copy;
    ++t->count;
}

static void decode(shzm_subs *s, track *t, const AVPacket *pkt, AVRational base, int64_t offset_ms)
{
    AVSubtitle sub;
    int got = 0;
    unsigned i;
    int64_t start, end;
    char text[1024];

    if (!t->dec || pkt->pts == AV_NOPTS_VALUE) return;
    if (avcodec_decode_subtitle2(t->dec, &sub, &got, pkt) < 0 || !got) return;
    start = av_rescale_q(pkt->pts, base, (AVRational){ 1, 1000 }) - offset_ms + sub.start_display_time;
    if (pkt->duration > 0) end = start + av_rescale_q(pkt->duration, base, (AVRational){ 1, 1000 });
    else if (sub.end_display_time && sub.end_display_time != UINT32_MAX) end = start + sub.end_display_time;
    else end = start + 6000;
    for (i = 0; i < sub.num_rects; ++i) {
        const AVSubtitleRect *r = sub.rects[i];
        if (r->type == SUBTITLE_ASS && r->ass) tx_ass_text(r->ass, text, sizeof text);
        else if (r->type == SUBTITLE_TEXT && r->text) av_strlcpy(text, r->text, sizeof text);
        else continue;
        EnterCriticalSection(&s->lock);
        add(t, start, end, text);
        LeaveCriticalSection(&s->lock);
    }
    avsubtitle_free(&sub);
}

void shzm_subs_add_streams(shzm_subs *s, AVFormatContext *f)
{
    unsigned i;
    for (i = 0; i < f->nb_streams && s->count < TRACKS; ++i) {
        AVStream *st = f->streams[i];
        const AVCodecDescriptor *d = avcodec_descriptor_get(st->codecpar->codec_id);
        const AVDictionaryEntry *lang, *title;
        track *t = &s->t[s->count];
        char name[256], fixed[256];

        if (st->codecpar->codec_type != AVMEDIA_TYPE_SUBTITLE || !d || !(d->props & AV_CODEC_PROP_TEXT_SUB)) continue;
        memset(t, 0, sizeof *t);
        t->stream = (int)i;
        t->dec = shzm_open_decoder(st, 1);
        if (!t->dec) continue;
        lang = av_dict_get(st->metadata, "language", NULL, 0);
        title = av_dict_get(st->metadata, "title", NULL, 0);
        t->korean = lang && (!strcmp(lang->value, "kor") || !strcmp(lang->value, "ko"));
        t->is_default = !!(st->disposition & AV_DISPOSITION_DEFAULT);
        if (title) tx_tag(title->value, fixed, sizeof fixed);
        else fixed[0] = 0;
        av_strlcpy(name, fixed[0] ? fixed : t->korean ? "한국어" : lang ? lang->value : "자막", sizeof name);
        tx_utf16(name, (uint16_t *)t->name, 96);
        ++s->count;
    }
}

void shzm_subs_packet(shzm_subs *s, AVFormatContext *f, const AVPacket *pkt, int64_t offset_ms)
{
    int i;
    for (i = 0; i < s->count; ++i)
        if (s->t[i].stream == pkt->stream_index) decode(s, &s->t[i], pkt, f->streams[pkt->stream_index]->time_base, offset_ms);
}

static uint8_t *read_all(const wchar_t *path, size_t *n)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size;
    uint8_t *data = NULL;
    DWORD got = 0;

    if (f == INVALID_HANDLE_VALUE) return NULL;
    if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= FILE_MAX) {
        data = av_malloc((size_t)size.QuadPart);
        if (data && (!ReadFile(f, data, (DWORD)size.QuadPart, &got, NULL) || got != (DWORD)size.QuadPart)) av_freep(&data);
        *n = got;
    }
    CloseHandle(f);
    return data;
}

static const wchar_t *file_name(const wchar_t *path)
{
    const wchar_t *p, *name = path;
    for (p = path; *p; ++p) if (*p == L'\\' || *p == L'/') name = p + 1;
    return name;
}

int shzm_subs_load(shzm_subs *s, const wchar_t *path)
{
    const wchar_t *ext = shzm_extension(path);
    size_t n = 0, len;
    uint8_t *raw;
    char *text, name[64];
    shzm_input in;
    AVPacket *pkt;
    track t = { 0 };
    int index = -1, k = 0;

    raw = read_all(path, &n);
    if (!raw) return -1;
    len = tx_to_utf8(raw, n, NULL, 0);
    text = av_malloc(len);
    if (!text) { av_free(raw); return -1; }
    len = tx_to_utf8(raw, n, text, len);
    av_free(raw);
    /* the extension lets FFmpeg pick the right reader */
    name[k++] = 's';
    for (; ext[k - 1] && k < 8; ++k) name[k] = (char)ext[k - 1];
    name[k] = 0;
    if (!shzm_input_open_mem(&in, (const uint8_t *)text, len, name)) { av_free(text); return -1; }
    pkt = av_packet_alloc();
    if (pkt && in.fmt->nb_streams == 1 && in.fmt->streams[0]->codecpar->codec_type == AVMEDIA_TYPE_SUBTITLE) {
        t.stream = -1;
        t.dec = shzm_open_decoder(in.fmt->streams[0], 1);
        lstrcpynW(t.name, file_name(path), 96);
        t.korean = 1;
        while (t.dec && av_read_frame(in.fmt, pkt) >= 0) {
            decode(s, &t, pkt, in.fmt->streams[0]->time_base, 0);
            av_packet_unref(pkt);
        }
        avcodec_free_context(&t.dec);
        EnterCriticalSection(&s->lock);
        if (t.count && s->count < TRACKS) {
            index = s->count;
            s->t[s->count++] = t;
        } else {
            track_free(&t);
        }
        LeaveCriticalSection(&s->lock);
    }
    av_packet_free(&pkt);
    shzm_input_close(&in);
    av_free(text);
    return index;
}

/* movie.mp4 -> movie.srt, movie.smi, movie.ko.srt ... */
void shzm_subs_load_siblings(shzm_subs *s, const wchar_t *media)
{
    static const wchar_t *const kinds[] = { L".smi", L".srt", L".ass", L".ssa", L".vtt" };
    const wchar_t *ext = shzm_extension(media);
    wchar_t pattern[MAX_PATH], path[MAX_PATH];
    size_t stem = (size_t)(*ext ? ext - media : lstrlenW(media));
    size_t dir = (size_t)(file_name(media) - media);
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int found = 0;
    size_t i;

    if (stem + 3 >= MAX_PATH) return;
    memcpy(pattern, media, stem * sizeof *pattern);
    lstrcpyW(pattern + stem, L"*");
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const wchar_t *e = shzm_extension(fd.cFileName);
        size_t rest = stem - dir;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if ((size_t)lstrlenW(fd.cFileName) <= rest || fd.cFileName[rest] != L'.') continue;
        for (i = 0; i < sizeof kinds / sizeof kinds[0]; ++i) {
            if (lstrcmpiW(e, kinds[i]) || dir + (size_t)lstrlenW(fd.cFileName) >= MAX_PATH) continue;
            memcpy(path, media, dir * sizeof *path);
            lstrcpyW(path + dir, fd.cFileName);
            if (shzm_subs_load(s, path) >= 0) ++found;
        }
    } while (found < 8 && FindNextFileW(h, &fd));
    FindClose(h);
}

int shzm_subs_count(shzm_subs *s) { return s->count; }

int shzm_subs_default(shzm_subs *s)
{
    int i, external = -1;
    for (i = 0; i < s->count; ++i) {
        if (s->t[i].stream >= 0) continue;
        if (external < 0 || wcsstr(s->t[i].name, L".ko")) external = i;
    }
    if (external >= 0) return external;
    for (i = 0; i < s->count; ++i) if (s->t[i].korean) return i;
    for (i = 0; i < s->count; ++i) if (s->t[i].is_default) return i;
    return s->count ? 0 : -1;          /* a file that carries subtitles shows them; S turns them off */
}

void shzm_subs_name(shzm_subs *s, int index, wchar_t *out, int cap)
{
    if (cap <= 0) return;
    out[0] = 0;
    if (index >= 0 && index < s->count) lstrcpynW(out, s->t[index].name, cap);
}

int shzm_subs_text(shzm_subs *s, int index, int64_t ms, wchar_t *out, int cap)
{
    char joined[2048];
    size_t used = 0;
    const track *t;
    int lo = 0, hi, i, from;

    joined[0] = 0;
    EnterCriticalSection(&s->lock);
    if (index >= 0 && index < s->count) {
        t = &s->t[index];
        hi = t->count;
        while (lo < hi) {                       /* first line that starts after ms */
            int mid = lo + (hi - lo) / 2;
            if (t->cues[mid].start <= ms) lo = mid + 1;
            else hi = mid;
        }
        from = lo > 32 ? lo - 32 : 0;
        for (i = from; i < lo; ++i) {
            size_t n;
            if (ms >= t->cues[i].end) continue;
            n = strlen(t->cues[i].text);
            if (used + n + 2 >= sizeof joined) break;
            if (used) joined[used++] = '\n';
            memcpy(joined + used, t->cues[i].text, n + 1);
            used += n;
        }
    }
    LeaveCriticalSection(&s->lock);
    if (cap > 0) tx_utf16(joined, (uint16_t *)out, (size_t)cap);
    return used != 0;
}
