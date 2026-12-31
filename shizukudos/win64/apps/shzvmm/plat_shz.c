/* SPDX-License-Identifier: GPL-2.0-only
 * What the device models need from ShizukuOS: a log, time, files and sound. */
#include <windows.h>
#include <mmsystem.h>
#include "vmm.h"

static uint64_t tsc_hz, tsc_base;

static uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (uint64_t)hi << 32 | lo;
}

/* The performance counter advances once per millisecond; the time-stamp counter, measured against it, is finer. */
void plat_time_init(void)
{
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    do QueryPerformanceCounter(&b); while (b.QuadPart == a.QuadPart);
    const uint64_t t0 = rdtsc();
    a = b;
    do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 10 < f.QuadPart);
    const uint64_t t1 = rdtsc();
    tsc_hz = (t1 - t0) * (uint64_t)f.QuadPart / (uint64_t)(b.QuadPart - a.QuadPart);
    if (tsc_hz < 1000000) tsc_hz = 1000000000ull;
    tsc_base = t1;
}

uint64_t plat_ns(void)
{
    const uint64_t t = rdtsc() - tsc_base;
    return t / tsc_hz * 1000000000ull + t % tsc_hz * 1000000000ull / tsc_hz + 1000000000ull;
}

uint64_t plat_tsc(void) { return rdtsc(); }
uint64_t plat_tsc_hz(void) { return tsc_hz; }
void plat_sleep_ms(unsigned ms) { Sleep(ms); }

void plat_wall_clock(int out[7])
{
    SYSTEMTIME s;
    GetSystemTime(&s);
    out[0] = s.wYear; out[1] = s.wMonth; out[2] = s.wDay; out[3] = s.wHour; out[4] = s.wMinute; out[5] = s.wSecond;
    out[6] = s.wDayOfWeek;
}

void plat_log(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = shz_vsnprintf(line, sizeof line - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof line - 2) n = sizeof line - 2;
    line[n++] = '\n';
    DWORD done;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)n, &done, 0);
}

/* ---------------------------------------------------------------- files (paths are UTF-8) */
struct plat_file { HANDLE h; };

static void wide(const char *utf8, WCHAR *out, int cap)
{
    if (!MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, cap)) out[0] = 0;
}

plat_file *plat_open(const char *path, int write, int create)
{
    WCHAR w[600];
    wide(path, w, 600);
    HANDLE h = CreateFileW(w, GENERIC_READ | (write ? GENERIC_WRITE : 0), FILE_SHARE_READ, 0,
                           create ? CREATE_ALWAYS : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    plat_file *f = malloc(sizeof *f);
    if (!f) { CloseHandle(h); return 0; }
    f->h = h;
    return f;
}

void plat_close(plat_file *f)
{
    CloseHandle(f->h);
    free(f);
}

static int transfer(plat_file *f, uint64_t off, void *buf, uint32_t n, int write)
{
    LARGE_INTEGER at;
    at.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(f->h, at, 0, FILE_BEGIN)) {
        plat_log("vmm: seek to %llu failed, error %u", (unsigned long long)off, (unsigned)GetLastError());
        return -1;
    }
    uint8_t *p = buf;
    while (n) {
        DWORD done = 0;
        const BOOL ok = write ? WriteFile(f->h, p, n, &done, 0) : ReadFile(f->h, p, n, &done, 0);
        if (!ok || !done) {
            static unsigned reported;
            if (reported < 8) {
                ++reported;
                plat_log("vmm: %s of %u bytes at %llu failed, error %u", write ? "write" : "read", (unsigned)n,
                         (unsigned long long)off, (unsigned)GetLastError());
            }
            return -1;
        }
        p += done;
        n -= done;
    }
    return 0;
}

int plat_pread(plat_file *f, uint64_t off, void *buf, uint32_t n) { return transfer(f, off, buf, n, 0); }
int plat_pwrite(plat_file *f, uint64_t off, const void *buf, uint32_t n) { return transfer(f, off, (void *)buf, n, 1); }

uint64_t plat_size(plat_file *f)
{
    LARGE_INTEGER s;
    return GetFileSizeEx(f->h, &s) ? (uint64_t)s.QuadPart : 0;
}

int plat_flush(plat_file *f)
{
    if (FlushFileBuffers(f->h)) return 0;
    plat_log("vmm: flush failed, error %u", (unsigned)GetLastError());
    return -1;
}

void plat_reserve(plat_file *f, uint64_t size)
{
    LARGE_INTEGER at;
    at.QuadPart = (LONGLONG)size;
    if (SetFilePointerEx(f->h, at, 0, FILE_BEGIN)) SetEndOfFile(f->h);
}

int plat_remove(const char *path)
{
    WCHAR w[600];
    wide(path, w, 600);
    return DeleteFileW(w) ? 0 : -1;
}

int plat_rename(const char *from, const char *to)
{
    WCHAR a[600], b[600];
    wide(from, a, 600);
    wide(to, b, 600);
    if (MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING)) return 0;
    plat_log("vmm: rename failed, error %u", (unsigned)GetLastError());
    return -1;
}

int plat_mkdir(const char *path)
{
    WCHAR w[600];
    wide(path, w, 600);
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS ? 0 : -1;
}

/* ---------------------------------------------------------------- sound: eight short buffers queued on waveOut */
#define NBUF 8
#define FRAMES 2048
static HWAVEOUT wave;
static unsigned wave_rate;
static WAVEHDR head[NBUF];
static int16_t samples[NBUF][FRAMES * 2];
static unsigned next_buf;
static int16_t pending[FRAMES * 2];
static unsigned pending_frames;

void audio_close(void)
{
    if (!wave) return;
    waveOutReset(wave);
    for (unsigned i = 0; i < NBUF; ++i)
        if (head[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(wave, &head[i], sizeof head[i]);
    waveOutClose(wave);
    wave = 0;
    wave_rate = 0;
    memset(head, 0, sizeof head);
}

static void audio_start(unsigned rate)
{
    audio_close();
    WAVEFORMATEX f;
    memset(&f, 0, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM;
    f.nChannels = 2;
    f.nSamplesPerSec = rate;
    f.wBitsPerSample = 16;
    f.nBlockAlign = 4;
    f.nAvgBytesPerSec = rate * 4;
    if (waveOutOpen(&wave, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) wave = 0;
    wave_rate = rate;                                           /* no sound device: do not retry every period */
}

static void submit(void)
{
    WAVEHDR *h = &head[next_buf];
    if (h->dwFlags & WHDR_PREPARED) {
        if (!(h->dwFlags & WHDR_DONE)) { pending_frames = 0; return; }      /* the host is behind: drop */
        waveOutUnprepareHeader(wave, h, sizeof *h);
    }
    memcpy(samples[next_buf], pending, pending_frames * 4);
    memset(h, 0, sizeof *h);
    h->lpData = (LPSTR)samples[next_buf];
    h->dwBufferLength = pending_frames * 4;
    if (waveOutPrepareHeader(wave, h, sizeof *h) == MMSYSERR_NOERROR) waveOutWrite(wave, h, sizeof *h);
    next_buf = (next_buf + 1) % NBUF;
    pending_frames = 0;
}

void audio_push(const int16_t *stereo, unsigned frames, unsigned rate)
{
    if (rate != wave_rate) { audio_start(rate); pending_frames = 0; }
    if (!wave) return;
    while (frames) {
        unsigned n = FRAMES - pending_frames;
        if (n > frames) n = frames;
        memcpy(pending + 2 * pending_frames, stereo, n * 4);
        pending_frames += n;
        stereo += 2 * n;
        frames -= n;
        if (pending_frames >= 960) submit();                    /* about 20 ms at 48 kHz */
    }
}

void audio_open(void) { }
