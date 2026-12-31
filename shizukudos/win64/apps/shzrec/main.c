/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS 녹음기 (SHZREC.EXE): records the microphone through waveIn to mono 48 kHz WAV files in Music\Recordings,
 * with optional noise suppression (win64/audio/shza_cap.c), and plays or deletes them.
 * The WAV header is brought up to date every two seconds, so a recording survives a crash or a power cut.
 * SHZREC.EXE [/record <seconds> <file.wav> [/denoise]] records without a window and exits 0 on success. */
#include "appkit.h"
#include <mmsystem.h>
#include "../../audio/shza_mix.c"
#include "../../audio/shza_cap.c"

#define W 520
#define H 600
#define RATE 48000u
#define BUF_FRAMES 4800u                    /* 100 ms */
#define BUFFERS 8
#define WAV_HEADER 44u
#define MAX_DATA 0xF0000000u
#define ROWS 6
#define MAX_FILES 200
#define METER_POINTS 96

enum { ID_RECORD = 1, ID_DENOISE, ID_PLAY, ID_DELETE, ID_UP, ID_DOWN, ID_ROW = 100 };

typedef struct { WCHAR name[96]; uint32_t ms; uint64_t bytes; } take_t;

static ak_canvas cv;
static ak_buttons bs;
static HWND wnd;
static WCHAR folder[MAX_PATH];
static take_t files[MAX_FILES];
static int nfiles, selected = -1, top, confirm_delete;
static WCHAR message[160];

/* recording */
static HWAVEIN wi;
static HANDLE out_file = INVALID_HANDLE_VALUE;
static WAVEHDR hdr[BUFFERS];
static int16_t pcm[BUFFERS][BUF_FRAMES];
static uint32_t data_bytes, header_due, skip;
static int recording, denoise = 1, next_buf;
static shza_denoise dn;
static float levels[METER_POINTS];
static int level_at;

/* playback */
static int playing = -1;
static DWORD play_end;

/* ---------------------------------------------------------------- the WAV file */
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

static int write_header(void)
{
    uint8_t h[WAV_HEADER];
    DWORD n = 0;
    LARGE_INTEGER at;
    CopyMemory(h, "RIFF", 4); put32(h + 4, data_bytes + WAV_HEADER - 8u); CopyMemory(h + 8, "WAVEfmt ", 8);
    put32(h + 16, 16); put16(h + 20, WAVE_FORMAT_PCM); put16(h + 22, 1); put32(h + 24, RATE); put32(h + 28, RATE * 2u);
    put16(h + 32, 2); put16(h + 34, 16); CopyMemory(h + 36, "data", 4); put32(h + 40, data_bytes);
    at.QuadPart = 0;
    if (!SetFilePointerEx(out_file, at, NULL, FILE_BEGIN) || !WriteFile(out_file, h, sizeof h, &n, NULL) || n != sizeof h) return 0;
    at.QuadPart = WAV_HEADER + (LONGLONG)data_bytes;
    return SetFilePointerEx(out_file, at, NULL, FILE_BEGIN);
}

/* Noise suppression works on stereo floats; the recording is mono. */
static int append(const int16_t *s, uint32_t frames, int clean)
{
    static float st[BUF_FRAMES * 2u];
    static int16_t out[BUF_FRAMES];
    uint32_t i, n = 0;
    float peak = 0;
    DWORD wrote = 0;
    if (frames > BUF_FRAMES) frames = BUF_FRAMES;
    for (i = 0; i < frames; ++i) st[2 * i] = st[2 * i + 1] = (float)s[i] / 32768.0f;
    if (clean) shza_denoise_run(&dn, st, frames);
    for (i = 0; i < frames; ++i) {
        float v = st[2 * i];
        if (skip) { --skip; continue; }             /* the delay of the noise suppression */
        if (v > peak) peak = v;
        if (-v > peak) peak = -v;
        v *= 32768.0f;
        out[n++] = (int16_t)(v > 32767.0f ? 32767 : v < -32768.0f ? -32768 : (int)v);
    }
    levels[level_at] = peak;
    level_at = (level_at + 1) % METER_POINTS;
    if (!n) return 1;
    if (!WriteFile(out_file, out, n * 2u, &wrote, NULL) || wrote != n * 2u) return 0;
    data_bytes += n * 2u;
    header_due += n * 2u;
    if (header_due >= RATE * 4u) { header_due = 0; return write_header(); }
    return 1;
}

/* ---------------------------------------------------------------- recording */
static void record_close(int clean_tail)
{
    int i;
    if (wi) {
        waveInReset(wi);                            /* every buffer comes back, with what it holds */
        for (i = 0; i < BUFFERS; ++i, next_buf = (next_buf + 1) % BUFFERS) {
            WAVEHDR *h = &hdr[next_buf];
            if ((h->dwFlags & WHDR_DONE) && h->dwBytesRecorded && out_file != INVALID_HANDLE_VALUE)
                append(pcm[next_buf], h->dwBytesRecorded / 2u, denoise);
        }
        for (i = 0; i < BUFFERS; ++i) waveInUnprepareHeader(wi, &hdr[i], sizeof hdr[i]);
        waveInClose(wi);
        wi = 0;
    }
    if (out_file != INVALID_HANDLE_VALUE) {
        if (denoise && clean_tail) {                /* what the noise suppression still holds */
            static const int16_t silence[SHZA_DN_N];
            append(silence, SHZA_DN_N, 1);
        }
        write_header();
        FlushFileBuffers(out_file);
        CloseHandle(out_file);
        out_file = INVALID_HANDLE_VALUE;
    }
    recording = 0;
}

static const WCHAR *record_open(const WCHAR *path)
{
    WAVEFORMATEX f;
    MMRESULT mr;
    int i;
    ZeroMemory(&f, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = 1; f.nSamplesPerSec = RATE; f.wBitsPerSample = 16;
    f.nBlockAlign = 2; f.nAvgBytesPerSec = RATE * 2u;
    if (!waveInGetNumDevs()) return L"마이크가 없습니다. 마이크나 입력 장치를 확인하세요.";
    mr = waveInOpen(&wi, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    if (mr) { wi = 0; return L"마이크를 열 수 없습니다."; }
    for (i = 0; i < BUFFERS; ++i) {
        ZeroMemory(&hdr[i], sizeof hdr[i]);
        hdr[i].lpData = (LPSTR)pcm[i];
        hdr[i].dwBufferLength = sizeof pcm[i];
        if (waveInPrepareHeader(wi, &hdr[i], sizeof hdr[i]) || waveInAddBuffer(wi, &hdr[i], sizeof hdr[i])) goto fail;
    }
    out_file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out_file == INVALID_HANDLE_VALUE) goto fail;
    data_bytes = header_due = 0;
    next_buf = 0;
    shza_denoise_init(&dn);
    skip = denoise ? SHZA_DN_N : 0;
    if (!write_header()) goto fail;
    mr = waveInStart(wi);
    if (mr) {
        record_close(0);
        DeleteFileW(path);
        return mr == MMSYSERR_NOTENABLED ? L"이 앱은 마이크를 사용할 수 없습니다." : L"녹음을 시작할 수 없습니다.";
    }
    recording = 1;
    return 0;
fail:
    record_close(0);
    return L"녹음 파일을 만들 수 없습니다.";
}

/* Writes out the buffers that are full and queues them again. */
static void record_pump(void)
{
    int i;
    if (!recording) return;
    for (i = 0; i < BUFFERS; ++i) {
        WAVEHDR *h = &hdr[next_buf];
        if (!(h->dwFlags & WHDR_DONE)) return;
        if (!append(pcm[next_buf], h->dwBytesRecorded / 2u, denoise) || data_bytes >= MAX_DATA) {
            record_close(0);
            ak_copy(message, 160, L"디스크에 더 쓸 수 없어 녹음을 멈췄습니다.");
            return;
        }
        waveInAddBuffer(wi, h, sizeof *h);
        next_buf = (next_buf + 1) % BUFFERS;
    }
}

/* ---------------------------------------------------------------- the list */
static void set_folder(void)
{
    static const WCHAR *const part[] = {L"\\Music", L"\\Recordings"};
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", folder, MAX_PATH - 120);
    int i;
    if (!n || n >= MAX_PATH - 120) ak_copy(folder, MAX_PATH, L"C:\\SHZ");
    for (i = 0; i < 2; ++i) {
        ak_cat(folder, MAX_PATH, part[i]);
        CreateDirectoryW(folder, NULL);
    }
}

static void full_path(WCHAR *out, const WCHAR *name)
{
    ak_copy(out, MAX_PATH, folder);
    ak_cat(out, MAX_PATH, L"\\");
    ak_cat(out, MAX_PATH, name);
}

static uint32_t duration_ms(const WCHAR *name, uint64_t bytes)
{
    WCHAR path[MAX_PATH];
    uint8_t h[WAV_HEADER];
    DWORD n = 0;
    uint32_t rate = 0;
    HANDLE f;
    full_path(path, name);
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (ReadFile(f, h, sizeof h, &n, NULL) && n == sizeof h && h[0] == 'R' && h[8] == 'W')
        rate = (uint32_t)h[28] | (uint32_t)h[29] << 8 | (uint32_t)h[30] << 16 | (uint32_t)h[31] << 24;
    CloseHandle(f);
    return rate && bytes > WAV_HEADER ? (uint32_t)((bytes - WAV_HEADER) * 1000u / rate) : 0;
}

/* newest first: the names carry the date and time */
static void scan(void)
{
    WIN32_FIND_DATAW fd;
    WCHAR pattern[MAX_PATH];
    HANDLE f;
    int i;
    full_path(pattern, L"*.wav");
    nfiles = 0;
    f = FindFirstFileW(pattern, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            take_t t;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || lstrlenW(fd.cFileName) >= 96) continue;
            ak_copy(t.name, 96, fd.cFileName);
            t.bytes = (uint64_t)fd.nFileSizeHigh << 32 | fd.nFileSizeLow;
            t.ms = duration_ms(t.name, t.bytes);
            for (i = nfiles < MAX_FILES ? nfiles++ : MAX_FILES - 1; i > 0 && lstrcmpW(files[i - 1].name, t.name) < 0; --i)
                files[i] = files[i - 1];
            files[i] = t;
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    if (selected >= nfiles) selected = nfiles - 1;
    if (top > nfiles - ROWS) top = nfiles > ROWS ? nfiles - ROWS : 0;
}

static void play_stop(void)
{
    if (playing >= 0) PlaySoundW(NULL, NULL, 0);
    playing = -1;
}

static void new_name(WCHAR *path)
{
    SYSTEMTIME t;
    WCHAR name[64];
    int k;
    GetLocalTime(&t);
    for (k = 1; k < 100; ++k) {
        ak_copy(name, 64, L"녹음 ");
        ak_cat_u(name, 64, t.wYear, 4);
        ak_cat(name, 64, L"-");
        ak_cat_u(name, 64, t.wMonth, 2);
        ak_cat(name, 64, L"-");
        ak_cat_u(name, 64, t.wDay, 2);
        ak_cat(name, 64, L" ");
        ak_cat_u(name, 64, t.wHour, 2);
        ak_cat_u(name, 64, t.wMinute, 2);
        ak_cat_u(name, 64, t.wSecond, 2);
        if (k > 1) { ak_cat(name, 64, L"-"); ak_cat_u(name, 64, (unsigned)k, 1); }
        ak_cat(name, 64, L".wav");
        full_path(path, name);
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) return;
    }
}

static void click(int id)
{
    WCHAR path[MAX_PATH];
    if (id != ID_DELETE) confirm_delete = 0;
    message[0] = 0;
    if (id == ID_RECORD) {
        if (recording) {
            record_close(1);
            scan();
            selected = nfiles ? 0 : -1;
            top = 0;
        } else {
            const WCHAR *error;
            play_stop();
            new_name(path);
            ZeroMemory(levels, sizeof levels);
            error = record_open(path);
            if (error) ak_copy(message, 160, error);
        }
    } else if (id == ID_DENOISE && !recording) denoise = !denoise;
    else if (id == ID_UP && top > 0) --top;
    else if (id == ID_DOWN && top + ROWS < nfiles) ++top;
    else if (id == ID_PLAY && !recording && selected >= 0) {
        if (playing == selected) play_stop();
        else {
            full_path(path, files[selected].name);
            if (PlaySoundW(path, NULL, SND_FILENAME | SND_ASYNC | SND_NODEFAULT)) {
                playing = selected;
                play_end = GetTickCount() + files[selected].ms + 200u;
            } else ak_copy(message, 160, L"재생할 수 없습니다.");
        }
    } else if (id == ID_DELETE && !recording && selected >= 0) {
        if (!confirm_delete) confirm_delete = 1;
        else {
            play_stop();
            full_path(path, files[selected].name);
            if (!DeleteFileW(path)) ak_copy(message, 160, L"삭제할 수 없습니다.");
            confirm_delete = 0;
            scan();
        }
    } else if (id >= ID_ROW && id < ID_ROW + ROWS && top + id - ID_ROW < nfiles) selected = top + id - ID_ROW;
}

/* ---------------------------------------------------------------- drawing */
static void clock_text(WCHAR *out, int cap, uint32_t ms)
{
    const uint32_t s = ms / 1000u;
    out[0] = 0;
    if (s >= 3600) { ak_cat_u(out, cap, s / 3600, 1); ak_cat(out, cap, L":"); }
    ak_cat_u(out, cap, s / 60 % 60, 2);
    ak_cat(out, cap, L":");
    ak_cat_u(out, cap, s % 60, 2);
}

static void paint(void)
{
    WCHAR t[64];
    int i;
    ak_buttons_reset(&bs);
    ak_clear(&cv, AK_BG);
    ak_text(&cv, 24, 16, 240, 32, L"녹음기", 22, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_button_add(&cv, &bs, W - 184, 18, 160, 30, ID_DENOISE, denoise ? L"잡음 제거 켜짐" : L"잡음 제거 꺼짐",
                  denoise ? AK_PRIMARY : AK_NORMAL, 13);

    ak_card(&cv, 24, 60, W - 48, 96, SHZ_RADIUS_CARD);
    for (i = 0; i < METER_POINTS; ++i) {                  /* the loudness of the last ten seconds */
        const float v = levels[(level_at + i) % METER_POINTS];
        int h = (int)(v * 120.0f);
        if (h > 80) h = 80;
        if (h < 2) h = 2;
        ak_rect(&cv, 40 + i * (W - 80) / METER_POINTS, 108 - h / 2, 3, h, 1, recording ? AK_ACCENT : AK_FAINT);
    }
    clock_text(t, 64, recording ? (uint32_t)((uint64_t)data_bytes * 1000u / (RATE * 2u)) : 0);
    ak_text(&cv, 24, 164, W - 48, 36, t, 28, AK_SEMIBOLD, recording ? AK_TEXT : AK_MUTED, DT_CENTER);
    ak_face(&cv, &bs, W / 2 - 32, 206, 64, 64, ID_RECORD, AK_NORMAL, 32);
    if (recording) ak_rect(&cv, W / 2 - 12, 226, 24, 24, 4, AK_DANGER);
    else ak_circle(&cv, W / 2.0f, 238.0f, 19.0f, AK_DANGER);

    if (message[0]) ak_text(&cv, 24, 278, W - 48, 20, message, 13, AK_REGULAR, AK_DANGER, DT_CENTER);

    ak_card(&cv, 24, 302, W - 48, ROWS * 38 + 12, SHZ_RADIUS_CARD);
    if (!nfiles) ak_text(&cv, 24, 302, W - 48, ROWS * 38 + 12, L"녹음한 파일이 없습니다", 14, AK_REGULAR, AK_MUTED, DT_CENTER);
    for (i = 0; i < ROWS && top + i < nfiles; ++i) {
        const take_t *f = &files[top + i];
        const int y = 308 + i * 38, sel = top + i == selected;
        ak_face(&cv, &bs, 30, y, W - 60, 36, ID_ROW + i, sel ? AK_NAV_SELECTED : AK_FLAT, SHZ_RADIUS_CONTROL);
        ak_text(&cv, 42, y, W - 180, 36, f->name, 13, sel ? AK_SEMIBOLD : AK_REGULAR, AK_TEXT, DT_LEFT | DT_END_ELLIPSIS);
        clock_text(t, 64, f->ms);
        ak_text(&cv, W - 130, y, 88, 36, t, 12, AK_REGULAR, top + i == playing ? AK_ACCENT : AK_MUTED, DT_RIGHT);
    }
    ak_button_add(&cv, &bs, 24, H - 52, 110, 32, ID_PLAY, playing >= 0 && playing == selected ? L"정지" : L"재생", AK_NORMAL, 13);
    ak_button_add(&cv, &bs, 142, H - 52, 140, 32, ID_DELETE, confirm_delete ? L"한 번 더 누르면 삭제" : L"삭제",
                  confirm_delete ? AK_DESTRUCTIVE : AK_NORMAL, 13);
    if (nfiles > ROWS) {
        ak_button_add(&cv, &bs, W - 108, H - 52, 38, 32, ID_UP, L"▲", AK_NORMAL, 12);
        ak_button_add(&cv, &bs, W - 62, H - 52, 38, 32, ID_DOWN, L"▼", AK_NORMAL, 12);
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    int id = 0;
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(w, &ps);
        if (ak_canvas_size(&cv, W, H)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_TIMER: {
        const int was = recording;
        record_pump();
        if (playing >= 0 && (int32_t)(GetTickCount() - play_end) >= 0) { playing = -1; InvalidateRect(w, NULL, FALSE); }
        if (was) InvalidateRect(w, NULL, FALSE);
        return 0;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        if (m == WM_LBUTTONDBLCLK && (id = ak_hit(&bs, (short)LOWORD(lp), (short)HIWORD(lp))) >= ID_ROW) {
            click(id);
            click(ID_PLAY);
            InvalidateRect(w, NULL, FALSE);
        }
        return 0;
    case WM_MOUSEMOVE:
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        id = ak_mouse(&bs, w, m, lp);
        break;
    case WM_MOUSEWHEEL:
        id = (short)HIWORD(wp) > 0 ? ID_UP : ID_DOWN;
        break;
    case WM_KEYDOWN:
        if (wp == VK_SPACE) id = ID_RECORD;
        else if (wp == VK_DELETE) id = ID_DELETE;
        else if (wp == VK_RETURN && !bs.focus) id = ID_PLAY;
        else if (wp == VK_UP && selected > 0) { if (--selected < top) top = selected; InvalidateRect(w, NULL, FALSE); return 0; }
        else if (wp == VK_DOWN && selected + 1 < nfiles) { if (++selected >= top + ROWS) top = selected - ROWS + 1; InvalidateRect(w, NULL, FALSE); return 0; }
        else id = ak_key(&bs, w, wp);
        break;
    case WM_DESTROY:
        record_close(1);
        play_stop();
        PostQuitMessage(0);
        return 0;
    default: return DefWindowProcW(w, m, wp, lp);
    }
    if (id) { click(id); InvalidateRect(w, NULL, FALSE); }
    return 0;
}

/* "/record 3 D:\x.wav [/denoise]" */
static int record_headless(const WCHAR *s)
{
    uint32_t seconds = 0;
    WCHAR path[MAX_PATH];
    int i = 0, quoted = 0;
    DWORD until;
    while (*s >= L'0' && *s <= L'9') seconds = seconds * 10u + (uint32_t)(*s++ - L'0');
    while (*s == L' ') ++s;
    for (; *s && i + 1 < MAX_PATH && (quoted || *s != L' '); ++s)
        if (*s == L'"') quoted = !quoted;
        else path[i++] = *s;
    path[i] = 0;
    while (*s == L' ') ++s;
    denoise = !lstrcmpiW(s, L"/denoise");
    if (!seconds || seconds > 3600u || !i) return 2;
    DeleteFileW(path);
    if (record_open(path)) return 1;
    until = GetTickCount() + seconds * 1000u;
    while (recording && (int32_t)(GetTickCount() - until) < 0) { record_pump(); Sleep(20); }
    if (!recording) return 1;
    record_close(1);
    return data_bytes ? 0 : 1;
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW();
    int quoted = 0;
    while (*cmd && (quoted || *cmd != L' ')) { if (*cmd == L'"') quoted = !quoted; ++cmd; }
    while (*cmd == L' ') ++cmd;
    if (cmd[0] == L'/' && cmd[1] == L'r' && cmd[2] == L'e' && cmd[3] == L'c' && cmd[4] == L'o' && cmd[5] == L'r' &&
        cmd[6] == L'd' && cmd[7] == L' ') return record_headless(cmd + 8);

    set_folder();
    scan();
    selected = nfiles ? 0 : -1;
    wnd = ak_window(L"ShzRecorder", L"녹음기", proc, W, H, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX);
    if (!wnd) return 1;
    SetTimer(wnd, 1, 40, NULL);
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
