/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS Music: a player for PCM WAV files over winmm waveOut. The list on the left is what is really in
 * C:\SHZ\MEDIA, the user's Music folder and D:\; the waveform is computed from the file's own samples. A playback
 * thread owns the device; volume is applied to the samples before they are queued. Muzik (muzik.exe) stays the
 * console player. Formats and size limit are muzik_wav.h's (PCM 8/16 bit, mono or stereo, at most 8 MiB). */
#include <windows.h>
#include <mmsystem.h>
#include "appkit.h"
#include "../muzik/muzik_wav.h"

#define MAX_TRACKS 128
#define SIDE 236
#define ROW 40
#define LIST_TOP 52
#define BARS 96
#define NBUF 4
#define BUFSZ 8192
#define WM_TRACK_END (WM_APP + 1)

enum { ID_PREV = 1, ID_PLAY, ID_NEXT, ID_OPEN, ID_VOL_DOWN, ID_VOL_UP, ID_SEEK, ID_VOL, ID_TRACK = 100 };
enum { ST_IDLE, ST_PLAYING, ST_PAUSED };

static HWND wnd;
static ak_canvas cv;
static ak_buttons bs;
static struct track { WCHAR path[MAX_PATH]; } tracks[MAX_TRACKS];
static int ntracks, current = -1, state, list_top;
static uint8_t *file;
static mz_wav wav;
static unsigned char peaks[BARS];
static WCHAR message[160];
static HANDLE thread;
static volatile LONG t_stop, t_pause, t_volume = 200, t_seek = -1, t_pos, t_gen;

/* ---------------------------------------------------------------- playback thread */

typedef struct job { LONG gen; const uint8_t *pcm; uint32_t len, start; WAVEFORMATEX fmt; } job;

static void scale(uint8_t *d, const uint8_t *s, uint32_t n, int bits, int vol)
{
    uint32_t i;
    if (bits == 16)
        for (i = 0; i + 1 < n; i += 2) {
            int v = (int16_t)(s[i] | s[i + 1] << 8);
            v = v * vol / 256;
            d[i] = (uint8_t)v;
            d[i + 1] = (uint8_t)(v >> 8);
        }
    else
        for (i = 0; i < n; ++i) d[i] = (uint8_t)(128 + ((int)s[i] - 128) * vol / 256);
}

static DWORD WINAPI player(void *arg)
{
    job *j = arg;
    HWAVEOUT h = NULL;
    static uint8_t data[NBUF][BUFSZ];
    static WAVEHDR hdr[NBUF];
    uint32_t pos = j->start, played = j->start, block = j->fmt.nBlockAlign, size = BUFSZ - BUFSZ % block;
    int i, paused = 0, result = 1, tries = 0;
    MMRESULT r;
    ZeroMemory(hdr, sizeof hdr);
    do {
        r = waveOutOpen(&h, WAVE_MAPPER, &j->fmt, 0, 0, CALLBACK_NULL);
        if (r != MMSYSERR_ALLOCATED || ++tries > 30) break;
        Sleep(100);                              /* another program's short sound still owns the device */
    } while (!t_stop);
    if (r) { result = 2; goto done; }
    while (!t_stop) {
        LONG seek = InterlockedExchange(&t_seek, -1);
        int busy = 0;
        if (seek >= 0) {
            waveOutReset(h);
            for (i = 0; i < NBUF; ++i)
                if (hdr[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(h, &hdr[i], sizeof hdr[i]);
            ZeroMemory(hdr, sizeof hdr);
            pos = played = (uint32_t)seek - (uint32_t)seek % block;
            paused = 0;
        }
        if (t_pause != paused) {
            paused = t_pause;
            if (paused) waveOutPause(h); else waveOutRestart(h);
        }
        for (i = 0; i < NBUF; ++i) {
            WAVEHDR *w = &hdr[i];
            if (w->dwFlags & WHDR_PREPARED) {
                if (!(w->dwFlags & WHDR_DONE)) { busy = 1; continue; }
                played += w->dwBufferLength;
                if (waveOutUnprepareHeader(h, w, sizeof *w)) goto stop;
                ZeroMemory(w, sizeof *w);
            }
            if (pos < j->len && !paused) {
                uint32_t n = j->len - pos > size ? size : j->len - pos;
                scale(data[i], j->pcm + pos, n, j->fmt.wBitsPerSample, (int)t_volume);
                w->lpData = (LPSTR)data[i];
                w->dwBufferLength = n;
                if (waveOutPrepareHeader(h, w, sizeof *w)) goto stop;
                if (waveOutWrite(h, w, sizeof *w)) { waveOutUnprepareHeader(h, w, sizeof *w); goto stop; }
                pos += n;
                busy = 1;
            }
        }
        InterlockedExchange(&t_pos, (LONG)(played > j->len ? j->len : played));
        if (!busy && pos >= j->len && !paused) { result = 0; break; }
        Sleep(10);
    }
stop:
    waveOutReset(h);
    for (i = 0; i < NBUF; ++i)
        if (hdr[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(h, &hdr[i], sizeof hdr[i]);
    waveOutClose(h);
done:
    if (!t_stop) PostMessageW(wnd, WM_TRACK_END, (WPARAM)result, (LPARAM)j->gen);
    HeapFree(GetProcessHeap(), 0, j);
    return 0;
}

static void stop_playback(void)
{
    if (!thread) return;
    InterlockedExchange(&t_stop, 1);
    if (WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0) {
        file = NULL;                             /* the device may still read it: keep the buffer until exit */
    }
    CloseHandle(thread);
    thread = NULL;
    InterlockedExchange(&t_stop, 0);
    state = ST_IDLE;
}

/* ---------------------------------------------------------------- tracks */

static const WCHAR *base_name(const WCHAR *p)
{
    const WCHAR *n = p;
    for (; *p; ++p) if (*p == L'\\') n = p + 1;
    return n;
}

static void display_name(WCHAR *out, int cap, const WCHAR *path)
{
    int n;
    ak_copy(out, cap, base_name(path));
    for (n = ak_len(out) - 1; n > 0; --n) if (out[n] == L'.') { out[n] = 0; break; }
}

static int add_track(const WCHAR *path)
{
    int i;
    for (i = 0; i < ntracks; ++i) if (!lstrcmpiW(tracks[i].path, path)) return i;
    if (ntracks >= MAX_TRACKS) return -1;
    ak_copy(tracks[ntracks].path, MAX_PATH, path);
    return ntracks++;
}

static void scan(const WCHAR *dir)
{
    WIN32_FIND_DATAW fd;
    WCHAR p[MAX_PATH];
    HANDLE h;
    ak_path_join(p, MAX_PATH, dir, L"*.wav");
    h = FindFirstFileW(p, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || !ak_ext_match(fd.cFileName, L";.wav;")) continue;
        ak_path_join(p, MAX_PATH, dir, fd.cFileName);
        add_track(p);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static uint32_t rate_bytes(void) { return wav.rate * wav.ch * (wav.bits / 8u); }

static void compute_peaks(void)
{
    uint32_t block = wav.ch * (wav.bits / 8u), frames = wav.len / block, i, k;
    for (i = 0; i < BARS; ++i) {
        uint32_t a = (uint32_t)((uint64_t)frames * i / BARS), b = (uint32_t)((uint64_t)frames * (i + 1) / BARS), step;
        int peak = 0;
        step = (b - a) / 400 + 1;
        for (k = a; k < b; k += step) {
            const uint8_t *s = file + wav.off + k * block;
            int v = wav.bits == 16 ? (int16_t)(s[0] | s[1] << 8) / 128 : (int)s[0] - 128;
            if (v < 0) v = -v;
            if (v > peak) peak = v;
        }
        peaks[i] = (unsigned char)(peak > 255 ? 255 : peak);
    }
}

static int load_track(int n)
{
    HANDLE f;
    DWORD size, got = 0, off = 0;
    stop_playback();
    if (file) HeapFree(GetProcessHeap(), 0, file);
    file = NULL;
    ZeroMemory(peaks, sizeof peaks);
    InterlockedExchange(&t_pos, 0);
    current = n;
    message[0] = 0;
    f = CreateFileW(tracks[n].path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { ak_copy(message, 160, L"파일을 열 수 없습니다."); return 0; }
    size = GetFileSize(f, NULL);
    if (size > MZ_WAV_MAX) { CloseHandle(f); ak_copy(message, 160, L"8 MB보다 큰 파일은 재생하지 않습니다."); return 0; }
    file = HeapAlloc(GetProcessHeap(), 0, size ? size : 1);
    while (file && off < size && ReadFile(f, file + off, size - off, &got, NULL) && got) off += got;
    CloseHandle(f);
    if (!file || off != size || mz_wav_parse(file, size, &wav) != MZ_OK) {
        if (file) HeapFree(GetProcessHeap(), 0, file);
        file = NULL;
        ak_copy(message, 160, L"지원하지 않는 형식입니다. PCM WAV만 재생합니다.");
        return 0;
    }
    compute_peaks();
    return 1;
}

static void start(uint32_t from)
{
    job *j;
    if (!file) return;
    stop_playback();
    if (!waveOutGetNumDevs()) { ak_copy(message, 160, L"소리 장치가 없어 재생할 수 없습니다."); return; }
    j = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *j);
    if (!j) return;
    j->gen = InterlockedIncrement(&t_gen);
    j->pcm = file + wav.off;
    j->len = wav.len;
    j->start = from < wav.len ? from : 0;
    j->fmt.wFormatTag = WAVE_FORMAT_PCM;
    j->fmt.nChannels = wav.ch;
    j->fmt.nSamplesPerSec = wav.rate;
    j->fmt.wBitsPerSample = wav.bits;
    j->fmt.nBlockAlign = (WORD)(wav.ch * (wav.bits / 8));
    j->fmt.nAvgBytesPerSec = rate_bytes();
    InterlockedExchange(&t_pause, 0);
    InterlockedExchange(&t_seek, -1);
    InterlockedExchange(&t_pos, (LONG)j->start);
    thread = CreateThread(NULL, 0, player, j, 0, NULL);
    if (!thread) { HeapFree(GetProcessHeap(), 0, j); return; }
    state = ST_PLAYING;
    message[0] = 0;
}

static void play_track(int n)
{
    if (n < 0 || n >= ntracks) return;
    if (load_track(n)) start(0);
}

static void toggle(void)
{
    if (state == ST_PLAYING) { InterlockedExchange(&t_pause, 1); state = ST_PAUSED; }
    else if (state == ST_PAUSED) { InterlockedExchange(&t_pause, 0); state = ST_PLAYING; }
    else if (file) start((uint32_t)t_pos >= wav.len ? 0 : (uint32_t)t_pos);
    else if (ntracks) play_track(current >= 0 ? current : 0);
}

static void seek_to(uint32_t at)
{
    if (!file) return;
    if (at >= wav.len) at = wav.len - 1;
    InterlockedExchange(&t_pos, (LONG)at);
    if (state == ST_IDLE) return;
    InterlockedExchange(&t_seek, (LONG)at);
    InterlockedExchange(&t_pause, 0);
    state = ST_PLAYING;
}

static void set_volume(int v)
{
    InterlockedExchange(&t_volume, v < 0 ? 0 : v > 256 ? 256 : v);
}

/* ---------------------------------------------------------------- view */

static void cat_time(WCHAR *t, int cap, uint32_t bytes)
{
    uint32_t s = file && rate_bytes() ? bytes / rate_bytes() : 0;
    ak_cat_u(t, cap, s / 60, 1);
    ak_cat(t, cap, L":");
    ak_cat_u(t, cap, s % 60, 2);
}

static int wave_x, wave_w, wave_y, vol_x, vol_w, vol_y;

static int list_rows(void) { int n = (cv.h - LIST_TOP - 8) / ROW; return n < 1 ? 1 : n; }

static void paint(void)
{
    int i, rows = list_rows(), mx = SIDE, mw = cv.w - SIDE, art, ax, y, bx;
    WCHAR t[MAX_PATH];
    uint32_t pos = (uint32_t)t_pos;
    ak_clear(&cv, AK_BG);
    ak_buttons_reset(&bs);
    ak_rect(&cv, 0, 0, SIDE, cv.h, 0, AK_SIDEBAR);
    ak_rect(&cv, SIDE - 1, 0, 1, cv.h, 0, AK_LINE);
    ak_text(&cv, 18, 12, 120, 28, L"보관함", 17, AK_BOLD, AK_TEXT, DT_LEFT);
    ak_tool(&cv, &bs, SIDE - 46, 11, 34, 30, ID_OPEN, AK_SYM_OPEN, NULL, AK_FLAT);
    if (!ntracks)
        ak_text(&cv, 18, LIST_TOP + 12, SIDE - 36, 80, L"WAV 파일이 없습니다. 위의 열기 단추로 파일을 고르세요.", 13,
                AK_REGULAR, AK_MUTED, DT_WORDBREAK);
    for (i = list_top, y = LIST_TOP; i < ntracks && i < list_top + rows; ++i, y += ROW) {
        uint32_t ink;
        ink = ak_face(&cv, &bs, 8, y + 2, SIDE - 16, ROW - 4, ID_TRACK + i, i == current ? AK_NAV_SELECTED : AK_FLAT,
                      SHZ_RADIUS_CONTROL);
        ak_app_icon(&cv, "file-audio", 14, y + 8, 24);
        display_name(t, MAX_PATH, tracks[i].path);
        ak_text(&cv, 46, y + 2, SIDE - 62, ROW - 4, t, 13, i == current ? AK_SEMIBOLD : AK_REGULAR, ink,
                DT_LEFT | DT_END_ELLIPSIS);
    }
    ak_scrollbar(&cv, SIDE - 8, LIST_TOP, rows * ROW, ntracks, rows, list_top);

    art = cv.h - 330;
    if (art > 190) art = 190;
    if (art > mw - 60) art = mw - 60;
    if (art < 64) art = 64;
    ax = mx + (mw - art) / 2;
    y = 26;
    ak_shadow(&cv, ax, y, art, art, 26, 26, 12, ak_dark ? 130 : 80);
    ak_gradient(&cv, ax, y, art, art, 26, 0xFF6A88u, 0x8A4BE8u);
    ak_symbol(&cv, AK_SYM_NOTE, ax + art / 2.0f, y + art / 2.0f, art * 0.48f, 0xFFFFFFu);
    y += art + 20;
    if (current >= 0) display_name(t, MAX_PATH, tracks[current].path);
    else ak_copy(t, MAX_PATH, L"재생할 곡을 고르세요");
    ak_text(&cv, mx + 20, y, mw - 40, 28, t, 19, AK_BOLD, AK_TEXT, DT_CENTER | DT_END_ELLIPSIS);
    y += 28;
    t[0] = 0;
    if (message[0]) ak_copy(t, MAX_PATH, message);
    else if (file) {
        ak_cat_u(t, MAX_PATH, wav.rate, 1);
        ak_cat(t, MAX_PATH, L" Hz  ·  ");
        ak_cat_u(t, MAX_PATH, wav.bits, 1);
        ak_cat(t, MAX_PATH, wav.ch == 2 ? L"비트 스테레오" : L"비트 모노");
    }
    ak_text(&cv, mx + 20, y, mw - 40, 20, t, 12, AK_REGULAR, message[0] ? AK_DANGER : AK_MUTED, DT_CENTER | DT_END_ELLIPSIS);

    wave_x = mx + 32;
    wave_w = mw - 64;
    wave_y = y + 30;
    for (i = 0; i < BARS; ++i) {
        float x = wave_x + (i + 0.5f) * wave_w / BARS, h = 3 + (file ? peaks[i] * 40.0f / 255 : 0);
        int past = file && (uint64_t)i * wav.len < (uint64_t)pos * BARS;
        ak_line(&cv, x, wave_y + 24 - h / 2, x, wave_y + 24 + h / 2, wave_w > 300 ? 2.6f : 1.8f,
                past ? AK_ACCENT : ak_dark ? 0x56565Eu : 0xC4C9D6u);
    }
    ak_hotspot(&bs, wave_x, wave_y, wave_w, 48, ID_SEEK);
    t[0] = 0;
    cat_time(t, 16, pos);
    ak_text(&cv, wave_x, wave_y + 50, 60, 18, t, 11, AK_MEDIUM, AK_MUTED, DT_LEFT);
    t[0] = 0;
    cat_time(t, 16, file ? wav.len : 0);
    ak_text(&cv, wave_x + wave_w - 60, wave_y + 50, 60, 18, t, 11, AK_MEDIUM, AK_MUTED, DT_RIGHT);

    y = wave_y + 70;
    bx = mx + mw / 2;
    ak_tool(&cv, &bs, bx - 92, y + 8, 40, 40, ID_PREV, AK_SYM_PREV, NULL, AK_FLAT);
    ak_shadow(&cv, bx - 28, y, 56, 56, 28, 12, 5, 80);
    ak_face(&cv, &bs, bx - 28, y, 56, 56, ID_PLAY, AK_PRIMARY, 28);
    ak_symbol(&cv, state == ST_PLAYING ? AK_SYM_PAUSE : AK_SYM_PLAY, bx + (state == ST_PLAYING ? 0.0f : 2.0f), y + 28.0f, 26,
              0xFFFFFFu);
    ak_tool(&cv, &bs, bx + 52, y + 8, 40, 40, ID_NEXT, AK_SYM_NEXT, NULL, AK_FLAT);

    vol_w = mw > 360 ? 160 : mw - 140;
    vol_x = bx - vol_w / 2 + 10;
    vol_y = y + 74;
    ak_symbol(&cv, AK_SYM_VOLUME, vol_x - 22.0f, vol_y + 3.0f, 18, AK_MUTED);
    ak_rect(&cv, vol_x, vol_y, vol_w, 6, 3, ak_dark ? 0x46464Eu : 0xD6DAE4u);
    ak_rect(&cv, vol_x, vol_y, (int)(vol_w * t_volume / 256), 6, 3, AK_ACCENT);
    ak_shadow(&cv, vol_x + (int)(vol_w * t_volume / 256) - 8, vol_y - 5, 16, 16, 8, 5, 2, 90);
    ak_circle(&cv, (float)(vol_x + vol_w * t_volume / 256), vol_y + 3.0f, 8, 0xFFFFFFu);
    ak_hotspot(&bs, vol_x - 8, vol_y - 10, vol_w + 16, 26, ID_VOL);
}

/* ---------------------------------------------------------------- window */

static void open_dialog(void)
{
    WCHAR p[MAX_PATH];
    int n;
    if (!ak_pick_file(wnd, L"음악 열기", L";.wav;", 0, NULL, p, MAX_PATH)) return;
    n = add_track(p);
    if (n >= 0) play_track(n);
}

static void command(int id)
{
    if (id >= ID_TRACK) { play_track(id - ID_TRACK); return; }
    switch (id) {
    case ID_PLAY: toggle(); break;
    case ID_PREV:
        if (file && rate_bytes() && (uint32_t)t_pos > rate_bytes() * 3) seek_to(0);
        else if (ntracks) play_track(current > 0 ? current - 1 : ntracks - 1);
        break;
    case ID_NEXT: if (ntracks) play_track((current + 1) % ntracks); break;
    case ID_OPEN: open_dialog(); break;
    }
}

static void drag(int which, int x)
{
    if (which == ID_VOL && vol_w > 0) set_volume((x - vol_x) * 256 / vol_w);
    else if (which == ID_SEEK && wave_w > 0 && file) {
        int at = x - wave_x;
        if (at < 0) at = 0;
        if (at > wave_w) at = wave_w;
        seek_to((uint32_t)((uint64_t)wav.len * at / wave_w));
    }
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    static int dragging;
    int id, x = (short)LOWORD(lp), y = (short)HIWORD(lp);
    switch (m) {
    case WM_CREATE: SetTimer(w, 1, 100, NULL); return 0;
    case WM_TIMER: if (state == ST_PLAYING) InvalidateRect(w, NULL, FALSE); return 0;
    case WM_TRACK_END:
        if ((LONG)lp != t_gen) return 0;
        stop_playback();
        if (wp == 2) ak_copy(message, 160, L"소리 장치를 열지 못했습니다.");
        else if (wp == 1) ak_copy(message, 160, L"재생 중에 장치 오류가 났습니다.");
        else if (current + 1 < ntracks) play_track(current + 1);
        else InterlockedExchange(&t_pos, 0);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, NULL, FALSE); return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(w, &ps);
        GetClientRect(w, &rc);
        if (ak_canvas_size(&cv, rc.right, rc.bottom)) { paint(); ak_present(&cv, dc); }
        EndPaint(w, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL:
        list_top -= (short)HIWORD(wp) / 40;
        if (list_top > ntracks - list_rows()) list_top = ntracks - list_rows();
        if (list_top < 0) list_top = 0;
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
        id = ak_hit(&bs, x, y);
        if (id == ID_VOL || id == ID_SEEK) {
            dragging = id;
            SetCapture(w);
            drag(id, x);
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        ak_mouse(&bs, w, WM_LBUTTONDOWN, lp);
        return 0;
    case WM_MOUSEMOVE:
        if (dragging == ID_VOL) { drag(dragging, x); InvalidateRect(w, NULL, FALSE); return 0; }
        if (!dragging) ak_mouse(&bs, w, m, lp);
        return 0;
    case WM_MOUSELEAVE: ak_mouse(&bs, w, m, lp); return 0;
    case WM_LBUTTONUP:
        if (dragging) {
            if (dragging == ID_SEEK) drag(dragging, x);
            dragging = 0;
            ReleaseCapture();
            InvalidateRect(w, NULL, FALSE);
            return 0;
        }
        id = ak_mouse(&bs, w, m, lp);
        if (id) { command(id); InvalidateRect(w, NULL, FALSE); }
        return 0;
    case WM_KEYDOWN:
        id = 0;
        if (wp == VK_SPACE) id = ID_PLAY;
        else if (wp == VK_LEFT && file) seek_to((uint32_t)t_pos > rate_bytes() * 5 ? (uint32_t)t_pos - rate_bytes() * 5 : 0);
        else if (wp == VK_RIGHT && file) seek_to((uint32_t)t_pos + rate_bytes() * 5);
        else if (wp == VK_UP) set_volume((int)t_volume + 24);
        else if (wp == VK_DOWN) set_volume((int)t_volume - 24);
        else if (wp == 'O' && GetKeyState(VK_CONTROL) < 0) id = ID_OPEN;
        else id = ak_key(&bs, w, wp);
        if (id) command(id);
        InvalidateRect(w, NULL, FALSE);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        stop_playback();
        if (file) HeapFree(GetProcessHeap(), 0, file);
        ak_canvas_free(&cv);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW(), *p;
    WCHAR dir[MAX_PATH], arg[MAX_PATH];
    int n = -1, i;
    DWORD got;
    scan(L"C:\\SHZ\\MEDIA");
    got = GetEnvironmentVariableW(L"USERPROFILE", dir, MAX_PATH);
    if (got && got < MAX_PATH - 8) { ak_cat(dir, MAX_PATH, L"\\Music"); scan(dir); }
    scan(L"D:\\");
    wnd = ak_window(L"ShzMusic", L"음악", proc, 760, 540, WS_OVERLAPPEDWINDOW);
    if (!wnd) return 1;
    /* a file to play may be the last argument, quoted or not */
    for (p = cmd, i = 0; *p; ++p) if (*p == L' ') i = 1;
    if (i && ak_len(cmd) > 4) {
        int end = ak_len(cmd), from;
        if (cmd[end - 1] == L'"') {
            --end;
            for (from = end; from > 0 && cmd[from - 1] != L'"'; --from) {}
        } else
            for (from = end; from > 0 && cmd[from - 1] != L' '; --from) {}
        if (end - from > 4 && end - from < MAX_PATH) {
            for (i = 0; i < end - from; ++i) arg[i] = cmd[from + i];
            arg[i] = 0;
            if (ak_ext_match(arg, L";.wav;")) n = add_track(arg);
        }
    }
    if (n >= 0) play_track(n);
    InvalidateRect(wnd, NULL, FALSE);
    return ak_run();
}
