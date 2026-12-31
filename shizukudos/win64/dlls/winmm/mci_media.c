/* SPDX-License-Identifier: GPL-2.0-only
 * MCI "waveaudio" and "mpegvideo" devices: the media engine (shzmedia.dll) behind mci.c. shzmedia links winmm, so
 * it is loaded on the first open instead of being imported. */
#include "nt.h"
#include <string.h>
#define _WINMM_
#include <mmsystem.h>
#include <shzmedia.h>
#include "mci.h"

#define ENGINE(f) __typeof__(&f) f##_
static struct {
    ENGINE(shzm_open); ENGINE(shzm_close); ENGINE(shzm_play); ENGINE(shzm_pause); ENGINE(shzm_seek);
    ENGINE(shzm_state); ENGINE(shzm_position); ENGINE(shzm_duration); ENGINE(shzm_set_volume);
    ENGINE(shzm_get_info); ENGINE(shzm_window_create); ENGINE(shzm_set_video_size);
} E;
#undef ENGINE

static BOOL engine(void)
{
    static LONG ready;
    HMODULE dll;

    if (InterlockedCompareExchange(&ready, 0, 0)) return TRUE;
    dll = LoadLibraryW(L"shzmedia.dll");        /* kept for the life of the process */
    if (!dll) return FALSE;
#define GET(f) if (!(E.f##_ = (__typeof__(E.f##_))(void *)GetProcAddress(dll, #f))) return FALSE
    GET(shzm_open); GET(shzm_close); GET(shzm_play); GET(shzm_pause); GET(shzm_seek); GET(shzm_state);
    GET(shzm_position); GET(shzm_duration); GET(shzm_set_volume); GET(shzm_get_info); GET(shzm_window_create);
    GET(shzm_set_video_size);
#undef GET
    InterlockedExchange(&ready, 1);
    return TRUE;
}

typedef struct media {
    shzm_player *player;
    shzm_info info;
    BOOL stopped;                       /* MCI "stopped": not playing, not paused by the program */
    DWORD stop_at;                      /* play ... to */
    DWORD volume;                       /* 0..1000 */
    BOOL muted;
    HWND popup, video;                  /* popup: our own window when the program gave none */
} media;

static MCIERROR media_open(const WCHAR *element, void **instance)
{
    shzm_config cfg = { 0 };
    media *m;

    if (!engine()) return MCIERR_CANNOT_LOAD_DRIVER;
    if (GetFileAttributesW(element) == INVALID_FILE_ATTRIBUTES) return MCIERR_FILE_NOT_FOUND;
    m = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *m);
    if (!m) return MCIERR_OUT_OF_MEMORY;
    cfg.size = sizeof cfg;
    cfg.flags = SHZM_START_PAUSED;
    m->player = E.shzm_open_(element, &cfg);
    if (!m->player) { HeapFree(GetProcessHeap(), 0, m); return MCIERR_INVALID_FILE; }
    m->info.size = sizeof m->info;
    E.shzm_get_info_(m->player, &m->info);
    m->stopped = TRUE;
    m->stop_at = MCI_POS_NONE;
    m->volume = 1000;
    *instance = m;
    return 0;
}

static void media_close(void *instance)
{
    media *m = instance;
    E.shzm_close_(m->player);           /* also destroys the video child window */
    if (m->popup && IsWindow(m->popup)) DestroyWindow(m->popup);
    HeapFree(GetProcessHeap(), 0, m);
}

static LRESULT CALLBACK popup_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SIZE) {
        HWND child = GetWindow(wnd, GW_CHILD);
        if (child) MoveWindow(child, 0, 0, LOWORD(lp), HIWORD(lp), TRUE);
        return 0;
    }
    if (msg == WM_CLOSE) { ShowWindow(wnd, SW_HIDE); return 0; }
    return DefWindowProcW(wnd, msg, wp, lp);
}

static MCIERROR media_window(void *instance, HWND parent, const RECT *destination)
{
    media *m = instance;
    RECT r;

    if (!m->info.has_video) return MCIERR_UNSUPPORTED_FUNCTION;
    if (m->video && !parent) parent = GetParent(m->video);
    if (!parent) {                      /* a window of our own, sized to the picture */
        static const WCHAR name[] = L"ShzMciVideo";
        WNDCLASSW wc = { 0 };
        RECT frame = { 0, 0, m->info.width, m->info.height };
        wc.lpfnWndProc = popup_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = name;
        RegisterClassW(&wc);
        AdjustWindowRect(&frame, WS_OVERLAPPEDWINDOW, FALSE);
        m->popup = CreateWindowExW(0, name, L"Video", WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT,
                                   frame.right - frame.left, frame.bottom - frame.top, NULL, NULL, wc.hInstance, NULL);
        if (!m->popup) return MCIERR_CREATEWINDOW;
        parent = m->popup;
    }
    if (destination) r = *destination;          /* left, top, right = width, bottom = height (MCI rectangles) */
    else { GetClientRect(parent, &r); }
    if (m->video && GetParent(m->video) == parent) {
        MoveWindow(m->video, r.left, r.top, r.right, r.bottom, TRUE);
        E.shzm_set_video_size_(m->player, r.right, r.bottom);
        return 0;
    }
    if (m->video) {                             /* move the picture to the new parent */
        SetParent(m->video, parent);
        MoveWindow(m->video, r.left, r.top, r.right, r.bottom, TRUE);
        E.shzm_set_video_size_(m->player, r.right, r.bottom);
    } else {
        m->video = E.shzm_window_create_(m->player, parent, r.left, r.top, r.right, r.bottom);
        if (!m->video) return MCIERR_CREATEWINDOW;
    }
    if (m->popup && parent != m->popup) { DestroyWindow(m->popup); m->popup = NULL; }
    return 0;
}

static MCIERROR media_play(void *instance, DWORD from, DWORD to)
{
    media *m = instance;
    if (from != MCI_POS_NONE && from > m->info.duration_ms && m->info.duration_ms) return MCIERR_OUTOFRANGE;
    if (to != MCI_POS_NONE && from != MCI_POS_NONE && to < from) return MCIERR_OUTOFRANGE;
    if (m->info.has_video && !m->video) media_window(m, NULL, NULL);
    if (from != MCI_POS_NONE) E.shzm_seek_(m->player, from);
    m->stop_at = to;
    m->stopped = FALSE;
    E.shzm_play_(m->player);
    return 0;
}

static MCIERROR media_stop(void *instance)
{
    media *m = instance;
    E.shzm_pause_(m->player);
    m->stopped = TRUE;
    return 0;
}

static MCIERROR media_pause(void *instance)
{
    media *m = instance;
    E.shzm_pause_(m->player);
    return 0;
}

static MCIERROR media_resume(void *instance)
{
    media *m = instance;
    if (!m->stopped) E.shzm_play_(m->player);
    return 0;
}

static MCIERROR media_seek(void *instance, DWORD to)
{
    media *m = instance;
    if (m->info.duration_ms && to > m->info.duration_ms) return MCIERR_OUTOFRANGE;
    E.shzm_pause_(m->player);
    E.shzm_seek_(m->player, to);
    m->stopped = TRUE;
    return 0;
}

static DWORD media_position(void *instance)
{
    media *m = instance;
    return (DWORD)(E.shzm_state_(m->player) == SHZM_ENDED ? E.shzm_duration_(m->player) : E.shzm_position_(m->player));
}

static DWORD media_length(void *instance) { media *m = instance; return (DWORD)E.shzm_duration_(m->player); }

static DWORD media_mode(void *instance)
{
    media *m = instance;
    int state = E.shzm_state_(m->player);

    if (state == SHZM_ENDED || state == SHZM_FAILED) m->stopped = TRUE;
    else if (state == SHZM_PLAYING && m->stop_at != MCI_POS_NONE && E.shzm_position_(m->player) >= m->stop_at) {
        E.shzm_pause_(m->player);
        m->stopped = TRUE;
        m->stop_at = MCI_POS_NONE;
    }
    if (m->stopped) return MCI_MODE_STOP;
    return state == SHZM_PAUSED ? MCI_MODE_PAUSE : MCI_MODE_PLAY;
}

static MCIERROR media_set_volume(void *instance, DWORD volume, BOOL muted)
{
    media *m = instance;
    if (volume > 1000) return MCIERR_OUTOFRANGE;
    m->volume = volume;
    m->muted = muted;
    E.shzm_set_volume_(m->player, (int)(volume / 10), muted);
    return 0;
}

static DWORD media_volume(void *instance) { media *m = instance; return m->volume; }
static HWND media_window_handle(void *instance) { media *m = instance; return m->video ? GetParent(m->video) : NULL; }

static BOOL media_video_size(void *instance, SIZE *size)
{
    media *m = instance;
    if (!m->info.has_video) return FALSE;
    size->cx = m->info.width;
    size->cy = m->info.height;
    return TRUE;
}

#define MEDIA_OPS media_open, media_close, media_play, media_stop, media_pause, media_resume, media_seek, \
    media_position, media_length, media_mode, NULL, media_set_volume, media_volume, media_window, \
    media_window_handle, media_video_size

static const WCHAR *const wave_ext[] = { L".wav", NULL };
static const WCHAR *const mpeg_ext[] = { L".mp3", L".mp2", L".m4a", L".aac", L".flac", L".ogg", L".opus", L".wma",
    L".aiff", L".mp4", L".m4v", L".mkv", L".webm", L".avi", L".mov", L".wmv", L".asf", L".flv", L".mpg", L".mpeg",
    L".ts", L".3gp", NULL };

const mci_driver shz_mci_waveaudio = { L"waveaudio", MCI_DEVTYPE_WAVEFORM_AUDIO, wave_ext, MEDIA_OPS };
const mci_driver shz_mci_mpegvideo = { L"mpegvideo", MCI_DEVTYPE_DIGITAL_VIDEO, mpeg_ext, MEDIA_OPS };
