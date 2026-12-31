/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center playback over the media engine (shzmedia.dll: music and video), and the system output gain of Core
 * audio (NtShzSound, shizukudos/abi/shz_audio.h). Nothing is reported as playing unless the engine opened it. */
#include <windows.h>
#include "mc.h"
#include "shzmedia.h"
#include "../../../abi/shz_audio.h"

LONG NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);

static struct {
    shzm_player *engine;
    shzm_info info;
    HWND notify;
    int generation;
    WCHAR error[128];
} P;

void mc_player_stop(void)
{
    if (!P.engine) return;
    shzm_close(P.engine);
    P.engine = NULL;
    ZeroMemory(&P.info, sizeof P.info);
}

int mc_player_start(HWND notify, const WCHAR *path)
{
    shzm_config cfg = { sizeof cfg, 0, NULL, MC_WM_MEDIA, 0, 0, 0 };
    mc_player_stop();
    P.error[0] = 0;
    P.notify = notify;
    cfg.notify = notify;
    cfg.video_width = GetSystemMetrics(SM_CXSCREEN);
    cfg.video_height = GetSystemMetrics(SM_CYSCREEN);
    P.engine = shzm_open(path, &cfg);
    if (!P.engine) {
        ak_copy(P.error, 128, shzm_last_error());
        return 0;
    }
    P.info.size = sizeof P.info;
    shzm_get_info(P.engine, &P.info);
    return ++P.generation;
}

int mc_player_event(WPARAM event, LPARAM player)
{
    int state;
    if (!P.engine || (shzm_player *)player != P.engine) return 0;
    if (event != SHZM_EV_STATE) return 1;
    state = shzm_state(P.engine);
    if (state == SHZM_ENDED) {
        PostMessageW(P.notify, MC_WM_TRACK_DONE, (WPARAM)P.generation, 1);
    } else if (state == SHZM_FAILED) {
        ak_copy(P.error, 128, shzm_error(P.engine));
        PostMessageW(P.notify, MC_WM_TRACK_DONE, (WPARAM)P.generation, 0);
    }
    return 1;
}

void mc_player_toggle(void)
{
    if (!P.engine) return;
    if (shzm_state(P.engine) == SHZM_PLAYING) shzm_pause(P.engine);
    else shzm_play(P.engine);
}

void mc_player_seek(int seconds)
{
    if (P.engine) shzm_seek(P.engine, shzm_position(P.engine) + (int64_t)seconds * 1000);
}

int mc_player_state(void)
{
    int state = P.engine ? shzm_state(P.engine) : 0;
    return state == SHZM_PLAYING ? MC_PLAY_PLAYING : state == SHZM_PAUSED ? MC_PLAY_PAUSED : MC_PLAY_STOPPED;
}

void mc_player_times(unsigned *position_ms, unsigned *length_ms)
{
    *position_ms = P.engine ? (unsigned)shzm_position(P.engine) : 0;
    *length_ms = P.engine ? (unsigned)shzm_duration(P.engine) : 0;
}

const WCHAR *mc_player_error(void) { return P.error; }

int mc_player_is_video(void) { return P.engine && P.info.has_video; }

const WCHAR *mc_player_byline(void)
{
    static WCHAR line[2 * SHZM_TEXT + 8];
    line[0] = 0;
    if (P.info.artist[0]) ak_cat(line, 2 * SHZM_TEXT + 8, P.info.artist);
    if (P.info.artist[0] && P.info.album[0]) ak_cat(line, 2 * SHZM_TEXT + 8, L" · ");
    if (P.info.album[0]) ak_cat(line, 2 * SHZM_TEXT + 8, P.info.album);
    return line;
}

int mc_player_frame(const uint32_t **pixels, int *w, int *h)
{
    return P.engine && shzm_frame_acquire(P.engine, pixels, w, h);
}

void mc_player_frame_done(void) { shzm_frame_release(P.engine); }

void mc_player_video_size(int w, int h) { if (P.engine) shzm_set_video_size(P.engine, w, h); }

void mc_player_subtitle(WCHAR *out, int cap)
{
    out[0] = 0;
    if (P.engine) shzm_subtitle_text(P.engine, out, cap);
}

const WCHAR *mc_player_next_subtitle(void)
{
    static WCHAR line[128];
    int n = P.engine ? shzm_subtitle_count(P.engine) : 0, i;
    if (!n) return L"자막이 없습니다";
    i = shzm_subtitle_current(P.engine) + 1;
    if (i >= n) i = -1;
    shzm_subtitle_select(P.engine, i);
    if (i < 0) return L"자막 끔";
    ak_copy(line, 128, L"자막: ");
    shzm_subtitle_name(P.engine, i, line + ak_len(line), 128 - ak_len(line));
    return line;
}

const WCHAR *mc_player_next_audio(void)
{
    static WCHAR line[128];
    int n = P.engine ? shzm_audio_count(P.engine) : 0, i;
    if (n < 2) return L"음성 트랙이 하나뿐입니다";
    i = (shzm_audio_current(P.engine) + 1) % n;
    shzm_audio_select(P.engine, i);
    ak_copy(line, 128, L"음성: ");
    shzm_audio_name(P.engine, i, line + ak_len(line), 128 - ak_len(line));
    return line;
}

/* ---------------------------------------------------------------- output gain */

static int output_get(shz_snd_output *o)
{
    ULONG got = 0;
    return NtShzSound(SHZ_SND_OP_OUTPUT_GET, NULL, 0, o, sizeof *o, &got) == 0 && got == sizeof *o;
}

int mc_volume_get(int *muted)
{
    shz_snd_output o;
    unsigned v;
    if (!output_get(&o)) return -1;
    if (muted) *muted = (int)o.muted;
    v = o.volume_left > o.volume_right ? o.volume_left : o.volume_right;
    return (int)((v * 100u + 0x7FFF) / 0xFFFF);
}

int mc_volume_set(int percent, int muted)
{
    shz_snd_output o, back;
    ULONG got = 0;
    if (percent < 0) percent = 0;
    if (percent > 100) percent = 100;
    o.size = sizeof o;
    o.volume_left = o.volume_right = (uint32_t)percent * 0xFFFFu / 100u;
    o.muted = muted ? 1u : 0u;
    return NtShzSound(SHZ_SND_OP_OUTPUT_SET, &o, sizeof o, &back, sizeof back, &got) == 0;
}

const WCHAR *mc_audio_device(void)
{
    shz_snd_caps c;
    ULONG got = 0;
    if (NtShzSound(SHZ_SND_OP_QUERY, NULL, 0, &c, sizeof c, &got) != 0 || !c.present) return NULL;
    return c.backend == SHZ_SND_BACKEND_AC97 ? L"Intel AC97" :
           c.backend == SHZ_SND_BACKEND_HDA ? L"Intel High Definition Audio" : L"오디오 장치";
}
