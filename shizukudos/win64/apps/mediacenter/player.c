/* SPDX-License-Identifier: GPL-2.0-only
 * Media Center audio: streams one PCM WAV file through winmm on a worker thread, and reads/sets the system output gain
 * of Core audio (NtShzSound, shizukudos/abi/shz_audio.h). Nothing is reported as playing unless winmm accepted it. */
#include <windows.h>
#include <mmsystem.h>
#include "mc.h"
#include "wav.h"
#include "../../../abi/shz_audio.h"

LONG NTAPI NtShzSound(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);

#define BUFFERS 6
#define CHUNK 16384u

static struct {
    HANDLE thread, wake;
    HWND notify;
    WCHAR path[MAX_PATH];
    int generation;
    volatile LONG stop, pause, seek_seconds, state;
    volatile LONG position_ms, length_ms;
    WCHAR error[96];
} P;

static int read_at(void *ctx, uint64_t off, void *dst, uint32_t n)
{
    HANDLE f = ctx;
    LARGE_INTEGER to;
    DWORD got = 0;
    to.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(f, to, NULL, FILE_BEGIN) && ReadFile(f, dst, n, &got, NULL) && got == n;
}

static void fail(const WCHAR *what)
{
    ak_copy(P.error, 96, what);
}

static DWORD WINAPI play_thread(LPVOID arg)
{
    static BYTE data[BUFFERS][CHUNK];
    static WAVEHDR hdr[BUFFERS];
    HANDLE f, event = P.wake;
    HWAVEOUT out = NULL;
    WAVEFORMATEX fmt;
    mc_wav w;
    LARGE_INTEGER size;
    uint64_t next = 0, base = 0;
    int i, completed = 0, paused = 0, generation = (int)(INT_PTR)arg;
    MMRESULT r;
    unsigned retries = 0;

    f = CreateFileW(P.path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (f == INVALID_HANDLE_VALUE) { fail(L"파일을 열 수 없습니다"); goto done; }
    if (!GetFileSizeEx(f, &size) || !mc_wav_open(read_at, f, (uint64_t)size.QuadPart, &w)) {
        fail(L"지원하지 않는 WAV 형식입니다");
        goto close_file;
    }
    ZeroMemory(&fmt, sizeof fmt);
    fmt.wFormatTag = WAVE_FORMAT_PCM;
    fmt.nChannels = w.channels;
    fmt.nSamplesPerSec = w.rate;
    fmt.wBitsPerSample = w.bits;
    fmt.nBlockAlign = (WORD)(w.channels * (w.bits / 8));
    fmt.nAvgBytesPerSec = w.rate * fmt.nBlockAlign;
    /* Core audio has one exclusive stream; a system sound may still own it for a moment. */
    while ((r = waveOutOpen(&out, WAVE_MAPPER, &fmt, (DWORD_PTR)event, 0, CALLBACK_EVENT)) == MMSYSERR_ALLOCATED &&
           retries++ < 20 && !P.stop)
        Sleep(100);
    if (r != MMSYSERR_NOERROR) {
        fail(r == MMSYSERR_ALLOCATED ? L"다른 앱이 오디오를 사용 중입니다" : L"오디오 장치를 열 수 없습니다");
        out = NULL;
        goto close_file;
    }
    ZeroMemory(hdr, sizeof hdr);
    for (i = 0; i < BUFFERS; ++i) {
        hdr[i].lpData = (LPSTR)data[i];
        hdr[i].dwBufferLength = CHUNK;
        if (waveOutPrepareHeader(out, &hdr[i], sizeof hdr[i]) != MMSYSERR_NOERROR) { fail(L"오디오 버퍼를 준비할 수 없습니다"); goto rundown; }
        hdr[i].dwFlags |= WHDR_DONE;
    }
    InterlockedExchange(&P.length_ms, (LONG)(w.data_len * 1000u / mc_wav_bytes_per_second(&w)));
    InterlockedExchange(&P.state, MC_PLAY_PLAYING);
    while (!P.stop) {
        LONG seek = InterlockedExchange(&P.seek_seconds, 0);
        int busy = 0;
        MMTIME mt;
        if (seek) {
            int64_t to = (int64_t)base + (int64_t)seek * mc_wav_bytes_per_second(&w);
            mt.wType = TIME_BYTES;
            if (waveOutGetPosition(out, &mt, sizeof mt) == MMSYSERR_NOERROR && mt.wType == TIME_BYTES) to += mt.u.cb;
            if (to < 0) to = 0;
            if ((uint64_t)to > w.data_len) to = (int64_t)w.data_len;
            to -= to % fmt.nBlockAlign;
            waveOutReset(out);
            if (paused) waveOutPause(out);
            base = next = (uint64_t)to;
            for (i = 0; i < BUFFERS; ++i) hdr[i].dwFlags |= WHDR_DONE;
        }
        if (P.pause != paused) {
            paused = P.pause;
            if (paused) waveOutPause(out); else waveOutRestart(out);
            InterlockedExchange(&P.state, paused ? MC_PLAY_PAUSED : MC_PLAY_PLAYING);
        }
        for (i = 0; i < BUFFERS; ++i) {
            DWORD n;
            if (!(hdr[i].dwFlags & WHDR_DONE)) { busy = 1; continue; }
            if (next >= w.data_len) continue;
            n = w.data_len - next > CHUNK ? CHUNK : (DWORD)(w.data_len - next);
            if (!read_at(f, w.data_off + next, data[i], n)) { fail(L"파일을 읽는 중 오류가 났습니다"); goto rundown; }
            hdr[i].dwBufferLength = n;
            hdr[i].dwFlags &= ~(DWORD)WHDR_DONE;
            if (waveOutWrite(out, &hdr[i], sizeof hdr[i]) != MMSYSERR_NOERROR) { fail(L"오디오 출력에 실패했습니다"); goto rundown; }
            next += n;
            busy = 1;
        }
        mt.wType = TIME_BYTES;
        if (waveOutGetPosition(out, &mt, sizeof mt) == MMSYSERR_NOERROR && mt.wType == TIME_BYTES) {
            uint64_t at = base + mt.u.cb;
            if (at > w.data_len) at = w.data_len;
            InterlockedExchange(&P.position_ms, (LONG)(at * 1000u / mc_wav_bytes_per_second(&w)));
        }
        if (!busy && next >= w.data_len) { completed = 1; break; }
        WaitForSingleObject(event, 40);
    }
rundown:
    waveOutReset(out);
    for (i = 0; i < BUFFERS; ++i)
        if (hdr[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(out, &hdr[i], sizeof hdr[i]);
    waveOutClose(out);
close_file:
    CloseHandle(f);
done:
    InterlockedExchange(&P.state, MC_PLAY_STOPPED);
    if (!P.stop) PostMessageW(P.notify, MC_WM_TRACK_DONE, (WPARAM)generation, completed);
    return 0;
}

void mc_player_stop(void)
{
    if (!P.thread) return;
    InterlockedExchange(&P.stop, 1);
    SetEvent(P.wake);
    WaitForSingleObject(P.thread, INFINITE);
    CloseHandle(P.thread);
    P.thread = NULL;
    P.position_ms = P.length_ms = 0;
    P.state = MC_PLAY_STOPPED;
}

int mc_player_start(HWND notify, const WCHAR *path)
{
    mc_player_stop();
    if (!P.wake) P.wake = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!P.wake) return 0;
    P.notify = notify;
    ak_copy(P.path, MAX_PATH, path);
    P.error[0] = 0;
    P.stop = P.pause = P.seek_seconds = 0;
    P.position_ms = P.length_ms = 0;
    P.state = MC_PLAY_PLAYING;
    ++P.generation;
    P.thread = CreateThread(NULL, 0, play_thread, (LPVOID)(INT_PTR)P.generation, 0, NULL);
    if (!P.thread) { P.state = MC_PLAY_STOPPED; return 0; }
    return P.generation;
}

void mc_player_toggle(void)
{
    if (P.state == MC_PLAY_STOPPED) return;
    InterlockedExchange(&P.pause, !P.pause);
    SetEvent(P.wake);
}

void mc_player_seek(int seconds)
{
    if (P.state == MC_PLAY_STOPPED) return;
    InterlockedExchangeAdd(&P.seek_seconds, seconds);
    SetEvent(P.wake);
}

int mc_player_state(void) { return P.state; }

void mc_player_times(unsigned *position_ms, unsigned *length_ms)
{
    *position_ms = (unsigned)P.position_ms;
    *length_ms = (unsigned)P.length_ms;
}

const WCHAR *mc_player_error(void) { return P.error; }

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
