/* SPDX-License-Identifier: GPL-2.0-only
 * See audio.h. Four short buffers go round; the game thread only changes the synthesiser under a lock. */
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include "audio.h"
#include "synth_core.h"

#define AU_BUFFERS 4
#define AU_FRAMES 1024                         /* 23 ms each */

static sy_state synth;
static CRITICAL_SECTION lock;
static HWAVEOUT out;
static HANDLE done_event, thread;
static volatile LONG quit;
static WAVEHDR hdr[AU_BUFFERS];
static int16_t pcm[AU_BUFFERS][AU_FRAMES * 2];
static uint64_t rendered;                      /* frames given to the device since the start */
static int song_id = -1, pending_id = -1, pending_loop, paused;
static uint64_t song_at;                       /* the frame where the current song's clock reads 0 */
static LARGE_INTEGER freq, clock_zero, pause_at;

static void render(int16_t *dst, int frames)
{
    EnterCriticalSection(&lock);
    while (frames > 0) {
        int n = frames;
        if (pending_id >= 0) {
            if (rendered >= song_at) {
                sy_play(&synth, pending_id, pending_loop);
                pending_id = -1;
            } else if ((uint64_t)n > song_at - rendered)
                n = (int)(song_at - rendered);
        }
        sy_render(&synth, dst, n);
        dst += n * 2;
        rendered += (uint64_t)n;
        frames -= n;
    }
    LeaveCriticalSection(&lock);
}

static DWORD WINAPI mix_thread(void *arg)
{
    int i;
    (void)arg;
    while (!quit) {
        for (i = 0; i < AU_BUFFERS && !quit; ++i)
            if (hdr[i].dwFlags & WHDR_DONE) {
                hdr[i].dwFlags &= ~(DWORD)WHDR_DONE;
                render(pcm[i], AU_FRAMES);
                waveOutWrite(out, &hdr[i], sizeof hdr[i]);
            }
        WaitForSingleObject(done_event, 40);
    }
    return 0;
}

void au_start(void)
{
    WAVEFORMATEX f;
    int i;
    InitializeCriticalSection(&lock);
    sy_init(&synth);
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&clock_zero);
    done_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    ZeroMemory(&f, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM;
    f.nChannels = 2;
    f.nSamplesPerSec = SY_RATE;
    f.wBitsPerSample = 16;
    f.nBlockAlign = 4;
    f.nAvgBytesPerSec = SY_RATE * 4;
    if (!done_event || waveOutOpen(&out, WAVE_MAPPER, &f, (DWORD_PTR)done_event, 0, CALLBACK_EVENT) != MMSYSERR_NOERROR) {
        out = NULL;
        return;
    }
    for (i = 0; i < AU_BUFFERS; ++i) {
        hdr[i].lpData = (LPSTR)pcm[i];
        hdr[i].dwBufferLength = sizeof pcm[i];
        if (waveOutPrepareHeader(out, &hdr[i], sizeof hdr[i]) != MMSYSERR_NOERROR) break;
        render(pcm[i], AU_FRAMES);
        if (waveOutWrite(out, &hdr[i], sizeof hdr[i]) != MMSYSERR_NOERROR) break;
    }
    thread = CreateThread(NULL, 0, mix_thread, NULL, 0, NULL);
    if (thread) SetThreadPriority(thread, THREAD_PRIORITY_ABOVE_NORMAL);
}

void au_stop(void)
{
    int i;
    quit = 1;
    if (done_event) SetEvent(done_event);
    if (thread) {
        WaitForSingleObject(thread, 2000);
        CloseHandle(thread);
        thread = NULL;
    }
    if (out) {
        waveOutReset(out);
        for (i = 0; i < AU_BUFFERS; ++i)
            if (hdr[i].dwFlags & WHDR_PREPARED) waveOutUnprepareHeader(out, &hdr[i], sizeof hdr[i]);
        waveOutClose(out);
        out = NULL;
    }
}

int au_has_device(void) { return out != NULL && thread != NULL; }

void au_volume(int music, int sfx)
{
    EnterCriticalSection(&lock);
    synth.music_vol = music;
    synth.sfx_vol = sfx;
    LeaveCriticalSection(&lock);
}

void au_fx(int fx, int lift)
{
    if (!au_has_device() || paused) return;
    EnterCriticalSection(&lock);
    sy_effect(&synth, fx, lift);
    LeaveCriticalSection(&lock);
}

void au_song(int id, int loop, int lead_ms)
{
    EnterCriticalSection(&lock);
    sy_play(&synth, -1, 0);                    /* silence the old tune */
    song_id = id;
    pending_id = id;
    pending_loop = loop;
    song_at = rendered + (uint64_t)lead_ms * SY_RATE / 1000;
    QueryPerformanceCounter(&clock_zero);
    clock_zero.QuadPart += (LONGLONG)lead_ms * freq.QuadPart / 1000;
    LeaveCriticalSection(&lock);
}

int au_song_id(void) { return song_id; }

int au_song_ms(void)
{
    LARGE_INTEGER now;
    if (au_has_device()) {
        MMTIME t;
        t.wType = TIME_SAMPLES;
        if (waveOutGetPosition(out, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_SAMPLES)
            return (int)(((long long)t.u.sample - (long long)song_at) * 1000 / SY_RATE);
    }
    if (paused) now = pause_at;
    else QueryPerformanceCounter(&now);
    return (int)((now.QuadPart - clock_zero.QuadPart) * 1000 / (freq.QuadPart ? freq.QuadPart : 1));
}

void au_pause(int p)
{
    LARGE_INTEGER now;
    p = p != 0;
    if (p == paused) return;
    paused = p;
    if (p) {
        QueryPerformanceCounter(&pause_at);
        if (au_has_device()) waveOutPause(out);
    } else {
        QueryPerformanceCounter(&now);
        clock_zero.QuadPart += now.QuadPart - pause_at.QuadPart;
        if (au_has_device()) waveOutRestart(out);
    }
}
