/* SPDX-License-Identifier: GPL-2.0-only
 * A tone on the default waveOut device, for the USB speaker test (tests/run_k64_usb_audio.py).
 *
 * With the argument "play" it waits for USB to come up, plays two seconds of 1000 Hz (left) and 500 Hz (right) and
 * prints how long that took. With "unplug" it plays six seconds, during which the host pulls the device out; playback
 * must still finish. Without arguments it does nothing: the self-check run has no USB speaker. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include "u_check.h"

#define RATE 48000
#define SECONDS_MAX 6

static short g_samples[RATE * SECONDS_MAX * 2];

/* A triangle wave: no maths library needed, and its strongest component is the fundamental. */
static short wave(unsigned i, unsigned period)
{
    unsigned p = i % period, half = period / 2;
    int v = p < half ? (int)p : (int)(period - p);
    return (short)(v * 24000 / (int)half - 12000);
}

int main(int argc, char **argv)
{
    int seconds = 2, i;
    HWAVEOUT out = 0;
    WAVEFORMATEX f;
    WAVEHDR h;
    DWORD start, took;
    MMRESULT r;
    if (argc < 2) return u_finish("USBAUDIO");
    if (!lstrcmpA(argv[1], "unplug")) seconds = SECONDS_MAX;
    (void)GetAsyncKeyState(VK_SHIFT);               /* input, and with it USB, starts with the first GUI call */
    Sleep(3000);
    for (i = 0; i < RATE * seconds; ++i) {
        g_samples[i * 2] = wave((unsigned)i, RATE / 1000);
        g_samples[i * 2 + 1] = wave((unsigned)i, RATE / 500);
    }
    ZeroMemory(&f, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM;
    f.nChannels = 2;
    f.nSamplesPerSec = RATE;
    f.wBitsPerSample = 16;
    f.nBlockAlign = 4;
    f.nAvgBytesPerSec = RATE * 4;
    r = waveOutOpen(&out, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    U_CHECKF("waveOutOpen", r == MMSYSERR_NOERROR, "r=%u", r);
    if (r) return u_finish("USBAUDIO");
    ZeroMemory(&h, sizeof h);
    h.lpData = (LPSTR)g_samples;
    h.dwBufferLength = (DWORD)(RATE * seconds * 4);
    U_CHECK("waveOutPrepareHeader", waveOutPrepareHeader(out, &h, sizeof h) == MMSYSERR_NOERROR);
    printf("USBAUDIO: playing\n");
    start = GetTickCount();
    U_CHECK("waveOutWrite", waveOutWrite(out, &h, sizeof h) == MMSYSERR_NOERROR);
    while (!(h.dwFlags & WHDR_DONE) && GetTickCount() - start < 30000) Sleep(10);
    took = GetTickCount() - start;
    printf("USBAUDIO: done after %u ms\n", (unsigned)took);
    U_CHECKF("playback finished in about its length", (h.dwFlags & WHDR_DONE) && took > (DWORD)seconds * 800
             && took < (DWORD)seconds * 1600, "took=%u", (unsigned)took);
    Sleep(300);
    waveOutReset(out);
    waveOutUnprepareHeader(out, &h, sizeof h);
    U_CHECK("waveOutClose", waveOutClose(out) == MMSYSERR_NOERROR);
    return u_finish("USBAUDIO");
}
