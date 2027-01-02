/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of recording through winmm: the host (run_k64_audio.py --test wavein) feeds the emulated microphone a
 * 1 kHz tone of half full scale, and this program measures what waveIn delivers: in two formats, to two recorders at
 * once, through stop, reset, the privacy mute and the microphone level. In the standalone suite the microphone hears
 * silence (QEMU's "none" backend), so the levels are not checked there; without a sound card only the absence is. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <mmreg.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <string.h>
#include "u_check.h"

#define HALF_SCALE 16384

/* amplitude of the 1 kHz component; coeff = 2 cos(2 pi 1000 / rate) */
static double tone(const short *s, unsigned stride, unsigned n, double coeff)
{
    double a = 0, b = 0, p;
    unsigned i;
    for (i = 0; i < n; ++i) {
        const double v = s[i * stride] + coeff * a - b;
        b = a;
        a = v;
    }
    p = a * a + b * b - coeff * a * b;
    if (p <= 0) return 0;
    __asm__("sqrtsd %1, %0" : "=x"(p) : "x"(p));
    return 2.0 * p / n;
}
#define COEFF48 1.98288972274762082          /* 2 cos(2 pi / 48) */
#define COEFF16 1.84775906502257352          /* 2 cos(2 pi / 16) */

typedef struct {
    HWAVEIN h;
    HANDLE event;
    WAVEHDR hdr[5];
    short *data;
    DWORD each, count;
} rec_t;

static MMRESULT rec_open(rec_t *r, DWORD rate, WORD channels, DWORD frames_each, DWORD count)
{
    WAVEFORMATEX f;
    MMRESULT mr;
    DWORD i;
    memset(r, 0, sizeof *r);
    memset(&f, 0, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = channels; f.nSamplesPerSec = rate; f.wBitsPerSample = 16;
    f.nBlockAlign = (WORD)(channels * 2); f.nAvgBytesPerSec = rate * f.nBlockAlign;
    r->event = CreateEventA(0, FALSE, FALSE, 0);
    r->each = frames_each * f.nBlockAlign;
    r->count = count;
    r->data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)r->each * count);
    mr = waveInOpen(&r->h, WAVE_MAPPER, &f, (DWORD_PTR)r->event, 0, CALLBACK_EVENT);
    if (mr) return mr;
    for (i = 0; i < count; ++i) {
        r->hdr[i].lpData = (LPSTR)r->data + i * r->each;
        r->hdr[i].dwBufferLength = r->each;
        mr = waveInPrepareHeader(r->h, &r->hdr[i], sizeof r->hdr[i]);
        if (!mr) mr = waveInAddBuffer(r->h, &r->hdr[i], sizeof r->hdr[i]);
        if (mr) return mr;
    }
    return 0;
}

static int rec_wait(rec_t *r, DWORD ms)
{
    const DWORD until = GetTickCount() + ms;
    for (;;) {
        DWORD i, done = 0;
        for (i = 0; i < r->count; ++i) done += (r->hdr[i].dwFlags & WHDR_DONE) != 0;
        if (done == r->count) return 1;
        if ((int)(GetTickCount() - until) >= 0) return 0;
        WaitForSingleObject(r->event, 50);
    }
}

static DWORD rec_bytes(const rec_t *r)
{
    DWORD i, n = 0;
    for (i = 0; i < r->count; ++i) n += r->hdr[i].dwBytesRecorded;
    return n;
}

static MMRESULT rec_close(rec_t *r)
{
    DWORD i;
    MMRESULT mr;
    waveInReset(r->h);
    for (i = 0; i < r->count; ++i) waveInUnprepareHeader(r->h, &r->hdr[i], sizeof r->hdr[i]);
    mr = waveInClose(r->h);
    CloseHandle(r->event);
    HeapFree(GetProcessHeap(), 0, r->data);
    return mr;
}

/* records `ms` milliseconds at 48 kHz mono and returns the tone amplitude of the last quarter, the peak in *peak */
static double measure(DWORD ms, int *peak)
{
    rec_t r;
    double a = 0;
    DWORD i, frames = 48u * ms;
    *peak = -1;
    if (rec_open(&r, 48000, 1, frames, 1)) return -1;
    waveInStart(r.h);
    if (rec_wait(&r, ms + 4000)) {
        *peak = 0;
        for (i = 0; i < frames; ++i) {
            const int v = r.data[i] < 0 ? -r.data[i] : r.data[i];
            if (v > *peak) *peak = v;
        }
        a = tone(r.data + frames * 3 / 4, 1, frames / 4, COEFF48);
    }
    rec_close(&r);
    return a;
}

typedef BOOL (WINAPI *get_mic_t)(unsigned *, BOOL *, BOOL *);
typedef BOOL (WINAPI *set_mic_t)(unsigned, BOOL);

/* The same microphone through WASAPI: event driven, 16 bit 48 kHz mono, one second. */
static void wasapi_capture(int hearing)
{
    IMMDeviceEnumerator *en = 0;
    IMMDevice *dev = 0;
    IAudioClient *client = 0;
    IAudioCaptureClient *cap = 0;
    WAVEFORMATEX f;
    HANDLE event = CreateEventA(0, FALSE, FALSE, 0);
    short *keep = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 2 * 48000 * sizeof *keep);
    UINT32 got = 0, next = 0, size = 0, packets = 0;
    DWORD start, took;
    HRESULT hr;
    CoInitializeEx(0, COINIT_MULTITHREADED);
    CoCreateInstance(&CLSID_MMDeviceEnumerator, 0, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    U_CHECK("WASAPI: the enumerator", en != 0);
    if (!en) return;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eCapture, eConsole, &dev);
    U_CHECK("WASAPI: a default capture endpoint", hr == S_OK && dev);
    if (hr == S_OK) hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, 0, (void **)&client);
    memset(&f, 0, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = 1; f.nSamplesPerSec = 48000; f.wBitsPerSample = 16;
    f.nBlockAlign = 2; f.nAvgBytesPerSec = 96000;
    if (client) hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 2000000, 0, &f, 0);
    U_CHECK("WASAPI: an event driven capture stream", client && hr == S_OK);
    if (client && hr == S_OK) {
        IAudioClient_GetBufferSize(client, &size);
        IAudioClient_SetEventHandle(client, event);
        IAudioClient_GetService(client, &IID_IAudioCaptureClient, (void **)&cap);
    }
    U_CHECK("WASAPI: the capture service and a buffer of at least 200 ms", cap && size >= 9600);
    if (cap) {
        start = GetTickCount();
        hr = IAudioClient_Start(client);
        U_CHECK("WASAPI: capture starts", hr == S_OK);
        while (got < 48000 && GetTickCount() - start < 6000) {
            WaitForSingleObject(event, 100);
            while (IAudioCaptureClient_GetNextPacketSize(cap, &next) == S_OK && next && got < 48000) {
                BYTE *data;
                UINT32 n;
                DWORD flags;
                if (IAudioCaptureClient_GetBuffer(cap, &data, &n, &flags, 0, 0) != S_OK) break;
                memcpy(keep + got, data, (size_t)n * sizeof *keep);
                got += n;
                ++packets;
                IAudioCaptureClient_ReleaseBuffer(cap, n);
            }
        }
        took = GetTickCount() - start;
        IAudioClient_Stop(client);
        U_CHECK("WASAPI: one second of audio in 10 ms packets", got >= 48000 && packets >= 100);
        U_CHECK("WASAPI: it arrives in real time", took >= 900 && took < 4000);
        if (hearing) {
            const double a = tone(keep + 24000, 1, 24000, COEFF48);
            U_CHECK("WASAPI: the tone at its level", a > HALF_SCALE * 0.9 && a < HALF_SCALE * 1.1);
        }
        IAudioCaptureClient_Release(cap);
    }
    if (client) IAudioClient_Release(client);
    if (dev) IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CloseHandle(event);
    HeapFree(GetProcessHeap(), 0, keep);
}

/* "usb" (run_k64_usb_mic.py): the microphone is a USB device, there once input and with it USB has started. */
int main(int argc, char **argv)
{
    WAVEINCAPSA caps;
    rec_t a, b;
    MMTIME t;
    DWORD start, took, n, i;
    double amp;
    int peak, signal;
    HMODULE snd = LoadLibraryA("shzsound.dll");
    get_mic_t get_mic = snd ? (get_mic_t)(void *)GetProcAddress(snd, "ShzSoundGetMic") : 0;
    set_mic_t set_mic = snd ? (set_mic_t)(void *)GetProcAddress(snd, "ShzSoundSetMic") : 0;
    unsigned level = 0;
    BOOL muted = 1, busy = 1;

    if (argc > 1 && !strcmp(argv[1], "usb")) {
        (void)GetAsyncKeyState(VK_SHIFT);
        Sleep(3000);
    }
    if (!waveInGetNumDevs()) {
        U_CHECK("without a microphone, opening fails", rec_open(&a, 48000, 1, 480, 1) == MMSYSERR_BADDEVICEID);
        printf("t_u_wavein: %d checks, %d failed (no recording device)\n", u_checks, u_failures);
        return u_failures;
    }
    U_CHECKF("one recording device", waveInGetNumDevs() == 1, "%u", waveInGetNumDevs());
    memset(&caps, 0, sizeof caps);
    U_CHECK("its capabilities", waveInGetDevCapsA(0, &caps, sizeof caps) == 0 && caps.wChannels == 2 && strstr(caps.szPname, "Microphone"));
    U_CHECK("the microphone is idle", get_mic && get_mic(&level, &muted, &busy) && level == 100 && !muted && !busy);

    measure(200, &peak);
    signal = peak > 0;
    if (!signal) printf("t_u_wavein: the microphone hears silence, levels are not checked\n");

    /* one second in five buffers */
    U_CHECK("open 48 kHz mono", rec_open(&a, 48000, 1, 9600, 5) == 0);
    start = GetTickCount();
    U_CHECK("start", waveInStart(a.h) == 0);
    Sleep(200);
    U_CHECK("in use while recording", get_mic && get_mic(0, 0, &busy) && busy);
    U_CHECK("all buffers come back", rec_wait(&a, 5000));
    took = GetTickCount() - start;
    U_CHECKF("at about real time", took >= 800 && took < 2500, "%lu ms for 1 s", took);
    U_CHECKF("every buffer full", rec_bytes(&a) == 5 * a.each, "%lu", rec_bytes(&a));
    amp = tone(a.data + 24000, 1, 24000, COEFF48);
    if (signal) U_CHECKF("the tone at its level", amp > HALF_SCALE * 0.7 && amp < HALF_SCALE * 1.15, "%d", (int)amp);
    t.wType = TIME_SAMPLES;
    U_CHECKF("position", waveInGetPosition(a.h, &t, sizeof t) == 0 && t.wType == TIME_SAMPLES && t.u.sample == 48000, "%lu", t.u.sample);
    U_CHECK("close", rec_close(&a) == 0);

    /* two recorders at once, in different formats */
    i = rec_open(&a, 48000, 1, 4800, 5) == 0 && rec_open(&b, 16000, 2, 1600, 5) == 0;
    U_CHECK("open two", i);
    if (!i) return u_failures;                      /* nothing below works without them (USB: unplugged) */
    waveInStart(a.h);
    waveInStart(b.h);
    U_CHECK("both fill", rec_wait(&a, 5000) && rec_wait(&b, 5000));
    if (signal) {
        amp = tone(b.data + 2 * 4000, 2, 4000, COEFF16);
        U_CHECKF("16 kHz stereo keeps the tone", amp > HALF_SCALE * 0.65 && amp < HALF_SCALE * 1.15, "%d", (int)amp);
        amp = tone(b.data + 2 * 4000 + 1, 2, 4000, COEFF16);
        U_CHECKF("on both channels", amp > HALF_SCALE * 0.65 && amp < HALF_SCALE * 1.15, "%d", (int)amp);
    }
    rec_close(&b);
    rec_close(&a);

    /* stop returns the buffer being filled; reset returns everything */
    U_CHECK("open", rec_open(&a, 48000, 1, 48000, 3) == 0);
    waveInStart(a.h);
    Sleep(500);
    U_CHECK("stop", waveInStop(a.h) == 0);
    n = a.hdr[0].dwBytesRecorded;
    U_CHECKF("stop returns the partial buffer", (a.hdr[0].dwFlags & WHDR_DONE) && n > 9600 && n < 96000 &&
             !(a.hdr[1].dwFlags & WHDR_DONE), "%lu", n);
    U_CHECK("close refuses while buffers are queued", waveInClose(a.h) == WAVERR_STILLPLAYING);
    U_CHECK("reset", waveInReset(a.h) == 0);
    for (i = 0, n = 0; i < 3; ++i) n += (a.hdr[i].dwFlags & WHDR_DONE) != 0;
    U_CHECK("reset returns every buffer", n == 3);
    U_CHECK("close after reset", rec_close(&a) == 0);
    Sleep(100);
    U_CHECK("idle again", get_mic && get_mic(0, 0, &busy) && !busy);

    wasapi_capture(signal);

    /* the privacy mute and the level */
    U_CHECK("mute", set_mic && set_mic(100, TRUE));
    amp = measure(400, &peak);
    U_CHECKF("muted: silence", peak == 0, "peak %d", peak);
    U_CHECK("half level", set_mic && set_mic(50, FALSE));
    amp = measure(400, &peak);
    if (signal) U_CHECKF("half level halves the tone", amp > HALF_SCALE * 0.35 && amp < HALF_SCALE * 0.58, "%d", (int)amp);
    U_CHECK("level back", set_mic && set_mic(100, FALSE));

    U_CHECK("a format it cannot record", rec_open(&a, 48000, 6, 100, 1) == WAVERR_BADFORMAT);
    printf("t_u_wavein: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}
