/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of DirectSound (dsound.dll) the way games use it. The sound is measured on the host (run_k64_audio.py):
 *   A  880 Hz, 16 bit 48 kHz stereo, a looping static buffer, amplitude 0.3                              1.5 s
 *   B  660 Hz, 16 bit 44.1 kHz mono, played once, volume -6.02 dB (half)                                 1.0 s
 *   C  330 Hz data played at twice the frequency (660 Hz), panned hard left                              0.5 s
 *   D  770 Hz streamed through a 200 ms ring, refilled on position notifications                         1.0 s
 *   E  550 Hz, a 3D buffer two metres to the right: quieter, and mostly on the right                     0.5 s
 * with 0.6 s of silence between them. Without a sound device it only checks that creation fails. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <initguid.h>
#include <dsound.h>
#include "u_check.h"

#define PI 3.14159265358979323846

static double mysin(double x)
{
    double y, y2;
    long long n = (long long)(x / (2 * PI));
    y = x - (double)n * 2 * PI;
    if (y > PI) y -= 2 * PI;
    if (y > PI / 2) y = PI - y; else if (y < -PI / 2) y = -PI - y;
    y2 = y * y;
    return y * (1 - y2 / 6 * (1 - y2 / 20 * (1 - y2 / 42 * (1 - y2 / 72 * (1 - y2 / 110)))));
}

static int done_checks(void)
{
    printf("t_u_dsound: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}

static WAVEFORMATEX format(DWORD rate, WORD channels)
{
    WAVEFORMATEX f = { WAVE_FORMAT_PCM, channels, rate, rate * channels * 2u, (WORD)(channels * 2), 16, 0 };
    return f;
}

static void tone(short *out, DWORD frames, DWORD channels, DWORD rate, double hz, double *phase)
{
    DWORD i, c;
    for (i = 0; i < frames; ++i) {
        const short v = (short)(0.3 * 32767.0 * mysin(*phase));
        for (c = 0; c < channels; ++c) out[i * channels + c] = v;
        *phase += 2 * PI * hz / rate;
    }
}

static IDirectSoundBuffer *make(IDirectSound8 *ds, DWORD flags, DWORD rate, WORD channels, DWORD bytes)
{
    DSBUFFERDESC d = { sizeof d, flags, bytes, 0, 0, { 0 } };
    WAVEFORMATEX f = format(rate, channels);
    IDirectSoundBuffer *b = 0;
    d.lpwfxFormat = &f;
    if (IDirectSound8_CreateSoundBuffer(ds, &d, &b, 0) != DS_OK) return 0;
    return b;
}

static int fill(IDirectSoundBuffer *b, DWORD rate, WORD channels, double hz)
{
    void *p;
    DWORD n;
    double phase = 0;
    if (IDirectSoundBuffer_Lock(b, 0, 0, &p, &n, 0, 0, DSBLOCK_ENTIREBUFFER) != DS_OK) return 0;
    tone(p, n / (channels * 2), channels, rate, hz, &phase);
    return IDirectSoundBuffer_Unlock(b, p, n, 0, 0) == DS_OK;
}

static BOOL CALLBACK count_devices(LPGUID guid, LPCWSTR desc, LPCWSTR module, LPVOID context)
{
    (void)guid; (void)desc; (void)module;
    ++*(int *)context;
    return TRUE;
}

/* polls until the buffer stops; returns how long that took in ms */
static DWORD wait_stop(IDirectSoundBuffer *b, DWORD limit)
{
    const DWORD t0 = GetTickCount();
    DWORD status = DSBSTATUS_PLAYING;
    while ((status & DSBSTATUS_PLAYING) && GetTickCount() - t0 < limit) {
        Sleep(10);
        IDirectSoundBuffer_GetStatus(b, &status);
    }
    return GetTickCount() - t0;
}

int main(void)
{
    IDirectSound8 *ds = 0, *com = 0;
    IDirectSoundBuffer *a, *b, *c, *d, *e, *primary = 0, *dup = 0;
    HRESULT hr;
    DWORD play, write, status, n, took;
    LONG v;
    int devices = 0;

    U_CHECK("CoInitializeEx", SUCCEEDED(CoInitializeEx(0, COINIT_MULTITHREADED)));
    hr = DirectSoundCreate8(0, &ds, 0);
    if (hr == DSERR_NODRIVER) {
        printf("t_u_dsound: no sound device\n");
        U_CHECK("without a sound device nothing is created", !ds);
        return done_checks();
    }
    U_CHECKF("DirectSoundCreate8", hr == DS_OK && ds, "hr=%08x", (unsigned)hr);
    if (!ds) return done_checks();
    U_CHECK("enumerate: primary driver and the speakers", DirectSoundEnumerateW(count_devices, &devices) == DS_OK && devices == 2);
    hr = CoCreateInstance(&CLSID_DirectSound8, 0, CLSCTX_INPROC_SERVER, &IID_IDirectSound8, (void **)&com);
    U_CHECKF("CoCreateInstance(DirectSound8)", hr == S_OK && com, "hr=%08x", (unsigned)hr);
    if (com) {
        U_CHECK("it must be initialised first", IDirectSound8_Compact(com) == DSERR_UNINITIALIZED);
        U_CHECK("Initialize", IDirectSound8_Initialize(com, 0) == DS_OK);
        IDirectSound8_Release(com);
    }
    U_CHECK("SetCooperativeLevel", IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK);
    {
        DSBUFFERDESC pd = { sizeof pd, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D, 0, 0, 0, { 0 } };
        WAVEFORMATEX f = format(48000, 2);
        U_CHECK("primary buffer", IDirectSound8_CreateSoundBuffer(ds, &pd, &primary, 0) == DS_OK && primary);
        U_CHECK("set the primary format", primary && IDirectSoundBuffer_SetFormat(primary, &f) == DS_OK);
    }

    /* A: looping */
    a = make(ds, DSBCAPS_CTRLVOLUME | DSBCAPS_GETCURRENTPOSITION2, 48000, 2, 48000 * 4 / 2);
    U_CHECK("static buffer", a && fill(a, 48000, 2, 880));
    if (!a) return done_checks();
    U_CHECK("control it was not created with", IDirectSoundBuffer_SetPan(a, 0) == DSERR_CONTROLUNAVAIL);
    U_CHECK("play looping", IDirectSoundBuffer_Play(a, 0, 0, DSBPLAY_LOOPING) == DS_OK);
    Sleep(700);
    U_CHECK("status: playing and looping", IDirectSoundBuffer_GetStatus(a, &status) == DS_OK &&
            status == (DSBSTATUS_PLAYING | DSBSTATUS_LOOPING));
    U_CHECK("the cursors are inside the ring", IDirectSoundBuffer_GetCurrentPosition(a, &play, &write) == DS_OK &&
            play < 96000 && write < 96000);
    Sleep(800);
    U_CHECK("stop", IDirectSoundBuffer_Stop(a) == DS_OK && IDirectSoundBuffer_GetStatus(a, &status) == DS_OK && !status);
    U_CHECK("stop keeps the position", IDirectSoundBuffer_GetCurrentPosition(a, &play, 0) == DS_OK && play != 0 && play < 96000);
    Sleep(600);

    /* B: once, half volume */
    b = make(ds, DSBCAPS_CTRLVOLUME | DSBCAPS_CTRLPOSITIONNOTIFY, 44100, 1, 44100 * 2);
    U_CHECK("one second mono buffer", b && fill(b, 44100, 1, 660));
    if (b) {
        IDirectSoundNotify *nt = 0;
        DSBPOSITIONNOTIFY mark = { (DWORD)DSBPN_OFFSETSTOP, CreateEventW(0, FALSE, FALSE, 0) };
        U_CHECK("volume is kept", IDirectSoundBuffer_SetVolume(b, -602) == DS_OK &&
                IDirectSoundBuffer_GetVolume(b, &v) == DS_OK && v == -602);
        U_CHECK("notify interface", IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&nt) == S_OK &&
                IDirectSoundNotify_SetNotificationPositions(nt, 1, &mark) == DS_OK);
        U_CHECK("play once", IDirectSoundBuffer_Play(b, 0, 0, 0) == DS_OK);
        took = wait_stop(b, 3000);
        U_CHECKF("it ends by itself after about a second", took > 800 && took < 1700, "%u ms", (unsigned)took);
        U_CHECK("the stop notification fired", WaitForSingleObject(mark.hEventNotify, 100) == WAIT_OBJECT_0);
        U_CHECK("position back at the start", IDirectSoundBuffer_GetCurrentPosition(b, &play, 0) == DS_OK && play == 0);
        U_CHECK("duplicate shares the data", IDirectSound8_DuplicateSoundBuffer(ds, b, &dup) == DS_OK && dup);
        if (dup) IDirectSoundBuffer_Release(dup);
        if (nt) IDirectSoundNotify_Release(nt);
        CloseHandle(mark.hEventNotify);
        IDirectSoundBuffer_Release(b);
    }
    Sleep(600);

    /* C: frequency and pan */
    c = make(ds, DSBCAPS_CTRLFREQUENCY | DSBCAPS_CTRLPAN, 22050, 1, 22050 * 2);
    U_CHECK("buffer for frequency and pan", c && fill(c, 22050, 1, 330));
    if (c) {
        U_CHECK("twice the frequency", IDirectSoundBuffer_SetFrequency(c, 44100) == DS_OK &&
                IDirectSoundBuffer_GetFrequency(c, &n) == DS_OK && n == 44100);
        U_CHECK("pan hard left", IDirectSoundBuffer_SetPan(c, DSBPAN_LEFT) == DS_OK);
        U_CHECK("play", IDirectSoundBuffer_Play(c, 0, 0, 0) == DS_OK);
        took = wait_stop(c, 3000);
        U_CHECKF("one second of data lasts half a second", took > 350 && took < 1100, "%u ms", (unsigned)took);
        IDirectSoundBuffer_Release(c);
    }
    Sleep(600);

    /* D: streaming */
    d = make(ds, DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_GLOBALFOCUS, 48000, 2, 38400);
    U_CHECK("streaming buffer of 200 ms", d != 0);
    if (d) {
        IDirectSoundNotify *nt = 0;
        HANDLE ev[2] = { CreateEventW(0, FALSE, FALSE, 0), CreateEventW(0, FALSE, FALSE, 0) };
        DSBPOSITIONNOTIFY marks[2] = { { 19200 - 4, ev[0] }, { 38400 - 4, ev[1] } };
        double phase = 0;
        DWORD halves = 0, total = 10, late = 0;               /* ten halves of 100 ms */
        void *p;
        IDirectSoundBuffer_QueryInterface(d, &IID_IDirectSoundNotify, (void **)&nt);
        U_CHECK("two notification positions", nt && IDirectSoundNotify_SetNotificationPositions(nt, 2, marks) == DS_OK);
        if (IDirectSoundBuffer_Lock(d, 0, 38400, &p, &n, 0, 0, 0) == DS_OK) {
            tone(p, n / 4, 2, 48000, 770, &phase);
            IDirectSoundBuffer_Unlock(d, p, n, 0, 0);
        }
        U_CHECK("play the ring", IDirectSoundBuffer_Play(d, 0, 0, DSBPLAY_LOOPING) == DS_OK);
        while (halves < total - 1) {
            const DWORD w = WaitForMultipleObjects(2, ev, FALSE, 1000);
            if (w != WAIT_OBJECT_0 && w != WAIT_OBJECT_0 + 1) { ++late; break; }
            ++halves;
            if (halves >= total - 1) break;                  /* the second-last half just ended */
            if (IDirectSoundBuffer_Lock(d, (w - WAIT_OBJECT_0) * 19200, 19200, &p, &n, 0, 0, 0) == DS_OK) {
                if (halves < total - 1) tone(p, n / 4, 2, 48000, 770, &phase);
                IDirectSoundBuffer_Unlock(d, p, n, 0, 0);
            }
        }
        Sleep(95);
        IDirectSoundBuffer_Stop(d);
        U_CHECKF("the notifications kept the stream going", !late && halves == total - 1, "%u halves", (unsigned)halves);
        if (nt) IDirectSoundNotify_Release(nt);
        CloseHandle(ev[0]);
        CloseHandle(ev[1]);
        IDirectSoundBuffer_Release(d);
    }
    Sleep(600);

    /* E: 3D */
    e = make(ds, DSBCAPS_CTRL3D, 48000, 1, 48000);
    U_CHECK("3D buffer", e && fill(e, 48000, 1, 550));
    if (e) {
        IDirectSound3DBuffer *b3 = 0;
        IDirectSound3DListener *listener = 0;
        D3DVECTOR at;
        U_CHECK("3D interface", IDirectSoundBuffer_QueryInterface(e, &IID_IDirectSound3DBuffer, (void **)&b3) == S_OK);
        U_CHECK("listener from the primary buffer", primary &&
                IDirectSoundBuffer_QueryInterface(primary, &IID_IDirectSound3DListener, (void **)&listener) == S_OK);
        if (b3) {
            U_CHECK("two metres to the right", IDirectSound3DBuffer_SetPosition(b3, 2.0f, 0.0f, 0.0f, DS3D_IMMEDIATE) == DS_OK &&
                    IDirectSound3DBuffer_GetPosition(b3, &at) == DS_OK && at.x == 2.0f);
            U_CHECK("play", IDirectSoundBuffer_Play(e, 0, 0, 0) == DS_OK);
            wait_stop(e, 3000);
            IDirectSound3DBuffer_Release(b3);
        }
        if (listener) IDirectSound3DListener_Release(listener);
        IDirectSoundBuffer_Release(e);
    }

    IDirectSoundBuffer_Release(a);
    if (primary) IDirectSoundBuffer_Release(primary);
    U_CHECK("the device goes away", IDirectSound8_Release(ds) == 0);
    CoUninitialize();
    return done_checks();
}
