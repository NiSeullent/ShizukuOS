/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of WASAPI (mmdevapi.dll) the way a program uses it: CoCreateInstance, the default endpoint, an event driven
 * shared stream, the clock, volumes and the session list. The sound is measured on the host (run_k64_audio.py):
 *   A  880 Hz, float 48 kHz stereo, event driven, amplitude 0.3                                          1.5 s
 *   B  660 Hz, 16 bit 44.1 kHz mono, polled, with the program's volume at one half                       1.0 s
 * with 0.6 s of silence between them. Without a sound device it only checks that there is no endpoint. */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <propidl.h>
#include <propsys.h>
#include <functiondiscoverykeys_devpkey.h>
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
    printf("t_u_wasapi: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}

int main(void)
{
    IMMDeviceEnumerator *en = 0;
    IMMDeviceCollection *all = 0;
    IMMDevice *dev = 0;
    IAudioClient *ac = 0, *ac2 = 0;
    IAudioRenderClient *rc = 0, *rc2 = 0;
    IAudioClock *clock = 0;
    ISimpleAudioVolume *sv = 0;
    IAudioEndpointVolume *ev = 0;
    IAudioSessionManager2 *sm = 0;
    IAudioSessionEnumerator *se = 0;
    IPropertyStore *ps = 0;
    WAVEFORMATEX *mix = 0, f;
    PROPVARIANT pv;
    HANDLE event;
    LPWSTR id = 0;
    UINT count = 0;
    UINT32 size = 0, pad = 0, size2 = 0;
    UINT64 pos = 0, freq = 0;
    HRESULT hr;
    DWORD i;
    long long n, total;
    int events = 0, over = 0, k;
    float v = 0;
    BYTE *p;

    U_CHECK("CoInitializeEx", SUCCEEDED(CoInitializeEx(0, COINIT_MULTITHREADED)));
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, 0, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    U_CHECKF("CoCreateInstance(MMDeviceEnumerator)", hr == S_OK && en, "hr=%08x", (unsigned)hr);
    if (!en) return done_checks();
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (hr != S_OK) {
        U_CHECK("without a sound device there is no endpoint", hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
        return done_checks();
    }
    U_CHECK("one active render endpoint", IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &all) == S_OK &&
            IMMDeviceCollection_GetCount(all, &count) == S_OK && count == 1);
    IMMDeviceCollection_Release(all);
    U_CHECK("the endpoint has an id", IMMDevice_GetId(dev, &id) == S_OK && id && id[0] == '{');
    CoTaskMemFree(id);
    PropVariantInit(&pv);
    U_CHECK("it has a friendly name", IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps) == S_OK &&
            IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal[0]);
    CoTaskMemFree(pv.pwszVal);

    U_CHECK("activate IAudioClient", IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, 0, (void **)&ac) == S_OK && ac);
    if (!ac) return done_checks();
    U_CHECK("the mix format is 48 kHz float stereo", IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix->nSamplesPerSec == 48000 &&
            mix->nChannels == 2 && mix->wBitsPerSample == 32 && mix->wFormatTag == WAVE_FORMAT_EXTENSIBLE);
    U_CHECK("exclusive mode is refused", IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_EXCLUSIVE, 0, 1000000, 0, mix, 0) ==
            AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED);
    U_CHECK("no service before Initialize", IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == AUDCLNT_E_NOT_INITIALIZED);
    U_CHECK("initialize, event driven", IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
            1000000, 0, mix, 0) == S_OK);
    U_CHECK("buffer of about 100 ms", IAudioClient_GetBufferSize(ac, &size) == S_OK && size >= 4800 && size < 9600);
    U_CHECK("Start needs the event handle", IAudioClient_Start(ac) == AUDCLNT_E_EVENTHANDLE_NOT_SET);
    event = CreateEventW(0, FALSE, FALSE, 0);
    U_CHECK("set the event handle", IAudioClient_SetEventHandle(ac, event) == S_OK);
    U_CHECK("render, clock and volume services",
            IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK &&
            IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clock) == S_OK &&
            IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK);
    if (!rc || !clock || !sv) return done_checks();
    U_CHECK("a request larger than the buffer is refused", IAudioRenderClient_GetBuffer(rc, size + 1, &p) == AUDCLNT_E_BUFFER_TOO_LARGE);

    total = 72000;                                              /* 1.5 s */
    n = 0;
    U_CHECK("start", IAudioClient_Start(ac) == S_OK);
    while (n < total) {
        UINT32 room, j;
        float *s;
        if (WaitForSingleObject(event, 2000) != WAIT_OBJECT_0) break;
        ++events;
        if (IAudioClient_GetCurrentPadding(ac, &pad) != S_OK) break;
        if (pad > size) over = 1;
        room = size - pad;
        if ((long long)room > total - n) room = (UINT32)(total - n);
        if (!room) continue;
        if (IAudioRenderClient_GetBuffer(rc, room, &p) != S_OK) break;
        s = (float *)p;
        for (j = 0; j < room; ++j, ++n) s[2 * j] = s[2 * j + 1] = (float)(0.3 * mysin(2 * PI * 880.0 * (double)n / 48000.0));
        if (IAudioRenderClient_ReleaseBuffer(rc, room, 0) != S_OK) break;
    }
    U_CHECKF("all of A was written", n == total, "%d frames, %d events", (int)n, events);
    U_CHECK("the event fired about once a period", events >= 50 && events <= 400);
    U_CHECK("padding stayed inside the buffer", !over);
    for (k = 0; k < 100 && IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && pad; ++k) Sleep(10);
    Sleep(150);
    U_CHECK("the clock counted the frames played", IAudioClock_GetFrequency(clock, &freq) == S_OK && freq == 48000 &&
            IAudioClock_GetPosition(clock, &pos, 0) == S_OK && pos > 70000 && pos <= 72000);
    U_CHECK("stop", IAudioClient_Stop(ac) == S_OK && IAudioClient_Stop(ac) == S_FALSE);
    U_CHECK("reset", IAudioClient_Reset(ac) == S_OK && IAudioClient_GetCurrentPadding(ac, &pad) == S_OK && !pad &&
            IAudioClock_GetPosition(clock, &pos, 0) == S_OK && !pos);

    Sleep(600);
    memset(&f, 0, sizeof f);
    f.wFormatTag = WAVE_FORMAT_PCM; f.nChannels = 1; f.nSamplesPerSec = 44100; f.wBitsPerSample = 16;
    f.nBlockAlign = 2; f.nAvgBytesPerSec = 88200;
    U_CHECK("16 bit 44.1 kHz is accepted", IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, &f, &mix) == S_OK);
    U_CHECK("a second stream", IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, 0, (void **)&ac2) == S_OK &&
            IAudioClient_Initialize(ac2, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, &f, 0) == S_OK &&
            IAudioClient_GetBufferSize(ac2, &size2) == S_OK &&
            IAudioClient_GetService(ac2, &IID_IAudioRenderClient, (void **)&rc2) == S_OK);
    if (!rc2) return done_checks();
    U_CHECK("program volume one half", ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, 0) == S_OK &&
            ISimpleAudioVolume_GetMasterVolume(sv, &v) == S_OK && v > 0.49f && v < 0.51f);
    Sleep(50);
    n = 0;
    total = 44100;
    U_CHECK("start the second stream", IAudioClient_Start(ac2) == S_OK);
    for (k = 0; k < 600 && n < total; ++k) {
        UINT32 room, j;
        short *s;
        IAudioClient_GetCurrentPadding(ac2, &pad);
        room = size2 - pad;
        if ((long long)room > total - n) room = (UINT32)(total - n);
        if (room && IAudioRenderClient_GetBuffer(rc2, room, &p) == S_OK) {
            s = (short *)p;
            for (j = 0; j < room; ++j, ++n) s[j] = (short)(9830.0 * mysin(2 * PI * 660.0 * (double)n / 44100.0));
            IAudioRenderClient_ReleaseBuffer(rc2, room, 0);
        }
        Sleep(10);
    }
    U_CHECK("all of B was written", n == total);
    for (k = 0; k < 100 && IAudioClient_GetCurrentPadding(ac2, &pad) == S_OK && pad; ++k) Sleep(10);
    Sleep(150);

    U_CHECK("session manager", IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, 0, (void **)&sm) == S_OK &&
            IAudioSessionManager2_GetSessionEnumerator(sm, &se) == S_OK);
    if (se) {
        int sessions = 0, mine = 0;
        IAudioSessionEnumerator_GetCount(se, &sessions);
        for (i = 0; (int)i < sessions; ++i) {
            IAudioSessionControl *c = 0;
            IAudioSessionControl2 *c2 = 0;
            DWORD pid = 0;
            if (IAudioSessionEnumerator_GetSession(se, (int)i, &c) != S_OK) continue;
            if (IAudioSessionControl_QueryInterface(c, &IID_IAudioSessionControl2, (void **)&c2) == S_OK) {
                IAudioSessionControl2_GetProcessId(c2, &pid);
                IAudioSessionControl2_Release(c2);
            }
            IAudioSessionControl_Release(c);
            if (pid == GetCurrentProcessId()) mine = 1;
        }
        U_CHECK("this program is in the session list", mine);
        IAudioSessionEnumerator_Release(se);
    }
    ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, 0);

    U_CHECK("endpoint volume", IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, 0, (void **)&ev) == S_OK &&
            IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 0.6f, 0) == S_OK &&
            IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &v) == S_OK && v > 0.59f && v < 0.61f);
    if (ev) {
        U_CHECK("its decibels follow", IAudioEndpointVolume_GetMasterVolumeLevel(ev, &v) == S_OK && v > -4.6f && v < -4.3f);
        U_CHECK("a level above 1 is refused", IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.5f, 0) == E_INVALIDARG);
        IAudioEndpointVolume_SetMasterVolumeLevelScalar(ev, 1.0f, 0);
        IAudioEndpointVolume_Release(ev);
    }
    IAudioRenderClient_Release(rc2);
    IAudioClient_Release(ac2);
    ISimpleAudioVolume_Release(sv);
    IAudioClock_Release(clock);
    IAudioRenderClient_Release(rc);
    U_CHECK("the last release frees the client", IAudioClient_Release(ac) == 0);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    return done_checks();
}
