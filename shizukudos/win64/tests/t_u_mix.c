/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of the audio service: several programs at once, format conversion, volume, position and external outputs.
 * The sound it plays is measured on the host (tests/run_k64_audio.py captures the device output):
 *   A  two processes together: 440 Hz left only (44.1 kHz s16) + 1000 Hz both (child, 22.05 kHz mono)     2.0 s
 *   B  3000 Hz, 96 kHz float, stream volume one half                                                     1.0 s
 *   C  600 Hz on the centre channel only of a 5.1 stream                                                  1.0 s
 *   D  700 Hz while the mixer is killed: shzlaunchd starts a new one and the stream carries on            2.0 s
 *   E  800 Hz on both channels with the balance setting hard right                                        1.0 s
 *   F  900 Hz with this program's volume in the mixer at one half                                         1.0 s
 * each part followed by 0.5 s of silence. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include "u_check.h"
#include "../audio/shza_client.c"          /* the mixer's own API: settings and per-program volume */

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

static int set_fmt(WAVEFORMATEX *f, WORD tag, WORD ch, DWORD rate, WORD bits)
{
    memset(f, 0, sizeof *f);
    f->wFormatTag = tag; f->nChannels = ch; f->nSamplesPerSec = rate; f->wBitsPerSample = bits;
    f->nBlockAlign = (WORD)(ch * bits / 8); f->nAvgBytesPerSec = rate * f->nBlockAlign;
    return 1;
}

/* one tone on the channels in `mask` */
static void *tone(const WAVEFORMATEX *f, double hz, double amp, unsigned mask, DWORD frames)
{
    BYTE *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)frames * f->nBlockAlign);
    DWORD i;
    unsigned c;
    if (!p) return 0;
    for (i = 0; i < frames; ++i) {
        const double v = amp * mysin(2 * PI * hz * (double)(i % f->nSamplesPerSec) / f->nSamplesPerSec);
        for (c = 0; c < f->nChannels; ++c) {
            const double s = (mask >> c) & 1u ? v : 0.0;
            if (f->wFormatTag == 3) ((float *)p)[i * f->nChannels + c] = (float)s;
            else ((short *)p)[i * f->nChannels + c] = (short)(s * 32767.0);
        }
    }
    return p;
}

static int wait_done(volatile DWORD *flags, DWORD limit)
{
    const DWORD t0 = GetTickCount();
    while (!(*flags & WHDR_DONE)) {
        if (GetTickCount() - t0 > limit) return 0;
        Sleep(5);
    }
    return 1;
}

static DWORD played(HWAVEOUT wo)
{
    MMTIME t;
    t.wType = TIME_SAMPLES;
    return waveOutGetPosition(wo, &t, sizeof t) == MMSYSERR_NOERROR && t.wType == TIME_SAMPLES ? t.u.sample : 0;
}

/* what shzlaunchd knows about the mixer */
static shz_service_status mixer_status(void)
{
    shz_service_status st;
    HANDLE launchd = 0;
    uint32_t got = 0;
    memset(&st, 0, sizeof st);
    if (NtShzPortOpen(&launchd, SHZ_LAUNCHD_PORT, 0) < 0) return st;
    if (shz_port_request(launchd, SHZ_LAUNCHD_STATUS, "shz.audio", 10, &st, sizeof st, &got, 5000) < 0 || got != sizeof st)
        memset(&st, 0, sizeof st);
    CloseHandle(launchd);
    return st;
}

static int child(void)
{
    WAVEFORMATEX f;
    HWAVEOUT wo = 0;
    WAVEHDR h;
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"TMix.Ready"), go = OpenEventW(SYNCHRONIZE, FALSE, L"TMix.Go");
    const DWORD frames = 22050 * 2;
    set_fmt(&f, WAVE_FORMAT_PCM, 1, 22050, 16);
    if (!ready || !go || waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL)) return 11;
    memset(&h, 0, sizeof h);
    h.lpData = tone(&f, 1000, 0.2, 1, frames);
    h.dwBufferLength = frames * f.nBlockAlign;
    if (!h.lpData || waveOutPrepareHeader(wo, &h, sizeof h)) return 12;
    SetEvent(ready);
    WaitForSingleObject(go, 10000);
    if (waveOutWrite(wo, &h, sizeof h) || !wait_done(&h.dwFlags, 15000) || played(wo) != frames) return 13;
    waveOutUnprepareHeader(wo, &h, sizeof h);
    return waveOutClose(wo) ? 14 : 0;
}

/* Plays a buffer and returns the milliseconds until it was reported done. */
static DWORD play(HWAVEOUT wo, void *data, DWORD bytes, int *ok)
{
    WAVEHDR h;
    DWORD t0;
    memset(&h, 0, sizeof h);
    h.lpData = data;
    h.dwBufferLength = bytes;
    *ok = !waveOutPrepareHeader(wo, &h, sizeof h);
    t0 = GetTickCount();
    *ok = *ok && !waveOutWrite(wo, &h, sizeof h) && wait_done(&h.dwFlags, 15000);
    t0 = GetTickCount() - t0;
    waveOutUnprepareHeader(wo, &h, sizeof h);
    return t0;
}

int main(int argc, char **argv)
{
    WAVEFORMATEX f, f2;
    HWAVEOUT wo = 0, wo2 = 0;
    PROCESS_INFORMATION pi;
    STARTUPINFOW si;
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 16];
    HANDLE ready, go;
    DWORD frames, ms, code = 99, vol = 0;
    void *p;
    int ok = 0;
    unsigned n;

    if (argc > 1 && !strcmp(argv[1], "child")) return child();

    U_CHECK("audio device present", waveOutGetNumDevs() == 1);
    if (waveOutGetNumDevs() != 1) return u_finish("t_u_mix");

    ready = CreateEventW(0, FALSE, FALSE, L"TMix.Ready");
    go = CreateEventW(0, TRUE, FALSE, L"TMix.Go");
    GetModuleFileNameW(0, self, MAX_PATH);
    lstrcpyW(cmd, L"\"");
    lstrcatW(cmd, self);
    lstrcatW(cmd, L"\" child");
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    ok = CreateProcessW(self, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi);
    U_CHECKF("second process started", ok, "error %lu", (unsigned long)GetLastError());

    set_fmt(&f, WAVE_FORMAT_PCM, 2, 44100, 16);
    n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    U_CHECKF("A: open 44.1 kHz stereo", n == 0, "mmr %u", n);
    set_fmt(&f2, WAVE_FORMAT_PCM, 1, 8000, 8);
    n = waveOutOpen(&wo2, 0, &f2, 0, 0, CALLBACK_NULL);
    U_CHECKF("a second stream opens beside it (no exclusive device)", n == 0, "mmr %u", n);
    if (wo2) waveOutClose(wo2);
    U_CHECK("child is ready", WaitForSingleObject(ready, 15000) == WAIT_OBJECT_0);
    frames = 44100 * 2;
    p = tone(&f, 440, 0.3, 1u, frames);
    SetEvent(go);
    ms = play(wo, p, frames * f.nBlockAlign, &ok);
    U_CHECKF("A: played beside the other process", ok, "%lu ms", (unsigned long)ms);
    U_CHECKF("A: took the time of 2 s of audio", ms >= 1900 && ms < 4000, "%lu ms", (unsigned long)ms);
    U_CHECKF("A: position counts every source frame", played(wo) == frames, "%lu of %lu", (unsigned long)played(wo), (unsigned long)frames);
    if (WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    U_CHECKF("child played its tone to the end", code == 0, "exit %lu", (unsigned long)code);
    U_CHECK("close A", waveOutClose(wo) == 0);
    Sleep(500);

    set_fmt(&f, 3 /* IEEE float */, 2, 96000, 32);
    n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    U_CHECKF("B: open 96 kHz float", n == 0, "mmr %u", n);
    U_CHECK("B: waveOutSetVolume(half)", waveOutSetVolume(wo, 0x80008000u) == 0 && waveOutGetVolume(wo, &vol) == 0 && vol == 0x80008000u);
    frames = 96000;
    p = tone(&f, 3000, 0.4, 3u, frames);
    ms = play(wo, p, frames * f.nBlockAlign, &ok);
    U_CHECKF("B: played", ok && ms >= 900 && ms < 3000 && played(wo) == frames, "%lu ms, position %lu", (unsigned long)ms, (unsigned long)played(wo));
    waveOutClose(wo);
    Sleep(500);

    set_fmt(&f, WAVE_FORMAT_PCM, 6, 48000, 16);
    n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    U_CHECKF("C: open 5.1", n == 0, "mmr %u", n);
    frames = 48000;
    p = tone(&f, 600, 0.3, 4u /* front centre */, frames);
    ms = play(wo, p, frames * f.nBlockAlign, &ok);
    U_CHECKF("C: played", ok && ms >= 900 && ms < 3000, "%lu ms", (unsigned long)ms);

    /* pause holds the position; reset returns it to zero */
    {
        WAVEHDR h;
        DWORD a, b;
        memset(&h, 0, sizeof h);
        p = tone(&f, 600, 0.0, 0u, frames);             /* silence: not part of the measured sound */
        h.lpData = p; h.dwBufferLength = frames * f.nBlockAlign;
        waveOutPrepareHeader(wo, &h, sizeof h);
        waveOutReset(wo);
        waveOutWrite(wo, &h, sizeof h);
        Sleep(200);
        waveOutPause(wo);
        Sleep(200);
        a = played(wo);
        Sleep(300);
        b = played(wo);
        U_CHECKF("pause stops the position", a == b && a > 0 && a < frames, "%lu then %lu", (unsigned long)a, (unsigned long)b);
        U_CHECK("reset completes the header and rewinds", waveOutReset(wo) == 0 && (h.dwFlags & WHDR_DONE) && played(wo) == 0);
        waveOutUnprepareHeader(wo, &h, sizeof h);
    }
    U_CHECK("close", waveOutClose(wo) == 0);
    Sleep(500);

    set_fmt(&f, WAVE_FORMAT_PCM, 2, 48000, 16);
    n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    U_CHECKF("D: open", n == 0, "mmr %u", n);
    frames = 96000;
    p = tone(&f, 700, 0.3, 3u, frames);
    {
        const shz_service_status before = mixer_status();
        shz_service_status after;
        WAVEHDR h;
        HANDLE mixer;
        DWORD t0;
        U_CHECKF("D: the mixer runs as a shzlaunchd service", before.running && before.pid, "running %u, pid %u",
                 (unsigned)before.running, (unsigned)before.pid);
        memset(&h, 0, sizeof h);
        h.lpData = p;
        h.dwBufferLength = frames * f.nBlockAlign;
        t0 = GetTickCount();
        U_CHECK("D: queued", !waveOutPrepareHeader(wo, &h, sizeof h) && !waveOutWrite(wo, &h, sizeof h));
        Sleep(700);
        mixer = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, before.pid);
        U_CHECKF("D: kill the mixer in mid playback", mixer && TerminateProcess(mixer, 9) &&
                 WaitForSingleObject(mixer, 5000) == WAIT_OBJECT_0, "error %lu", (unsigned long)GetLastError());
        if (mixer) CloseHandle(mixer);
        U_CHECK("D: playback still completes", wait_done(&h.dwFlags, 15000));
        ms = GetTickCount() - t0;
        after = mixer_status();
        U_CHECKF("D: a new mixer was started", after.running && after.pid != before.pid && after.starts == before.starts + 1,
                 "pid %u, start %u", (unsigned)after.pid, (unsigned)after.starts);
        U_CHECKF("D: took about 2 s plus the restart", ms >= 1700 && ms < 6000, "%lu ms", (unsigned long)ms);
        U_CHECKF("D: position counts every source frame", played(wo) == frames, "%lu of %lu", (unsigned long)played(wo),
                 (unsigned long)frames);
        waveOutUnprepareHeader(wo, &h, sizeof h);
    }
    U_CHECK("D: close", waveOutClose(wo) == 0);
    Sleep(500);
    set_fmt(&f, WAVE_FORMAT_PCM, 2, 48000, 16);
    frames = 48000;
    {
        shza_fx_params fxp;
        shza_session ses[8];
        uint32_t i, count, mine = 0, ml = 0, mr = 0, vol2 = 0;
        WAVEHDR h;
        U_CHECK("E: read the sound settings", shza_fx_get(&fxp) && fxp.size == sizeof fxp);
        fxp.balance = 1.0f;
        U_CHECKF("E: change them (and save them for this user)", shza_fx_set_params(&fxp), "error %lu", (unsigned long)GetLastError());
        n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
        p = tone(&f, 800, 0.3, 3u, frames);
        memset(&h, 0, sizeof h);
        h.lpData = p;
        h.dwBufferLength = frames * f.nBlockAlign;
        U_CHECK("E: playing", !n && !waveOutPrepareHeader(wo, &h, sizeof h) && !waveOutWrite(wo, &h, sizeof h));
        Sleep(400);
        shza_meter(&ml, &mr);
        U_CHECKF("E: the meters follow the settings", mr > SHZA_UNITY / 5 && ml < SHZA_UNITY / 100, "left %u, right %u",
                 (unsigned)ml, (unsigned)mr);
        count = shza_sessions(ses, 8);
        for (i = 0; i < count; ++i) mine |= ses[i].pid == GetCurrentProcessId();
        U_CHECKF("E: this program is listed in the volume mixer", mine, "%u session(s)", (unsigned)count);
        U_CHECK("E: done", wait_done(&h.dwFlags, 15000));
        waveOutUnprepareHeader(wo, &h, sizeof h);
        waveOutClose(wo);
        fxp.balance = 0.0f;
        U_CHECK("E: settings restored", shza_fx_set_params(&fxp));
        Sleep(500);
        U_CHECK("F: half volume for this program", shza_session_set(0, SHZA_UNITY / 2, 0) && shza_session_get(0, &vol2, 0, 0) &&
                vol2 == SHZA_UNITY / 2);
        n = waveOutOpen(&wo, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
        p = tone(&f, 900, 0.4, 3u, frames);
        ms = play(wo, p, frames * f.nBlockAlign, &ok);
        U_CHECKF("F: played", !n && ok, "%lu ms", (unsigned long)ms);
        waveOutClose(wo);
        U_CHECK("F: volume restored", shza_session_set(0, SHZA_UNITY, 0));
    }
    return u_finish("t_u_mix");
}
