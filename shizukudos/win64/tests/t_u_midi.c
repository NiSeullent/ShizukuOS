/* SPDX-License-Identifier: GPL-2.0-only
 * The software MIDI synthesizer through winmm: midiOut, midiStream and the MCI sequencer. Four stretches of notes are
 * played with silence between them; tests/run_k64_audio.py --test midi measures their pitches in what the card played:
 * 1) midiOut A4 for 1 s  2) midiStream C5, E5 for 0.5 s each  3) a .mid file: G4 1 s, B4 0.5 s  4) its last 0.5 s.
 * Without a sound device only the "no MIDI output" answers are checked. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <string.h>
#include "u_check.h"

#define FLUTE 73
#define SONG "C:\\SHZ\\t_u_midi.mid"

static const BYTE song[] = {
    'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0x01, 0xe0,                 /* format 0, 480 per quarter */
    'M', 'T', 'r', 'k', 0, 0, 0, 32,
    0x00, 0xff, 0x51, 0x03, 0x07, 0xa1, 0x20,                               /* 500000 us per quarter */
    0x00, 0xc0, FLUTE,
    0x00, 0x90, 67, 100, 0x87, 0x40, 0x80, 67, 0,                           /* G4 for two quarters */
    0x00, 0x90, 71, 100, 0x83, 0x60, 0x80, 71, 0,                           /* B4 for one */
    0x00, 0xff, 0x2f, 0x00,
};

static DWORD status_of(const char *what)
{
    char cmd[64], out[64];
    DWORD v = 0;
    const char *p;
    lstrcpyA(cmd, "status m ");
    lstrcatA(cmd, what);
    if (mciSendStringA(cmd, out, sizeof out, 0)) return 0xffffffffu;
    for (p = out; *p >= '0' && *p <= '9'; ++p) v = v * 10 + (DWORD)(*p - '0');
    return v;
}

static int mode_is(const char *mode)
{
    char out[32];
    return !mciSendStringA("status m mode", out, sizeof out, 0) && !lstrcmpiA(out, mode);
}

static void play_midiout(void)
{
    HMIDIOUT mo = 0;
    MIDIHDR mh;
    static BYTE gm_reset[] = { 0xf0, 0x7e, 0x7f, 0x09, 0x01, 0xf7 };
    DWORD volume = 0;

    U_CHECK("midiOutOpen(MIDI_MAPPER)", midiOutOpen(&mo, MIDI_MAPPER, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && mo != 0);
    if (!mo) return;
    memset(&mh, 0, sizeof mh);
    mh.lpData = (LPSTR)gm_reset;
    mh.dwBufferLength = mh.dwBytesRecorded = sizeof gm_reset;
    U_CHECK("midiOutLongMsg before Prepare is MIDIERR_UNPREPARED", midiOutLongMsg(mo, &mh, sizeof mh) == MIDIERR_UNPREPARED);
    U_CHECK("GM reset as a long message",
            midiOutPrepareHeader(mo, &mh, sizeof mh) == MMSYSERR_NOERROR && midiOutLongMsg(mo, &mh, sizeof mh) == MMSYSERR_NOERROR &&
            (mh.dwFlags & MHDR_DONE) && midiOutUnprepareHeader(mo, &mh, sizeof mh) == MMSYSERR_NOERROR);
    U_CHECK("midiOutSetVolume / GetVolume", midiOutSetVolume(mo, 0xc000c000u) == MMSYSERR_NOERROR &&
            midiOutGetVolume(mo, &volume) == MMSYSERR_NOERROR && volume == 0xc000c000u);
    midiOutSetVolume(mo, 0xffffffffu);
    midiOutShortMsg(mo, 0xc0 | FLUTE << 8);
    U_CHECK("note on", midiOutShortMsg(mo, 0x90 | 69 << 8 | 100 << 16) == MMSYSERR_NOERROR);
    Sleep(1000);
    U_CHECK("note off (running status, velocity 0)", midiOutShortMsg(mo, 69) == MMSYSERR_NOERROR);
    Sleep(400);
    U_CHECK("midiOutReset", midiOutReset(mo) == MMSYSERR_NOERROR);
    U_CHECK("midiOutClose", midiOutClose(mo) == MMSYSERR_NOERROR);
    U_CHECK("the handle is gone", midiOutShortMsg(mo, 0x90) == MMSYSERR_INVALHANDLE);
}

static void play_stream(void)
{
    static DWORD ev[] = {
        0, 0, (DWORD)MEVT_SHORTMSG << 24 | 0xc0 | FLUTE << 8,
        0, 0, (DWORD)MEVT_SHORTMSG << 24 | 0x90 | 72 << 8 | 100 << 16,
        480, 0, (DWORD)MEVT_SHORTMSG << 24 | 0x80 | 72 << 8,
        0, 0, (DWORD)MEVT_SHORTMSG << 24 | 0x90 | 76 << 8 | 100 << 16,
        480, 0, (DWORD)MEVT_SHORTMSG << 24 | 0x80 | 76 << 8,
    };
    HMIDISTRM ms = 0;
    UINT device = 0;
    MIDIHDR mh;
    MIDIPROPTIMEDIV div;
    MMTIME t;
    HANDLE done = CreateEventW(0, FALSE, FALSE, 0);
    int i;

    U_CHECK("midiStreamOpen", midiStreamOpen(&ms, &device, 1, (DWORD_PTR)done, 0, CALLBACK_EVENT) == MMSYSERR_NOERROR && ms != 0);
    if (!ms) return;
    div.cbStruct = sizeof div; div.dwTimeDiv = 480;
    U_CHECK("midiStreamProperty sets the time division",
            midiStreamProperty(ms, (LPBYTE)&div, MIDIPROP_SET | MIDIPROP_TIMEDIV) == MMSYSERR_NOERROR);
    memset(&mh, 0, sizeof mh);
    mh.lpData = (LPSTR)ev;
    mh.dwBufferLength = mh.dwBytesRecorded = sizeof ev;
    U_CHECK("midiStreamOut", midiOutPrepareHeader((HMIDIOUT)ms, &mh, sizeof mh) == MMSYSERR_NOERROR &&
            midiStreamOut(ms, &mh, sizeof mh) == MMSYSERR_NOERROR);
    WaitForSingleObject(done, 0);                                           /* the MOM_OPEN signal */
    Sleep(200);
    U_CHECK("a new stream is paused", !(mh.dwFlags & MHDR_DONE));
    U_CHECK("midiStreamClose with a queued buffer is MIDIERR_STILLPLAYING", midiStreamClose(ms) == MIDIERR_STILLPLAYING);
    U_CHECK("midiStreamRestart", midiStreamRestart(ms) == MMSYSERR_NOERROR);
    for (i = 0; i < 100 && !(*(volatile DWORD *)&mh.dwFlags & MHDR_DONE); ++i) WaitForSingleObject(done, 100);
    U_CHECK("the buffer is returned", mh.dwFlags & MHDR_DONE);
    Sleep(300);
    t.wType = TIME_MS;
    U_CHECKF("midiStreamPosition is past the last event", midiStreamPosition(ms, &t, sizeof t) == MMSYSERR_NOERROR &&
             t.wType == TIME_MS && t.u.ms >= 900, "ms=%u", (unsigned)t.u.ms);
    t.wType = TIME_TICKS;
    U_CHECKF("midiStreamPosition in ticks", midiStreamPosition(ms, &t, sizeof t) == MMSYSERR_NOERROR && t.u.ticks == 960,
             "ticks=%u", (unsigned)t.u.ticks);
    U_CHECK("midiStreamStop", midiStreamStop(ms) == MMSYSERR_NOERROR);
    U_CHECK("unprepare and close", midiOutUnprepareHeader((HMIDIOUT)ms, &mh, sizeof mh) == MMSYSERR_NOERROR &&
            midiStreamClose(ms) == MMSYSERR_NOERROR);
    CloseHandle(done);
}

static void play_file(void)
{
    HANDLE f = CreateFileA(SONG, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD wrote = 0, start, len, pos;
    int i;

    U_CHECK("write the .mid file", f != INVALID_HANDLE_VALUE && WriteFile(f, song, sizeof song, &wrote, 0) && wrote == sizeof song);
    CloseHandle(f);
    U_CHECK("open it by its extension", mciSendStringA("open " SONG " alias m", 0, 0, 0) == 0);
    len = status_of("length");
    U_CHECKF("status length is 1500 ms", len == 1500, "len=%u", (unsigned)len);
    start = GetTickCount();
    U_CHECK("play wait", mciSendStringA("play m wait", 0, 0, 0) == 0);
    U_CHECKF("it lasted as long as the music", GetTickCount() - start >= 1400, "ms=%u", (unsigned)(GetTickCount() - start));
    pos = status_of("position");
    U_CHECKF("stopped at the end", mode_is("stopped") && pos == 1500, "pos=%u", (unsigned)pos);
    Sleep(800);
    U_CHECK("play from 1000", mciSendStringA("play m from 1000", 0, 0, 0) == 0);
    Sleep(100);
    U_CHECK("playing", mode_is("playing"));
    for (i = 0; i < 100 && !mode_is("stopped"); ++i) Sleep(50);
    U_CHECK("ends without being asked to", mode_is("stopped"));
    U_CHECK("seek to start", mciSendStringA("seek m to start", 0, 0, 0) == 0 && status_of("position") == 0);
    U_CHECK("close", mciSendStringA("close m", 0, 0, 0) == 0);
    U_CHECK("a file that is no MIDI file is refused",
            mciSendStringA("open C:\\SHZ\\SYS64\\ntdll.dll type sequencer alias n", 0, 0, 0) == MCIERR_INVALID_FILE);
    DeleteFileA(SONG);
}

int main(void)
{
    MIDIOUTCAPSW caps;
    const UINT n = midiOutGetNumDevs();

    if (!waveOutGetNumDevs()) {
        U_CHECK("no sound device: no MIDI output either", n == 0);
        return u_finish("t_u_midi");
    }
    U_CHECKF("one MIDI output", n == 1, "n=%u", (unsigned)n);
    if (n != 1) return u_finish("t_u_midi");
    U_CHECK("it is the software synthesizer", midiOutGetDevCapsW(0, &caps, sizeof caps) == MMSYSERR_NOERROR &&
            caps.wTechnology == MOD_SWSYNTH && !lstrcmpW(caps.szPname, L"Shizuku GM Synthesizer"));
    play_midiout();
    Sleep(800);
    play_stream();
    Sleep(800);
    play_file();
    return u_finish("t_u_midi");
}
