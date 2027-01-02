/* SPDX-License-Identifier: GPL-2.0-only
 * Guest check of USB MIDI ports through winmm, against the emulated device of tests/run_k64_midiport.py: output to two
 * ports, input with short and system exclusive messages, and what happens at unplug. Without the argument "run" it only
 * checks that there is no input device. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <string.h>
#include "u_check.h"

static volatile LONG g_shorts, g_longs, g_done;
static DWORD g_short[16], g_long_len[4], g_times[16];
static unsigned char g_long[4][16];

static void CALLBACK on_in(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst;
    if (msg == MIM_DATA && g_shorts < 16) {
        g_short[g_shorts] = (DWORD)p1;
        g_times[g_shorts] = (DWORD)p2;
        InterlockedIncrement(&g_shorts);
    } else if (msg == MIM_LONGDATA && g_longs < 4) {
        const MIDIHDR *hdr = (const MIDIHDR *)p1;
        g_long_len[g_longs] = hdr->dwBytesRecorded;
        memcpy(g_long[g_longs], hdr->lpData, hdr->dwBytesRecorded < 16 ? hdr->dwBytesRecorded : 16);
        InterlockedIncrement(&g_longs);
    }
}
static void CALLBACK on_out(HMIDIOUT h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == MOM_DONE) InterlockedIncrement(&g_done);
}

static int wait_for(volatile LONG *v, LONG want, DWORD ms)
{
    const DWORD end = GetTickCount() + ms;
    while (*v < want && (LONG)(end - GetTickCount()) > 0) Sleep(10);
    return *v >= want;
}

int main(int argc, char **argv)
{
    HMIDIOUT out = 0, out2 = 0, again = 0;
    HMIDIIN in = 0;
    MIDIOUTCAPSA ocaps;
    MIDIINCAPSA icaps;
    MIDIHDR sysex, hdr[2];
    static char inbuf[2][16];
    char gm[] = { (char)0xf0, 0x7e, 0x7f, 0x09, 0x01, (char)0xf7 };
    UINT synths, id = 99;
    DWORD i;

    if (argc < 2 || strcmp(argv[1], "run")) {
        U_CHECK("no MIDI input device", midiInGetNumDevs() == 0);
        U_CHECK("opening input fails", midiInOpen(&in, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_BADDEVICEID);
        printf("t_u_midiport: %d checks, %d failed (no device)\n", u_checks, u_failures);
        return u_failures;
    }
    (void)GetAsyncKeyState(VK_SHIFT);      /* the USB stack starts with the first GUI call; a desktop has made it long ago */
    for (i = 0; i < 600 && !midiInGetNumDevs(); ++i) Sleep(100);
    U_CHECK("one input port", midiInGetNumDevs() == 1);
    synths = midiOutGetNumDevs() - 2;
    U_CHECKF("two output ports after the synthesizer", synths <= 1, "%u devices", midiOutGetNumDevs());
    memset(&ocaps, 0, sizeof ocaps);
    U_CHECK("output caps", midiOutGetDevCapsA(synths, &ocaps, sizeof ocaps) == 0 && ocaps.wTechnology == MOD_MIDIPORT &&
            strstr(ocaps.szPname, "SHZ Test MIDI"));
    memset(&icaps, 0, sizeof icaps);
    U_CHECK("input caps", midiInGetDevCapsA(0, &icaps, sizeof icaps) == 0 && strstr(icaps.szPname, "SHZ Test MIDI"));
    U_CHECK("a device id past the end", midiOutGetDevCapsA(synths + 2, &ocaps, sizeof ocaps) == MMSYSERR_BADDEVICEID);

    U_CHECK("open output", midiOutOpen(&out, synths, (DWORD_PTR)on_out, 0, CALLBACK_FUNCTION) == 0);
    U_CHECK("a port has one opener", midiOutOpen(&again, synths, 0, 0, CALLBACK_NULL) == MMSYSERR_ALLOCATED);
    U_CHECK("its id", midiOutGetID(out, &id) == 0 && id == synths);
    U_CHECK("note on", midiOutShortMsg(out, 0x643c90) == 0);
    U_CHECK("running status", midiOutShortMsg(out, 0x653e) == 0);
    U_CHECK("running status with velocity zero", midiOutShortMsg(out, 0x003c) == 0);
    U_CHECK("program change", midiOutShortMsg(out, 0x05c0) == 0);
    memset(&sysex, 0, sizeof sysex);
    sysex.lpData = gm;
    sysex.dwBufferLength = sysex.dwBytesRecorded = sizeof gm;
    U_CHECK("unprepared buffer refused", midiOutLongMsg(out, &sysex, sizeof sysex) == MIDIERR_UNPREPARED);
    U_CHECK("system exclusive", midiOutPrepareHeader(out, &sysex, sizeof sysex) == 0 &&
            midiOutLongMsg(out, &sysex, sizeof sysex) == 0 && (sysex.dwFlags & MHDR_DONE) && g_done == 1);
    midiOutUnprepareHeader(out, &sysex, sizeof sysex);
    U_CHECK("ports have no volume", midiOutSetVolume(out, 0x80008000) == MMSYSERR_NOTSUPPORTED);
    U_CHECK("second port", midiOutOpen(&out2, synths + 1, 0, 0, CALLBACK_NULL) == 0 && midiOutShortMsg(out2, 0x414090) == 0);
    U_CHECK("reset", midiOutReset(out) == 0);

    U_CHECK("open input", midiInOpen(&in, 0, (DWORD_PTR)on_in, 0, CALLBACK_FUNCTION) == 0);
    for (i = 0; i < 2; ++i) {
        memset(&hdr[i], 0, sizeof hdr[i]);
        hdr[i].lpData = inbuf[i];
        hdr[i].dwBufferLength = sizeof inbuf[i];
        U_CHECK("queue a buffer", midiInPrepareHeader(in, &hdr[i], sizeof hdr[i]) == 0 && midiInAddBuffer(in, &hdr[i], sizeof hdr[i]) == 0);
    }
    U_CHECK("start", midiInStart(in) == 0);
    printf("T_MIDIPORT: listening\n");
    U_CHECK("the messages arrive", wait_for(&g_shorts, 3, 30000) && wait_for(&g_longs, 1, 5000));
    U_CHECKF("note on", g_short[0] == 0x504091, "%06lx", g_short[0]);
    U_CHECKF("real time", g_short[1] == 0xf8, "%06lx", g_short[1]);
    U_CHECKF("program change", g_short[2] == 0x05c2, "%06lx", g_short[2]);
    U_CHECKF("system exclusive in pieces", g_long_len[0] == 7 && !memcmp(g_long[0], "\xf0\x01\x02\x03\x04\x05\xf7", 7),
             "%lu bytes", g_long_len[0]);
    U_CHECK("time stamps from the start", g_times[0] < 30000 && g_times[2] >= g_times[0]);
    U_CHECK("close refuses while a buffer is queued", midiInClose(in) == MIDIERR_STILLPLAYING);
    U_CHECK("reset returns it", midiInReset(in) == 0 && (hdr[1].dwFlags & MHDR_DONE) && g_longs == 2 && g_long_len[1] == 0);
    for (i = 0; i < 2; ++i) midiInUnprepareHeader(in, &hdr[i], sizeof hdr[i]);

    printf("T_MIDIPORT: unplug now\n");
    for (i = 0; i < 300 && midiInGetNumDevs(); ++i) Sleep(100);
    U_CHECK("unplugged: no input device", midiInGetNumDevs() == 0);
    U_CHECK("writing fails", midiOutShortMsg(out, 0x643c90) != 0);
    U_CHECK("close input", midiInClose(in) == 0);
    U_CHECK("close outputs", midiOutClose(out) == 0 && midiOutClose(out2) == 0);
    U_CHECK("closed handle refused", midiOutShortMsg(out, 0x643c90) == MMSYSERR_INVALHANDLE);
    printf("t_u_midiport: %d checks, %d failed\n", u_checks, u_failures);
    return u_failures;
}
