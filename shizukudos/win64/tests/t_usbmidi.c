/* SPDX-License-Identifier: GPL-2.0-only
 * The MIDI ops of NtShzSound against the emulated USB MIDI device of tests/run_k64_usb_midi.py.
 *
 * With the argument "run" it waits for the device, sends bytes on both output cables, reads what the host sends and
 * checks what happens at unplug. "child" opens the input and exits without closing it. Without arguments it does
 * nothing: the self-check run has no MIDI device. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "u_check.h"
#include "../../abi/shz_audio.h"

typedef LONG (NTAPI *snd_fn)(ULONG, const void *, ULONG, void *, ULONG, ULONG *);
static snd_fn g_snd;
#define NOT_CONNECTED 0xC000009Du
#define TIMED_OUT 0x00000102u
#define BUSY 0x80000011u
#define BAD_HANDLE 0xC0000008u

static unsigned call(ULONG op, const void *in, ULONG in_len, void *out, ULONG out_len)
{
    ULONG n = 0;
    return (unsigned)g_snd(op, in, in_len, out, out_len, &n);
}
static unsigned info(uint32_t index, shz_midi_info *o)
{
    shz_midi_info_in in = { sizeof in, index };
    ZeroMemory(o, sizeof *o);
    return call(SHZ_SND_OP_MIDI_INFO, &in, sizeof in, o, sizeof *o);
}
static unsigned open_port(uint32_t port, uint32_t direction, uint64_t *handle)
{
    shz_midi_open_in in = { sizeof in, port, direction, 0 };
    shz_midi_open_out o = { 0 };
    unsigned s = call(SHZ_SND_OP_MIDI_OPEN, &in, sizeof in, &o, sizeof o);
    *handle = o.handle;
    return s;
}
static unsigned close_port(uint64_t handle)
{
    shz_snd_handle_in in = { sizeof in, 0, handle };
    return call(SHZ_SND_OP_MIDI_CLOSE, &in, sizeof in, 0, 0);
}
static unsigned write_port(uint64_t handle, const void *data, uint32_t length, uint32_t *accepted)
{
    shz_midi_write_in in = { sizeof in, length, handle, (uint64_t)(uintptr_t)data };
    shz_midi_write_out o = { 0 };
    unsigned s = call(SHZ_SND_OP_MIDI_WRITE, &in, sizeof in, &o, sizeof o);
    *accepted = o.accepted;
    return s;
}
static unsigned read_port(uint64_t handle, uint32_t timeout, shz_midi_read_out *o)
{
    shz_midi_read_in in = { sizeof in, timeout, handle };
    ZeroMemory(o, sizeof *o);
    return call(SHZ_SND_OP_MIDI_READ, &in, sizeof in, o, sizeof *o);
}

static unsigned char g_notes[6000];

static int run(const char *self)
{
    static const unsigned char first[] = { 0x90, 0x3c, 0x64, 0x3e, 0x65, 0xf0, 0x7e, 0x7f };
    static const unsigned char second[] = { 0xf8, 0x09, 0x01, 0xf7, 0x80, 0x3c, 0x00 };
    static const unsigned char other[] = { 0xb0, 0x07, 0x64 };
    static const unsigned char expect[] = { 0x91, 0x40, 0x50, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0xf7, 0xc2, 0x05 };
    unsigned char got[64];
    shz_midi_info a, b, c;
    shz_midi_read_out r;
    uint64_t out = 0, out2 = 0, in = 0, again = 0;
    uint32_t accepted = 0, sent, count = 0, i, waits = 0;
    unsigned s;
    DWORD start;
    g_snd = (snd_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtShzSound");
    U_CHECK("NtShzSound is exported", g_snd != 0);
    if (!g_snd) return u_finish("USBMIDI");
    (void)GetAsyncKeyState(VK_SHIFT);               /* input, and with it USB, starts with the first GUI call */
    for (start = GetTickCount(); GetTickCount() - start < 15000; Sleep(100)) if (!info(0, &a) && a.count) break;
    U_CHECKF("two ports appear", a.count == 2, "count=%u", (unsigned)a.count);
    if (a.count < 2) return u_finish("USBMIDI");
    info(1, &b);
    info(2, &c);
    U_CHECKF("port 0 goes both ways", a.directions == (SHZ_MIDI_DIR_IN | SHZ_MIDI_DIR_OUT), "d=%u", a.directions);
    U_CHECKF("port 1 is output only", b.directions == SHZ_MIDI_DIR_OUT && b.port != a.port, "d=%u", b.directions);
    U_CHECK("past the end there is no port", c.port == 0 && c.count == 2);
    U_CHECK("the device's product name", u_ascii_eq_w((const unsigned short *)a.name, "SHZ Test MIDI"));
    U_CHECK("the second cable is numbered", u_ascii_eq_w((const unsigned short *)b.name, "SHZ Test MIDI (2)"));
    U_CHECK("vendor and product", a.vendor == 0x1209 && a.product == 0x0001);

    s = open_port(a.port, SHZ_MIDI_DIR_OUT, &out);
    U_CHECKF("open output", !s && out, "s=%x", s);
    s = open_port(a.port, SHZ_MIDI_DIR_OUT, &again);
    U_CHECKF("a second opener is refused", s == BUSY, "s=%x", s);
    s = open_port(b.port, SHZ_MIDI_DIR_IN, &again);
    U_CHECKF("no input on an output port", s == NOT_CONNECTED, "s=%x", s);
    s = write_port(out, first, sizeof first, &accepted);
    U_CHECKF("write notes and the start of a SysEx", !s && accepted == sizeof first, "s=%x n=%u", s, accepted);
    s = write_port(out, second, sizeof second, &accepted);
    U_CHECKF("write the rest of it", !s && accepted == sizeof second, "s=%x n=%u", s, accepted);
    s = open_port(b.port, SHZ_MIDI_DIR_OUT, &out2);
    U_CHECKF("open the second cable", !s, "s=%x", s);
    s = write_port(out2, other, sizeof other, &accepted);
    U_CHECKF("write on the second cable", !s && accepted == sizeof other, "s=%x n=%u", s, accepted);
    Sleep(200);

    /* 3000 notes in running status: more packets than the queue holds */
    for (i = 0; i < sizeof g_notes; i += 2) { g_notes[i] = (unsigned char)((i / 2) % 128); g_notes[i + 1] = 1; }
    { static const unsigned char status = 0x92; write_port(out, &status, 1, &accepted); }
    s = write_port(out, g_notes, sizeof g_notes, &accepted);
    U_CHECKF("a large write is taken in part", !s && accepted < sizeof g_notes && accepted >= 2000, "s=%x n=%u", s, accepted);
    for (sent = accepted; sent < sizeof g_notes && waits < 2000;) {
        s = write_port(out, g_notes + sent, (uint32_t)sizeof g_notes - sent, &accepted);
        if (s == BUSY) { ++waits; Sleep(2); continue; }
        if (s) break;
        sent += accepted;
    }
    U_CHECKF("the rest follows", sent == sizeof g_notes, "sent=%u s=%x", sent, s);

    s = open_port(a.port, SHZ_MIDI_DIR_IN, &in);
    U_CHECKF("open input", !s, "s=%x", s);
    start = GetTickCount();
    s = read_port(in, 300, &r);
    U_CHECKF("a read with nothing to read times out", s == TIMED_OUT && GetTickCount() - start >= 250, "s=%x ms=%u", s,
             (unsigned)(GetTickCount() - start));
    printf("USBMIDI: listening\n");
    while (count < sizeof expect) {
        s = read_port(in, 5000, &r);
        if (s) break;
        for (i = 0; i < r.count; ++i) {
            unsigned k;
            for (k = 0; k < r.events[i].length && count < sizeof got; ++k) got[count++] = r.events[i].data[k];
        }
    }
    U_CHECKF("input arrives in order", count == sizeof expect && !memcmp(got, expect, sizeof expect), "n=%u s=%x", count, s);
    U_CHECK("reading an output is refused", read_port(out, 0, &r) == BAD_HANDLE);
    U_CHECK("close input", !close_port(in));
    U_CHECK("a closed handle is refused", read_port(in, 0, &r) == BAD_HANDLE && close_port(in) == BAD_HANDLE);

    {   /* a process that exits with a port open releases it */
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        char command[300];
        DWORD code = 99;
        ZeroMemory(&si, sizeof si);
        si.cb = sizeof si;
        wsprintfA(command, "\"%s\" child", self);
        if (CreateProcessA(self, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 20000);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        U_CHECKF("another process opens the input and exits", code == 0, "code=%u", (unsigned)code);
        for (s = BUSY, start = GetTickCount(); s == BUSY && GetTickCount() - start < 3000; Sleep(20))
            s = open_port(a.port, SHZ_MIDI_DIR_IN, &in);
        U_CHECKF("its port is free again", !s, "s=%x", s);
    }

    printf("USBMIDI: unplug now\n");
    start = GetTickCount();
    s = read_port(in, 20000, &r);
    U_CHECKF("unplugging ends a waiting read", s == NOT_CONNECTED && GetTickCount() - start < 15000, "s=%x", s);
    s = write_port(out, first, 3, &accepted);
    U_CHECKF("writing to a removed device fails", s == NOT_CONNECTED, "s=%x", s);
    info(0, &a);
    U_CHECK("no ports remain", a.count == 0);
    U_CHECK("handles of a removed device still close", !close_port(in) && !close_port(out) && !close_port(out2));
    return u_finish("USBMIDI");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !lstrcmpA(argv[1], "run")) {
        char self[260];
        GetModuleFileNameA(NULL, self, sizeof self);
        return run(self);
    }
    if (argc >= 2 && !lstrcmpA(argv[1], "child")) {
        shz_midi_info a;
        uint64_t in = 0;
        g_snd = (snd_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtShzSound");
        if (!g_snd || info(0, &a) || !a.count) return 2;
        return open_port(a.port, SHZ_MIDI_DIR_IN, &in) ? 3 : 0;
    }
    return u_finish("USBMIDI");
}
