/* SPDX-License-Identifier: GPL-2.0-only
 * winmm.dll MCI (dlls/winmm/mci.c) over the media engine: a generated 1 s WAV driven with mciSendString and
 * mciSendCommand. Expected values come from the documented command set and the file written here. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include "u_check.h"

#define RATE 8000

static int write_wav(const WCHAR *path)
{
    static short samples[RATE];
    struct { char riff[4]; DWORD size; char wave[4], fmt[4]; DWORD fmt_size; WORD tag, channels; DWORD rate, bytes;
             WORD align, bits; char data[4]; DWORD data_size; } h =
        { "RIFF", 36 + sizeof samples, "WAVE", "fmt ", 16, 1, 1, RATE, RATE * 2, 2, 16, "data", sizeof samples };
    HANDLE f;
    DWORD n, i;
    BOOL ok;

    for (i = 0; i < RATE; ++i) samples[i] = (short)((i % 16 < 8) ? 3000 : -3000);      /* 500 Hz square */
    f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(f, &h, sizeof h, &n, 0) && WriteFile(f, samples, sizeof samples, &n, 0);
    CloseHandle(f);
    return ok;
}

static MCIERROR send(const WCHAR *cmd, WCHAR *ret) { return mciSendStringW(cmd, ret, ret ? 64 : 0, 0); }
static int status_is(const char *item, const char *want)
{
    WCHAR cmd[64], w[64], ret[64];
    u_wide(item, w, 64);
    wsprintfW(cmd, L"status t %s", w);
    return !send(cmd, ret) && u_ascii_eq_w(ret, want);
}
static unsigned number(const WCHAR *s) { unsigned v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'); return v; }
static unsigned status_number(const WCHAR *cmd) { WCHAR ret[64] = { 0 }; return send(cmd, ret) ? ~0u : number(ret); }

int main(void)
{
    WCHAR path[MAX_PATH], cmd[MAX_PATH + 64], ret[64];
    MCIERROR err;
    unsigned v;

    GetTempPathW(MAX_PATH - 32, path);
    lstrcatW(path, L"t_u_mci.wav");
    U_CHECK("the test WAV is written", write_wav(path));

    wsprintfW(cmd, L"open \"%s\" type waveaudio alias t", path);
    err = send(cmd, ret);
    U_CHECKF("open a WAV as waveaudio", !err, "error %u", (unsigned)err);
    if (err) return u_finish("t_u_mci");
    v = status_number(L"status t length");
    U_CHECKF("length is 1000 ms", v >= 990 && v <= 1010, "%u", v);
    U_CHECK("mode is stopped before play", status_is("mode", "stopped"));
    U_CHECK("time format is milliseconds", status_is("time format", "milliseconds"));
    U_CHECK("an alias cannot be opened twice", send(cmd, 0) == MCIERR_DUPLICATE_ALIAS);

    U_CHECK("play", !send(L"play t", 0));
    U_CHECK("mode is playing", status_is("mode", "playing"));
    Sleep(300);
    v = status_number(L"status t position");
    U_CHECKF("position advances while playing", v > 0 && v <= 1000, "%u", v);
    U_CHECK("pause", !send(L"pause t", 0) && status_is("mode", "paused"));
    U_CHECK("resume", !send(L"resume t", 0) && status_is("mode", "playing"));
    U_CHECK("stop", !send(L"stop t", 0) && status_is("mode", "stopped"));
    U_CHECK("seek to start", !send(L"seek t to start", 0) && status_number(L"status t position") < 50);
    {
        /* the position is the target as soon as seek returns, also while the player is still moving there */
        unsigned i, wrong = 0;
        for (i = 0; i < 40; ++i) {
            const unsigned to = i & 1 ? 0 : 600;
            if (send(to ? L"seek t to 600" : L"seek t to start", 0)) ++wrong;
            if (i & 2) Sleep(1);
            v = status_number(L"status t position");
            if (v + 50 < to || v > to + 50) ++wrong;
        }
        U_CHECKF("40 seeks each report their target at once", !wrong, "%u wrong", wrong);
        send(L"seek t to start", 0);
    }

    err = send(L"play t from 0 to 300 wait", 0);
    v = status_number(L"status t position");
    U_CHECKF("play from 0 to 300 wait returns near 300 ms", !err && v >= 300 && v < 900, "error %u position %u", (unsigned)err, v);

    {
        HWND wnd = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, 0, 0);
        DWORD until = GetTickCount() + 8000;
        WPARAM status = 0;
        MSG msg;
        U_CHECK("play notify starts", wnd && !mciSendStringW(L"play t from 500 notify", 0, 0, wnd));
        while (!status && GetTickCount() < until) {
            while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
                if (msg.message == MM_MCINOTIFY) status = msg.wParam;
                else DispatchMessageW(&msg);
            }
            Sleep(10);
        }
        U_CHECKF("MM_MCINOTIFY reports success at the end", status == MCI_NOTIFY_SUCCESSFUL, "wParam %u", (unsigned)status);
        U_CHECK("position is the end after playing out", status_number(L"status t position") >= 990);
        DestroyWindow(wnd);
    }

    U_CHECK("setaudio volume", !send(L"setaudio t volume to 500", 0) && status_is("volume", "500"));
    U_CHECK("volume above 1000 is out of range", send(L"setaudio t volume to 1001", 0) == MCIERR_OUTOFRANGE);
    U_CHECK("unknown command", send(L"frobnicate t", 0) == MCIERR_UNRECOGNIZED_COMMAND);
    U_CHECK("unknown device name", send(L"status nothing mode", ret) == MCIERR_INVALID_DEVICE_NAME);
    U_CHECK("missing file", send(L"open C:\\nothing.mp3 alias m", 0) == MCIERR_FILE_NOT_FOUND);
    U_CHECK("error strings exist", mciGetErrorStringW(MCIERR_FILE_NOT_FOUND, ret, 64) && ret[0]);
    U_CHECK("close", !send(L"close t", 0));
    U_CHECK("a closed alias is gone", send(L"status t mode", ret) == MCIERR_INVALID_DEVICE_NAME);

    {
        MCI_OPEN_PARMSW open = { 0 };
        MCI_STATUS_PARMS st = { 0 };
        open.lpstrElementName = path;
        err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT, (DWORD_PTR)&open);
        U_CHECKF("mciSendCommandW opens by extension", !err && open.wDeviceID, "error %u", (unsigned)err);
        st.dwItem = MCI_STATUS_LENGTH;
        err = mciSendCommandW(open.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st);
        U_CHECK("MCI_STATUS length", !err && st.dwReturn >= 990 && st.dwReturn <= 1010);
        U_CHECK("MCI_PLAY with MCI_WAIT", !mciSendCommandW(open.wDeviceID, MCI_PLAY, MCI_WAIT, 0));
        U_CHECK("MCI_CLOSE", !mciSendCommandW(open.wDeviceID, MCI_CLOSE, 0, 0));
        U_CHECK("the id is invalid after close",
                mciSendCommandW(open.wDeviceID, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == MCIERR_INVALID_DEVICE_ID);
    }
    DeleteFileW(path);
    return u_finish("t_u_mci");
}
