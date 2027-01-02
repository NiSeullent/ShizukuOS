/* SPDX-License-Identifier: GPL-2.0-only
 * btctl: Bluetooth from the command line, for a machine without the settings page yet and for tests.
 *
 *   btctl                      state of the radio and the devices
 *   btctl on | off
 *   btctl scan [seconds]       search (default 10 s), then list
 *   btctl pair ADDRESS [keys]  pair and wait; asks the questions the pairing needs. "keys" then waits for the
 *                              letter A from the new keyboard, to show that it types. "tone" instead plays a test
 *                              tone through the new headphones and then waits for their play button; "voice" records from their microphone while
 *                              the tone plays; "files" waits
 *                              for a file from the new phone and sends it back.
 *   btctl send ADDRESS FILE    send a file to a paired phone or computer
 *   btctl receive [FOLDER]     wait for one to send a file, and save it (default: Downloads)
 *   btctl connect | disconnect | forget ADDRESS
 *   btctl discoverable on|off
 */
#include <windows.h>
#include <shlobj.h>
#include <string.h>
#include "shzcrt.h"
#include "shzbt.h"

static shzbt_snapshot s;

static void address_text(const uint8_t a[6], char out[18])
{
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", a[5], a[4], a[3], a[2], a[1], a[0]);
}

static int hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int address_parse(const char *t, uint8_t a[6])
{
    int i;
    for (i = 5; i >= 0; --i) {
        const int h = hex(t[0]), l = h < 0 ? -1 : hex(t[1]);
        if (l < 0 || (i && t[2] != ':')) return 0;
        a[i] = (uint8_t)(h * 16 + l);
        t += i ? 3 : 2;
    }
    return !*t;
}

static const shzbt_device *find(const uint8_t a[6])
{
    uint32_t i;
    for (i = 0; i < s.count; ++i) if (!memcmp(s.device[i].address, a, 6)) return &s.device[i];
    return 0;
}

static void show(void)
{
    static const char *const states[] = { "off", "starting", "on", "failed" };
    char a[18];
    uint32_t i;
    if (!s.present) { shz_puts("No Bluetooth adapter.\n"); return; }
    address_text(s.address, a);
    printf("Radio %s %s \"%s\"%s%s\n", a, states[s.state & 3u], s.name, s.scanning ? ", searching" : "",
           s.discoverable ? ", visible to other devices" : "");
    if (!s.keys_persist) shz_puts("Pairings are not kept after shutdown: no installed system volume.\n");
    for (i = 0; i < s.count; ++i) {
        const shzbt_device *d = &s.device[i];
        address_text(d->address, a);
        printf("  %s %-24s%s%s%s%s%s\n", a, d->name[0] ? d->name : "(no name)",
               d->flags & SHZBT_PAIRED ? " paired" : "", d->flags & SHZBT_CONNECTED ? " connected" : "",
               d->flags & SHZBT_KEYBOARD ? " keyboard" : "", d->flags & SHZBT_POINTER ? " pointer" : "",
               d->flags & SHZBT_GAMEPAD ? " gamepad" : "");
    }
}

static uint32_t read_number(void)
{
    char line[32];
    DWORD got = 0, i;
    uint32_t v = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), line, sizeof line - 1, &got, 0)) return 0;
    for (i = 0; i < got; ++i) {
        if (line[i] >= '0' && line[i] <= '9') v = v * 10u + (uint32_t)(line[i] - '0');
        else if (line[i] == 'y' || line[i] == 'Y') return 1;
        else if (line[i] == 'n' || line[i] == 'N') return 0;
    }
    return v;
}

/* The radio needs a moment after the service started; an unknown device needs a search first. */
static void ready(const uint8_t a[6])
{
    uint32_t i;
    for (i = 0; i < 40u && s.present && s.state == SHZBT_STATE_STARTING; ++i) {
        Sleep(250);
        if (ShzBluetoothSnapshot(&s)) return;
    }
    if (find(a) || s.state != SHZBT_STATE_ON || ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 1, 0, 0, &s)) return;
    for (i = 0; i < 40u && !find(a); ++i) {
        Sleep(250);
        if (ShzBluetoothSnapshot(&s)) return;
    }
    ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 0, 0, 0, &s);
}

/* Key state is only given to the foreground window's program, so this needs a window to type into. */
static int watch_keys(void)
{
    uint32_t waited;
    MSG m;
    const HWND w = CreateWindowExW(0, L"STATIC", L"Bluetooth: press A", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80,
                                   360, 120, 0, 0, 0, 0);
    if (!w) { shz_puts("No window to type into.\n"); return 1; }
    SetForegroundWindow(w);
    shz_puts("Press A on the keyboard.\n");
    for (waited = 0; waited < 20000u; waited += 20u) {
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        if (GetAsyncKeyState('A') & 0x8001) { shz_puts("Key A seen.\n"); return 0; }
        Sleep(20);
    }
    shz_puts("No key arrived.\n");
    return 1;
}

/* The buttons on headphones are media keys: wait for play/pause the way a player would, with a window up (hot keys are
 * delivered while some window has the keyboard). */
static int watch_play(void)
{
    uint32_t waited;
    MSG m;
    const HWND w = CreateWindowExW(0, L"STATIC", L"Bluetooth: press play", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80,
                                   360, 120, 0, 0, 0, 0);
    if (!w) { shz_puts("No window.\n"); return 1; }
    SetForegroundWindow(w);
    if (!RegisterHotKey(0, 1, 0, VK_MEDIA_PLAY_PAUSE)) { shz_puts("Another program has the play key.\n"); return 1; }
    shz_puts("Press play on the headphones.\n");
    for (waited = 0; waited < 20000u; waited += 20u) {
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE))
            if (m.message == WM_HOTKEY) { shz_puts("Play/pause seen.\n"); return 0; }
        Sleep(20);
    }
    shz_puts("No button arrived.\n");
    return 1;
}

/* Two seconds of 440 Hz, as soon as there is something to play on. */
static int play_tone(void)
{
    static int16_t pcm[2 * 96000];
    const WAVEFORMATEX f = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    WAVEHDR h;
    HWAVEOUT out;
    float y1 = 0.0f, y2 = -575.64f;                   /* a sine of amplitude 10000 by recurrence */
    uint32_t i;
    for (i = 0; i < 96000; ++i) {
        const float y = 1.9966836f * y1 - y2;
        y2 = y1; y1 = y;
        pcm[2 * i] = pcm[2 * i + 1] = (int16_t)y;
    }
    for (i = 0; waveOutOpen(&out, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR; ++i) {
        if (i >= 75) { shz_puts("No audio output appeared.\n"); return 1; }
        Sleep(200);
    }
    memset(&h, 0, sizeof h);
    h.lpData = (char *)pcm;
    h.dwBufferLength = sizeof pcm;
    if (waveOutPrepareHeader(out, &h, sizeof h) || waveOutWrite(out, &h, sizeof h)) {
        shz_puts("Playing failed.\n");
        return 1;
    }
    for (i = 0; i < 400 && !(*(volatile DWORD *)&h.dwFlags & WHDR_DONE); ++i) Sleep(20);
    Sleep(500);                                       /* what is still on its way to the headphones */
    waveOutUnprepareHeader(out, &h, sizeof h);
    waveOutClose(out);
    shz_puts(i < 400 ? "Tone played.\n" : "The tone did not finish.\n");
    return i < 400 ? 0 : 1;
}

/* A headset with a microphone: record from it for four seconds while the tone plays, which the headset then hears over
 * the voice link, and afterwards play the tone once more, which takes the music path again. */
static int voice(void)
{
    static int16_t recorded[4 * 48000];
    const WAVEFORMATEX f = { WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0 };
    WAVEHDR h;
    HWAVEIN in;
    uint32_t i, crossings = 0;
    int peak = 0;
    for (i = 0; !waveInGetNumDevs(); ++i) {
        if (i >= 150) { shz_puts("No microphone appeared.\n"); return 1; }
        Sleep(200);
    }
    memset(&h, 0, sizeof h);
    h.lpData = (char *)recorded;
    h.dwBufferLength = sizeof recorded;
    if (waveInOpen(&in, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL) || waveInPrepareHeader(in, &h, sizeof h) ||
        waveInAddBuffer(in, &h, sizeof h) || waveInStart(in)) {
        shz_puts("Recording could not start.\n");
        return 1;
    }
    Sleep(700);                                       /* the voice link comes up */
    if (play_tone()) return 1;
    for (i = 0; i < 600 && !(*(volatile DWORD *)&h.dwFlags & WHDR_DONE); ++i) Sleep(20);
    for (i = 3 * 48000; i < 4 * 48000; ++i) {         /* the last second */
        const int v = recorded[i] < 0 ? -recorded[i] : recorded[i];
        if (v > peak) peak = v;
        crossings += (recorded[i] < 0) != (recorded[i - 1] < 0);
    }
    waveInReset(in);
    waveInUnprepareHeader(in, &h, sizeof h);
    waveInClose(in);
    printf("Microphone: peak %d, %u Hz.\n", peak, (unsigned)(crossings / 2u));
    Sleep(1500);                                      /* the voice link goes away */
    return play_tone();
}

/* ------------------------------------------------------------------------------------------------ files ---------- */
static shzbt_file_request request;
static shzbt_file_reply reply;

static int file_call(uint32_t op)
{
    request.op = op;
    if (ShzBluetoothFile(&request, &reply)) { shz_puts("No Bluetooth service.\n"); return 0; }
    if (reply.status) { printf("Failed (%d).\n", reply.status); return 0; }
    return 1;
}

static int transfer_failed(void)
{
    printf("The transfer failed (%d).\n", reply.error);
    return 1;
}

static WCHAR received_path[MAX_PATH + SHZBT_FILE_NAME + 16];

static int send_file(const WCHAR *wide)
{
    static uint8_t chunk[SHZBT_FILE_CHUNK];
    const WCHAR *name;
    LARGE_INTEGER size;
    HANDLE file;
    DWORD have = 0, used = 0;
    file = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE || !GetFileSizeEx(file, &size)) { shz_puts("The file cannot be opened.\n"); return 1; }
    for (name = wide + lstrlenW(wide); name > wide && name[-1] != L'\\' && name[-1] != L'/'; --name) {}
    if (!WideCharToMultiByte(CP_UTF8, 0, name, -1, request.name, sizeof request.name, 0, 0)) {
        shz_puts("Bad file name.\n");
        return 1;
    }
    request.file_size = (uint64_t)size.QuadPart;
    if (!file_call(SHZBT_FILE_SEND)) return 1;
    request.id = reply.id;
    shz_puts("Sending. Accept the file on the other device.\n");
    for (;;) {
        if (used == have) {
            used = have = 0;
            if (!ReadFile(file, chunk, sizeof chunk, &have, 0)) {
                shz_puts("Reading the file failed.\n");
                file_call(SHZBT_FILE_CANCEL);
                return 1;
            }
        }
        request.length = have - used;
        memcpy(request.data, chunk + used, request.length);
        if (!file_call(request.length ? SHZBT_FILE_DATA : SHZBT_FILE_STATUS) || reply.id != request.id) return 1;
        if (reply.state == SHZBT_FILE_FAILED) return transfer_failed();
        if (reply.state == SHZBT_FILE_DONE) break;
        used += reply.accepted;
        if (!reply.accepted) Sleep(20);
    }
    CloseHandle(file);
    printf("Sent %u bytes.\n", (unsigned)reply.done);
    return 0;
}

/* folder\name, or folder\name (2) ... when that exists: a received file never replaces one that is there. */
static HANDLE create_new(const WCHAR *folder, const char *name, WCHAR *path)
{
    WCHAR wide[SHZBT_FILE_NAME];
    const WCHAR *dot;
    unsigned n;
    if (!MultiByteToWideChar(CP_UTF8, 0, name, -1, wide, SHZBT_FILE_NAME)) lstrcpyW(wide, L"received");
    dot = wide + lstrlenW(wide);
    {
        const WCHAR *p;
        for (p = wide + 1; *p; ++p)
            if (*p == L'.') dot = p;
    }
    for (n = 1; n < 100u; ++n) {
        HANDLE h;
        lstrcpyW(path, folder);
        lstrcatW(path, L"\\");
        if (n == 1) {
            lstrcatW(path, wide);
        } else {
            WCHAR number[8];
            lstrcpynW(path + lstrlenW(path), wide, (int)(dot - wide) + 1);
            wsprintfW(number, L" (%u)", n);
            lstrcatW(path, number);
            lstrcatW(path, dot);
        }
        h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS) return h;
    }
    return INVALID_HANDLE_VALUE;
}

static const GUID downloads_id = { 0x374de290, 0x123f, 0x4565, { 0x91, 0x64, 0x39, 0xc4, 0x92, 0x5e, 0x46, 0x7b } };

static int receive_file(const char *into)
{
    static WCHAR folder[MAX_PATH];
    WCHAR *const path = received_path;
    HANDLE file = INVALID_HANDLE_VALUE;
    DWORD written;
    if (into) {
        if (!MultiByteToWideChar(CP_ACP, 0, into, -1, folder, MAX_PATH)) return 1;
    } else {
        PWSTR p = 0;
        if (!SHGetKnownFolderPath(&downloads_id, 0x8000 /* KF_FLAG_CREATE */, 0, &p) && p) {
            lstrcpynW(folder, p, MAX_PATH);
        } else {                                             /* a live boot has no account */
            lstrcpynW(folder, L"C:\\SHZ\\Downloads", MAX_PATH);
            CreateDirectoryW(folder, 0);
        }
        CoTaskMemFree(p);
    }
    if (!file_call(SHZBT_FILE_RECEIVE)) return 1;
    request.id = reply.id;
    shz_puts("Waiting for a file. Send it from the paired device.\n");
    for (;;) {
        if (!file_call(SHZBT_FILE_READ) || reply.id != request.id) break;
        if (file == INVALID_HANDLE_VALUE && (reply.length || (reply.state == SHZBT_FILE_DONE && !reply.buffered))) {
            file = create_new(folder, reply.name, path);
            if (file == INVALID_HANDLE_VALUE) {
                shz_puts("The file cannot be saved.\n");
                file_call(SHZBT_FILE_CANCEL);
                return 1;
            }
        }
        if (reply.length && (!WriteFile(file, reply.data, reply.length, &written, 0) || written != reply.length)) {
            shz_puts("Saving the file failed.\n");
            file_call(SHZBT_FILE_CANCEL);
            break;
        }
        if (reply.state == SHZBT_FILE_FAILED) { transfer_failed(); break; }
        if (reply.state == SHZBT_FILE_DONE && !reply.buffered) {
            CloseHandle(file);
            printf("Received %s (%u bytes).\n", reply.name, (unsigned)reply.done);
            return 0;
        }
        if (!reply.length) Sleep(50);
    }
    if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); DeleteFileW(path); }   /* only what arrived whole is kept */
    return 1;
}

static int pair(const uint8_t a[6])
{
    uint32_t asked = 0, waited;
    const shzbt_device *known;
    uint8_t type;
    DWORD err;
    ready(a);
    known = find(a);
    type = known ? known->address_type : 0;
    err = ShzBluetoothControl(SHZBT_OP_PAIR, a, type, 0, 0, 0, &s);
    if (err) { printf("Pairing could not start (error %u).\n", (unsigned)err); return 1; }
    for (waited = 0; waited < 60000u; waited += 250u) {
        const shzbt_device *d = find(a);
        if (d && (d->flags & SHZBT_PAIRED) && !(d->flags & SHZBT_BUSY)) { shz_puts("Paired.\n"); return 0; }
        if (d && d->last_error && !(d->flags & SHZBT_BUSY)) break;
        if (s.prompt && s.prompt_serial != asked && !memcmp(s.prompt_address, a, 6)) {
            uint32_t answer = 0;
            asked = s.prompt_serial;
            if (s.prompt == SHZBT_PROMPT_SHOW_PASSKEY)
                printf("Type %06u on the device and press Enter there.\n", s.prompt_number);
            else {
                if (s.prompt == SHZBT_PROMPT_ENTER_PASSKEY) shz_puts("Number shown on the device: ");
                else if (s.prompt == SHZBT_PROMPT_CONFIRM_NUMBER)
                    printf("Does the device show %06u? (y/n) ", s.prompt_number);
                else shz_puts("Pair with this device? (y/n) ");
                answer = read_number();
                ShzBluetoothControl(SHZBT_OP_ANSWER, a, type,
                                    s.prompt == SHZBT_PROMPT_ENTER_PASSKEY ? 1u : answer, asked,
                                    s.prompt == SHZBT_PROMPT_ENTER_PASSKEY ? answer : 0, 0);
            }
        }
        Sleep(250);
        if (ShzBluetoothSnapshot(&s)) break;
    }
    shz_puts("Pairing failed.\n");
    return 1;
}

int main(int argc, char **argv)
{
    uint8_t a[6];
    DWORD err;
    const char *cmd = argc > 1 ? argv[1] : "";
    uint32_t op = 0, arg = 0, i;
    /* Kernel64 starts USB with the input system, which a console program has not necessarily touched yet. */
    (void)GetAsyncKeyState(0);
    err = ShzBluetoothSnapshot(&s);
    for (i = 0; i < 40u && !strcmp(cmd, "pair") && (err || !s.present); ++i) {
        Sleep(250);
        err = ShzBluetoothSnapshot(&s);
    }
    if (err) { shz_puts("No Bluetooth adapter.\n"); return 2; }
    if (!*cmd) { show(); return 0; }
    if (!strcmp(cmd, "on") || !strcmp(cmd, "off")) {
        op = SHZBT_OP_POWER; arg = cmd[1] == 'n';
    } else if (!strcmp(cmd, "discoverable") && argc > 2) {
        op = SHZBT_OP_DISCOVERABLE; arg = !strcmp(argv[2], "on");
    } else if (!strcmp(cmd, "scan")) {
        uint32_t seconds = 0;
        const char *p;
        for (p = argc > 2 ? argv[2] : "10"; *p >= '0' && *p <= '9' && seconds < 100u; ++p)
            seconds = seconds * 10u + (uint32_t)(*p - '0');
        err = ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 1, 0, 0, &s);
        if (err) { printf("Search could not start (error %u).\n", (unsigned)err); return 1; }
        Sleep(seconds * 1000u);
        ShzBluetoothControl(SHZBT_OP_SCAN, 0, 0, 0, 0, 0, &s);
        show();
        return 0;
    } else if (!strcmp(cmd, "receive")) {
        return receive_file(argc > 2 ? argv[2] : 0);
    } else if (!strcmp(cmd, "send") && argc > 3 && address_parse(argv[2], request.address)) {
        static WCHAR wide[MAX_PATH];
        if (!MultiByteToWideChar(CP_ACP, 0, argv[3], -1, wide, MAX_PATH)) { shz_puts("Bad file name.\n"); return 1; }
        return send_file(wide);
    } else if (argc > 2 && address_parse(argv[2], a)) {
        if (!strcmp(cmd, "pair")) {
            const int rc = pair(a);
            if (rc || argc <= 3) return rc;
            if (!strcmp(argv[3], "keys")) return watch_keys();
            if (!strcmp(argv[3], "files")) {
                memcpy(request.address, a, 6);
                return receive_file("C:\\SHZ") ? 1 : send_file(received_path);
            }
            if (!strcmp(argv[3], "voice")) return voice();
            if (strcmp(argv[3], "tone")) return rc;
            return play_tone() ? 1 : watch_play();
        }
        if (!strcmp(cmd, "connect")) op = SHZBT_OP_CONNECT;
        else if (!strcmp(cmd, "disconnect")) op = SHZBT_OP_DISCONNECT;
        else if (!strcmp(cmd, "forget")) op = SHZBT_OP_FORGET;
    }
    if (!op) {
        shz_puts("usage: btctl [on|off|scan [seconds]|pair|connect|disconnect|forget ADDRESS|discoverable on|off\n"
                 "              |send ADDRESS FILE|receive [FOLDER]]\n");
        return 1;
    }
    {
        const shzbt_device *d = op >= SHZBT_OP_PAIR ? find(a) : 0;
        err = ShzBluetoothControl(op, op >= SHZBT_OP_PAIR ? a : 0, d ? d->address_type : 0, arg, 0, 0, &s);
    }
    if (err) { printf("Failed (error %u).\n", (unsigned)err); return 1; }
    show();
    return 0;
}
