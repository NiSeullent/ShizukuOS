/* SPDX-License-Identifier: GPL-2.0-only
 * Game controllers: XInput (xinput1_4, xinput1_3, xinput9_1_0), DirectInput 8 and the winmm joy* functions.
 *
 * Without arguments (the self-check run, on a machine with no controller) it checks what each API documents for that
 * situation, and that DirectInput's system keyboard and mouse follow input injected with SendInput.
 *
 * With the argument "pad" it watches the controllers for 20 seconds and prints a "PAD:" line for every change (XInput
 * state and keystrokes, and the DirectInput and joy* views of the first controller); after the first A press it starts
 * the motors once with XInputSetState(0, 30000, 50000). A host driver that plugs in an emulated controller reads these. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <initguid.h>
#include <unknwn.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <xinput.h>
#include "u_check.h"

#define CHECK(name, cond) U_CHECK(name, cond)

typedef DWORD (WINAPI *get_state_t)(DWORD, XINPUT_STATE *);
typedef DWORD (WINAPI *set_state_t)(DWORD, XINPUT_VIBRATION *);
typedef DWORD (WINAPI *get_caps_t)(DWORD, DWORD, XINPUT_CAPABILITIES *);
typedef void (WINAPI *enable_t)(BOOL);
typedef DWORD (WINAPI *battery_t)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION *);
typedef DWORD (WINAPI *keystroke_t)(DWORD, DWORD, XINPUT_KEYSTROKE *);

typedef struct {
    HMODULE module;
    get_state_t get, get_ex;
    set_state_t set;
    get_caps_t caps;
    enable_t enable;
    battery_t battery;
    keystroke_t keystroke;
} xinput_t;

static int xinput_load(xinput_t *x, const char *dll)
{
    ZeroMemory(x, sizeof *x);
    x->module = LoadLibraryA(dll);
    if (!x->module) return 0;
    x->get = (get_state_t)(void *)GetProcAddress(x->module, "XInputGetState");
    x->set = (set_state_t)(void *)GetProcAddress(x->module, "XInputSetState");
    x->caps = (get_caps_t)(void *)GetProcAddress(x->module, "XInputGetCapabilities");
    x->enable = (enable_t)(void *)GetProcAddress(x->module, "XInputEnable");
    x->battery = (battery_t)(void *)GetProcAddress(x->module, "XInputGetBatteryInformation");
    x->keystroke = (keystroke_t)(void *)GetProcAddress(x->module, "XInputGetKeystroke");
    x->get_ex = (get_state_t)(void *)GetProcAddress(x->module, (LPCSTR)100);
    return x->get && x->set && x->caps;
}

/* ---------------------------------------------------------------- no controller */

static void xinput_absent(const char *dll, int full)
{
    xinput_t x;
    XINPUT_STATE st;
    XINPUT_VIBRATION v = {1000, 2000};
    XINPUT_CAPABILITIES caps;
    XINPUT_BATTERY_INFORMATION bat;
    XINPUT_KEYSTROKE key;
    DWORD i;
    int all = 1;
    printf("-- %s\n", dll);
    CHECK("loads and has GetState, SetState, GetCapabilities", xinput_load(&x, dll));
    if (!x.module || !x.get || !x.set || !x.caps) return;
    CHECK("ordinal 2 is XInputGetState", (void *)GetProcAddress(x.module, (LPCSTR)2) == (void *)x.get);
    for (i = 0; i < XUSER_MAX_COUNT; ++i) all &= x.get(i, &st) == ERROR_DEVICE_NOT_CONNECTED;
    CHECK("GetState of users 0..3 is ERROR_DEVICE_NOT_CONNECTED", all);
    CHECK("GetState of user 4 is ERROR_BAD_ARGUMENTS", x.get(4, &st) == ERROR_BAD_ARGUMENTS);
    CHECK("SetState is ERROR_DEVICE_NOT_CONNECTED", x.set(0, &v) == ERROR_DEVICE_NOT_CONNECTED);
    CHECK("GetCapabilities is ERROR_DEVICE_NOT_CONNECTED", x.caps(0, 0, &caps) == ERROR_DEVICE_NOT_CONNECTED &&
          x.caps(3, XINPUT_FLAG_GAMEPAD, &caps) == ERROR_DEVICE_NOT_CONNECTED);
    CHECK("GetCapabilities with an unknown flag is ERROR_BAD_ARGUMENTS", x.caps(0, 2, &caps) == ERROR_BAD_ARGUMENTS);
    if (!full) {
        CHECK("the 9.1.0 set has no Enable, Keystroke or ordinal 100", !x.enable && !x.keystroke && !x.get_ex);
        return;
    }
    CHECK("has Enable, GetBatteryInformation, GetKeystroke and ordinal 100", x.enable && x.battery && x.keystroke && x.get_ex);
    if (!x.enable || !x.battery || !x.keystroke || !x.get_ex) return;
    CHECK("ordinal 100 (GetStateEx) is ERROR_DEVICE_NOT_CONNECTED", x.get_ex(0, &st) == ERROR_DEVICE_NOT_CONNECTED);
    bat.BatteryType = 0x55;
    CHECK("GetBatteryInformation: not connected, type disconnected",
          x.battery(0, BATTERY_DEVTYPE_GAMEPAD, &bat) == ERROR_DEVICE_NOT_CONNECTED && bat.BatteryType == BATTERY_TYPE_DISCONNECTED);
    CHECK("GetKeystroke of any user is ERROR_DEVICE_NOT_CONNECTED", x.keystroke(XUSER_INDEX_ANY, 0, &key) == ERROR_DEVICE_NOT_CONNECTED);
    CHECK("GetKeystroke with a reserved value is ERROR_BAD_ARGUMENTS", x.keystroke(0, 1, &key) == ERROR_BAD_ARGUMENTS);
    x.enable(FALSE);
    CHECK("disabled, GetState still says not connected", x.get(0, &st) == ERROR_DEVICE_NOT_CONNECTED);
    x.enable(TRUE);
}

/* ---------------------------------------------------------------- DirectInput formats (as programs carry them) */

#define ANY DIDFT_ANYINSTANCE
#define OPT DIDFT_OPTIONAL

static DIOBJECTDATAFORMAT kb_obj[256];
static DIDATAFORMAT kb_format = {sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, 256, 256, kb_obj};

static DIOBJECTDATAFORMAT mouse_obj[] = {
    {&GUID_XAxis, 0, DIDFT_AXIS | ANY, 0},
    {&GUID_YAxis, 4, DIDFT_AXIS | ANY, 0},
    {&GUID_ZAxis, 8, DIDFT_AXIS | ANY | OPT, 0},
    {0, 12, DIDFT_BUTTON | ANY, 0},
    {0, 13, DIDFT_BUTTON | ANY, 0},
    {0, 14, DIDFT_BUTTON | ANY | OPT, 0},
    {0, 15, DIDFT_BUTTON | ANY | OPT, 0},
};
static DIDATAFORMAT mouse_format = {sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, sizeof(DIMOUSESTATE), 7, mouse_obj};

static DIOBJECTDATAFORMAT joy_obj[44];
static DIDATAFORMAT joy_format = {sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_ABSAXIS, sizeof(DIJOYSTATE), 44, joy_obj};

static void make_formats(void)
{
    static const GUID *const axis[8] = {&GUID_XAxis, &GUID_YAxis, &GUID_ZAxis, &GUID_RxAxis, &GUID_RyAxis, &GUID_RzAxis,
                                        &GUID_Slider, &GUID_Slider};
    unsigned i, n = 0;
    for (i = 0; i < 256; ++i) {
        kb_obj[i].pguid = &GUID_Key;
        kb_obj[i].dwOfs = i;
        kb_obj[i].dwType = DIDFT_BUTTON | DIDFT_MAKEINSTANCE(i) | OPT;
    }
    for (i = 0; i < 8; ++i, ++n) {
        joy_obj[n].pguid = axis[i];
        joy_obj[n].dwOfs = 4 * i;
        joy_obj[n].dwType = DIDFT_AXIS | ANY | OPT;
        joy_obj[n].dwFlags = DIDOI_ASPECTPOSITION;
    }
    for (i = 0; i < 4; ++i, ++n) {
        joy_obj[n].pguid = &GUID_POV;
        joy_obj[n].dwOfs = DIJOFS_POV(i);
        joy_obj[n].dwType = DIDFT_POV | ANY | OPT;
    }
    for (i = 0; i < 32; ++i, ++n) {
        joy_obj[n].dwOfs = DIJOFS_BUTTON(i);
        joy_obj[n].dwType = DIDFT_BUTTON | ANY | OPT;
    }
}

typedef struct { int total, mice, keyboards, pads, order_ok; } counts_t;

static BOOL CALLBACK count_w(const DIDEVICEINSTANCEW *d, void *ref)
{
    counts_t *c = ref;
    const DWORD type = d->dwDevType & 0xFF;
    if (c->total == 0) c->order_ok = type == DI8DEVTYPE_MOUSE;
    ++c->total;
    if (type == DI8DEVTYPE_MOUSE) ++c->mice;
    else if (type == DI8DEVTYPE_KEYBOARD) ++c->keyboards;
    else ++c->pads;
    return DIENUM_CONTINUE;
}

static BOOL CALLBACK stop_a(const DIDEVICEINSTANCEA *d, void *ref)
{
    char *name = ref;
    lstrcpynA(name, d->tszProductName, 64);
    return DIENUM_STOP;
}

static BOOL CALLBACK count_obj(const DIDEVICEOBJECTINSTANCEW *o, void *ref)
{
    ++*(int *)ref;
    return DIENUM_CONTINUE;
}

static counts_t count_devices(IDirectInput8W *di, DWORD cls, DWORD flags, HRESULT *hr)
{
    counts_t c = {0, 0, 0, 0, 0};
    *hr = IDirectInput8_EnumDevices(di, cls, count_w, &c, flags);
    return c;
}

static const GUID pad0_guid = {0x5348505Au, 0x4144, 0x0000, {0x80, 0x00, 'S', 'H', 'Z', 'P', 'A', 0}};

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
}

static HWND make_window(void)
{
    WNDCLASSW wc;
    HWND w;
    ZeroMemory(&wc, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = L"ShzPadTest";
    RegisterClassW(&wc);
    w = CreateWindowExW(0, wc.lpszClassName, L"controller test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 320, 240,
                        0, 0, wc.hInstance, 0);
    if (w) { SetForegroundWindow(w); SetFocus(w); pump(); }
    return w;
}

static void send_key(WORD vk, DWORD flags)
{
    INPUT in;
    ZeroMemory(&in, sizeof in);
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = flags;
    SendInput(1, &in, sizeof in);
    pump();
}

static void keyboard_and_mouse(IDirectInput8W *di, HWND w)
{
    IDirectInputDevice8W *kb = 0, *mouse = 0;
    BYTE keys[256];
    DIMOUSESTATE ms;
    DIDEVICEOBJECTDATA data[8];
    DIDEVCAPS caps;
    DIPROPDWORD buffer;
    DIDEVICEOBJECTINSTANCEW info;
    DWORD n;
    int objects = 0, i, down_seen = 0, up_seen = 0;

    CHECK("CreateDevice(GUID_SysKeyboard)", IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, 0) == DI_OK && kb);
    if (!kb) return;
    CHECK("Acquire without a data format is DIERR_INVALIDPARAM", IDirectInputDevice8_Acquire(kb) == (HRESULT)DIERR_INVALIDPARAM);
    CHECK("GetDeviceState before Acquire is DIERR_NOTACQUIRED",
          IDirectInputDevice8_GetDeviceState(kb, sizeof keys, keys) == (HRESULT)DIERR_NOTACQUIRED);
    CHECK("SetDataFormat that requires axes is refused on a keyboard",
          IDirectInputDevice8_SetDataFormat(kb, &mouse_format) == (HRESULT)DIERR_INVALIDPARAM);
    CHECK("SetDataFormat(keyboard)", IDirectInputDevice8_SetDataFormat(kb, &kb_format) == DI_OK);
    CHECK("cooperative level needs one of each pair",
          IDirectInputDevice8_SetCooperativeLevel(kb, w, DISCL_BACKGROUND) == (HRESULT)DIERR_INVALIDPARAM);
    CHECK("foreground cooperation needs a window",
          IDirectInputDevice8_SetCooperativeLevel(kb, 0, DISCL_FOREGROUND | DISCL_NONEXCLUSIVE) == E_HANDLE);
    CHECK("SetCooperativeLevel(background, non-exclusive)",
          IDirectInputDevice8_SetCooperativeLevel(kb, w, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) == DI_OK);
    ZeroMemory(&caps, sizeof caps);
    caps.dwSize = sizeof caps;
    CHECK("keyboard capabilities: attached, a full set of keys",
          IDirectInputDevice8_GetCapabilities(kb, &caps) == DI_OK && (caps.dwFlags & DIDC_ATTACHED) && caps.dwButtons > 100 && !caps.dwAxes);
    CHECK("EnumObjects lists every key", IDirectInputDevice8_EnumObjects(kb, count_obj, &objects, DIDFT_ALL) == DI_OK &&
          (DWORD)objects == caps.dwButtons);
    info.dwSize = sizeof info;
    CHECK("GetObjectInfo of DIK_A by offset", IDirectInputDevice8_GetObjectInfo(kb, &info, DIK_A, DIPH_BYOFFSET) == DI_OK &&
          info.dwOfs == DIK_A && info.tszName[0]);
    CHECK("Acquire", IDirectInputDevice8_Acquire(kb) == DI_OK);
    CHECK("a second Acquire is S_FALSE", IDirectInputDevice8_Acquire(kb) == S_FALSE);
    CHECK("Poll", IDirectInputDevice8_Poll(kb) == DI_OK);
    CHECK("GetDeviceState with a wrong size is DIERR_INVALIDPARAM",
          IDirectInputDevice8_GetDeviceState(kb, 100, keys) == (HRESULT)DIERR_INVALIDPARAM);
    n = 8;
    CHECK("GetDeviceData without a buffer is DIERR_NOTBUFFERED",
          IDirectInputDevice8_GetDeviceData(kb, sizeof data[0], data, &n, 0) == (HRESULT)DIERR_NOTBUFFERED);
    IDirectInputDevice8_Unacquire(kb);
    buffer.diph.dwSize = sizeof buffer;
    buffer.diph.dwHeaderSize = sizeof buffer.diph;
    buffer.diph.dwObj = 0;
    buffer.diph.dwHow = DIPH_DEVICE;
    buffer.dwData = 16;
    CHECK("SetProperty(DIPROP_BUFFERSIZE)", IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &buffer.diph) == DI_OK);
    CHECK("Acquire again", IDirectInputDevice8_Acquire(kb) == DI_OK);
    if (w && GetForegroundWindow() == w) {
        send_key('A', 0);
        CHECK("an injected A reads as DIK_A down",
              IDirectInputDevice8_GetDeviceState(kb, sizeof keys, keys) == DI_OK && (keys[DIK_A] & 0x80) && !(keys[DIK_B] & 0x80));
        send_key('A', KEYEVENTF_KEYUP);
        CHECK("and up again", IDirectInputDevice8_GetDeviceState(kb, sizeof keys, keys) == DI_OK && !(keys[DIK_A] & 0x80));
        n = 8;
        if (IDirectInputDevice8_GetDeviceData(kb, sizeof data[0], data, &n, 0) == DI_OK)
            for (i = 0; i < (int)n; ++i)
                if (data[i].dwOfs == DIK_A) { if (data[i].dwData & 0x80) down_seen = 1; else if (down_seen) up_seen = 1; }
        CHECK("the buffered data has the press and then the release", down_seen && up_seen);
    } else
        printf("SKIP: no foreground window, injected keys not checked\n");
    CHECK("Unacquire, then GetDeviceState is DIERR_NOTACQUIRED", IDirectInputDevice8_Unacquire(kb) == DI_OK &&
          IDirectInputDevice8_GetDeviceState(kb, sizeof keys, keys) == (HRESULT)DIERR_NOTACQUIRED);
    CHECK("Release frees the keyboard", IDirectInputDevice8_Release(kb) == 0);

    CHECK("CreateDevice(GUID_SysMouse)", IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, 0) == DI_OK && mouse);
    if (!mouse) return;
    CHECK("SetDataFormat(mouse)", IDirectInputDevice8_SetDataFormat(mouse, &mouse_format) == DI_OK);
    caps.dwSize = sizeof caps;
    CHECK("mouse capabilities: three axes, five buttons",
          IDirectInputDevice8_GetCapabilities(mouse, &caps) == DI_OK && caps.dwAxes == 3 && caps.dwButtons == 5);
    if (w) SetCursorPos(100, 100);
    CHECK("mouse Acquire", IDirectInputDevice8_Acquire(mouse) == DI_OK);
    CHECK("mouse GetDeviceState", IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms) == DI_OK);
    if (w && GetForegroundWindow() == w) {
        SetCursorPos(130, 90);
        pump();
        CHECK("moving the pointer reads as relative motion",
              IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms) == DI_OK && ms.lX == 30 && ms.lY == -10);
        CHECK("and is consumed by the read",
              IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms) == DI_OK && !ms.lX && !ms.lY);
    }
    IDirectInputDevice8_Release(mouse);
}

typedef HRESULT (WINAPI *get_class_t)(REFCLSID, REFIID, void **);

static void directinput_absent(HWND w)
{
    IDirectInput8W *di = 0;
    IDirectInput8A *dia = 0;
    IDirectInputDevice8W *dev = 0;
    IClassFactory *factory = 0;
    HINSTANCE self = GetModuleHandleW(0);
    HMODULE module;
    get_class_t get_class;
    counts_t c;
    HRESULT hr;
    char name[64] = "";

    printf("-- dinput8.dll\n");
    CHECK("DirectInput8Create with an old version is DIERR_BETADIRECTINPUTVERSION",
          DirectInput8Create(self, 0x0700, &IID_IDirectInput8W, (void **)&di, 0) == (HRESULT)DIERR_BETADIRECTINPUTVERSION && !di);
    CHECK("DirectInput8Create without an instance is DIERR_INVALIDPARAM",
          DirectInput8Create(0, DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, 0) == (HRESULT)DIERR_INVALIDPARAM);
    CHECK("DirectInput8Create (W)", DirectInput8Create(self, DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, 0) == DI_OK && di);
    CHECK("DirectInput8Create (A)", DirectInput8Create(self, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&dia, 0) == DI_OK && dia);
    if (!di || !dia) return;
    c = count_devices(di, DI8DEVCLASS_GAMECTRL, DIEDFL_ATTACHEDONLY, &hr);
    CHECK("no game controllers are enumerated", hr == DI_OK && c.total == 0);
    c = count_devices(di, DI8DEVCLASS_ALL, 0, &hr);
    CHECK("all devices: the mouse, then the keyboard", hr == DI_OK && c.total == 2 && c.mice == 1 && c.keyboards == 1 && c.order_ok);
    c = count_devices(di, DI8DEVTYPE_KEYBOARD, 0, &hr);
    CHECK("enumeration by device type", hr == DI_OK && c.total == 1 && c.keyboards == 1);
    c = count_devices(di, DI8DEVCLASS_ALL, DIEDFL_FORCEFEEDBACK, &hr);
    CHECK("no force-feedback devices", hr == DI_OK && c.total == 0);
    CHECK("the A interface enumerates with A strings",
          IDirectInput8_EnumDevices(dia, DI8DEVCLASS_KEYBOARD, stop_a, name, 0) == DI_OK && !lstrcmpA(name, "Keyboard"));
    CHECK("GetDeviceStatus(keyboard) is DI_OK", IDirectInput8_GetDeviceStatus(di, &GUID_SysKeyboard) == DI_OK);
    CHECK("GetDeviceStatus(empty controller slot) is DI_NOTATTACHED", IDirectInput8_GetDeviceStatus(di, &pad0_guid) == DI_NOTATTACHED);
    CHECK("CreateDevice(empty controller slot) is DIERR_DEVICENOTREG",
          IDirectInput8_CreateDevice(di, &pad0_guid, &dev, 0) == (HRESULT)DIERR_DEVICENOTREG && !dev);
    CHECK("CreateDevice(GUID_Joystick) is DIERR_DEVICENOTREG",
          IDirectInput8_CreateDevice(di, &GUID_Joystick, &dev, 0) == (HRESULT)DIERR_DEVICENOTREG && !dev);
    keyboard_and_mouse(di, w);
    CHECK("Release frees both interfaces", IDirectInput8_Release(di) == 0 && IDirectInput8_Release(dia) == 0);

    module = GetModuleHandleW(L"dinput8.dll");
    get_class = module ? (get_class_t)(void *)GetProcAddress(module, "DllGetClassObject") : 0;
    di = 0;
    CHECK("the class factory creates IDirectInput8",
          get_class && get_class(&CLSID_DirectInput8, &IID_IClassFactory, (void **)&factory) == S_OK &&
          IClassFactory_CreateInstance(factory, 0, &IID_IDirectInput8W, (void **)&di) == S_OK && di &&
          IDirectInput8_Initialize(di, self, DIRECTINPUT_VERSION) == DI_OK);
    if (di) IDirectInput8_Release(di);
}

static void joy_absent(void)
{
    JOYINFOEX ex;
    JOYINFO info;
    JOYCAPSW cw;
    JOYCAPSA ca;
    UINT i;
    int all = 1;
    printf("-- winmm joy*\n");
    CHECK("joyGetNumDevs counts 16 ids", joyGetNumDevs() == 16);
    for (i = 0; i < 4; ++i) {
        ZeroMemory(&ex, sizeof ex);
        ex.dwSize = sizeof ex;
        ex.dwFlags = JOY_RETURNALL;
        all &= joyGetPosEx(i, &ex) == JOYERR_UNPLUGGED && joyGetPos(i, &info) == JOYERR_UNPLUGGED;
    }
    CHECK("joyGetPos and joyGetPosEx of ids 0..3 are JOYERR_UNPLUGGED", all);
    CHECK("an id out of range is JOYERR_PARMS", joyGetPosEx(16, &ex) == JOYERR_PARMS && joyGetPos(16, &info) == JOYERR_PARMS);
    CHECK("joyGetPos(NULL) is MMSYSERR_INVALPARAM", joyGetPos(0, 0) == MMSYSERR_INVALPARAM && joyGetPosEx(0, 0) == MMSYSERR_INVALPARAM);
    ex.dwSize = 4;
    CHECK("joyGetPosEx with a wrong dwSize is JOYERR_PARMS", joyGetPosEx(0, &ex) == JOYERR_PARMS);
    CHECK("joyGetDevCaps of an empty id fails", joyGetDevCapsW(0, &cw, sizeof cw) == JOYERR_PARMS &&
          joyGetDevCapsA(0, &ca, sizeof ca) == JOYERR_PARMS);
    CHECK("joyGetDevCaps of id 99 is MMSYSERR_NODRIVER", joyGetDevCapsW(99, &cw, sizeof cw) == MMSYSERR_NODRIVER);
    CHECK("joySetCapture on an empty id is JOYERR_UNPLUGGED", joySetCapture(GetDesktopWindow(), 0, 100, FALSE) == JOYERR_UNPLUGGED);
}

/* ---------------------------------------------------------------- "pad": report what a controller does */

typedef struct { IDirectInputDevice8W *dev; DIJOYSTATE last; int valid; } pad_di_t;

static BOOL CALLBACK open_first(const DIDEVICEINSTANCEW *d, void *ref)
{
    *(GUID *)ref = d->guidInstance;
    return DIENUM_STOP;
}

static void watch_dinput(IDirectInput8W *di, pad_di_t *p, HWND w)
{
    DIJOYSTATE st;
    unsigned b, i;
    if (!di) return;
    if (!p->dev) {
        GUID guid = {0, 0, 0, {0}};
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, open_first, &guid, DIEDFL_ATTACHEDONLY);
        if (!guid.Data1 || IDirectInput8_CreateDevice(di, &guid, &p->dev, 0) != DI_OK) return;
        if (IDirectInputDevice8_SetDataFormat(p->dev, &joy_format) != DI_OK ||
            IDirectInputDevice8_SetCooperativeLevel(p->dev, w, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) != DI_OK ||
            IDirectInputDevice8_Acquire(p->dev) != DI_OK) {
            printf("PAD: dinput open failed\n");
            IDirectInputDevice8_Release(p->dev);
            p->dev = 0;
            return;
        }
        printf("PAD: dinput acquired\n");
        p->valid = 0;
    }
    if (IDirectInputDevice8_Poll(p->dev) != DI_OK || IDirectInputDevice8_GetDeviceState(p->dev, sizeof st, &st) != DI_OK) {
        printf("PAD: dinput lost\n");
        IDirectInputDevice8_Release(p->dev);
        p->dev = 0;
        return;
    }
    if (p->valid && !memcmp(&st, &p->last, sizeof st)) return;
    p->last = st;
    p->valid = 1;
    for (b = 0, i = 0; i < 32; ++i)
        if (st.rgbButtons[i] & 0x80) b |= 1u << i;
    printf("PAD: dinput x=%d y=%d z=%d rx=%d ry=%d pov=%d buttons=0x%x\n", (int)st.lX, (int)st.lY, (int)st.lZ, (int)st.lRx,
           (int)st.lRy, (int)st.rgdwPOV[0], b);
}

static void watch_joy(JOYINFOEX *last, int *valid)
{
    JOYINFOEX ex;
    ZeroMemory(&ex, sizeof ex);
    ex.dwSize = sizeof ex;
    ex.dwFlags = JOY_RETURNALL;
    if (joyGetPosEx(0, &ex) != JOYERR_NOERROR) { *valid = 0; return; }
    if (*valid && !memcmp(&ex, last, sizeof ex)) return;
    *last = ex;
    *valid = 1;
    printf("PAD: winmm x=%u y=%u z=%u r=%u u=%u pov=%u buttons=0x%x\n", (unsigned)ex.dwXpos, (unsigned)ex.dwYpos,
           (unsigned)ex.dwZpos, (unsigned)ex.dwRpos, (unsigned)ex.dwUpos, (unsigned)ex.dwPOV, (unsigned)ex.dwButtons);
}

static int watch_pads(void)
{
    xinput_t x;
    IDirectInput8W *di = 0;
    pad_di_t pdi;
    JOYINFOEX joy_last;
    XINPUT_STATE last[XUSER_MAX_COUNT];
    int connected[XUSER_MAX_COUNT] = {0, 0, 0, 0}, joy_valid = 0, rumbled = 0, events = 0;
    HWND w = make_window();
    ULONGLONG start;

    ZeroMemory(&pdi, sizeof pdi);
    ZeroMemory(last, sizeof last);
    if (!xinput_load(&x, "xinput1_4.dll") || !x.keystroke) { printf("PAD: xinput1_4.dll did not load\n"); return 1; }
    DirectInput8Create(GetModuleHandleW(0), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, 0);
    printf("PAD: ready foreground=%d\n", w && GetForegroundWindow() == w);
    start = GetTickCount64();
    while (GetTickCount64() - start < 20000) {
        DWORD i;
        XINPUT_KEYSTROKE key;
        pump();
        for (i = 0; i < XUSER_MAX_COUNT; ++i) {
            XINPUT_STATE st;
            const DWORD r = x.get(i, &st);
            const XINPUT_GAMEPAD *g = &st.Gamepad;
            if (r != ERROR_SUCCESS) {
                if (connected[i]) { printf("PAD: disconnected slot=%u\n", (unsigned)i); connected[i] = 0; ++events; }
                continue;
            }
            if (connected[i] && !memcmp(g, &last[i].Gamepad, sizeof *g)) continue;
            if (!connected[i]) {
                XINPUT_CAPABILITIES caps;
                XINPUT_BATTERY_INFORMATION bat = {0, 0};
                ZeroMemory(&caps, sizeof caps);
                x.caps(i, 0, &caps);
                x.battery(i, BATTERY_DEVTYPE_GAMEPAD, &bat);
                printf("PAD: connected slot=%u subtype=%u ffb=%u battery=%u\n", (unsigned)i, caps.SubType,
                       (caps.Flags & XINPUT_CAPS_FFB_SUPPORTED) != 0, bat.BatteryType);
            }
            printf("PAD: state slot=%u packet=%u buttons=0x%04x lt=%u rt=%u lx=%d ly=%d rx=%d ry=%d\n", (unsigned)i,
                   (unsigned)st.dwPacketNumber, g->wButtons, g->bLeftTrigger, g->bRightTrigger, g->sThumbLX, g->sThumbLY,
                   g->sThumbRX, g->sThumbRY);
            ++events;
            if (!rumbled && (g->wButtons & XINPUT_GAMEPAD_A) && !(connected[i] && (last[i].Gamepad.wButtons & XINPUT_GAMEPAD_A))) {
                XINPUT_VIBRATION v = {30000, 50000};
                const DWORD rc = x.set(0, &v);
                rumbled = 1;
                printf("PAD: rumble slot=0 low=30000 high=50000 rc=%u\n", (unsigned)rc);
            }
            connected[i] = 1;
            last[i] = st;
        }
        while (x.keystroke(XUSER_INDEX_ANY, 0, &key) == ERROR_SUCCESS)
            printf("PAD: key slot=%u vk=0x%x flags=%u\n", key.UserIndex, key.VirtualKey, key.Flags);
        watch_dinput(di, &pdi, w);
        watch_joy(&joy_last, &joy_valid);
        Sleep(10);
    }
    printf("PAD: done events=%d\n", events);
    if (pdi.dev) IDirectInputDevice8_Release(pdi.dev);
    if (di) IDirectInput8_Release(di);
    if (w) DestroyWindow(w);
    return 0;
}

int main(int argc, char **argv)
{
    int i;
    HWND w;
    make_formats();
    for (i = 1; i < argc; ++i)
        if (!lstrcmpiA(argv[i], "pad")) return watch_pads();
    xinput_absent("xinput1_4.dll", 1);
    xinput_absent("xinput1_3.dll", 1);
    xinput_absent("xinput9_1_0.dll", 0);
    joy_absent();
    w = make_window();
    directinput_absent(w);
    if (w) DestroyWindow(w);
    return u_finish("t_xinput");
}
