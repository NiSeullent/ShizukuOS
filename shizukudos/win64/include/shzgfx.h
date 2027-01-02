/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 <-> user-mode ABI of the Win32 GUI subsystem (kernel64/gfx_*.c, win64/dlls/user32, win64/dlls/gdi32).
 *
 * This header is included by BOTH the freestanding kernel and the mingw-w64 user-mode DLLs, so it uses only fixed-width
 * integer types. Syscall numbers live in kernel64/ntsys.h (SYSCALL_LIST_GRAPHICS); the user-mode stubs are generated
 * from that list into ntdll as NtUser and NtGdi exports. Every structure here is passed by pointer to a system call
 * (pointers inside structures are user-space virtual addresses carried as uint64_t).
 *
 * The GUI stack needs a display device (QEMU `-vga std`, Bochs VBE). The Supervisor profile has none, so on it every
 * call fails with STATUS_NO_SUCH_DEVICE (0xC000000E) and user-mode programs report that they cannot show a window.
 */
#ifndef SHZ_GFX_ABI_H
#define SHZ_GFX_ABI_H
#include <stdint.h>
#include "shztheme.h"
#define SHZ_CURSOR_PIXELS 64            /* the largest cursor the window manager shows, pixels a side */

/* ---- display ---- */
typedef struct {
    uint32_t size;                      /* sizeof(shz_display_info_t), filled in by the caller */
    uint32_t flags;                     /* bit 0: the framebuffer is live; SHZ_DISP_FLAG_PARAVIRT */
    uint32_t width, height, bpp, pitch; /* pitch in bytes; pixels are 0x00RRGGBB dwords */
    uint32_t bga_version;               /* Bochs VBE dispi ID register (0xB0C0..0xB0C5); 0 on virtio-gpu */
    uint32_t desktop_rgb;               /* solid desktop colour drawn where no window covers the screen (0x00RRGGBB) */
    uint64_t lfb_pa;                    /* guest-physical address of the linear framebuffer (BAR 0); 0 on virtio-gpu */
} shz_display_info_t;
#define SHZ_DISP_FLAG_PARAVIRT 2u       /* virtio-gpu: host-side scanout resource, no linear framebuffer (see shzgpu.h) */
#define SHZ_DISP_QUERY 0                /* initialise the display on first use, return the info */
#define SHZ_DISP_TESTPATTERN 1          /* draw the kernel test pattern (see gfx_fb.c) and present it, bypassing the compositor */
#define SHZ_DISP_RECOMPOSE 2            /* redraw the whole screen from the window tree (undoes the test pattern) */
/* Runtime display modes (NtUserQueryDisplay with a shz_display_mode_t, kernel64/gfx_mode.c). A mode is the desktop
 * size plus the picture's rotation on the panel (0..3 = DMDO_DEFAULT/90/180/270). */
#define SHZ_DISP_ENUMMODE 3             /* in: index (or SHZ_MODE_CURRENT / SHZ_MODE_REGISTRY); out: width, height, rotate */
#define SHZ_DISP_SETMODE 4              /* in: width, height, rotate, flags */
#define SHZ_MODE_CURRENT 0xffffffffu
#define SHZ_MODE_REGISTRY 0xfffffffeu
#define SHZ_MODE_TEST 0x1u              /* only say whether the mode can be set */
#define SHZ_MODE_PERSIST 0x2u           /* this is the mode to come back to (in memory; not saved across restarts) */
#define SHZ_MODE_TEMPORARY 0x4u         /* undone when the calling process ends (full-screen games) */
#define SHZ_MODE_RESTORE 0x8u           /* go back to the persistent mode; width/height/rotate are ignored */
typedef struct {
    uint32_t size;                      /* sizeof(shz_display_mode_t), set by the caller */
    uint32_t index, width, height, rotate, flags;
} shz_display_mode_t;
#define SHZ_DESKTOP_RGB 0x00008080u

/* ---- geometry / message layouts (identical to the Windows x64 RECT, POINT and MSG) ---- */
typedef struct { int32_t left, top, right, bottom; } shz_rect_t;
typedef struct { int32_t x, y; } shz_point_t;
typedef struct {
    uint64_t hwnd;
    uint32_t message, pad0;
    uint64_t wparam;
    int64_t lparam;
    uint32_t time;
    shz_point_t pt;
    uint32_t pad1;
} shz_msg_t;

/* ---- non-client metrics: ONE definition used by the kernel compositor and by user32 (AdjustWindowRectEx,
 *      GetSystemMetrics). Sizing frame 4, dialog frame 3, border 1, caption 28, client edge 2. The frame is drawn flat:
 *      a caption with three round buttons on the left and rounded corners (not when maximised). No menu bar exists in
 *      this system, so no menu height is ever added. ---- */
#define SHZ_WS_POPUP 0x80000000u
#define SHZ_WS_CHILD 0x40000000u
#define SHZ_WS_MINIMIZE 0x20000000u
#define SHZ_WS_VISIBLE 0x10000000u
#define SHZ_WS_DISABLED 0x08000000u
#define SHZ_WS_MAXIMIZE 0x01000000u
#define SHZ_WS_CAPTION 0x00c00000u
#define SHZ_WS_BORDER 0x00800000u
#define SHZ_WS_DLGFRAME 0x00400000u
#define SHZ_WS_THICKFRAME 0x00040000u
#define SHZ_WS_EX_DLGMODALFRAME 0x00000001u
#define SHZ_WS_EX_TOPMOST 0x00000008u
#define SHZ_WS_EX_CLIENTEDGE 0x00000200u
#define SHZ_WS_EX_TOOLWINDOW 0x00000080u
#define SHZ_WS_EX_NOACTIVATE 0x08000000u
#define SHZ_CAPTION_H 28
#define SHZ_WS_SYSMENU 0x00080000u
#define SHZ_WS_MINIMIZEBOX 0x00020000u
#define SHZ_WS_MAXIMIZEBOX 0x00010000u
/* caption buttons: by default 12 px dots, centres 20 px apart, the first 14 px right of the frame. A theme (shztheme.h)
 * can put them on the right and make them wider (shz_capbtn_geom). */
#define SHZ_CAPBTN_D 12
#define SHZ_CAPBTN_FIRST 14
#define SHZ_CAPBTN_STEP 20
#define SHZ_CAPBTN_CLOSE 1
#define SHZ_CAPBTN_MINIMIZE 2
#define SHZ_CAPBTN_ZOOM 3
#define SHZ_CORNER_R 9                  /* radius of a captioned top-level window's corners */
static inline void shz_nc_insets(uint32_t style, uint32_t exstyle, int32_t *l, int32_t *t, int32_t *r, int32_t *b)
{
    int32_t frame = 0, cap = 0, edge = (exstyle & SHZ_WS_EX_CLIENTEDGE) ? 2 : 0;
    if (style & SHZ_WS_THICKFRAME) frame = 4;
    else if ((style & SHZ_WS_DLGFRAME) || (exstyle & SHZ_WS_EX_DLGMODALFRAME)) frame = 3;
    else if (style & SHZ_WS_BORDER) frame = 1;
    if ((style & SHZ_WS_CAPTION) == SHZ_WS_CAPTION) cap = SHZ_CAPTION_H;
    *l = *r = *b = frame + edge;
    *t = frame + cap + edge;
}

static inline int32_t shz_frame_w(uint32_t style, uint32_t exstyle)
{
    if (style & SHZ_WS_THICKFRAME) return 4;
    if ((style & SHZ_WS_DLGFRAME) || (exstyle & SHZ_WS_EX_DLGMODALFRAME)) return 3;
    return (style & SHZ_WS_BORDER) ? 1 : 0;
}
/* 1 if the window has caption button n (SHZ_CAPBTN_*); a disabled one is drawn grey but does nothing. */
static inline int shz_capbtn_enabled(uint32_t style, uint32_t exstyle, int n)
{
    if ((style & SHZ_WS_CAPTION) != SHZ_WS_CAPTION || !(style & SHZ_WS_SYSMENU)) return 0;
    if (n == SHZ_CAPBTN_CLOSE) return 1;
    if (exstyle & SHZ_WS_EX_TOOLWINDOW) return 0;
    if (n == SHZ_CAPBTN_MINIMIZE) return (style & SHZ_WS_MINIMIZEBOX) != 0;
    return n == SHZ_CAPBTN_ZOOM && (style & SHZ_WS_MAXIMIZEBOX) != 0;
}
/* Sizes of one button style: drawn diameter (width of a flat button), centre distance, first centre from the edge. */
typedef struct { int32_t d, step, first; } shz_capgeom_t;

static inline shz_capgeom_t shz_capbtn_geom(uint32_t button_style)
{
    const shz_capgeom_t dots = { SHZ_CAPBTN_D, SHZ_CAPBTN_STEP, SHZ_CAPBTN_FIRST };
    const shz_capgeom_t flat = { 34, 36, 20 }, round = { 20, 28, 18 };
    return button_style == SHZ_BTN_FLAT ? flat : button_style == SHZ_BTN_ROUND ? round : dots;
}

/* Centre of button n, from the window's left edge. On the left the order is close, minimize, zoom; on the right it is
 * minimize, zoom, close. */
static inline int32_t shz_capbtn_cx(int n, uint32_t style, uint32_t exstyle, int32_t win_w, uint32_t side,
                                    uint32_t button_style)
{
    const shz_capgeom_t g = shz_capbtn_geom(button_style);
    const int32_t f = shz_frame_w(style, exstyle);
    const int slot = n == SHZ_CAPBTN_CLOSE ? 0 : n == SHZ_CAPBTN_ZOOM ? 1 : 2;
    return side == SHZ_BTN_RIGHT ? win_w - f - g.first - slot * g.step : f + g.first + (n - 1) * g.step;
}

/* Which enabled button is at (x, y), measured from the window's top left corner; 0 = none. */
static inline int shz_capbtn_at(uint32_t style, uint32_t exstyle, int32_t x, int32_t y, int32_t win_w, uint32_t side,
                                uint32_t button_style)
{
    const shz_capgeom_t g = shz_capbtn_geom(button_style);
    const int32_t f = shz_frame_w(style, exstyle), cy = f + SHZ_CAPTION_H / 2;
    const int32_t half = g.step < SHZ_CAPTION_H ? g.step / 2 : SHZ_CAPTION_H / 2;
    int n;
    for (n = SHZ_CAPBTN_CLOSE; n <= SHZ_CAPBTN_ZOOM; ++n) {
        const int32_t cx = shz_capbtn_cx(n, style, exstyle, win_w, side, button_style);
        if (x >= cx - g.step / 2 && x < cx + g.step / 2 && y >= cy - half && y < cy + half)
            return shz_capbtn_enabled(style, exstyle, n) ? n : 0;
    }
    return 0;
}

/* ---- callback record: the kernel never calls a window procedure. A thread inside GetMessage/PeekMessage/SendMessage
 *      that has to service a message sent to one of its windows gets one of these back and runs the procedure itself in
 *      user mode (user32), then reports the result with NtUserReplyMessage(id, result). ---- */
typedef struct {
    uint64_t id;                        /* request id for NtUserReplyMessage */
    uint64_t hwnd;
    uint32_t message, pad;
    uint64_t wparam;
    int64_t lparam;
    uint64_t wndproc;                   /* window procedure to call (user address) */
} shz_callback_t;

/* ---- classes: NtUserClassOp ---- */
#define SHZ_CLASS_REGISTER 1            /* name/name_len + fields below -> atom */
#define SHZ_CLASS_UNREGISTER 2          /* name or atom, hinstance */
#define SHZ_CLASS_LOOKUP 3              /* name or atom, hinstance -> all fields (GetClassInfo) */
#define SHZ_CLASS_GETLONG 4             /* hwnd + index (a GCL_ or GCLP_ constant, or >= 0 for extra bytes) -> value */
#define SHZ_CLASS_SETLONG 5             /* hwnd + index + value -> previous value */
#define SHZ_CLASS_GETNAME 6             /* hwnd -> name in buf, name_len */
typedef struct {
    uint32_t op, flags;
    uint64_t hwnd;
    uint64_t name;                      /* UTF-16, not NUL terminated */
    uint32_t name_len;                  /* UTF-16 units */
    uint32_t atom;                      /* in: atom when name == 0; out: registered/found atom */
    uint32_t style;
    int32_t cb_cls, cb_wnd;
    uint32_t pad;
    uint64_t wndproc, hinstance, hicon, hcursor, hbrbackground, menu_name, hicon_sm;
    int64_t index;
    uint64_t value;
    uint64_t buf;                       /* GETNAME: output buffer (UTF-16) */
    uint32_t buf_len;                   /* capacity in units; out: units written */
    uint32_t pad2;
} shz_classop_t;

/* ---- windows: NtUserCreateWindow ---- */
typedef struct {
    uint64_t class_name;                /* UTF-16, or 0 to use class_atom */
    uint32_t class_name_len, class_atom;
    uint64_t title;
    uint32_t title_len, pad;
    uint32_t style, exstyle;
    int32_t x, y, w, h;
    uint64_t parent, id, hinstance, param;
    uint64_t hwnd_out;
    uint64_t wndproc_out;               /* the class window procedure the window starts with */
} shz_createdef_t;

/* NtUserWindowQuery / NtUserWindowSet */
typedef struct {
    uint64_t hwnd;
    uint32_t what;
    int32_t index;
    uint64_t v0, v1;                    /* query: results; set: v0 = new value, v1 = previous value */
    shz_rect_t rect;
    uint64_t buf;
    uint32_t buf_len;
    uint32_t pad;
} shz_wnd_t;
enum {
    SHZ_WQ_EXISTS = 1, SHZ_WQ_RECT, SHZ_WQ_CLIENT, SHZ_WQ_CLIENT_ORG, SHZ_WQ_STYLE, SHZ_WQ_EXSTYLE, SHZ_WQ_ID,
    SHZ_WQ_USERDATA, SHZ_WQ_WNDPROC, SHZ_WQ_HINSTANCE, SHZ_WQ_PARENT, SHZ_WQ_OWNER, SHZ_WQ_THREAD, SHZ_WQ_TEXT,
    SHZ_WQ_CLASSNAME, SHZ_WQ_CLASS_ATOM, SHZ_WQ_VISIBLE, SHZ_WQ_ENABLED, SHZ_WQ_EXTRA, SHZ_WQ_GW, SHZ_WQ_ANCESTOR,
    SHZ_WQ_ISCHILD, SHZ_WQ_POS, SHZ_WQ_DESKTOP, SHZ_WQ_RESTORE,
    SHZ_WQ_SHELL                         /* shared shell HWND, or zero; hwnd is ignored */
};
enum {
    SHZ_WS_SET_STYLE = 1, SHZ_WS_SET_EXSTYLE, SHZ_WS_SET_ID, SHZ_WS_SET_USERDATA, SHZ_WS_SET_WNDPROC,
    SHZ_WS_SET_HINSTANCE, SHZ_WS_SET_EXTRA, SHZ_WS_SET_TEXT, SHZ_WS_SET_PARENT, SHZ_WS_SET_ENABLED, SHZ_WS_SET_OWNER,
    SHZ_WS_SET_SHELL                     /* register one caller-owned, unowned top-level window */
};

/* NtUserSetWindowPos (SWP_* values are the Windows ones) */
typedef struct {
    uint64_t hwnd, insert_after;        /* insert_after: 0 top, 1 bottom, -1 topmost, -2 no-topmost, or a sibling hwnd */
    int32_t x, y, cx, cy;
    uint32_t flags, pad;
    uint32_t changed;                   /* out: SHZ_POS_MOVED | SHZ_POS_SIZED | SHZ_POS_ZORDER | SHZ_POS_SHOWN | HIDDEN */
    uint32_t pad2;
    shz_rect_t new_rect;                /* out: window rect in parent coordinates */
    uint64_t prev_active;               /* out: window that lost activation (0 if none) */
} shz_setpos_t;
#define SHZ_POS_MOVED 1u
#define SHZ_POS_SIZED 2u
#define SHZ_POS_ZORDER 4u
#define SHZ_POS_SHOWN 8u
#define SHZ_POS_HIDDEN 0x10u
/* private SetWindowPos flag: resizing keeps the maximised/minimised state (user32 fitting a maximised window to the work area) */
#define SHZ_SWP_KEEPSTATE 0x80000000u
/* private SetWindowPos flag: the move or resize is animated (snapping) */
#define SHZ_SWP_ANIMATE 0x40000000u

/* NtUserShowWindow */
typedef struct {
    uint64_t hwnd;
    uint32_t cmd, flags;
    uint32_t was_visible, activated;    /* out */
    uint64_t prev_active;               /* out */
} shz_show_t;

/* ---- messages ---- */
#define SHZ_GM_WAIT 0x80000000u         /* NtUserGetMessage flag (above the PM_QS_* bits 16..26): block until something can be returned */
#define SHZ_GM_RES_NONE 0
#define SHZ_GM_RES_MESSAGE 1
#define SHZ_GM_RES_CALLBACK 2
typedef struct {
    uint64_t hwnd;                      /* filter (0 = any window of the thread plus thread messages) */
    uint32_t min, max;
    uint32_t flags;                     /* PM_REMOVE (1) | PM_QS_* | SHZ_GM_WAIT */
    uint32_t result;                    /* out: SHZ_GM_RES_* */
    shz_msg_t msg;                      /* out */
    shz_callback_t cb;                  /* out */
} shz_getmsg_t;

typedef struct {
    uint64_t id;                        /* 0 = new request; else continue waiting for that request after servicing a callback */
    uint64_t hwnd;
    uint32_t message, flags;
    uint64_t wparam;
    int64_t lparam;
    uint32_t timeout_ms;                /* 0 = wait forever */
    uint32_t result_kind;               /* out: see SHZ_SEND_* */
    int64_t result;                     /* out: the window procedure's result */
    uint64_t wndproc;                   /* out (SHZ_SEND_SAME_THREAD): call this procedure yourself */
    shz_callback_t cb;                  /* out (SHZ_SEND_CALLBACK): service this, then call again with id set */
    uint64_t cookie;                    /* in with SHZ_SENDF_CALLBACK: handed back in SHZ_WM_SENDCB */
} shz_send_t;
#define SHZ_SENDF_NOWAIT 1u             /* flags: queue the message and return SHZ_SEND_DONE at once (SendNotifyMessage) */
#define SHZ_SENDF_CALLBACK 2u           /* with NOWAIT: when the receiver replies, post SHZ_WM_SENDCB(wParam = cookie, lParam =
                                           result) as a thread message to the sender (SendMessageCallback) */
/* Private messages user32 posts or receives and consumes inside GetMessage/PeekMessage (never dispatched): */
#define SHZ_WM_SENDCB 0x03FEu           /* thread message: a SendMessageCallback completed */
#define SHZ_WM_ASYNCSHOW 0x03FDu        /* to a window: ShowWindowAsync(hwnd, wParam) */
#define SHZ_WM_ASYNCPOS 0x03FBu          /* to a window of another process: SetWindowPos(hwnd, ...) run by its owner;
                                           wParam = x | y << 16 | cx << 32 | cy << 48 (int16 each), lParam = flags |
                                           (uint32)hwndInsertAfter << 32 */
#define SHZ_WM_WINEVENT 0x03FCu         /* thread message: an out-of-context WinEvent (wParam = user32 record) */
#define SHZ_SEND_DONE 0
#define SHZ_SEND_SAME_THREAD 1          /* the window belongs to the calling thread: run the procedure in user mode */
#define SHZ_SEND_CALLBACK 2
#define SHZ_SEND_TIMEOUT 3
#define SHZ_SEND_FAILED 4               /* target thread died */

/* NtUserThreadOp */
/* QUEUESTATUS: a = QS_* mask -> out0 = pending flags & mask, out1 = milliseconds until the next timer is due (0xFFFFFFFF: none).
 * QUEUEEVENT: out0 = a handle (valid in this process) of a manual-reset event that is signalled exactly while the calling
 * thread's queue has anything to retrieve (sent/posted messages, WM_QUIT, an update region, ...). Timers do not signal it: they
 * are time-based, so waiters combine it with the out1 delay above (user32's MsgWaitForMultipleObjectsEx does). */
enum { SHZ_TOP_POSTQUIT = 1, SHZ_TOP_POSTTHREAD, SHZ_TOP_QUEUESTATUS, SHZ_TOP_INSEND, SHZ_TOP_QUEUEEVENT, SHZ_TOP_STATS };
/* STATS (diagnostics, used by the leak tests): out0 = live windows (desktop excluded) | classes << 16 | queues << 32 | pending sends << 48;
 * out1 = pages held by window surfaces and the back buffer | free physical pages << 32. */
typedef struct {
    uint32_t op, pad;
    uint64_t a, b, c, d;
    uint64_t out0, out1;
} shz_threadop_t;

/* NtUserTimer */
enum { SHZ_TIMER_SET = 1, SHZ_TIMER_KILL };
typedef struct {
    uint32_t op, elapse;
    uint64_t hwnd, id, proc;
    uint64_t out_id;
} shz_timer_t;

/* NtUserInvalidate: flags */
#define SHZ_INV_VALIDATE 1u             /* remove instead of add */
#define SHZ_INV_ERASE 2u
#define SHZ_INV_CHILDREN 4u
typedef struct {
    uint64_t hwnd;
    uint32_t flags, nrects;             /* nrects == 0: the whole client area */
    uint64_t rects;                     /* user pointer to shz_rect_t[nrects], client coordinates */
} shz_inval_t;

/* NtUserPaint */
enum { SHZ_PAINT_BEGIN = 1, SHZ_PAINT_GETUPDATE };
#define SHZ_UPD_RECTS 8
typedef struct {
    uint32_t op, erase;                 /* erase: out */
    uint64_t hwnd;
    uint32_t nrects, pad;               /* out */
    shz_rect_t bbox;                    /* out */
    shz_rect_t rects[SHZ_UPD_RECTS];    /* out: the update region as disjoint rectangles */
} shz_paint_t;

/* NtGdiPresent: copy a rectangle of a user-mode window bitmap (32 bpp 0x00RRGGBB, top-down) into the window surface */
typedef struct {
    uint64_t hwnd;
    int32_t x, y, w, h;                 /* client coordinates */
    uint64_t bits;                      /* user address of pixel (0,0) of the source bitmap */
    uint32_t stride;                    /* bytes */
    int32_t surf_w, surf_h;             /* the caller's idea of the client size; must match the kernel's */
} shz_present_t;

/* NtUserFocusOp */
enum {
    SHZ_FOCUS_GETFOCUS = 1, SHZ_FOCUS_SETFOCUS, SHZ_FOCUS_GETACTIVE, SHZ_FOCUS_SETACTIVE, SHZ_FOCUS_GETFOREGROUND,
    SHZ_FOCUS_SETFOREGROUND, SHZ_FOCUS_GETCAPTURE, SHZ_FOCUS_SETCAPTURE
};
typedef struct {
    uint32_t op, pad;
    uint64_t hwnd;
    uint64_t result;                    /* out: window handle (previous or current, by op) */
    uint64_t result2;                   /* out */
} shz_focus_t;

/* NtUserEnumWindows */
#define SHZ_ENUM_THREAD 1u              /* only windows of thread `tid` */
#define SHZ_ENUM_RECURSE 2u             /* all descendants (EnumChildWindows) instead of direct children */
typedef struct {
    uint64_t parent;                    /* 0: the desktop (top-level windows) */
    uint32_t flags, tid;
    uint64_t out, max;                  /* user array of uint64_t hwnd, capacity */
    uint64_t count;                     /* out */
} shz_enum_t;

/* NtUserAtom, NtUserProp */
typedef struct { uint32_t op, atom; uint64_t name; uint32_t name_len, pad; } shz_atom_t;
#define SHZ_ATOM_ADD 1
#define SHZ_ATOM_FIND 2
#define SHZ_ATOM_GETNAME 3              /* atom -> name (name = buffer, name_len = capacity in, units written out) */
enum { SHZ_PROP_SET = 1, SHZ_PROP_GET, SHZ_PROP_REMOVE };
typedef struct { uint32_t op, pad; uint64_t hwnd, key, value; } shz_prop_t;

/* ---- input: NtUserInput (kernel64/gfx_input.c). Keyboard and mouse events (PS/2 hardware or SendInput) are routed by the
 *      kernel to the queue of the thread that owns the target window and come out of GetMessage/PeekMessage after the posted
 *      messages. Mouse messages carry SHZ_MSGF_MOUSE in shz_msg_t.pad0 with SCREEN coordinates in lparam and pt: user32
 *      then asks the window for its hit-test code (WM_NCHITTEST), sends WM_SETCURSOR / WM_MOUSEACTIVATE and turns the message
 *      into its client (client coordinates) or non-client (WM_NC*, screen coordinates) form, detecting double clicks.
 *      shz_msg_t.pad1 carries the low 32 bits of the SendInput dwExtraInfo (GetMessageExtraInfo). ---- */
#define SHZ_MSGF_MOUSE 1u               /* mouse input: needs the hit-test translation described above */
#define SHZ_MSGF_CAPTURED 2u            /* routed to the capture window: always the client form, no WM_SETCURSOR */
#define SHZ_MSGF_INPUT 4u               /* keyboard or mouse input (updates the thread key state when removed) */
enum {
    SHZ_IN_GETKEYSTATE = 1,             /* a = vk -> out0 = the thread's state byte (0x80 down, 0x01 toggled) */
    SHZ_IN_GETKEYBOARDSTATE,            /* buf = 256 bytes out */
    SHZ_IN_SETKEYBOARDSTATE,            /* buf = 256 bytes in (the thread's state only) */
    SHZ_IN_GETASYNCKEYSTATE,            /* a = vk -> out0 = 0x8000 if down now | 1 if pressed since the previous call */
    SHZ_IN_GETCURSORPOS,                /* out0 = x, out1 = y */
    SHZ_IN_SETCURSORPOS,                /* a = x, b = y (clipped; generates a mouse move) */
    SHZ_IN_SENDINPUT,                   /* buf = shz_inrec_t[a] -> out0 = records injected */
    SHZ_IN_CLIPCURSOR,                  /* a = 1: confine the pointer to rect; a = 0: release */
    SHZ_IN_GETCLIPCURSOR,               /* rect out (the screen when not confined) */
    SHZ_IN_INFO,                        /* out0 = SHZ_INFO_* flags, out1 = last input time (ms, GetTickCount clock) */
    SHZ_IN_TRACKMOUSE,                  /* a = hwnd, b = TME_* flags, c = hover ms; TME_QUERY returns them in out0/out1 */
    SHZ_IN_SETCURSOR,                   /* a = cookie (0: no cursor), b = w | h << 16, c = hot x | hot y << 16, buf = w*h ARGB
                                           (w, h <= SHZ_CURSOR_PIXELS), d = 1 if the thread's ShowCursor count is below zero */
    SHZ_IN_CURSORINFO,                  /* out0 = cookie of the cursor now shown (0 = none), out1 = 1 if showing */
    SHZ_IN_HOTKEY,                      /* a = hwnd, b = id, c = MOD_* | vk << 16, d = 1 register / 0 unregister */
    SHZ_IN_RAWREGISTER,                 /* a = SHZ_RAW_KEYBOARD|MOUSE, b = RIDEV_* flags (RIDEV_REMOVE unregisters), c = target hwnd */
    SHZ_IN_RAWGET,                      /* a = HRAWINPUT -> buf = shz_rawrec_t (fails once the record was overwritten) */
    SHZ_IN_RAWLIST,                     /* -> out0 = SHZ_RAW_* bits registered by this process, out1 = kbd flags | mouse flags << 32,
                                           buf (16 bytes) = the kbd and mouse target hwnds */
    SHZ_IN_PADGET,                      /* a = game controller slot 0..SHZ_PADS-1 -> buf = shz_pad_t */
    SHZ_IN_PADRUMBLE,                   /* a = slot, b = low-frequency motor 0..65535, c = high-frequency motor */
    SHZ_IN_SYSPARAM,                    /* a = SHZ_PARAM_*, b = value, c = 1 set / 0 read -> out0 = the value before */
    SHZ_IN_SCREENFX,                    /* c = SHZ_SFX_GET/SET_ZOOM/SET_COLOR; buf = shz_screenfx_t */
    /* touch (kernel64/gfx_touch.c; structures in shztouch.h) */
    SHZ_IN_TOUCH_INJECT,                /* buf = shz_contact_t[a], one frame (InjectTouchInput) */
    SHZ_IN_TOUCH_WINDOW,                /* a = hwnd, b = SHZ_TW_*, c = blocked gestures; QUERY: out0 = touch | blocks << 32 */
    SHZ_IN_TOUCH_GET,                   /* a = HTOUCHINPUT -> out0 = contacts, buf = shz_contact_t[] */
    SHZ_IN_GESTURE_GET,                 /* a = HGESTUREINFO -> buf = shz_gesture_t */
    SHZ_IN_POINTER_GET,                 /* a = pointer id -> buf = shz_pointer_t */
    SHZ_IN_POINTER_PROMOTE,             /* a = pointer id: DefWindowProc wants mouse input / gestures for this contact */
    SHZ_IN_SYSGESTURE,                  /* a = hwnd, b = message for system gestures (0: stop) */
    SHZ_IN_TABLET,                      /* a = 1/0 set tablet mode, -1 query -> out0 = tablet | touch << 1 | keyboard << 2,
                                           out1 = max contacts */
};
#define SHZ_TW_REGISTER 1u
#define SHZ_TW_UNREGISTER 2u
#define SHZ_TW_BLOCK 3u
#define SHZ_TW_QUERY 4u
/* gesture blocks of SHZ_TW_BLOCK (touch_gesture.h TG_F_*) */
#define SHZ_TB_PAN 1u
#define SHZ_TB_ZOOM 2u
#define SHZ_TB_ROTATE 4u
#define SHZ_TB_TWOFINGERPAN 8u

/* Keyboard and mouse settings for the whole desktop (in the ranges Windows uses). They last until sign-out. */
#define SHZ_PARAM_KEY_DELAY 1           /* 0..3: 250, 500, 750, 1000 ms before a held key repeats */
#define SHZ_PARAM_KEY_SPEED 2           /* 0..31: about 2.5 .. 30 repeats a second */
#define SHZ_PARAM_MOUSE_SPEED 3         /* 1..20, 10 = one to one */
#define SHZ_PARAM_SWAP_BUTTONS 4        /* 0/1: left-handed buttons */
#define SHZ_PARAM_STICKY_KEYS 5         /* 0/1: Shift, Ctrl, Alt and Win latch (press twice to lock) */
/* Screen effects, applied to what is shown (screen captures stay unfiltered). */
#define SHZ_SFX_GET 0
#define SHZ_SFX_SET_ZOOM 1
#define SHZ_SFX_SET_COLOR 2
#define SHZ_SFX_FOLLOW (-2147483647 - 1)    /* focus_x/focus_y: the view follows the pointer */
typedef struct {
    uint32_t zoom;                      /* 16.16, 0x10000 = none, at most 16x */
    int32_t focus_x, focus_y;           /* left top of the magnified source rectangle, or SHZ_SFX_FOLLOW */
    int32_t color[3][4];                /* out[i] = (color[i][0]*r + [i][1]*g + [i][2]*b) / 65536 + [i][3] */
} shz_screenfx_t;
/* Game controllers, whatever the transport, in XInput's layout: `buttons` are XINPUT_GAMEPAD_* bits (0x0400 is the guide
 * button), sticks are positive right and up, triggers run 0..255. A process that may not read input (no foreground
 * window on the desktop) is given the connected controllers at rest. */
#define SHZ_PADS 4u
#define SHZ_PAD_XBOX360 1u
#define SHZ_PAD_XBOXONE 2u
#define SHZ_PAD_PLAYSTATION 3u
#define SHZ_PAD_HID 4u                  /* any other HID gamepad or joystick */
typedef struct {
    uint32_t connected, packet;         /* packet changes whenever the state does */
    uint16_t buttons;
    uint8_t left_trigger, right_trigger;
    int16_t lx, ly, rx, ry;
    uint16_t vendor, product;
    uint8_t type, rumble, reserved[2];  /* SHZ_PAD_*; rumble = 1 when the motors can be driven */
} shz_pad_t;
#define SHZ_RAW_KEYBOARD 1u             /* HID usage page 1, usage 6 */
#define SHZ_RAW_MOUSE 2u                /* HID usage page 1, usage 2 */
#define SHZ_RAW_HANDLE_KEYBOARD 1u      /* RAWINPUTHEADER.hDevice of the PS/2 devices (0 for SendInput-injected input) */
#define SHZ_RAW_HANDLE_MOUSE 2u
/* One raw input record (what GetRawInputData returns, repacked by user32 into RAWINPUT). */
typedef struct {
    uint32_t type;                      /* 0 mouse (RIM_TYPEMOUSE), 1 keyboard (RIM_TYPEKEYBOARD) */
    uint32_t device;                    /* SHZ_RAW_HANDLE_* or 0 */
    uint32_t wparam;                    /* RIM_INPUT / RIM_INPUTSINK of the WM_INPUT that carried it */
    uint16_t kb_make, kb_flags, kb_vkey, pad;
    uint32_t kb_message;
    uint16_t ms_flags, ms_button_flags;
    int16_t ms_button_data, pad2;
    int32_t ms_x, ms_y;
    uint32_t ms_buttons;                /* raw button state */
    uint64_t extra;
} shz_rawrec_t;
#define SHZ_INFO_KEYBOARD 1u            /* a PS/2 keyboard answered */
#define SHZ_INFO_MOUSE 2u               /* a PS/2 mouse answered */
#define SHZ_INFO_WHEEL 4u               /* ... and speaks the IntelliMouse (wheel) protocol */
typedef struct {
    uint32_t op, pad;
    int64_t a, b, c, d;
    uint64_t buf;
    uint32_t buf_len, pad2;
    uint64_t out0, out1;
    shz_rect_t rect;
} shz_input_t;
/* SendInput record (user32 converts INPUT to this). type 0 = mouse, 1 = keyboard; flags are MOUSEEVENTF_* / KEYEVENTF_*. */
typedef struct {
    uint32_t type, flags;
    int32_t dx, dy, data;               /* mouse: movement (or 0..65535 absolute), mouseData (wheel delta, XBUTTON) */
    uint16_t vk, scan;                  /* keyboard */
    uint64_t extra;                     /* dwExtraInfo */
} shz_inrec_t;

/* ---- NtUserWindowOp (kernel64/gfx_wm.c): layered windows, window regions, reading a window's pixels ---- */
enum {
    SHZ_WOP_SET_LAYERED = 1,            /* flags = LWA_COLORKEY|LWA_ALPHA, key, alpha (SetLayeredWindowAttributes) */
    SHZ_WOP_GET_LAYERED,                /* -> flags, key, alpha; fails (INVALID_PARAMETER) unless attributes were set */
    SHZ_WOP_UPDATE_LAYERED,             /* UpdateLayeredWindow: flags = ULW_*, key, alpha (SourceConstantAlpha), pos_flags bit 0: move
                                           to x,y; bit 1: size w,h; bit 2: per-pixel alpha; bits != 0: w x h pixels 0xAARRGGBB
                                           (premultiplied when per-pixel), stride bytes, taken from (src_x, src_y); dirty = the
                                           changed part in window coordinates (empty: everything) */
    SHZ_WOP_SET_REGION,                 /* count rectangles at bits (window coordinates, disjoint); bits == 0: no region */
    SHZ_WOP_GET_REGION,                 /* count = capacity in, rectangles written out; returns STATUS_NOT_FOUND without a region */
    SHZ_WOP_PRINT,                      /* the window alone (frame, client, children; or the client only with flags & 1) composed
                                           into bits (w x h 0x00RRGGBB, stride); w, h out = what was drawn */
    SHZ_WOP_SET_AFFINITY,               /* alpha = WDA_* value */
    SHZ_WOP_GET_AFFINITY,
    SHZ_WOP_SET_APPEARANCE,             /* flags = SHZ_LOOK_* (shzdesign.h); no window. Only the shell's process, once a
                                           shell window exists. Repaints and recomposes the whole desktop */
    SHZ_WOP_GET_APPEARANCE,             /* -> flags; no window */
    SHZ_WOP_SET_GLASS,                  /* count (0..SHZ_GLASS_MAX) shz_glass_t at bits: liquid glass under a layered window */
    SHZ_WOP_SET_ATTR,                   /* key = SHZ_ATTR_*, alpha = value; SHZ_ATTR_MINIMIZE_RECT: x, y, w, h (screen) */
    SHZ_WOP_GET_ATTR,                   /* key = SHZ_ATTR_* -> alpha; BOUNDS: x, y, w, h */
    SHZ_WOP_THUMB_REGISTER,             /* hwnd = destination (the caller's), bits = source window -> count = thumbnail id */
    SHZ_WOP_THUMB_UPDATE,               /* count = id, flags = SHZ_THUMB_*, x,y,w,h = destination rect (client), dirty = source
                                           rect (window coordinates), alpha = opacity 0..255 */
    SHZ_WOP_THUMB_UNREGISTER,           /* count = id */
    SHZ_WOP_THUMB_QUERY,                /* hwnd = any window of the desktop -> w, h = its size */
    SHZ_WOP_SET_TITLE_ART,              /* the title drawn by user32 with the outline fonts: w x h coverage bytes (rows of w) at
                                           bits, w <= SHZ_TITLE_ART_W, h <= SHZ_TITLE_ART_H; w = 0 drops it. A new window text
                                           drops it too */
    SHZ_WOP_CAPTURE,                    /* the composed screen: x, y, w, h (screen) into bits (0x00RRGGBB rows of stride);
                                           no window. -> alpha = a number that changes with the screen. Used by gdi32 for
                                           reads of the screen DC (kernel64/gfx_capture.c) */
    SHZ_WOP_SET_THEME,                  /* count = sizeof(shz_theme_t) (shztheme.h) at bits; no window. Only the shell's
                                           process, once a shell window exists. Repaints and recomposes the whole desktop */
    SHZ_WOP_GET_THEME,                  /* count = capacity in bytes -> the theme at bits, count = its size, flags = 1 if the
                                           shell set one (0: the built-in default); no window */
};
#define SHZ_WDA_SECURE 0x5345u          /* SetWindowDisplayAffinity: while such a window covers the screen (a lock screen),
                                           nothing can be captured */

/* ---- effects (kernel64/gfx_fx.c, exported to applications by dwmapi.dll) ---- */
typedef struct {
    int32_t x, y, w, h;                 /* window coordinates */
    uint32_t radius, material;          /* SHZ_MAT_* */
    uint32_t tint;                      /* 0xAARRGGBB, 0: the material's own */
    uint32_t flags;                     /* SHZ_GLASSF_* */
} shz_glass_t;
#define SHZ_GLASS_MAX 16
#define SHZ_TITLE_ART_W 640
#define SHZ_TITLE_ART_H 28
enum { SHZ_MAT_PANEL = 0, SHZ_MAT_CLEAR, SHZ_MAT_MENU, SHZ_MAT_THIN, SHZ_MAT_SIDEBAR, SHZ_MAT_MENUBAR, SHZ_MAT_CAPTION };
#define SHZ_GLASSF_DARK 1u              /* always dark, always light; neither: the system appearance */
#define SHZ_GLASSF_LIGHT 2u
#define SHZ_GLASSF_NO_RIM 4u            /* no lit edge and no refraction (a plain frosted area) */
enum {
    SHZ_ATTR_CORNER = 1,                /* SHZ_CORNER_PREF_* */
    SHZ_ATTR_DARK,                      /* 0: system appearance, 1: dark frame, 2: light frame */
    SHZ_ATTR_BACKDROP,                  /* 0: none, 1: the whole window of a layered window is glass (SHZ_MAT_PANEL) */
    SHZ_ATTR_CLOAK,                     /* 1: not drawn and not hit, though still "visible" */
    SHZ_ATTR_NO_TRANSITIONS,
    SHZ_ATTR_CAPTION_COLOR,             /* 0x00RRGGBB, 0xFFFFFFFF: default */
    SHZ_ATTR_TEXT_COLOR,
    SHZ_ATTR_BORDER_COLOR,              /* 0xFFFFFFFE: no border */
    SHZ_ATTR_MINIMIZE_RECT,             /* where the window minimises to (a dock icon) */
    SHZ_ATTR_BOUNDS                     /* get only: the frame's screen rectangle */
};
enum { SHZ_CORNER_PREF_DEFAULT = 0, SHZ_CORNER_PREF_SQUARE, SHZ_CORNER_PREF_ROUND, SHZ_CORNER_PREF_SMALL };
#define SHZ_THUMB_RECTDEST 1u           /* which fields an update carries (the DWM_TNP_* values) */
#define SHZ_THUMB_RECTSOURCE 2u
#define SHZ_THUMB_OPACITY 4u
#define SHZ_THUMB_VISIBLE 8u
#define SHZ_THUMB_CLIENTONLY 16u
#define SHZ_THUMB_IS_VISIBLE 0x10000u   /* the value of VISIBLE / CLIENTONLY */
#define SHZ_THUMB_IS_CLIENTONLY 0x20000u
typedef struct {
    uint32_t op, flags;
    uint64_t hwnd;
    uint32_t key, alpha;
    int32_t x, y, w, h;
    uint32_t pos_flags, stride;
    uint64_t bits;
    uint32_t count, pad;
    int32_t src_x, src_y;
    shz_rect_t dirty;
} shz_winop_t;

/* ---- NtUserClipboard (kernel64/gfx_clip.c): ONE system-wide clipboard. Data are bytes kept by the kernel per format
 *      (user32 converts handles such as HBITMAP to bytes); a format set with no data is delay-rendered by its owner. ---- */
enum {
    SHZ_CB_OPEN = 1,                    /* hwnd (may be 0) -> fails with ACCESS_DENIED while another thread has it open */
    SHZ_CB_CLOSE,                       /* -> out0 = 1 if the contents changed while open (listeners have been notified) */
    SHZ_CB_EMPTY,                       /* must be open: drops all data, the opener's window becomes the owner */
    SHZ_CB_SET,                         /* must be open: format, buf/size (buf 0: delayed rendering) */
    SHZ_CB_GET,                         /* format, buf/size capacity -> out0 = data size (copied if it fits), out1 = 1 if delayed */
    SHZ_CB_ENUM,                        /* format (0 = first) -> out0 = next format (0 = no more) */
    SHZ_CB_COUNT,                       /* -> out0 */
    SHZ_CB_INFO,                        /* -> out0 = sequence number, out1 = owner hwnd, out2 = open window */
    SHZ_CB_LISTEN,                      /* hwnd, format = 1 add / 0 remove (AddClipboardFormatListener) */
};
typedef struct {
    uint32_t op, format;
    uint64_t hwnd;
    uint64_t buf, size;
    uint64_t out0, out1, out2;
} shz_clip_t;

#ifdef _WIN32
/* User-mode side: the ntdll stubs generated from SYSCALL_LIST_GRAPHICS. Status is an NTSTATUS (negative = failure). */
#define SHZ_NT __stdcall
int32_t SHZ_NT NtUserQueryDisplay(void *info_out, uint64_t op);
int32_t SHZ_NT NtUserClassOp(void *op);
int32_t SHZ_NT NtUserCreateWindow(void *def);
int32_t SHZ_NT NtUserDestroyWindow(uint64_t hwnd);
int32_t SHZ_NT NtUserWindowQuery(void *q);
int32_t SHZ_NT NtUserWindowSet(void *s);
int32_t SHZ_NT NtUserShowWindow(void *s);
int32_t SHZ_NT NtUserSetWindowPos(void *s);
int32_t SHZ_NT NtUserPostMessage(uint64_t hwnd, uint64_t msg, uint64_t wparam, uint64_t lparam);
int32_t SHZ_NT NtUserSendMessage(void *s);
int32_t SHZ_NT NtUserGetMessage(void *g);
int32_t SHZ_NT NtUserReplyMessage(uint64_t id, uint64_t result);
int32_t SHZ_NT NtUserThreadOp(void *t);
int32_t SHZ_NT NtUserTimer(void *t);
int32_t SHZ_NT NtUserInvalidate(void *i);
int32_t SHZ_NT NtUserPaint(void *p);
int32_t SHZ_NT NtGdiPresent(void *p);
int32_t SHZ_NT NtUserFocusOp(void *f);
int32_t SHZ_NT NtUserEnumWindows(void *e);
int32_t SHZ_NT NtUserHitTest(int64_t x, int64_t y, void *hwnd_out);
int32_t SHZ_NT NtUserAtom(void *a);
int32_t SHZ_NT NtUserProp(void *p);
int32_t SHZ_NT NtUserInput(void *i);
int32_t SHZ_NT NtUserWindowOp(void *o);
int32_t SHZ_NT NtUserClipboard(void *c);
#endif

#endif
