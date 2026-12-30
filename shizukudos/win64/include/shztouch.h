/* SPDX-License-Identifier: GPL-2.0-only
 * Touch ABI between Kernel64 and user32 (NtUserInput, ops SHZ_IN_TOUCH_* in shzgfx.h), and the private numbers both
 * sides share. Gesture identifiers and flags have their Windows values (winuser.h GID_*, GF_*). */
#ifndef SHZ_TOUCH_H
#define SHZ_TOUCH_H
#include <stdint.h>

#define SHZ_GID_BEGIN 1u
#define SHZ_GID_END 2u
#define SHZ_GID_ZOOM 3u
#define SHZ_GID_PAN 4u
#define SHZ_GID_ROTATE 5u
#define SHZ_GID_TWOFINGERTAP 6u
#define SHZ_GID_PRESSANDTAP 7u
#define SHZ_GF_BEGIN 1u
#define SHZ_GF_INERTIA 2u
#define SHZ_GF_END 4u

/* System gestures, delivered to the window the shell registered (SHZ_IN_SYSGESTURE): wparam = code | fingers << 16,
 * lparam = screen point. */
#define SHZ_SYSG_EDGE_LEFT 1u
#define SHZ_SYSG_EDGE_RIGHT 2u
#define SHZ_SYSG_EDGE_TOP 3u
#define SHZ_SYSG_EDGE_BOTTOM 4u
#define SHZ_SYSG_SWIPE_LEFT 5u
#define SHZ_SYSG_SWIPE_RIGHT 6u
#define SHZ_SYSG_SWIPE_UP 7u
#define SHZ_SYSG_SWIPE_DOWN 8u
#define SHZ_SYSG_PINCH 9u
#define SHZ_SYSG_SPREAD 10u
#define SHZ_SYSG_TAP 11u                /* three or more fingers tapped */

#define SHZ_TOUCH_MAX 10u
#define SHZ_CONTACT_DOWN 1u             /* shz_contact_t.flags: the finger is on the glass */
#define SHZ_CONTACT_PRIMARY 2u
#define SHZ_CONTACT_WENT_DOWN 4u        /* this report is the press */
#define SHZ_CONTACT_WENT_UP 8u          /* this report is the lift */
#define SHZ_CONTACT_CANCELED 16u

/* One contact, as SHZ_IN_TOUCH_INJECT takes it and SHZ_IN_TOUCH_GET returns it. */
typedef struct {
    uint32_t id;                        /* device contact id (inject); pointer id (get) */
    uint32_t flags;                     /* SHZ_CONTACT_* */
    int32_t x, y;                       /* screen pixels */
    uint32_t time;                      /* GetTickCount clock */
    uint32_t pad;
} shz_contact_t;

typedef struct {
    uint32_t pointer_id, flags;         /* SHZ_CONTACT_* */
    int32_t x, y, down_x, down_y;
    uint32_t time, frame;
    uint64_t hwnd;
} shz_pointer_t;

typedef struct {
    uint32_t id, flags;                 /* SHZ_GID_*, SHZ_GF_* */
    uint64_t hwnd;
    int32_t x, y;
    uint32_t instance, sequence;
    uint64_t arguments;
} shz_gesture_t;

/* GetMessageExtraInfo of a mouse message made from touch (Windows: (extra & 0xFFFFFF00) == 0xFF515700, 0x80 = touch). */
#define SHZ_TOUCH_MOUSE_EXTRA 0xFF515780u
#endif
