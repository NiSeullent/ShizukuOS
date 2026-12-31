/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuOS camera service ABI v1 (kernel owner: kernel64/camera.c).
 *
 *   NTSTATUS NtShzCamera(ULONG op, PVOID in, ULONG in_len, PVOID out, ULONG out_len, PULONG ret_len);
 *   syscall 0x120; ntdll also exports ZwShzCamera. Arguments 5 and 6 are on the user stack.
 *
 * Every in structure starts with `uint32_t size` = sizeof(struct). Cameras are USB Video Class devices with an
 * uncompressed (YUY2) or Motion-JPEG mode on an isochronous endpoint. One program at a time has a camera open; it is
 * released when the program exits. Opening is refused to sandboxed and logon helper processes, the same check as
 * changing the sound output, and every open is written to the kernel log. */
#ifndef SHZ_CAMERA_H
#define SHZ_CAMERA_H
#include <stdint.h>

#define SHZ_CAM_OP_INFO  0u     /* in shz_cam_info_in -> out shz_cam_info */
#define SHZ_CAM_OP_OPEN  1u     /* in shz_cam_open_in -> out shz_cam_open_out; starts streaming */
#define SHZ_CAM_OP_CLOSE 2u     /* in shz_cam_handle_in */
#define SHZ_CAM_OP_READ  3u     /* in shz_cam_read_in -> out shz_cam_read_out: the newest frame not yet read */

#define SHZ_CAM_YUY2  0x32595559u       /* 'YUY2' */
#define SHZ_CAM_MJPEG 0x47504a4du       /* 'MJPG'; frames may lack the Huffman tables (use the standard ones) */
#define SHZ_CAM_NAME 32u
#define SHZ_CAM_MODES 32u

typedef struct shz_cam_info_in { uint32_t size, index; } shz_cam_info_in;
typedef struct shz_cam_mode { uint32_t fourcc; uint16_t width, height; uint32_t fps, max_frame; } shz_cam_mode;
typedef struct shz_cam_info {
    uint32_t size, count;               /* cameras present; index >= count gives id = 0 */
    uint32_t id, mode_count;            /* the id stays while the camera is plugged and is never reused */
    uint16_t vendor, product;
    uint16_t name[SHZ_CAM_NAME];        /* UTF-16, NUL terminated */
    shz_cam_mode mode[SHZ_CAM_MODES];
} shz_cam_info;
typedef struct shz_cam_open_in { uint32_t size, id, mode, reserved; } shz_cam_open_in;
typedef struct shz_cam_open_out {
    uint32_t size, max_frame;           /* a READ buffer of max_frame bytes always fits */
    uint64_t handle;
    shz_cam_mode mode;
} shz_cam_open_out;
typedef struct shz_cam_handle_in { uint32_t size, reserved; uint64_t handle; } shz_cam_handle_in;
/* Waits up to timeout_ms (at most 60000): STATUS_TIMEOUT when no new frame came, STATUS_DEVICE_NOT_CONNECTED after
 * unplugging. STATUS_BUFFER_TOO_SMALL when capacity < max_frame. */
typedef struct shz_cam_read_in { uint32_t size, timeout_ms; uint64_t handle; uint64_t data; uint32_t capacity, reserved; } shz_cam_read_in;
typedef struct shz_cam_read_out {
    uint32_t size, length;
    uint32_t sequence;                  /* counts completed frames: a gap means frames were not read */
    uint32_t time_ms;                   /* since boot, when the frame completed */
} shz_cam_read_out;
#endif
