/* SPDX-License-Identifier: GPL-2.0-only
 * NtShzBox: sandbox compartments ("boxes"). The kernel enforces the walls (kernel64/box.c); SANDBOX.EXE is the only
 * program that may create a box. Both sides include this file.
 */
#ifndef SHZ_ABI_BOX_H
#define SHZ_ABI_BOX_H
#include <stdint.h>

#define SHZ_BOX_VERSION 1u

enum { SHZ_BOX_CREATE = 1,      /* out: box, root */
       SHZ_BOX_DESTROY = 2,     /* ends the box's programs and wipes it; STATUS_PENDING while some still run */
       SHZ_BOX_LAUNCH = 3,      /* in: image, command; out: pid */
       SHZ_BOX_INFO = 4,        /* out: flags, count, pids, idle_ms, root */
       SHZ_BOX_SET_FLAGS = 5,   /* in: flags */
       SHZ_BOX_RAISE = 6,       /* brings the already running Sandbox window to the front (box = 0) */
       SHZ_BOX_STOP = 7 };      /* ends the box's programs; the box and its files stay (to save them before DESTROY) */

#define SHZ_BOXF_NET 1u         /* programs in the box may use the network */
#define SHZ_BOXF_CLIPBOARD 2u   /* programs in the box share the outside clipboard (default: a private one) */
#define SHZ_BOXF_ALL 3u
#define SHZ_BOXF_SCREEN_LOCKED 0x100u   /* out, INFO only: the screen is locked, so the owner should lock too */

#define SHZ_BOX_MAX_PIDS 16u

typedef struct shz_box_request {
    uint32_t version, size;     /* SHZ_BOX_VERSION, sizeof(shz_box_request) */
    uint32_t op, flags;
    uint32_t box;               /* key returned by CREATE */
    uint32_t pid;               /* out: LAUNCH */
    uint64_t idle_ms;           /* out: INFO, time since the last keyboard or pointer input */
    uint32_t count;             /* out: INFO, live programs in the box */
    uint32_t reserved;          /* 0 */
    uint32_t pids[SHZ_BOX_MAX_PIDS];
    char root[64];              /* out: "C:\SHZ\BOXES\B00000001" */
    char image[260];            /* LAUNCH: UTF-8, NUL terminated */
    char command[512];          /* LAUNCH: UTF-8 command line, NUL terminated */
} shz_box_request;

#endif
