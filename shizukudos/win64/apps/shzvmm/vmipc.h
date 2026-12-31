/* SPDX-License-Identifier: GPL-2.0-only
 * How the ShizukuVM window (shzvm.exe) and a machine process (shzvmm.exe) talk.
 *
 * The machine process creates a port under the name the window gave it (--port) and takes messages only from that
 * window (--parent, checked against the sender the kernel reports). The first message, VMP_ATTACH, carries an unnamed
 * section made by the window; the machine writes its state and screen there. Everything else the window says (input,
 * pause, save) is a port message. The window treats the section as untrusted output of the machine process. */
#ifndef SHZVM_IPC_H
#define SHZVM_IPC_H

#include <stdint.h>

#define VMIPC_MAGIC 0x4d565a53u          /* "SZVM" */
#define VMIPC_VERSION 2u
#define VMIPC_MAX_W 1920
#define VMIPC_MAX_H 1200
#define VMIPC_EVENTS 64                  /* most input events in one VMP_INPUT message */

/* shz_port_msg.type */
enum { VMP_ATTACH = 1,                   /* handles[0]: the section */
       VMP_INPUT,                        /* data: vmipc_event[] */
       VMP_PAUSE, VMP_RESUME, VMP_POWEROFF, VMP_RESET,
       VMP_SAVE,                         /* save the state and exit */
       VMP_SNAPSHOT };

enum { VMS_STARTING = 1, VMS_RUNNING, VMS_PAUSED, VMS_SAVING, VMS_STOPPED, VMS_SAVED, VMS_ERROR };

enum { VMI_KEY = 1,                      /* a = PC scancode (set 1), b = extended (0xE0), c = 1 down 0 up */
       VMI_MOUSE,                        /* a = dx, b = dy (screen direction), c = buttons (1 left 2 right 4 middle) */
       VMI_WHEEL };                      /* a = steps, positive = away from the user; c = buttons */

typedef struct { uint32_t type; int32_t a, b, c; } vmipc_event;

typedef struct {
    uint32_t magic, version;             /* set by the window before it sends the section */
    volatile uint32_t state;             /* machine: VMS_* */
    volatile uint32_t done;              /* machine: how many commands (not input) it has carried out */
    volatile uint32_t frame_seq;         /* machine: bumped after a new picture */
    volatile uint32_t width, height;     /* machine: size of the picture in pixels[] */
    volatile uint32_t text_mode;         /* machine: the picture shows a text screen */
    volatile char message[384];          /* machine: UTF-8 status or error text */
    uint32_t pixels[VMIPC_MAX_W * VMIPC_MAX_H];  /* XRGB, width pixels per line, top line first */
} vmipc_t;

#endif
