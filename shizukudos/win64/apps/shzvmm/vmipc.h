/* SPDX-License-Identifier: GPL-2.0-only
 * What the ShizukuVM window (shzvm.exe) and a machine process (shzvmm.exe) share: one section holding the machine's
 * state, its screen and an input queue. The window creates the section and names it on the command line. Each field has
 * one writer. The window treats everything here as untrusted output of the machine process. */
#ifndef SHZVM_IPC_H
#define SHZVM_IPC_H

#include <stdint.h>

#define VMIPC_MAGIC 0x4d565a53u          /* "SZVM" */
#define VMIPC_VERSION 1u
#define VMIPC_MAX_W 1920
#define VMIPC_MAX_H 1200
#define VMIPC_EVENTS 512

enum { VMS_STARTING = 1, VMS_RUNNING, VMS_PAUSED, VMS_SAVING, VMS_STOPPED, VMS_SAVED, VMS_ERROR };
enum { VMC_NONE, VMC_PAUSE, VMC_RESUME, VMC_POWEROFF, VMC_RESET, VMC_SAVE, VMC_SNAPSHOT };
enum { VMI_KEY = 1,                      /* a = PC scancode (set 1), b = extended (0xE0), c = 1 down 0 up */
       VMI_MOUSE,                        /* a = dx, b = dy (screen direction), c = buttons (1 left 2 right 4 middle) */
       VMI_WHEEL };                      /* a = steps, positive = away from the user; c = buttons */

typedef struct { uint32_t type; int32_t a, b, c; } vmipc_event;

typedef struct {
    uint32_t magic, version;
    volatile uint32_t state;             /* machine: VMS_* */
    volatile uint32_t command;           /* window: VMC_* */
    volatile uint32_t command_seq;       /* window: bumped after writing command */
    volatile uint32_t command_done;      /* machine: the last command_seq it has carried out */
    volatile uint32_t quit;              /* window: it is going away; the machine saves nothing and exits */
    volatile uint32_t frame_seq;         /* machine: bumped after a new picture */
    volatile uint32_t width, height;     /* machine: size of the picture in pixels[] */
    volatile uint32_t text_mode;         /* machine: the picture shows a text screen */
    volatile uint32_t in_head;           /* window: next slot to write */
    volatile uint32_t in_tail;           /* machine: next slot to read */
    volatile char message[384];          /* machine: UTF-8 status or error text */
    vmipc_event in[VMIPC_EVENTS];
    uint32_t pixels[VMIPC_MAX_W * VMIPC_MAX_H];  /* XRGB, width pixels per line, top line first */
} vmipc_t;

#endif
