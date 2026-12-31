/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 sandbox compartments (box.c). A process is either outside every box (process_t.box == 0) or inside one.
 *
 *  - A boxed program reads C:\SHZ, reads and writes only its box directory, reads HKLM, has a private HKCU, a private
 *    object namespace and clipboard, sees only its own box's processes and windows, and has no drivers, raw disks,
 *    named pipes, SendInput or (unless the owner allows it) network.
 *  - Nothing outside the box reaches into it, except its owner: the SANDBOX.EXE instance that created it.
 *  - SANDBOX.EXE itself (process_t.box_guard) cannot be opened, read, listed as a window or injected into by any
 *    other process: the password and the keys exist only in its memory.
 */
#ifndef K64_BOX_H
#define K64_BOX_H
#include "proc_internal.h"

#define SHZ_BOX_APP "C:\\SHZ\\SYS64\\SANDBOX.EXE"

typedef struct fsnode shz_box_node;

/* 1 = a's handles, window calls and messages may reach b. Subject checks come on top of this. */
int shz_box_process_access(process_t *a, process_t *b);
int shz_box_process_listed(process_t *viewer, process_t *target);
uint32_t shz_box_of(const process_t *p);
int shz_box_guarded(const process_t *p);
/* The clipboard a process uses: 0 the machine's (outside a box, or its owner allows sharing), else its box's own. */
uint32_t shz_box_clipboard(const process_t *p);
int shz_box_owns(uint32_t box, const process_t *p);

/* File walls: 1 = allow (skip the account policy), 0 = deny, -1 = not the box layer's business. */
int shz_box_node_access(process_t *p, const shz_box_node *n, int write);
int shz_box_path_access(process_t *p, const char *path, int write);
int shz_box_list_visible(process_t *p, const shz_box_node *child);
int shz_box_may_watch(process_t *p, const shz_box_node *dir);
/* May a change to `n` be reported to a watch on `dir`? */
int shz_box_notify_visible(const shz_box_node *dir, const shz_box_node *n);

/* 0 = the system call is refused to this boxed program. */
int shz_box_syscall(process_t *p, uint32_t num);

/* Loader hooks. inherit: a child of a boxed program (or one created with a boxed parent) joins that box. guard: the
 * trusted boot-archive SANDBOX.EXE, started outside any box, gets the guard. */
int32_t shz_box_inherit(process_t *creator, process_t *parent, process_t *child);
int shz_box_is_app(const shz_box_node *node);
void shz_box_process_teardown(process_t *p);

int32_t sys_ext_box(process_t *cur, uint64_t arg, uint64_t bytes);

/* registry.c: the private hive of a box. */
int32_t reg_box_hive_create(uint32_t key);
void reg_box_hive_destroy(uint32_t key);
/* gfx_wm.c / gfx_clip.c / gfx_input.c */
int gfx_box_raise(process_t *target);
void gclip_box_clear(uint32_t key);
uint64_t gin_idle_ms(void);

#endif
