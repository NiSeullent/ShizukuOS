// SPDX-License-Identifier: GPL-2.0-only
/*
 * The file-system namespace lock: one recursive sleeping lock over the node tree.
 *
 * Kernel code is preemptible and a file operation may also block on a disk volume, so a node found by a lookup could be
 * removed, and a RAM file's storage reallocated, by another thread before it was used (a double free in a 4-CPU load run,
 * reproduced by win64/tests/t_fsrace.c). fs.c takes the lock around every walk or change of the tree; a caller that keeps a
 * node pointer across several calls (lookup, then use or ++open_count) takes it around the whole step with FS_LOCKED().
 *
 * Order: box_lock / registry / authority_lock -> this lock -> a volume's mutex. Code holding this lock must not take any of
 * the first three. fs_read() does not take it: page faults call it.
 */
#include "k64.h"
#include "fs.h"

static kmutex_t ns_lock;
static unsigned ns_depth;

void fs_lock(void)
{
    thread_t *me = thread_current();
    if (!me) return;                                    /* boot, before the scheduler: one thread */
    if (ns_lock.locked && ns_lock.owner == me) { ++ns_depth; return; }     /* only `me` can make owner == me */
    mutex_lock(&ns_lock);
    ns_depth = 1;
}

void fs_unlock(void)
{
    if (!thread_current()) return;
    KASSERT(ns_lock.locked && ns_lock.owner == thread_current() && ns_depth);
    if (!--ns_depth) mutex_unlock(&ns_lock);
}
