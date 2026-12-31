/* SPDX-License-Identifier: GPL-2.0-only
 * The lock screen. While the screen is locked the compositor shows, and input reaches, only the windows of the LOCK.EXE
 * the kernel started for the locked session; it starts another should that one end. Only that process, with the account's
 * password, unlocks (sysk32_auth.c). The state is kept in RAM: after a restart there is the sign-in screen.
 */
#include "lockscreen.h"
#include "saw.h"
#include "gfx.h"

static shz_subject g_owner;
static char g_name[32];
static volatile int g_locked, g_supervising;
static volatile uint32_t g_pid;

uint32_t k64_lock_pid(void) { return g_locked ? g_pid : 0; }
int k64_lock_active(void) { return g_locked; }

static void supervise(void *unused)
{
    (void)unused;
    for (;;) {
        process_t *p = 0;
        thread_t *t = 0;
        int64_t code;
        int faulted, pid;
        char command[64] = "LOCK.EXE --user ";
        size_t n = strlen(command);
        const uint64_t f = irq_save();
        if (!g_locked) {
            g_supervising = 0;
            irq_restore(f);
            return;
        }
        irq_restore(f);
        memcpy(command + n, g_name, strlen(g_name) + 1);
        if (shz_auth_launch_lock(&g_owner, command, &p, &t)) {
            kprintf("K64 lock: the lock screen could not be started\n");
            thread_sleep_ms(2000);
            continue;
        }
        pid = p->pid;
        process_saw_protect(p, SHZ_SAW_PROTECT_CRITICAL);
        g_pid = (uint32_t)pid;
        if (g_locked) wm_lockscreen(1, g_pid);
        t->suspend_count = 0;
        thread_resume(t);
        thread_creator_release(t);
        proc_wait(pid, &code, &faulted);
        g_pid = 0;
        if (g_locked) {
            wm_lockscreen(1, 0);                    /* nothing is shown until the next one is up */
            thread_sleep_ms(1000);
        }
    }
}

int32_t k64_lock_engage(const shz_subject *who, const char *name)
{
    int start;
    size_t n = strlen(name);
    const uint64_t f = irq_save();
    if (g_locked) {
        irq_restore(f);
        return STATUS_SUCCESS;
    }
    g_owner = *who;
    if (n >= sizeof g_name) n = sizeof g_name - 1;
    memcpy(g_name, name, n);
    g_name[n] = 0;
    g_locked = 1;
    start = !g_supervising;
    g_supervising = 1;
    irq_restore(f);
    wm_lockscreen(1, 0);
    if (start && !thread_create("lockscreen", supervise, 0)) {
        g_supervising = 0;
        g_locked = 0;
        wm_lockscreen(0, 0);
        return STATUS_NO_MEMORY;
    }
    kprintf("K64 lock: locked uid %u\n", g_owner.uid);
    return STATUS_SUCCESS;
}

void k64_lock_release(void)
{
    if (!g_locked) return;
    g_locked = 0;
    wm_lockscreen(0, 0);
    kprintf("K64 lock: unlocked\n");
}
