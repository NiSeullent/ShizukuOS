/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 application autorun: `shz.autorun=<path>` on the kernel command line names a control file (usually on a
 * disk volume, e.g. D:\K64RUN.TXT) that describes one Win64 program to start after the boot self-tests; used by
 * tests/run_k64_chromium.py to start chrome.exe from the Chromium disk. `shz.noapps` skips the T_*.EXE self-checking
 * programs of \SHZ\TESTS (tests.c), so such a run spends its time on the program under test.
 *
 * Control file (ASCII, one "key=value" per line, CR/LF tolerated, unknown keys ignored):
 *   image=D:\chrome-win\chrome.exe          executable (required)
 *   cmdline=chrome.exe --headless ...        command line (default: the image path)
 *   cwd=D:\chrome-win                        current directory (default: the image's directory)
 *   timeout=900                              seconds before the process is terminated (default 600)
 * The kernel prints "K64 autorun: ..." lines (start, periodic heartbeat with the process' CPU and memory counters, and the
 * final exit code / fault / timeout) that the host runner parses. Nothing here decides success: the runner checks the
 * program's own output.
 */
#include "fs.h"
#include "auth_policy.h"
#include "gfx.h"
#include "saw.h"
#include "net.h"
#include "vfs_mounts.h"
#include "sfs_mount.h"
#include "wlan.h"
#include "proc_internal.h"
#include "update_slots.h"
#include "ipc.h"

extern void k64_dump_threads(process_t *p);
extern process_t *process_slot(unsigned i);
extern int32_t ldr_create_process(process_t *parent, const char *image_path, const char *cmdline, const char *cwd,
                                  process_t **out_proc, thread_t **out_thread);

int k64_cmdline_has(const char *word)
{
    const char *p = k64_boot_cmdline();
    const size_t n = strlen(word);
    while (p && *p) {
        while (*p == ' ') ++p;
        if (!strncmp(p, word, n) && (p[n] == ' ' || p[n] == 0 || p[n] == '=')) return 1;
        while (*p && *p != ' ') ++p;
    }
    return 0;
}

/* Value of `key=` on the command line (up to the next space) into out; 0 = found. */
int k64_cmdline_value(const char *key, char *out, size_t cap)
{
    const char *p = k64_boot_cmdline();
    const size_t n = strlen(key);
    while (p && *p) {
        while (*p == ' ') ++p;
        if (!strncmp(p, key, n) && p[n] == '=') {
            size_t i = 0;
            p += n + 1;
            while (*p && *p != ' ' && i + 1 < cap) out[i++] = *p++;
            out[i] = 0;
            return 0;
        }
        while (*p && *p != ' ') ++p;
    }
    return -1;
}

static void copy_value(char *dst, size_t cap, const char *src, size_t n)
{
    size_t i;
    for (i = 0; i < n && i + 1 < cap; ++i) dst[i] = src[i];
    dst[i] = 0;
}

/* The Wi-Fi service (win64/apps/shzwlan) is a shzlaunchd service (win64/services/wlan.ini, port shz.wlan) that starts on
 * its first message: a program using wlanapi.dll, or this message, sent when a radio exists, with the production desktop
 * and with an autorun program so that saved networks connect by themselves. Not with the self-test suite, whose
 * T_WLAN.EXE drives the radio itself. Without a radio nothing is initialised or started here.
 * shz.nowlansvc on the command line keeps the boot from starting it. */
static void start_wlan_service(void)
{
    if (k64_cmdline_has("shz.nowlansvc") || !nic_radio_present() || net_ensure_init() || !wlan_present()) return;
    if (shz_port_kernel_poke("shz.wlan", 0)) kprintf("K64 wlan: no service port (shzlaunchd not running): not started\n");
}

/* Network time (win64/apps/w32tm): started with the desktop, because certificate checks depend on a correct clock. It waits
 * before its first query. shz.notimesync on the command line keeps it off (offline tests). */
static void start_time_service(void)
{
    static const char image[] = "C:\\SHZ\\SYS64\\W32TM.EXE";
    extern int32_t shz_auth_time_service_prepare(process_t *p, void *unused);
    ldr_create_ex_t ex;
    process_t *p = 0;
    thread_t *t = 0;
    int32_t st;
    if (k64_cmdline_has("shz.notimesync") || !fs_lookup(image)) return;
    memset(&ex, 0, sizeof ex);
    ex.prepare = shz_auth_time_service_prepare;
    st = ldr_create_process_ex(0, image, "w32tm.exe /service", "C:\\SHZ", &ex, &p, &t);
    if (st) kprintf("K64 time: service start failed status=%x\n", (uint32_t)st);
}

/* shzlaunchd (docs/SERVICES.md) runs when the image declares services; it is the only process that may create "shz."
 * ports. Programs start once it has created every service port. */
static int32_t launchd_prepare(process_t *p, void *unused)
{
    (void)unused;
    shz_port_set_launchd((uint64_t)p->pid);
    wlan_note_launchd(p);
    return STATUS_SUCCESS;
}

/* The boot that ends at the sign-in screen: the logon helper may only be prepared while no other process lives
 * (auth_firstboot.h), so services start right after it (k64_desktop) instead of before every program. */
static int sign_in_boot(void)
{
    return (k64_cmdline_has("shz.desktop") || k64_cmdline_has("shz.setup=interactive")) &&
           (sfsk_system_volume(0) || k64_cmdline_has("shz.accounts=setup"));
}

void k64_launchd(void);

void k64_launchd_early(void)
{
    if (!sign_in_boot()) k64_launchd();
}

void k64_launchd(void)
{
    static int started;
    const char *image = "C:\\SHZ\\SYS64\\SHZLAUNCHD.EXE";
    fsnode_t *services = fs_lookup("C:\\SHZ\\SERVICES");
    process_t *p = 0;
    thread_t *t = 0;
    ldr_create_ex_t ex;
    int32_t st;
    unsigned waited;
    if (started || k64_cmdline_has("shz.nolaunchd") || !services || !services->is_dir || !fs_lookup(image)) return;
    started = 1;
    memset(&ex, 0, sizeof ex);
    ex.prepare = launchd_prepare;
    st = ldr_create_process_ex(0, image, image, "C:\\SHZ", &ex, &p, &t);
    if (st) { kprintf("K64 launchd: start failed, status %x\n", (uint32_t)st); return; }
    kprintf("K64 launchd: started pid %d\n", p->pid);
    for (waited = 0; waited < 5000 && !p->terminated; waited += 10) {
        kobject_t *o = ob_open_named("port:shz.launchd");
        if (o) { ob_deref(o); return; }
        thread_sleep_ms(10);
    }
    kprintf("K64 launchd: not ready after %u ms\n", waited);
}

/* Production boot profile: keep the real Win64 shell alive until it exits. A
 * kernel-created process retains its creation reference until proc_wait(), which
 * yields to its threads and safely reaps it. Do not use the QA autorun timeout. */
static int32_t protect_native_desktop(process_t *p,void *unused)
{
    (void)unused;
    process_saw_protect(p,SHZ_SAW_PROTECT_CRITICAL);
    return STATUS_SUCCESS;
}

unsigned k64_desktop(void)
{
    /* Shell selection: the ShizukuOS shell (SHZSHELL.EXE, built from shell/) is the default when its image is packed;
     * `shz.shell=shzdesk` and `shz.shell=shizuku` select the two earlier shells. A named shell that is missing fails
     * visibly (no silent substitution); only the unnamed default falls back to SHZDESK when the new image is absent. */
    const char *image = "C:\\SHZ\\SYS64\\SHZSHELL.EXE";
    char shell[16];
    process_t *p = 0;
    thread_t *t = 0;
    int64_t code = -1;
    int faulted = 1, pid, reaped, flush;
    int32_t st;
    ldr_create_ex_t desktop_launch;
    /* Installed boots use only the kernel-prepared logon helper, then the
     * actual standard child. Development without installed storage is explicit. */
    if(sfsk_system_volume(0)||k64_cmdline_has("shz.accounts=setup")) {
        /* The account authority admits only this image as the logon helper (auth_firstboot.h FIRSTBOOT_IMAGE). */
        image = "C:\\SHZ\\SYS64\\SHZDESK.EXE";
        fsnode_t *origin=fs_lookup(image);ldr_create_ex_t ex;int helper_failure;
        if(!origin||origin->is_dir||!origin->readonly||origin->backing!=FSB_RAM) {
            kprintf("K64 firstboot: trusted archive shell missing\n");return 1;
        }
        /* One round per sign-in: a sign-out ends that session's processes and shows the sign-in screen again. */
        unsigned round=0,failed=0;
        for(;;) {
            uint32_t session;
            memset(&ex,0,sizeof ex);ex.prepare=shz_auth_logon_prepare;ex.prepare_ctx=origin;ex.trusted_image=origin;
            st=ldr_create_process_ex(0,image,"SHZDESK.EXE --firstboot","C:\\SHZ",&ex,&p,&t);
            if(st){kprintf("K64 firstboot: prepared helper refused status=%x\n",(uint32_t)st);return 1;}
            process_saw_protect(p,SHZ_SAW_PROTECT_CRITICAL);
            pid=p->pid;kprintf("K64 firstboot: helper pid=%d\n",pid);
            k64_update_desktop_started(pid);
            k64_launchd();
            if(!round&&!failed){
                start_wlan_service();           /* after the helper: it must be prepared while no other process lives */
                start_time_service();
            }
            helper_failure=proc_wait(pid,&code,&faulted)||code||faulted;
            p=0;t=0;pid=shz_auth_logon_child_pid();
            if(!pid){
                kprintf("K64 firstboot: no authenticated session; helper-failed=%d\n",helper_failure);
                /* After a sign-out the screen comes back if it was closed; a failing helper gives up. */
                if(round&&++failed<5){thread_sleep_ms(500);continue;}
                return 1;
            }
            failed=0;
            kprintf("K64 desktop: authenticated session pid=%d\n",pid);
            k64_update_session_started();
            reaped=proc_wait(pid,&code,&faulted);
            kprintf("K64 desktop: authenticated exit=%x faulted=%d reaped=%d\n",(uint32_t)code,faulted,reaped);
            session=shz_auth_logoff_take();
            if(session){shz_auth_end_session(session);gin_access_reset();kprintf("K64 desktop: signed out session %u\n",session);}
            flush=vfs_flush_all();kprintf("K64 desktop: volume flush rc %d\n",flush);
            if(!session)return helper_failure||reaped||code||faulted||flush?1:0;
            ++round;
        }
    }
    if (!k64_cmdline_value("shz.shell", shell, sizeof shell)) {
        if (!strcmp(shell, "shzdesk")) image = "C:\\SHZ\\SYS64\\SHZDESK.EXE";
        else if (!strcmp(shell, "shizuku")) image = "C:\\SHZ\\SYS64\\SHIZUKU_SHELL.EXE";
        else if (strcmp(shell, "shzshell")) { kprintf("K64 desktop: result unknown-shell %s\n", shell); return 1; }
    } else if (!fs_lookup(image)) image = "C:\\SHZ\\SYS64\\SHZDESK.EXE";
    kprintf("K64 desktop: production profile (self-tests not run)\n");
    if (net_ensure_init()) {
        kprintf("K64 desktop: result network-init-failed\n");
        return 1;
    }
    /* Display, compositor and input use their normal, lazy initialisation when
     * the shell calls the graphics syscalls. Only the shell can report GUI ready. */
    start_wlan_service();
    start_time_service();
    kprintf("K64 desktop: starting %s\n", image);
    memset(&desktop_launch,0,sizeof desktop_launch);
    desktop_launch.prepare=protect_native_desktop;
    st = ldr_create_process_ex(0,image,image,"C:\\SHZ",&desktop_launch,&p,&t);
    if (st) {
        kprintf("K64 desktop: result start-failed status=%x\n", (uint32_t)st);
        return 1;
    }
    pid = p->pid;
    kprintf("K64 desktop: started pid %d\n", pid);
    k64_update_desktop_started(pid);
    reaped = proc_wait(pid, &code, &faulted);
    /* proc_wait may release the process slot; p and t are no longer usable. */
    if (reaped) {
        kprintf("K64 desktop: result wait-failed pid=%d rc=%d\n", pid, reaped);
        return 1;
    }
    kprintf("K64 desktop: result exited exit=%x faulted=%d reaped=%d\n",
            (uint32_t)code, faulted, reaped);
    flush = vfs_flush_all();
    kprintf("K64 desktop: volume flush rc %d\n", flush);
    return code != 0 || faulted || flush != 0 ? 1 : 0;
}

void k64_autorun(void)
{
    char ctl[128], image[200], cmdline[512], cwd[160];
    uint8_t *text;
    fsnode_t *n;
    uint64_t got = 0, timeout_s = 600, waited = 0, i = 0, next_beat = 10000;
    process_t *p = 0;
    thread_t *t = 0;
    int64_t code = -1;
    int faulted = 1, reaped = -1;
    int32_t st;
    if (k64_cmdline_value("shz.autorun", ctl, sizeof ctl)) return;
    image[0] = cmdline[0] = cwd[0] = 0;
    n = fs_lookup(ctl);
    if (!n || n->is_dir || n->size == 0 || n->size > 4096) {
        kprintf("K64 autorun: control file %s not found or unusable\n", ctl);
        return;
    }
    text = kzalloc(n->size + 1);
    if (!text) return;
    if (fs_read(n, 0, text, n->size, &got) || got != n->size) {
        kprintf("K64 autorun: cannot read %s\n", ctl);
        kfree(text);
        return;
    }
    while (i < got) {
        uint64_t e = i, eq;
        while (e < got && text[e] != '\n' && text[e] != '\r') ++e;
        for (eq = i; eq < e && text[eq] != '='; ++eq) { }
        if (eq < e) {
            const char *k = (const char *)text + i, *v = (const char *)text + eq + 1;
            const size_t kl = eq - i, vl = e - eq - 1;
            if (kl == 5 && !strncmp(k, "image", 5)) copy_value(image, sizeof image, v, vl);
            else if (kl == 7 && !strncmp(k, "cmdline", 7)) copy_value(cmdline, sizeof cmdline, v, vl);
            else if (kl == 3 && !strncmp(k, "cwd", 3)) copy_value(cwd, sizeof cwd, v, vl);
            else if (kl == 7 && !strncmp(k, "timeout", 7)) {
                uint64_t s = 0, j;
                for (j = 0; j < vl && v[j] >= '0' && v[j] <= '9'; ++j) s = s * 10 + (uint64_t)(v[j] - '0');
                if (s) timeout_s = s;
            }
        }
        i = e + 1;
    }
    kfree(text);
    if (!image[0]) { kprintf("K64 autorun: %s has no image= line\n", ctl); return; }
    if (!cwd[0]) {
        size_t cut = strlen(image);
        while (cut && image[cut - 1] != '\\') --cut;
        copy_value(cwd, sizeof cwd, image, cut > 3 ? cut - 1 : cut);
    }
    kprintf("K64 autorun: starting %s (cwd %s, timeout %u s)\n", image, cwd, (unsigned)timeout_s);
    kprintf("K64 autorun: command line: %s\n", cmdline[0] ? cmdline : image);
    start_wlan_service();
    st = ldr_create_process(0, image, cmdline[0] ? cmdline : image, cwd, &p, &t);
    if (st) {
        kprintf("K64 autorun: process creation failed, status %x\n", (uint32_t)st);
        kprintf("K64 autorun: result start-failed status=%x\n", (uint32_t)st);
        return;
    }
    kprintf("K64 autorun: started pid %d\n", p->pid);
    while (!(p->terminated && p->threads_alive == 0) && waited < timeout_s * 1000) {
        thread_sleep_ms(10);
        waited += 10;
        if (waited >= next_beat) {
            next_beat += 30000;
            kprintf("K64 autorun: heartbeat %u s: pid %d threads %d, %u free pages, kernel heap %u KiB used\n",
                    (unsigned)(waited / 1000), p->pid, p->threads_alive, (unsigned)pmm_free_count(),
                    (unsigned)(kheap_used() >> 10));
        }
    }
    if (!p->terminated || p->threads_alive) {
        uint64_t grace = 0;
        const int timed_out = !p->terminated;
        if (timed_out) {
            unsigned k;
            process_t *q;
            kprintf("K64 autorun: timeout after %u s; thread report of the live processes:\n", (unsigned)timeout_s);
            for (k = 1; (q = process_slot(k)) != 0; ++k) {
                if (!q->used || !q->pml4 || q->threads_alive <= 0) continue;
                kprintf("K64: process pid %d (%s), %d thread(s)%s\n", q->pid, q->name, q->threads_alive, q->terminated ? ", terminating" : "");
                k64_dump_threads(q);
            }
            kprintf("K64 autorun: terminating pid %d\n", p->pid);
            process_terminate(p, 0x102, 1);
        }
        while (p->threads_alive > 0 && grace < 10000) { thread_sleep_ms(10); grace += 10; }
        if (p->threads_alive > 0) {                 /* a thread that never leaves the kernel: do not block the boot on it */
            kprintf("K64 autorun: result %s exit=%x faulted=%d reaped=0 (%d thread(s) still alive) after %u ms\n",
                    timed_out ? "timeout" : "exited", (uint32_t)p->exit_code, p->faulted, p->threads_alive, (unsigned)waited);
            return;
        }
    }
    reaped = proc_wait(p->pid, &code, &faulted);
    kprintf("K64 autorun: result %s exit=%x faulted=%d reaped=%d after %u ms\n", waited >= timeout_s * 1000 ? "timeout" : "exited",
            (uint32_t)code, faulted, reaped, (unsigned)waited);
}
