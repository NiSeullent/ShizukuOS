/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 installer support (SHZSETUP.EXE): block-device enumeration, raw sector I/O and the post-setup power
 * request (syscalls 0xb0-0xbf, setup_abi.h), and the `shz.setup=auto` autostart run after the boot self-tests.
 */
#include "laptop_power.h"
#include "proc_internal.h"
#include "fs.h"
#include "blk_compat.h"
#include "setup_abi.h"
#include "setup_native_sys.h"
#include "archive_source.h"
#include "auth_policy.h"

extern int32_t ldr_create_process(process_t *parent, const char *image_path, const char *cmdline, const char *cwd,
                                  process_t **out_proc, thread_t **out_thread);

#define BOUNCE_BYTES (64u * 1024u)
static uint8_t *bounce;
static kmutex_t io_lock;
static int io_lock_ready;
static volatile int power_request = SHZ_SETUP_POWER_NONE;

/* `shz.setup=auto` is the unattended QA installer that the kernel itself launches from the boot archive. No account is
 * signed in, so exactly that process generation may use the raw sector calls, and only on RAM block devices; physical
 * disks stay behind the reviewed public target authority (0xb6) or a signed-in administrator. */
static process_t *unattended;
static uint64_t unattended_generation;
static fsnode_t *unattended_archive;            /* set when the accepted-archive payload is bound, see setup_autostart */

static int is_unattended(const process_t *p)
{
    return p && p == unattended && p->saw_generation == unattended_generation;
}

static blk_dev_t *dev_at(uint64_t index, uint32_t *parent)
{
    blk_dev_t *d;
    uint64_t i = 0;
    blk_ram_init();
    for (d = blk_first(); d; d = d->next, ++i) {
        if (i != index) continue;
        if (parent) {
            blk_dev_t *x;
            uint32_t j = 0;
            *parent = 0xffffffffu;
            for (x = blk_first(); x && d->parent; x = x->next, ++j)
                if (x == d->parent) { *parent = j; break; }
        }
        return d;
    }
    return 0;
}

static int32_t blk_query(process_t *p, uint64_t index, uint64_t out, uint64_t size)
{
    shz_setup_blk_info_t info;
    uint32_t parent;
    blk_dev_t *d = dev_at(index, &parent);
    if (!d) return STATUS_NO_MORE_ENTRIES;
    if (size < sizeof info) return STATUS_BUFFER_TOO_SMALL;
    memset(&info, 0, sizeof info);
    info.index = (uint32_t)index;
    info.flags = ((d->flags & BLK_F_PARTITION) || d->parent ? SHZ_SETUP_BLK_PARTITION : 0) |
                 (d->flags & BLK_F_READONLY || !d->write || blk_user_write_busy(d) ? SHZ_SETUP_BLK_READONLY : 0) |
                 (d->flags & BLK_F_REMOVABLE ? SHZ_SETUP_BLK_REMOVABLE : 0);
    memcpy(info.name, d->name, sizeof info.name - 1);
    if (blk_ram_serial(d, info.serial, sizeof info.serial)) {
        /* Actual driver-observed serial, when present; never fabricate one for
         * devices whose IDENTIFY path has not supplied a serial. */
        memcpy(info.serial,d->serial,sizeof d->serial < sizeof info.serial ? sizeof d->serial : sizeof info.serial - 1);
        info.serial[sizeof info.serial-1]=0;
    }
    info.sectors = d->sectors;
    info.sector_size = d->sector_size;
    info.parent = parent;
    return copy_to_user(p, out, &info, sizeof info) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int raw_allowed(process_t *p, uint64_t index)
{
    char serial[4];
    blk_dev_t *d;
    if (shz_auth_saw_force_allowed(p)) return 1;
    if (!is_unattended(p)) return 0;
    d = dev_at(index, 0);
    return d && !blk_ram_serial(d, serial, sizeof serial);
}

static int32_t blk_io(process_t *p, int write, uint64_t index, uint64_t lba, uint64_t count, uint64_t buf)
{
    blk_dev_t *d = dev_at(index, 0);
    uint64_t done = 0;
    int32_t st = STATUS_SUCCESS;
    unsigned per;
    if (!d) return STATUS_INVALID_HANDLE;
    if (!count || count > SHZ_SETUP_MAX_SECTORS || !d->sector_size || d->sector_size > BOUNCE_BYTES ||
        lba >= d->sectors || count > d->sectors - lba)
        return STATUS_INVALID_PARAMETER;
    if (write && ((d->flags & BLK_F_READONLY) || !d->write || blk_user_write_busy(d))) return STATUS_ACCESS_DENIED;
    if (!io_lock_ready) { mutex_init(&io_lock); io_lock_ready = 1; }
    mutex_lock(&io_lock);
    if (!bounce) bounce = kmalloc(BOUNCE_BYTES);
    if (!bounce) { mutex_unlock(&io_lock); return STATUS_NO_MEMORY; }
    per = BOUNCE_BYTES / d->sector_size;
    while (done < count && st == STATUS_SUCCESS) {
        const unsigned n = count - done < per ? (unsigned)(count - done) : per;
        const uint64_t bytes = (uint64_t)n * d->sector_size, uva = buf + done * d->sector_size;
        if (write) {
            if (copy_from_user(p, bounce, uva, bytes)) st = STATUS_ACCESS_VIOLATION;
            else if (blk_write(d, lba + done, n, bounce)) st = STATUS_IN_PAGE_ERROR;
        } else {
            if (blk_read(d, lba + done, n, bounce)) st = STATUS_IN_PAGE_ERROR;
            else if (copy_to_user(p, uva, bounce, bytes)) st = STATUS_ACCESS_VIOLATION;
        }
        done += n;
    }
    mutex_unlock(&io_lock);
    return st;
}

int32_t sys_ext_setup(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    (void)r;
    if ((num==SYS_NtShzSetupBlkRead || num==SYS_NtShzSetupBlkWrite ||
         num==SYS_NtShzSetupBlkFlush) && !raw_allowed(cur, a1))
        return STATUS_ACCESS_DENIED;
    if (num==SYS_NtShzSetupPower && !setup_target_prepared(cur) && !is_unattended(cur) &&
        !shz_auth_saw_force_allowed(cur)) return STATUS_ACCESS_DENIED;
    switch (num) {
    case 0xb5: return setup_native_syscall(cur,a1,a2);
    case 0xb6: return setup_target_syscall(cur,a1,a2);
    case SYS_NtShzSetupBlkQuery: return blk_query(cur, a1, a2, a3);
    case SYS_NtShzSetupBlkRead: return blk_io(cur, 0, a1, a2, a3, a4);
    case SYS_NtShzSetupBlkWrite: return blk_io(cur, 1, a1, a2, a3, a4);
    case SYS_NtShzSetupBlkFlush: {
        blk_dev_t *d = dev_at(a1, 0);
        if (!d) return STATUS_INVALID_HANDLE;
        return blk_flush(d) ? STATUS_IN_PAGE_ERROR : STATUS_SUCCESS;
    }
    case SYS_NtShzSetupPower:
        if (a1 > SHZ_SETUP_POWER_REBOOT) return STATUS_INVALID_PARAMETER;
        power_request = (int)a1;
        return STATUS_SUCCESS;
    default: return STATUS_INVALID_SYSTEM_SERVICE;
    }
}

/* ---------------------------------------------------------------- autostart */
#define SETUP_EXE "\\SHZ\\SETUP\\SHZSETUP.EXE"
#define SETUP_TIMEOUT_MS (60u * 60u * 1000u)

static int cmdline_has(const char *cmd, const char *word)
{
    const size_t n = strlen(word);
    const char *p = cmd;
    while (*p) {
        while (*p == ' ') ++p;
        if (!strncmp(p, word, n) && (p[n] == ' ' || p[n] == 0)) return 1;
        while (*p && *p != ' ') ++p;
    }
    return 0;
}

/* Runs inside process creation, before the installer's first instruction. */
static int32_t unattended_prepare(process_t *p, void *unused)
{
    (void)unused;
    if (unattended_archive) {
        const int32_t st = setup_target_prepare(p, unattended_archive);
        if (st) return st;
    }
    unattended = p;
    unattended_generation = p->saw_generation;
    return STATUS_SUCCESS;
}

void setup_autostart(const shz_bootinfo_t *bi)
{
    const char *cmd = SHZ_BOOTINFO_HAS(bi, cmdline) ? bi->cmdline : "";
    process_t *p = 0;
    thread_t *t = 0;
    int64_t code = -1;
    int faulted = 1, reaped = -1;
    uint64_t waited = 0;
    int32_t st;
    const int interactive = cmdline_has(cmd, "shz.setup=interactive");
    if (!interactive && !cmdline_has(cmd, "shz.setup=auto")) return;
    kprintf("K64 setup: shz.setup=%s, %d RAM block device(s); starting %s\n",
            interactive ? "interactive" : "auto", blk_ram_init(), SETUP_EXE);
    if (!fs_lookup(SETUP_EXE)) {
        kprintf("K64 setup: %s is not in the initial RAM archive\n", SETUP_EXE);
        kprintf("SETUP-RESULT: FAIL (installer missing)\n");
        return;
    }
    /* Only this actual boot supervisor constructs target authority. The loader
     * compares its actual readonly accepted-archive image before prepare runs.
     * Older private producer layouts retain their existing service when the
     * standard public payload does not exist; no raw fallback in public UI. */
    fsnode_t *origin=archive_source_bound_node(SETUP_EXE);
    ldr_create_ex_t ex;
    memset(&ex,0,sizeof ex);
    if(origin&&archive_source_bound_node("C:\\SHZ\\SETUP\\PAYLOAD\\manifest.json")&&
       archive_source_bound_node("C:\\SHZ\\SETUP\\PAYLOAD\\ESP.SIM")&&
       archive_source_bound_node("C:\\SHZ\\SETUP\\PAYLOAD\\SYSTEM.ARC")) {
        ex.trusted_image=origin;ex.prepare=setup_target_prepare;ex.prepare_ctx=origin;
    }
    if (!interactive) {
        unattended_archive = ex.prepare ? origin : 0;
        ex.trusted_image = fs_lookup(SETUP_EXE);        /* the loader takes only the readonly boot-archive image */
        ex.prepare = unattended_prepare;
        ex.prepare_ctx = 0;
    }
    st = ldr_create_process_ex(0, SETUP_EXE,
                          interactive ? "SHZSETUP.EXE /interactive" : "SHZSETUP.EXE /unattend C:\\SHZ\\SETUP\\SHZSETUP.INI",
                          "C:\\SHZ\\SETUP", &ex, &p, &t);
    if (st) {
        kprintf("K64 setup: SHZSETUP.EXE failed to start (%x)\n", (uint32_t)st);
        kprintf("SETUP-RESULT: FAIL (installer did not start)\n");
        return;
    }
    while (!(p->terminated && p->threads_alive == 0) && waited < SETUP_TIMEOUT_MS) {
        thread_sleep_ms(10);
        waited += 10;
    }
    if (!p->terminated) {
        kprintf("K64 setup: SHZSETUP.EXE timed out after %u s, terminating\n", SETUP_TIMEOUT_MS / 1000u);
        process_terminate(p, 0x102, 1);
    }
    reaped = proc_wait(p->pid, &code, &faulted);
    unattended = 0;
    kprintf("K64 setup: SHZSETUP.EXE exit=%d faulted=%d reaped=%d, power request %s\n", (int)code, faulted, reaped,
            power_request == SHZ_SETUP_POWER_REBOOT ? "reboot" : power_request == SHZ_SETUP_POWER_SHUTDOWN ? "shutdown" : "none");
#ifdef SHZ_STANDALONE
    if (power_request == SHZ_SETUP_POWER_REBOOT) {
        extern void vfs_shutdown(void);
        extern int shz_driver_bringup_quiesce(void);
        int q;
        /* Same commit + driver quiesce as the SHZ_HC_EXIT path (standalone64.c): the reset must not discard write-back data. */
        vfs_shutdown();
        q = shz_driver_bringup_quiesce();
        if (q) kprintf("K64 setup: driver quiesce reported %d flush failure(s) before reboot\n", q);
        if (k64_laptop_power_generation()) {                 /* FADT RESET_REG, only if laptop_power was opened */
            kprintf("K64 setup: rebooting (ACPI FADT reset register)\n");
            kprintf("K64 setup: ACPI reset did not reset the platform (%d), falling back to the keyboard controller\n",
                    k64_laptop_power_reset());
        }
        kprintf("K64 setup: rebooting (keyboard controller reset)\n");
        __asm__ volatile("outb %0, $0x64" :: "a"((uint8_t)0xfe));
        for (;;) __asm__ volatile("hlt");
    }
#endif
    if (interactive && power_request == SHZ_SETUP_POWER_SHUTDOWN) {
        kprintf("K64 setup: ending the standalone/domain profile after the shutdown request\n");
        shz_exit(code != 0 || faulted || reaped != 0 ? 1 : 0);
    }
    /* SHUTDOWN and NONE: return; kmain finishes and ends the domain (standalone: shz_exit ends the VM). */
}
