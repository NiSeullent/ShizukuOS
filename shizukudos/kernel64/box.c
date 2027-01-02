/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 sandbox compartments: who may reach what across a box wall (see box.h), and NtShzBox.
 *
 * Box files live in the RAM file system (C:\SHZ\BOXES\B<key>), so nothing a box writes reaches a disk unless its owner
 * (SANDBOX.EXE) encrypts it and stores it. A box disappears when its owner destroys it or dies: its programs are ended
 * and its files and registry hive are wiped. Keys and passwords are never seen by the kernel.
 *
 * Every check is derived from kernel state (process_t.box, the node tree, process generations), never from a path
 * string or a process name supplied by a caller.
 */
#include "box.h"
#include "fs.h"
#include "lockscreen.h"
#include "../abi/shz_box.h"

#define BOX_MAX 4
#define BOXES_DIR "C:\\SHZ\\BOXES"
#define BOX_ENV_CHARS 1024

typedef struct {
    uint32_t key;                       /* 0: free slot */
    uint32_t flags;                     /* SHZ_BOXF_* */
    int closing;                        /* no new programs; wiped when the last one is gone */
    process_t *owner;
    uint64_t owner_gen;                 /* process_t.saw_generation: never reused */
    fsnode_t *root;
    char root_path[64];
} box_t;

static box_t boxes[BOX_MAX];
static uint32_t next_key = 1;
static kmutex_t box_lock;               /* CREATE / DESTROY / wipe */

__attribute__((weak)) int32_t reg_box_hive_create(uint32_t key) { (void)key; return STATUS_NOT_SUPPORTED; }
__attribute__((weak)) void reg_box_hive_destroy(uint32_t key) { (void)key; }
__attribute__((weak)) void gclip_box_clear(uint32_t key) { (void)key; }
__attribute__((weak)) uint64_t gin_idle_ms(void) { return 0; }
__attribute__((weak)) int k64_lock_active(void) { return 0; }
__attribute__((weak)) int gfx_box_raise(process_t *target) { (void)target; return 0; }
__attribute__((weak)) void shz_auth_gui_grant(process_t *p) { (void)p; }

/* ---------------------------------------------------------------- lookup */
static box_t *box_by_key(uint32_t key)
{
    unsigned i;
    if (!key) return 0;
    for (i = 0; i < BOX_MAX; ++i)
        if (boxes[i].key == key) return &boxes[i];
    return 0;
}

static int owns(const box_t *b, const process_t *p)
{
    return b && p && b->owner == p && p->saw_generation == b->owner_gen;
}

/* `top` is n or one of its ancestors. */
static int under(const fsnode_t *n, const fsnode_t *top)
{
    for (; n; n = n->parent)
        if (n == top) return 1;
    return 0;
}

static box_t *box_of_node(const fsnode_t *n)
{
    unsigned i;
    for (; n; n = n->parent)
        for (i = 0; i < BOX_MAX; ++i)
            if (boxes[i].key && boxes[i].root == n) return &boxes[i];
    return 0;
}

uint32_t shz_box_of(const process_t *p) { return p ? p->box : 0; }
int shz_box_guarded(const process_t *p) { return p && p->box_guard; }

uint32_t shz_box_clipboard(const process_t *p)
{
    const box_t *b = p ? box_by_key(p->box) : 0;
    if (b && (b->flags & SHZ_BOXF_CLIPBOARD)) return 0;
    return p ? p->box : 0;
}
int shz_box_owns(uint32_t key, const process_t *p) { return owns(box_by_key(key), p); }

/* ---------------------------------------------------------------- processes */
int shz_box_process_access(process_t *a, process_t *b)
{
    if (a == b) return 1;
    if (!a || !b || b->box_guard) return 0;
    if (a->box == b->box) return 1;
    return b->box && owns(box_by_key(b->box), a);
}

int shz_box_process_listed(process_t *viewer, process_t *target)
{
    if (!viewer || !target) return 0;
    if (viewer->box) return target->box == viewer->box;
    return !target->box || owns(box_by_key(target->box), viewer);
}

/* ---------------------------------------------------------------- files */
int shz_box_node_access(process_t *p, const fsnode_t *n, int write)
{
    const box_t *b = box_of_node(n);
    const fsnode_t *dir;
    if (!p || !n) return -1;
    if (p->box) {
        const box_t *own = box_by_key(p->box);
        if (!own) return 0;
        if (b) return b == own;
        if (write) return 0;
        if (under(own->root, n)) return 1;                          /* the way down to its own root */
        dir = fs_lookup("C:\\SHZ");                                 /* the system: programs, DLLs, fonts, icons */
        if (!dir || !under(n, dir)) return 0;
        if (under(n, fs_lookup(BOXES_DIR))) return 0;
        dir = fs_lookup("C:\\SHZ\\ACCOUNTS");
        return !(dir && under(n, dir));
    }
    if (b) return owns(b, p);
    dir = fs_lookup(BOXES_DIR);
    if (dir && under(n, dir)) return n == dir && !write ? -1 : 0;
    return -1;
}

int shz_box_path_access(process_t *p, const char *path, int write)
{
    const fsnode_t *n;
    if (!p) return -1;
    FS_LOCKED();                                        /* the node found is walked up to its root below */
    n = fs_lookup(path);
    if (!n) n = fs_lookup_parent(path);                             /* creating: the directory decides */
    if (!n) return p->box ? 0 : -1;
    return shz_box_node_access(p, n, write);
}

int shz_box_list_visible(process_t *p, const fsnode_t *child)
{
    return !p || !p->box || shz_box_node_access(p, child, 0) == 1;
}

int shz_box_may_watch(process_t *p, const fsnode_t *dir)
{
    const box_t *b;
    const fsnode_t *shz;
    if (!p || !p->box) return 1;
    FS_LOCKED();
    b = box_of_node(dir);
    if (b) return b->key == p->box;
    shz = fs_lookup("C:\\SHZ");
    return shz && under(dir, shz) && !under(dir, fs_lookup(BOXES_DIR));
}

int shz_box_notify_visible(const fsnode_t *dir, const fsnode_t *n)
{
    const box_t *b = box_of_node(n);
    return !b || under(dir, b->root);
}

/* ---------------------------------------------------------------- system calls */
/* An allow-list: a system call added later is refused inside a box until someone decides it is safe there. Calls that
 * take handles, names or windows are checked again where they act (access, object names, window gates). */
int shz_box_syscall(process_t *p, uint32_t n)
{
    const box_t *b = box_by_key(p->box);
    if (!b) return 0;
    if (n >= SYS_NtShzSocket && n <= SYS_NtShzNetPing) return (b->flags & SHZ_BOXF_NET) != 0;
    if (n >= 0x50u && n <= 0x5fu) return 1;                          /* registry: reg_access_node */
    if (n >= 0x60u && n <= 0x7fu) return 1;                          /* windows, drawing, input: gfx_auth.h */
    if (n >= 0xc0u && n <= 0xcfu) return n != SYS_NtShzQueryKernelStats;   /* jobs, memory, named objects */
    if (n >= SYS_NtShzPortCreate && n <= SYS_NtShzPortReply) return 1;     /* ports that allow sandboxed callers */
    if (n >= SYS_NtOpenSection && n <= SYS_NtFlushVirtualMemory) return 1;
    if (n >= SYS_NtCreateIoCompletion && n <= SYS_NtShzCreateUserProcess) return 1;
    switch (n) {
    case SYS_NtShzIpcCall: case SYS_NtSetSystemTime:                 /* the clock is the host's */
        return 0;
    case SYS_NtQueryVolumeInformationFile: case SYS_NtLockFile: case SYS_NtUnlockFile: case SYS_NtShzQueryK32:
    case SYS_NtShzSetK32: case SYS_NtShzToken: case SYS_NtShzSecurityObject: case SYS_NtShzRandom:
    case SYS_NtOpenIoCompletion: case SYS_NtNotifyChangeDirectoryFile: case SYS_NtQueryTimer: case SYS_NtCreateSection:
    case SYS_NtShzGpuQuery: case SYS_NtShzGpuEdid:
    case SYS_NtShzSound:                                             /* playback; the output volume is refused */
        return 1;
    default:
        return n < 0x50u;                                            /* processes, threads, memory, files, waits */
    }
}

/* The box of a process, for port IPC (ipc_port.c): a nonzero key counts as sandboxed. */
uint64_t shz_box_key(process_t *p) { return p ? p->box : 0; }

/* ---------------------------------------------------------------- loader */
int shz_box_is_app(const fsnode_t *n)
{
    return n && n->readonly && n->backing == FSB_RAM && n == fs_lookup(SHZ_BOX_APP);
}

int32_t shz_box_inherit(process_t *creator, process_t *parent, process_t *child)
{
    const uint32_t key = creator && creator->box ? creator->box : parent ? parent->box : 0;
    const box_t *b;
    if (!key) return STATUS_SUCCESS;
    b = box_by_key(key);
    if (!b || b->closing) return STATUS_ACCESS_DENIED;
    child->box = key;
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- end of a box */
static unsigned members(uint32_t key, const process_t *except, uint32_t *pids, unsigned cap)
{
    unsigned i, n = 0;
    process_t *q;
    for (i = 1; (q = process_slot(i)) != 0; ++i) {
        if (!q->used || q == except || q->box != key || q->teardown) continue;
        if (pids && n < cap) pids[n] = (uint32_t)q->pid;
        ++n;
    }
    return n;
}

static void terminate_members(uint32_t key)
{
    unsigned i;
    process_t *q;
    for (i = 1; (q = process_slot(i)) != 0; ++i)
        if (q->used && q->box == key && !q->terminated)
            process_terminate(q, (int32_t)0xC000013A, 0);
}

/* Zeroes and removes everything below `dir`. A node that is still open is emptied and goes away on its last close. */
static void wipe(fsnode_t *dir)
{
    fsnode_t *c = dir->child, *next;
    for (; c; c = next) {
        next = c->sibling;
        if (c->is_dir) wipe(c);
        else if (!c->readonly && c->data) {
            memset(c->data, 0, c->cap);
            c->size = 0;
        }
        if (c->child) continue;
        if (c->open_count) c->delete_pending = 1;
        else fs_remove(c);
    }
}

static void finalize_closed(const process_t *except)
{
    unsigned i;
    mutex_lock(&box_lock);
    for (i = 0; i < BOX_MAX; ++i) {
        box_t *b = &boxes[i];
        fsnode_t *root;
        const uint32_t key = b->key;
        if (!key || !b->closing || members(key, except, 0, 0)) continue;
        root = b->root;
        FS_LOCKED();
        if (root) wipe(root);                        /* while the slot still marks these nodes as the box's */
        reg_box_hive_destroy(key);
        gclip_box_clear(key);
        if (root && !root->child && !root->open_count) fs_remove(root);
        memset(b, 0, sizeof *b);
    }
    mutex_unlock(&box_lock);
}

void shz_box_process_teardown(process_t *p)
{
    unsigned i;
    int owner = 0;
    for (i = 0; i < BOX_MAX; ++i) {
        box_t *b = &boxes[i];
        if (!b->key || !owns(b, p)) continue;
        owner = 1;
        b->closing = 1;
        b->owner = 0;
        terminate_members(b->key);
    }
    if (owner || p->box) finalize_closed(p);
}

/* ---------------------------------------------------------------- NtShzBox */
static void hex8(char *out, uint32_t v)
{
    static const char d[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 8; ++i) out[i] = d[(v >> (28 - 4 * i)) & 15];
}

static void join(char *out, size_t cap, const char *a, const char *b)
{
    size_t n = 0;
    while (*a && n + 1 < cap) out[n++] = *a++;
    while (*b && n + 1 < cap) out[n++] = *b++;
    out[n] = 0;
}

static int make_dir(const char *root, const char *sub)
{
    char path[96];
    fsnode_t *n;
    join(path, sizeof path, root, sub);
    n = fs_create(path, 1, 0);
    return n && n->is_dir;
}

static int32_t box_create(process_t *cur, shz_box_request *req)
{
    box_t *b = 0;
    fsnode_t *dir, *root = 0;
    char path[64];
    unsigned i, tries;
    uint32_t key = 0;
    int made = 0;
    int32_t st;
    if (req->flags & ~SHZ_BOXF_ALL) return STATUS_INVALID_PARAMETER;
    mutex_lock(&box_lock);
    for (i = 0; i < BOX_MAX; ++i)
        if (!boxes[i].key) { b = &boxes[i]; break; }
    if (!b) { st = STATUS_NO_MEMORY; goto done; }
    dir = fs_lookup(BOXES_DIR);
    if (!dir) dir = fs_create(BOXES_DIR, 1, 0);
    if (!dir || !dir->is_dir) { st = STATUS_UNSUCCESSFUL; goto done; }
    for (tries = 0; tries < 16 && !made; ++tries) {          /* a name someone prepared earlier is never adopted */
        key = next_key++;
        join(path, sizeof path, BOXES_DIR "\\B", "00000000");
        hex8(path + sizeof(BOXES_DIR "\\B") - 1, key);
        root = fs_create(path, 1, &made);
    }
    if (!made || !root) { st = STATUS_UNSUCCESSFUL; goto done; }
    memset(b, 0, sizeof *b);
    b->root = root;
    b->owner = cur;
    b->owner_gen = cur->saw_generation;
    b->flags = req->flags;
    memcpy(b->root_path, path, sizeof path);
    b->key = key;
    if (!make_dir(path, "\\Home") || !make_dir(path, "\\Home\\AppData") || !make_dir(path, "\\Temp")) st = STATUS_NO_MEMORY;
    else st = reg_box_hive_create(key);
    if (st) {
        wipe(root);
        fs_remove(root);
        memset(b, 0, sizeof *b);
        goto done;
    }
    req->box = key;
    memcpy(req->root, path, sizeof path);
done:
    mutex_unlock(&box_lock);
    return st;
}

static unsigned env_add(uint16_t *env, unsigned at, const char *key, const char *a, const char *b)
{
    const char *part[3] = { key, a, b };
    unsigned i;
    for (i = 0; i < 3; ++i) {
        const char *s = part[i];
        while (*s && at + 2 < BOX_ENV_CHARS) env[at++] = (uint8_t)*s++;
    }
    env[at++] = 0;
    return at;
}

static uint32_t box_env(const char *root, uint16_t *env)
{
    unsigned n = 0;
    n = env_add(env, n, "SystemRoot=", "C:\\SHZ", "");
    n = env_add(env, n, "SystemDrive=", "C:", "");
    n = env_add(env, n, "PATH=", "C:\\SHZ\\SYS64", "");
    n = env_add(env, n, "COMPUTERNAME=", "SHZ-K64", "");
    n = env_add(env, n, "OS=", "Windows_NT", "");
    n = env_add(env, n, "PROCESSOR_ARCHITECTURE=", "AMD64", "");
    n = env_add(env, n, "NUMBER_OF_PROCESSORS=", "1", "");
    n = env_add(env, n, "USERPROFILE=", root, "\\Home");
    n = env_add(env, n, "APPDATA=", root, "\\Home\\AppData");
    n = env_add(env, n, "LOCALAPPDATA=", root, "\\Home\\AppData");
    n = env_add(env, n, "TEMP=", root, "\\Temp");
    n = env_add(env, n, "TMP=", root, "\\Temp");
    n = env_add(env, n, "SHZ_BOX=", "1", "");
    env[n++] = 0;
    return n;
}

static int32_t box_prepare(process_t *child, void *ctx)
{
    child->box = *(const uint32_t *)ctx;
    return STATUS_SUCCESS;
}

static int32_t box_launch(process_t *cur, box_t *b, shz_box_request *req)
{
    const fsnode_t *node, *shz;
    ldr_create_ex_t ex;
    process_t *child = 0;
    thread_t *t = 0;
    uint16_t *env = 0, *cmd = 0;
    char cwd[96];
    uint32_t key = b->key;
    int chars;
    int32_t st;
    if (b->closing) return STATUS_ACCESS_DENIED;
    {
        FS_LOCKED();
        node = fs_lookup(req->image);
        if (!node || node->is_dir) return STATUS_OBJECT_NAME_NOT_FOUND;
        shz = fs_lookup("C:\\SHZ");
        if (box_of_node(node) != b &&
            (!shz || !under(node, shz) || under(node, fs_lookup(BOXES_DIR)) || node == fs_lookup(SHZ_BOX_APP)))
            return STATUS_ACCESS_DENIED;
    }
    env = kmalloc(BOX_ENV_CHARS * sizeof *env);
    cmd = kmalloc(sizeof req->command * sizeof *cmd);
    if (!env || !cmd) { st = STATUS_NO_MEMORY; goto done; }
    chars = utf8_to_utf16(req->command[0] ? req->command : req->image, cmd, sizeof req->command);
    if (chars < 0) { st = STATUS_INVALID_PARAMETER; goto done; }
    memset(&ex, 0, sizeof ex);
    ex.cmdline = cmd;
    ex.cmdline_chars = (uint32_t)chars;
    ex.env = env;
    ex.env_chars = box_env(b->root_path, env);
    ex.suspended = 1;
    ex.prepare = box_prepare;
    ex.prepare_ctx = &key;
    join(cwd, sizeof cwd, b->root_path, "\\Home");
    st = ldr_create_process_ex(cur, req->image, req->command[0] ? req->command : req->image, cwd, &ex, &child, &t);
    if (st) goto done;
    req->pid = (uint32_t)child->pid;
    shz_auth_gui_grant(child);          /* it may come to the front even though the Sandbox window is there */
    t->suspend_count = 0;
    thread_resume(t);
    thread_creator_release(t);
done:
    kfree(env);
    kfree(cmd);
    return st;
}

static int terminated(const char *s, size_t n)
{
    while (n--)
        if (!*s++) return 1;
    return 0;
}

int32_t sys_ext_box(process_t *cur, uint64_t arg, uint64_t bytes)
{
    shz_box_request *req;
    box_t *b;
    int32_t st;
    if (bytes != sizeof *req) return STATUS_INVALID_PARAMETER;
    /* Only the trusted Sandbox program, outside every box, may ask. */
    if (!cur->box_guard || cur->box) return STATUS_ACCESS_DENIED;
    req = kmalloc(sizeof *req);
    if (!req) return STATUS_NO_MEMORY;
    if (copy_from_user(cur, req, arg, sizeof *req)) { st = STATUS_ACCESS_VIOLATION; goto done; }
    if (req->version != SHZ_BOX_VERSION || req->size != sizeof *req || req->reserved ||
        !terminated(req->image, sizeof req->image) || !terminated(req->command, sizeof req->command)) {
        st = STATUS_INVALID_PARAMETER;
        goto done;
    }
    if (req->op == SHZ_BOX_CREATE) st = box_create(cur, req);
    else if (req->op == SHZ_BOX_RAISE) {
        unsigned i;
        process_t *q;
        st = STATUS_INVALID_PARAMETER;
        for (i = 1; (q = process_slot(i)) != 0; ++i)
            if (q != cur && q->used && !q->terminated && q->box_guard && gfx_box_raise(q)) { st = STATUS_SUCCESS; break; }
    } else {
        b = box_by_key(req->box);
        if (!owns(b, cur)) { st = STATUS_INVALID_PARAMETER; goto done; }
        switch (req->op) {
        case SHZ_BOX_DESTROY:
            b->closing = 1;
            terminate_members(req->box);
            finalize_closed(0);
            st = box_by_key(req->box) ? STATUS_PENDING : STATUS_SUCCESS;
            break;
        case SHZ_BOX_STOP:
            terminate_members(req->box);
            st = STATUS_SUCCESS;
            break;
        case SHZ_BOX_LAUNCH: st = box_launch(cur, b, req); break;
        case SHZ_BOX_INFO:
            memset(req->pids, 0, sizeof req->pids);
            req->count = members(b->key, 0, req->pids, SHZ_BOX_MAX_PIDS);
            req->flags = b->flags | (k64_lock_active() ? SHZ_BOXF_SCREEN_LOCKED : 0);
            req->idle_ms = gin_idle_ms();
            memcpy(req->root, b->root_path, sizeof req->root);
            st = STATUS_SUCCESS;
            break;
        case SHZ_BOX_SET_FLAGS:
            if (req->flags & ~SHZ_BOXF_ALL) st = STATUS_INVALID_PARAMETER;
            else { b->flags = req->flags; st = STATUS_SUCCESS; }
            break;
        default: st = STATUS_INVALID_PARAMETER; break;
        }
    }
    if (st >= 0 && copy_to_user(cur, arg, req, sizeof *req)) st = STATUS_ACCESS_VIOLATION;
done:
    kfree(req);
    return st;
}
