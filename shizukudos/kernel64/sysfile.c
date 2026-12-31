/* SPDX-License-Identifier: GPL-2.0-only
 * File-related system calls over the Kernel64 file systems (fs.c: RAM C:\, initrd, disk volumes; NT structures and
 * semantics).
 */
#include "fs.h"
#include "auth_policy.h"
#include "fs_policy.h"
#include "box.h"
#include "../kcommon/nt_file_rights.h"

/* Internal status companions; public NT signatures and existing void cleanup
 * ABI are unchanged. Volume callbacks may block: never under IRQ-off. */
extern int fs_remove_checked(fsnode_t *n);
static int32_t file_mutation_status(int rc)
{
    if(!rc)return STATUS_SUCCESS;
    if(rc==-2)return STATUS_DISK_FULL;
    if(rc==-3)return STATUS_DIRECTORY_NOT_EMPTY;
    if(rc==-4)return STATUS_ACCESS_DENIED;
    if(rc==-5)return STATUS_NOT_SUPPORTED;
    return (int32_t)0xC0000185; /* STATUS_IO_DEVICE_ERROR: volume refused/failed. */
}
static int32_t file_truncate_status(fsnode_t *n,uint64_t size)
{
    if(!n)return STATUS_INVALID_HANDLE;
    if(n->is_dir)return STATUS_FILE_IS_A_DIRECTORY;
    if(n->readonly)return (int32_t)0xC00000A2; /* STATUS_MEDIA_WRITE_PROTECTED */
    if((n->attrs&FILE_ATTRIBUTE_READONLY)||fs_policy_denied(n,FS_OP_WRITE))return STATUS_ACCESS_DENIED;
    if(n->view)return STATUS_SHARING_VIOLATION;
    if(n->backing==FSB_DISK&&(!n->vol||!n->vol->truncate))return STATUS_NOT_SUPPORTED;
    return file_mutation_status(fs_truncate(n,size));
}

struct ustr { uint16_t length, maxlen; uint32_t pad; uint64_t buffer; };
struct objattr { uint32_t length, pad; uint64_t root, name; uint32_t attributes, pad2; uint64_t sd, sqos; };
struct iosb { uint64_t status; uint64_t information; };

extern int64_t stack_arg(process_t *p, struct regs *r, unsigned n);
extern int k32_lock_conflict(const file_t *f, uint64_t off, uint64_t len, int write);       /* sysk32.c: byte-range locks */
extern void k32_locks_release(const file_t *f);
/* NT driver host hooks (ntdrv_io.c): open a \Device / \??\ device file, and route reads/writes
 * on a device handle to the IRP path. ntdrv_open_device_file returns 0x7fff0002 for a name that
 * is not a device, so the normal file-system path continues. */
extern int32_t ntdrv_open_device_file(process_t *p, const char *path, uint32_t access, uint64_t phandle, uint64_t iosb);
extern int ntdrv_file_dispatch(process_t *p, struct regs *r, uint32_t num, uint64_t handle, int32_t *st_out);

#define IO_OPENED 1
#define IO_CREATED 2
#define IO_OVERWRITTEN 3
#define IO_SUPERSEDED 0
#define IO_EXISTS 4
#define IO_DOES_NOT_EXIST 5
#define FILE_READ_DATA 1
#define FILE_WRITE_DATA 2
#define FILE_APPEND_DATA 4
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define DELETE_ACCESS 0x10000u
#define FILE_WRITE_ATTRIBUTES 0x100u
#define GENERIC_ALL 0x10000000u
#ifndef STATUS_FILE_LOCK_CONFLICT
#define STATUS_FILE_LOCK_CONFLICT ((int32_t)0xC0000054)
#endif
#ifndef STATUS_MEDIA_WRITE_PROTECTED
#define STATUS_MEDIA_WRITE_PROTECTED ((int32_t)0xC00000A2)
#endif

extern int64_t filetime_now(void);                  /* wall-clock FILETIME (sysx.c, the same clock as NtQuerySystemTime) */

/* File times are kept as the millisecond tick count of the moment they happened; they become FILETIMEs of the real wall clock by adding
 * the wall-clock FILETIME of tick 0, taken from the Supervisor RTC the first time a time is needed. */
static uint64_t ft_of_ticks(uint64_t ticks)
{
    static uint64_t base;
    if (!base) base = (uint64_t)filetime_now() - ticks_now() * 10000ull;
    return base + ticks * 10000ull;
}

/* A node is write-protected if it lives in the read-only initrd or carries FILE_ATTRIBUTE_READONLY. */
static int node_ro(const fsnode_t *n) { return n->readonly || (n->attrs & FILE_ATTRIBUTE_READONLY); }

/* fs_write / fs_truncate failure (fs.h: -2 volume full; -1 I/O error, refused or read-only). */
static int32_t fs_change_status(int rc) { return rc == -2 ? STATUS_DISK_FULL : STATUS_ACCESS_DENIED; }

/* FILE_DELETE_ON_CLOSE on a disk volume that cannot delete. */
static int delete_unsupported(const fsnode_t *n, uint32_t options)
{
    return (options & FILE_DELETE_ON_CLOSE) && n->backing == FSB_DISK && !(n->vol && n->vol->remove);
}

/* Times explicitly set with FileBasicInformation win; otherwise a disk node reports its directory entry's times (FAT has no
 * separate access time: the write time is reported) and a RAM node the ticks of its creation / last change. */
static uint64_t node_time(const fsnode_t *n, int which)              /* 0 creation, 1 last access, 2 last write */
{
    uint64_t c, w;
    if (which == 0 && n->ft_create) return (uint64_t)n->ft_create;
    if (which == 1 && n->ft_access) return (uint64_t)n->ft_access;
    if (which != 0 && n->ft_write) return (uint64_t)n->ft_write;
    if (n->backing == FSB_DISK) {
        fs_node_times(n, &c, &w);
        return which == 0 ? c : w;
    }
    return ft_of_ticks(which == 0 ? n->ctime : n->mtime);
}

/* FileInternalInformation.IndexNumber and the FileId of the directory classes: the same value for one file. A disk node
 * is identified by where its directory entry lives (stable across mounts); the volume root and RAM nodes by their node id. */
static uint64_t node_file_id(const fsnode_t *n)
{
    if (n->backing == FSB_DISK && n->dir_cluster) return (uint64_t)n->dir_cluster << 32 | n->dir_offset;
    return n->id;
}

static int set_iosb(process_t *p, uint64_t user, int32_t status, uint64_t info)
{
    struct iosb v;
    if (!user) return 0;
    v.status = (uint64_t)(int64_t)status;
    v.information = info;
    return copy_to_user(p, user, &v, sizeof v);
}

static int32_t read_ustr(process_t *p, uint64_t uva, char *out, size_t cap)
{
    struct ustr u;
    uint16_t tmp[260];
    if (copy_from_user(p, &u, uva, sizeof u)) return STATUS_ACCESS_VIOLATION;
    if (u.length & 1 || u.length / 2 >= 260) return STATUS_OBJECT_NAME_INVALID;
    if (u.length && copy_from_user(p, tmp, u.buffer, u.length)) return STATUS_ACCESS_VIOLATION;
    if (utf16_to_utf8(tmp, u.length / 2, out, cap) < 0) return STATUS_OBJECT_NAME_INVALID;
    return STATUS_SUCCESS;
}

/* Console device objects handed out as standard handles. */
kobject_t *console_object(int output)
{
    kobject_t *o = ob_create(OB_FILE, 0);
    file_t *f = kzalloc(sizeof *f);
    if (!o || !f) { if (o) ob_deref(o); if (f) kfree(f); return 0; }
    f->console = output ? 2 : 1;
    f->access = GENERIC_READ | GENERIC_WRITE;
    f->options = 0x20;
    o->u.file.file = f;
    return o;
}

/* The NUL device (\\??\\NUL): a file object that takes every write and reports end of file on every read. */
static kobject_t *null_object(uint32_t access, uint32_t options)
{
    kobject_t *o = ob_create(OB_FILE, 0);
    file_t *f = kzalloc(sizeof *f);
    if (!o || !f) { if (o) ob_deref(o); if (f) kfree(f); return 0; }
    f->console = 3;
    f->access = access;
    f->options = options;
    o->u.file.file = f;
    o->u.file.access = access;
    return o;
}

static int path_is_nul(const char *path)
{
    static const char want[] = "\\??\\nul";
    unsigned i;
    for (i = 0; want[i]; ++i) {
        char c = path[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c != want[i]) return 0;
    }
    return path[i] == 0;
}

/* Consume one actual node owner exactly once. A closing file or section never
 * reads the node again after dropping a non-last owner. The last owner keeps
 * the namespace node allocated until the checked callback returns; failure
 * clears delete_pending and preserves the actual node for an explicit retry. */
int32_t file_node_release_status(fsnode_t *node)
{
    const uint64_t flags=irq_save();int remove;
    if(!node||!node->open_count){irq_restore(flags);return STATUS_INVALID_HANDLE;}
    --node->open_count;
    remove=node->open_count==0&&node->delete_pending;
    irq_restore(flags);
    return remove?file_mutation_status(fs_remove_checked(node)):STATUS_SUCCESS;
}
int32_t file_object_closed_status(kobject_t *o)
{
    file_t *f;fsnode_t *node;int32_t status=STATUS_SUCCESS;
    const uint64_t flags=irq_save();
    if (o->refs > 1) {irq_restore(flags);return STATUS_SUCCESS;} /* live handle/I/O pins remain */
    f = __atomic_exchange_n(&o->u.file.file,0,__ATOMIC_ACQ_REL); /* one CPU gets the final cleanup */
    if (!f) {irq_restore(flags);return STATUS_SUCCESS;}
    node=f->node;f->node=0;
    irq_restore(flags);
    k32_locks_release(f);                               /* closing the last handle drops the byte-range locks of the file object */
    if(node)status=file_node_release_status(node);
    if (f->dir_pattern) kfree(f->dir_pattern);
    kfree(f);
    return status;
}
void file_object_closed(kobject_t *o)
{
    const int32_t st=file_object_closed_status(o);
    if(st)kprintf("K64 file: deferred cleanup failed status=%x; namespace retained\n",(uint32_t)st);
}

/* Sandbox listing filter (box.c); the weak body serves host tests that build this file alone. */
__attribute__((weak)) int shz_box_list_visible(process_t *p, const fsnode_t *child) { (void)p; (void)child; return 1; }

/* Status for a path that does not exist: STATUS_OBJECT_PATH_NOT_FOUND when its directory is missing (or is not a directory),
 * STATUS_OBJECT_NAME_NOT_FOUND when only the last component is. */
static int32_t missing_status(const char *path)
{
    char dir[300];
    size_t n = strlen(path), cut = n;
    fsnode_t *d;
    if (n >= sizeof dir) return STATUS_OBJECT_PATH_NOT_FOUND;
    while (cut && path[cut - 1] == '\\') --cut;                   /* ignore a trailing separator */
    while (cut && path[cut - 1] != '\\') --cut;
    if (!cut) return STATUS_OBJECT_NAME_NOT_FOUND;
    memcpy(dir, path, cut);
    dir[cut] = 0;
    d = fs_lookup(dir);
    return d && d->is_dir && !d->delete_pending ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_OBJECT_PATH_NOT_FOUND;
}

/* NtCreateFile(h, access, oa, iosb, alloc_size, attrs, share, disposition, options, ea, ea_len) and
 * NtOpenFile(h, access, oa, iosb, share, options): the open form has no disposition (FILE_OPEN) and its options are
 * the 6th argument (reading NtCreateFile's 9th slot there picked up whatever the caller's stack held). */
static int32_t sys_create_file(process_t *p, struct regs *r, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, int open_only)
{
    struct objattr oa;
    char path[300];
    const uint32_t disposition = open_only ? FILE_OPEN : (uint32_t)stack_arg(p, r, 8);
    const uint32_t options = (uint32_t)stack_arg(p, r, open_only ? 6 : 9);
    const uint32_t fattrs = open_only ? 0 : (uint32_t)stack_arg(p, r, 6);
    int32_t st;
    fsnode_t *n;
    int created = 0;
    uint64_t info = IO_OPENED;
    file_t *f;
    kobject_t *o;
    uint32_t h;
    (void)fattrs;
    if (a2 >> 32) return STATUS_ACCESS_DENIED;
    a2 = shz_file_access((uint32_t)a2);
    /* A disposition or close option cannot add rights to the requested handle.
     * Check before lookup, creation or truncation can change the filesystem. */
    if ((disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF) &&
        !(a2 & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA))) return STATUS_ACCESS_DENIED;
    if ((disposition == FILE_SUPERSEDE || (options & FILE_DELETE_ON_CLOSE)) &&
        !(a2 & (GENERIC_ALL | DELETE_ACCESS))) return STATUS_ACCESS_DENIED;
    if (copy_from_user(p, &oa, a3, sizeof oa) || oa.length < sizeof oa) return STATUS_ACCESS_VIOLATION;
    if (!oa.name) return STATUS_OBJECT_NAME_INVALID;
    st = read_ustr(p, oa.name, path, sizeof path);
    if (st) return st;
    /* A drive letter without a mounted volume names no device (Windows: the \??\Z: link is missing, so the path is not found). */
    if (path[0] == '\\' && path[1] == '?' && path[2] == '?' && path[3] == '\\' && path[4] && path[5] == ':' && !fs_root_of(path[4]))
        return STATUS_OBJECT_PATH_NOT_FOUND;
    if (path_is_nul(path)) {
        if (options & FILE_DIRECTORY_FILE) return STATUS_NOT_A_DIRECTORY;
        o = null_object((uint32_t)a2, options);
        if (!o) return STATUS_NO_MEMORY;
        st = handle_insert(p, o, (uint32_t)a2, &h);
        if (st) file_object_closed(o);
        ob_deref(o);
        if (st) return st;
        if (copy_to_user(p, a1, &(uint64_t){h}, 8)) { handle_close(p, h); return STATUS_ACCESS_VIOLATION; }
        set_iosb(p, a4, STATUS_SUCCESS, IO_OPENED);
        return STATUS_SUCCESS;
    }
    /* console pseudo-devices */
    if (!strcmp(path, "\\??\\CONOUT$") || !strcmp(path, "\\??\\CONIN$")) {
        o = console_object(!strcmp(path, "\\??\\CONOUT$"));
        if (!o) return STATUS_NO_MEMORY;
        ((file_t *)o->u.file.file)->access = (uint32_t)a2;       /* Explicit opens retain the requested rights. */
        o->u.file.access = (uint32_t)a2;
        st = handle_insert(p, o, (uint32_t)a2, &h);
        if (st) file_object_closed(o);
        ob_deref(o);
        if (st) return st;
        if (copy_to_user(p, a1, &(uint64_t){h}, 8)) { handle_close(p, h); return STATUS_ACCESS_VIOLATION; }
        set_iosb(p, a4, STATUS_SUCCESS, IO_OPENED);
        return STATUS_SUCCESS;
    }
    if(!shz_auth_path_access(p,path,(a2 & (GENERIC_WRITE|GENERIC_ALL|DELETE_ACCESS|FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_ATTRIBUTES|0x40000u|0x80000u))||disposition!=FILE_OPEN||(options&FILE_DELETE_ON_CLOSE)))return STATUS_ACCESS_DENIED;
    if (!p->box) {  /* NT driver host: a "\Device\..." / "\??\..." / "\DosDevices\..." name opens a device (IRP_MJ_CREATE) */
        int32_t dst = ntdrv_open_device_file(p, path, (uint32_t)a2, a1, a4);
        if (dst != (int32_t)0x7fff0002) return dst;
    }
    n = fs_lookup(path);
    if (n && n->delete_pending) n = 0;
    switch (disposition) {
    case FILE_OPEN: if (!n) { st = missing_status(path); set_iosb(p, a4, st, IO_DOES_NOT_EXIST); return st; } break;
    case FILE_CREATE: if (n) { set_iosb(p, a4, STATUS_OBJECT_NAME_COLLISION, IO_EXISTS); return STATUS_OBJECT_NAME_COLLISION; } break;
    case FILE_OVERWRITE: if (!n) return missing_status(path); break;
    case FILE_SUPERSEDE: case FILE_OPEN_IF: case FILE_OVERWRITE_IF: break;
    default: return STATUS_INVALID_PARAMETER;
    }
    if (!n) {
        n = fs_create(path, (options & FILE_DIRECTORY_FILE) != 0, &created);
        if (!n) return fs_lookup("\\") ? STATUS_OBJECT_PATH_NOT_FOUND : STATUS_OBJECT_NAME_INVALID;
        info = IO_CREATED;
    } else {
        if ((options & FILE_DIRECTORY_FILE) && !n->is_dir) return STATUS_NOT_A_DIRECTORY;
        if ((options & FILE_NON_DIRECTORY_FILE) && n->is_dir) return STATUS_FILE_IS_A_DIRECTORY;
        if (!n->is_dir && (disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE)) {
            if(!(a2&(GENERIC_WRITE|GENERIC_ALL|FILE_WRITE_DATA))){set_iosb(p,a4,STATUS_ACCESS_DENIED,0);return STATUS_ACCESS_DENIED;}
            if (delete_unsupported(n, options)) return STATUS_NOT_SUPPORTED;               /* refuse before discarding data */
            st=file_truncate_status(n,0);
            if(st){set_iosb(p,a4,st,0);return st;}
            info = disposition == FILE_SUPERSEDE ? IO_SUPERSEDED : IO_OVERWRITTEN;
        }
    }
    if ((a2 & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE_ACCESS)) && node_ro(n) && !created)
        return STATUS_ACCESS_DENIED;
    if (delete_unsupported(n, options))
        return STATUS_NOT_SUPPORTED;                                                        /* volume cannot delete */
    if (n->is_dir && (a2 & (GENERIC_WRITE | FILE_WRITE_DATA))) return STATUS_FILE_IS_A_DIRECTORY;
    f = kzalloc(sizeof *f);
    o = ob_create(OB_FILE, 0);
    if (!f || !o) { if (o) ob_deref(o); if (f) kfree(f); return STATUS_NO_MEMORY; }
    f->node = n;
    f->access = (uint32_t)a2;
    f->options = options;
    f->append = (a2 & FILE_APPEND_DATA) && !(a2 & FILE_WRITE_DATA);
    ++n->open_count;
    if (options & FILE_DELETE_ON_CLOSE) n->delete_pending = 1;
    o->u.file.file = f;
    o->u.file.access = (uint32_t)a2;
    st = handle_insert(p, o, (uint32_t)a2, &h);
    if (st) file_object_closed(o);
    ob_deref(o);
    if (st) return st;
    if (copy_to_user(p, a1, &(uint64_t){h}, 8)) { handle_close(p, h); return STATUS_ACCESS_VIOLATION; }
    set_iosb(p, a4, STATUS_SUCCESS, info);
    return STATUS_SUCCESS;
}

static int32_t sys_rw_file(process_t *p, struct regs *r, uint64_t handle, int write, file_t *f, uint32_t access)
{
    const uint64_t iosb = (uint64_t)stack_arg(p, r, 5), buf = (uint64_t)stack_arg(p, r, 6);
    const uint64_t len = (uint64_t)(uint32_t)stack_arg(p, r, 7), off_ptr = (uint64_t)stack_arg(p, r, 8);
    uint64_t off, done = 0;
    uint8_t *tmp;
    uint64_t chunk;
    const int append = write && !(shz_file_access(access) & FILE_WRITE_DATA) &&
                       (shz_file_access(access) & FILE_APPEND_DATA);
    if (!f) return STATUS_INVALID_HANDLE;
    /* Duplication can reduce a handle's rights without changing file_t.access.
     * The captured handle grant, including for consoles and NUL, is decisive. */
    if (write ? !shz_file_can_write(access) : !shz_file_can_read(access)) return STATUS_ACCESS_DENIED;
    if (f->console == 3) {                                  /* NUL: real access and caller-buffer checks */
        int32_t st = write || !len ? STATUS_SUCCESS : STATUS_END_OF_FILE;
        if (write) {
            uint8_t discard[256];
            uint64_t left = len, at = buf;
            while (left) {
                uint64_t n = left < sizeof discard ? left : sizeof discard;
                if (copy_from_user(p, discard, at, n)) return STATUS_ACCESS_VIOLATION;
                at += n; left -= n;
            }
        }
        set_iosb(p, iosb, st, write ? len : 0);
        return st;
    }
    if (f->console) {
        if (write) {
            char line[128];
            uint64_t left = len, at = buf;
            const int bridged = p->console_sink != 0;           /* WIN64 subsystem bridge (subsys64.c) */
            while (left) {
                chunk = left > sizeof line - 1 ? sizeof line - 1 : left;
                if (copy_from_user(p, line, at, chunk)) return STATUS_ACCESS_VIOLATION;
                line[chunk] = 0;
                if (bridged && subsys64_console_write(p, handle == 12 ? 2 : 1, line, chunk)) {
                    left -= chunk; at += chunk;
                    continue;
                }
                {
                    /* console output goes to the Supervisor console, tagged with the process */
                    static char pending[256];
                    static unsigned plen;
                    uint64_t i;
                    for (i = 0; i < chunk; ++i) {
                        if (line[i] == '\r') continue;
                        if (line[i] == '\n' || plen >= sizeof pending - 1) {
                            pending[plen] = 0;
                            kprintf("[win64 %s pid %d] %s\n", p->name, p->pid, pending);
                            plen = 0;
                            if (line[i] == '\n') continue;
                        }
                        pending[plen++] = line[i];
                    }
                }
                left -= chunk; at += chunk;
            }
            set_iosb(p, iosb, STATUS_SUCCESS, len);
            return STATUS_SUCCESS;
        }
        if (p->console_sink && len) {                       /* bridged stdin: blocks until data, EOF or termination */
            uint8_t tmp[256];
            uint64_t got = 0;
            if (subsys64_console_read(p, tmp, len > sizeof tmp ? sizeof tmp : len, &got)) {
                if (got && copy_to_user(p, buf, tmp, got)) return STATUS_ACCESS_VIOLATION;
                set_iosb(p, iosb, got ? STATUS_SUCCESS : STATUS_END_OF_FILE, got);
                return got ? STATUS_SUCCESS : STATUS_END_OF_FILE;
            }
        }
        set_iosb(p, iosb, STATUS_END_OF_FILE, 0);          /* no console input source without the bridge */
        return STATUS_END_OF_FILE;
    }
    if (!f->node || f->node->is_dir) return STATUS_INVALID_PARAMETER;
    if (off_ptr) {
        if (copy_from_user(p, &off, off_ptr, 8)) return STATUS_ACCESS_VIOLATION;
        if ((int64_t)off < 0) off = append ? f->node->size : f->pos;   /* FILE_USE_FILE_POINTER_POSITION */
    } else {
        off = f->pos;
    }
    if (append) off = f->node->size;
    if (len && k32_lock_conflict(f, off, len, write)) return STATUS_FILE_LOCK_CONFLICT;      /* byte-range locks held through other handles */
    tmp = kmalloc(len > 65536 ? 65536 : len ? len : 1);
    if (!tmp) return STATUS_NO_MEMORY;
    {
        uint64_t left = len, at = buf;
        while (left) {
            chunk = left > 65536 ? 65536 : left;
            if (write) {
                int rc;
                if (copy_from_user(p, tmp, at, chunk)) { kfree(tmp); return STATUS_ACCESS_VIOLATION; }
                rc = fs_write(f->node, off + done, tmp, chunk);
                if (rc) { kfree(tmp); set_iosb(p, iosb, fs_change_status(rc), done); return fs_change_status(rc); }
                done += chunk;
            } else {
                uint64_t got = 0;
                const int rc = fs_read(f->node, off + done, tmp, chunk, &got);
                /* A failed (or overlong) chunk delivers nothing, whatever it reports in got; earlier chunks were
                 * copied out and are counted, like a failed write. The file pointer stays, as for a failed write. */
                if (rc || got > chunk) {
                    kfree(tmp);
                    set_iosb(p, iosb, STATUS_UNSUCCESSFUL, done);
                    return STATUS_UNSUCCESSFUL;
                }
                if (got && copy_to_user(p, at, tmp, got)) { kfree(tmp); return STATUS_ACCESS_VIOLATION; }
                done += got;
                if (got < chunk) break;
            }
            left -= chunk; at += chunk;
        }
    }
    kfree(tmp);
    f->pos = off + done;
    if (!write && done == 0 && len) {
        set_iosb(p, iosb, STATUS_END_OF_FILE, 0);
        return STATUS_END_OF_FILE;
    }
    set_iosb(p, iosb, STATUS_SUCCESS, done);
    return STATUS_SUCCESS;
}

struct basicinfo { uint64_t create, access, write, change; uint32_t attrs, pad; };
struct stdinfo { int64_t alloc, eof; uint32_t links; uint8_t delete_pending, directory; uint16_t pad; };

/* The volume-relative name of the file behind `f` as UTF-16 (FileNameInformation and FileAllInformation); STATUS_SUCCESS or
 * STATUS_OBJECT_NAME_INVALID when it does not fit. The complete chain is bounded without silently discarding ancestors.
 * FileAllInformation layout: Microsoft ntifs.h FILE_ALL_INFORMATION, fixed size 104, FileName offset 100:
 * https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_all_information
 * The original E1 proposal is preserved under docs/shizukudos10/reports/e1-proposed/. */
static int32_t file_name_utf16(const file_t *f, uint16_t *w, uint32_t cap, uint32_t *nchars_out)
{
    const fsnode_t *chain[128];
    uint32_t depth = 0, nchars = 0;
    const fsnode_t *n;
    if (!cap) return STATUS_OBJECT_NAME_INVALID;
    if (f->console == 1 || f->console == 2) {
        const char *device = f->console == 1 ? "\\CONIN$" : "\\CONOUT$";
        while (*device) {
            if (nchars == cap) return STATUS_OBJECT_NAME_INVALID;
            w[nchars++] = (uint8_t)*device++;
        }
        *nchars_out = nchars;
        return STATUS_SUCCESS;
    }
    for (n = f->node; n && n->parent; n = n->parent) {
        if (depth == sizeof chain / sizeof chain[0]) return STATUS_OBJECT_NAME_INVALID;
        chain[depth++] = n;
    }
    if (!depth) { w[nchars++] = '\\'; }
    while (depth) {
        const fsnode_t *c = chain[--depth];
        int wn;
        if (nchars + 1 >= cap) return STATUS_OBJECT_NAME_INVALID;
        w[nchars++] = '\\';
        wn = utf8_to_utf16(c->name, w + nchars, cap - nchars);
        if (wn < 0) return STATUS_OBJECT_NAME_INVALID;
        nchars += (uint32_t)wn;
    }
    *nchars_out = nchars;
    return STATUS_SUCCESS;
}

static int32_t sys_query_info_file(process_t *p, struct regs *r, uint64_t iosb, uint64_t buf, uint64_t len, file_t *f, uint32_t access)
{
    const uint32_t cls = (uint32_t)stack_arg(p, r, 5);
    if (!f) return STATUS_INVALID_HANDLE;
    access = shz_file_access(access);
    switch (cls) {
    case 8: {                                            /* FileAccessInformation: this handle's grant */
        if (len < 4) return STATUS_BUFFER_TOO_SMALL;
        if (copy_to_user(p, buf, &access, 4)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, 4);
        return STATUS_SUCCESS;
    }
    case 4: {                                            /* FileBasicInformation */
        struct basicinfo b;
        if (len < sizeof b) return STATUS_BUFFER_TOO_SMALL;
        memset(&b, 0, sizeof b);
        if (f->node) { b.create = node_time(f->node, 0); b.write = node_time(f->node, 2); b.access = node_time(f->node, 1);
                       b.change = b.write; b.attrs = f->node->attrs; }
        else b.attrs = f->console == 1 || f->console == 2 ? 0x40 : FILE_ATTRIBUTE_NORMAL;      /* console pseudo-device: FILE_ATTRIBUTE_DEVICE marks it for GetFileType */
        if (copy_to_user(p, buf, &b, sizeof b)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, sizeof b);
        return STATUS_SUCCESS;
    }
    case 5: {                                            /* FileStandardInformation */
        struct stdinfo s;
        if (len < sizeof s) return STATUS_BUFFER_TOO_SMALL;
        memset(&s, 0, sizeof s);
        if (f->node) { s.eof = (int64_t)f->node->size; s.alloc = (int64_t)((f->node->size + 4095) & ~4095ull);
                       s.directory = f->node->is_dir; s.delete_pending = f->node->delete_pending; s.links = 1; }
        if (copy_to_user(p, buf, &s, sizeof s)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, sizeof s);
        return STATUS_SUCCESS;
    }
    case 18: {                                           /* FileAllInformation (what libuv's stat asks for): 104 bytes without the name */
        uint8_t all[104];
        uint16_t w[512];
        struct basicinfo b;
        struct stdinfo sd;
        int64_t idx = f->node ? (int64_t)node_file_id(f->node) : 0;
        uint32_t nchars = 0, total, room, copy, mode = f->options & 0x183e, zero = 0;
        int64_t pos = (int64_t)f->pos;
        int32_t st = STATUS_SUCCESS;
        if (len < sizeof all) return STATUS_INFO_LENGTH_MISMATCH;
        memset(&b, 0, sizeof b);
        memset(&sd, 0, sizeof sd);
        if (f->node) {
            b.create = node_time(f->node, 0); b.write = node_time(f->node, 2); b.access = node_time(f->node, 1);
            b.change = b.write; b.attrs = f->node->attrs;
            sd.eof = (int64_t)f->node->size; sd.alloc = (int64_t)((f->node->size + 4095) & ~4095ull);
            sd.directory = f->node->is_dir; sd.delete_pending = f->node->delete_pending; sd.links = 1;
            st = file_name_utf16(f, w, 512, &nchars);
            if (st) return st;
        } else {
            b.attrs = f->console == 1 || f->console == 2 ? 0x40 : FILE_ATTRIBUTE_NORMAL;
            if (f->console == 1 || f->console == 2) {
                st = file_name_utf16(f, w, 512, &nchars);
                if (st) return st;
            }
        }
        memset(all, 0, sizeof all);
        memcpy(all + 0, &b, 40);                          /* FILE_BASIC_INFORMATION */
        memcpy(all + 40, &sd, 24);                        /* FILE_STANDARD_INFORMATION */
        memcpy(all + 64, &idx, 8);                        /* FILE_INTERNAL_INFORMATION */
        memcpy(all + 72, &zero, 4);                       /* FILE_EA_INFORMATION: no extended attributes */
        memcpy(all + 76, &access, 4);                     /* FILE_ACCESS_INFORMATION */
        memcpy(all + 80, &pos, 8);                        /* FILE_POSITION_INFORMATION */
        memcpy(all + 88, &mode, 4);                       /* FILE_MODE_INFORMATION: FILE_SYNCHRONOUS_IO_NONALERT */
        memcpy(all + 92, &zero, 4);                       /* FILE_ALIGNMENT_INFORMATION: byte aligned */
        total = nchars * 2;
        memcpy(all + 96, &total, 4);                      /* FILE_NAME_INFORMATION.FileNameLength; the name follows at 100 */
        room = (uint32_t)len - 100;
        copy = total < room ? total : room & ~1u;
        if (copy_to_user(p, buf, all, 100) || (copy && copy_to_user(p, buf + 100, w, copy))) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS, 100 + copy);
        return copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }
    case 6: {                                            /* FileInternalInformation: {LARGE_INTEGER IndexNumber} */
        int64_t idx = f->node ? (int64_t)node_file_id(f->node) : 0;
        if (len < 8) return STATUS_BUFFER_TOO_SMALL;
        if (copy_to_user(p, buf, &idx, 8)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, 8);
        return STATUS_SUCCESS;
    }
    case 9: {                                            /* FileNameInformation: {ULONG FileNameLength; WCHAR FileName[]}, volume-relative */
        uint16_t w[512];
        uint32_t nchars = 0, total, room, copy;
        int32_t st;
        if (!f->node && f->console != 1 && f->console != 2) return STATUS_INVALID_PARAMETER;
        if (len < 4) return STATUS_BUFFER_TOO_SMALL;
        st = file_name_utf16(f, w, 512, &nchars);
        if (st) return st;
        total = nchars * 2;
        room = (uint32_t)len - 4;
        copy = total < room ? total : room & ~1u;
        if (copy_to_user(p, buf, &total, 4) || (copy && copy_to_user(p, buf + 4, w, copy))) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS, 4 + copy);
        return copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }
    case 58: {                                           /* FileVolumeNameInformation: {ULONG DeviceNameLength; WCHAR DeviceName[]} */
        static const char dev[] = "\\Device\\HarddiskVolume";
        uint16_t w[32];
        uint32_t nchars = 0, total, room, copy, num, div;
        const char l = f->node ? fs_letter_of(f->node) : 0;
        if (!l) return STATUS_INVALID_PARAMETER;             /* console handles and unmounted nodes have no volume */
        if (len < 4) return STATUS_BUFFER_TOO_SMALL;
        for (num = 0; dev[num]; ++num) w[nchars++] = (uint8_t)dev[num];
        num = fs_volume_number(l);
        for (div = 10; div <= num; div *= 10) { }
        for (div /= 10; div; div /= 10) w[nchars++] = (uint16_t)('0' + num / div % 10);
        total = nchars * 2;
        room = (uint32_t)len - 4;
        copy = total < room ? total : room & ~1u;
        if (copy_to_user(p, buf, &total, 4) || (copy && copy_to_user(p, buf + 4, w, copy))) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS, 4 + copy);
        return copy < total ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }
    case 14: {                                           /* FilePositionInformation */
        int64_t pos = (int64_t)f->pos;
        if (len < 8) return STATUS_BUFFER_TOO_SMALL;
        if (copy_to_user(p, buf, &pos, 8)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, 8);
        return STATUS_SUCCESS;
    }
    case 35: {                                           /* FileAttributeTagInformation */
        uint32_t v[2] = { f->node ? f->node->attrs : FILE_ATTRIBUTE_NORMAL, 0 };
        if (len < 8) return STATUS_BUFFER_TOO_SMALL;
        if (copy_to_user(p, buf, v, 8)) return STATUS_ACCESS_VIOLATION;
        set_iosb(p, iosb, STATUS_SUCCESS, 8);
        return STATUS_SUCCESS;
    }
    default: return STATUS_INVALID_INFO_CLASS;
    }
}

static int32_t sys_set_info_file(process_t *p, struct regs *r, uint64_t iosb, uint64_t buf, uint64_t len, file_t *f, uint32_t access)
{
    const uint32_t cls = (uint32_t)stack_arg(p, r, 5);
    if (!f) return STATUS_INVALID_HANDLE;
    access = shz_file_access(access);
    if ((cls == 10 || cls == 13) && !(access & DELETE_ACCESS)) return STATUS_ACCESS_DENIED;
    if (cls == 20 && !(access & FILE_WRITE_DATA)) return STATUS_ACCESS_DENIED;
    if (cls == 4 && !(access & FILE_WRITE_ATTRIBUTES)) return STATUS_ACCESS_DENIED;
    switch (cls) {
    case 14: {                                           /* position */
        int64_t pos;
        if (len < 8 || copy_from_user(p, &pos, buf, 8)) return STATUS_ACCESS_VIOLATION;
        if (pos < 0) return STATUS_INVALID_PARAMETER;
        f->pos = (uint64_t)pos;
        set_iosb(p, iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case 20: {                                           /* FileEndOfFileInformation */
        int64_t eof;int32_t status;
        if (!f->node || len < 8 || copy_from_user(p, &eof, buf, 8)) return STATUS_ACCESS_VIOLATION;
        if (eof < 0) return STATUS_INVALID_PARAMETER;
        if(!(f->access&(GENERIC_WRITE|GENERIC_ALL|FILE_WRITE_DATA))||!shz_auth_node_access(p,f->node,1))status=STATUS_ACCESS_DENIED;
        else status=file_truncate_status(f->node,(uint64_t)eof);
        if(status){set_iosb(p,iosb,status,0);return status;}
        set_iosb(p, iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case 10: {                                           /* FileRenameInformation: {u8 replace, root, u32 len, WCHAR name[]} */
        uint8_t hdr[20];
        uint16_t w[260];
        char newpath[300];
        fsnode_t *dst, *dir;
        char leaf[96];
        uint32_t chars;
        if (f->node && f->node->backing == FSB_DISK && !(f->node->vol && f->node->vol->rename))
            return STATUS_NOT_SUPPORTED;                                                     /* volume cannot rename */
        if (!f->node || node_ro(f->node) || !shz_auth_node_access(p, f->node, 1) || len < 20 || copy_from_user(p, hdr, buf, 20))
            return STATUS_ACCESS_DENIED;
        chars = *(uint32_t *)(hdr + 16) / 2;
        if (chars >= 260 || len < 20 + chars * 2ull || copy_from_user(p, w, buf + 20, chars * 2ull)) return STATUS_INVALID_PARAMETER;
        if (utf16_to_utf8(w, chars, newpath, sizeof newpath) < 0) return STATUS_OBJECT_NAME_INVALID;
        if(!shz_auth_path_access(p,newpath,1))return STATUS_ACCESS_DENIED;
        {                                                /* the target directory must be on the file's volume (a disk volume refuses renames above) */
            char dpath[300];
            size_t cut = strlen(newpath);
            const fsnode_t *a, *b;
            while (cut && newpath[cut - 1] != '\\') --cut;
            memcpy(dpath, newpath, cut);
            dpath[cut] = 0;
            a = cut ? fs_lookup(dpath) : 0;
            b = f->node;
            if (a) {
                while (a->parent) a = a->parent;
                while (b->parent) b = b->parent;
                if (a != b) return (int32_t)0xC00000D4;              /* STATUS_NOT_SAME_DEVICE */
            }
        }
        if (f->node->backing == FSB_DISK) {                  /* on-disk rename/move (ShizukuFS) */
            const int rc = fs_rename(f->node, newpath, hdr[0] != 0);
            if (rc) return rc == -3 ? STATUS_OBJECT_NAME_COLLISION : rc == -2 ? STATUS_DISK_FULL : STATUS_ACCESS_DENIED;
            set_iosb(p, iosb, STATUS_SUCCESS, 0);
            return STATUS_SUCCESS;
        }
        dst = fs_lookup(newpath);
        if (dst && dst != f->node) {
            if (!hdr[0] || dst->is_dir || node_ro(dst)) return STATUS_OBJECT_NAME_COLLISION;
            fs_remove(dst);
        }
        fs_notify_suppress = 1;                              /* reported below as one rename (ipc_notify.c) */
        dir = fs_create(newpath, f->node->is_dir, 0);       /* create the destination entry (empty) ... */
        fs_notify_suppress = 0;
        if (!dir) return STATUS_OBJECT_PATH_NOT_FOUND;
        if (dir != f->node) {                                /* ... then move the payload into it */
            fs_notify_rename(f->node, dir);
            dir->data = f->node->data; dir->size = f->node->size; dir->cap = f->node->cap; dir->attrs = f->node->attrs;
            dir->child = f->node->child;
            { fsnode_t *c; for (c = dir->child; c; c = c->sibling) c->parent = dir; }
            dir->open_count = f->node->open_count;
            dir->id = f->node->id;                            /* a rename keeps the file's identity, times and attributes */
            dir->ctime = f->node->ctime; dir->mtime = f->node->mtime;
            dir->ft_create = f->node->ft_create; dir->ft_access = f->node->ft_access; dir->ft_write = f->node->ft_write;
            f->node->data = 0; f->node->size = f->node->cap = 0; f->node->child = 0;
            f->node->delete_pending = 1;
            fs_notify_suppress = 1;
            fs_remove(f->node);
            fs_notify_suppress = 0;
            f->node = dir;
        }
        (void)leaf;
        set_iosb(p, iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case 4: {                                            /* FileBasicInformation: times (0 and -1 leave a time alone) and attributes (0 = unchanged) */
        struct basicinfo b;
        uint32_t a;
        if (!f->node || len < sizeof b || copy_from_user(p, &b, buf, sizeof b)) return STATUS_ACCESS_VIOLATION;
        if (f->node->readonly) return STATUS_MEDIA_WRITE_PROTECTED;                                 /* initrd files live on read-only media */
        /* The disk volume code (disk.c) has no operation that rewrites a directory entry's attributes or times, and keeping them
         * only in the node would report values the media does not hold: a disk node accepts the request only when it changes nothing. */
        if (f->node->backing == FSB_DISK &&
            (b.attrs || (b.create && b.create != ~0ull) || (b.access && b.access != ~0ull) || (b.write && b.write != ~0ull)))
            return STATUS_NOT_SUPPORTED;
        if (b.attrs) {
            a = b.attrs & (FILE_ATTRIBUTE_READONLY | 0x2 | 0x4 | 0x20 | 0x100 | 0x1000 | 0x2000);   /* readonly, hidden, system, archive, temporary, offline, not indexed */
            if (b.attrs & ~(a | FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_DIRECTORY)) return STATUS_INVALID_PARAMETER;
            f->node->attrs = f->node->is_dir ? (a | FILE_ATTRIBUTE_DIRECTORY) : (a ? a : FILE_ATTRIBUTE_NORMAL);
        }
        if (b.create && b.create != ~0ull) f->node->ft_create = (int64_t)b.create;
        if (b.access && b.access != ~0ull) f->node->ft_access = (int64_t)b.access;
        if (b.write && b.write != ~0ull) f->node->ft_write = (int64_t)b.write;
        set_iosb(p, iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case 13: {                                           /* FileDispositionInformation */
        uint8_t del;
        if (!f->node || copy_from_user(p, &del, buf, 1)) return STATUS_ACCESS_VIOLATION;
        if(!(f->access&(DELETE_ACCESS|GENERIC_ALL))||!shz_auth_node_access(p,f->node,1))return STATUS_ACCESS_DENIED;
        if(!f->node->parent||f->node->view)return STATUS_CANNOT_DELETE;
        if (node_ro(f->node)) return STATUS_ACCESS_DENIED;
        if (del && f->node->backing == FSB_DISK && !(f->node->vol && f->node->vol->remove))
            return STATUS_NOT_SUPPORTED;                                                     /* volume cannot delete */
        if (del && f->node->is_dir) {
            fs_populate(f->node);                            /* disk directories: know the children first */
            if (f->node->child) return STATUS_DIRECTORY_NOT_EMPTY;
        }
        f->node->delete_pending = del != 0;
        set_iosb(p, iosb, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case 11:                                             /* FileLinkInformation (CreateHardLink) */
        /* A file of this RAM file system is one directory entry with its own payload (fsnode), so a second name for the same
         * file cannot exist. The volume does not report FILE_SUPPORTS_HARD_LINKS (sysk32.c FileFsAttributeInformation) and, like
         * FAT, refuses the request as an invalid device request. */
        if (!f->node) return STATUS_INVALID_PARAMETER;
        return (int32_t)0xC0000010;                      /* STATUS_INVALID_DEVICE_REQUEST */
    default: return STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQueryDirectoryFile information classes and where their fields sit (documented Windows x64 layouts; entries are
 * 8-byte aligned and linked by NextEntryOffset):
 *   1 FileDirectoryInformation        name length @60, FileName @64
 *   2 FileFullDirectoryInformation    name length @60, EaSize @64, FileName @68
 *   3 FileBothDirectoryInformation    ... EaSize @64, ShortNameLength @68 (CCHAR), ShortName[12] @70, FileName @94
 *  12 FileNamesInformation            name length @8, FileName @12
 *  37 FileIdBothDirectoryInformation  as 3 up to ShortName, FileId @96, FileName @104
 *  38 FileIdFullDirectoryInformation  as 2 up to EaSize, FileId @72, FileName @80
 * Classes 1/2/3/37/38 share: FileIndex @4, CreationTime @8, LastAccessTime @16, LastWriteTime @24, ChangeTime @32,
 * EndOfFile @40, AllocationSize @48, FileAttributes @56. (kernel32's FindFirstFile on the lead branch, k32_file.c
 * fill_find, reads FileName at 92 instead of 94: a user-mode bug; the kernel writes the documented layout.) */
static int dir_class_layout(uint32_t cls, unsigned *name_off, unsigned *len_off)
{
    switch (cls) {
    case 1: *name_off = 64; *len_off = 60; return 1;
    case 2: *name_off = 68; *len_off = 60; return 1;
    case 3: *name_off = 94; *len_off = 60; return 1;
    case 12: *name_off = 12; *len_off = 8; return 1;
    case 37: *name_off = 104; *len_off = 60; return 1;
    case 38: *name_off = 80; *len_off = 60; return 1;
    default: return 0;
    }
}

static uint16_t up16(uint16_t c) { return c >= 'a' && c <= 'z' ? (uint16_t)(c - 32) : c; }

/* FsRtlIsNameInExpression-style match, case-insensitive (ASCII folding): '*' any run, '?' one character,
 * DOS_STAR '<' any run up to the last '.', DOS_QM '>' one character or nothing before a '.'/the end,
 * DOS_DOT '"' a '.' or nothing at the end. */
static int wild(const uint16_t *p, const uint16_t *n)
{
    for (;;) {
        const uint16_t c = *p;
        if (!c) return !*n;
        if (c == '*') {
            while (*p == '*') ++p;
            if (!*p) return 1;
            for (; *n; ++n) if (wild(p, n)) return 1;
            return wild(p, n);
        }
        if (c == '<') {                                  /* DOS_STAR: consumes up to (not past) the name's last '.' */
            const uint16_t *last_dot = 0, *q, *limit;
            for (q = n; *q; ++q) if (*q == '.') last_dot = q;
            limit = last_dot ? last_dot : q;
            for (q = n; q <= limit; ++q) if (wild(p + 1, q)) return 1;
            return 0;
        }
        if (c == '>') {                                  /* DOS_QM */
            if (!*n || *n == '.') { ++p; continue; }
            ++p; ++n; continue;
        }
        if (c == '"') {                                  /* DOS_DOT */
            if (*n == '.') { ++p; ++n; continue; }
            if (!*n) { ++p; continue; }
            return 0;
        }
        if (!*n) return 0;
        if (c != '?' && up16(c) != up16(*n)) return 0;
        ++p; ++n;
    }
}

static int32_t sys_query_directory(process_t *p, struct regs *r, uint64_t iosb_unused, file_t *f, uint32_t access)
{
    const uint64_t iosb = (uint64_t)stack_arg(p, r, 5), buf = (uint64_t)stack_arg(p, r, 6);
    const uint64_t len = (uint64_t)(uint32_t)stack_arg(p, r, 7);
    const uint32_t cls = (uint32_t)stack_arg(p, r, 8);
    const int single = (int)(stack_arg(p, r, 9) & 0xff), restart = (int)(stack_arg(p, r, 11) & 0xff);
    const uint64_t name_us = (uint64_t)stack_arg(p, r, 10);
    fsnode_t *c;
    fsnode_t *next_child;
    unsigned dot_phase;
    uint64_t idx = 0, written = 0, prev_at = 0;
    unsigned name_off, len_off;
    int first_call;
    (void)iosb_unused;
    if (!f || !f->node) return STATUS_INVALID_HANDLE;
    if (!shz_file_can_read(access)) return STATUS_ACCESS_DENIED;
    if (!f->node->is_dir) return STATUS_NOT_A_DIRECTORY;
    if (!dir_class_layout(cls, &name_off, &len_off)) return STATUS_INVALID_INFO_CLASS;
    if (restart) f->dir_index = 0;
    first_call = !f->dir_started || restart;
    if (first_call && (name_us || !f->dir_started)) {    /* the pattern is fixed by the first call (or a restart) */
        struct ustr u;
        uint16_t *pat = 0;
        if (name_us) {
            if (copy_from_user(p, &u, name_us, sizeof u)) return STATUS_ACCESS_VIOLATION;
            if (u.length & 1 || u.length > 512) return STATUS_OBJECT_NAME_INVALID;
            if (u.length) {
                pat = kzalloc(u.length + 2u);
                if (!pat) return STATUS_NO_MEMORY;
                if (copy_from_user(p, pat, u.buffer, u.length)) { kfree(pat); return STATUS_ACCESS_VIOLATION; }
            }
        }
        if (f->dir_pattern) kfree(f->dir_pattern);
        f->dir_pattern = pat;
    }
    f->dir_started = 1;
    fs_populate(f->node);                                /* disk directory: enumerate on first use */
    next_child = f->node->child;
    dot_phase = f->node->parent ? 0 : 2;                  /* volume roots have no parent entries */
    while (dot_phase < 2 || next_child) {
        uint8_t entry[112 + FS_NAME_MAX * 2 + 8];
        uint16_t wname[FS_NAME_MAX];
        uint32_t nchars = 0, size;
        const char *entry_name;
        int hierarchy_entry = dot_phase < 2;
        int wn;
        /* NT callers enumerate the real directory and parent identities as
         * '.' and '..'. libuv skips these names before reporting empty lists;
         * omitting them made its first empty scan fail with NO_SUCH_FILE. */
        if (hierarchy_entry) {
            c = dot_phase == 0 ? f->node : f->node->parent;
            entry_name = dot_phase++ == 0 ? "." : "..";
        } else {
            c = next_child;
            next_child = c->sibling;
            entry_name = c->name;
        }
        if (c->delete_pending) continue;
        if (!hierarchy_entry && !shz_box_list_visible(p, c)) continue;
        if (idx++ < f->dir_index) continue;
        wn = utf8_to_utf16(entry_name, wname, FS_NAME_MAX);
        nchars = wn < 0 ? 0 : (uint32_t)wn;
        if (f->dir_pattern && !wild(f->dir_pattern, wname)) { ++f->dir_index; continue; }
        memset(entry, 0, name_off);
        *(uint32_t *)(entry + 4) = (uint32_t)idx;                              /* FileIndex */
        *(uint32_t *)(entry + len_off) = nchars * 2;                           /* FileNameLength */
        if (cls != 12) {
            *(uint64_t *)(entry + 8) = node_time(c, 0);
            *(uint64_t *)(entry + 16) = node_time(c, 1);                       /* LastAccessTime */
            *(uint64_t *)(entry + 24) = node_time(c, 2);
            *(uint64_t *)(entry + 32) = node_time(c, 2);                       /* ChangeTime */
            *(uint64_t *)(entry + 40) = c->size;
            *(uint64_t *)(entry + 48) = (c->size + 4095) & ~4095ull;
            *(uint32_t *)(entry + 56) = c->attrs;
        }
        if ((cls == 3 || cls == 37) && !hierarchy_entry && c->alias[0]) {       /* ShortName: the 8.3 alias */
            unsigned k;
            for (k = 0; c->alias[k] && k < 12; ++k) *(uint16_t *)(entry + 70 + 2 * k) = (uint8_t)c->alias[k];
            entry[68] = (uint8_t)(k * 2);
        }
        if (cls == 37 || cls == 38)                                            /* FileId: FileInternalInformation's IndexNumber */
            *(uint64_t *)(entry + (cls == 37 ? 96 : 72)) = node_file_id(c);
        memcpy(entry + name_off, wname, nchars * 2);
        size = (uint32_t)(name_off + nchars * 2);
        size = (size + 7) & ~7u;
        if (written + name_off + nchars * 2 > len) {
            if (!written) {
                set_iosb(p, iosb, STATUS_BUFFER_OVERFLOW, 0);
                return len < name_off ? STATUS_BUFFER_TOO_SMALL : STATUS_BUFFER_OVERFLOW;
            }
            break;
        }
        if (written) {                                   /* patch the previous NextEntryOffset */
            uint32_t next = (uint32_t)(written - prev_at);
            if (copy_to_user(p, buf + prev_at, &next, 4)) return STATUS_ACCESS_VIOLATION;
        }
        if (copy_to_user(p, buf + written, entry, name_off + nchars * 2)) return STATUS_ACCESS_VIOLATION;
        prev_at = written;
        written += size;
        ++f->dir_index;
        if (single) break;
        if (written >= len) break;
    }
    if (!written) {
        const int32_t st = first_call ? STATUS_NO_SUCH_FILE : STATUS_NO_MORE_FILES;
        set_iosb(p, iosb, st, 0);
        return st;
    }
    set_iosb(p, iosb, STATUS_SUCCESS, written);
    return STATUS_SUCCESS;
}

/* Kernel-only entry for the I/O router, whose IRP already retains the object.
 * The caller must hold the same referenced object/grant returned by handle_ref. */
int32_t sysfile_rw_captured(process_t *p, struct regs *r, uint32_t num, uint64_t handle, kobject_t *held, uint32_t access)
{
    file_t *f;
    int32_t dst;
    const int write = num == SYS_NtWriteFile;
    if (num != SYS_NtReadFile && num != SYS_NtWriteFile) return STATUS_INVALID_PARAMETER;
    if (!held || held->type != OB_FILE || !(f = held->u.file.file)) return STATUS_INVALID_HANDLE;
    if (write ? !shz_file_can_write(access) : !shz_file_can_read(access)) return STATUS_ACCESS_DENIED;
    if (f->node && !shz_auth_node_access(p, f->node, write)) return STATUS_ACCESS_DENIED;
    /* Filesystem objects cannot become driver objects if the handle is reused.
     * Native driver objects retain their existing separate dispatch contract. */
    if (!f->node && ntdrv_file_dispatch(p, r, num, handle, &dst)) return dst;
    return sys_rw_file(p, r, handle, write, f, access);
}

static int32_t sysfile_dispatch_body(process_t *p, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                                     kobject_t *held, uint32_t access, int *handled)
{
    file_t *f = held ? held->u.file.file : 0;
    *handled = 1;
    if(num==SYS_NtReadFile||num==SYS_NtWriteFile||num==SYS_NtSetInformationFile||num==SYS_NtQueryInformationFile||num==SYS_NtQueryDirectoryFile||num==SYS_NtFlushBuffersFile) {
        const int write=num==SYS_NtWriteFile||(num==SYS_NtSetInformationFile&&(uint32_t)stack_arg(p,r,5)!=14);
        if(f&&f->node&&!shz_auth_node_access(p,f->node,write))return STATUS_ACCESS_DENIED;
    }
    switch (num) {
    case SYS_NtCreateFile: return sys_create_file(p, r, a1, a2, a3, a4, 0);
    case SYS_NtOpenFile: return sys_create_file(p, r, a1, a2, a3, a4, 1);
    case SYS_NtReadFile: case SYS_NtWriteFile: return sysfile_rw_captured(p, r, num, a1, held, access);
    case SYS_NtQueryInformationFile: return sys_query_info_file(p, r, a2, a3, a4, f, access);
    case SYS_NtSetInformationFile: return sys_set_info_file(p, r, a2, a3, a4, f, access);
    case SYS_NtQueryDirectoryFile: return sys_query_directory(p, r, a2, f, access);
    case SYS_NtClose:
        if (a1 == CURRENT_PROCESS_HANDLE || a1 == CURRENT_THREAD_HANDLE) return STATUS_SUCCESS;
        return handle_close(p, a1);
    case SYS_NtFlushBuffersFile: {
        if (!f) return STATUS_INVALID_HANDLE;
        if (!shz_file_can_write(access)) return STATUS_ACCESS_DENIED;
        if (f->node && fs_flush(f->node)) { set_iosb(p, a2, (int32_t)0xC0000185, 0); return (int32_t)0xC0000185; }  /* STATUS_IO_DEVICE_ERROR */
        set_iosb(p, a2, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    case SYS_NtCancelIoFile:                             /* (FileHandle, IoStatusBlock): every request completes before the call returns, so none is pending */
        if (!f) return STATUS_INVALID_HANDLE;
        set_iosb(p, a2, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    default: *handled = 0; return 0;
    }
}

int32_t sysfile_dispatch(process_t *p, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                         int *handled)
{
    kobject_t *held = 0;
    uint32_t access = 0;
    int32_t st;
    switch (num) {
    case SYS_NtReadFile: case SYS_NtWriteFile: case SYS_NtQueryInformationFile: case SYS_NtSetInformationFile:
    case SYS_NtQueryDirectoryFile: case SYS_NtFlushBuffersFile: case SYS_NtCancelIoFile:
        *handled = 1;
        st = handle_ref(p, a1, OB_FILE, &held, &access);
        if (st) return st;
        break;
    default: break;
    }
    /* Keep the object and its handle grant together through user copies and
     * filesystem callbacks. A concurrent close/reuse cannot switch the target. */
    st = sysfile_dispatch_body(p, r, num, a1, a2, a3, a4, held, access, handled);
    if (held) {
        /* A concurrent last-handle close may have left only this operation's
         * reference; release the file payload before dropping that last ref. */
        file_object_closed(held);
        ob_deref(held);
    }
    return st;
}
