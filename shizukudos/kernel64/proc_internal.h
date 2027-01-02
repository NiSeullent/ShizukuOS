/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 internal process, VAD and object structures.
 */
#ifndef K64_PROC_INTERNAL_H
#define K64_PROC_INTERNAL_H
#include "k64.h"
#include "ntsys.h"
#include "../kcommon/pma_sync.h"

/* ---- virtual address descriptors ---- */
#define MAX_PROCS 64                    /* a dead process's slot is recycled once no thread or handle refers to it (ipc_core.c) */
#define PEB_BYTES 0x1000
enum { VAD_FREE = 0, VAD_RESERVED = 1, VAD_COMMITTED = 2 };
enum { VK_PRIVATE = 0, VK_IMAGE = 1, VK_STACK = 2, VK_TEB = 3, VK_VIEW = 4, VK_VMGUEST = 5 };  /* VK_VIEW: section view (ipc_section.c); VK_VMGUEST: guest memory (shvm.c) */
typedef struct {
    uint64_t start, end;                /* [start, end), page aligned */
    uint32_t state;                     /* VAD_RESERVED / VAD_COMMITTED */
    uint32_t prot;                      /* PAGE_* of committed pages; initial protect for reserved */
    uint32_t kind;
    uint32_t alloc_prot;                /* protection at reservation (AllocationProtect) */
    uint64_t alloc_base;                /* AllocationBase */
    void *img;                          /* VK_IMAGE backed lazily by a file (ldr.c image_map_t), else NULL */
} vad_t;

typedef struct {
    vad_t *v;
    unsigned count, cap;
} vad_set_t;

/* ---- kernel objects ---- */
enum { OB_NONE = 0, OB_EVENT = 1, OB_MUTANT = 2, OB_SEMAPHORE = 3, OB_THREAD = 4, OB_PROCESS = 5, OB_FILE = 6,
       OB_TIMER = 7, OB_DIRECTORY = 8 };
enum { OB_KEY = 0x10 };                 /* registry key (registry.c); a separate enum so other subsystems can add their own types */
#define OB_VM 0x30                      /* virtual machine (u.vm.v: shvm_t *, shvm.c) */
#define OB_SOCKET 0x40                  /* socket handle (u.net.sock); closed through net_socket_handle_closing() */
/* IPC object types (kernel64/ipc_*.c, npfs.c). OB_NPIPE objects use u.file (file = pipe end, io = I/O context). */
#define OB_SECTION 0x60
#define OB_NPIPE 0x61
#define OB_IOCP 0x62
#define OB_JOB 0x63
#define OB_PORT 0x64                    /* ipc_port.c: a port's send right */
#define OB_PORTRECV 0x65                /* its receive right */
#define OB_REPLY 0x66                   /* a call's one-shot reply right */
#define OB_IS_IPC(t) ((t) >= 0x60 && (t) < 0x70)
#define OB_TOKEN 0x20                   /* access token (u.token.t: shz_token_info, kernel64/sysk32_sec.c) */
struct waitblock;
struct kobject {
    uint32_t type, refs;
    int signaled;                       /* event/thread/process/timer state, semaphore count > 0 */
    struct waitblock *waiters;
    char name[48];
    struct kobject *next_named;
    void *sd;                           /* self-relative security descriptor stored by NtShzSecurityObject (not enforced) */
    uint32_t sd_len;
    union {
        struct { int manual; } event;
        /* Owned mutants hold one object reference, independent of handles and
         * recursion. objects.c removes them before an owner's slot can die. */
        struct { thread_t *owner; int recursion; int abandoned; struct kobject *next_owned; } mutant;
        struct { int count, max; } sem;
        /* t is 0 once the exited thread was reclaimed (sched.c); the other fields then answer queries */
        struct { thread_t *t; int64_t exit_code; uint64_t tid; uint64_t pid;
                 uint64_t create_tick, exit_tick, user_ticks, kernel_ticks, cycles;
                 /* NT base increment is relative (including saturation +/-16).
                  * The absolute native priority survives TCB reclamation. */
                 int32_t nt_base_increment; uint32_t last_sched_priority;
                 /* Actual stored settings captured before TCB reclamation. */
                 uint32_t last_boost_disabled, last_mem_priority, last_power_control, last_power_state; } thr;
        struct { void *sock; } net;         /* OB_SOCKET: sock_t * (net_sock.c) */
        struct { process_t *p; } proc;
        struct { void *file; uint32_t access; void *io; } file;   /* io: completion port / notification modes (ipc_io.c) */
        struct { uint64_t due_tick, period_ms; int manual; int armed; } timer;
        struct { void *node; } key;             /* registry key node (registry.c); the node's refs count these objects */
        struct { void *t; } token;              /* OB_TOKEN: shz_token_info (sysk32_sec.c) */
        struct { void *v; } vm;                 /* OB_VM: shvm_t (shvm.c) */
    } u;
};

typedef struct waitblock {
    thread_t *thread;
    struct waitblock *next_all;         /* all waits of one thread */
    struct waitblock *next;             /* per-object list */
    kobject_t *obj;
    unsigned index;
} waitblock_t;

/* Handle table capacity: HANDLE_CAP_FULL entries (64 KiB) per process; a process falls back to HANDLE_CAP_MIN when the kernel heap
 * cannot give it that much (process_t.handle_cap says which). Chromium's browser process holds several hundred handles (threads,
 * events, I/O completion ports, sections, files, keys) within seconds of starting and failed NtCreateEvent with STATUS_NO_MEMORY
 * at 512. */
#define HANDLE_CAP_MIN 512
#define HANDLE_CAP_FULL 4096
#define MAX_HANDLES HANDLE_CAP_FULL
typedef struct {
    kobject_t *obj;
    uint32_t access;
    uint32_t inherit;
} handle_entry_t;

struct process {
    int used, pid;
    uint64_t pml4;
    vad_set_t vads;
    pma_ticketlock_t vm_lock;           /* address space lock (vad.c vad_lock) */
    handle_entry_t *handles;
    uint32_t handle_cap;                /* entries allocated in `handles`: HANDLE_CAP_FULL, or HANDLE_CAP_MIN under heap pressure */
    unsigned handle_count;
    int64_t exit_code;
    int faulted, terminated, threads_alive;
    thread_t *main_thread;
    ksem_t exited;
    char name[32];
    kobject_t *object;
    uint64_t image_base, entry;
    uint64_t peb;
    uint64_t next_tid;
    void *loaded_modules;
    uint64_t heap_hint;
    uint64_t cwd_len;
    char cwd[128];
    void *env;
    uint64_t env_size;
    uint64_t stack_hint;
    uint64_t mmap_hint;                 /* allocation hint for NULL-base requests */
    uint64_t parent_pid;
    uint64_t create_tick;
    char cmdline[256];
    /* loader state */
    void *modules;                      /* module_t list, see ldr.c */
    unsigned tls_slots;                 /* TLS indices handed out to loaded modules */
    kmutex_t ldr_lock;                  /* serialises runtime loads and TLS array (re)building (ldr.c) */
    void *ldr_retirement;               /* prepared dynamic unload, never a lock held across user callbacks */
    uint64_t ldr_retire_sequence;       /* private transaction token, never reused within this process */
    uint64_t ntdll_process_start, ntdll_thread_start, ntdll_exception_dispatcher;
    uint64_t ldr_va;                    /* PEB_LDR_DATA */
    uint64_t params_va;                 /* RTL_USER_PROCESS_PARAMETERS */
    int wow;                            /* a 32-bit (x86) program: PE32 images, 32-bit PEB/TEB/loader data (wow64.c) */
    uint64_t user_top;                  /* lower end of the user range for such a program (0: USER_TOP) */
    /* IPC / process model (kernel64/ipc_core.c) */
    int teardown;                       /* 0 running, 1 tearing down, 2 address space and handles released */
    void *ipc;                          /* ipc_proc_t: mapped views, job membership */
    kobject_t *token;                   /* primary access token (sysk32_sec.c), created on first use; referenced */
    thread_t *exit_owner;               /* thread that called NtTerminateProcess(NULL) (ExitProcess): every other thread of
                                           the process ends, no new thread starts; compared only, never dereferenced */
    /* kernel32 support (sysk32.c): CPU time of the threads that have exited, exit tick, settings and memory statistics */
    uint64_t dead_user_ticks, dead_kernel_ticks, dead_cycles, exit_tick;
    uint32_t priority_class;            /* PROCESS_PRIORITY_CLASS value (GetPriorityClass); 0 = never set: NORMAL */
    uint64_t page_faults;               /* user-mode page faults taken (demand-zero and access faults) */
    uint64_t peak_ws_pages, peak_commit;        /* maxima measured before each unmap and at each query (sysk32.c) */
    uint32_t mem_priority, power_control, power_state;  /* SetProcessInformation settings (0 priority = never set: 5) */
    /* WIN64 subsystem bridge (subsys64.c): console sink the standard handles are relayed to, inherited from the
     * parent at creation; 0 = the Supervisor/serial console. `console_sink_gen` guards against a recycled slot. */
    void *console_sink;
    uint32_t console_sink_gen;
    /* Kernel-owned cleanup identity and spawn fence, never reused by a slot. */
    uint64_t saw_generation, parent_generation;
    uint32_t saw_protection, saw_fenced, saw_constructing;
    /* Sandbox compartments (box.c). box: the key of the box the process is in, 0 = none. box_guard: the trusted
     * SANDBOX.EXE, which no other process may open, read or enumerate the windows of. Set by the loader only. */
    uint32_t box, box_guard;
};

/* vad.c */
/* The address space lock: the descriptors and page tables of one process, from any CPU. Interrupts are off while it is
 * held, it does not nest, and nothing under it sleeps. */
typedef struct { uint64_t flags; uint32_t ticket; } vad_guard_t;
vad_guard_t vad_lock(process_t *p);
void vad_discard(process_t *p, uint64_t start, uint64_t end);
void vad_unlock(process_t *p, vad_guard_t g);
int32_t vad_insert_fixed(process_t *p, uint64_t start, uint64_t size, uint32_t state, uint32_t prot, uint32_t kind,
                         uint64_t alloc_base);
/* A committed VK_IMAGE descriptor whose pages are produced on first touch by ldr_image_fault(img). */
int32_t vad_insert_image(process_t *p, uint64_t start, uint64_t size, uint32_t prot, uint64_t alloc_base, void *img);
/* The loader's only access path to process memory (vad.c): pages are produced like a fault (lazy image pages read and
 * relocated, others demand-zero) and accessed whatever their protection. */
uint8_t *image_kpage(process_t *p, uint64_t va);                              /* kernel address of the page, or NULL */
void vad_share_page(process_t *p, uint64_t va);                                /* vad_lock held */
void vad_share_images(process_t *p);                                           /* copy-on-write sharing of image pages */
int image_poke(process_t *p, uint64_t va, const void *src, uint64_t n);       /* write; 0 = ok */
int image_peek(process_t *p, uint64_t va, void *dst, uint64_t n);             /* read; 0 = ok */
int vad_range_is_free(process_t *p, uint64_t start, uint64_t size);
void vad_init(process_t *p);
void vad_destroy(process_t *p);
vad_t *vad_find(process_t *p, uint64_t addr);
int32_t vad_alloc(process_t *p, uint64_t *base, uint64_t *size, uint32_t type, uint32_t prot, uint32_t kind);
int32_t vad_free(process_t *p, uint64_t *base, uint64_t *size, uint32_t type);
int32_t vad_protect(process_t *p, uint64_t *base, uint64_t *size, uint32_t new_prot, uint32_t *old_prot);
int32_t vad_query(process_t *p, uint64_t addr, uint64_t *base, uint64_t *alloc_base, uint32_t *alloc_prot,
                  uint64_t *size, uint32_t *state, uint32_t *prot, uint32_t *type);
uint64_t prot_to_ptflags(uint32_t prot);                  /* PT_* flags (with PT_U) for a PAGE_* value */
int user_fault_in(process_t *p, uint64_t addr, int write, int exec);   /* demand-zero commit; 0 = ok */
/* Section views (kernel64/ipc_section.c): their pages belong to a section object, so faults are resolved by view_fault
 * (interrupts off) and the descriptor is removed only through vad_remove_view, after the view's pages were unmapped. */
int view_fault(process_t *p, vad_t *v, uint64_t addr, int write, int exec);
int32_t vad_remove_view(process_t *p, uint64_t base);
int32_t vad_remove_kind(process_t *p, uint64_t base, uint32_t kind);
int copy_from_user(process_t *p, void *dst, uint64_t uva, uint64_t n);
int copy_to_user(process_t *p, uint64_t uva, const void *src, uint64_t n);
/* Information field of an IO_STATUS_BLOCK the kernel wrote earlier; 0 if it cannot be read. */
static inline uint64_t proc_get_iosb_info(process_t *p, uint64_t uva)
{
    uint64_t v64[2] = { 0, 0 };
    uint32_t v32[2] = { 0, 0 };
    if (p->wow) { copy_from_user(p, v32, uva, sizeof v32); return v32[1]; }
    copy_from_user(p, v64, uva, sizeof v64);
    return v64[1];
}
/* Writes an IO_STATUS_BLOCK in the layout of the process that owns it: 16 bytes, or 8 for a 32-bit program. Every
 * completion goes through this, because asynchronous ones cannot be converted in user mode (abi/wow64.h). */
static inline int proc_put_iosb(process_t *p, uint64_t uva, int64_t status, uint64_t info)
{
    const uint64_t v64[2] = { (uint64_t)status, info };
    const uint32_t v32[2] = { (uint32_t)status, (uint32_t)info };
    return p->wow ? copy_to_user(p, uva, v32, sizeof v32) : copy_to_user(p, uva, v64, sizeof v64);
}
int user_string_len(process_t *p, uint64_t uva, uint64_t max, uint64_t *len);

/* ldr.c */
int ldr_image_fault(process_t *p, vad_t *v, uint64_t addr);          /* page-in of a lazily mapped image page; 0 = ok */
void ldr_release_modules(process_t *p);                             /* frees the loader's per-process records */

/* proc.c */
process_t *current_process(void);
process_t *process_by_pid(int pid);
process_t *process_slot(unsigned i);            /* process table slot i (1-based; check ->used), 0 past the end */
void process_terminate(process_t *p, int64_t code, int faulted);
process_t *process_create_empty(const char *name);
int process_start_thread(process_t *p, uint64_t rip, uint64_t rsp, uint64_t arg, thread_t **out);
/* Starts a user thread at `rip` with RCX = rcx, RDX = rdx on a fresh stack of `stack_size` bytes. */
int process_start_thread2(process_t *p, uint64_t rip, uint64_t rcx, uint64_t rdx, uint64_t stack_size, thread_t **out);
void proc_alloc_peb(process_t *p);
void thread_user_tls_init(process_t *p, thread_t *t);
void process_thread_gone(process_t *p);
/* Nonzero when `t` must not return to user mode: its process was terminated, or another of its threads is exiting the
 * process (ExitProcess ends every other thread before DLL_PROCESS_DETACH). Blocking kernel paths poll this. */
int thread_must_die(thread_t *t);
int current_thread_must_die(void);
int32_t process_terminate_others(process_t *p, int32_t code);  /* NtTerminateProcess(NULL): ipc_proc.c */
int32_t process_terminate_handle(process_t *p, uint64_t h, int32_t code);   /* NtTerminateProcess(h): ipc_proc.c */
void process_teardown(process_t *p);    /* releases handles, views and the address space of a dead process (idempotent) */
int process_start_thread3(process_t *p, uint64_t rip, uint64_t rcx, uint64_t rdx, uint64_t stack_size, int suspended,
                          thread_t **out);
uint64_t proc_alloc_teb(process_t *p, uint64_t stack_base, uint64_t stack_limit);

/* ldr.c: process creation with Win32 CreateProcess parameters (used by kernel64/ipc_proc.c). UTF-16 strings are copied
 * verbatim into RTL_USER_PROCESS_PARAMETERS; a zero pointer selects the loader's default for that field. */
typedef struct {
    const uint16_t *cmdline; uint32_t cmdline_chars;
    const uint16_t *cwd; uint32_t cwd_chars;
    const uint16_t *env; uint32_t env_chars;        /* whole block including its terminating empty string */
    uint64_t std_handles[3]; int use_std_handles;   /* STARTF_USESTDHANDLES values for StandardInput/Output/Error */
    int suspended;                                  /* CREATE_SUSPENDED: the initial thread waits for NtResumeThread */
    int hold_pending;                               /* kernel-only: suspended child stays private until explicit admission */
    int32_t (*prepare)(process_t *child, void *ctx);  /* runs before the loader's own handles exist (handle inheritance) */
    void *prepare_ctx;
    const void *trusted_image;  /* kernel-only readonly RAM fsnode custody; checked before prepare */
} ldr_create_ex_t;
int32_t ldr_create_process_ex(process_t *parent, const char *image_path, const char *cmdline, const char *cwd,
                              const ldr_create_ex_t *ex, process_t **out_proc, thread_t **out_thread);
uint64_t ldr_ntdll_export(process_t *p, const char *sym);

/* objects.c */
kobject_t *ob_create(uint32_t type, const char *name);
void ob_ref(kobject_t *o);
void ob_deref(kobject_t *o);
/* The object lock: named objects, handle tables, last references. A leaf lock, safe across CPUs, interrupts off. */
typedef struct { uint64_t flags; uint32_t ticket; } ob_guard_t;
ob_guard_t ob_lock(void);
void ob_unlock(ob_guard_t g);
kobject_t *ob_open_named(const char *name);             /* returns a referenced object, or 0 */
kobject_t *ob_publish(kobject_t *o, const char *name);  /* names `o`; or returns the name's owner, referenced */
int32_t handle_insert_locked(process_t *p, kobject_t *o, uint32_t access, uint32_t *h_out);   /* ob_lock held */
int32_t handle_insert(process_t *p, kobject_t *o, uint32_t access, uint32_t *h_out);
kobject_t *handle_lookup(process_t *p, uint64_t handle, uint32_t type);
/* Looks the handle up and takes a reference on the object in one irq-atomic step (the caller ob_deref()s it). Reports
 * STATUS_INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH; `access` (optional) receives the handle's granted access. */
int32_t handle_ref(process_t *p, uint64_t handle, uint32_t type, kobject_t **out, uint32_t *access);
int32_t handle_close(process_t *p, uint64_t handle);
void handles_close_all(process_t *p);
int32_t ob_wait(process_t *p, kobject_t **objs, unsigned n, int wait_all, int64_t timeout_100ns, int alertable);
void ob_signal_event(kobject_t *o);
void ob_unname(kobject_t *o);                                  /* takes the object off the name list */
void ob_reset_event(kobject_t *o);
void ob_release_check(kobject_t *o);
void ob_mutant_initial_owner(kobject_t *o, thread_t *t);
/* Caller holds a reference; successful final release drops the ownership
 * reference after satisfying waiters. `previous` receives the NT count. */
int32_t ob_mutant_release(kobject_t *o, thread_t *t, int32_t *previous);

#define CURRENT_PROCESS_HANDLE ((uint64_t)-1)
#define CURRENT_THREAD_HANDLE ((uint64_t)-2)
#endif
