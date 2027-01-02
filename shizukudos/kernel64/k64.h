/* SPDX-License-Identifier: GPL-2.0-only
 * Shizuku Kernel64: a separate x86-64 Long Mode kernel.
 *
 * Own GDT/IDT/TSS, 4-level paging with a higher-half kernel and a direct map of
 * physical memory, user address spaces up to the canonical 47-bit limit, SYSCALL/SYSRET
 * with a Windows-x64-style register convention (number in EAX, arguments in R10/RDX/R8/R9
 * then the user stack), preemptive threads, kernel objects and handles, a RAM file system
 * and a PE32+ loader. It shares no code or state with Kernel32.
 */
#ifndef K64_H
#define K64_H
#include "../abi/wow64.h"
#include <stddef.h>
#include <stdint.h>
#include "../kcommon/khc.h"

#define KVER "ShizukuOS Core Kernel64 10"
#define PAGE_SIZE 4096ull
#define K64_VIRT_BASE 0xffffffff80000000ull
/* The image and the direct map move at boot (kaslr.c): K64_VIRT_BASE is where the image is linked and where the loader's
 * tables show low physical memory, k64_image_base where the image runs. */
#define K64_DIRECT_NOMINAL 0xffff800000000000ull
extern uint64_t k64_image_base, k64_direct_base;
void k64_kaslr_retire_loader_alias(void);
#define DIRECT_MAP k64_direct_base
#define KWIN_BASE 0xffffc10000000000ull            /* kernel windows (kwin.c): PML4 slot 386, 512 GiB of virtual space */
#define KWIN_SIZE 0x0000008000000000ull
#define NTDRV_VA_BASE 0xffffe00000000000ull        /* NT driver host .sys images (ntdrv_ldr.c): PML4 slot 448, 1 GiB used */
#define USER_TOP 0x00007ffffffef000ull            /* end of the user range (exclusive) */
#define USER_MIN 0x0000000000010000ull            /* first mappable user address (null guard below) */
#define VEC_TIMER 0x20
#define VEC_DOORBELL 0x21
#define TICK_US 1000u

extern uint64_t phys_base_va;                   /* boot alias first, DIRECT_MAP once the final tables are live */
static inline uint64_t p2v(uint64_t pa) { return phys_base_va + pa; }
static inline uint64_t v2p_direct(uint64_t va) { return va - DIRECT_MAP; }
static inline uint64_t kimage_v2p(uint64_t va) { return va - k64_image_base; }

/* ---- interrupt/syscall frame (matches isr_common in start.asm) ---- */
struct regs {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8, rbp, rdi, rsi, rdx, rcx, rbx, rax;
    uint64_t vector, error;
    uint64_t rip, cs, rflags, rsp, ss;
};

/* ---- lib.c ---- */
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
void *memmove(void *, const void *, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
void kprintf(const char *fmt, ...);
void kvprintf(const char *fmt, __builtin_va_list ap);
void kpanic(const char *fmt, ...) __attribute__((noreturn));
#define KASSERT(c) do { if (!(c)) kpanic("assert %s:%d %s", __FILE__, __LINE__, #c); } while (0)

/* ---- arch.c ---- */
void arch_init(void);
void irq_register(unsigned vector, void (*handler)(struct regs *));      /* device IRQ vector >= 0x20 (see arch.c) */
typedef void (*irq_handler_t)(struct regs *);
irq_handler_t irq_handler_get(unsigned vector);                         /* current handler (NULL if none): lets a driver avoid stealing a shared line */
void tss_set_rsp0(uint64_t rsp0);
int arch_sched_entry_bind(uint32_t cpu, uint64_t top);       /* IF-off, actual private owner; native cohort only on AP */
int arch_sched_entry_set_stack(uint32_t cpu, uint64_t top);  /* no fallback to BSP TSS */
static inline uint64_t read_cr0(void) { uint64_t v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v; }
static inline uint64_t read_cr2(void) { uint64_t v; __asm__ volatile("mov %%cr2, %0" : "=r"(v)); return v; }
static inline uint64_t read_cr3(void) { uint64_t v; __asm__ volatile("mov %%cr3, %0" : "=r"(v)); return v; }
static inline uint64_t read_cr4(void) { uint64_t v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v; }
static inline void write_cr0(uint64_t v) { __asm__ volatile("mov %0, %%cr0" :: "r"(v) : "memory"); }
static inline void write_cr3(uint64_t v) { __asm__ volatile("mov %0, %%cr3" :: "r"(v) : "memory"); }
static inline void write_cr4(uint64_t v) { __asm__ volatile("mov %0, %%cr4" :: "r"(v) : "memory"); }
static inline void invlpg(uint64_t a) { __asm__ volatile("invlpg (%0)" :: "r"(a) : "memory"); }
static inline uint64_t rdmsr(uint32_t m) { uint32_t lo, hi; __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(m)); return ((uint64_t)hi << 32) | lo; }
static inline void wrmsr(uint32_t m, uint64_t v) { __asm__ volatile("wrmsr" :: "c"(m), "a"((uint32_t)v), "d"((uint32_t)(v >> 32)) : "memory"); }
static inline uint64_t irq_save(void) { uint64_t f; __asm__ volatile("pushfq; popq %0; cli" : "=r"(f) :: "memory"); return f; }
static inline void irq_restore(uint64_t f) { __asm__ volatile("pushq %0; popfq" :: "r"(f) : "memory", "cc"); }
static inline void sti(void) { __asm__ volatile("sti" ::: "memory"); }
static inline void cli(void) { __asm__ volatile("cli" ::: "memory"); }
#define MSR_EFER 0xc0000080u
#define MSR_STAR 0xc0000081u
#define MSR_LSTAR 0xc0000082u
#define MSR_SFMASK 0xc0000084u
#define MSR_FS_BASE 0xc0000100u
#define MSR_GS_BASE 0xc0000101u
#define MSR_KERNEL_GS_BASE 0xc0000102u

/* ---- mem.c ---- */
void mem_init(const shz_bootinfo_t *bi);
uint64_t mem_ram_top(void);                     /* bytes of guest-physical RAM managed */
uint64_t pmm_alloc(void);                       /* zeroed physical page, 0 on exhaustion */
void pmm_free(uint64_t pa);
uint64_t pmm_alloc_contig(unsigned n);          /* n contiguous zeroed physical pages (top of the map), 0 on exhaustion */
/* Identical image frames shared copy-on-write (mem.c). pmm_free() drops one mapping of a shared frame. */
uint64_t pmm_share_frame(uint64_t pa);          /* returns the frame to map read-only instead of `pa` (may be `pa`) */
int pmm_claim_frame(uint64_t pa);               /* 1: caller's own now; 0: copy it, then pmm_free(pa) */
int pmm_frame_cow(uint64_t pa);                 /* shared or shareable: never mapped writable */
unsigned pmm_frame_sharers(uint64_t pa);        /* mappings of this frame */
uint64_t pmm_shared_saved(void);                /* frames saved by sharing right now */
uint64_t *vm_pte(uint64_t pml4, uint64_t va);  /* the leaf entry, or NULL when no table maps va */
void *kmalloc_large(uint64_t bytes);             /* zeroed contiguous pages, for sizes the heap cannot hold */
void kfree_large(void *p);
void pmm_free_contig(uint64_t pa, unsigned n);
uint64_t pmm_free_count(void);
uint64_t pmm_total_count(void);                 /* pages the page allocator manages */
/* krandom.c: entropy pool + ChaCha20 CSPRNG (seeded at boot, fed by every interrupt) */
void krandom_init(const void *boot_data, size_t boot_len);
void krandom_irq(uint64_t vector, uint64_t rip);
void krandom_get(void *buf, size_t n);
#define PT_P (1ull << 0)
#define PT_W (1ull << 1)
#define PT_U (1ull << 2)
#define PT_PWT (1ull << 3)
#define PT_PCD (1ull << 4)
#define PT_NX (1ull << 63)
uint64_t vm_new_space(void);                    /* new PML4 sharing the kernel half */
void vm_free_space(uint64_t pml4);              /* frees every user page and table */
uint64_t vm_count_user_pages(uint64_t pml4);    /* present user-accessible pages (the working set) */
int vm_map(uint64_t pml4, uint64_t va, uint64_t pa, uint64_t flags);
int vm_unmap(uint64_t pml4, uint64_t va, uint64_t *pa_out);
int vm_protect(uint64_t pml4, uint64_t va, uint64_t flags);
uint64_t vm_lookup(uint64_t pml4, uint64_t va, uint64_t *flags_out);   /* physical page or 0 */
uint64_t kernel_pml4(void);
void *kmalloc(size_t n);
void *kzalloc(size_t n);
void kfree(void *p);
size_t kheap_used(void);
size_t kheap_total(void);                       /* bytes the kernel heap can hand out */

/* ---- sched.c ---- */
typedef struct thread thread_t;
typedef struct process process_t;
typedef struct kobject kobject_t;
typedef struct { volatile int locked; thread_t *owner; thread_t *waiters; } kmutex_t;
typedef struct { volatile int count; thread_t *waiters; } ksem_t;
/* TS_NEW: allocated but still being initialised; never scheduled until thread_resume() (see start_thread_common). */
enum { TS_FREE = 0, TS_READY = 1, TS_RUNNING = 2, TS_BLOCKED = 3, TS_ZOMBIE = 4, TS_NEW = 5 };
#define SCHED_PRIORITY_LEVELS 32u
#define SCHED_DEFAULT_PRIORITY 16u
#define SCHED_MAX_QUANTUM_TICKS 16u
#define SCHED_STARVATION_TICKS 32u
/* Aged FIFO service is independent of the configured base quantum. */
#define SCHED_AGED_SERVICE_TICKS 4u
#define K64_AP_WORKER_CLASS 2u               /* immutable, published before INIT; never a general wait/object thread */
typedef struct { uint32_t priority, quantum_ticks; uint64_t cpu_mask; } sched_policy_t;
typedef struct {
    uint64_t ticks, context_switches, preemptions, wakeups, timeouts;
    uint32_t ready_threads, live_threads, zombie_threads, cpu_count;
} sched_stats_t;
struct thread {
    uint64_t rsp;                               /* saved kernel stack pointer */
    uint32_t id, state;
    uint64_t wake_tick;
    thread_t *next;
    uint64_t stack_base;
    process_t *proc;
    int64_t exit_code;
    char name[16];
    uint64_t run_ticks;
    ksem_t *wait_sem;
    int wait_result;
    uint64_t user_gs_base, user_fs_base;
    uint64_t teb;                               /* user address of the TEB, 0 for kernel threads */
    uint8_t wow;                                /* thread of a 32-bit program: teb is a 32-bit TEB (wow64.c) */
    uint64_t wow_args;                          /* inside int 0x3e: user address of the argument array, else 0 */
    uint8_t fx[512] __attribute__((aligned(16)));
    kobject_t *object;                          /* waitable thread object */
    uint64_t user_rip, user_rsp, user_arg, user_arg2;   /* initial user context: rip, rsp, rcx, rdx */
    uint32_t apc_pending;
    uint64_t tid;                               /* Windows-style thread id (multiple of 4), 0 for kernel threads */
    volatile int alerted, alert_wait;           /* NtAlertThreadByThreadId state */
    void *wait_multi;
    void *ipc;                                  /* ipc_thread_t: user APC queue, IPC wait state (kernel64/ipc_core.c) */
    volatile int kill_pending;                  /* NtTerminateThread by another thread: dies with kill_code at the next exit */
    int64_t kill_code;
    volatile int suspend_count;                 /* NtSuspendThread: >0 stops the thread at its next return to user mode */
    volatile int suspended;                     /* parked in that stop (a resume or a kill wakes it) */
    uint64_t user_stack;                        /* allocation base of the user stack the kernel reserved for it (0: none) */
    void *impersonation;                        /* impersonation token object (kobject_t *, sysk32_sec.c) or NULL */
    int creator_hold;                           /* user thread: its creator may still read `object` (see sched.c reaping) */
    /* CPU accounting (sched.c): timer ticks charged while this thread was current, split by the mode the tick interrupted,
     * TSC cycles between being switched in and out, and the tick numbers of creation and exit. */
    uint64_t user_ticks, kernel_ticks, cycles, tsc_in, create_tick, exit_tick;
    uint64_t cr8;                               /* SHZ_STANDALONE: the thread's IRQL (CR8) while it is not running (sched.c schedule()) */
    int boost_disabled;                         /* SetThreadPriorityBoost setting (the scheduler never boosts) */
    uint32_t mem_priority;                      /* SetThreadInformation(ThreadMemoryPriority) setting, 1..5 */
    uint32_t power_control, power_state;        /* SetThreadInformation(ThreadPowerThrottling) setting (no scheduler effect) */
    uint16_t *desc;                             /* SetThreadDescription text (UTF-16, kmalloc'd, desc_bytes long; 0 = none); freed with the thread */
    uint32_t desc_bytes;
    /* Native UP scheduling policy, distinct from Windows VMM scheduling. The
     * existing `next` remains exclusively a kernel semaphore/mutex wait link. */
    thread_t *ready_prev, *ready_next;
    uint64_t ready_since, ready_order, cpu_mask;
    uint32_t sched_priority, quantum_ticks, quantum_left, ready_queued;
    uint64_t max_ready_wait_ticks;              /* diagnostic: longest READY-to-dispatch residence */
    uint32_t ready_cpu, on_cpu;                  /* perCPU queue and live-stack ownership */
    uint32_t ap_kernel_cohort;                  /* immutable pre-INIT: 1 historical cohort, 2 restricted work service */
    uint32_t aging_service_left;                /* unrenewable aged-dispatch timer budget; RUNNING only */
    uint32_t user_streak;                       /* shz.smp=user: timer ticks in ring 3 since the last system call */
    uint32_t fs_mechanism;                      /* >0: account authority acting for the system (sfs_mount.h) */
};
void sched_init(void);
void sched_switch_complete(void);              /* assembly destination-stack hook, IF clear */
uint32_t sched_cpu_identity(void);              /* owner-backed physical mapping or UINT32_MAX */
uint64_t sched_cpu_online_mask(void);
int sched_cpu_register(uint32_t cpu);           /* general AP admission remains unsupported */
int sched_ap_cohort_prepare(unsigned count);
int sched_ap_cohort_resources(int (*owned)(uint64_t,uint64_t));
int sched_ap_cohort_enter(unsigned cpu);         /* actual preallocated private entry; returns after stack revocation */
int sched_ap_cohort_finish(void);               /* BSP bounded stop/drain, before normal UP QA */
void sched_ap_reschedule(void);                 /* private task-stack F0 only */
int sched_ap_work_quiescent(void);              /* actual BSP queue/live/wait owners, before first INIT */
int sched_ap_work_prepare(unsigned count);      /* BSP prealloc only; zero online AP schedulers */
int sched_ap_work_start(void);                  /* actual AP online+F0 ACK, leaves empty service online */
int sched_ap_work_submit(const void *,unsigned bytes,uint64_t ap_mask,uint64_t *cookie);
int sched_ap_work_poll(uint64_t cookie,uint64_t *digest);
int sched_ap_work_release(uint64_t cookie);
#define K64_AP_WORK_BUSY (-3) /* migration refused before mutation; saved park not yet reached */
/* BUSY may be waited/retried boundedly. Other negatives never imply no commit:
 * an owner move followed by failed F0/ACK retains resources and closes service. */
int sched_ap_work_migrate(unsigned origin,unsigned slot,unsigned destination); /* saved parked/no job reference; private BSP only */
int sched_ap_work_stop(void);                   /* finite drain, real ACK+inactive stacks; retains on failure */
uint64_t sched_ap_work_resource(uint64_t *bytes);
int sched_ap_work_overlaps(uint64_t physical,uint64_t bytes); /* pre-INIT external resource exclusion */
thread_t *thread_create(const char *name, void (*fn)(void *), void *arg);
thread_t *thread_create_suspended(const char *name, void (*fn)(void *), void *arg);   /* TS_NEW until thread_resume */
void thread_resume(thread_t *t);
void thread_discard(thread_t *t);                                                     /* frees a TS_NEW thread that was never resumed */
/* Exited user threads are reclaimed automatically (next thread creation); these two cover the creator's side: */
void thread_creator_release(thread_t *t);       /* the creator no longer reads t (t->object): it may be reclaimed once exited */
void thread_reap_process(const void *proc);     /* reclaim every exited thread of a finished process now (proc_wait) */
void thread_reap_exited(void);                  /* reclaim the exited user threads nobody holds (process creation) */
thread_t *thread_slot(unsigned i);              /* i-th scheduler slot (any state) or 0 past the end: read with interrupts off */
uint64_t thread_cycles_now(thread_t *t);        /* t->cycles including the running slice of the current thread */
void sched_tick_from(int user_mode);            /* timer tick; user_mode: the tick interrupted ring 3 */
thread_t *thread_current(void);
thread_t *thread_find_tid(void *process, uint64_t tid);
void thread_yield(void);
void thread_exit(int64_t code) __attribute__((noreturn));
int64_t thread_join(thread_t *t);
void thread_sleep_ms(uint64_t ms);
uint64_t ticks_now(void);
void sched_tick(void);
void mutex_init(kmutex_t *m);
void mutex_lock(kmutex_t *m);
void mutex_unlock(kmutex_t *m);
void sem_init(ksem_t *s, int count);
void sem_wait(ksem_t *s);
int sem_wait_timeout(ksem_t *s, uint64_t ms);
void sem_post(ksem_t *s);
uint64_t sched_switch_count(void);
void sched_set_current_kstack(uint64_t top);
/* 32-bit programs (WoW64, abi/wow64.h; wow64.c). Their threads run on the boot CPU only. */
void arch_wow_segments(uint64_t teb32);         /* arch.c: flat DS/ES and FS = that TEB; 0: FS back to null */
int wow_syscall(struct regs *r);                /* int 0x3e; 0: not a system call */
void thread_block_current(void);                /* mark BLOCKED and switch away (caller holds irq off) */
void thread_wake(thread_t *t);
void sched_for_each_thread(void (*fn)(thread_t *, void *), void *ctx);   /* every non-free slot, interrupts off */
/* Higher numerical priority selects first. An aged FIFO head receives service
 * after 32 ticks; with N competing ready threads and stable policies its next
 * dispatch is bounded by 32 + (N + 1) * 16 eligible ticks. IRQ/IRQL deferral is
 * outside that bound. Normal threads support CPU mask1; only the explicit
 * preallocated native kernel cohort may use admitted AP masks.
 * Policy updates are atomic and return -1 for invalid/dead/foreign TCBs. */
int thread_set_sched_policy(thread_t *t, unsigned priority, unsigned quantum_ticks, uint64_t cpu_mask);
int thread_get_sched_policy(thread_t *t, sched_policy_t *out);
void sched_get_stats(sched_stats_t *out);         /* bounded IRQ-protected diagnostic snapshot */
int sched_validate(void);                       /* bounded queue/state integrity diagnostic */
/* shz.smp=user (sched.c): the other CPUs run programs' ring-3 code; everything else stays on the boot CPU. */
int sched_user_prepare(unsigned count);         /* before INIT: idle threads for the APs */
int sched_user_mode(void);
void sched_user_offload_check(uint64_t rflags); /* BSP timer, from ring 3: may continue on an AP */
void sched_to_home(void);                       /* current user thread continues on the boot CPU */
void sched_recall(thread_t *t);                 /* BSP: `t` is not running on another CPU when this returns */
void sched_user_report(void);
#define KSTACK_BYTES 32768u

/* ---- ipc64.c ---- */
void ipc64_init(const shz_bootinfo_t *bi);
int ipc64_run_tests(void);
extern uint32_t ipc64_results[16];

/* ---- subsys64.c: WIN64 subsystem bridge (ABI 1.1 message family 0x200..) ---- */
void subsys64_start(const shz_bootinfo_t *bi);   /* Supervisor: serve the Win98 channel until SHUTDOWN; standalone: loopback self-test */
int subsys64_console_write(process_t *p, int stream, const void *data, uint64_t n);   /* 1 = relayed, 0 = not bridged */
int subsys64_console_read(process_t *p, void *buf, uint64_t cap, uint64_t *got);      /* 1 = handled (*got 0 = EOF), 0 = not bridged */

/* ---- main.c: boot information (ABI 1.1 tail) ---- */
/* HOOK for a UEFI GOP display backend (kernel64/gfx_fb.c): the linear framebuffer the UEFI boot manager's direct
 * Kernel64 boot handed over (shz_bootinfo_t.fb_*). Returns 0 and fills *out, or -1 when there is none (Supervisor,
 * Multiboot stub, no GOP, or a pixel format other than 32-bit RGBX/BGRX). The range lies outside the direct map:
 * a backend maps it with mmio_map() (pci.h) before drawing. Used by the GOP display backend (gfx_gop.c) and by the Bochs VBE
 * backend, which declines to reprogram the adapter when a boot framebuffer is on screen. */
typedef struct {
    uint64_t base, size;                        /* physical */
    uint32_t width, height, pitch, bpp;         /* pitch in bytes */
    uint32_t format;                            /* enum shz_fb_format */
} k64_boot_fb_t;
int k64_boot_framebuffer(k64_boot_fb_t *out);
const char *k64_boot_cmdline(void);             /* shz_bootinfo_t.cmdline, "" when absent */
int k64_cmdline_has(const char *word);          /* autorun.c: `word` (or `word=...`) is on the kernel command line */
int k64_cmdline_value(const char *key, char *out, size_t cap);   /* value of `key=`; 0 = found */

/* ---- tests.c ---- */
void run_self_tests(const shz_bootinfo_t *bi);
unsigned tests_failed(void);
void report_final(void);

/* embedded flat user programs (incbin) */
extern const uint8_t user_ok_start[], user_ok_end[];
extern const uint8_t user_fault_start[], user_fault_end[];
extern const uint8_t user_wild_start[], user_wild_end[];
extern const uint8_t user_high_start[], user_high_end[];

/* ---- proc.c ---- */
int proc_create_flat(const char *name, const uint8_t *image, uint64_t size, int *pid_out);
int proc_wait(int pid, int64_t *exit_code, int *faulted);
int syscall_dispatch(struct regs *r);      /* nonzero: leave through IRETQ with the full frame (NtContinue) */
int user_fault(struct regs *r);
uint64_t user_syscall_count(void);
uint64_t proc_pml4(process_t *p);
extern uint64_t g_kstack_top;                   /* CPU0 compatibility mirror; entry reads CPU anchor */
extern uint64_t g_user_rsp_scratch;

/* ---- setup_sys.c: `shz.setup=auto` on the kernel command line runs \SHZ\SETUP\SHZSETUP.EXE (called by kmain) ---- */
void setup_autostart(const shz_bootinfo_t *bi);
#endif
