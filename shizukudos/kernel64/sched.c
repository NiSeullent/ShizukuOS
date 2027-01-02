/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 preemptive uniprocessor scheduler: priority FIFO ready queues,
 * bounded aging, configurable quantums, kernel/user threads, sleep and waits.
 * The tick is the Supervisor's paravirtual timer (vector 0x20), or standalone PIT.
 * Each thread owns an FXSAVE area so user-mode SSE state survives preemption.
 *
 * PerCPU priority queues use short IRQ-off ticket admission. Native dispatch
 * remains BSP-only until AP shared-resource/entry/IRQ/ABI dependencies are ready.
 * No ticket is held across a context switch or external wait/object callback.
 * Windows VMM remains authoritative; this is a backend scheduler foundation.
 */
#include "proc_internal.h"
#include "sched_cpu.h"
#include "smp_boot.h"
#include "../dead_screen/native.h"
#ifdef SHZ_STANDALONE
#include "cpu_arch_bringup.h"
#include "kernel_ap_work.h"
#endif
_Static_assert(K64_CPU_MAX == SHZ_SMP_MAX_CPUS, "CPU identity domain must match queue storage");
extern int ntdrv_gs_all;                     /* ntdrv_ke.c: set once the driver host runs code that reads the KPCR through GS */

extern void switch_stacks(uint64_t *save_rsp, uint64_t new_rsp);
extern void thread_start(void);

#define MAX_THREADS 1024        /* a multi-process Chromium run holds a few hundred; the table is sized once, from the page allocator */

static void kstack_free(uint64_t base);
static thread_t *threads;       /* MAX_THREADS slots (sched_init); slots >= thread_hi have never been used */
static unsigned thread_hi;      /* high-water mark of the slot search: every loop over the table stops here, not at MAX_THREADS */
static thread_t *current;
static thread_t *idle_thread;
static uint32_t next_id = 1;
static volatile uint64_t jiffies;
static uint64_t switches;
static uint64_t preemptions, wakeups, timeouts, ready_order;
static k64_runqueues_t runqueues;
static unsigned ap_user;        /* shz.smp=user: the APs run ring 3 of user threads (cpu_mask without CPU 0) */
static uint64_t user_offloads, user_returns, user_ap_ticks, user_reported;
#define USER_OFFLOAD_TICKS 4u   /* consecutive ring-3 ticks without a system call before a thread is worth moving */
#ifdef SHZ_STANDALONE
static unsigned ap_cohort_count;
static volatile uint32_t ap_cohort_stop;
static thread_t *ap_cohort_idle[K64_CPU_MAX];
static struct { thread_t *thread; uint64_t loops,seen,completed_count,completed_cpu_mask,locked_ops; uint32_t hash; } ap_cohort_work[K64_CPU_MAX][2];
/* Admission test of the blocking primitives across CPUs: every cohort worker and
 * the BSP bump these two counters, one behind a mutex and one behind a binary
 * semaphore. A lost update or a lost wake-up fails the admission. */
static kmutex_t smp_test_mutex;
static ksem_t smp_test_sem;
static volatile uint64_t smp_test_mutex_count,smp_test_sem_count;
/* Address space lock admission, smp_vm_test.c. Weak so that host builds of the scheduler need no memory manager. */
void __attribute__((weak)) smp_vm_test_prepare(void) {}
void __attribute__((weak)) smp_vm_test_step(unsigned slot) { (void)slot; }
int __attribute__((weak)) smp_vm_test_finish(void) { return 0; }
static void smp_test_locked_increment(void)
{
    mutex_lock(&smp_test_mutex);
    uint64_t v=smp_test_mutex_count;
    for(unsigned i=0;i<64;i++) __asm__ volatile("pause");
    smp_test_mutex_count=v+1;
    mutex_unlock(&smp_test_mutex);
    sem_wait(&smp_test_sem);
    v=smp_test_sem_count;
    for(unsigned i=0;i<64;i++) __asm__ volatile("pause");
    smp_test_sem_count=v+1;
    sem_post(&smp_test_sem);
}
static uint64_t ap_cohort_boot_rsp[K64_CPU_MAX];
static shz_ap_work_pool_t *ap_work_pool;       /* pre-INIT allocation; retained until every AP stack is inactive */
#define AP_WORK_PAGES ((sizeof(shz_ap_work_pool_t)+PAGE_SIZE-1)/PAGE_SIZE)
static int work_resources_live(void) { return ap_work_pool!=0; }
extern void sched_ap_stack_enter(uint64_t *save_boot,uint64_t idle_top,unsigned cpu);
#endif
static int restricted_slot(const thread_t *t) { return t->ap_kernel_cohort==K64_AP_WORKER_CLASS; }
static int general_admission_closed(void)
{
#ifdef SHZ_STANDALONE
    return work_resources_live();
#else
    return 0;
#endif
}
/* `current` and `idle_thread` are BSP compatibility mirrors for shared UP-only
 * wait/process paths. Dispatch and entry consume the actual owner's CPU record. */

typedef struct { uint64_t flags; uint32_t ticket; } queue_guard_t;
static queue_guard_t queue_enter(void)
{
    queue_guard_t g;
    g.flags = irq_save();
    g.ticket = k64_rq_lock(&runqueues);
    return g;
}
static void queue_leave(queue_guard_t g)
{
    k64_rq_unlock(&runqueues, g.ticket);
    irq_restore(g.flags);
}
uint32_t sched_cpu_identity(void)
{
    const unsigned cpu = shz_smp_this_cpu();
    return cpu < K64_CPU_MAX ? cpu : K64_CPU_NONE;
}
static int bsp_scheduler_owner(void) { return sched_cpu_identity() == 0; }
static int native_cohort_owner(uint32_t cpu)
{
#ifdef SHZ_STANDALONE
    return cpu && ap_cohort_count;
#else
    (void)cpu;return 0;
#endif
}
static k64_cpu_sched_t *sched_owner_context(void)
{
    const uint32_t cpu = sched_cpu_identity();
    return k64_rq_online(&runqueues, cpu) ? &runqueues.cpu[cpu] : 0;
}
uint64_t sched_cpu_online_mask(void)
{
    queue_guard_t g = queue_enter();
    const uint64_t mask = runqueues.online_mask;
    queue_leave(g);
    return mask;
}
int sched_cpu_register(uint32_t cpu)
{
    if (cpu >= K64_CPU_MAX) return -1;
    /* Architecture ONLINE is not scheduler ONLINE. Even an actual mapped AP
     * cannot run this BSP syscall/current compatibility path. */
    return cpu == 0 && bsp_scheduler_owner() && runqueues.online_mask == 1 ? 0 : -2;
}
uint64_t g_kstack_top;
uint64_t g_user_rsp_scratch;

/* Explicit PMA diagnostic mode only. Callbacks run with interrupts disabled;
 * they must not print, allocate, block, or change scheduling policy. */
volatile int pma_sched_trace_enabled;
volatile int pma_sched_observe_enabled;          /* bounded self-test selection counters; no IRQ trace */
void __attribute__((weak)) pma_sched_trace_dispatch(thread_t *t, uint64_t waited)
{ (void)t; (void)waited; }
void __attribute__((weak)) pma_sched_trace_tick(thread_t *t, uint64_t now)
{ (void)t; (void)now; }

uint64_t ticks_now(void) { return jiffies; }
uint64_t sched_switch_count(void) { queue_guard_t g=queue_enter();const uint64_t n=switches;queue_leave(g);return n; }
void sched_processor_times(uint64_t *idle, uint64_t *kernel, uint64_t *user)
{
    const uint64_t flags = irq_save();
    const k64_cpu_sched_t *cpu = sched_owner_context();
    *idle = cpu ? cpu->idle_ticks * (TICK_US * 10ull) : 0;
    *kernel = cpu ? (cpu->idle_ticks + cpu->kernel_ticks) * (TICK_US * 10ull) : 0;
    *user = cpu ? cpu->user_ticks * (TICK_US * 10ull) : 0;
    irq_restore(flags);
}
thread_t *thread_current(void)
{
    /* Identity and current must be read without a preemption in between: a
     * migrating thread would otherwise get the old CPU's current thread. */
    const uint64_t flags = irq_save();
    const k64_cpu_sched_t *cpu = sched_owner_context();
    thread_t *t = cpu ? cpu->current : 0;
    irq_restore(flags);
    return t;
}
void sched_set_current_kstack(uint64_t top)
{
    const uint64_t flags = irq_save();
    k64_cpu_sched_t *cpu = sched_owner_context();
    const uint32_t id = sched_cpu_identity();
    KASSERT(cpu && cpu->current && cpu->current->on_cpu == id &&
            top == cpu->current->stack_base + KSTACK_BYTES);
    KASSERT(arch_sched_entry_set_stack(id, top) == 0);
    if (!id) g_kstack_top = top;              /* exported CPU0 compatibility mirror */
    irq_restore(flags);
}
static int thread_pointer_valid(const thread_t *t);
static void ready_enqueue(thread_t *t);
static void ready_remove(thread_t *t);

int thread_set_sched_policy(thread_t *t, unsigned priority, unsigned quantum_ticks, uint64_t cpu_mask)
{
    if (thread_pointer_valid(t)) sched_recall(t);
    queue_guard_t g = queue_enter();
    int rc = -1;
    if (bsp_scheduler_owner() && thread_pointer_valid(t) && !restricted_slot(t) &&
        ((!t->ap_kernel_cohort && cpu_mask == 1) ||
         (t->ap_kernel_cohort && cpu_mask && !(cpu_mask & 1) && !(cpu_mask & ~runqueues.online_mask)))) {
        const int move = t->ready_queued &&
            (priority != t->sched_priority || t->ready_cpu >= K64_CPU_MAX || !(cpu_mask & (1ull << t->ready_cpu)));
        rc = k64_rq_policy_locked(&runqueues, t, priority, quantum_ticks, cpu_mask, jiffies, ready_order + 1);
        if (!rc && move) ++ready_order;
    }
    queue_leave(g);
    return rc;
}

int thread_get_sched_policy(thread_t *t, sched_policy_t *out)
{
    if (thread_pointer_valid(t)) sched_recall(t);
    queue_guard_t g = queue_enter();
    if (!bsp_scheduler_owner() || !out || !thread_pointer_valid(t) || t->state == TS_FREE || t->state == TS_ZOMBIE) {
        queue_leave(g);
        return -1;
    }
    out->priority = t->sched_priority;
    out->quantum_ticks = t->quantum_ticks;
    out->cpu_mask = t->cpu_mask;
    queue_leave(g);
    return 0;
}

void sched_get_stats(sched_stats_t *out)
{
    unsigned i;
    if (!out) return;
    queue_guard_t g=queue_enter();
    memset(out, 0, sizeof *out);
    out->ticks = jiffies;
    out->context_switches = switches;
    out->preemptions = preemptions;
    out->wakeups = wakeups;
    out->timeouts = timeouts;
    for (uint32_t c = 0; c < K64_CPU_MAX; ++c) if (k64_rq_online(&runqueues, c)) {
        out->ready_threads += runqueues.cpu[c].ready_count; /* excludes every idle */
        ++out->cpu_count;
    }
    for (i = 0; i < thread_hi; ++i) {
        out->live_threads += threads[i].state != TS_FREE;
        out->zombie_threads += threads[i].state == TS_ZOMBIE;
    }
    queue_leave(g);
}

int sched_validate(void)
{
    int ok = 1;
    queue_guard_t g = queue_enter();
    if (!sched_owner_context() || k64_rq_validate_locked(&runqueues)) ok = 0;
    for (uint32_t c = 0; ok && c < K64_CPU_MAX; ++c) if (k64_rq_online(&runqueues, c)) {
        k64_cpu_sched_t *cpu = &runqueues.cpu[c];
        if (!thread_pointer_valid(cpu->current) || !thread_pointer_valid(cpu->idle) ||
            cpu->current->state != TS_RUNNING || cpu->current->on_cpu != c ||
            (cpu->outgoing && (!thread_pointer_valid(cpu->outgoing) || cpu->outgoing->on_cpu != c))) ok = 0;
    }
    for (unsigned i = 0; ok && i < thread_hi; ++i) {
        thread_t *t = &threads[i];
        int is_idle = 0;
        for (uint32_t c = 0; c < K64_CPU_MAX; ++c) is_idle |= t == runqueues.cpu[c].idle;
        const int queued = t->state == TS_READY && !is_idle && t->on_cpu == K64_CPU_NONE;
        if (t->state > TS_NEW || !!t->ready_queued != queued ||
            (!queued && (t->ready_prev || t->ready_next)) ||
            (t->state == TS_RUNNING && (t->on_cpu >= K64_CPU_MAX || t != runqueues.cpu[t->on_cpu].current)) ||
            (t->on_cpu != K64_CPU_NONE && (!k64_rq_online(&runqueues, t->on_cpu) ||
             (t != runqueues.cpu[t->on_cpu].current && t != runqueues.cpu[t->on_cpu].outgoing))) ||
            t->aging_service_left > SCHED_AGED_SERVICE_TICKS ||
            (t->state != TS_RUNNING && t->aging_service_left) ||
            (t->state != TS_FREE && (t->sched_priority >= SCHED_PRIORITY_LEVELS || !t->quantum_ticks ||
             t->quantum_ticks > SCHED_MAX_QUANTUM_TICKS || !t->cpu_mask || (t->cpu_mask & ~runqueues.online_mask)))) ok = 0;
    }
    queue_leave(g);
    return ok;
}

thread_t *thread_find_tid(void *process, uint64_t tid)
{
    unsigned i;
    for (i = 0; i < thread_hi; ++i)
        if (!restricted_slot(&threads[i]) && threads[i].state != TS_FREE && threads[i].state != TS_ZOMBIE && threads[i].proc == process && threads[i].tid == tid)
            return &threads[i];
    return 0;
}

/* IPC hook (kernel64/ipc_core.c): visits every allocated thread slot with interrupts off (kill wake-ups, reaping the
 * kernel stacks of exited user threads). */
void sched_for_each_thread(void (*fn)(thread_t *, void *), void *ctx)
{
    if (!bsp_scheduler_owner()) return;
    unsigned i;
    for (i = 0; i < thread_hi; ++i) {
        if (restricted_slot(&threads[i])) continue; /* immutable class before any AP-owned mutable field/callback */
        const uint64_t f = irq_save();
        if (threads[i].state != TS_FREE) fn(&threads[i], ctx);
        irq_restore(f);
    }
}

static int thread_pointer_valid(const thread_t *t)
{
    const uintptr_t base = (uintptr_t)threads, addr = (uintptr_t)t;
    return threads && addr >= base && addr - base < sizeof(*threads) * thread_hi &&
           (addr - base) % sizeof(*threads) == 0;
}

/* All runnable queue transitions use the same ticket. Wait links stay separate. */
static void ready_enqueue_locked(thread_t *t)
{
    t->aging_service_left = 0;
    if (t == idle_thread) return;
    const uint32_t cpu = k64_rq_choose_locked(&runqueues, t->cpu_mask);
    KASSERT(k64_rq_enqueue_locked(&runqueues, t, cpu, jiffies, ++ready_order) == 0);
}
static void ready_enqueue(thread_t *t)
{
    queue_guard_t g = queue_enter();
    KASSERT(bsp_scheduler_owner());
    ready_enqueue_locked(t);
    queue_leave(g);
}
static void ready_remove(thread_t *t)
{
    queue_guard_t g = queue_enter();
    KASSERT(bsp_scheduler_owner() && k64_rq_remove_locked(&runqueues, t) == 0);
    queue_leave(g);
}
/* An idle AP would only notice new work at its next 1 ms tick: interrupt it.
 * The BSP has no reschedule handler in this mode and keeps using its tick. */
static void kick_idle_ap(uint32_t target)
{
#ifdef SHZ_STANDALONE
    if (target && target < K64_CPU_MAX && target != sched_cpu_identity() &&
        runqueues.cpu[target].current == runqueues.cpu[target].idle)
        (void)shz_smp_send_ipi(target, SHZ_SMP_VEC_RESCHEDULE);
#else
    (void)target;
#endif
}

/* The caller holds the run queue ticket. Any CPU may wake a thread. */
static void make_ready_locked(thread_t *t)
{
    KASSERT(thread_pointer_valid(t));
    if (t->state != TS_READY && t->state != TS_RUNNING) {
        if (t->state == TS_BLOCKED) ++wakeups;
        t->state = TS_READY;
        t->aging_service_left = 0;
        t->ready_since = jiffies;
        t->ready_order = ++ready_order;
        /* A wake during handoff cannot publish a still-executing stack. */
        if (t->on_cpu == K64_CPU_NONE && t != idle_thread) {
            KASSERT(k64_rq_enqueue_locked(&runqueues, t, k64_rq_choose_locked(&runqueues, t->cpu_mask),
                                         t->ready_since, t->ready_order) == 0);
            kick_idle_ap(t->ready_cpu);
        }
    }
}

static void make_ready(thread_t *t)
{
    KASSERT(bsp_scheduler_owner());
    queue_guard_t g = queue_enter();
    make_ready_locked(t);
    queue_leave(g);
}
static thread_t *pick_next(uint32_t id, int *aged)
{
    thread_t *t = k64_rq_pick_locked(&runqueues, id, jiffies, aged);
    return t ? t : runqueues.cpu[id].idle;
}

static inline uint64_t rdtsc(void) { uint32_t lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return ((uint64_t)hi << 32) | lo; }

thread_t *thread_slot(unsigned i) { return i < thread_hi && !restricted_slot(&threads[i]) ? &threads[i] : 0; }

uint64_t thread_cycles_now(thread_t *t)
{
    if(restricted_slot(t))return 0; /* AP cycle fields are not BSP/driver policy inputs */
    const uint64_t f = irq_save();
    uint64_t c = t->cycles;
    if (t == thread_current() && t->tsc_in) c += rdtsc() - t->tsc_in;
    irq_restore(f);
    return c;
}

static inline void fx_save(thread_t *t) { __asm__ volatile("fxsave (%0)" :: "r"(t->fx) : "memory"); }
static inline void fx_restore(thread_t *t) { __asm__ volatile("fxrstor (%0)" :: "r"(t->fx) : "memory"); }

/* Interrupts must be disabled. */
static void schedule(int from_tick)
{
    const uint32_t id = sched_cpu_identity();
    KASSERT(k64_rq_online(&runqueues, id));
    const uint32_t ticket = k64_rq_lock(&runqueues);
    k64_cpu_sched_t *cpu = &runqueues.cpu[id];
    thread_t *prev = cpu->current, *next;
    int aged;
    KASSERT(prev && prev->on_cpu == id && !cpu->outgoing);
    /* A yield/wait/exit/preemption relinquishes any unused service allocation. */
    prev->aging_service_left = 0;
    if (prev->state == TS_RUNNING) {
        prev->state = TS_READY;
        prev->ready_since = jiffies;
        prev->ready_order = ++ready_order;
    }
    next = pick_next(id, &aged);
    /* Model the old enqueue-before-selection ordering without exposing the live
     * outgoing stack. Equal-priority FIFO heads precede this virtual arrival;
     * aged heads retain their independent priority override. */
    if (prev->state == TS_READY && prev != cpu->idle && (prev->cpu_mask & (1ull << id))) {
        const int prev_aged = jiffies - prev->ready_since >= SCHED_STARVATION_TICKS;
        if ((prev_aged && (!aged || prev->ready_order < next->ready_order)) ||
            (!aged && !prev_aged && (next == cpu->idle || prev->sched_priority > next->sched_priority))) {
            next = prev;
            aged = prev_aged;
        }
    }
    const uint64_t waited = jiffies - next->ready_since;
    const int changed = k64_rq_dispatch_locked(&runqueues, id, next, aged, jiffies);
    KASSERT(changed >= 0);
    const int observe = !native_cohort_owner(id) && next != cpu->idle && (pma_sched_trace_enabled || pma_sched_observe_enabled);
    if (changed) {
        if (!id) {
            current = next;
            ds_native_context(id, next->proc ? (uint32_t)next->proc->pid : 0, (uint32_t)next->tid);
        }
        ++switches;
        if (from_tick) ++preemptions;
    }
    k64_rq_unlock(&runqueues, ticket);
    /* External observation never owns the queue ticket. IF remains clear;
     * next is current/on_cpu and any outgoing live stack remains withheld. */
    if (observe) pma_sched_trace_dispatch(next, waited);
    if (!changed) return;
    sched_set_current_kstack(next->stack_base + KSTACK_BYTES);
    {
        const uint64_t want = next->proc ? proc_pml4(next->proc) : kernel_pml4();
        if (read_cr3() != want)
            write_cr3(want);
    }
    if (next->wow) arch_wow_segments(next->teb);             /* 32-bit threads only ever run on the boot CPU */
    else if (prev->wow) arch_wow_segments(0);
    if (prev->teb || next->teb || (!id && ntdrv_gs_all)) { /* AP contexts never consume BSP driver GS policy */
        prev->user_gs_base = rdmsr(MSR_GS_BASE);
        wrmsr(MSR_GS_BASE, next->user_gs_base);
    }
    {
        const uint64_t now = rdtsc();                   /* cycle accounting: the slice prev just ran */
        if (prev->tsc_in) prev->cycles += now - prev->tsc_in;
        prev->tsc_in = 0;
        next->tsc_in = now;
    }
    fx_save(prev);
    fx_restore(next);
#ifdef SHZ_STANDALONE
    {   /* IRQL lives in CR8 there (a hosted NT driver writes it directly, kernel64/ntdrv_ke.c) and is per thread once a
         * thread can block at APC_LEVEL: a thread that leaves the CPU keeps its own value, the one that runs next gets its own */
        uint64_t v;
        __asm__ volatile("mov %%cr8, %0" : "=r"(v));
        prev->cr8 = v;
        v = next->cr8;
        __asm__ volatile("mov %0, %%cr8" : : "r"(v) : "memory");
    }
#endif
    switch_stacks(&prev->rsp, next->rsp);
}

void sched_switch_complete(void)
{
    /* Destination stack is active, outgoing RSP saved; IF is still clear. */
    const uint32_t id = sched_cpu_identity();
    KASSERT(k64_rq_online(&runqueues, id));
    const uint32_t ticket = k64_rq_lock(&runqueues);
    thread_t *out = k64_rq_complete_locked(&runqueues, id);
    KASSERT(out);
    /* A thread that moves to another CPU (shz.smp=user) starts there now, not at that CPU's next tick. */
    const uint32_t moved = ap_user && out->ready_queued && out->ready_cpu != id ? out->ready_cpu : 0;
    k64_rq_unlock(&runqueues, ticket);
    if (moved) kick_idle_ap(moved);
#ifdef SHZ_STANDALONE
    if (id && ap_work_pool) shz_cpu_arch_work_complete(id);
#endif
}

void __attribute__((weak)) sched_check_timeouts(uint64_t now) { (void)now; }       /* objects.c overrides */
void __attribute__((weak)) thread_object_signal(thread_t *t) { (void)t; }          /* objects.c overrides */

void sched_tick_from(int user_mode)
{
    k64_cpu_sched_t *cpu = sched_owner_context();
    if (!cpu) return;
    cpu->tick_from_user = user_mode;
    sched_tick();
}

void sched_tick(void)
{
    unsigned i;
    k64_cpu_sched_t *cpu = sched_owner_context();
    if (!cpu) return;
    const uint32_t id = sched_cpu_identity();
    thread_t *running = cpu->current;
    KASSERT(running && running->on_cpu == id && running->state == TS_RUNNING);
    if (!native_cohort_owner(id) && pma_sched_trace_enabled) pma_sched_trace_tick(running, jiffies);
    /* Only BSP owns wall time and global UP timeout/object callbacks. Future
     * AP service interrupts charge their actual CPU/thread, never this clock. */
    queue_guard_t accounting = queue_enter();
    if (!id) ++jiffies;
    ++cpu->service_ticks;
    if (running == cpu->idle) ++cpu->idle_ticks;
    else if (cpu->tick_from_user) ++cpu->user_ticks;
    else ++cpu->kernel_ticks;
    running->run_ticks++;
    if (cpu->tick_from_user) running->user_ticks++; else running->kernel_ticks++;
    if (id && ap_user && running->proc) ++user_ap_ticks;
    queue_leave(accounting);
#ifdef SHZ_STANDALONE
    if (cpu->tick_from_user) {   /* ring 3 always runs at PASSIVE_LEVEL: a raise that leaked out of a driver call must not stop preemption */
        uint64_t zero = 0;
        __asm__ volatile("mov %0, %%cr8" : : "r"(zero) : "memory");
    }
#endif
    cpu->tick_from_user = 0;
    for (i = 0; !id && i < thread_hi; ++i) {
        if (!threads[i].wake_tick || threads[i].wake_tick > jiffies) continue;
        const queue_guard_t expiry = queue_enter();
        if (!restricted_slot(&threads[i]) && threads[i].state == TS_BLOCKED && threads[i].wake_tick && threads[i].wake_tick <= jiffies) {
            threads[i].wake_tick = 0;
            if (threads[i].wait_sem) {
                ksem_t *s = threads[i].wait_sem;
                thread_t **pp;
                for (pp = &s->waiters; *pp; pp = &(*pp)->next)
                    if (*pp == &threads[i]) { *pp = threads[i].next; break; }
                threads[i].wait_sem = 0;
                threads[i].next = 0;
                threads[i].wait_result = -1;
            }
            threads[i].wait_result = threads[i].wait_result ? threads[i].wait_result : 0x102;   /* STATUS_TIMEOUT marker */
            ++timeouts;
            make_ready_locked(&threads[i]);
        }
        queue_leave(expiry);
    }
    if (!id && !general_admission_closed()) sched_check_timeouts(jiffies);
#ifdef SHZ_STANDALONE
    {   /* IRQL >= DISPATCH_LEVEL (CR8, written by a hosted NT driver through the DDK's inline KfRaiseIrql, or by the
         * driver host's own KeRaiseIrql) means "no dispatching": the tick still counts and wakes sleepers, but the
         * running thread is not preempted until it lowers IRQL (kernel64/ntdrv_ke.c). Not compiled for the Supervisor
         * build, whose scheduler is unchanged and where the guest's CR8 is not the driver host's business. */
        uint64_t cr8;
        __asm__ volatile("mov %%cr8, %0" : "=r"(cr8));
        if (cr8 >= 2) return;
    }
#endif
    queue_guard_t policy = queue_enter();
    if (running != cpu->idle) {
        if (running->quantum_left) --running->quantum_left;
        /* An aged selection is a finite service grant, not merely a dequeue.
         * Pending entry-boundary timer delivery must not immediately revoke
         * it for higher-ready or another aged head. Policy setters touch only
         * the base quantum and cannot refill this independent budget. */
        if (running->aging_service_left && --running->aging_service_left) {
            queue_leave(policy);
            return;
        }
    }
    if (running != cpu->idle && running->quantum_left) {
        /* After the finite grant, ordinary priority and aging rules apply. */
        const int higher_ready = running->sched_priority < SCHED_PRIORITY_LEVELS - 1 &&
            (cpu->ready_mask & (~0u << (running->sched_priority + 1)));
        if (!higher_ready && !k64_rq_aged_locked(&runqueues, id, jiffies)) {
            queue_leave(policy);
            return;
        }
    }
    queue_leave(policy);
    schedule(1);
}

/* ---------------------------------------------------------------- shz.smp=user */
/* The other CPUs only execute ring 3. A system call (SYSCALL is disabled there, so it is #UD), a fault or an INT on such a
 * CPU is a fault at the instruction: the thread goes back to the boot CPU and executes it again there. All kernel work
 * for programs, and every wait, stays on the boot CPU, so subsystems that rely on interrupts off are unchanged. */
int sched_user_mode(void) { return ap_user != 0; }

void sched_user_offload_check(uint64_t rflags)
{
    if (!ap_user) return;
    thread_t *t = current;
    int move = 0;
    /* RFLAGS.TF single-stepping is a trap, not a fault: such a thread stays. */
    if (!t || !t->proc || t->wow || t->ap_kernel_cohort || (rflags & 0x100) || ++t->user_streak < USER_OFFLOAD_TICKS)
        return;
    const queue_guard_t g = queue_enter();
    const uint64_t aps = runqueues.online_mask & ~1ull;
    if (aps) {
        const uint32_t best = k64_rq_choose_locked(&runqueues, aps);
        if (k64_rq_load_locked(&runqueues, best) <= runqueues.cpu[0].ready_count) {
            t->cpu_mask = aps;
            ++user_offloads;
            move = 1;
        }
    }
    queue_leave(g);
    if (move) {
        t->user_streak = 0;
        schedule(0);                    /* continues on an AP */
    }
}

void sched_to_home(void)
{
    const queue_guard_t g = queue_enter();
    thread_t *t = runqueues.cpu[sched_cpu_identity()].current;
    KASSERT(t->proc);
    t->cpu_mask = 1;
    t->user_streak = 0;
    ++user_returns;
    k64_rq_unlock(&runqueues, g.ticket);
    schedule(0);                        /* continues on the boot CPU */
    irq_restore(g.flags);
}

void sched_recall(thread_t *t)
{
    if (!ap_user || !t || !t->proc || !bsp_scheduler_owner()) return;
    const queue_guard_t g = queue_enter();
    const uint32_t running = t->on_cpu;
    t->cpu_mask = 1;
    t->user_streak = 0;
    if (t->ready_queued && t->ready_cpu != 0) {
        const uint64_t since = t->ready_since, order = t->ready_order;
        KASSERT(k64_rq_remove_locked(&runqueues, t) == 0);
        KASSERT(k64_rq_enqueue_locked(&runqueues, t, 0, since, order) == 0);
    }
    queue_leave(g);
    if (running == 0 || running == K64_CPU_NONE) return;
#ifdef SHZ_STANDALONE
    (void)shz_smp_send_ipi(running, SHZ_SMP_VEC_RESCHEDULE);
#endif
    /* The AP is in ring 3 or just past it and takes no lock the caller could hold. */
    while (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) == running) __asm__ volatile("pause");
}

void sched_user_report(void)
{
    if (!ap_user || user_offloads == user_reported) return;
    user_reported = user_offloads;
    unsigned cpus = 0;
    for (uint64_t m = runqueues.online_mask; m; m &= m - 1) ++cpus;
    kprintf("K64 SMP-USER: cpus=%u offloads=%llu returns=%llu ap_ticks=%llu\n", cpus, user_offloads, user_returns, user_ap_ticks);
}

void __attribute__((weak)) thread_object_detach(thread_t *t) { (void)t; }          /* objects.c overrides */

/* Interrupts must be disabled. A user thread that has exited (TS_ZOMBIE with an owning process) is never joined, so without
 * this its slot and its 32 KiB kernel stack would stay taken for the rest of the boot and the table would eventually fill
 * (CreateThread then fails). Once such a zombie is not `current`, nothing runs on its kernel stack any more (it left through
 * schedule() with interrupts off and is never picked again). Its waitable thread object keeps the exit status (objects.c).
 * `creator_hold` keeps a thread whose creator may still read t->object (start_thread_common until the creator released it,
 * see thread_creator_release). Kernel threads (proc == 0) stay zombies until thread_join(). `only` limits it to one process. */
static void reap_user_zombies(const void *only, int drop_holds)
{
    unsigned i;
    for (i = 0; i < thread_hi; ++i) {
        thread_t *t = &threads[i];
        if (restricted_slot(t)) continue;
        if (t->state == TS_FREE || !t->proc || (only && t->proc != only)) continue;
        if (drop_holds) t->creator_hold = 0;    /* also a thread still inside thread_exit(): it is reaped at a later pass */
        if (t->state != TS_ZOMBIE || t == current || t->creator_hold || t->on_cpu != K64_CPU_NONE) continue;
        thread_object_detach(t);
        kstack_free(t->stack_base);
        t->stack_base = 0;
        t->object = 0;
        t->state = TS_FREE;
    }
}

void thread_reap_process(const void *proc)
{
    if (!bsp_scheduler_owner()) return;
    const uint64_t f = irq_save();
    reap_user_zombies(proc, 1);
    irq_restore(f);
}

void thread_reap_exited(void)
{
    if (!bsp_scheduler_owner()) return;
    const uint64_t f = irq_save();
    reap_user_zombies(0, 0);
    irq_restore(f);
}

void thread_creator_release(thread_t *t)
{
    if (!bsp_scheduler_owner() || restricted_slot(t)) return;
    const uint64_t f = irq_save();
    t->creator_hold = 0;
    irq_restore(f);
}

/* Kernel stacks are runs of physical pages, not heap blocks: the 12 MiB kernel heap holds ~300 of them at 32 KiB, a multi-process
 * Chromium run needs that many threads alone. */
static uint64_t kstack_alloc(void)
{
    const uint64_t pa = pmm_alloc_contig(KSTACK_BYTES / PAGE_SIZE);
    return pa ? p2v(pa) : 0;
}

static void kstack_free(uint64_t base)
{
    if (base) pmm_free_contig(base - phys_base_va, KSTACK_BYTES / PAGE_SIZE);
}

static thread_t *thread_create_state(const char *name, void (*fn)(void *), void *arg, uint32_t state)
{
    uint64_t f = irq_save(), *sp;
    if (!bsp_scheduler_owner() || general_admission_closed()) { irq_restore(f); return 0; }
    thread_t *t = 0;
    unsigned i, k;
    reap_user_zombies(0, 0);
    for (i = 0; i < thread_hi && threads[i].state != TS_FREE; ++i) { }
    if (i < MAX_THREADS) t = &threads[i];
    if (!t) {
        unsigned z = 0;
        for (i = 0; i < thread_hi; ++i) z += threads[i].state == TS_ZOMBIE;
        irq_restore(f);
        kprintf("K64: thread table full (%u slots, %u exited but not reclaimable)\n", MAX_THREADS, z);
        return 0;
    }
    memset(t, 0, sizeof *t);
    t->ready_cpu = t->on_cpu = K64_CPU_NONE;
    t->stack_base = kstack_alloc();
    if (!t->stack_base) { irq_restore(f); kprintf("K64: no kernel stack for a new thread\n"); return 0; }
    if ((unsigned)(t - threads) >= thread_hi) thread_hi = (unsigned)(t - threads) + 1;
    t->id = next_id++;
    t->create_tick = jiffies;
    t->mem_priority = 5;                            /* MEMORY_PRIORITY_NORMAL */
    t->sched_priority = SCHED_DEFAULT_PRIORITY;
    t->quantum_ticks = t->quantum_left = 1;
    t->cpu_mask = 1;
    for (k = 0; name[k] && k < sizeof t->name - 1; ++k) t->name[k] = name[k];
    t->fx[0] = 0x7f; t->fx[1] = 0x03;               /* FCW 0x037F */
    t->fx[24] = 0x80; t->fx[25] = 0x1f;             /* MXCSR 0x1F80 */
    sp = (uint64_t *)((t->stack_base + KSTACK_BYTES) & ~0xfull);
    *--sp = (uint64_t)thread_start;                 /* ret target */
    *--sp = 0x202;                                  /* rflags: IF */
    *--sp = 0;                                      /* rbp */
    *--sp = 0;                                      /* rbx */
    *--sp = (uint64_t)fn;                           /* r12 */
    *--sp = (uint64_t)arg;                          /* r13 */
    *--sp = 0;                                      /* r14 */
    *--sp = 0;                                      /* r15 */
    t->rsp = (uint64_t)sp;
    t->state = state;
    if (state == TS_READY) ready_enqueue(t);
    irq_restore(f);
    return t;
}

thread_t *thread_create(const char *name, void (*fn)(void *), void *arg) { return thread_create_state(name, fn, arg, TS_READY); }
thread_t *thread_create_suspended(const char *name, void (*fn)(void *), void *arg)
{
    /* Never picked by pick_next() (READY only) until thread_resume(). */
    return thread_create_state(name, fn, arg, TS_NEW);
}

void thread_resume(thread_t *t)
{
    if (!bsp_scheduler_owner() || general_admission_closed()) return;
    const uint64_t f = irq_save();
    if (t->state == TS_NEW)
        make_ready(t);
    irq_restore(f);
}

void thread_discard(thread_t *t)
{
    if (!bsp_scheduler_owner()) return;
    if (general_admission_closed()) return;
    const uint64_t f = irq_save();
    if (t->state == TS_NEW) {
        kstack_free(t->stack_base);
        t->state = TS_FREE;
    }
    irq_restore(f);
}

void thread_yield(void)
{
    KASSERT(bsp_scheduler_owner() || k64_rq_cohort_safe(thread_current()));
    uint64_t f = irq_save();
    schedule(0);
    irq_restore(f);
}

void __attribute__((weak)) thread_account_exit(thread_t *t) { (void)t; }        /* sysk32.c overrides: process totals */

void thread_exit(int64_t code)
{
#ifdef SHZ_STANDALONE
    if (!bsp_scheduler_owner()) {
        uint64_t f = irq_save();(void)f;
        thread_t *t = thread_current();
        KASSERT(ap_cohort_count && k64_rq_cohort_safe(t));
        queue_guard_t g = queue_enter();
        t->exit_code=code;t->exit_tick=jiffies;t->state=TS_ZOMBIE;
        t->aging_service_left=0;
        queue_leave(g);
        /* Kernel cohort has no process accounting/waitable object callbacks. */
        for (;;) { schedule(0);cli(); }
    }
#endif
    KASSERT(bsp_scheduler_owner());
    uint64_t f = irq_save();
    (void)f;
    current->exit_code = code;
    current->exit_tick = jiffies;
    if (current->tsc_in) {                          /* close the last slice now: the totals are final from here on */
        const uint64_t now = rdtsc();
        current->cycles += now - current->tsc_in;
        current->tsc_in = 0;
    }
    thread_account_exit(current);
    current->state = TS_ZOMBIE;
    thread_object_signal(current);
    for (;;) {
        schedule(0);
        cli();
    }
}

int64_t thread_join(thread_t *t)
{
    if (!bsp_scheduler_owner()) return -1;
    if (restricted_slot(t) && sched_cpu_online_mask()!=1) return -1;
    for (;;) {
        uint64_t f = irq_save();
        if (t->state == TS_ZOMBIE && t->on_cpu == K64_CPU_NONE) {
            const int64_t code = t->exit_code;
            kstack_free(t->stack_base);
            t->state = TS_FREE;
            irq_restore(f);
            return code;
        }
        schedule(0);
        irq_restore(f);
    }
}

void thread_block_current(void)
{
    KASSERT(bsp_scheduler_owner());
    current->state = TS_BLOCKED;
    schedule(0);
}

void thread_wake(thread_t *t)
{
    if (restricted_slot(t)) return; /* work wakes use the descriptor/queue ticket path only */
    if (!bsp_scheduler_owner()) return;
    const uint64_t f = irq_save();
    if (t->state == TS_BLOCKED) {
        t->wake_tick = 0;
        make_ready(t);
    }
    irq_restore(f);
}

/* Convert without ms*1000 overflow and keep finite saturation distinct from
 * zero (the infinite-wait sentinel). Even sleep(0) waits at least one tick. */
static uint64_t deadline_after_ms(uint64_t ms)
{
    const uint64_t whole = ms / TICK_US;
    const uint64_t fraction = ((ms % TICK_US) * 1000u + TICK_US - 1) / TICK_US;
    uint64_t ticks;
    if (whole > (UINT64_MAX - fraction) / 1000u) return UINT64_MAX;
    ticks = whole * 1000u + fraction;
    if (!ticks) ticks = 1;
    return ticks > UINT64_MAX - jiffies ? UINT64_MAX : jiffies + ticks;
}

void thread_sleep_ms(uint64_t ms)
{
    KASSERT(bsp_scheduler_owner());
    uint64_t f = irq_save();
    current->wake_tick = deadline_after_ms(ms);
    current->state = TS_BLOCKED;
    schedule(0);
    irq_restore(f);
}

/* ---------------------------------------------------------------- semaphores / mutexes */
void sem_init(ksem_t *s, int count) { s->count = count; s->waiters = 0; }

/* Semaphores and mutexes are shared between CPUs: their state and waiter lists
 * change only under the run queue ticket. A thread that blocks queues itself,
 * publishes TS_BLOCKED, drops the ticket with interrupts still off and calls
 * schedule(). A wake from another CPU in that window only marks it READY;
 * schedule() never publishes a stack that is still executing. */
static void block_and_unlock(thread_t **waiters, thread_t *self, queue_guard_t g)
{
    self->next = 0;
    if (!*waiters) *waiters = self;
    else { thread_t *w = *waiters; while (w->next) w = w->next; w->next = self; }
    self->state = TS_BLOCKED;
    k64_rq_unlock(&runqueues, g.ticket);
    schedule(0);
}

static int sem_wait_common(ksem_t *s, uint64_t ms)
{
    /* Only the BSP tick expires timeouts, and only for BSP threads. */
    KASSERT(!ms || bsp_scheduler_owner());
    const queue_guard_t g = queue_enter();
    int rc = 0;
    if (s->count > 0) {
        --s->count;
        queue_leave(g);
        return 0;
    }
    thread_t *self = thread_current();
    KASSERT(bsp_scheduler_owner() || k64_rq_cohort_safe(self));   /* who may block on an AP */
    self->wake_tick = ms ? deadline_after_ms(ms) : 0;
    self->wait_result = 0;
    self->wait_sem = s;
    block_and_unlock(&s->waiters, self, g);
    if (ms && self->wait_result == -1)
        rc = -1;
    self->wait_result = 0;
    irq_restore(g.flags);
    return rc;
}

void sem_wait(ksem_t *s) { sem_wait_common(s, 0); }
int sem_wait_timeout(ksem_t *s, uint64_t ms) { return sem_wait_common(s, ms ? ms : 1); }

void sem_post(ksem_t *s)
{
    const queue_guard_t g = queue_enter();
    thread_t *w = s->waiters;
    if (w) {
        s->waiters = w->next;
        w->next = 0;
        w->wait_sem = 0;
        w->wake_tick = 0;
        make_ready_locked(w);
    } else {
        ++s->count;
    }
    queue_leave(g);
}

void mutex_init(kmutex_t *m) { m->locked = 0; m->owner = 0; m->waiters = 0; }

void mutex_lock(kmutex_t *m)
{
    for (;;) {
        const queue_guard_t g = queue_enter();
        thread_t *self = thread_current();
        if (!m->locked) {
            m->locked = 1;
            m->owner = self;
            queue_leave(g);
            return;
        }
        KASSERT(m->owner != self && (bsp_scheduler_owner() || k64_rq_cohort_safe(self)));
        block_and_unlock(&m->waiters, self, g);
        irq_restore(g.flags);
    }
}
void mutex_unlock(kmutex_t *m)
{
    const queue_guard_t g = queue_enter();
    thread_t *w;
    KASSERT(m->locked && m->owner == thread_current());
    m->locked = 0;
    m->owner = 0;
    w = m->waiters;
    if (w) {
        m->waiters = w->next;
        w->next = 0;
        make_ready_locked(w);
    }
    queue_leave(g);
}

static void idle_loop(void *arg)
{
    (void)arg;
    for (;;)
        __asm__ volatile("sti; hlt");
}

void sched_init(void)
{
    KASSERT(bsp_scheduler_owner());
    const uint64_t table = pmm_alloc_contig((unsigned)((sizeof(thread_t) * MAX_THREADS + PAGE_SIZE - 1) / PAGE_SIZE));
    KASSERT(table);
    threads = (thread_t *)p2v(table);                                       /* zeroed: every slot is TS_FREE */
    k64_rq_init(&runqueues, threads, MAX_THREADS, 1);
    jiffies = switches = preemptions = wakeups = timeouts = ready_order = 0;
    idle_thread = 0;
    thread_hi = 1;
    current = &threads[0];
    current->id = next_id++;
    current->state = TS_RUNNING;
    current->ready_cpu = K64_CPU_NONE;
    current->on_cpu = 0;
    runqueues.cpu[0].current = current;
    current->sched_priority = SCHED_DEFAULT_PRIORITY;
    current->quantum_ticks = current->quantum_left = 1;
    current->cpu_mask = 1;
    current->name[0] = 'm'; current->name[1] = 'a'; current->name[2] = 'i'; current->name[3] = 'n';
    current->fx[0] = 0x7f; current->fx[1] = 0x03; current->fx[24] = 0x80; current->fx[25] = 0x1f;
    {
        extern uint8_t kstack_top[];
        current->stack_base = (uint64_t)kstack_top - KSTACK_BYTES;   /* the 32 KiB boot stack */
    }
    KASSERT(arch_sched_entry_bind(0, current->stack_base + KSTACK_BYTES) == 0);
    sched_set_current_kstack(current->stack_base + KSTACK_BYTES);
    idle_thread = thread_create("idle", idle_loop, 0);
    KASSERT(idle_thread);
    ready_remove(idle_thread);                       /* it was created before the idle identity was known */
    runqueues.cpu[0].idle = idle_thread;
    idle_thread->sched_priority = 0;
    idle_thread->state = TS_READY;
}

#ifdef SHZ_STANDALONE
static int ap_work_complete_locked(unsigned origin,unsigned which,unsigned slot,uint64_t cookie,unsigned cpu,uint64_t digest)
{
    if(!ap_work_pool || !origin || origin>=ap_cohort_count || which>=2 || !cpu ||
       !k64_rq_online(&runqueues,cpu))return -1;
    thread_t *t=ap_cohort_work[origin][which].thread;
    if(!k64_rq_valid(&runqueues,t) || !restricted_slot(t) || !k64_rq_cohort_safe(t) ||
       runqueues.cpu[cpu].current!=t || t->on_cpu!=cpu || t->state!=TS_RUNNING ||
       t->cpu_mask!=(1ull<<cpu) || ap_cohort_work[origin][which].completed_count==UINT64_MAX ||
       ap_cohort_work[origin][which].loops==UINT64_MAX ||
       shz_ap_work_complete_locked(ap_work_pool,slot,cookie,cpu,t->id,digest))return -1;
    ++ap_cohort_work[origin][which].completed_count;
    ap_cohort_work[origin][which].completed_cpu_mask|=1ull<<cpu;
    ++ap_cohort_work[origin][which].loops;return 0;
}
static void ap_work_worker(void *arg)
{
    const unsigned origin=(unsigned)(uintptr_t)arg/2,which=(unsigned)(uintptr_t)arg%2;
    thread_t *t=thread_current();
    KASSERT(origin && t && restricted_slot(t));
    for(;;) {
        unsigned slot=0;
        queue_guard_t g=queue_enter();
        const unsigned cpu=sched_cpu_identity();
        KASSERT(cpu && cpu<K64_CPU_MAX && t==ap_cohort_work[origin][which].thread &&
            k64_rq_cohort_safe(t) && t->on_cpu==cpu && (t->cpu_mask&(1ull<<cpu)) && ap_work_pool);
        ap_cohort_work[origin][which].seen|=1ull<<cpu;
        const int claimed=shz_ap_work_claim_locked(ap_work_pool,cpu,t->id,&slot);
        const int done=ap_work_pool->state==SHZ_AP_WORK_DRAINING && !claimed;
        if(!claimed && !done) KASSERT(k64_rq_work_park_locked(&runqueues,cpu,t)==0);
        /* IF must remain clear between conditional park and stack transfer;
         * CPU0 can wake in this gap, but completion alone releases on_cpu. */
        k64_rq_unlock(&runqueues,g.ticket);
        if(done) { irq_restore(g.flags);thread_exit(0); }
        if(!claimed) { schedule(0);irq_restore(g.flags);continue; }
        shz_ap_work_job_t *job=&ap_work_pool->job[slot];const uint64_t cookie=job->cookie;
        irq_restore(g.flags);
        const uint64_t digest=shz_ap_work_digest(job->payload,job->bytes);
        g=queue_enter();
        KASSERT(ap_work_complete_locked(origin,which,slot,cookie,cpu,digest)==0);
        queue_leave(g);
    }
}
static void ap_cohort_worker(void *arg)
{
    const unsigned slot=(unsigned)(uintptr_t)arg,cpu=slot/2,which=slot%2;
    thread_t *t=ap_cohort_work[cpu][which].thread;
    uint32_t hash=0x534d5043u^slot;uint64_t loops=0,seen=0,locked_ops=0;
    const uint64_t until=ticks_now()+300;
    for (;;) {
        /* One interrupts-off snapshot: this thread can be migrated between any
         * two instructions that run with interrupts on. */
        const uint64_t flags=irq_save();const uint64_t charged=t->run_ticks;
        const uint32_t owner=sched_cpu_identity();
        const int consistent=owner && owner<K64_CPU_MAX && thread_current()==t && t->on_cpu==owner;
        irq_restore(flags);
        /* Stop once what the exit code and the summary check has happened, not
         * on the tick count alone: a slow virtual CPU can be charged all its
         * ticks before this thread runs, or before it has run on both CPUs. */
        /* Both CPU1 workers wait for the migration: a worker left alone on
         * CPU1 is always running there and could never be moved. */
        const int awaits_move=cpu==1 && ap_cohort_count>2 &&
            (__atomic_load_n(&ap_cohort_work[1][0].seen,__ATOMIC_ACQUIRE)&6)!=6;
        if((charged>=16 && loops && !awaits_move) ||
           ticks_now()>=until || __atomic_load_n(&ap_cohort_stop,__ATOMIC_ACQUIRE)) break;
        KASSERT(consistent);
        seen|=1ull<<owner;
        __atomic_store_n(&ap_cohort_work[cpu][which].seen,seen,__ATOMIC_RELEASE);
        for(unsigned i=0;i<2048;i++) { hash=(hash<<5)|(hash>>27);hash^=0x9e3779b9u;hash+=(uint32_t)loops++; }
        if(!(loops%(2048*4))) { smp_test_locked_increment();++locked_ops;smp_vm_test_step(slot); }
    }
    ap_cohort_work[cpu][which].locked_ops=locked_ops;
    ap_cohort_work[cpu][which].hash=hash;
    ap_cohort_work[cpu][which].loops=loops;ap_cohort_work[cpu][which].seen=seen;
    thread_exit(loops>=1000 && t->run_ticks>=16 ? 0:-1);
}
static void ap_cohort_unused_idle(void *arg) { (void)arg;KASSERT(0); }
static int ap_cohort_prepare_internal(unsigned count,void (*worker)(void *),unsigned immutable_class)
{
    if(!bsp_scheduler_owner() || !threads || count<2 || count>K64_CPU_MAX || ap_cohort_count ||
       runqueues.online_mask!=1) return -1;
    const uint64_t flags=irq_save();
    for(unsigned cpu=1;cpu<count;cpu++) {
        ap_cohort_idle[cpu]=thread_create_suspended("ap-idle",ap_cohort_unused_idle,0);
        if(!ap_cohort_idle[cpu]) goto rollback;
        ap_cohort_idle[cpu]->ap_kernel_cohort=immutable_class;
        for(unsigned i=0;i<2;i++) {
            thread_t *t=thread_create_suspended("ap-cohort",worker,(void *)(uintptr_t)(cpu*2+i));
            if(!t) goto rollback;
            t->ap_kernel_cohort=immutable_class;ap_cohort_work[cpu][i].thread=t;
        }
    }
    ap_cohort_stop=0;ap_cohort_count=count;irq_restore(flags);return 0;
rollback:
    for(unsigned cpu=1;cpu<count;cpu++) {
        if(ap_cohort_idle[cpu]) { thread_discard(ap_cohort_idle[cpu]);ap_cohort_idle[cpu]=0; }
        for(unsigned i=0;i<2;i++) if(ap_cohort_work[cpu][i].thread) {
            thread_discard(ap_cohort_work[cpu][i].thread);ap_cohort_work[cpu][i].thread=0;
        }
    }
    irq_restore(flags);return -1;
}
#endif
int sched_ap_cohort_prepare(unsigned count)
{
#ifndef SHZ_STANDALONE
    (void)count;return -2;
#else
    return ap_cohort_prepare_internal(count,ap_cohort_worker,1);
#endif
}
int sched_user_prepare(unsigned count)
{
#ifndef SHZ_STANDALONE
    (void)count;return -2;
#else
    if(!bsp_scheduler_owner() || !threads || count<2 || count>K64_CPU_MAX || ap_cohort_count ||
       runqueues.online_mask!=1) return -1;
    const uint64_t flags=irq_save();
    for(unsigned cpu=1;cpu<count;cpu++) {
        ap_cohort_idle[cpu]=thread_create_suspended("ap-idle",ap_cohort_unused_idle,0);
        if(!ap_cohort_idle[cpu]) {
            while(--cpu) { thread_discard(ap_cohort_idle[cpu]);ap_cohort_idle[cpu]=0; }
            irq_restore(flags);return -1;
        }
        ap_cohort_idle[cpu]->ap_kernel_cohort=1;
    }
    ap_cohort_stop=0;ap_cohort_count=count;ap_user=1;irq_restore(flags);return 0;
#endif
}
int sched_ap_cohort_resources(int (*owned)(uint64_t,uint64_t))
{
#ifndef SHZ_STANDALONE
    (void)owned;return -2;
#else
    if(!bsp_scheduler_owner() || !owned || !ap_cohort_count || runqueues.online_mask!=1) return -1;
    /* BSP pre-INIT only: owner callback runs with no scheduler ticket held. */
    const unsigned per_cpu=ap_user?1:3;                  /* shz.smp=user: an idle thread only */
    for(unsigned cpu=1;cpu<ap_cohort_count;cpu++) for(unsigned i=0;i<per_cpu;i++) {
        thread_t *t=i?ap_cohort_work[cpu][i-1].thread:ap_cohort_idle[cpu];
        if(!k64_rq_cohort_safe(t) || t->state!=TS_NEW || t->on_cpu!=K64_CPU_NONE ||
           t->ready_queued || t->stack_base<phys_base_va ||
           !owned(t->stack_base-phys_base_va,KSTACK_BYTES)) return -1;
        if(ap_work_pool) {
            const uint64_t base=(uint64_t)ap_work_pool,bytes=AP_WORK_PAGES*PAGE_SIZE;
            if(t->stack_base<base+bytes && base<t->stack_base+KSTACK_BYTES) return -1;
        }
        for(unsigned c=1;c<=cpu;c++) for(unsigned j=0;j<per_cpu;j++) {
            if(c==cpu && j>=i) break;
            thread_t *prior=j?ap_cohort_work[c][j-1].thread:ap_cohort_idle[c];
            if(t->stack_base<prior->stack_base+KSTACK_BYTES && prior->stack_base<t->stack_base+KSTACK_BYTES) return -1;
        }
    }
    if(ap_work_pool && ((uint64_t)ap_work_pool<phys_base_va ||
       !owned((uint64_t)ap_work_pool-phys_base_va,AP_WORK_PAGES*PAGE_SIZE))) return -1;
    return 0;
#endif
}
/* Actual destination-stack callbacks used by start.asm. They never allocate. */
void sched_ap_stack_main(unsigned cpu)
{
#ifdef SHZ_STANDALONE
    uint64_t rsp;__asm__ volatile("mov %%rsp,%0":"=r"(rsp));
    KASSERT(cpu && cpu<ap_cohort_count && sched_cpu_identity()==cpu);
    thread_t *idle=ap_cohort_idle[cpu];
    KASSERT(idle && rsp>=idle->stack_base && rsp<idle->stack_base+KSTACK_BYTES);
    queue_guard_t g=queue_enter();KASSERT(!(g.flags&0x200));
    KASSERT(k64_rq_admit_cohort_locked(&runqueues,cpu,idle)==0);
    queue_leave(g);
    KASSERT(shz_cpu_arch_sched_timer(cpu,1)==0);
    for(;;) {
        queue_guard_t check=queue_enter();
        const int stopping=__atomic_load_n(&ap_cohort_stop,__ATOMIC_ACQUIRE) &&
            (!ap_work_pool || runqueues.cpu[cpu].reschedule_ack==runqueues.cpu[cpu].reschedule_request);
        queue_leave(check);if(stopping)break;
        __asm__ volatile("sti; hlt; cli":::"memory");
    }
    KASSERT(shz_cpu_arch_sched_timer(cpu,0)==0);
    KASSERT(arch_sched_entry_set_stack(cpu,shz_smp_cpus[cpu].boot_stack_top)==0);
    KASSERT(shz_cpu_arch_sched_restore(cpu)==0);
#else
    (void)cpu;KASSERT(0);
#endif
}
void sched_ap_stack_leave_complete(unsigned cpu)
{
#ifdef SHZ_STANDALONE
    uint64_t rsp;__asm__ volatile("mov %%rsp,%0":"=r"(rsp));
    const uint64_t top=cpu<K64_CPU_MAX?shz_smp_cpus[cpu].boot_stack_top:0;
    KASSERT(cpu && cpu<ap_cohort_count && sched_cpu_identity()==cpu && rsp<top && rsp>=top-KSTACK_BYTES);
    queue_guard_t g=queue_enter();KASSERT(!(g.flags&0x200));
    KASSERT(k64_rq_withdraw_cohort_locked(&runqueues,cpu)==0);
    queue_leave(g);
    if(ap_work_pool) shz_cpu_arch_work_finish(cpu);
#else
    (void)cpu;KASSERT(0);
#endif
}
int sched_ap_cohort_enter(unsigned cpu)
{
#ifndef SHZ_STANDALONE
    (void)cpu;return -2;
#else
    if(!cpu || cpu>=ap_cohort_count || sched_cpu_identity()!=cpu || read_cr3()!=kernel_pml4() ||
       __atomic_load_n(&shz_smp_cpus[cpu].state,__ATOMIC_ACQUIRE)!=SHZ_SMP_CPU_ONLINE) return -1;
    const uint64_t flags=irq_save();
    if(flags&0x200) { irq_restore(flags);return -1; }
    thread_t *idle=ap_cohort_idle[cpu];
    if(!k64_rq_cohort_safe(idle) || idle->state!=TS_NEW || idle->on_cpu!=K64_CPU_NONE ||
       arch_sched_entry_bind(cpu,idle->stack_base+KSTACK_BYTES) || shz_cpu_arch_sched_install(cpu)) {
        irq_restore(flags);return -1;
    }
    sched_ap_stack_enter(&ap_cohort_boot_rsp[cpu],idle->stack_base+KSTACK_BYTES,cpu);
    irq_restore(flags);return 0;
#endif
}
void sched_ap_reschedule(void)
{
    const uint32_t cpu=sched_cpu_identity();
    queue_guard_t g=queue_enter();
    KASSERT(cpu && k64_rq_online(&runqueues,cpu) && k64_rq_cohort_safe(runqueues.cpu[cpu].current));
    runqueues.cpu[cpu].reschedule_ack=runqueues.cpu[cpu].reschedule_request;
    queue_leave(g);schedule(0);
}
#ifdef SHZ_STANDALONE
/* Wait for the next BSP tick between polls. The run queue ticket lock is FIFO
 * and every AP tick takes it: polling it without a break made each tick wait
 * behind this loop, longer than the tick period on a busy virtual machine. */
static void cohort_poll_wait(void) { __asm__ volatile("hlt"); }
#endif
int sched_ap_cohort_finish(void)
{
#ifndef SHZ_STANDALONE
    return -2;
#else
    if(!bsp_scheduler_owner() || !ap_cohort_count) return -1;
    const unsigned count=ap_cohort_count;
    const uint64_t want=(1ull<<count)-1,deadline=ticks_now()+500;unsigned spins=0;
    while(sched_cpu_online_mask()!=want) {
        if(ticks_now()>=deadline || ++spins>=100000000u) return -1;
        cohort_poll_wait();
    }
    smp_vm_test_prepare();
    mutex_init(&smp_test_mutex);sem_init(&smp_test_sem,1);
    smp_test_mutex_count=smp_test_sem_count=0;
    uint64_t bsp_ops=0;
    queue_guard_t g=queue_enter();
    for(unsigned cpu=1;cpu<count;cpu++) {
        for(unsigned i=0;i<2;i++) {
            thread_t *t=ap_cohort_work[cpu][i].thread;
            KASSERT(k64_rq_cohort_safe(t) && t->state==TS_NEW && t->on_cpu==K64_CPU_NONE);
            t->cpu_mask=1ull<<cpu;t->state=TS_READY;
            KASSERT(k64_rq_enqueue_locked(&runqueues,t,cpu,jiffies,++ready_order)==0);
        }
        ++runqueues.cpu[cpu].reschedule_request;
    }
    queue_leave(g);
    for(unsigned cpu=1;cpu<count;cpu++) if(shz_smp_send_ipi(cpu,SHZ_SMP_VEC_RESCHEDULE)) return -1;
    unsigned migrated=0;
    for(;;) {
        unsigned done=0,acks=0;g=queue_enter();
        for(unsigned cpu=1;cpu<count;cpu++) for(unsigned i=0;i<2;i++)
            done+=k64_rq_reapable_locked(&runqueues,ap_cohort_work[cpu][i].thread);
        for(unsigned cpu=1;cpu<count;cpu++) acks+=runqueues.cpu[cpu].reschedule_ack==runqueues.cpu[cpu].reschedule_request;
        thread_t *move=ap_cohort_work[1][0].thread;
        /* Move it only after it has really executed on CPU1. */
        const int eligible=count>2 && !migrated && move->state==TS_READY && move->on_cpu==K64_CPU_NONE && move->run_ticks>=4 &&
            (__atomic_load_n(&ap_cohort_work[1][0].seen,__ATOMIC_ACQUIRE)&2);
        queue_leave(g);
        if(eligible && !thread_set_sched_policy(move,move->sched_priority,move->quantum_ticks,4)) {
            migrated=1;
            g=queue_enter();++runqueues.cpu[1].reschedule_request;++runqueues.cpu[2].reschedule_request;queue_leave(g);
            if(shz_smp_send_ipi(1,SHZ_SMP_VEC_RESCHEDULE) || shz_smp_send_ipi(2,SHZ_SMP_VEC_RESCHEDULE)) return -1;
        }
        if(done==(count-1)*2 && acks==count-1) break;
        if(ticks_now()>=deadline || ++spins>=100000000u) return -1;
        smp_test_locked_increment();++bsp_ops;
        smp_vm_test_step(0);
        cohort_poll_wait();
    }
    int bad=count>2 && !migrated;
    for(unsigned cpu=1;cpu<count;cpu++) {
        g=queue_enter();const uint64_t ticks=runqueues.cpu[cpu].service_ticks,request=runqueues.cpu[cpu].reschedule_request,ack=runqueues.cpu[cpu].reschedule_ack;queue_leave(g);
        kprintf("SMP-DISPATCH CPU: cpu=%u service_ticks=%llu request=%llu ack=%llu\n",cpu,ticks,request,ack);
        bad|=!ticks || !request || ack!=request;
        for(unsigned i=0;i<2;i++) {
            thread_t *t=ap_cohort_work[cpu][i].thread;
            kprintf("SMP-DISPATCH THREAD: origin=%u slot=%u ticks=%llu loops=%llu seen=%llx exit=%lld live=%u queued=%u\n",cpu,i,t->run_ticks,ap_cohort_work[cpu][i].loops,ap_cohort_work[cpu][i].seen,t->exit_code,t->on_cpu,t->ready_queued);
            bad|=t->exit_code!=0 || t->run_ticks<16 || ap_cohort_work[cpu][i].loops<1000;
        }
    }
    if(count>2) bad|=(ap_cohort_work[1][0].seen&6)!=6;
    uint64_t total=bsp_ops;
    for(unsigned cpu=1;cpu<count;cpu++) for(unsigned i=0;i<2;i++) total+=ap_cohort_work[cpu][i].locked_ops;
    const int idle_locks=!smp_test_mutex.locked && !smp_test_mutex.waiters && smp_test_sem.count==1 && !smp_test_sem.waiters;
    bad|=total<=bsp_ops || smp_test_mutex_count!=total || smp_test_sem_count!=total || !idle_locks;
    bad|=smp_vm_test_finish()!=0;
    kprintf("SMP-DISPATCH sync: ops=%llu mutex=%llu semaphore=%llu bsp=%llu idle=%u\n",total,smp_test_mutex_count,smp_test_sem_count,bsp_ops,(unsigned)idle_locks);
    __atomic_store_n(&ap_cohort_stop,1,__ATOMIC_RELEASE);
    for(unsigned cpu=1;cpu<count;cpu++) if(shz_smp_send_ipi(cpu,SHZ_SMP_VEC_RESCHEDULE)) return -1;
    while(sched_cpu_online_mask()!=1) {
        if(ticks_now()>=deadline || ++spins>=100000000u) return -1;
        cohort_poll_wait();
    }
    /* All cohort stacks are now inactive; only BSP can reclaim these slots. */
    for(unsigned cpu=1;cpu<count;cpu++) {
        for(unsigned i=0;i<2;i++) { ap_cohort_work[cpu][i].thread->cpu_mask=1;bad|=thread_join(ap_cohort_work[cpu][i].thread)!=0; }
        thread_discard(ap_cohort_idle[cpu]);
    }
    ap_cohort_count=0;
    kprintf("SMP-DISPATCH summary: cpus=%u workers=%u migrated=%u bad=%u scheduler_cpus=%u\n",count,(count-1)*2,migrated,(unsigned)bad,(unsigned)(sched_cpu_online_mask()==1));
    return bad?-1:0;
#endif
}

int sched_ap_work_quiescent(void)
{
    if(!bsp_scheduler_owner() || !threads || general_admission_closed()) return -1;
    queue_guard_t g=queue_enter();k64_cpu_sched_t *c=&runqueues.cpu[0];
    int ok=runqueues.online_mask==1 && c->current && c->idle && !c->outgoing &&
        !c->ready_count && !c->ready_mask && c->current->state==TS_RUNNING &&
        c->current->on_cpu==0 && c->idle->state==TS_READY && !c->idle->ready_queued &&
        c->idle->on_cpu==K64_CPU_NONE && read_cr3()==kernel_pml4();
    for(unsigned i=0;ok && i<thread_hi;i++) {
        thread_t *t=&threads[i];
        if(t->state==TS_FREE) continue;
        if((t!=c->current && t!=c->idle) || t->proc || t->object || t->ipc || t->teb ||
           t->wait_sem || t->wait_multi || t->next || t->user_rip || t->user_rsp ||
           t->wake_tick || t->ready_queued || t->creator_hold || t->ap_kernel_cohort) ok=0;
    }
    queue_leave(g);return ok?0:-1;
}
int sched_ap_work_prepare(unsigned count)
{
#ifndef SHZ_STANDALONE
    (void)count;return -2;
#else
    if(!shz_cpu_arch_work_available(count) || sched_ap_work_quiescent() ||
       ap_cohort_prepare_internal(count,ap_work_worker,K64_AP_WORKER_CLASS)) return -1;
    const uint64_t pa=pmm_alloc_contig(AP_WORK_PAGES);
    if(!pa) {
        for(unsigned c=1;c<count;c++) { thread_discard(ap_cohort_idle[c]);for(unsigned i=0;i<2;i++)thread_discard(ap_cohort_work[c][i].thread); }
        ap_cohort_count=0;return -1;
    }
    ap_work_pool=(shz_ap_work_pool_t *)p2v(pa);
    shz_ap_work_init(ap_work_pool,((1ull<<count)-1)&~1ull);
    for(unsigned c=1;c<count;c++)shz_cpu_arch_work_enable(c);
    return 0;
#endif
}
uint64_t sched_ap_work_resource(uint64_t *bytes)
{
#ifdef SHZ_STANDALONE
    if(!bsp_scheduler_owner() || !ap_work_pool || !bytes) return 0;
    *bytes=AP_WORK_PAGES*PAGE_SIZE;return (uint64_t)ap_work_pool-phys_base_va;
#else
    (void)bytes;return 0;
#endif
}
int sched_ap_work_overlaps(uint64_t physical,uint64_t bytes)
{
#ifndef SHZ_STANDALONE
    (void)physical;(void)bytes;return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool || !bytes || physical>UINT64_MAX-bytes ||
       physical>UINT64_MAX-phys_base_va || physical+phys_base_va>UINT64_MAX-bytes || runqueues.online_mask!=1)return -1;
    const uint64_t base=physical+phys_base_va;
    for(unsigned c=1;c<ap_cohort_count;c++)for(unsigned i=0;i<3;i++) {
        const thread_t *t=i?ap_cohort_work[c][i-1].thread:ap_cohort_idle[c];
        if(!t || (base<t->stack_base+KSTACK_BYTES && t->stack_base<base+bytes))return -1;
    }
    return 0;
#endif
}
#ifdef SHZ_STANDALONE
static int ap_work_failed(void)
{ queue_guard_t g=queue_enter();shz_ap_work_fail_locked(ap_work_pool);queue_leave(g);return -1; }
static int ap_work_coverage_locked(thread_t *moving,unsigned destination,uint64_t *coverage)
{
    uint64_t mask=0;
    for(unsigned c=1;c<ap_cohort_count;c++)for(unsigned i=0;i<2;i++) {
        const thread_t *t=ap_cohort_work[c][i].thread;
        if(!k64_rq_valid(&runqueues,t) || !restricted_slot(t) || !k64_rq_cohort_safe(t) ||
           (t->state!=TS_BLOCKED && t->state!=TS_READY && t->state!=TS_RUNNING) ||
           !t->cpu_mask || (t->cpu_mask&(t->cpu_mask-1)) || (t->cpu_mask&1) ||
           (t->cpu_mask&~ap_work_pool->mask) || (t->cpu_mask&~runqueues.online_mask))return -1;
        for(unsigned prior=1;prior<=c;prior++)for(unsigned j=0;j<2;j++)
            if((prior<c || j<i) && ap_cohort_work[prior][j].thread==t)return -1;
        mask|=t==moving?1ull<<destination:t->cpu_mask;
    }
    *coverage=mask;return 0;
}
static int ap_work_signal(uint64_t mask,int stop)
{
    queue_guard_t g=queue_enter();
    for(unsigned c=1;c<ap_cohort_count;c++)for(unsigned i=0;i<2;i++) {
            thread_t *t=ap_cohort_work[c][i].thread;
            if(t->state==TS_NEW && (mask&(1ull<<c))) {
                t->cpu_mask=1ull<<c;t->state=TS_READY;
                KASSERT(!k64_rq_enqueue_locked(&runqueues,t,c,jiffies,++ready_order));
            } else if(t->state==TS_BLOCKED && (t->cpu_mask&mask))
                KASSERT(!k64_rq_work_wake_locked(&runqueues,t,jiffies,++ready_order));
    }
    for(unsigned c=1;c<ap_cohort_count;c++)if(mask&(1ull<<c)) {
        if(runqueues.cpu[c].reschedule_request==UINT64_MAX) { queue_leave(g);return ap_work_failed(); }
        ++runqueues.cpu[c].reschedule_request;
    }
    if(stop)__atomic_store_n(&ap_cohort_stop,1,__ATOMIC_RELEASE);
    queue_leave(g);
    for(unsigned c=1;c<ap_cohort_count;c++)if(mask&(1ull<<c))
        if(shz_smp_send_ipi(c,SHZ_SMP_VEC_RESCHEDULE)) return ap_work_failed();
    return 0;
}
static int ap_work_wait(int terminal)
{
    const uint64_t start=ticks_now();unsigned spins=0;
    for(;;) {
        int ok=1;queue_guard_t g=queue_enter();
        for(unsigned c=1;c<ap_cohort_count;c++) {
            ok&=runqueues.cpu[c].reschedule_ack==runqueues.cpu[c].reschedule_request;
            if(terminal)for(unsigned i=0;i<2;i++)ok&=k64_rq_reapable_locked(&runqueues,ap_cohort_work[c][i].thread);
        }
        queue_leave(g);if(ok) return 0;
        if(ticks_now()-start>=500 || ++spins>=100000000u) return ap_work_failed();
        __asm__ volatile("pause");
    }
}
#endif
int sched_ap_work_start(void)
{
#ifndef SHZ_STANDALONE
    return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool) return -1;
    const uint64_t want=(1ull<<ap_cohort_count)-1,start=ticks_now();unsigned spins=0;
    while(sched_cpu_online_mask()!=want) {
        if(ticks_now()-start>=500 || ++spins>=100000000u) return ap_work_failed();
        __asm__ volatile("pause");
    }
    queue_guard_t g=queue_enter();const int rc=shz_ap_work_start_locked(ap_work_pool,want&~1ull);queue_leave(g);
    if(rc) return -1;
    if(ap_work_signal(want&~1ull,0) || ap_work_wait(0)) return -1;
    return 0; /* successful empty interval keeps queues, timers and workers online */
#endif
}
int sched_ap_work_submit(const void *data,unsigned bytes,uint64_t mask,uint64_t *cookie)
{
#ifndef SHZ_STANDALONE
    (void)data;(void)bytes;(void)mask;(void)cookie;return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool || !cookie) return -1;
    queue_guard_t g=queue_enter();uint64_t coverage=0;
    const int rc=ap_work_coverage_locked(0,0,&coverage) || !(mask&coverage)?-1:
        shz_ap_work_submit_locked(ap_work_pool,data,bytes,mask,cookie);
    queue_leave(g);if(rc) return rc;
    return ap_work_signal(mask,0); /* accepted cookie remains retained if actual send fails */
#endif
}
int sched_ap_work_poll(uint64_t cookie,uint64_t *digest)
{
#ifndef SHZ_STANDALONE
    (void)cookie;(void)digest;return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool) return -1;
    queue_guard_t g=queue_enter();const int rc=shz_ap_work_poll_locked(ap_work_pool,cookie,digest);queue_leave(g);return rc;
#endif
}
int sched_ap_work_release(uint64_t cookie)
{
#ifndef SHZ_STANDALONE
    (void)cookie;return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool) return -1;
    queue_guard_t g=queue_enter();const int rc=shz_ap_work_release_locked(ap_work_pool,cookie);queue_leave(g);return rc;
#endif
}
int sched_ap_work_migrate(unsigned origin,unsigned slot,unsigned destination)
{
#ifndef SHZ_STANDALONE
    (void)origin;(void)slot;(void)destination;return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool || !origin || origin>=ap_cohort_count ||
       slot>=2 || !destination || destination>=ap_cohort_count)return -1;
    /* External architecture readers never run under the queue ticket. RUNNING
     * below excludes normal stop/withdraw; this is not a hardware health lease. */
    const uint64_t architecture=shz_cpu_arch_work_online_mask();
    queue_guard_t g=queue_enter();thread_t *t=ap_cohort_work[origin][slot].thread;
    uint64_t coverage=0;
    if(ap_work_pool->state!=SHZ_AP_WORK_RUNNING || !k64_rq_valid(&runqueues,t) ||
       !(architecture&(1ull<<destination)) || !(architecture&t->cpu_mask) ||
       ap_work_coverage_locked(t,destination,&coverage)) { queue_leave(g);return -1; }
    for(unsigned i=0;i<SHZ_AP_WORK_SLOTS;i++) {
        const shz_ap_work_job_t *j=&ap_work_pool->job[i];
        if(((j->state==SHZ_AP_JOB_RUNNING || j->state==SHZ_AP_JOB_DONE) && j->worker==t->id) ||
           (j->state==SHZ_AP_JOB_QUEUED && !(j->mask&coverage))) { queue_leave(g);return -1; }
    }
    const uint64_t prior=t->cpu_mask;
    if(t->state!=TS_BLOCKED || t->on_cpu!=K64_CPU_NONE || t->ready_queued) {
        queue_leave(g);return K64_AP_WORK_BUSY; /* no policy/queue/IPI mutation */
    }
    const int rc=k64_rq_work_move_locked(&runqueues,t,destination);queue_leave(g);
    if(rc)return rc;
    if(ap_work_signal(prior|(1ull<<destination),0) || ap_work_wait(0))return -1;
    return 0;
#endif
}
int sched_ap_work_stop(void)
{
#ifndef SHZ_STANDALONE
    return -2;
#else
    if(!bsp_scheduler_owner() || !ap_work_pool) return -1;
    queue_guard_t g=queue_enter();int rc=0;
    if(ap_work_pool->state==SHZ_AP_WORK_RUNNING)rc=shz_ap_work_drain_locked(ap_work_pool);
    else if(ap_work_pool->state!=SHZ_AP_WORK_DRAINING)rc=-1;
    const uint64_t mask=ap_work_pool->mask;queue_leave(g);
    if(rc || ap_work_signal(mask,0) || ap_work_wait(1)) return -1;
    g=queue_enter();const unsigned retained=ap_work_pool->occupied;queue_leave(g);
    if(retained) return -2; /* DONE results remain pollable; caller must release and retry drain */
    if(ap_work_signal(mask,1))return -1;
    const uint64_t start=ticks_now();unsigned spins=0;
    for(;;) {
        int done=sched_cpu_online_mask()==1;
        for(unsigned c=1;c<ap_cohort_count;c++)done&=shz_cpu_arch_work_ready(c);
        if(done)break;
        if(ticks_now()-start>=500 || ++spins>=100000000u)return ap_work_failed();
        __asm__ volatile("pause");
    }
    for(unsigned c=1;c<ap_cohort_count;c++) {
        KASSERT(shz_cpu_arch_work_report(c)==0);
        kprintf("SMP-WORK CPU: cpu=%u service_ticks=%llu request=%llu ack=%llu\n",c,
            runqueues.cpu[c].service_ticks,runqueues.cpu[c].reschedule_request,runqueues.cpu[c].reschedule_ack);
        for(unsigned i=0;i<2;i++) {
            thread_t *t=ap_cohort_work[c][i].thread;
            kprintf("SMP-WORK THREAD: origin=%u slot=%u tid=%u jobs=%llu completed=%llu completed_mask=%llx ticks=%llu seen=%llx owner_mask=%llx state=%u live=%u queued=%u\n",
                c,i,t->id,ap_cohort_work[c][i].loops,ap_cohort_work[c][i].completed_count,
                ap_cohort_work[c][i].completed_cpu_mask,t->run_ticks,ap_cohort_work[c][i].seen,t->cpu_mask,t->state,t->on_cpu,t->ready_queued);
        }
        for(unsigned i=0;i<2;i++) { thread_t *t=ap_cohort_work[c][i].thread;t->cpu_mask=1;KASSERT(thread_join(t)==0); }
        /* Public discard is closed for the entire retained work lifetime. */
        thread_t *idle=ap_cohort_idle[c];KASSERT(idle->state==TS_NEW && idle->on_cpu==K64_CPU_NONE);
        kstack_free(idle->stack_base);idle->stack_base=0;idle->state=TS_FREE;
    }
    kprintf("SMP-WORK stopped: cpus=%u submitted=%llu completed=%llu pending=%u occupied=%u scheduler_cpus=1\n",
        ap_cohort_count,ap_work_pool->submitted,ap_work_pool->completed,
        shz_ap_work_pending_locked(ap_work_pool),ap_work_pool->occupied);
    pmm_free_contig((uint64_t)ap_work_pool-phys_base_va,AP_WORK_PAGES);
    ap_work_pool=0;ap_cohort_count=0;return 0;
#endif
}
