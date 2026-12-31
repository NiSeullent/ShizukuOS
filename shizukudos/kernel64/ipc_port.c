/* SPDX-License-Identifier: GPL-2.0-only
 * Ports (abi/shz_port.h, docs/SERVICES.md): message passing between programs, with send, receive and one-shot reply
 * rights as three kinds of handle. A send handle points at the port, a receive handle at its receiving end; when the last
 * receive handle goes, the port is disconnected. Queues change with interrupts off, like the rest of IPC: programs'
 * system calls all run on the boot CPU (shz.smp=user included). */
#include "ipc.h"
#include "auth_policy.h"
#include "../abi/shz_port.h"

#define NAME_PREFIX "port:"                      /* ports share the object name list with events, sections, ... */
#define PORT_BYTES_MAX (256u * 1024u)
#define ALL_BYTES_MAX (2u * 1024u * 1024u)       /* the kernel heap holds every queued message */
#define SYNCHRONIZE_ACCESS 0x00100000u
#define STATUS_IO_TIMEOUT_ ((int32_t)0xc00000b5)
#define STATUS_PORT_DISCONNECTED_ ((int32_t)0xc0000037)
#define STATUS_PORT_MESSAGE_TOO_LONG_ ((int32_t)0xc000002f)

typedef struct pmsg {
    struct pmsg *next;
    kobject_t *reply;                            /* a call's reply object (referenced), else 0 */
    kobject_t *obj[SHZ_PORT_MAX_HANDLES];        /* transferred objects (referenced) */
    uint32_t access[SHZ_PORT_MAX_HANDLES];
    shz_port_msg head;                           /* what the receiver gets; .data_length is the payload's length */
    uint8_t data[];
} pmsg_t;

/* Each private struct starts with its handle count (ipc_handle_opened / ipc_handle_closed). */
typedef struct {
    uint32_t handles;
    uint32_t allow_sandbox, dead, count;
    size_t bytes;
    pmsg_t *head, *tail;
    kobject_t *recv;                             /* the receiving end, not referenced; 0 once disconnected */
} port_t;
typedef struct { uint32_t handles; kobject_t *port; } port_recv_t;
typedef struct {
    uint32_t handles;
    uint32_t done, abandoned;                    /* answered or failed / the caller stopped waiting */
    int32_t status;
    uint64_t caller_box;
    pmsg_t *answer;
} port_reply_t;

int shz_auth_fs_subject(process_t *p, shz_subject *out, int *active);          /* sysk32_auth.c */

static size_t queued_bytes;
static uint64_t launchd_pid;                     /* the only process that may create "shz." names */

void shz_port_set_launchd(uint64_t pid) { launchd_pid = pid; }
/* The sandbox box a process is in, 0 for none; the sandbox (box.c) overrides it. */
uint64_t __attribute__((weak)) shz_box_key(process_t *p) { (void)p; return 0; }

#define PORT(o) ((port_t *)(o)->u.file.file)
#define RECV(o) ((port_recv_t *)(o)->u.file.file)
#define REPLY(o) ((port_reply_t *)(o)->u.file.file)

static void msg_free(pmsg_t *m)
{
    unsigned i;
    if (!m) return;
    for (i = 0; i < SHZ_PORT_MAX_HANDLES; ++i)
        if (m->obj[i]) {
            ipc_handle_closed(0, m->obj[i]);        /* a handle on its way counted as a handle */
            ob_deref(m->obj[i]);
        }
    if (m->reply) ob_deref(m->reply);
    kfree(m);
}

/* Completes a call once: with an answer, or with a failure. */
static void reply_finish(kobject_t *ro, int32_t status, pmsg_t *answer)
{
    port_reply_t *r = REPLY(ro);
    const uint64_t f = irq_save();
    if (!r->done && !r->abandoned) {
        r->done = 1;
        r->status = status;
        r->answer = answer;
        answer = 0;
        ob_signal_event(ro);
    }
    irq_restore(f);
    msg_free(answer);
}

static void port_disconnect(kobject_t *po)
{
    port_t *port = PORT(po);
    pmsg_t *m, *next;
    const uint64_t f = irq_save();
    if (port->dead) { irq_restore(f); return; }
    port->dead = 1;
    port->recv = 0;
    m = port->head;
    port->head = port->tail = 0;
    queued_bytes -= port->bytes;
    port->bytes = 0;
    port->count = 0;
    irq_restore(f);
    ob_unname(po);                               /* a new port may take the name */
    for (; m; m = next) {
        next = m->next;
        if (m->reply) reply_finish(m->reply, STATUS_PORT_DISCONNECTED_, 0);
        msg_free(m);
    }
}

/* The last handle of one of the three objects is closed (ipc_core.c). */
void port_handle_closed(kobject_t *o)
{
    if (o->type == OB_PORTRECV) port_disconnect(RECV(o)->port);
    else if (o->type == OB_REPLY) reply_finish(o, STATUS_PORT_DISCONNECTED_, 0);
}

void port_object_free(kobject_t *o)              /* ipc_core.c, last reference */
{
    if (!o->u.file.file) return;
    if (o->type == OB_PORT) port_disconnect(o);
    else if (o->type == OB_PORTRECV) {
        port_disconnect(RECV(o)->port);
        ob_deref(RECV(o)->port);
    } else msg_free(REPLY(o)->answer);
    kfree(o->u.file.file);
}

static kobject_t *port_object(uint32_t type, size_t bytes)
{
    kobject_t *o = ob_create(type, 0);
    if (!o) return 0;
    o->u.file.file = kzalloc(bytes);
    if (!o->u.file.file) { ob_deref(o); return 0; }
    return o;
}

static int32_t read_name(process_t *p, uint64_t uva, char out[sizeof NAME_PREFIX + SHZ_PORT_NAME_MAX])
{
    unsigned n;
    memcpy(out, NAME_PREFIX, sizeof NAME_PREFIX - 1);
    for (n = 0; n <= SHZ_PORT_NAME_MAX; ++n) {
        char c;
        if (copy_from_user(p, &c, uva + n, 1)) return STATUS_ACCESS_VIOLATION;
        if (!c) break;
        if (n == SHZ_PORT_NAME_MAX || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                                        c == '.' || c == '_' || c == '-'))
            return STATUS_OBJECT_NAME_INVALID;
        out[sizeof NAME_PREFIX - 1 + n] = c;
    }
    out[sizeof NAME_PREFIX - 1 + n] = 0;
    return n ? STATUS_SUCCESS : STATUS_OBJECT_NAME_INVALID;
}

static void fill_sender(process_t *p, shz_port_msg *h)
{
    shz_subject s;
    int active;
    h->sender_pid = (uint64_t)p->pid;
    h->sender_box = shz_box_key(p);
    h->sender_uid = h->sender_session = h->sender_integrity = 0;
    h->sender_flags = h->sender_box ? SHZ_PORT_SENDER_SANDBOXED : 0;
    if (!shz_auth_fs_subject(p, &s, &active)) { h->sender_flags |= SHZ_PORT_SENDER_UNKNOWN; return; }
    h->sender_uid = s.uid;
    h->sender_session = s.session;
    h->sender_integrity = s.integrity;
    if (s.flags & SHZ_SUBJECT_SANDBOX) h->sender_flags |= SHZ_PORT_SENDER_SANDBOXED;
    if (s.roles & SHZ_ROLE_ADMIN) h->sender_flags |= SHZ_PORT_SENDER_ADMIN;
}

static int sandboxed(process_t *p)
{
    shz_port_msg h;
    fill_sender(p, &h);
    return (h.sender_flags & (SHZ_PORT_SENDER_SANDBOXED | SHZ_PORT_SENDER_UNKNOWN)) != 0;
}

/* A message out of the sender's memory: payload copied, handles turned into references. A receive right travels only in
 * a reply and a reply right not at all, so no queue can hold the right that keeps it alive. */
static int32_t msg_read(process_t *p, uint64_t uva, int is_reply, pmsg_t **out)
{
    shz_port_msg u;
    pmsg_t *m;
    unsigned i;
    int32_t st = STATUS_SUCCESS;
    if (copy_from_user(p, &u, uva, sizeof u)) return STATUS_ACCESS_VIOLATION;
    if (u.size < sizeof u || u.handle_count > SHZ_PORT_MAX_HANDLES) return STATUS_INVALID_PARAMETER;
    if (u.data_length > SHZ_PORT_MAX_DATA) return STATUS_PORT_MESSAGE_TOO_LONG_;
    m = kzalloc(sizeof *m + u.data_length);
    if (!m) return STATUS_INSUFFICIENT_RESOURCES;
    m->head.size = sizeof m->head;
    m->head.type = u.type;
    m->head.data_length = u.data_length;
    m->head.handle_count = u.handle_count;
    fill_sender(p, &m->head);
    if (u.data_length && copy_from_user(p, m->data, u.data, u.data_length)) st = STATUS_ACCESS_VIOLATION;
    for (i = 0; !st && i < u.handle_count; ++i) {
        kobject_t *o;
        st = handle_ref(p, u.handles[i], 0, &o, &m->access[i]);
        if (st) break;
        if (o->type == OB_REPLY || (o->type == OB_PORTRECV && !is_reply)) { ob_deref(o); st = STATUS_ACCESS_DENIED; break; }
        ipc_handle_opened(o);                        /* the sender may close its handle before the message arrives */
        m->obj[i] = o;
    }
    if (st) { msg_free(m); return st; }
    *out = m;
    return STATUS_SUCCESS;
}

/* Queues a message on a port; the queue owns it on success. */
static int32_t enqueue(kobject_t *po, pmsg_t *m)
{
    port_t *port = PORT(po);
    const size_t n = m->head.data_length;
    int32_t st = STATUS_SUCCESS;
    const uint64_t f = irq_save();
    if (port->dead || !port->recv) st = STATUS_PORT_DISCONNECTED_;
    else if (port->count >= SHZ_PORT_QUEUE_MAX || port->bytes + n > PORT_BYTES_MAX || queued_bytes + n > ALL_BYTES_MAX)
        st = STATUS_INSUFFICIENT_RESOURCES;
    else {
        if (port->tail) port->tail->next = m;
        else port->head = m;
        port->tail = m;
        ++port->count;
        port->bytes += n;
        queued_bytes += n;
        ob_signal_event(port->recv);
    }
    irq_restore(f);
    return st;
}

/* Interrupts off. */
static void unqueue(port_t *port, pmsg_t *m)
{
    pmsg_t **link, *prev = 0;
    for (link = &port->head; *link; prev = *link, link = &(*link)->next)
        if (*link == m) {
            *link = m->next;
            if (port->tail == m) port->tail = prev;
            --port->count;
            port->bytes -= m->head.data_length;
            queued_bytes -= m->head.data_length;
            if (!port->head && port->recv) ob_reset_event(port->recv);
            return;
        }
}

/* Writes a message into the receiver's memory and turns its objects (and a call's reply) into the receiver's handles.
 * `user` is the structure the receiver passed in. */
static int32_t msg_deliver(process_t *p, pmsg_t *m, uint64_t uva, const shz_port_msg *user)
{
    shz_port_msg out = m->head;
    unsigned i, given = 0;
    uint32_t h = 0;
    int32_t st = STATUS_SUCCESS;
    out.data = user->data;
    out.data_capacity = user->data_capacity;
    out.handle_count = 0;
    memset(out.handles, 0, sizeof out.handles);
    out.reply = 0;
    if (m->head.handle_count && shz_box_key(p) != m->head.sender_box) out.flags |= SHZ_PORT_MSG_NO_HANDLES;
    else
        for (i = 0; !st && i < m->head.handle_count; ++i) {
            kobject_t *o = m->obj[i];
            m->obj[i] = 0;
            ob_ref(o);
            st = ipc_give_handle(p, o, m->access[i], 0, 0, &h);     /* consumes one reference */
            if (!st) out.handles[given++] = h;
            ipc_handle_closed(p, o);                    /* the receiver's handle replaces the one in transit */
            ob_deref(o);
        }
    out.handle_count = given;
    if (!st && m->reply) {
        ob_ref(m->reply);
        st = ipc_give_handle(p, m->reply, 0, 0, 0, &h);
        if (!st) { out.reply = h; out.flags |= SHZ_PORT_MSG_CALL; }
    }
    if (!st && ((out.data_length && copy_to_user(p, user->data, m->data, out.data_length)) ||
                copy_to_user(p, uva, &out, sizeof out)))
        st = STATUS_ACCESS_VIOLATION;
    if (st) {                                    /* the message is lost; a caller learns at once */
        for (i = 0; i < given; ++i) handle_close(p, out.handles[i]);
        if (out.reply) handle_close(p, out.reply);
    }
    return st;
}

static int32_t sys_create(process_t *p, uint64_t recv_out, uint64_t name_va, uint64_t send_out, uint32_t flags)
{
    char name[sizeof NAME_PREFIX + SHZ_PORT_NAME_MAX];
    kobject_t *po, *ro;
    int32_t st;
    uint32_t h = 0;
    name[0] = 0;
    if (flags & ~SHZ_PORT_ALLOW_SANDBOX || !recv_out) return STATUS_INVALID_PARAMETER;
    if (name_va) {
        st = read_name(p, name_va, name);
        if (st) return st;
        if (sandboxed(p)) return STATUS_ACCESS_DENIED;          /* a boxed program publishes no names outside its box */
        if (!memcmp(name + sizeof NAME_PREFIX - 1, "shz.", 4) && (uint64_t)p->pid != launchd_pid)
            return STATUS_ACCESS_DENIED;
    }
    po = port_object(OB_PORT, sizeof(port_t));
    if (!po) return STATUS_INSUFFICIENT_RESOURCES;
    ro = port_object(OB_PORTRECV, sizeof(port_recv_t));
    if (!ro) { ob_deref(po); return STATUS_INSUFFICIENT_RESOURCES; }
    ob_ref(po);
    RECV(ro)->port = po;
    PORT(po)->recv = ro;
    PORT(po)->allow_sandbox = (flags & SHZ_PORT_ALLOW_SANDBOX) != 0;
    if (name_va) {
        kobject_t *existing = ob_publish(po, name);
        if (existing != po) {
            ob_deref(existing);
            ob_deref(ro);
            ob_deref(po);
            return STATUS_OBJECT_NAME_COLLISION;
        }
    }
    st = ipc_give_handle(p, ro, SYNCHRONIZE_ACCESS, 0, recv_out, &h);          /* consumes ro */
    if (!st && send_out) {
        ob_ref(po);
        st = ipc_give_handle(p, po, 0, 0, send_out, 0);
        if (st) handle_close(p, h);
    }
    ob_deref(po);
    return st;
}

static int32_t sys_open(process_t *p, uint64_t send_out, uint64_t name_va, uint32_t flags)
{
    char name[sizeof NAME_PREFIX + SHZ_PORT_NAME_MAX];
    kobject_t *po;
    int32_t st;
    if (flags || !send_out) return STATUS_INVALID_PARAMETER;
    st = read_name(p, name_va, name);
    if (st) return st;
    po = ob_open_named(name);
    if (!po) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (po->type != OB_PORT || PORT(po)->dead) { ob_deref(po); return STATUS_OBJECT_NAME_NOT_FOUND; }
    if (!PORT(po)->allow_sandbox && sandboxed(p)) { ob_deref(po); return STATUS_ACCESS_DENIED; }
    return ipc_give_handle(p, po, 0, 0, send_out, 0);
}

/* ---- kernel users of a service port (kernel64/bthci.c) ---- */
static kobject_t *named_port(const char *name)                /* referenced, or 0 */
{
    char full[sizeof NAME_PREFIX + SHZ_PORT_NAME_MAX];
    const size_t n = strlen(name);
    kobject_t *po;
    if (!n || n > SHZ_PORT_NAME_MAX) return 0;
    memcpy(full, NAME_PREFIX, sizeof NAME_PREFIX - 1);
    memcpy(full + sizeof NAME_PREFIX - 1, name, n + 1);
    po = ob_open_named(full);
    if (po && (po->type != OB_PORT || PORT(po)->dead)) { ob_deref(po); po = 0; }
    return po;
}

/* A message without data from the kernel (sender_pid 0), so a start=demand service starts. 0 when it was queued. */
int shz_port_notify(const char *name, uint32_t type)
{
    kobject_t *po = named_port(name);
    pmsg_t *m;
    int32_t st;
    if (!po) return -1;
    m = kzalloc(sizeof *m);
    if (!m) { ob_deref(po); return -1; }
    m->head.size = sizeof m->head;
    m->head.type = type;
    st = enqueue(po, m);
    if (st) msg_free(m);
    ob_deref(po);
    return st ? -1 : 0;
}

/* Whether `handle` is the receive right of the port `name`: only shzlaunchd's child for that service can hold one. */
int shz_port_holds_receive(process_t *p, uint64_t handle, const char *name)
{
    kobject_t *ro, *po;
    uint32_t access;
    int yes;
    if (handle_ref(p, handle, OB_PORTRECV, &ro, &access)) return 0;
    po = named_port(name);
    yes = po && ro->type == OB_PORTRECV && RECV(ro)->port == po;
    if (po) ob_deref(po);
    ob_deref(ro);
    return yes;
}

static int32_t sys_send(process_t *p, uint64_t handle, uint64_t msg_va)
{
    kobject_t *po;
    pmsg_t *m;
    int32_t st = handle_ref(p, handle, OB_PORT, &po, 0);
    if (st) return st;
    st = msg_read(p, msg_va, 0, &m);
    if (!st) {
        st = enqueue(po, m);
        if (st) msg_free(m);
    }
    ob_deref(po);
    return st;
}

static int32_t read_timeout(process_t *p, uint64_t pto, int64_t *to)
{
    *to = INT64_MAX;
    if (!pto) return STATUS_SUCCESS;
    if (copy_from_user(p, to, pto, 8)) return STATUS_ACCESS_VIOLATION;
    if (*to > 0) *to = -*to;                     /* absolute times are treated as relative, like sysx.c */
    return STATUS_SUCCESS;
}

static int32_t sys_call(process_t *p, uint64_t handle, uint64_t request_va, uint64_t reply_va, uint64_t pto)
{
    kobject_t *po, *ro;
    pmsg_t *m = 0, *answer = 0;
    shz_port_msg user;
    int64_t timeout;
    int32_t st, waited;
    uint64_t f;
    int done;
    st = read_timeout(p, pto, &timeout);
    if (st) return st;
    if (copy_from_user(p, &user, reply_va, sizeof user)) return STATUS_ACCESS_VIOLATION;
    if (user.size < sizeof user) return STATUS_INVALID_PARAMETER;
    st = handle_ref(p, handle, OB_PORT, &po, 0);
    if (st) return st;
    ro = port_object(OB_REPLY, sizeof(port_reply_t));
    if (!ro) { ob_deref(po); return STATUS_INSUFFICIENT_RESOURCES; }
    REPLY(ro)->caller_box = shz_box_key(p);
    st = msg_read(p, request_va, 0, &m);
    if (!st) {
        ob_ref(ro);
        m->reply = ro;
        st = enqueue(po, m);
        if (st) msg_free(m);
    }
    if (st) { ob_deref(ro); ob_deref(po); return st; }
    waited = ob_wait(p, &ro, 1, 0, timeout, 0);
    f = irq_save();
    done = REPLY(ro)->done;
    if (done) {
        st = REPLY(ro)->status;
        answer = REPLY(ro)->answer;
        REPLY(ro)->answer = 0;
    } else {
        REPLY(ro)->abandoned = 1;
        st = waited == STATUS_TIMEOUT ? STATUS_IO_TIMEOUT_ : waited;
    }
    m = 0;
    if (!done) {                                 /* still queued: nobody will serve it */
        for (m = PORT(po)->head; m && m->reply != ro; m = m->next) { }
        if (m) unqueue(PORT(po), m);
    }
    irq_restore(f);
    msg_free(m);
    if (answer) {
        if (answer->head.data_length > user.data_capacity) {
            (void)copy_to_user(p, reply_va + __builtin_offsetof(shz_port_msg, data_length), &answer->head.data_length, 4);
            st = STATUS_BUFFER_TOO_SMALL;
        } else st = msg_deliver(p, answer, reply_va, &user);
        msg_free(answer);
    }
    ob_deref(ro);
    ob_deref(po);
    return st;
}

static int32_t sys_receive(process_t *p, uint64_t handle, uint64_t msg_va, uint64_t pto)
{
    kobject_t *ro, *po;
    shz_port_msg user;
    int64_t timeout;
    uint64_t deadline = 0, f;
    pmsg_t *m;
    uint32_t need = 0;
    int32_t st = read_timeout(p, pto, &timeout);
    if (st) return st;
    if (copy_from_user(p, &user, msg_va, sizeof user)) return STATUS_ACCESS_VIOLATION;
    if (user.size < sizeof user) return STATUS_INVALID_PARAMETER;
    st = handle_ref(p, handle, OB_PORTRECV, &ro, 0);
    if (st) return st;
    po = RECV(ro)->port;
    if (timeout != INT64_MAX) deadline = ticks_now() + ((uint64_t)(-timeout) / 10000 * 1000u + TICK_US - 1) / TICK_US + 1;
    for (;;) {
        int64_t left = INT64_MAX;
        /* A kill wakes the wait like a timeout; a dying thread must neither sleep again nor take a message. */
        if (current_thread_must_die()) { st = STATUS_THREAD_IS_TERMINATING; break; }
        f = irq_save();
        m = PORT(po)->head;
        if (m && m->head.data_length > user.data_capacity) { need = m->head.data_length; m = 0; }
        else if (m) unqueue(PORT(po), m);
        irq_restore(f);
        if (m || need) break;
        if (!timeout) { st = STATUS_TIMEOUT; break; }
        if (deadline) {
            const uint64_t now = ticks_now();
            if (now >= deadline) { st = STATUS_TIMEOUT; break; }
            left = -(int64_t)((deadline - now) * TICK_US * 10u);
        }
        st = ob_wait(p, &ro, 1, 0, left, 0);
        if (st && st != STATUS_TIMEOUT) break;
        st = STATUS_SUCCESS;
    }
    if (need) {                                  /* it stays queued; the caller learns the size it needs */
        (void)copy_to_user(p, msg_va + __builtin_offsetof(shz_port_msg, data_length), &need, 4);
        st = STATUS_BUFFER_TOO_SMALL;
    } else if (m) {
        st = msg_deliver(p, m, msg_va, &user);
        if (st && m->reply) reply_finish(m->reply, STATUS_PORT_DISCONNECTED_, 0);
        msg_free(m);
    }
    ob_deref(ro);
    return st;
}

static int32_t sys_reply(process_t *p, uint64_t handle, uint64_t msg_va)
{
    kobject_t *ro;
    pmsg_t *m;
    int gone;
    uint64_t f;
    int32_t st = handle_ref(p, handle, OB_REPLY, &ro, 0);
    if (st) return st;
    st = msg_read(p, msg_va, 1, &m);
    if (!st) {
        f = irq_save();
        gone = REPLY(ro)->done || REPLY(ro)->abandoned;
        irq_restore(f);
        if (gone) { msg_free(m); st = STATUS_PORT_DISCONNECTED_; }
        else reply_finish(ro, STATUS_SUCCESS, m);
        handle_close(p, handle);                 /* one reply per call */
    }
    ob_deref(ro);
    return st;
}

/* A message with no payload from the kernel itself: makes shzlaunchd start a start=demand service. The receiver sees
 * sender_pid 0 and SHZ_PORT_SENDER_UNKNOWN. 0 = queued. */
int shz_port_kernel_poke(const char *name, uint32_t type)
{
    char full[sizeof NAME_PREFIX + SHZ_PORT_NAME_MAX];
    kobject_t *po;
    pmsg_t *m;
    size_t n = strlen(name);
    int32_t st;
    if (n > SHZ_PORT_NAME_MAX) return -1;
    memcpy(full, NAME_PREFIX, sizeof NAME_PREFIX - 1);
    memcpy(full + sizeof NAME_PREFIX - 1, name, n + 1);
    po = ob_open_named(full);
    if (!po) return -1;
    m = po->type == OB_PORT ? kzalloc(sizeof *m) : 0;
    st = -1;
    if (m) {
        m->head.size = sizeof m->head;
        m->head.type = type;
        m->head.sender_flags = SHZ_PORT_SENDER_UNKNOWN;
        st = enqueue(po, m);
        if (st) msg_free(m);
    }
    ob_deref(po);
    return st ? -1 : 0;
}

int32_t ipc_port_syscall(process_t *p, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                         int *handled)
{
    (void)r;
    *handled = 1;
    switch (num) {
    case SYS_NtShzPortCreate: return sys_create(p, a1, a2, a3, (uint32_t)a4);
    case SYS_NtShzPortOpen: return sys_open(p, a1, a2, (uint32_t)a3);
    case SYS_NtShzPortSend: return sys_send(p, a1, a2);
    case SYS_NtShzPortCall: return sys_call(p, a1, a2, a3, a4);
    case SYS_NtShzPortReceive: return sys_receive(p, a1, a2, a3);
    case SYS_NtShzPortReply: return sys_reply(p, a1, a2);
    default: break;
    }
    *handled = 0;
    return 0;
}
