/* SPDX-License-Identifier: GPL-2.0-only
 * Host firewall (docs/FIREWALL.md), in the shape of the Windows default:
 *  - on by default; everything outbound is allowed;
 *  - replies to our own traffic are allowed: TCP segments of a connection we opened or accepted (net_tcp.c finds the
 *    control block before asking here), UDP datagrams from an address and port this socket has sent to, and unicast
 *    datagrams for FW_BCAST_MS after the socket sent to a broadcast or multicast address;
 *  - DHCP, IPv6 neighbor discovery / router advertisements / MLD, ICMP errors about our own traffic and loopback are
 *    never filtered;
 *  - anything else inbound (TCP segments without a connection, UDP datagrams, ICMP echo requests) is dropped without an
 *    answer unless a rule allows it. A block rule wins over allow rules.
 * State: inbound packets never create any. The only per-flow state is each socket's table of the FW_PEERS peers it sent
 * to most recently, so a flood cannot use up anything a legitimate flow needs.
 * The rules and the on/off switch live under the net lock. Changes are serialised by fw_mtx, written to the installed
 * volume first (no net lock held: the file system sleeps) and then swapped in.
 */
#include "net.h"
#include "sfs_mount.h"
#include "../../shizukufs/v1/libsfs/sfs.h"
#include "../abi/shz_fw.h"

extern int ldr_module_at(process_t *, unsigned, uint64_t *, uint64_t *, const char **, const char **);
extern int shz_auth_firewall_change_allowed(process_t *);

#define FW_PEERS 64u
#define FW_BCAST_MS 3000u
#define STORE_DIR "X:\\SHZ\\FIREWALL"           /* X: is replaced by the installed system volume */
#define STORE_NAME "rules"
#define STORE_MAGIC 0x57465A53u                 /* "SZFW" */
#define STORE_VERSION 1u
#define ST_NAME_NOT_FOUND ((int32_t)0xC0000034u)
#define ST_IO_DEVICE_ERROR ((int32_t)0xC0000185u)
#define ST_NO_RESOURCES ((int32_t)0xC000009Au)

typedef struct fw_peer { ip6_t ip; uint16_t port; uint64_t used; } fw_peer_t;     /* used == 0: free */
typedef struct {
    uint32_t magic, version, enabled, count, rule_size, reserved;
} store_header_t;
typedef struct { store_header_t h; shz_fw_rule rules[SHZ_FW_MAX_RULES]; } fw_cfg_t;    /* also the on-disk record */
_Static_assert(sizeof(fw_cfg_t) <= SFSK_RECORD_MAX, "firewall record too large");

static fw_cfg_t *cfg, *scratch;                 /* cfg NULL (not loaded or out of memory): on, no rules */
static kmutex_t fw_mtx;                         /* order: fw_mtx, then the net lock */
static int boot_off, boot_checked, loaded;
static uint32_t generation, dropped_tcp, dropped_udp, dropped_icmp;
static uint64_t peer_clock;

/* ---------------------------------------------------------------- rules */
static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int eq_nocase(const char *a, const char *b)
{
    while (*a && lower((uint8_t)*a) == lower((uint8_t)*b)) { ++a; ++b; }
    return !*a && !*b;
}

/* A NUL-terminated string inside `cap` bytes, printable, with only zeros behind it. */
static int text_ok(const char *s, unsigned cap)
{
    unsigned i, n = 0;
    while (n < cap && s[n]) {
        if ((uint8_t)s[n] < 0x20 || s[n] == 0x7f)
            return 0;
        ++n;
    }
    if (n == cap)
        return 0;
    for (i = n; i < cap; ++i)
        if (s[i])
            return 0;
    return 1;
}

static int rule_ok(const shz_fw_rule *r)
{
    unsigned i;
    if (r->size != sizeof *r || (r->action != SHZ_FW_ALLOW && r->action != SHZ_FW_BLOCK) || r->enabled > 1 ||
        r->nports > SHZ_FW_PORT_RANGES)
        return 0;
    if (r->protocol != SHZ_FW_PROTO_ANY && r->protocol != SHZ_FW_PROTO_ICMPV4 && r->protocol != SHZ_FW_PROTO_TCP &&
        r->protocol != SHZ_FW_PROTO_UDP && r->protocol != SHZ_FW_PROTO_ICMPV6)
        return 0;
    if (r->nports && r->protocol != SHZ_FW_PROTO_TCP && r->protocol != SHZ_FW_PROTO_UDP)
        return 0;
    for (i = 0; i < SHZ_FW_PORT_RANGES; ++i)
        if (i < r->nports ? !r->ports[i].first || r->ports[i].first > r->ports[i].last : r->ports[i].first || r->ports[i].last)
            return 0;
    if (!text_ok(r->name, sizeof r->name) || !r->name[0] || eq_nocase(r->name, "all"))
        return 0;
    if (!text_ok(r->program, sizeof r->program))
        return 0;
    if (r->program[0]) {
        const int d = lower((uint8_t)r->program[0]);
        if (d < 'a' || d > 'z' || r->program[1] != ':' || r->program[2] != '\\' || !r->program[3])
            return 0;
        for (i = 0; r->program[i]; ++i)
            if (r->program[i] == '/' || r->program[i] == '"')
                return 0;
    }
    return 1;
}

/* "\??\C:/a" and the like -> "C:\a"; a path without a drive is on C:. Returns 0 when it does not fit. */
static int canon_path(const char *in, char *out, unsigned cap)
{
    unsigned n = 0;
    if ((in[0] == '\\' && in[1] == '?' && in[2] == '?' && in[3] == '\\') ||
        (in[0] == '\\' && in[1] == '\\' && in[2] == '?' && in[3] == '\\'))
        in += 4;
    if (*in == '\\' || *in == '/') { out[n++] = 'C'; out[n++] = ':'; }
    for (; *in; ++in) {
        if (n + 1 >= cap)
            return 0;
        out[n++] = *in == '/' ? '\\' : *in;
    }
    out[n] = 0;
    return 1;
}

/* Net lock held. */
static int rules_allow(uint8_t proto, uint16_t port, const char *program)
{
    unsigned i, k;
    int allowed = 0;
    for (i = 0; cfg && i < cfg->h.count; ++i) {
        const shz_fw_rule *r = &cfg->rules[i];
        if (!r->enabled || (r->protocol != SHZ_FW_PROTO_ANY && r->protocol != proto))
            continue;
        if (r->nports) {
            for (k = 0; k < r->nports; ++k)
                if (port >= r->ports[k].first && port <= r->ports[k].last)
                    break;
            if (k == r->nports)
                continue;
        }
        if (r->program[0] && (!program || !eq_nocase(r->program, program)))
            continue;
        if (r->action == SHZ_FW_BLOCK)
            return 0;
        allowed = 1;
    }
    return allowed;
}

static int fw_active(void) { return !boot_off && (!cfg || cfg->h.enabled); }
int net_fw_active(void) { return fw_active(); }

/* ---------------------------------------------------------------- the questions the stack asks (net lock held) */
/* A TCP segment that belongs to no connection; `l` is the listener it would reach, if any. 0 = drop it silently. */
int net_fw_tcp_in(const sock_t *l, const ip6_t *src, uint16_t dport)
{
    if (!fw_active() || net_is_local(src) || rules_allow(SHZ_FW_PROTO_TCP, dport, l ? l->fw_program : 0))
        return 1;
    ++dropped_tcp;
    return 0;
}

/* A UDP datagram (DHCP already taken out); `s` is the socket it would reach, if any. 0 = drop it silently. */
int net_fw_udp_in(const sock_t *s, const ip6_t *src, uint16_t sport, uint16_t dport, int bcast)
{
    unsigned i;
    if (!fw_active() || net_is_local(src))
        return 1;
    if (s) {
        for (i = 0; s->fw_peers && i < FW_PEERS; ++i)
            if (s->fw_peers[i].used && s->fw_peers[i].port == sport && ip6_eq(&s->fw_peers[i].ip, src)) {
                s->fw_peers[i].used = ++peer_clock;
                return 1;
            }
        if (!bcast && net_now() < s->fw_bcast_until)
            return 1;
    }
    if (rules_allow(SHZ_FW_PROTO_UDP, dport, s ? s->fw_program : 0))
        return 1;
    ++dropped_udp;
    return 0;
}

/* The socket is sending to dst:dport: datagrams from there are replies. */
void net_fw_udp_sent(sock_t *s, const ip6_t *dst, uint16_t dport)
{
    unsigned i, victim = 0;
    if (ip6_is_v4(dst) ? ip_is_broadcast(ip6_to4(dst)) || (ip6_to4(dst) >> 28) == 0xe : ip6_is_multicast(dst)) {
        s->fw_bcast_until = net_now() + FW_BCAST_MS;
        return;
    }
    if (!s->fw_peers && !(s->fw_peers = kzalloc(FW_PEERS * sizeof *s->fw_peers)))
        return;                                         /* out of memory: the reply will be dropped */
    for (i = 0; i < FW_PEERS; ++i) {
        if (s->fw_peers[i].used && s->fw_peers[i].port == dport && ip6_eq(&s->fw_peers[i].ip, dst)) {
            victim = i;
            break;
        }
        if (s->fw_peers[i].used < s->fw_peers[victim].used)     /* a free entry, else the least recently used one */
            victim = i;
    }
    s->fw_peers[victim].ip = *dst;
    s->fw_peers[victim].port = dport;
    s->fw_peers[victim].used = ++peer_clock;
}

/* An ICMP (proto 1) or ICMPv6 (58) echo request. */
int net_fw_echo_in(uint8_t proto, int loopback)
{
    if (loopback || !fw_active() || rules_allow(proto, 0, 0))
        return 1;
    ++dropped_icmp;
    return 0;
}

/* ---------------------------------------------------------------- socket ownership, for program= rules */
/* The canonical path of the executable of `p` (kmalloc), or NULL. Call without the net lock. */
char *net_fw_program_of(process_t *p)
{
    uint64_t base, size;
    const char *name, *path;
    unsigned i;
    for (i = 0; !ldr_module_at(p, i, &base, &size, &name, &path); ++i)
        if (base == p->image_base) {
            char *out = kmalloc(SHZ_FW_PROGRAM_MAX);
            if (out && !canon_path(path, out, SHZ_FW_PROGRAM_MAX)) { kfree(out); out = 0; }
            return out;
        }
    return 0;
}

void net_fw_sock_set_program(sock_t *s, char *program)     /* takes ownership; net lock held */
{
    if (!program)
        return;
    if (s->fw_program)
        kfree(s->fw_program);
    s->fw_program = program;
}

void net_fw_sock_free(sock_t *s)
{
    if (s->fw_program) kfree(s->fw_program);
    if (s->fw_peers) kfree(s->fw_peers);
}

/* ---------------------------------------------------------------- persistence */
static void defaults(fw_cfg_t *c)
{
    memset(c, 0, sizeof *c);
    c->h.magic = STORE_MAGIC;
    c->h.version = STORE_VERSION;
    c->h.enabled = 1;
    c->h.rule_size = sizeof(shz_fw_rule);
}

static uint32_t cfg_bytes(const fw_cfg_t *c) { return (uint32_t)(sizeof c->h + c->h.count * sizeof(shz_fw_rule)); }

static int record_ok(const fw_cfg_t *c, uint32_t len)
{
    unsigned i;
    if (len < sizeof c->h || c->h.magic != STORE_MAGIC || c->h.version != STORE_VERSION || c->h.enabled > 1 ||
        c->h.count > SHZ_FW_MAX_RULES || c->h.rule_size != sizeof(shz_fw_rule) || c->h.reserved || len != cfg_bytes(c))
        return 0;
    for (i = 0; i < c->h.count; ++i)
        if (!rule_ok(&c->rules[i]))
            return 0;
    return 1;
}

static char store_volume(char dir[sizeof STORE_DIR], int *writable)
{
    const char volume = sfsk_system_volume(writable);
    memcpy(dir, STORE_DIR, sizeof STORE_DIR);
    dir[0] = volume;
    return volume;
}

/* Boot flag, memory and the saved settings. Call without the net lock; repeats until a volume was looked at. */
void net_fw_init(void)
{
    char dir[sizeof STORE_DIR];
    int writable = 0, rc;
    uint32_t got = 0;
    uint64_t seq = 0;
    fw_cfg_t *c;
    mutex_lock(&fw_mtx);
    if (!boot_checked) {
        boot_checked = 1;
        boot_off = k64_cmdline_has("shz.nofirewall");
        if (boot_off)
            kprintf("K64 fw: disabled by shz.nofirewall\n");
    }
    if (!scratch)
        scratch = kmalloc_large(sizeof *scratch);
    if (!cfg && (c = kmalloc_large(sizeof *c))) {
        defaults(c);
        net_lock();
        cfg = c;
        net_unlock();
    }
    if (!loaded && cfg && scratch && store_volume(dir, &writable)) {
        loaded = 1;
        memset(scratch, 0, sizeof *scratch);
        rc = sfsk_record_get(dir, STORE_NAME, scratch, sizeof *scratch, &got, &seq);
        if (!rc && record_ok(scratch, got)) {
            net_lock();
            c = cfg; cfg = scratch; scratch = c;
            net_unlock();
            kprintf("K64 fw: loaded from %c: (%s, %u rule(s))\n", dir[0], cfg->h.enabled ? "on" : "off", cfg->h.count);
        } else if (rc != SFS_ENOENT) {
            kprintf("K64 fw: saved settings unreadable or invalid (%d): firewall on, no rules\n", rc);
        }
    }
    mutex_unlock(&fw_mtx);
}

/* fw_mtx held, scratch holds the new configuration: save it, then make it current. */
static int32_t commit(int set_state)
{
    char dir[sizeof STORE_DIR];
    int writable = 0;
    uint64_t seq = 0;
    fw_cfg_t *old;
    if (store_volume(dir, &writable) &&
        (!writable || sfsk_record_put(dir, STORE_NAME, scratch, cfg_bytes(scratch), &seq)))
        return ST_IO_DEVICE_ERROR;
    loaded = 1;                                         /* a volume that appears later must not undo this */
    net_lock();
    old = cfg; cfg = scratch; scratch = old;
    if (set_state)
        boot_off = 0;
    ++generation;
    net_unlock();
    return STATUS_SUCCESS;
}

/* ---------------------------------------------------------------- NtShzFirewall */
static int32_t put_returned(process_t *p, uint64_t ret, uint32_t n)
{
    return ret && copy_to_user(p, ret, &n, sizeof n) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static int32_t op_change(process_t *p, uint32_t op, uint64_t buf, uint64_t len, uint64_t ret)
{
    shz_fw_rule rule;
    char name[SHZ_FW_NAME_MAX];
    uint32_t on = 0, i, n, removed = 0;
    int32_t st;

    if (!shz_auth_firewall_change_allowed(p))
        return STATUS_ACCESS_DENIED;
    if (op == SHZ_FW_OP_SET_STATE) {
        if (len != sizeof on)
            return STATUS_INVALID_PARAMETER;
        if (copy_from_user(p, &on, buf, sizeof on))
            return STATUS_ACCESS_VIOLATION;
        if (on > 1)
            return STATUS_INVALID_PARAMETER;
    } else if (op == SHZ_FW_OP_ADD_RULE) {
        char path[SHZ_FW_PROGRAM_MAX];
        if (len != sizeof rule)
            return STATUS_INVALID_PARAMETER;
        if (copy_from_user(p, &rule, buf, sizeof rule))
            return STATUS_ACCESS_VIOLATION;
        if (!text_ok(rule.program, sizeof rule.program))
            return STATUS_INVALID_PARAMETER;
        if (rule.program[0]) {
            if (!canon_path(rule.program, path, sizeof path))
                return STATUS_INVALID_PARAMETER;
            memset(rule.program, 0, sizeof rule.program);
            memcpy(rule.program, path, strlen(path));
        }
        if (!rule_ok(&rule))
            return STATUS_INVALID_PARAMETER;
    } else {
        if (len != sizeof name)
            return STATUS_INVALID_PARAMETER;
        if (copy_from_user(p, name, buf, sizeof name))
            return STATUS_ACCESS_VIOLATION;
        if (name[sizeof name - 1])
            return STATUS_INVALID_PARAMETER;
    }

    mutex_lock(&fw_mtx);
    if (!cfg || !scratch) {
        mutex_unlock(&fw_mtx);
        return STATUS_NO_MEMORY;
    }
    memcpy(scratch, cfg, sizeof *scratch);             /* only fw_mtx holders change cfg */
    n = scratch->h.count;
    st = STATUS_SUCCESS;
    if (op == SHZ_FW_OP_SET_STATE) {
        scratch->h.enabled = on;
    } else if (op == SHZ_FW_OP_ADD_RULE) {
        if (n >= SHZ_FW_MAX_RULES)
            st = ST_NO_RESOURCES;
        else {
            scratch->rules[n] = rule;
            scratch->h.count = n + 1;
        }
    } else {
        uint32_t keep = 0;
        for (i = 0; i < n; ++i)
            if (eq_nocase(scratch->rules[i].name, name))
                ++removed;
            else
                scratch->rules[keep++] = scratch->rules[i];
        memset(&scratch->rules[keep], 0, (n - keep) * sizeof scratch->rules[0]);
        scratch->h.count = keep;
        if (!removed)
            st = ST_NAME_NOT_FOUND;
    }
    if (!st)
        st = commit(op == SHZ_FW_OP_SET_STATE);
    mutex_unlock(&fw_mtx);
    return st ? st : put_returned(p, ret, removed);
}

int32_t sys_ext_fw(process_t *p, struct regs *r, uint32_t num, uint64_t op, uint64_t buf, uint64_t len, uint64_t ret)
{
    (void)r;
    if (num != SHZ_FW_SYSCALL)
        return STATUS_INVALID_SYSTEM_SERVICE;
    net_fw_init();
    if (op == SHZ_FW_OP_STATE) {
        shz_fw_state s;
        char dir[sizeof STORE_DIR];
        int writable = 0;
        if (len < sizeof s)
            return STATUS_BUFFER_TOO_SMALL;
        memset(&s, 0, sizeof s);
        s.version = SHZ_FW_ABI_VERSION;
        s.size = sizeof s;
        s.persistent = store_volume(dir, &writable) && writable;
        net_lock();
        s.enabled = fw_active();
        s.boot_disabled = boot_off;
        s.rule_count = cfg ? cfg->h.count : 0;
        s.generation = generation;
        s.dropped_tcp = dropped_tcp;
        s.dropped_udp = dropped_udp;
        s.dropped_icmp = dropped_icmp;
        net_unlock();
        if (copy_to_user(p, buf, &s, sizeof s))
            return STATUS_ACCESS_VIOLATION;
        return put_returned(p, ret, sizeof s);
    }
    if (op == SHZ_FW_OP_LIST) {
        int32_t st = STATUS_SUCCESS;
        uint32_t bytes;
        mutex_lock(&fw_mtx);                            /* keeps cfg stable across the user copy */
        bytes = cfg ? cfg->h.count * (uint32_t)sizeof(shz_fw_rule) : 0;
        if (len < bytes)
            st = STATUS_BUFFER_TOO_SMALL;
        else if (bytes && copy_to_user(p, buf, cfg->rules, bytes))
            st = STATUS_ACCESS_VIOLATION;
        mutex_unlock(&fw_mtx);
        if (st == STATUS_ACCESS_VIOLATION)
            return st;
        return put_returned(p, ret, bytes) ? STATUS_ACCESS_VIOLATION : st;
    }
    if (op == SHZ_FW_OP_SET_STATE || op == SHZ_FW_OP_ADD_RULE || op == SHZ_FW_OP_DELETE_RULE)
        return op_change(p, (uint32_t)op, buf, len, ret);
    return STATUS_INVALID_PARAMETER;
}
