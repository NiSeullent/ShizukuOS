/* SPDX-License-Identifier: GPL-2.0-only
 * Kernel64 network stack: declarations shared by net_core.c (Ethernet/ARP/IPv4/ICMP, threads, buffers),
 * net_ip6.c (IPv6/ICMPv6/fragments/path MTU), net_ip6_nd.c (neighbor discovery, SLAAC, DAD, MLD), net_udp.c, net_tcp.c,
 * net_dhcp.c, net_dns.c, net_sock.c (kernel sockets + syscalls 0x80-0x8f) and the NIC layer nic_core.c with its drivers.
 *
 * Scope and limits (documented once, here):
 *  - IPv4 and IPv6. No IPv4 options on transmit, no IGMP / IPv4 multicast, no source routing, no VLAN.
 *  - IPv6 (RFC 8200, ICMPv6 RFC 4443, ND RFC 4861, SLAAC RFC 4862 with stable random interface identifiers per RFC 7217,
 *    RDNSS RFC 8106, path MTU RFC 8201). NOT implemented: DHCPv6, temporary (RFC 8981) addresses, redirects, application
 *    multicast (only the groups ND needs, reported with MLDv1), extension headers on transmit other than Fragment (and the
 *    router-alert Hop-by-Hop on MLD), IPsec, jumbograms. The kernel interior carries addresses as 16 bytes; IPv4 is the
 *    v4-mapped form ::ffff:a.b.c.d and all zero means "any / none".
 *  - One Ethernet interface (the first supported controller: Intel e1000/e1000e/PCH, RTL8111/8168, virtio-net, RTL8139)
 *    plus a software loopback (127.0.0.0/8 and our own address). The NIC and DHCP exist
 *    only in the SHZ_STANDALONE profile (no Supervisor): under the Supervisor no device is passed through, so the
 *    stack there runs loopback-only and every operation that needs the wire fails with an honest network error.
 *  - TCP: RFC 793 state machine with RFC 5961 challenge ACKs, RFC 6298 retransmission timer with exponential backoff,
 *    RFC 5681 slow start / congestion avoidance / fast retransmit + NewReno recovery, MSS option, Nagle, zero-window
 *    probes, keep-alive, TIME_WAIT. NOT implemented: window scaling (the receive window is at most 65535), SACK,
 *    timestamps, ECN and urgent data. Out-of-order segments are held (bounded by the receive window) and answered with a
 *    duplicate ACK; when the hole fills, one cumulative ACK covers everything (no SACK blocks are generated).
 *  - IPv4 receive reassembles fragments (RFC 815 hole bitmap, 30 s timeout, at most 4 datagrams in flight); transmit
 *    fragments datagrams larger than the MTU unless DF is set.
 *  - Every stack operation runs under the single net lock (net_lock/net_unlock). The NIC interrupt handler only
 *    acknowledges the device and posts a semaphore; frames are processed by the "net" kernel thread.
 */
#ifndef K64_NET_H
#define K64_NET_H
#include "proc_internal.h"

typedef uint32_t ip4_t;                         /* host byte order: 10.0.2.15 == 0x0a00020f */

static inline uint16_t bs16(uint16_t v) { return (uint16_t)((v << 8) | (v >> 8)); }
static inline uint32_t bs32(uint32_t v) { return __builtin_bswap32(v); }
static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
#define IP4(a, b, c, d) ((ip4_t)(((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d)))

/* ---- errors: NTSTATUS in the customer range, low 16 bits = the Winsock error code (ws2_32.dll maps back) ---- */
#define NET_ERR(w) ((int32_t)(0xE0A00000u | (uint32_t)(w)))
enum {
    WSAEINTR = 10004, WSAEACCES = 10013, WSAEFAULT = 10014, WSAEINVAL = 10022, WSAEMFILE = 10024,
    WSAEWOULDBLOCK = 10035, WSAEINPROGRESS = 10036, WSAEALREADY = 10037, WSAENOTSOCK = 10038, WSAEDESTADDRREQ = 10039,
    WSAEMSGSIZE = 10040, WSAEPROTOTYPE = 10041, WSAENOPROTOOPT = 10042, WSAEPROTONOSUPPORT = 10043,
    WSAESOCKTNOSUPPORT = 10044, WSAEOPNOTSUPP = 10045, WSAEAFNOSUPPORT = 10047, WSAEADDRINUSE = 10048,
    WSAEADDRNOTAVAIL = 10049, WSAENETDOWN = 10050, WSAENETUNREACH = 10051, WSAECONNABORTED = 10053,
    WSAECONNRESET = 10054, WSAENOBUFS = 10055, WSAEISCONN = 10056, WSAENOTCONN = 10057, WSAESHUTDOWN = 10058,
    WSAETIMEDOUT = 10060, WSAECONNREFUSED = 10061, WSAEHOSTUNREACH = 10065,
    WSAHOST_NOT_FOUND = 11001, WSATRY_AGAIN = 11002, WSANO_RECOVERY = 11003, WSANO_DATA = 11004
};

/* ---- transport addresses: 16 bytes in network order; IPv4 is ::ffff:a.b.c.d, all zero is "unspecified" ---- */
typedef struct { uint8_t b[16]; } ip6_t;
#define SHZ_AF_INET 2
#define SHZ_AF_INET6 23
static inline int ip6_eq(const ip6_t *a, const ip6_t *b) { return !memcmp(a->b, b->b, 16); }
static inline int ip6_is_any(const ip6_t *a)
{
    unsigned i;
    for (i = 0; i < 16; ++i)
        if (a->b[i])
            return 0;
    return 1;
}
static inline int ip6_is_v4(const ip6_t *a)     /* v4-mapped */
{
    unsigned i;
    for (i = 0; i < 10; ++i)
        if (a->b[i])
            return 0;
    return a->b[10] == 0xff && a->b[11] == 0xff;
}
static inline ip6_t ip6_from4(ip4_t v)           /* 0 (any) stays all zero */
{
    ip6_t a;
    memset(&a, 0, sizeof a);
    if (v) { a.b[10] = a.b[11] = 0xff; wr32(a.b + 12, v); }
    return a;
}
static inline ip6_t ip6_mapped(ip4_t v)         /* mapped even for 0.0.0.0: received IPv4 addresses keep their family */
{
    ip6_t a;
    memset(&a, 0, sizeof a);
    a.b[10] = a.b[11] = 0xff; wr32(a.b + 12, v);
    return a;
}
/* The IPv4 address of a mapped or unspecified value; 0 for a native IPv6 address. */
static inline ip4_t ip6_to4(const ip6_t *a) { return ip6_is_v4(a) ? rd32(a->b + 12) : 0; }
static inline int ip6_is_linklocal(const ip6_t *a) { return a->b[0] == 0xfe && (a->b[1] & 0xc0) == 0x80; }
static inline int ip6_is_multicast(const ip6_t *a) { return a->b[0] == 0xff; }
static inline int ip6_is_loopback(const ip6_t *a)
{
    unsigned i;
    for (i = 0; i < 15; ++i)
        if (a->b[i])
            return 0;
    return a->b[15] == 1;
}
/* "No destination": unspecified, or the mapped form of 0.0.0.0. */
static inline int ip6_is_null(const ip6_t *a) { return ip6_is_any(a) || (ip6_is_v4(a) && !ip6_to4(a)); }

/* ---- configuration and counters ---- */
enum { DHCP_OFF = 0, DHCP_INIT, DHCP_SELECTING, DHCP_REQUESTING, DHCP_BOUND, DHCP_RENEWING, DHCP_REBINDING };
typedef struct {
    int stack_up;                               /* net thread running */
    int nic_present, link_up;
    ip4_t ip, mask, gw, dns[2], dhcp_server;    /* ip == 0: not configured */
    uint8_t mac[6];
    uint32_t lease_secs;
    uint64_t lease_start_ms, t1_ms, t2_ms;      /* absolute deadlines (ticks_now units) of renew / rebind / expiry via lease_secs */
    int dhcp_state;
} net_cfg_t;
extern net_cfg_t g_net;

enum {
    NS_ETH_RX, NS_ETH_TX, NS_ETH_RX_DROP, NS_ARP_REQ_TX, NS_ARP_REP_RX, NS_ARP_REQ_RX, NS_ARP_REP_TX,
    NS_IP_RX, NS_IP_TX, NS_IP_BAD_CSUM, NS_IP_REASM, NS_IP_FRAG_TX,
    NS_ICMP_ECHO_RX, NS_ICMP_ECHO_TX, NS_ICMP_REPLY_RX, NS_ICMP_UNREACH_TX,
    NS_UDP_RX, NS_UDP_TX, NS_UDP_BAD_CSUM,
    NS_TCP_RX, NS_TCP_TX, NS_TCP_BAD_CSUM, NS_TCP_RETRANS, NS_TCP_FAST_RETRANS, NS_TCP_RST_TX, NS_TCP_RST_RX,
    NS_TCP_OOO, NS_TCP_DUPACK_TX, NS_TCP_PERSIST, NS_TCP_KEEPALIVE_TX,
    NS_DNS_QUERY, NS_DNS_CACHE_HIT, NS_DHCP_TX, NS_DHCP_RX, NS_LO_PKTS,
    NS_COUNT
};
extern uint32_t g_nstat[NS_COUNT];
#define NSTAT(i) (++g_nstat[i])

/* ---- locking, waiting ---- */
void net_lock(void);
void net_unlock(void);                          /* also delivers queued loopback packets before releasing */
int net_lock_held(void);
/* Sleeps at most `ms` (<= 50) with the lock released; returns with the lock held. Woken early by net_wake_all(). */
void net_sleep(uint32_t ms);
void net_wake_all(void);
int net_current_terminating(void);              /* the calling user thread's process is being terminated */
/* Lazily starts the stack (net thread, NIC probe + DHCP in the standalone profile). Call WITHOUT the lock held. */
int net_ensure_init(void);
uint32_t net_rand32(void);
uint64_t net_now(void);                         /* milliseconds (kernel tick) */

/* ---- checksums ---- */
uint32_t csum_add(uint32_t sum, const void *data, uint32_t len);
uint16_t csum_fold(uint32_t sum);
uint32_t csum_pseudo(ip4_t src, ip4_t dst, uint8_t proto, uint32_t len);

/* ---- paged byte queue (socket buffers). Data lives in 4 KiB pages taken from the page allocator, freed as drained. ---- */
#define BQ_DATA 4080u
typedef struct bchunk { struct bchunk *next; uint64_t pad; } bchunk_t;
typedef struct { bchunk_t *head, *tail; uint32_t hoff, toff, len, limit; } bq_t;
uint32_t bq_space(const bq_t *q);
uint32_t bq_write(bq_t *q, const void *src, uint32_t n);                            /* returns bytes stored */
int32_t bq_write_user(bq_t *q, process_t *p, uint64_t uva, uint32_t n, uint32_t *done);
void bq_peek(const bq_t *q, uint32_t off, void *dst, uint32_t n);                   /* off + n <= len */
int32_t bq_read_user(bq_t *q, process_t *p, uint64_t uva, uint32_t n, int consume); /* copies n bytes (n <= len) */
void bq_drop(bq_t *q, uint32_t n);
void bq_free(bq_t *q);

/* ---- NIC interface (nic_core.c; drivers implement nic.h) ---- */
int nic_probe_init(uint8_t mac[6]);             /* 0 = found and initialised (IRQ armed when the line works) */
int nic_send(const uint8_t *frame, uint32_t len);
int nic_link_up(void);
void nic_get_mac(uint8_t mac[6]);             /* address of the active interface; it can change between link-ups */
/* Drains the receive ring, calling `cb` per frame (valid only during the call). Returns frames delivered. */
unsigned nic_rx_drain(void (*cb)(const uint8_t *frame, uint32_t len));
extern ksem_t g_nic_kick;                       /* posted by the interrupt handler */
uint32_t nic_stat(unsigned which);              /* 0 rx frames, 1 tx frames, 2 rx overflow, 3 rx errors, 4 tx dropped, 5 irqs */

/* ---- Ethernet / ARP / IPv4 (net_core.c) ---- */
#define ETH_HLEN 14
#define IP_HLEN 20
#define NET_MTU 1500
#define LO_MTU 16384
#define IPPROTO_ICMP_ 1
#define IPPROTO_TCP_ 6
#define IPPROTO_UDP_ 17
/* Sends one IPv4 datagram. src == 0: chosen by routing. May fragment (unless df). Async ARP: the packet is queued while
 * the next hop resolves. Returns 0 or a NET_ERR(). Must hold the lock. */
int32_t ip_output(uint8_t proto, ip4_t src, ip4_t dst, const uint8_t *payload, uint32_t len, int df);
/* Same with the source fixed and no route lookup for unconfigured hosts: limited broadcast on the wire (DHCP). */
int32_t ip_output_broadcast(uint8_t proto, ip4_t src, const uint8_t *payload, uint32_t len);
int32_t ip_route_src(ip4_t dst, ip4_t *src, uint32_t *mtu);     /* source address and MTU the stack would use */
int ip_is_local(ip4_t a);                       /* 127/8, our address, 0.0.0.0 excluded */
int ip_is_broadcast(ip4_t a);
void arp_learn(ip4_t ip, const uint8_t mac[6]);
int32_t net_ping(const ip6_t *dst, uint16_t id, uint16_t seq, uint32_t payload_len, uint32_t timeout_ms, uint32_t *rtt_ms);
void icmp_send_unreach(ip4_t to, uint8_t code, const uint8_t *orig_ip_packet, uint32_t orig_len);
ip6_t net_nexthop(const ip6_t *dst);            /* next hop the stack would use, unspecified if unroutable */
void tcp_host_unreachable(const ip6_t *nexthop);/* ARP / ND failed for nexthop: abort connections waiting on it */
#define NET_L4_MAX 65536
extern uint8_t *g_l4;                           /* NET_L4_MAX + 128 bytes: transport composition buffer (lock held) */
void net_timers(uint64_t now);                  /* called every ~10 ms by the net thread (lock held) */
void net_dhcp_apply(ip4_t ip, ip4_t mask, ip4_t gw, ip4_t dns0, ip4_t dns1, ip4_t server, uint32_t lease);
void net_deconfigure(void);
void net_arp_flush(void);                       /* forget every neighbour (test hook, control op 3) */

/* ---- family independent transmit (net_core.c): `src` NULL or unspecified = chosen by routing ---- */
int32_t net_output(uint8_t proto, const ip6_t *src, const ip6_t *dst, const uint8_t *payload, uint32_t len);
int32_t net_route_src(const ip6_t *dst, ip6_t *src, uint32_t *mtu);
uint32_t net_csum_pseudo(const ip6_t *src, const ip6_t *dst, uint8_t proto, uint32_t len);
int net_is_local(const ip6_t *a);               /* an address of this host (loopback included) */
void net_send_port_unreach(const ip6_t *to, const uint8_t *orig_packet, uint32_t orig_len);
int net_eth_tx(const uint8_t *frame, uint32_t len);                /* nic_send + counter */
void net_lo_push(const uint8_t *ip_packet, uint32_t len);
void net_ping_reply(const ip6_t *src, uint16_t id, uint16_t seq);
void net_ping_error(uint16_t id, uint16_t seq, int32_t err);

/* ---- IPv6 (net_ip6.c) ---- */
#define IP6_HLEN 40
#define IP6_MIN_MTU 1280
#define IPPROTO_ICMPV6_ 58
void ip6_input(const uint8_t *pkt, uint32_t len, const uint8_t *smac);     /* smac NULL: from the loopback queue */
/* hlim 0 = default. hbh_alert: prefix a Hop-by-Hop router alert (MLD). */
int32_t ip6_output(uint8_t next, const ip6_t *src, const ip6_t *dst, const uint8_t *payload, uint32_t len, uint8_t hlim,
                   int hbh_alert);
int32_t ip6_route_src(const ip6_t *dst, ip6_t *src, uint32_t *mtu);
uint16_t ip6_csum(const ip6_t *src, const ip6_t *dst, uint8_t next, const uint8_t *data, uint32_t len);   /* 0 = verifies */
int32_t ip6_send_echo(const ip6_t *dst, uint16_t id, uint16_t seq, uint32_t payload_len);
void ip6_send_port_unreach(const ip6_t *to, const uint8_t *orig_packet, uint32_t orig_len);
void ip6_timers(uint64_t now);                  /* reassembly and path MTU expiry, then neighbor discovery */
void ip6_flush_pmtu(void);

/* ---- neighbor discovery and address configuration (net_ip6_nd.c) ---- */
void nd6_start(void);                           /* NIC present and link state known: link-local DAD + router solicitation */
void nd6_reset(void);                           /* link came up: forget addresses/routers/neighbors, start over */
void nd6_timers(uint64_t now);
void nd6_flush_neighbors(void);
void nd6_input(uint8_t type, uint8_t code, const ip6_t *src, const ip6_t *dst, uint8_t hlim, const uint8_t *msg, uint32_t len,
               const uint8_t *smac);            /* RA, NS, NA, MLD query (checksum already verified) */
int nd6_is_local(const ip6_t *a);               /* one of our usable unicast addresses (tentative excluded) */
int nd6_accepts_dst(const ip6_t *dst);          /* unicast (also tentative) or a multicast group we are in */
int nd6_select_source(const ip6_t *dst, ip6_t *src);
/* Next hop for an off-host destination: 0 and *nexthop, or WSAENETUNREACH. */
int32_t nd6_nexthop(const ip6_t *dst, ip6_t *nexthop);
/* Puts the IPv6 packet at pkt (ETH_HLEN headroom) on the wire: multicast directly, unicast through the neighbor cache. */
int32_t nd6_transmit(const ip6_t *nexthop, uint8_t *pkt, uint32_t len);
uint32_t nd6_link_mtu(void);
uint8_t nd6_hop_limit(void);
const ip6_t *nd6_rdnss(unsigned i);             /* RFC 8106 servers, NULL when fewer than i + 1 */
int nd6_have_routable_address(void);            /* a preferred/deprecated address that is not link-local */
struct shz_net6_info;
void nd6_get_info(struct shz_net6_info *out);

/* ---- UDP (net_udp.c) ---- */
struct sock;
void udp_input(const ip6_t *src, const ip6_t *dst, const uint8_t *seg, uint32_t len, const uint8_t *ip_packet, uint32_t ip_len);
int32_t udp_send(struct sock *s, const ip6_t *dip, uint16_t dport, const uint8_t *data, uint32_t len);
int32_t udp_send_raw(ip4_t src, ip4_t dst, uint16_t sport, uint16_t dport, const uint8_t *data, uint32_t len, int limited_broadcast);
/* An ICMP error quoting a datagram we sent from `sport` to `dst`:`dport`. */
void udp_icmp_error(uint16_t sport, const ip6_t *dst, uint16_t dport, int32_t err);

/* ---- DHCP / DNS ---- */
void dhcp_start(void);                          /* begins DISCOVER (lock held) */
void dhcp_timer(uint64_t now);
int dhcp_input(ip4_t src, const uint8_t *data, uint32_t len);     /* UDP payload to port 68; returns 1 if consumed */
void dhcp_renew_now(void);                      /* test hook: force the RENEWING transition */
/* Resolves `name` with the configured DNS servers, or `server`:`port` if server is given. `want` is DNS_WANT_A and/or
 * DNS_WANT_AAAA; A results are returned in the mapped form. Lock NOT held. */
#define DNS_WANT_A 1u
#define DNS_WANT_AAAA 2u
#define DNS_MAX_ADDR 8
int32_t dns_resolve(const char *name, unsigned want, ip6_t *out, unsigned max, unsigned *count, const ip6_t *server, uint16_t port);
void dns_flush_cache(void);

/* ---- sockets ---- */
enum { SK_STREAM = 1, SK_DGRAM = 2 };
enum { EV_READ = 1, EV_WRITE = 2, EV_OOB = 4, EV_ACCEPT = 8, EV_CONNECT = 16, EV_CLOSE = 32 };    /* FD_* */

typedef struct dgram {
    struct dgram *next;
    ip6_t src;
    uint16_t sport, len;
    uint8_t data[];
} dgram_t;

struct tcb;
struct sock_extension;
typedef struct sock {
    struct sock *next;                          /* g_socks list */
    int type;                                   /* SK_STREAM / SK_DGRAM */
    int refs;                                   /* 1 while the handle exists + in-flight syscalls */
    int dead;                                   /* last handle closed */
    int bound;
    ip6_t lip, rip;                             /* all zero = any / unconnected */
    uint8_t family, v6only;                     /* SHZ_AF_INET / SHZ_AF_INET6; IPV6_V6ONLY (Windows default: on) */
    uint16_t lport, rport;
    uint32_t nonblock : 1, reuse : 1, broadcast : 1, keepalive : 1, nodelay : 1, linger_on : 1, listening : 1,
             connected : 1, kernel_owned : 1, shut_rd : 1, noconnreset : 1, connecting : 1, want_write : 1,
             close_reported : 1, exclusive : 1;
    uint32_t linger_secs;
    uint32_t ka_idle_s, ka_intvl_s, ka_cnt;     /* TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT, 0 = default (7200 s, 1 s, 10) */
    uint32_t rcvtimeo, sndtimeo;                /* ms, 0 = infinite */
    uint32_t rcvbuf, sndbuf;
    int32_t err;                                /* pending asynchronous error (SO_ERROR), 0 = none */
    dgram_t *dq_head, *dq_tail;                 /* datagram receive queue */
    uint32_t dq_bytes, dq_count;
    struct tcb *tcb;                            /* stream socket transport */
    struct tcb *acc_head, *acc_tail;            /* completed connections waiting for accept() */
    uint32_t acc_count, backlog;
    kobject_t *evt;                             /* WSAEventSelect event object (referenced) */
    uint32_t evt_mask, evt_pending;
    int32_t evt_err[6];
    struct sock_extension *extension;          /* one owned ConnectEx IRP; cancel abort deferred under net lock */
    uint8_t extension_busy, extension_context_pending, extension_no_reuse;
    uint32_t acceptex_id, acceptex_epoch;       /* lazily assigned never-reused AcceptEx identity, 0 = none */
    char *fw_program;                           /* executable that owns the socket, for firewall program= rules */
    struct fw_peer *fw_peers;                   /* datagram peers it sent to: their replies pass the firewall */
    uint64_t fw_bcast_until;                    /* unicast replies to a broadcast / multicast send pass until then */
} sock_t;
extern sock_t *g_socks;

sock_t *sock_new(int type, int kernel_owned);
void sock_close_kernel(sock_t *s);              /* lock held */
void sock_release(sock_t *s);                   /* drops one ref; frees when dead and unreferenced (lock held) */
void sock_notify(sock_t *s);                    /* state changed: wake sleepers, signal WSAEventSelect event */
void sock_extensions_poll(void);                /* net lock held; progress and reap canceled requests */
/* -1 if socket `s` does not receive traffic for local address `dst`, else a preference (bound address, same family). */
int sock_local_score(const sock_t *s, const ip6_t *dst);
/* Would binding socket `s` to lip:lport collide with another socket? */
int sock_port_in_use(const sock_t *s, const ip6_t *lip, uint16_t lport, int reuse);
uint16_t sock_alloc_port(int type);
uint32_t sock_poll_mask(sock_t *s);             /* Winsock POLL* mask */
/* Kernel-side datagram helpers (DNS resolver): lock held; block via net_sleep. */
int32_t ksock_recvfrom(sock_t *s, uint8_t *buf, uint32_t cap, uint32_t *got, ip6_t *from, uint16_t *fport, uint32_t timeout_ms);

/* ---- TCP (net_tcp.c) ---- */
enum { TCPS_CLOSED = 0, TCPS_LISTEN, TCPS_SYN_SENT, TCPS_SYN_RCVD, TCPS_ESTABLISHED, TCPS_FIN_WAIT_1, TCPS_FIN_WAIT_2, TCPS_CLOSE_WAIT,
       TCPS_CLOSING, TCPS_LAST_ACK, TCPS_TIME_WAIT };
struct tcp_ooo;
typedef struct tcb {
    struct tcb *next;                           /* g_tcbs */
    struct tcb *acc_next;                       /* accept queue link */
    sock_t *sock;                               /* owner; NULL once the application closed the socket (orphan) */
    sock_t *parent;                             /* listener that spawned this connection while it is unaccepted */
    uint8_t state;
    uint8_t fin_queued, fin_sent, fin_acked, rcvd_fin, ack_now, ack_pending, in_recovery, rtt_timing, passive;
    uint8_t shut_rd, timed_out, queued, was_est;  /* queued: sits in its listener's accept queue; was_est: reached ESTABLISHED */
    ip6_t lip, rip;
    uint16_t lport, rport;
    uint32_t iss, irs;
    uint32_t snd_una, snd_nxt, snd_max, snd_wnd, snd_wl1, snd_wl2, snd_max_wnd;
    uint32_t rcv_nxt, rcv_adv;
    uint32_t mss;                               /* effective send MSS */
    uint32_t cwnd, ssthresh, recover, dupacks;
    uint32_t srtt, rttvar, rto;                 /* ms; srtt/rttvar scaled by 8 / 4 as in BSD: srtt<<3, rttvar<<2 */
    uint32_t rtt_seq;
    uint64_t rtt_start;
    uint64_t rtx_deadline, persist_deadline, tw_deadline, ack_deadline, ka_deadline, last_rx;
    uint32_t rtx_count, persist_shift, ka_probes, rx_unacked;
    bq_t sndq, rcvq;
    struct tcp_ooo *ooo;                        /* out-of-order segments beyond a hole, sorted by sequence */
    uint32_t ooo_bytes;
    int32_t err;                                /* NET_ERR() reported to the application (sticky) */
} tcb_t;
extern tcb_t *g_tcbs;

tcb_t *tcp_connect(sock_t *s, const ip6_t *dst, uint16_t dport, int32_t *err);
int32_t tcp_listen(sock_t *s, uint32_t backlog);
tcb_t *tcp_accept_dequeue(sock_t *l);
void tcp_output(tcb_t *t);
void tcp_after_read(tcb_t *t);                  /* application consumed data: maybe send a window update */
void tcp_shutdown_write(tcb_t *t);
void tcp_keepalive_changed(tcb_t *t);
void tcp_abort(tcb_t *t, int send_rst);         /* RST + CLOSED */
void tcp_sock_closed(sock_t *s);                /* application closed: orphan or reset */
void tcp_input(const ip6_t *src, const ip6_t *dst, const uint8_t *seg, uint32_t len);
/* ICMPv6 error about a segment of ours (`seq` from the quoted header). mtu != 0: packet too big. */
int tcp_icmp6_error(const ip6_t *lip, uint16_t lport, const ip6_t *rip, uint16_t rport, uint32_t seq, uint32_t mtu, int32_t err);
int udp_port_bound(uint16_t port);              /* some datagram socket owns this local port */
int net_ping_pending(uint16_t id, uint16_t seq);

void tcp_timers(uint64_t now);
void tcp_flush_acks(void);
int tcp_can_write(const tcb_t *t);
uint32_t tcp_state_count(int state);
unsigned tcp_dump(uint8_t *out, unsigned max_entries);

/* ---- host firewall (net_fw.c; docs/FIREWALL.md). The questions are asked with the lock held; 0 = drop silently. ---- */
void net_fw_init(void);                         /* lock NOT held: boot flag shz.nofirewall and the saved rules */
int net_fw_active(void);                        /* filtering: also no resets / unreachables for unsolicited traffic */
int net_fw_tcp_in(const sock_t *listener, const ip6_t *src, uint16_t dport);       /* segment without a connection */
int net_fw_udp_in(const sock_t *s, const ip6_t *src, uint16_t sport, uint16_t dport, int bcast);
void net_fw_udp_sent(sock_t *s, const ip6_t *dst, uint16_t dport);
int net_fw_echo_in(uint8_t proto, int loopback);                                   /* ICMP (1) / ICMPv6 (58) echo */
char *net_fw_program_of(process_t *p);          /* lock NOT held; kmalloc'd path or NULL */
void net_fw_sock_set_program(sock_t *s, char *program);
void net_fw_sock_free(sock_t *s);

/* ---- syscall front end ---- */
int32_t sys_ext_net(process_t *cur, struct regs *r, uint32_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
void net_socket_handle_closing(kobject_t *o);  /* objects.c handle_close hook for OB_SOCKET */
void net_socket_last_handle_closed(kobject_t *o); /* IPC atomic last-handle hook; handles vs IRP references */
void net_sock_process_exited(process_t *p);       /* Core process_teardown after handles_close_all: drop dead owner's AcceptEx records */

/* ---- ABI structures shared with ws2_32.dll (layout = Windows x64) ---- */
struct shz_sockaddr_in { uint16_t family; uint16_t port_be; uint32_t addr_be; uint8_t zero[8]; };
struct shz_sockaddr_in6 { uint16_t family; uint16_t port_be; uint32_t flowinfo; uint8_t addr[16]; uint32_t scope_id; };
#define SHZ_IFINDEX_ETH 2                       /* interface index (and link-local scope id) of the Ethernet interface */
struct shz_pollent { uint64_t handle; int16_t events; int16_t revents; uint32_t pad; };
#define POLLRDNORM 0x0100
#define POLLRDBAND 0x0200
#define POLLIN (POLLRDNORM | POLLRDBAND)
#define POLLPRI 0x0400
#define POLLWRNORM 0x0010
#define POLLOUT POLLWRNORM
#define POLLWRBAND 0x0020
#define POLLERR 0x0001
#define POLLHUP 0x0002
#define POLLNVAL 0x0004

/* NtShzNetQuery classes */
struct shz_net_info {
    uint32_t flags;                             /* bit0 NIC present, bit1 link up, bit2 configured, bit3 DHCP bound */
    uint32_t ip_be, mask_be, gw_be, dns0_be, dns1_be, dhcp_server_be;
    uint8_t mac[6];
    uint16_t pad;
    uint32_t lease_secs, lease_remaining_secs, dhcp_state;
};
struct shz_tcp_row { uint32_t lip_be, rip_be; uint16_t lport, rport; uint32_t state; uint32_t snd_una, snd_nxt, rcv_nxt, cwnd, rto; };

/* NtShzNetResolve extended form: namelen carries the SHZ_RESOLVE_* flags, results are struct shz_addr, and the server
 * argument (when non-zero) is a user pointer to a 16-byte address. Without SHZ_RESOLVE_EX: A records as u32 (legacy). */
#define SHZ_RESOLVE_EX    0x10000u
#define SHZ_RESOLVE_A     0x20000u
#define SHZ_RESOLVE_AAAA  0x40000u
struct shz_addr { uint16_t family, pad; uint32_t scope_id; uint8_t addr[16]; };

/* NetQuery class 6: IPv6 configuration. */
#define SHZ_IP6_MAX_ADDR 8
enum { SHZ_IP6_TENTATIVE = 1, SHZ_IP6_PREFERRED = 2, SHZ_IP6_DEPRECATED = 3, SHZ_IP6_DUPLICATE = 4 };
enum { SHZ_IP6_ORIGIN_LINKLOCAL = 1, SHZ_IP6_ORIGIN_RA = 2 };
struct shz_ip6_addr_info { uint8_t addr[16]; uint8_t prefix_len, state, origin, pad; uint32_t preferred_secs, valid_secs; };
struct shz_net6_info {
    uint32_t flags;                             /* bit0 routable address, bit1 default router */
    uint32_t naddr, ndns, mtu, hop_limit, router_secs;
    struct shz_ip6_addr_info addr[SHZ_IP6_MAX_ADDR];
    uint8_t gateway[16];
    uint8_t dns[2][16];
    uint32_t rx, tx, bad_csum, dropped, ns_tx, na_tx, rs_tx, ra_rx;
};
/* NetQuery class 7: buf[0..15] destination; buf[16..31] receives the source address the stack would use.
 * NetPing: bit 31 of payload_len selects the extended form, where the destination argument is a user pointer to a
 * struct shz_addr (IPv6, or IPv4 in the mapped form). */
#define SHZ_PING_EX 0x80000000u
enum { N6_RX, N6_TX, N6_BAD_CSUM, N6_DROP, N6_NS_TX, N6_NA_TX, N6_RS_TX, N6_RA_RX, N6_COUNT };
extern uint32_t g_ip6stat[N6_COUNT];
#endif
