/* SPDX-License-Identifier: GPL-2.0-only
 * Host firewall ABI between Kernel64 (kernel64/net_fw.c) and user space (netsh advfirewall, a Settings page).
 * Behaviour and defaults: docs/FIREWALL.md.
 *
 *   NtShzFirewall(op, void *buffer, ULONG length, PULONG returned)   (syscall 0x96; `returned` may be NULL)
 *
 * The query operations are open to every unsandboxed program. SET_STATE, ADD_RULE and DELETE_RULE need an elevated
 * administrator or system token (any program on a development boot without accounts): STATUS_ACCESS_DENIED otherwise.
 * On an installed volume a change is written to disk before it takes effect; if it cannot be written nothing changes. */
#ifndef SHZ_FW_ABI_H
#define SHZ_FW_ABI_H
#include <stdint.h>

#define SHZ_FW_ABI_VERSION 1u
#define SHZ_FW_SYSCALL 0x96u
#define SHZ_FW_MAX_RULES 64u
#define SHZ_FW_NAME_MAX 64u             /* UTF-8 bytes including the NUL */
#define SHZ_FW_PROGRAM_MAX 260u
#define SHZ_FW_PORT_RANGES 8u

enum {
    SHZ_FW_OP_STATE = 1,        /* out: shz_fw_state */
    SHZ_FW_OP_LIST = 2,         /* out: shz_fw_rule[rule_count]; STATUS_BUFFER_TOO_SMALL sets *returned to the size needed */
    SHZ_FW_OP_SET_STATE = 3,    /* in: uint32_t on (0 or 1) */
    SHZ_FW_OP_ADD_RULE = 4,     /* in: shz_fw_rule. STATUS_INSUFFICIENT_RESOURCES when SHZ_FW_MAX_RULES exist */
    SHZ_FW_OP_DELETE_RULE = 5   /* in: char name[SHZ_FW_NAME_MAX]; every rule of that name (ASCII case ignored);
                                 * *returned = number removed, STATUS_OBJECT_NAME_NOT_FOUND when none */
};

enum { SHZ_FW_ALLOW = 1, SHZ_FW_BLOCK = 2 };
enum { SHZ_FW_PROTO_ANY = 0, SHZ_FW_PROTO_ICMPV4 = 1, SHZ_FW_PROTO_TCP = 6, SHZ_FW_PROTO_UDP = 17, SHZ_FW_PROTO_ICMPV6 = 58 };

/* An inbound rule. A block rule wins over any allow rule. Unused bytes and port entries are zero. */
typedef struct {
    uint32_t size;                      /* sizeof(shz_fw_rule) */
    uint8_t action;                     /* SHZ_FW_ALLOW / SHZ_FW_BLOCK */
    uint8_t protocol;                   /* SHZ_FW_PROTO_* */
    uint8_t enabled;                    /* 0 or 1 */
    uint8_t nports;                     /* 0 = any local port; otherwise protocol is TCP or UDP */
    struct { uint16_t first, last; } ports[SHZ_FW_PORT_RANGES];     /* local ports, 1 <= first <= last */
    char name[SHZ_FW_NAME_MAX];         /* 1..63 bytes, no control characters, not "all" */
    char program[SHZ_FW_PROGRAM_MAX];   /* "" = any program; else a full path "C:\...\APP.EXE" (ASCII case ignored) */
} shz_fw_rule;

typedef struct {
    uint32_t version, size;             /* SHZ_FW_ABI_VERSION, sizeof(shz_fw_state) */
    uint32_t enabled;                   /* the firewall filters now */
    uint32_t boot_disabled;             /* off because of the boot flag shz.nofirewall */
    uint32_t persistent;                /* an installed volume keeps the settings */
    uint32_t rule_count;
    uint32_t generation;                /* changes with every SET_STATE / ADD / DELETE */
    uint32_t dropped_tcp, dropped_udp, dropped_icmp;    /* unsolicited inbound segments / datagrams / pings dropped */
} shz_fw_state;

_Static_assert(sizeof(shz_fw_rule) == 364, "shz_fw_rule layout");
_Static_assert(sizeof(shz_fw_state) == 40, "shz_fw_state layout");
#endif
