/* SPDX-License-Identifier: GPL-2.0-only
 * Ports: Kernel64's message passing between programs, version 1 (docs/SERVICES.md). Shared by the kernel and user mode.
 *
 * A port has a receive right and send rights, each a handle: a send handle never becomes a receive handle. Messages carry
 * bytes and up to SHZ_PORT_MAX_HANDLES handles, which the receiver gets with the rights the sender had. The kernel fills in
 * who sent each message. A call gets a one-shot reply handle on the receiving side; if that handle is closed without a
 * reply (the service crashed), the caller gets STATUS_PORT_DISCONNECTED at once. */
#ifndef SHZ_PORT_ABI_H
#define SHZ_PORT_ABI_H
#include <stdint.h>

#define SHZ_PORT_VERSION        1
#define SHZ_PORT_NAME_MAX       40u      /* characters, without the NUL: a-z A-Z 0-9 . _ - */
#define SHZ_PORT_MAX_DATA       65536u   /* bytes in one message; pass larger data as a section handle */
#define SHZ_PORT_MAX_HANDLES    4u
#define SHZ_PORT_QUEUE_MAX      64u      /* messages waiting on one port (also at most 256 KiB of payload) */

/* NtShzPortCreate flags */
#define SHZ_PORT_ALLOW_SANDBOX  1u       /* sandboxed programs may open this port by name; refused otherwise */

/* shz_port_msg.flags, set by the kernel on receive */
#define SHZ_PORT_MSG_CALL       1u       /* .reply holds a one-shot reply handle */
#define SHZ_PORT_MSG_NO_HANDLES 2u       /* the handles were dropped: sender and receiver are in different sandbox boxes */

/* shz_port_msg.sender_flags */
#define SHZ_PORT_SENDER_SANDBOXED 1u
#define SHZ_PORT_SENDER_ADMIN     2u
#define SHZ_PORT_SENDER_UNKNOWN   4u     /* the account system would not vouch for the sender: trust nothing */

typedef struct shz_port_msg {
    uint32_t size;              /* sizeof(shz_port_msg), checked: later versions are longer */
    uint32_t type;              /* the application's own message number */
    uint64_t data;              /* address of the payload buffer */
    uint32_t data_length;       /* send, reply: bytes to send. receive, call reply: bytes that arrived */
    uint32_t data_capacity;     /* receive, call reply: size of the buffer at .data */
    uint32_t handle_count;      /* entries used in .handles */
    uint32_t flags;             /* SHZ_PORT_MSG_* */
    uint64_t handles[SHZ_PORT_MAX_HANDLES];
    uint64_t reply;             /* receive: the reply handle of a call, else 0 */
    uint64_t sender_pid;
    uint32_t sender_uid, sender_session, sender_integrity, sender_flags;
    uint64_t sender_box;        /* the sender's sandbox box, 0 if it is in none (counts as sandboxed otherwise) */
} shz_port_msg;

_Static_assert(sizeof(shz_port_msg) == 104, "shz_port_msg layout is ABI");
#endif
