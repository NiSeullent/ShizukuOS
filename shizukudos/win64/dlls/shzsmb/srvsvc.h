/* SPDX-License-Identifier: GPL-2.0-only
 * Share enumeration: NetrShareEnum level 1 (MS-SRVS 3.1.4.8) as DCE/RPC (C706, MS-RPCE) over the \PIPE\srvsvc pipe.
 */
#ifndef SRVSVC_H
#define SRVSVC_H
#include "smb2.h"

typedef struct {
    const uint16_t *name, *remark;                           /* terminated */
    uint32_t type;                                           /* STYPE_* */
} smb_share_info;

/* `ipc` is a tree connected to IPC$. */
uint32_t srvsvc_enum(smb_conn *c, const smb_tree *ipc, const uint16_t *server,
                     void (*share)(void *ctx, const smb_share_info *s), void *ctx);
/* Parser of the NetrShareEnum response stub, exposed for the fuzzer. */
uint32_t srvsvc_parse(const uint8_t *stub, size_t n, void (*share)(void *ctx, const smb_share_info *s), void *ctx);
#endif
