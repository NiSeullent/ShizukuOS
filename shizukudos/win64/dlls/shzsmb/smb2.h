/* SPDX-License-Identifier: GPL-2.0-only
 * SMB 2.1 / 3.0 / 3.0.2 / 3.1.1 client (MS-SMB2), one outstanding request per connection. SMB1 is never spoken.
 *
 * Security rules the implementation keeps:
 *  - a session that authenticated with a password signs every request and accepts only correctly signed (or, when
 *    encrypting, correctly sealed) responses; only interim STATUS_PENDING responses pass unsigned (MS-SMB2 3.2.5.1.3);
 *  - a server that answers a password logon with a guest or null session is refused;
 *  - 3.1.1 keys bind the pre-authentication hash; 3.0/3.0.2 negotiations are re-checked with VALIDATE_NEGOTIATE_INFO;
 *  - any transport, framing or signature failure makes the connection unusable.
 */
#ifndef SMB2_H
#define SMB2_H
#include "smb_port.h"

/* Local failures; anything else returned by these functions is the NTSTATUS of the server. */
#define SMB_OK 0u
#define SMB_E_IO         0xE0000001u   /* connection lost or timed out */
#define SMB_E_PROTOCOL   0xE0000002u   /* malformed or unexpected data from the server */
#define SMB_E_SIGNATURE  0xE0000003u   /* missing or wrong signature / seal */
#define SMB_E_NOMEM      0xE0000004u
#define SMB_E_GUEST      0xE0000005u   /* password logon answered with guest access */
#define SMB_E_DIALECT    0xE0000006u
#define SMB_E_NOENCRYPT  0xE0000007u   /* encryption required but not available */
#define SMB_E_DOWNGRADE  0xE0000008u   /* negotiation was tampered with */
#define SMB_E_ARGUMENT   0xE0000009u
#define SMB_E_RPC        0xE000000Au   /* share list service refused or garbled */
#define SMB_E_LAST       0xE000000Au

#define SMB_STATUS_PENDING            0x00000103u
#define SMB_STATUS_BUFFER_OVERFLOW    0x80000005u
#define SMB_STATUS_NO_MORE_FILES      0x80000006u
#define SMB_STATUS_INVALID_PARAMETER  0xC000000Du
#define SMB_STATUS_NO_SUCH_FILE       0xC000000Fu
#define SMB_STATUS_END_OF_FILE        0xC0000011u
#define SMB_STATUS_MORE_PROCESSING    0xC0000016u
#define SMB_STATUS_ACCESS_DENIED      0xC0000022u

#define SMB_OPT_ENCRYPT      1u        /* require SMB 3 encryption */
#define SMB_OPT_ALLOW_GUEST  2u        /* accept a guest session although a user name was given */

typedef struct {
    void *ctx;
    int (*send)(void *ctx, const void *data, size_t n);      /* all n bytes or non-zero */
    int (*recv)(void *ctx, void *data, size_t n);            /* all n bytes or non-zero */
} smb_transport;

typedef struct {
    smb_transport io;
    uint32_t options;
    uint16_t min_dialect, max_dialect;
    /* negotiated */
    uint16_t dialect, server_security_mode;
    uint32_t server_caps, max_transact, max_read, max_write;
    uint8_t server_guid[16], client_guid[16];
    int cipher;                                              /* SMBC_AES128_*, 0 = none */
    /* state */
    uint64_t message_id, session_id, nonce;
    uint32_t credits;
    uint16_t session_flags;
    int signing, encrypt, dead, validated;
    uint8_t signing_key[16], seal_key[16], open_key[16];
    uint8_t preauth[64], session_preauth[64];
    uint8_t *rx;
    size_t rx_cap;
} smb_conn;

typedef struct { uint32_t id, share_flags; uint8_t type; int encrypt; } smb_tree;
typedef struct { uint8_t id[16]; uint64_t size, create_time, access_time, write_time; uint32_t attributes, create_action; } smb_file;

typedef struct {
    const uint16_t *user, *domain, *workstation, *target_name;
    const uint8_t *ntowf;                                    /* 0 = anonymous */
} smb_credentials;

typedef struct {
    const uint16_t *name;                                    /* not terminated */
    uint32_t name_len, attributes;
    uint64_t size, create_time, access_time, write_time;
} smb_dirent;

void smb2_init(smb_conn *c, const smb_transport *io, uint32_t options, uint16_t min_dialect, uint16_t max_dialect);
void smb2_destroy(smb_conn *c);                              /* frees buffers and wipes keys; does not talk */
uint32_t smb2_negotiate(smb_conn *c);
uint32_t smb2_session_setup(smb_conn *c, const smb_credentials *cred);
uint32_t smb2_logoff(smb_conn *c);
uint32_t smb2_tree_connect(smb_conn *c, const uint16_t *unc, smb_tree *t);
uint32_t smb2_tree_disconnect(smb_conn *c, smb_tree *t);
uint32_t smb2_create(smb_conn *c, const smb_tree *t, const uint16_t *path, uint32_t access, uint32_t attributes, uint32_t share,
                     uint32_t disposition, uint32_t options, smb_file *f);
uint32_t smb2_close(smb_conn *c, const smb_tree *t, const smb_file *f);
uint32_t smb2_read(smb_conn *c, const smb_tree *t, const smb_file *f, uint64_t offset, void *buf, uint32_t len, uint32_t *done);
uint32_t smb2_write(smb_conn *c, const smb_tree *t, const smb_file *f, uint64_t offset, const void *buf, uint32_t len,
                    uint32_t *done);
/* One QUERY_DIRECTORY round; calls entry() for each name. SMB_STATUS_NO_MORE_FILES ends the listing. */
uint32_t smb2_query_directory(smb_conn *c, const smb_tree *t, const smb_file *dir, const uint16_t *pattern, int restart,
                              int (*entry)(void *ctx, const smb_dirent *e), void *ctx);
uint32_t smb2_set_info(smb_conn *c, const smb_tree *t, const smb_file *f, uint8_t info_class, const void *data, uint32_t len);
uint32_t smb2_ioctl(smb_conn *c, const smb_tree *t, const uint8_t id[16], uint32_t code, const void *in, uint32_t in_len,
                    void *out, uint32_t out_cap, uint32_t *out_len);

/* Parser of a FileDirectoryInformation buffer, exposed for the fuzzer. */
uint32_t smb2_parse_directory(const uint8_t *buf, size_t n, int (*entry)(void *ctx, const smb_dirent *e), void *ctx);
#endif
