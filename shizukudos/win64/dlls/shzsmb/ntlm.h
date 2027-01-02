/* SPDX-License-Identifier: GPL-2.0-only
 * NTLMv2 client (MS-NLMP) and the little SPNEGO (RFC 4178) that SMB session setup wraps it in. No LM and no NTLMv1.
 */
#ifndef NTLM_H
#define NTLM_H
#include "smb_port.h"

/* NTOWFv2 = HMAC_MD5(MD4(UNICODE(password)), UNICODE(Uppercase(user) || domain)) (MS-NLMP 3.3.2) */
int ntlm_ntowfv2(const uint16_t *password, const uint16_t *user_upper, const uint16_t *domain, uint8_t out[16]);

extern const uint8_t ntlm_negotiate_message[40];

typedef struct {
    const uint16_t *user, *domain, *workstation;
    const uint16_t *target_name;          /* "cifs/server", or 0 */
    const uint8_t *ntowf;                 /* 16 bytes; 0 = anonymous logon */
    uint8_t client_challenge[8];
    uint8_t random_session_key[16];
    uint64_t filetime;                    /* used when the server sends no timestamp */
} ntlm_auth_in;

/* Builds the AUTHENTICATE_MESSAGE answering `challenge`. *out is smb_alloc'd. session_key: ExportedSessionKey.
 * 0 on success, -1 on a malformed or unacceptable challenge. */
int ntlm_authenticate(const uint8_t *challenge, size_t challenge_len, const ntlm_auth_in *in, uint8_t **out, size_t *out_len,
                      uint8_t session_key[16], int *key_exchange);

/* client-to-server signing and sealing keys (MS-NLMP 3.4.5.2, 3.4.5.3; 128-bit) */
int ntlm_client_keys(const uint8_t session_key[16], uint8_t sign_key[16], uint8_t seal_key[16]);
/* SPNEGO mechListMIC: the NTLM signature (3.4.4.2, sequence number 0) over our one-entry mechanism list */
int ntlm_mech_list_mic(const uint8_t session_key[16], int key_exchange, uint8_t mic[16]);

/* SPNEGO: wrap a NTLM token in NegTokenInit (first leg) or NegTokenResp (with the mechListMIC if given); *out is smb_alloc'd. */
int spnego_wrap(int first, const uint8_t *token, size_t len, const uint8_t *mic, uint8_t **out, size_t *out_len);
/* Finds the NTLM token inside a server blob (NegTokenResp or raw NTLMSSP); 0 on success. */
int spnego_unwrap(const uint8_t *blob, size_t len, const uint8_t **token, size_t *token_len);
#endif
