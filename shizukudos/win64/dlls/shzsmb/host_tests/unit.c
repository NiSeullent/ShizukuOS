/* SPDX-License-Identifier: GPL-2.0-only
 * Known-answer and negative tests: MD4 (RFC 1320), AES-CMAC (RFC 4493), NTLMv2 (MS-NLMP 4.2.4), SPNEGO, parsers. */
#include "platform.h"
#include "../smb_crypto.h"
#include "../ntlm.h"
#include "../smb2.h"
#include "../srvsvc.h"

static int fails, checks;
#define CHECK(c, what) do { ++checks; if (!(c)) { ++fails; printf("FAIL %s (line %d)\n", what, __LINE__); } } while (0)

static int hex_is(const uint8_t *p, const char *hex)
{
    size_t i;
    for (i = 0; hex[2 * i]; ++i) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        if (p[i] != v) return 0;
    }
    return 1;
}

static const uint8_t challenge[] = {
    'N','T','L','M','S','S','P',0, 2,0,0,0, 0x0c,0,0x0c,0, 0x38,0,0,0, 0x33,0x82,0x8a,0xe2,
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef, 0,0,0,0,0,0,0,0, 0x24,0,0x24,0, 0x44,0,0,0,
    6,0,0x70,0x17,0,0,0,0x0f, 'S',0,'e',0,'r',0,'v',0,'e',0,'r',0,
    2,0,0x0c,0,'D',0,'o',0,'m',0,'a',0,'i',0,'n',0, 1,0,0x0c,0,'S',0,'e',0,'r',0,'v',0,'e',0,'r',0, 0,0,0,0 };

static unsigned shares_seen;
static void count_share(void *ctx, const smb_share_info *s) { (void)ctx; (void)s; ++shares_seen; }
static unsigned entries;
static int count_entry(void *ctx, const smb_dirent *e) { (void)ctx; (void)e; ++entries; return 0; }

int main(void)
{
    uint8_t d[64], key[16], session[16], *msg = 0, *w = 0;
    size_t len = 0, wl = 0, tl;
    const uint8_t *tok;
    ntlm_auth_in in;
    int i, kx = 0;

    smbc_md4("", 0, d); CHECK(hex_is(d, "31d6cfe0d16ae931b73c59d7e0c089c0"), "MD4 empty");
    smbc_md4("abc", 3, d); CHECK(hex_is(d, "a448017aaf21d8525fc10ae87aa6729d"), "MD4 abc");
    smbc_md4("12345678901234567890123456789012345678901234567890123456789012345678901234567890", 80, d);
    CHECK(hex_is(d, "e33b4ddc9c38f2199c3e7b164fcc0536"), "MD4 80 digits");
    {
        static const uint8_t k[16] = { 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c };
        static const uint8_t m[16] = { 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a };
        CHECK(!smbc_aes_cmac(k, m, 16, d) && hex_is(d, "070a16b46b4d4144f79bdd9dd04a287c"), "AES-CMAC RFC 4493 example 2");
    }

    CHECK(!ntlm_ntowfv2(u16("Password"), u16("USER"), u16("Domain"), key), "NTOWFv2 runs");
    CHECK(hex_is(key, "0c868a403bfd7a93a3001ef22ef02e3f"), "NTOWFv2 value");
    memset(&in, 0, sizeof in);
    in.user = u16("User"); in.domain = u16("Domain"); in.workstation = u16("COMPUTER"); in.ntowf = key;
    memset(in.client_challenge, 0xaa, 8); memset(in.random_session_key, 0x55, 16);
    CHECK(!ntlm_authenticate(challenge, sizeof challenge, &in, &msg, &len, session, &kx), "authenticate builds");
    if (msg) {
        const size_t lm = smb_le32(msg + 16), nt = smb_le32(msg + 24), sk = smb_le32(msg + 56);
        uint8_t base[16];
        smb_blob p = { msg + nt, 16 };
        CHECK(hex_is(msg + lm, "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"), "LMv2 response");
        CHECK(hex_is(msg + nt, "68cd0ab851e51c96aabc927bebef6a1c"), "NTProofStr");
        smbc_hmac_md5(key, &p, 1, base);
        CHECK(hex_is(base, "8de40ccadbc14a82f15cb0ad0de95ca3"), "SessionBaseKey");
        CHECK(hex_is(msg + sk, "c5dad2544fc9799094ce1ce90bc9d03e"), "EncryptedRandomSessionKey");
        CHECK(!memcmp(session, in.random_session_key, 16), "ExportedSessionKey");
        {
            uint8_t sk1[16], sk2[16], mic[16];
            CHECK(kx && !ntlm_client_keys(session, sk1, sk2), "client keys");
            CHECK(hex_is(sk1, "4788dc861b4782f35d43fd98fe1a2d39"), "SIGNKEY (4.2.4)");
            CHECK(hex_is(sk2, "59f600973cc4960a25480a7c196e4c58"), "SEALKEY (4.2.4)");
            CHECK(!ntlm_mech_list_mic(session, 1, mic) && mic[0] == 1 && !smb_le32(mic + 12), "mechListMIC shape");
        }
        free(msg);
    }
    /* refuse NTLMv1 / LM and truncated challenges */
    {
        uint8_t bad[sizeof challenge];
        memcpy(bad, challenge, sizeof bad);
        bad[22] &= ~0x08;                                    /* no extended session security */
        CHECK(ntlm_authenticate(bad, sizeof bad, &in, &msg, &len, session, &kx), "NTLMv1-only server refused");
        for (i = 0; i < (int)sizeof challenge; ++i) {
            uint8_t *t = (uint8_t *)malloc(i ? (size_t)i : 1);
            memcpy(t, challenge, (size_t)i);
            msg = 0;
            if (!ntlm_authenticate(t, (size_t)i, &in, &msg, &len, session, &kx)) { CHECK(0, "truncated challenge accepted"); free(msg); }
            free(t);
        }
    }
    CHECK(!spnego_wrap(1, ntlm_negotiate_message, 40, 0, &w, &wl) && w[0] == 0x60, "NegTokenInit");
    free(w);
    CHECK(!spnego_wrap(0, challenge, sizeof challenge, challenge, &w, &wl) && !spnego_unwrap(w, wl, &tok, &tl) && tl == sizeof challenge &&
          !memcmp(tok, challenge, tl), "SPNEGO round trip");
    free(w);
    CHECK(spnego_unwrap((const uint8_t *)"\xa1\x84\xff\xff\xff\xff", 6, &tok, &tl), "oversized DER length refused");

    {   /* directory entries: a separator in a server supplied name is refused */
        uint8_t e[80];
        memset(e, 0, sizeof e);
        smb_p32(e + 60, 8);
        smb_p16(e + 64, '.'); smb_p16(e + 66, '.'); smb_p16(e + 68, '\\'); smb_p16(e + 70, 'x');
        CHECK(smb2_parse_directory(e, sizeof e, count_entry, 0) == SMB_E_PROTOCOL && !entries, "name with backslash refused");
        smb_p16(e + 68, 'y');
        CHECK(smb2_parse_directory(e, sizeof e, count_entry, 0) == SMB_OK && entries == 1, "plain entry parsed");
        smb_p32(e, 8);
        CHECK(smb2_parse_directory(e, sizeof e, count_entry, 0) == SMB_E_PROTOCOL, "overlapping next offset refused");
        smb_p32(e, 0xffffff00u);
        CHECK(smb2_parse_directory(e, sizeof e, count_entry, 0) == SMB_E_PROTOCOL, "next offset outside refused");
    }
    {   /* share list: absurd count */
        uint8_t s[20];
        memset(s, 0, sizeof s);
        smb_p32(s, 1); smb_p32(s + 4, 1); smb_p32(s + 8, 1); smb_p32(s + 12, 0x7fffffffu); smb_p32(s + 16, 1);
        CHECK(srvsvc_parse(s, sizeof s, count_share, 0) != SMB_OK && !shares_seen, "huge share count refused");
    }
    printf("unit: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
