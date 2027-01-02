    /* MS-NLMP 4.2.4 (NTLMv2): user "User", domain "Domain", password "Password". */
    static const BYTE ntowf[16] = { 0x0c, 0x86, 0x8a, 0x40, 0x3b, 0xfd, 0x7a, 0x93, 0xa3, 0x00, 0x1e, 0xf2, 0x2e, 0xf0, 0x2e, 0x3f };
    static const BYTE proof[16] = { 0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c };
    static const BYTE sealed[16] = { 0xc5, 0xda, 0xd2, 0x54, 0x4f, 0xc9, 0x79, 0x90, 0x94, 0xce, 0x1c, 0xe9, 0x0b, 0xc9, 0xd0, 0x3e };
    static const BYTE challenge[] = {
        'N', 'T', 'L', 'M', 'S', 'S', 'P', 0, 2, 0, 0, 0, 0x0c, 0, 0x0c, 0, 0x38, 0, 0, 0, 0x33, 0x82, 0x8a, 0xe2,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0x24, 0, 0x24, 0, 0x44, 0, 0, 0,
        6, 0, 0x70, 0x17, 0, 0, 0, 0x0f, 'S', 0, 'e', 0, 'r', 0, 'v', 0, 'e', 0, 'r', 0,
        2, 0, 0x0c, 0, 'D', 0, 'o', 0, 'm', 0, 'a', 0, 'i', 0, 'n', 0, 1, 0, 0x0c, 0, 'S', 0, 'e', 0, 'r', 0, 'v', 0, 'e', 0,
        'r', 0, 0, 0, 0, 0 };
    ntlm_auth_in in;
    BYTE key[16], session[16], *msg = 0;
    size_t len = 0;
    DWORD ok = 0;
    int kx = 0;
    /* 3.4.5 key derivation, values of 4.2.4 */
    static const BYTE sign_key[16] = { 0x47, 0x88, 0xdc, 0x86, 0x1b, 0x47, 0x82, 0xf3, 0x5d, 0x43, 0xfd, 0x98, 0xfe, 0x1a, 0x2d, 0x39 };
    static const BYTE seal_key[16] = { 0x59, 0xf6, 0x00, 0x97, 0x3c, 0xc4, 0x96, 0x0a, 0x25, 0x48, 0x0a, 0x7c, 0x19, 0x6e, 0x4c, 0x58 };
    BYTE k1[16], k2[16];
    if (ntlm_ntowfv2((const uint16_t *)L"Password", (const uint16_t *)L"USER", (const uint16_t *)L"Domain", key) ||
        memcmp(key, ntowf, 16)) return 1;
    memset(&in, 0, sizeof in);
    in.user = (const uint16_t *)L"User";
    in.domain = (const uint16_t *)L"Domain";
    in.workstation = (const uint16_t *)L"COMPUTER";
    in.ntowf = key;
    memset(in.client_challenge, 0xaa, 8);
    memset(in.random_session_key, 0x55, 16);
    if (ntlm_authenticate(challenge, sizeof challenge, &in, &msg, &len, session, &kx)) return 2;
    {
        const size_t nt = smb_le32(msg + 24), sk = smb_le32(msg + 56);
        if (memcmp(msg + nt, proof, 16)) ok = 3;
        else if (memcmp(msg + sk, sealed, 16)) ok = 4;
        else if (memcmp(session, in.random_session_key, 16)) ok = 5;
    }
    smb_free(msg);
    if (!ok && (!kx || ntlm_client_keys(session, k1, k2) || memcmp(k1, sign_key, 16) || memcmp(k2, seal_key, 16))) ok = 6;
    return ok;
