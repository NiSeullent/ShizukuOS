/* SPDX-License-Identifier: GPL-2.0-only
 * Trust anchors of the Schannel package:
 *   - the public Mozilla roots compiled in from win64/data/ca-roots/cacert.pem (tools/mbedtls.py), and
 *   - the certificates of the Windows ROOT system stores (current user and local machine), read through crypt32.dll, so
 *     that a root installed with the CryptoAPI (an enterprise or test CA) is trusted as it is on Windows. crypt32 is
 *     loaded on demand; a system without it has the bundled roots only.
 * The stores add trust; removing a bundled public root from a store does not distrust it, and the Disallowed store is
 * not consulted.
 */
#include "nt.h"
#include <wincrypt.h>
#include "tls_internal.h"

extern const unsigned char shz_ca_der[];
extern const unsigned int shz_ca_len[];
extern const unsigned int shz_ca_count;

typedef HCERTSTORE (WINAPI *open_store_fn)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
typedef PCCERT_CONTEXT (WINAPI *enum_certs_fn)(HCERTSTORE, PCCERT_CONTEXT);
typedef BOOL (WINAPI *close_store_fn)(HCERTSTORE, DWORD);

static int add_system_roots(mbedtls_x509_crt *chain)
{
    static const DWORD locations[] = { CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE };
    HMODULE crypt32 = LoadLibraryW(L"crypt32.dll");
    open_store_fn open_store;
    enum_certs_fn enum_certs;
    close_store_fn close_store;
    int added = 0;
    unsigned i;
    if (!crypt32) return 0;
    open_store = (open_store_fn)(void *)GetProcAddress(crypt32, "CertOpenStore");
    enum_certs = (enum_certs_fn)(void *)GetProcAddress(crypt32, "CertEnumCertificatesInStore");
    close_store = (close_store_fn)(void *)GetProcAddress(crypt32, "CertCloseStore");
    if (!open_store || !enum_certs || !close_store) return 0;
    for (i = 0; i < 2; ++i) {
        HCERTSTORE store = open_store(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                      locations[i] | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, L"ROOT");
        PCCERT_CONTEXT cert = 0;
        if (!store) continue;
        while ((cert = enum_certs(store, cert)))        /* the enumeration frees the previous context */
            if (!mbedtls_x509_crt_parse_der(chain, cert->pbCertEncoded, cert->cbCertEncoded)) ++added;
        close_store(store, 0);
    }
    return added;                                       /* crypt32 stays loaded: it is a system DLL */
}

int shz_tls_load_trust(mbedtls_x509_crt *chain)
{
    const unsigned char *p = shz_ca_der;
    int added = 0;
    unsigned i;
    for (i = 0; i < shz_ca_count; ++i) {                /* a root the library cannot parse is left out, never guessed */
        if (!mbedtls_x509_crt_parse_der_nocopy(chain, p, shz_ca_len[i])) ++added;
        p += shz_ca_len[i];
    }
    return added + add_system_roots(chain);
}
