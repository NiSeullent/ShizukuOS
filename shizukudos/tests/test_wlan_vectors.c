/* SPDX-License-Identifier: GPL-2.0-only
 * Known-answer tests of shzwlan's primitives against published vectors (host build; run by run_wlan_host.py).
 *  - PSK: IEEE 802.11 Annex J.4.2 (PBKDF2)
 *  - PRF: IEEE 802.11 Annex J.3.2
 *  - PTK: IEEE 802.11 CCMP pairwise key derivation example (as used by hostap's module tests)
 *  - SAE group 19 hunting-and-pecking: IEEE 802.11 Annex J.10 (as used by hostap's module tests)
 *  - SAE group 19 hash-to-element PT and PWE: IEEE 802.11 Annex J.10
 *  - AES key wrap: RFC 3394 4.1;  AES-CMAC: RFC 4493 4 */
#include <stdio.h>
#include <stdlib.h>
#include "wlan_sae.h"
#include "wlan_wpa.h"

static int failed, passed;

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = 0;
    while (*s) {
        unsigned v;
        if (*s == ' ') { ++s; continue; }
        if (sscanf(s, "%2x", &v) != 1) abort();
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static void check(const char *name, const uint8_t *got, const char *hex)
{
    uint8_t want[512];
    const size_t n = unhex(hex, want);
    if (!memcmp(got, want, n)) { ++passed; printf("PASS %s\n", name); return; }
    ++failed;
    printf("FAIL %s\n  got  ", name);
    for (size_t i = 0; i < n; ++i) printf("%02x", got[i]);
    printf("\n  want %s\n", hex);
}

static void expect(const char *name, int ok)
{
    if (ok) { ++passed; printf("PASS %s\n", name); }
    else { ++failed; printf("FAIL %s\n", name); }
}

static int rng(void *ctx, unsigned char *p, size_t n)
{
    FILE *f = fopen("/dev/urandom", "rb");
    (void)ctx;
    if (!f) return -1;
    const size_t got = fread(p, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

int main(void)
{
    uint8_t out[512], a[512], b[512], key[64], data[128];

    wl_psk_from_passphrase("password", (const uint8_t *)"IEEE", 4, out);
    check("PSK password/IEEE", out, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
    wl_psk_from_passphrase("ThisIsAPassword", (const uint8_t *)"ThisIsASSID", 11, out);
    check("PSK ThisIsAPassword/ThisIsASSID", out, "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af");
    wl_psk_from_passphrase("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", (const uint8_t *)"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", 32, out);
    check("PSK 32 a / 32 Z", out, "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62");

    memset(key, 0x0b, 20);
    wl_prf_sha1(key, 20, "prefix", (const uint8_t *)"Hi There", 8, out, 64);
    check("PRF-SHA1 case 1", out, "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee"
                                  "75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a");
    wl_prf_sha1((const uint8_t *)"Jefe", 4, "prefix", (const uint8_t *)"what do ya want for nothing?", 28, out, 64);
    check("PRF-SHA1 case 2", out, "51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009"
                                  "a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc");

    {
        wl_ptk ptk;
        uint8_t pmk[32], aa[6], spa[6], an[32], sn[32];
        unhex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af", pmk);
        unhex("a0a1a1a3a4a5", aa);
        unhex("b0b1b2b3b4b5", spa);
        unhex("e0e1e2e3e4e5e6e7e8e9f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405", an);
        unhex("c0c1c2c3c4c5c6c7c8c9d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5", sn);
        wl_wpa_derive_ptk(WL_AKM_PSK, pmk, aa, spa, an, sn, &ptk);
        check("PTK KCK", ptk.kck, "379f9852d0199236b94e407ce4c00ec8");
        check("PTK KEK", ptk.kek, "47c9edc01c2c6e5b4910caddfb3e51a7");
        check("PTK TK", ptk.tk, "b2360c79e9710fdd58bea93deaf06599");
    }

    unhex("000102030405060708090a0b0c0d0e0f", key);
    unhex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", data);
    expect("AES key unwrap accepts RFC 3394", !wl_aes_unwrap(key, data, 24, out));
    check("AES key unwrap RFC 3394 4.1", out, "00112233445566778899aabbccddeeff");
    data[3] ^= 1;
    expect("AES key unwrap rejects a damaged block", wl_aes_unwrap(key, data, 24, out) != 0);

    unhex("2b7e151628aed2a6abf7158809cf4f3c", key);
    wl_aes_cmac(key, data, 0, out);
    check("AES-CMAC empty", out, "bb1d6929e95937287fa37d129b756746");
    unhex("6bc1bee22e409f96e93d7e117393172a", data);
    wl_aes_cmac(key, data, 16, out);
    check("AES-CMAC one block", out, "070a16b46b4d4144f79bdd9dd04a287c");

    {   /* SAE, hunting and pecking */
        wl_sae s;
        uint8_t a1[6], a2[6], rnd[32], mask[32], commit[SAE_COMMIT_MAX], peer[160];
        size_t n, pn;
        unhex("4d3f2fffe387", a1);
        unhex("a5d8aa958e3c", a2);
        unhex("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94", rnd);
        unhex("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322", mask);
        wl_sae_init(&s, rng, 0);
        expect("SAE H&P password element", !wl_sae_start(&s, 0, (const uint8_t *)"x", 1, "mekmitasdigoat", 0, a1, a2));
        expect("SAE fixed commit values", !wl_sae_set_commit_values(&s, rnd, mask));
        n = wl_sae_write_commit(&s, 0, 0, commit, sizeof commit);
        expect("SAE commit length", n == 98);
        check("SAE H&P commit", commit,
              "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08"
              "243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1");
        pn = unhex("1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c"
                   "91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db0668703239986299 9b511e0a1552a5fea317c2",
                   peer);
        expect("SAE peer commit accepted", !wl_sae_process_commit(&s, peer, pn));
        check("SAE KCK", s.kck, "1e733f6d9bd5325628730433 8831b09a39406d121017073a5c30db36f36cb81a");
        check("SAE PMK", s.pmk, "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59");
        check("SAE PMKID", s.pmkid, "8747a600eea3f9f22475df58ca1e5498");
        {   /* reflection and off-curve elements are refused */
            uint8_t refl[98];
            memcpy(refl, commit, 98);
            expect("SAE refuses its own commit reflected", wl_sae_process_commit(&s, refl, 98) != 0);
            peer[97] ^= 1;
            expect("SAE refuses a point off the curve", wl_sae_process_commit(&s, peer, pn) != 0);
        }
        wl_sae_free(&s);
    }
    {   /* SAE, hash to element */
        uint8_t xy[64], a1[6], a2[6];
        wl_sae s;
        expect("SAE H2E PT", !wl_sae_pt((const uint8_t *)"byteme", 6, "mekmitasdigoat", "psk4internet", xy, rng, 0));
        check("SAE H2E PT.x", xy, "b6e38c98750c684b5d17c3d8c9a4100b39931279187ca6cced5f37ef46ddfa97");
        check("SAE H2E PT.y", xy + 32, "5687e972e50f73e3898861e7edad21bea7d5f622df88243bb804920ae8e647fa");
        unhex("00095b66ec1e", a1);
        unhex("000b6bd90246", a2);
        wl_sae_init(&s, rng, 0);
        expect("SAE H2E password element",
               !wl_sae_start(&s, 1, (const uint8_t *)"byteme", 6, "mekmitasdigoat", "psk4internet", a1, a2));
        expect("SAE H2E PWE export", !wl_sae_export_pwe(&s, xy));
        check("SAE H2E PWE.x", xy, "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e");
        check("SAE H2E PWE.y", xy + 32, "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0");
        wl_sae_free(&s);
    }
    (void)a; (void)b;
    printf("wlan vectors: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
