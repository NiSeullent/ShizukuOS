#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host checks of the Wi-Fi test access point (wlan_ap_sim.py) and of the CCMP code in kernel64/nic_wlansim.c.

1. Published vectors: PBKDF2 passphrase mapping and PRF (IEEE 802.11 Annex J), AES key wrap (RFC 3394), AES-CMAC
   (RFC 4493), the P-256 SSWU map (RFC 9380 J.1.1), SAE (IEEE 802.11 J.10) and the IEEE 802.11 CCMP MPDU vector.
2. The C code between CCMP-BEGIN and CCMP-END of nic_wlansim.c, compiled for the host and compared with that vector and
   with random frames encrypted by the Python implementation.
3. A Python station against every access point in memory: authentication (open, SAE both PWE methods), association,
   4-way handshake, DHCP and ping over CCMP. Station and AP share this file's primitives, so this checks the state
   machines, not interoperability; that needs the real supplicant.
"""
import hmac
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wlan_ap_sim as S  # noqa: E402

BAD = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}".rstrip())
    if not ok:
        BAD.append(name)


def h(s):
    return bytes.fromhex(s.replace(" ", ""))


CCMP_PLAIN = h("08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33"
               "f8 ba 1a 55 d0 2f 85 ae 96 7b b6 2f b6 cd a8 eb 7e 78 a0 50")
CCMP_TK = h("c97c1f67ce371185514a8a19f2bdd52f")
CCMP_PN = 0xB5039776E70C
CCMP_OUT = h("08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33"
             "0c e7 00 20 76 97 03 b5"
             "f3 d0 a2 fe 9a 3d bf 23 42 a6 43 e4 32 46 e8 0c 3c 04 d0 19"
             "78 45 ce 0b 16 f9 76 23")


def vectors():
    for pw, ssid, want in (
            ("password", b"IEEE", "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"),
            ("ThisIsAPassword", b"ThisIsASSID", "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"),
            ("a" * 32, b"Z" * 32, "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")):
        check("PSK from passphrase (IEEE 802.11 J.4)", S.psk_from_passphrase(pw, ssid) == h(want), ssid.decode())
    for key, data, want in (
            (b"\x0b" * 20, b"Hi There",
             "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"),
            (b"Jefe", b"what do ya want for nothing?",
             "51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc")):
        check("PRF-512 (IEEE 802.11 J.3)", S.prf_sha1(key, "prefix", data, 64) == h(want))
    kek = h("000102030405060708090a0b0c0d0e0f")
    check("AES key wrap (RFC 3394 4.1)", S.aes_key_wrap(kek, h("00112233445566778899aabbccddeeff")) ==
          h("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"))
    check("AES-CMAC (RFC 4493 example 2)", S.aes_cmac(h("2b7e151628aed2a6abf7158809cf4f3c"), h("6bc1bee22e409f96e93d7e117393172a")) ==
          h("070a16b46b4d4144f79bdd9dd04a287c"))
    u = 0xAD5342C66A6DD0FF080DF1DA0EA1C04B96E0330DD89406465EEBA11582515009
    check("P-256 SSWU map (RFC 9380 J.1.1 u[0] -> Q0)", S.sswu(u) ==
          (0xAB640A12220D3FF283510FF3F4B1953D09FAD35795140B1C5D64F313967934D5,
           0xDCCB558863804A881D4FFF3455716C836CEF230E5209594DDD33D85C565B19B1))
    check("CCMP encrypt (IEEE 802.11 M.6.4)", S.ccmp_encrypt(CCMP_TK, CCMP_PLAIN, CCMP_PN) == CCMP_OUT)
    check("CCMP decrypt", S.ccmp_decrypt(CCMP_TK, CCMP_OUT) == (CCMP_PLAIN, CCMP_PN))
    check("G on curve, order R", S.on_curve(S.G) and S.ec_mul(S.R, S.G) is None)
    sae_vectors()


def sae_vectors():
    """IEEE 802.11-2020 Annex J.10 (the values hostap's module tests and the guest service's tests use)."""
    a1, a2 = h("4d3f2fffe387"), h("a5d8aa958e3c")
    s = S.Sae(S.sae_pwe_hnp(b"mekmitasdigoat", a1, a2), a1, a2, False,
              (int("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94", 16),
               int("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322", 16)))
    check("SAE hunting-and-pecking commit (J.10)", s.commit_body() == h(
        "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08"
        "243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1"))
    peer = h("1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c"
             "91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db0668703239986299" "9b511e0a1552a5fea317c2")
    check("SAE keys (J.10)", s.process_commit(peer[2:34], peer[34:98]) and
          s.kck == h("1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a") and
          s.pmk == h("4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59") and
          s.pmkid == h("8747a600eea3f9f22475df58ca1e5498"))
    pt = S.sae_pt(b"byteme", b"mekmitasdigoat", b"psk4internet")
    check("SAE hash-to-element PT (J.10)", S.pt_bytes(pt) == h(
        "b6e38c98750c684b5d17c3d8c9a4100b39931279187ca6cced5f37ef46ddfa97"
        "5687e972e50f73e3898861e7edad21bea7d5f622df88243bb804920ae8e647fa"))
    check("SAE hash-to-element PWE (J.10)", S.pt_bytes(S.sae_pwe_h2e(pt, h("00095b66ec1e"), h("000b6bd90246"))) == h(
        "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e"
        "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0"))


HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
%s
static unsigned rd(uint8_t *out) {
    unsigned n = 0, v;
    int c;
    while ((c = getchar()) == ' ' || c == '\n') { }
    while (c != EOF && c != '\n' && c != ' ') {
        ungetc(c, stdin);
        if (scanf("%%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
        c = getchar();
    }
    return n;
}
static void pr(const uint8_t *p, unsigned n) { while (n--) printf("%%02x", *p++); printf("\n"); }
int main(void) {
    static uint8_t key[64], f[4096], out[4096], back[4096];
    unsigned long long pn;
    unsigned keyid;
    while (scanf("%%llu %%u", &pn, &keyid) == 2) {
        aes128_t a;
        unsigned klen = rd(key), len = rd(f), n, m;
        (void)klen;
        aes128_init(&a, key);
        n = ccmp_encrypt(&a, f, len, pn, keyid, out);
        pr(out, n);
        m = n ? ccmp_decrypt(&a, out, n, back) : 0;
        pr(back, m);
        if (n) { out[n - 1] ^= 1; printf("%%u\n", ccmp_decrypt(&a, out, n, back)); } else printf("0\n");
    }
    return 0;
}
"""


def random_frame(rng):
    qos = rng.random() < 0.6
    kind = rng.choice(["data", "data", "mgmt"])
    fc0 = (0x88 if qos else 0x08) if kind == "data" else rng.choice([0xC0, 0xA0, 0xD0])
    fc1 = rng.choice([0x01, 0x02, 0x03 if kind == "data" else 0x00]) | rng.choice([0, 0x08, 0x10, 0x20])
    f = bytearray([fc0, fc1]) + os.urandom(20) + bytes([rng.randrange(16) << 4, rng.randrange(256)])
    if kind == "data" and (fc1 & 3) == 3:
        f += os.urandom(6)
    if kind == "data" and qos:
        f += bytes([rng.randrange(8), 0])
    return bytes(f) + os.urandom(rng.choice([0, 1, 15, 16, 17, 100, 1508]))


def kernel_ccmp():
    src = (HERE.parent / "kernel64" / "nic_wlansim.c").read_text()
    block = src[src.index("/* CCMP-BEGIN"):src.index("/* CCMP-END */")]
    with tempfile.TemporaryDirectory() as d:
        c = Path(d) / "ccmp.c"
        c.write_text(HARNESS % block)
        exe = Path(d) / "ccmp"
        subprocess.run(["gcc", "-O1", "-g", "-Wall", "-Werror", "-fsanitize=address,undefined", "-o", str(exe), str(c)], check=True)
        rng = random.Random(7)
        cases = [(CCMP_PN, 0, CCMP_TK, CCMP_PLAIN)]
        cases += [(rng.randrange(1, 1 << 48), rng.randrange(4), os.urandom(16), random_frame(rng)) for _ in range(300)]
        text = "".join(f"{pn} {kid} {key.hex()} {f.hex()}\n" for pn, kid, key, f in cases)
        out = subprocess.run([str(exe)], input=text, capture_output=True, text=True, check=True).stdout.split("\n")
    check("kernel CCMP matches the IEEE 802.11 vector", out[0] == CCMP_OUT.hex())
    enc_bad = dec_bad = tamper_bad = 0
    for i, (pn, kid, key, f) in enumerate(cases):
        enc, dec, tampered = out[3 * i], out[3 * i + 1], out[3 * i + 2]
        ref = S.ccmp_encrypt(key, f, pn, kid)
        enc_bad += enc != ref.hex()
        dec_bad += dec != (ref[:S.mac_header_len(f)] + f[S.mac_header_len(f):]).hex()
        tamper_bad += tampered != "0"
    check("kernel CCMP encrypt agrees with the Python AES-CCM", not enc_bad, f"{len(cases)} frames, {enc_bad} differ")
    check("kernel CCMP decrypt returns the plaintext", not dec_bad, f"{dec_bad} differ")
    check("kernel CCMP refuses a tampered MIC", not tamper_bad, f"{tamper_bad} accepted")


# ------------------------------------------------------------------------------------------------ in-memory station
class Loop(S.Sim):
    """The simulator without sockets: what the access points send lands in `queue`."""

    def __init__(self):
        self.queue = []
        self.events, self.counters, self.echo_replies, self.actions, self.log = [], {}, [], [], None
        self.aps = [S.AccessPoint(self, "shz-open", "0253485a0001", 2412, "open"),
                    S.AccessPoint(self, "shz-wpa2", "0253485a0002", 2437, "wpa2", "shizuku-wpa2-pass"),
                    S.AccessPoint(self, "shz-wpa3", "0253485a0003", 5180, "wpa3", "shizuku-wpa3-pass"),
                    S.AccessPoint(self, "shz-mixed", "0253485a0004", 5220, "mixed", "shizuku-mixed-pass"),
                    S.AccessPoint(self, "shz-static", "0253485a0005", 2462, "static")]

    def air_tx(self, freq, frame):
        self.queue.append(frame)


class Client:
    def __init__(self, sim, ap, akm, h2e=False, password=None, mac="02aabbccddee"):
        self.sim, self.ap, self.akm, self.h2e, self.mac = sim, ap, akm, h2e, bytes.fromhex(mac)
        self.password = password if password is not None else ap.password
        self.tk = self.gtk = None
        self.tx_pn = 0
        self.dhcp_reply = []
        self.pongs = []
        self.sae_done = False
        self.status = None

    def mgmt(self, sub, body, protect=False):
        f = S.mgmt(sub, self.ap.bssid, self.mac, self.ap.bssid, body)
        if protect:
            self.tx_pn += 1
            f = S.ccmp_encrypt(self.tk, f, self.tx_pn)
        self.ap.rx(f)

    def data(self, da, ethertype, payload):
        f = struct.pack("<BBH", 0x08, 0x01, 0) + self.ap.bssid + self.mac + da + b"\0\0" + S.LLC + struct.pack(">H", ethertype) + payload
        if self.tk:
            self.tx_pn += 1
            f = S.ccmp_encrypt(self.tk, f, self.tx_pn)
        self.ap.rx(f)

    def connect(self):
        if self.akm == S.AKM_SAE:
            pwe = S.sae_pwe_h2e(S.sae_pt(self.ap.ssid, self.password.encode()), self.mac, self.ap.bssid) if self.h2e else \
                S.sae_pwe_hnp(self.password.encode(), self.mac, self.ap.bssid)
            self.sae = S.Sae(pwe, self.mac, self.ap.bssid, self.h2e)
            self.token = b""
            self.commit()
        else:
            self.mgmt(11, struct.pack("<HHH", 0, 1, 0))
        self.pump()
        return self

    def commit(self):
        if self.h2e:
            extra = S.ie(255, bytes([93]) + self.token) if self.token else b""
            body = self.sae.commit_body() + extra
        else:
            body = self.sae.commit_body(self.token)
        self.mgmt(11, struct.pack("<HHH", 3, 1, 126 if self.h2e else 0) + body)

    def associate(self):
        ies = S.ie(0, self.ap.ssid) + S.RATES
        if self.akm:
            self.rsn = S.rsn_ie([self.akm], self.akm == S.AKM_SAE, False)
            ies += self.rsn
        self.mgmt(0, struct.pack("<HH", 0x0431, 10) + ies)

    def pump(self):
        while self.sim.queue:
            f = self.sim.queue.pop(0)
            if f[0] >> 2 & 3 == 0:
                self.rx_mgmt(f)
            else:
                self.rx_data(f)

    def rx_mgmt(self, f):
        sub, body = f[0] >> 4, f[24:]
        if sub == 11:
            alg, seq, status = struct.unpack_from("<HHH", body)
            if alg == 0:
                self.associate()
            elif seq == 1 and status == 76:
                rest = body[8:]
                self.token = rest[3:] if self.h2e else rest
                self.commit()
            elif seq == 1 and status in (0, 126):
                ok = self.sae.process_commit(body[8:40], body[40:104])
                assert ok
                self.mgmt(11, struct.pack("<HHH", 3, 2, 0) + self.sae.confirm_body())
            elif seq == 2 and status == 0:
                self.sae_done = self.sae.check_confirm(body[6:])
                if self.sae_done:
                    self.pmk = self.sae.pmk
                    self.associate()
            else:
                self.status = status
        elif sub == 1:
            self.status = struct.unpack_from("<H", body, 2)[0]
            if self.status == 0 and self.ap.mode == "static":
                self.tk, self.gtk = S.STATIC_TK, S.STATIC_GTK
        elif sub == 12:
            self.status = "deauth"

    def rx_data(self, f):
        if f[4:10] not in (self.mac, S.BROADCAST):
            return
        if f[1] & 0x40:
            key = self.gtk if f[4] & 1 else self.tk
            dec = S.ccmp_decrypt(key, f) if key else None
            if not dec:
                return
            f = dec[0]
        body = f[S.mac_header_len(f):]
        ethertype, payload = struct.unpack_from(">H", body, 6)[0], body[8:]
        if ethertype == 0x888E:
            self.eapol(payload)
        elif ethertype == 0x0800 and payload[9] == 17:
            self.dhcp_reply.append(payload[28:])
        elif ethertype == 0x0800 and payload[9] == 1:
            self.pongs.append(struct.unpack_from(">H", payload, 26)[0])

    def eapol(self, pdu):
        info = struct.unpack_from(">H", pdu, 5)[0]
        replay, anonce = pdu[9:17], pdu[17:49]

        def reply(flags, nonce, data, kck):
            body = struct.pack(">BHH", 2, flags | (info & 7), 0) + replay + nonce + bytes(32) + bytes(16) + struct.pack(">H", len(data)) + data
            out = struct.pack(">BBH", 2, 3, len(body)) + body
            return out[:81] + S.eapol_mic(self.akm, kck, out) + out[97:]

        if not info & 0x0100:                                   # message 1
            if self.akm == S.AKM_PSK:
                self.pmk = S.psk_from_passphrase(self.password, self.ap.ssid)
            self.snonce = os.urandom(32)
            self.kck, self.kek, self.ntk = S.derive_ptk(self.akm, self.pmk, self.ap.bssid, self.mac, anonce, self.snonce)
            self.data(self.ap.bssid, 0x888E, reply(0x0108, self.snonce, self.rsn, self.kck))
        else:                                                   # message 3
            zeroed = pdu[:81] + bytes(16) + pdu[97:]
            assert hmac.compare_digest(S.eapol_mic(self.akm, self.kck, zeroed), pdu[81:97])
            kd = S.aes_key_unwrap(self.kek, pdu[99:99 + struct.unpack_from(">H", pdu, 97)[0]])
            i = 0
            while i + 2 <= len(kd) and kd[i + 1]:
                if kd[i] == 221 and kd[i + 2:i + 6] == S.suite(1):
                    self.gtk = kd[i + 8:i + 2 + kd[i + 1]]
                i += 2 + kd[i + 1]
            self.data(self.ap.bssid, 0x888E, reply(0x0308, bytes(32), b"", self.kck))
            self.tk = self.ntk

    def dhcp(self, kind):
        msg = struct.pack(">BBBB4sHH", 1, 1, 6, 0, b"test", 0, 0) + bytes(16) + self.mac + bytes(10) + bytes(192) + \
            bytes.fromhex("63825363") + bytes([53, 1, kind, 255])
        udp = struct.pack(">HHHH", 68, 67, 8 + len(msg), 0) + msg
        self.data(S.BROADCAST, 0x0800, S.ipv4(bytes(4), b"\xff" * 4, 17, udp))
        self.pump()

    def ping(self, seq):
        self.data(S.GW_MAC, 0x0800, S.ipv4(S.LEASE_IP, S.GW_IP, 1, S.icmp_echo(8, 7, seq, b"x" * 32)))
        self.pump()


def stations():
    cases = [("open", 0, 0, False), ("WPA2-PSK", 1, S.AKM_PSK, False), ("WPA3-SAE hunting-and-pecking", 2, S.AKM_SAE, False),
             ("WPA3-SAE hash-to-element", 2, S.AKM_SAE, True), ("transition with PSK", 3, S.AKM_PSK, False),
             ("transition with SAE", 3, S.AKM_SAE, True), ("static keys", 4, 0, False)]
    for name, index, akm, h2e in cases:
        for clogging in (False, True) if akm == S.AKM_SAE else (False,):
            sim = Loop()
            ap = sim.aps[index]
            ap.anti_clogging = clogging
            c = Client(sim, ap, akm, h2e).connect()
            c.dhcp(1)
            c.dhcp(3)
            c.ping(1)
            label = name + (" + anti-clogging token" if clogging else "")
            keyed = bool(akm) or ap.mode == "static"
            check(f"station: {label}", c.status == 0 and len(c.dhcp_reply) == 2 and c.pongs == [1] and
                  (not akm or (ap.stations[c.mac].keys and c.gtk == ap.gtk)) and
                  (not keyed or sim.counters.get("ccmp_rx", 0) >= 3), f"status {c.status} pongs {c.pongs}")
    for name, index, akm in (("WPA2 wrong passphrase", 1, S.AKM_PSK), ("SAE wrong password", 2, S.AKM_SAE)):
        sim = Loop()
        c = Client(sim, sim.aps[index], akm, password="not the password").connect()
        check(f"station: {name} is refused", not c.tk and (sim.has("mic_failure") or sim.has("sae_confirm_failed")))


def main():
    vectors()
    kernel_ccmp()
    stations()
    print(f"{'FAIL' if BAD else 'PASS'}: {len(BAD)} failure(s)")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
