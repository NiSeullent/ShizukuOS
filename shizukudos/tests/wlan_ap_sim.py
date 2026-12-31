#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host access point simulator for Kernel64's test radio (kernel64/nic_wlansim.c, boot flag shz.wlansim).

The guest's "radio" is an emulated Ethernet controller whose QEMU dgram netdev ends here; 802.11 frames travel in
EtherType 0x88B5 frames (transport header: see nic_wlansim.c). Behind the access points sits a tiny network:
gateway 192.168.77.1 with ARP, DHCP, ICMP echo and a UDP command port (7777).

Access points:
  shz-open    2412 MHz  open
  shz-wpa2    2437 MHz  WPA2-PSK (CCMP, HMAC-SHA1)          passphrase shizuku-wpa2-pass
  shz-wpa3    5180 MHz  WPA3-SAE group 19, PMF required      password   shizuku-wpa3-pass
  shz-mixed   5220 MHz  WPA2-PSK + WPA3-SAE, PMF capable     passphrase shizuku-mixed-pass
  shz-static  2462 MHz  TEST ONLY: CCMP with fixed keys and no handshake (exercises the kernel's CCMP path)

Cryptographic primitives come from the `cryptography` package; test_wlan_ap_sim.py checks this file's derivations
against published vectors. Nothing here is meant to be a secure access point.

Stand-alone use (run_k64_wlan.py starts it by itself):
  python3 wlan_ap_sim.py --listen 20101 --peer 20102
with the guest started with
  -netdev dgram,id=air,local.type=inet,local.host=127.0.0.1,local.port=20102,remote.type=inet,remote.host=127.0.0.1,remote.port=20101
  -device virtio-net-pci,netdev=air,mac=52:54:00:77:00:02   -append "shz.wlansim"
"""
import argparse
import hashlib
import hmac
import os
import select
import socket
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

SIM_ETHERTYPE = 0x88B5
SIM_CHUNK = 1488
SIM_FRAME, SIM_TUNE, SIM_HELLO, SIM_DROP_LINK = 1, 2, 3, 4
BROADCAST = b"\xff" * 6
LLC = bytes.fromhex("aaaa03000000")
GW_MAC = bytes.fromhex("0253485aff01")
GW_IP = bytes([192, 168, 77, 1])
LEASE_IP = bytes([192, 168, 77, 50])
CMD_PORT = 7777
STATIC_TK = bytes(range(0x10, 0x20))
STATIC_GTK = bytes(range(0x20, 0x30))
AKM_PSK, AKM_PSK_SHA256, AKM_SAE = 2, 6, 8


# ------------------------------------------------------------------------------------------------ key derivation
def psk_from_passphrase(passphrase, ssid):
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid, 4096, 32)


def prf_sha1(key, label, data, length):
    out, i = b"", 0
    while len(out) < length:
        out += hmac.new(key, label.encode() + b"\0" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:length]


def kdf_sha256(key, label, context, bits):
    """IEEE 802.11 12.7.1.6.2."""
    out, i = b"", 1
    while len(out) < (bits + 7) // 8:
        out += hmac.new(key, struct.pack("<H", i) + label.encode() + context + struct.pack("<H", bits), hashlib.sha256).digest()
        i += 1
    return out[:(bits + 7) // 8]


def derive_ptk(akm, pmk, aa, spa, anonce, snonce):
    data = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    if akm == AKM_PSK:
        ptk = prf_sha1(pmk, "Pairwise key expansion", data, 48)
    else:
        ptk = kdf_sha256(pmk, "Pairwise key expansion", data, 384)
    return ptk[:16], ptk[16:32], ptk[32:48]             # KCK, KEK, TK


def aes_cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def eapol_mic(akm, kck, pdu):
    if akm == AKM_PSK:
        return hmac.new(kck, pdu, hashlib.sha1).digest()[:16]
    return aes_cmac(kck, pdu)


# ------------------------------------------------------------------------------------------------ CCMP
def mac_header_len(f):
    n = 24
    if (f[0] & 0x0C) == 0x08:
        if (f[1] & 3) == 3:
            n += 6
        if f[0] & 0x80:
            n += 6 if f[1] & 0x80 else 2
    elif f[1] & 0x80:
        n += 4
    return n


def ccmp_aad_nonce(f, pn):
    data = (f[0] & 0x0C) == 0x08
    a4 = data and (f[1] & 3) == 3
    qos = data and bool(f[0] & 0x80)
    qc = f[30 if a4 else 24] & 0x0F if qos else 0
    aad = bytes([f[0] & 0x8F if data else f[0], (f[1] & (0x47 if qos else 0xC7)) | 0x40]) + bytes(f[4:22]) + bytes([f[22] & 0x0F, 0])
    if a4:
        aad += bytes(f[24:30])
    if qos:
        aad += bytes([qc, 0])
    nonce = bytes([qc | (0 if data else 0x10)]) + bytes(f[10:16]) + pn.to_bytes(6, "big")
    return aad, nonce


def ccmp_encrypt(key, frame, pn, keyid=0):
    hlen = mac_header_len(frame)
    hdr = bytearray(frame[:hlen])
    hdr[1] |= 0x40
    p = pn.to_bytes(6, "little")
    ccmp_hdr = bytes([p[0], p[1], 0, 0x20 | keyid << 6, p[2], p[3], p[4], p[5]])
    aad, nonce = ccmp_aad_nonce(hdr, pn)
    return bytes(hdr) + ccmp_hdr + AESCCM(key, tag_length=8).encrypt(nonce, bytes(frame[hlen:]), aad)


def ccmp_parse(frame):
    hlen = mac_header_len(frame)
    if len(frame) < hlen + 16 or not frame[hlen + 3] & 0x20:
        return None
    h = frame[hlen:hlen + 8]
    return int.from_bytes(bytes([h[0], h[1], h[4], h[5], h[6], h[7]]), "little"), h[3] >> 6


def ccmp_decrypt(key, frame):
    """(plaintext frame with its MAC header, pn) or None."""
    info = ccmp_parse(frame)
    if not info:
        return None
    hlen = mac_header_len(frame)
    aad, nonce = ccmp_aad_nonce(frame, info[0])
    try:
        body = AESCCM(key, tag_length=8).decrypt(nonce, bytes(frame[hlen + 8:]), aad)
    except Exception:
        return None
    return bytes(frame[:hlen]) + body, info[0]


# ------------------------------------------------------------------------------------------------ SAE, group 19 (P-256)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
R = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = (3 * a[0] * a[0] + A) * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def ec_mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = ec_add(out, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return out


def on_curve(pt):
    return 0 <= pt[0] < P and 0 <= pt[1] < P and (pt[1] * pt[1] - (pt[0] ** 3 + A * pt[0] + B)) % P == 0


def is_square(v):
    return v % P == 0 or pow(v, (P - 1) // 2, P) == 1


def sqrt_p(v):
    return pow(v, (P + 1) // 4, P)


def b32(v):
    return v.to_bytes(32, "big")


def pt_bytes(pt):
    return b32(pt[0]) + b32(pt[1])


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def sae_pwe_hnp(password, mac1, mac2):
    """Hunting-and-pecking PWE (IEEE 802.11-2020 12.4.4.2.2)."""
    salt = max(mac1, mac2) + min(mac1, mac2)
    found = None
    for counter in range(1, 256):
        seed = hmac256(salt, password + bytes([counter]))
        value = int.from_bytes(kdf_sha256(seed, "SAE Hunting and Pecking", b32(P), 256), "big")
        if value < P and found is None:
            rhs = (value ** 3 + A * value + B) % P
            if is_square(rhs):
                y = sqrt_p(rhs)
                if (y & 1) != (seed[-1] & 1):
                    y = P - y
                found = (value, y)
        if found and counter >= 40:
            break
    return found


def sswu(u):
    """Simplified SWU map for P-256 with z = -10 (IEEE 802.11-2020 12.4.4.2.3, RFC 9380 6.6.2)."""
    z = P - 10
    m = (z * z * pow(u, 4, P) + z * u * u) % P
    t = 0 if m == 0 else pow(m, -1, P)
    if m == 0:
        x1 = B * pow(z * A, -1, P) % P
    else:
        x1 = (-B) * pow(A, -1, P) * (1 + t) % P
    gx1 = (x1 ** 3 + A * x1 + B) % P
    if is_square(gx1):
        x, y = x1, sqrt_p(gx1)
    else:
        x = z * u * u * x1 % P
        y = sqrt_p((x ** 3 + A * x + B) % P)
    if (u & 1) != (y & 1):
        y = P - y
    return x, y


def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


def sae_pt(ssid, password, identifier=b""):
    seed = hmac256(ssid, password + identifier)                     # HKDF-Extract
    pts = []
    for label in (b"SAE Hash to Element u1 P1", b"SAE Hash to Element u2 P2"):
        pts.append(sswu(int.from_bytes(hkdf_expand(seed, label, 48), "big") % P))
    return ec_add(pts[0], pts[1])


def sae_pwe_h2e(pt, mac1, mac2):
    val = int.from_bytes(hmac256(bytes(32), max(mac1, mac2) + min(mac1, mac2)), "big") % (R - 1) + 1
    return ec_mul(val, pt)


class Sae:
    """One side of an SAE exchange."""

    def __init__(self, pwe, own_mac, peer_mac, h2e, fixed=None):
        """fixed = (rand, mask) reproduces a published exchange; otherwise both are random."""
        self.pwe, self.own, self.peer, self.h2e = pwe, own_mac, peer_mac, h2e
        while True:
            self.rand = fixed[0] if fixed else int.from_bytes(os.urandom(32), "big") % R
            mask = fixed[1] if fixed else int.from_bytes(os.urandom(32), "big") % R
            self.scalar = (self.rand + mask) % R
            if self.rand > 1 and mask > 1 and self.scalar > 1:
                break
        m = ec_mul(mask, pwe)
        self.element = (m[0], (P - m[1]) % P)
        self.send_confirm = 1
        self.kck = self.pmk = self.pmkid = self.peer_scalar = self.peer_element = None

    def commit_body(self, token=b""):
        return struct.pack("<H", 19) + token + b32(self.scalar) + pt_bytes(self.element)

    def process_commit(self, scalar_bytes, element_bytes, rejected=b""):
        scalar = int.from_bytes(scalar_bytes, "big")
        element = (int.from_bytes(element_bytes[:32], "big"), int.from_bytes(element_bytes[32:64], "big"))
        if not (1 < scalar < R) or not on_curve(element):
            return False
        if scalar == self.scalar and element == self.element:
            return False                                                # reflection
        k = ec_mul(self.rand, ec_add(ec_mul(scalar, self.pwe), element))
        if k is None:
            return False
        keyseed = hmac256(rejected if rejected else bytes(32), b32(k[0]))
        context = b32((self.scalar + scalar) % R)
        keys = kdf_sha256(keyseed, "SAE KCK and PMK", context, 512)
        self.kck, self.pmk, self.pmkid = keys[:32], keys[32:64], context[:16]
        self.peer_scalar, self.peer_element = scalar, element
        return True

    def confirm_value(self, send_confirm, s1, e1, s2, e2):
        return hmac256(self.kck, struct.pack("<H", send_confirm) + b32(s1) + pt_bytes(e1) + b32(s2) + pt_bytes(e2))

    def confirm_body(self):
        return struct.pack("<H", self.send_confirm) + self.confirm_value(
            self.send_confirm, self.scalar, self.element, self.peer_scalar, self.peer_element)

    def check_confirm(self, body):
        if self.kck is None or len(body) < 34:
            return False
        sc = struct.unpack_from("<H", body)[0]
        want = self.confirm_value(sc, self.peer_scalar, self.peer_element, self.scalar, self.element)
        return hmac.compare_digest(want, body[2:34])


# ------------------------------------------------------------------------------------------------ 802.11 frame pieces
def ie(eid, data):
    return bytes([eid, len(data)]) + data


def parse_ies(data):
    out, i = {}, 0
    while i + 2 <= len(data) and i + 2 + data[i + 1] <= len(data):
        eid, body = data[i], data[i + 2:i + 2 + data[i + 1]]
        if eid == 221 and len(body) >= 4:
            out.setdefault((221, bytes(body[:4])), bytes(body))
        else:
            out.setdefault(eid, bytes(body))
        i += 2 + data[i + 1]
    return out


def suite(n):
    return bytes.fromhex("000fac") + bytes([n])


def rsn_ie(akms, mfpc, mfpr):
    body = struct.pack("<H", 1) + suite(4) + struct.pack("<H", 1) + suite(4) + struct.pack("<H", len(akms))
    body += b"".join(suite(a) for a in akms) + struct.pack("<H", (0x80 if mfpc else 0) | (0x40 if mfpr else 0))
    if mfpc:
        body += struct.pack("<H", 0) + suite(6)
    return ie(48, body)


def parse_rsn(body):
    """{group, pairwise[], akm[], caps} from an RSN element body, or None."""
    try:
        if struct.unpack_from("<H", body)[0] != 1:
            return None
        out = {"group": body[5], "caps": 0}
        off = 6
        for key in ("pairwise", "akm"):
            n = struct.unpack_from("<H", body, off)[0]
            off += 2
            out[key] = [body[off + 4 * i + 3] for i in range(n)]
            off += 4 * n
        if len(body) >= off + 2:
            out["caps"] = struct.unpack_from("<H", body, off)[0]
        return out
    except (struct.error, IndexError):
        return None


RATES = ie(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]))
WMM_PARAM = ie(221, bytes.fromhex("0050f2020101" "00" "00" "03a40000" "27a40000" "42435e00" "62322f00"))


def mgmt(subtype, da, sa, bssid, body, seq=0):
    return struct.pack("<BBH", subtype << 4, 0, 0) + da + sa + bssid + struct.pack("<H", (seq & 0xFFF) << 4) + body


class Station:
    def __init__(self, mac):
        self.mac = mac
        self.reset()

    def reset(self):
        self.authed = self.associated = self.keys = False
        self.sae = None
        self.akm = 0
        self.mfp = self.qos = False
        self.rsn = b""
        self.pmk = self.kck = self.kek = self.tk = None
        self.anonce = os.urandom(32)
        self.replay = 0
        self.pending = None                     # (which message, deadline, tries)
        self.tx_pn = 0
        self.rx_pn = 0
        self.mgmt_rx_pn = 0


class AccessPoint:
    def __init__(self, sim, name, bssid, freq, mode, password=""):
        self.sim, self.ssid, self.bssid, self.freq, self.mode = sim, name.encode(), bytes.fromhex(bssid), freq, mode
        self.password = password
        self.akms = {"wpa2": [AKM_PSK], "wpa3": [AKM_SAE], "mixed": [AKM_PSK, AKM_SAE]}.get(mode, [])
        self.mfpc = mode in ("wpa3", "mixed")
        self.mfpr = mode == "wpa3"
        self.sae_capable = AKM_SAE in self.akms
        self.gtk = STATIC_GTK if mode == "static" else os.urandom(16)
        self.igtk = os.urandom(16)
        self.gtk_pn = 0
        self.seq = 0
        self.stations = {}
        self.psk = psk_from_passphrase(password, self.ssid) if AKM_PSK in self.akms else None
        self.pt = sae_pt(self.ssid, password.encode()) if self.sae_capable else None
        self.anti_clogging = False
        self.token = os.urandom(16)

    # ---- outgoing ----
    def send(self, frame):
        self.sim.air_tx(self.freq, frame)

    def send_mgmt(self, subtype, da, body, protect_for=None):
        self.seq += 1
        f = mgmt(subtype, da, self.bssid, self.bssid, body, self.seq)
        if protect_for:
            protect_for.tx_pn += 1
            f = ccmp_encrypt(protect_for.tk, f, protect_for.tx_pn)
        self.send(f)

    def beacon_body(self):
        caps = 0x0001 | 0x0400 | (0x0010 if self.mode != "open" else 0)
        body = struct.pack("<QHH", int(time.monotonic() * 1e6), 100, caps)
        body += ie(0, self.ssid) + RATES + ie(3, bytes([self.channel()])) + ie(5, bytes([0, 1, 0, 0]))
        if self.akms:
            body += rsn_ie(self.akms, self.mfpc, self.mfpr)
        body += WMM_PARAM
        if self.sae_capable:
            body += ie(244, b"\x20")                                     # RSNXE: SAE hash-to-element
        return body

    def channel(self):
        return 14 if self.freq == 2484 else (self.freq - 2407) // 5 if self.freq < 3000 else (self.freq - 5000) // 5

    def beacon(self):
        self.seq += 1
        self.send(mgmt(8, BROADCAST, self.bssid, self.bssid, self.beacon_body(), self.seq))

    def data_frame(self, st, da, sa, body, qos, more=0, tid=0):
        self.seq += 1
        hdr = struct.pack("<BBH", 0x88 if qos else 0x08, 0x02 | more, 0) + da + self.bssid + sa + struct.pack("<H", (self.seq & 0xFFF) << 4)
        if qos:
            hdr += bytes([tid, 0])
        return hdr + body

    def send_msdu(self, st, da, sa, ethertype, payload, protect=None):
        """Sends one MSDU from the distribution side to the station (or group)."""
        group = da[0] & 1
        f = self.data_frame(st, da, sa, LLC + struct.pack(">H", ethertype) + payload, st.qos and not group)
        if protect is None:
            protect = st.keys
        if protect:
            if group:
                self.gtk_pn += 1
                f = ccmp_encrypt(self.gtk, f, self.gtk_pn, 1)
            else:
                st.tx_pn += 1
                f = ccmp_encrypt(st.tk, f, st.tx_pn)
        self.send(f)
        return f

    def send_eapol(self, st, pdu):
        self.send_msdu(st, st.mac, self.bssid, 0x888E, pdu, protect=st.keys)

    # ---- 4-way handshake ----
    def key_frame(self, st, info, nonce, rsc, data, with_mic):
        ver = 2 if st.akm == AKM_PSK else 0
        body = struct.pack(">BHHQ", 2, info | ver, 16, st.replay) + nonce + bytes(16) + rsc + bytes(8) + bytes(16) + \
            struct.pack(">H", len(data)) + data
        pdu = struct.pack(">BBH", 2, 3, len(body)) + body
        if with_mic:
            pdu = pdu[:81] + eapol_mic(st.akm, st.kck, pdu) + pdu[97:]
        return pdu

    def send_msg1(self, st):
        st.replay += 1
        self.send_eapol(st, self.key_frame(st, 0x0088, st.anonce, bytes(8), b"", False))

    def send_msg3(self, st):
        st.replay += 1
        data = rsn_ie(self.akms, self.mfpc, self.mfpr)
        if self.sae_capable:
            data += ie(244, b"\x20")
        data += ie(221, suite(1) + bytes([1, 0]) + self.gtk)
        if st.mfp:
            data += ie(221, suite(9) + struct.pack("<H", 4) + bytes(6) + self.igtk)
        if len(data) % 8 or len(data) < 16:
            data += b"\xdd"
            data += bytes(max(16 - len(data), -len(data) % 8))
        rsc = self.gtk_pn.to_bytes(8, "little")
        self.send_eapol(st, self.key_frame(st, 0x13C8, st.anonce, rsc, aes_key_wrap(st.kek, data), True))

    def start_handshake(self, st):
        st.pending = [1, time.monotonic() + 1.0, 0]
        self.send_msg1(st)

    def eapol(self, st, pdu):
        if len(pdu) < 99 or pdu[1] != 3 or pdu[4] != 2 or not st.associated or not self.akms:
            return
        length = struct.unpack_from(">H", pdu, 2)[0] + 4
        if length > len(pdu):
            return
        pdu = pdu[:length]
        info = struct.unpack_from(">H", pdu, 5)[0]
        replay = struct.unpack_from(">Q", pdu, 9)[0]
        snonce = pdu[17:49]
        mic = pdu[81:97]
        data = pdu[99:99 + struct.unpack_from(">H", pdu, 97)[0]]
        zeroed = pdu[:81] + bytes(16) + pdu[97:]
        if not info & 0x0100 or replay != st.replay:
            self.sim.note("eapol_ignored", f"info {info:#x} replay {replay}")
            return
        if st.pending and st.pending[0] == 1 and not info & 0x0200:          # message 2
            kck, kek, tk = derive_ptk(st.akm, st.pmk, self.bssid, st.mac, st.anonce, snonce)
            if not hmac.compare_digest(eapol_mic(st.akm, kck, zeroed), mic):
                self.sim.note("mic_failure", "message 2 (wrong passphrase?)")
                return
            if parse_ies(data).get(48) != parse_ies(st.rsn).get(48):
                self.sim.note("rsn_mismatch", data.hex())
                self.deauth(st, 17)
                return
            st.kck, st.kek, st.tk = kck, kek, tk
            st.pending = [3, time.monotonic() + 1.0, 0]
            self.send_msg3(st)
        elif st.pending and st.pending[0] == 3 and info & 0x0200:           # message 4
            if not hmac.compare_digest(eapol_mic(st.akm, st.kck, zeroed), mic):
                self.sim.note("mic_failure", "message 4")
                return
            st.pending = None
            st.keys = True
            self.sim.note("handshake", f"{self.ssid.decode()} akm {st.akm} mfp {int(st.mfp)}")

    def timers(self, now):
        for st in list(self.stations.values()):
            if st.pending and now >= st.pending[1]:
                st.pending[2] += 1
                if st.pending[2] > 4:
                    self.sim.note("handshake_timeout", f"message {st.pending[0]}")
                    st.pending = None
                    self.deauth(st, 15)
                    continue
                st.pending[1] = now + 1.0
                (self.send_msg1 if st.pending[0] == 1 else self.send_msg3)(st)

    def deauth(self, st, reason):
        self.send_mgmt(12, st.mac, struct.pack("<H", reason), protect_for=st if st.keys and st.mfp else None)
        st.reset()

    # ---- incoming ----
    def station(self, mac):
        if mac not in self.stations:
            if len(self.stations) >= 16:
                self.stations.clear()
            self.stations[mac] = Station(mac)
        return self.stations[mac]

    def rx(self, f):
        ftype, sub = f[0] >> 2 & 3, f[0] >> 4
        sa = f[10:16]
        if ftype == 0:
            if sub == 4:
                wanted = parse_ies(f[24:]).get(0, b"")
                if not wanted or wanted == self.ssid:
                    self.seq += 1
                    self.send(mgmt(5, sa, self.bssid, self.bssid, self.beacon_body(), self.seq))
                return
            if f[4:10] != self.bssid:
                return
            st = self.station(sa)
            if f[1] & 0x40:
                if not st.keys:
                    return
                dec = ccmp_decrypt(st.tk, f)
                if not dec or dec[1] <= st.mgmt_rx_pn:
                    self.sim.note("bad_protected_mgmt", f"subtype {sub}")
                    return
                f, st.mgmt_rx_pn = dec[0], dec[1]
                protected = True
            else:
                protected = False
            body = f[24:]
            if sub == 11:
                self.auth(st, body)
            elif sub in (0, 2):
                self.assoc(st, body, sub)
            elif sub in (10, 12):
                if st.keys and st.mfp and not protected:
                    self.sim.note("unprotected_deauth_ignored", "")
                    return
                self.sim.note("station_left", f"subtype {sub} protected {int(protected)}")
                st.reset()
            elif sub == 13 and protected and len(body) >= 4 and body[0] == 8 and body[1] == 0:
                self.send_mgmt(13, sa, bytes([8, 1]) + body[2:4], protect_for=st)       # SA Query response
        elif ftype == 2:
            self.rx_data(f)

    def auth(self, st, body):
        if len(body) < 6:
            return
        alg, seq, status = struct.unpack_from("<HHH", body)
        rest = body[6:]

        def reply(seqno, code, data=b""):
            self.send_mgmt(11, st.mac, struct.pack("<HHH", alg, seqno, code) + data)

        if alg == 0 and seq == 1:
            st.reset()
            st.authed = True
            reply(2, 0)
            return
        if alg != 3 or not self.sae_capable:
            reply(seq + 1, 13)
            return
        if seq == 1:
            if status not in (0, 126):
                return
            if len(rest) < 2 or struct.unpack_from("<H", rest)[0] != 19:
                reply(1, 77, rest[:2])
                return
            h2e = status == 126
            rest = rest[2:]
            token = b""
            if len(rest) >= 96 + 16 and not h2e:
                token, rest = rest[:len(rest) - 96], rest[len(rest) - 96:]
            if len(rest) < 96:
                return
            scalar, element, tail = rest[:32], rest[32:96], rest[96:]
            elements = {}
            while len(tail) >= 3 and tail[0] == 255 and len(tail) >= 2 + tail[1]:
                elements[tail[2]] = tail[3:2 + tail[1]]
                tail = tail[2 + tail[1]:]
            if h2e:
                token = elements.get(93, b"")
            if self.anti_clogging and token != self.token:
                reply(1, 76, struct.pack("<H", 19) + (ie(255, bytes([93]) + self.token) if h2e else self.token))
                return
            st.reset()
            pwe = sae_pwe_h2e(self.pt, self.bssid, st.mac) if h2e else sae_pwe_hnp(self.password.encode(), self.bssid, st.mac)
            sae = Sae(pwe, self.bssid, st.mac, h2e)
            if not sae.process_commit(scalar, element, elements.get(92, b"")):
                reply(1, 1)
                return
            st.sae = sae
            self.sim.note("sae_commit", "h2e" if h2e else "hunting-and-pecking")
            reply(1, status, sae.commit_body())
            reply(2, 0, sae.confirm_body())
        elif seq == 2 and st.sae:
            if not st.sae.check_confirm(rest):
                self.sim.note("sae_confirm_failed", "wrong password?")
                reply(2, 15)
                return
            st.authed, st.pmk = True, st.sae.pmk
            self.sim.note("sae_confirmed", "")

    def assoc(self, st, body, sub):
        fixed = 10 if sub == 2 else 4
        if len(body) < fixed:
            return
        ies = parse_ies(body[fixed:])
        status = 0
        if not st.authed or ies.get(0) != self.ssid:
            status = 1
        elif self.akms:
            rsn = parse_rsn(ies.get(48, b""))
            if not rsn or rsn["group"] != 4 or rsn["pairwise"] != [4] or len(rsn["akm"]) != 1:
                status = 40
            elif rsn["akm"][0] not in self.akms:
                status = 43
            else:
                st.akm = rsn["akm"][0]
                st.mfp = self.mfpc and bool(rsn["caps"] & 0x80)
                st.rsn = ie(48, ies[48])
                if (self.mfpr or st.akm == AKM_SAE) and not st.mfp:
                    status = 31
                elif st.akm == AKM_SAE and not st.sae:
                    status = 53                                             # no PMK from SAE: invalid PMKID
                elif st.akm == AKM_PSK:
                    st.pmk = self.psk
        st.qos = (221, bytes.fromhex("0050f202")) in ies
        resp = struct.pack("<HHH", 0x0001 | (0x0010 if self.mode != "open" else 0), status, 0xC001) + RATES
        if st.qos:
            resp += WMM_PARAM
        self.send_mgmt(1 if sub == 0 else 3, st.mac, resp)
        if status:
            self.sim.note("assoc_refused", f"status {status}")
            return
        st.associated = True
        st.keys = False
        st.tx_pn = st.rx_pn = st.mgmt_rx_pn = 0
        st.replay = 0
        st.anonce = os.urandom(32)
        self.sim.note("associated", self.ssid.decode())
        if self.akms:
            self.start_handshake(st)
        elif self.mode == "static":
            st.keys, st.tk = True, STATIC_TK

    def rx_data(self, f):
        if (f[1] & 3) != 1 or f[4:10] != self.bssid or (f[0] >> 4) not in (0, 8):
            return
        st = self.stations.get(f[10:16])
        if not st or not st.associated:
            return
        da = f[16:22]
        if f[1] & 0x40:
            dec = ccmp_decrypt(st.tk, f) if st.tk else None
            if not dec:
                self.sim.note("decrypt_failed", "station data frame")
                return
            if dec[1] <= st.rx_pn:
                self.sim.note("station_replay", str(dec[1]))
                return
            f, st.rx_pn, protected = dec[0], dec[1], True
            self.sim.count("ccmp_rx")
        else:
            protected = False
        body = f[mac_header_len(f):]
        if len(body) < 8 or body[:6] != LLC:
            return
        ethertype = struct.unpack_from(">H", body, 6)[0]
        if ethertype == 0x888E:
            self.eapol(st, body[8:])
            return
        if st.keys and not protected:
            self.sim.note("plaintext_from_station", f"ethertype {ethertype:#x}")
            return
        if self.akms and not st.keys:
            return
        self.sim.lan_rx(self, st, da, f[10:16], ethertype, body[8:])


# ------------------------------------------------------------------------------------------------ the network behind
def checksum(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src, dst, proto, payload):
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst)
    return h[:10] + struct.pack(">H", checksum(h)) + h[12:] + payload


def icmp_echo(kind, ident, seq, data):
    body = struct.pack(">BBHHH", kind, 0, 0, ident, seq) + data
    return body[:2] + struct.pack(">H", checksum(body)) + body[4:]


class Sim:
    PING_ID = 0x5A5A

    def __init__(self, listen, peer, log=None, hostile_log=True):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", listen))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
        self.peer = ("127.0.0.1", peer)
        self.radio_mac = None
        self.msg_id = 0
        self.partial = None
        self.log = log
        self.events = []                        # (name, detail)
        self.counters = {}
        self.echo_replies = []                  # sequence numbers answered by the station to our pings
        self.actions = []                       # (deadline, callable)
        self.quit = threading.Event()
        self.thread = None
        self.aps = [
            AccessPoint(self, "shz-open", "0253485a0001", 2412, "open"),
            AccessPoint(self, "shz-wpa2", "0253485a0002", 2437, "wpa2", "shizuku-wpa2-pass"),
            AccessPoint(self, "shz-wpa3", "0253485a0003", 5180, "wpa3", "shizuku-wpa3-pass"),
            AccessPoint(self, "shz-mixed", "0253485a0004", 5220, "mixed", "shizuku-mixed-pass"),
            AccessPoint(self, "shz-static", "0253485a0005", 2462, "static"),
        ]

    def note(self, name, detail=""):
        self.events.append((name, detail))
        if self.log:
            print(f"ap-sim {time.strftime('%H:%M:%S')} {name} {detail}", file=self.log, flush=True)

    def count(self, name):
        self.counters[name] = self.counters.get(name, 0) + 1

    def has(self, name, detail=None):
        return any(n == name and (detail is None or detail in d) for n, d in self.events)

    # ---- transport ----
    def transport(self, kind, freq, payload=b"", rssi=-42):
        if self.radio_mac is None:
            return
        self.msg_id = (self.msg_id + 1) & 0xFFFF
        off = 0
        while True:
            chunk = payload[off:off + SIM_CHUNK]
            eth = self.radio_mac + GW_MAC + struct.pack(">H", SIM_ETHERTYPE) + \
                struct.pack("<BBHbBHHH", 1, kind, freq, rssi, 0, len(payload), off, self.msg_id) + chunk
            self.sock.sendto(eth.ljust(60, b"\0"), self.peer)
            off += len(chunk)
            if off >= len(payload):
                break

    def air_tx(self, freq, frame):
        self.count("air_tx")
        self.transport(SIM_FRAME, freq, frame)

    def air_rx(self, eth):
        if len(eth) < 26 or eth[12:14] != struct.pack(">H", SIM_ETHERTYPE):
            return
        ver, kind, freq, _, _, total, off, msg = struct.unpack_from("<BBHbBHHH", eth, 14)
        if ver != 1:
            return
        self.radio_mac = eth[6:12]
        if kind == SIM_HELLO:
            self.count("hello")
            return
        if kind == SIM_TUNE:
            self.note("tune", str(freq))
            return
        if kind != SIM_FRAME or total > 4096:
            return
        chunk = eth[26:26 + min(SIM_CHUNK, total - off)]
        if off == 0:
            self.partial = [msg, total, chunk]
        elif self.partial and self.partial[0] == msg and len(self.partial[2]) == off:
            self.partial[2] += chunk
        else:
            return
        if len(self.partial[2]) < self.partial[1]:
            return
        frame, self.partial = self.partial[2], None
        if len(frame) < 24:
            return
        self.count("air_rx")
        for ap in self.aps:
            if ap.freq == freq:
                ap.rx(frame)

    # ---- network behind the access points ----
    def lan_rx(self, ap, st, da, sa, ethertype, payload):
        if ethertype == 0x0806 and len(payload) >= 28:
            op = struct.unpack_from(">H", payload, 6)[0]
            sha, spa, tpa = payload[8:14], payload[14:18], payload[24:28]
            if op == 1 and tpa == GW_IP:
                ap.send_msdu(st, sa, GW_MAC, 0x0806, struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + GW_MAC + GW_IP + sha + spa)
                self.count("arp_reply")
        elif ethertype == 0x0800 and len(payload) >= 20:
            ihl = (payload[0] & 15) * 4
            total = struct.unpack_from(">H", payload, 2)[0]
            proto, src, dst = payload[9], payload[12:16], payload[16:20]
            l4 = payload[ihl:total]
            if proto == 17 and len(l4) >= 8:
                sport, dport = struct.unpack_from(">HH", l4)
                if dport == 67:
                    self.dhcp(ap, st, sa, l4[8:])
                elif dport == CMD_PORT and dst == GW_IP:
                    self.command(ap, st, sa, src, sport, l4[8:])
            elif proto == 1 and dst == GW_IP and len(l4) >= 8:
                if l4[0] == 8:
                    ident, seq = struct.unpack_from(">HH", l4, 4)
                    self.count("echo_request")
                    ap.send_msdu(st, sa, GW_MAC, 0x0800, ipv4(GW_IP, src, 1, icmp_echo(0, ident, seq, l4[8:])))
                elif l4[0] == 0:
                    ident, seq = struct.unpack_from(">HH", l4, 4)
                    if ident == self.PING_ID:
                        self.echo_replies.append(seq)

    def dhcp(self, ap, st, mac, msg):
        if len(msg) < 240 or msg[0] != 1 or msg[236:240] != bytes.fromhex("63825363"):
            return
        opts, i = {}, 240
        while i + 1 < len(msg) and msg[i] != 255:
            if msg[i] == 0:
                i += 1
                continue
            opts[msg[i]] = msg[i + 2:i + 2 + msg[i + 1]]
            i += 2 + msg[i + 1]
        kind = opts.get(53, b"\0")[0]
        if kind not in (1, 3):
            return
        reply = 2 if kind == 1 else 5
        out = struct.pack(">BBBB4sHH4s4s4s4s", 2, 1, 6, 0, msg[4:8], 0, 0x8000, bytes(4), LEASE_IP, GW_IP, bytes(4)) + msg[28:44] + \
            bytes(192) + bytes.fromhex("63825363")
        for code, value in ((53, bytes([reply])), (54, GW_IP), (51, struct.pack(">I", 3600)), (1, bytes([255, 255, 255, 0])),
                            (3, GW_IP), (6, GW_IP)):
            out += bytes([code, len(value)]) + value
        out += b"\xff"
        udp = struct.pack(">HHHH", 67, 68, 8 + len(out), 0) + out
        # the offer goes out group addressed, so that the group key is exercised too
        ap.send_msdu(st, BROADCAST, GW_MAC, 0x0800, ipv4(GW_IP, b"\xff" * 4, 17, udp))
        st.ip = LEASE_IP
        self.note("dhcp_offer" if reply == 2 else "dhcp_ack", ap.ssid.decode())

    def ping_frame(self, st, seq):
        return ipv4(GW_IP, getattr(st, "ip", LEASE_IP), 1, icmp_echo(8, self.PING_ID, seq, b"shizuku-wlan-probe"))

    def command(self, ap, st, mac, src, sport, data):
        def answer(text):
            udp = struct.pack(">HHHH", CMD_PORT, sport, 8 + len(text), 0) + text
            ap.send_msdu(st, mac, GW_MAC, 0x0800, ipv4(GW_IP, src, 17, udp))

        self.note("command", data.decode("ascii", "replace"))
        if data == b"droplink":
            self.later(0.2, lambda: self.transport(SIM_DROP_LINK, ap.freq))
        elif data == b"deauth":
            self.later(0.2, lambda: ap.deauth(st, 3))
        elif data == b"hostile":
            self.hostile(ap, st, mac)
            self.later(1.5, lambda: answer(b"done"))

    def later(self, delay, fn):
        self.actions.append((time.monotonic() + delay, fn))

    def hostile(self, ap, st, mac):
        """Frames a station must not act on, between pings it must answer. echo_replies records what came back."""
        ping = lambda seq: self.ping_frame(st, seq)
        llc_ip = lambda seq: LLC + b"\x08\x00" + ping(seq)
        first = ap.send_msdu(st, mac, GW_MAC, 0x0800, ping(100))           # control: must be answered once
        steps = []
        if st.keys:
            steps.append(lambda: ap.send(first))                             # exact replay
            steps.append(lambda: ap.send_msdu(st, mac, GW_MAC, 0x0800, ping(101), protect=False))   # plaintext injection

        def protect(frame):
            if not st.keys:
                return frame
            st.tx_pn += 1
            return ccmp_encrypt(st.tk, frame, st.tx_pn)

        def fragment():                                                      # More Fragments set
            ap.send(protect(ap.data_frame(st, mac, GW_MAC, llc_ip(102), st.qos, more=0x04)))

        def amsdu():                                                         # CVE-2020-24588 shape: LLC/SNAP first
            if not st.qos:
                return
            inner = mac + GW_MAC + struct.pack(">H", len(llc_ip(103))) + llc_ip(103)
            fake = LLC + b"\x08\x00" + bytes(len(inner))
            sub = fake[:6] + fake[6:12] + struct.pack(">H", 0)
            body = sub + bytes(-len(sub) % 4) + inner
            f = bytearray(ap.data_frame(st, mac, GW_MAC, body, True))
            f[24] |= 0x80
            ap.send(protect(bytes(f)))

        def wrong_bssid():
            f = bytearray(ap.data_frame(st, mac, GW_MAC, llc_ip(104), st.qos))
            f[10:16] = bytes.fromhex("02deadbeef00")
            ap.send(protect(bytes(f)))

        def garbage():
            for n in (10, 23, 24, 25, 31, 40, 2346):
                ap.send(bytes([0x88, 0x42 if n & 1 else 0x02, 0, 0]) + mac + ap.bssid + os.urandom(max(n - 16, 0))[:max(n - 16, 0)])
                ap.send(bytes([0xC0, 0x00, 0, 0]) + mac + ap.bssid + ap.bssid + os.urandom(n)[:n % 9])
            ap.send(mgmt(8, BROADCAST, ap.bssid, ap.bssid, os.urandom(300)))

        steps += [fragment, amsdu, wrong_bssid, garbage, lambda: ap.send_msdu(st, mac, GW_MAC, 0x0800, ping(200))]
        for i, fn in enumerate(steps):
            self.later(0.05 * (i + 1), fn)
        self.note("hostile_sent", f"{ap.ssid.decode()} keys {int(st.keys)}")

    # ---- main loop ----
    def step(self, timeout=0.02):
        now = time.monotonic()
        if now >= getattr(self, "next_beacon", 0):
            self.next_beacon = now + 0.2
            for ap in self.aps:
                ap.beacon()
        for ap in self.aps:
            ap.timers(now)
        due = [a for a in self.actions if a[0] <= now]
        self.actions = [a for a in self.actions if a[0] > now]
        for _, fn in sorted(due, key=lambda a: a[0]):
            fn()
        r, _, _ = select.select([self.sock], [], [], timeout)
        while r:
            data, _ = self.sock.recvfrom(4096)
            self.air_rx(data)
            r, _, _ = select.select([self.sock], [], [], 0)

    def run(self):
        while not self.quit.is_set():
            self.step()

    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def close(self):
        self.quit.set()
        if self.thread:
            self.thread.join(timeout=2)
        self.sock.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", type=int, default=20101)
    ap.add_argument("--peer", type=int, default=20102)
    ap.add_argument("--anti-clogging", action="store_true", help="SAE: demand an anti-clogging token first")
    args = ap.parse_args()
    sim = Sim(args.listen, args.peer, log=sys.stdout)
    for a in sim.aps:
        a.anti_clogging = args.anti_clogging
    try:
        sim.run()
    except KeyboardInterrupt:
        pass
    finally:
        sim.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
