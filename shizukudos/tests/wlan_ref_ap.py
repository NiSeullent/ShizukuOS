# SPDX-License-Identifier: GPL-2.0-only
"""A reference WPA2/WPA3-Personal access point for the host tests of shzwlan, written from IEEE 802.11 on its own:
it shares no code with the station. Hashing is hashlib/hmac, AES, CMAC and key wrap are the `cryptography` package,
SAE arithmetic is plain Python integers. It is a test double: no radio timing, no constant-time code."""
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import cmac, keywrap
from cryptography.hazmat.primitives.ciphers import algorithms

SUITE = lambda t: bytes([0x00, 0x0f, 0xac, t])
AKM_PSK, AKM_PSK256, AKM_SAE = 2, 6, 8

# ---------------------------------------------------------------- P-256
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        lam = (3 * p[0] * p[0] - 3) * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return x, (lam * (p[0] - x) - p[1]) % P


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def on_curve(p):
    return (p[1] * p[1] - (p[0] ** 3 - 3 * p[0] + B)) % P == 0


def rhs(x):
    return (x * x * x - 3 * x + B) % P


def is_square(v):
    return v == 0 or pow(v, (P - 1) // 2, P) == 1


def h256(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def kdf(key, label, context, nbytes):
    out = b""
    i = 1
    while len(out) < nbytes:
        out += h256(key, struct.pack("<H", i), label.encode(), context, struct.pack("<H", nbytes * 8))
        i += 1
    return out[:nbytes]


def prf_sha1(key, label, data, nbytes):
    out = b""
    i = 0
    while len(out) < nbytes:
        out += hmac.new(key, label.encode() + b"\0" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbytes]


def sswu(u):
    z = P - 10
    a = P - 3
    m = (z * z * pow(u, 4, P) + z * u * u) % P
    if m == 0:
        x1 = B * pow(z * a, -1, P) % P
    else:
        x1 = (-B) * pow(a, -1, P) * (1 + pow(m, -1, P)) % P
    x2 = z * u * u * x1 % P
    x = x1 if is_square(rhs(x1)) else x2
    y = pow(rhs(x), (P + 1) // 4, P)
    if (u & 1) != (y & 1):
        y = P - y
    return x, y


def pwe_h2e(ssid, password, a, b):
    seed = h256(ssid, password)
    pts = []
    for n in (1, 2):
        info = ("SAE Hash to Element u%d P%d" % (n, n)).encode()
        t1 = h256(seed, info, b"\x01")
        t2 = h256(seed, t1, info, b"\x02")
        pts.append(sswu(int.from_bytes((t1 + t2)[:48], "big") % P))
    pt = add(*pts)
    val = int.from_bytes(h256(bytes(32), max(a, b) + min(a, b)), "big") % (N - 1) + 1
    return mul(val, pt)


def pwe_hnp(password, a, b):
    for counter in range(1, 41):
        seed = h256(max(a, b) + min(a, b), password, bytes([counter]))
        x = int.from_bytes(kdf(seed, "SAE Hunting and Pecking", P.to_bytes(32, "big"), 32), "big")
        if x < P and is_square(rhs(x)):
            y = pow(rhs(x), (P + 1) // 4, P)
            if (y & 1) != (seed[31] & 1):
                y = P - y
            return x, y
    raise RuntimeError("no password element")


def pt_bytes(p):
    return p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


def aes_cmac(key, data):
    c = cmac.CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def ie(eid, data):
    return bytes([eid, len(data)]) + data


class Event:
    def __init__(self, kind, data=b"", flags=0, freq=2437, rssi=-50, status=0):
        self.kind, self.data, self.flags, self.freq, self.rssi, self.status = kind, data, flags, freq, rssi, status


EV_MGMT, EV_SCAN_DONE, EV_EAPOL, EV_LINK_LOST = 1, 2, 3, 4
DECRYPTED = 1


class AP:
    def __init__(self, ssid=b"testnet", password=b"correct horse battery", bssid=b"\x02\xaa\xbb\x00\x00\x01",
                 akms=(AKM_PSK,), mfpc=False, mfpr=False, h2e=False, freq=2437, rssi=-50, group=4, pairwise=4,
                 privacy=True, rsn=True, anti_clogging=False, wmm=True, transition_disable=None):
        self.ssid, self.password, self.bssid = ssid, password, bssid
        self.akms, self.mfpc, self.mfpr, self.h2e = list(akms), mfpc, mfpr, h2e
        self.freq, self.rssi, self.group, self.pairwise = freq, rssi, group, pairwise
        self.privacy, self.has_rsn, self.anti_clogging, self.wmm = privacy, rsn, anti_clogging, wmm
        self.transition_disable = transition_disable
        self.gtk, self.gtk_id = os.urandom(16), 1
        self.igtk, self.igtk_id, self.ipn = os.urandom(16), 4, 1
        self.gtk_rsc = 5
        self.hidden = False
        self.reset()
        self.log = []

    def reset(self):
        self.sta = None
        self.pmk = None
        self.ptk = None
        self.keys_live = False          # pairwise key in use: frames towards the station are protected
        self.replay = 0
        self.anonce = os.urandom(32)
        self.sae = None
        self.sta_ie = None
        self.got_msg4 = False
        self.group_acked = False
        self.sae_failed = False
        self.akm = None
        self.bad_mics = 0

    silent_on_bad_mic = False

    # -------------------------------------------------------- advertisement
    def rsne(self):
        caps = (0x80 if self.mfpc else 0) | (0x40 if self.mfpr else 0)
        body = struct.pack("<H", 1) + SUITE(self.group) + struct.pack("<H", 1) + SUITE(self.pairwise)
        body += struct.pack("<H", len(self.akms)) + b"".join(SUITE(a) for a in self.akms) + struct.pack("<H", caps)
        if self.mfpc:
            body += struct.pack("<H", 0) + SUITE(6)
        return ie(48, body)

    def rsnxe(self):
        return ie(244, b"\x20") if self.h2e else b""

    def header(self, subtype, da=None, protected=False):
        fc = bytes([subtype << 4, 0x40 if protected else 0])
        return fc + b"\0\0" + (da or self.sta or b"\xff" * 6) + self.bssid + self.bssid + b"\x10\0"

    def beacon(self, subtype=8):
        cap = 1 | (0x10 if self.privacy else 0) | 0x400
        ssid = b"" if self.hidden and subtype == 8 else self.ssid
        ies = ie(0, ssid) + ie(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24") + ie(3, bytes([(self.freq - 2407) // 5 if self.freq < 3000 else 0]))
        ies += ie(5, b"\x00\x02\x00\x00")
        if self.has_rsn:
            ies += self.rsne()
        ies += self.rsnxe()
        if self.wmm:
            ies += ie(221, b"\x00\x50\xf2\x02\x01\x01\x00" + bytes(17))
        return self.header(subtype, b"\xff" * 6) + bytes(8) + struct.pack("<HH", 100, cap) + ies

    def mgmt(self, data, flags=0):
        return Event(EV_MGMT, data, flags, self.freq, self.rssi)

    # -------------------------------------------------------- frames from the station
    def rx_mgmt(self, f):
        st = f[0] >> 4
        da, sa = f[4:10], f[10:16]
        if da != self.bssid:
            return []
        body = f[24:]
        if st == 11:
            return self.rx_auth(sa, body)
        if st == 0:
            return self.rx_assoc(sa, body)
        if st == 12:
            self.log.append(("sta-deauth", struct.unpack("<H", body[:2])[0]))
            self.reset()
            return []
        if st == 13:
            self.log.append(("action", body))
            return []
        return []

    def auth_reply(self, alg, seq, status, extra=b""):
        return self.mgmt(self.header(11) + struct.pack("<HHH", alg, seq, status) + extra)

    def rx_auth(self, sa, body):
        alg, seq, status = struct.unpack("<HHH", body[:6])
        body = body[6:]
        self.sta = sa
        if alg == 0 and seq == 1:
            self.log.append(("auth-open",))
            return [self.auth_reply(0, 2, 0)]
        if alg != 3 or AKM_SAE not in self.akms:
            return [self.auth_reply(alg, seq + 1, 13)]
        if seq == 1:
            return self.rx_sae_commit(status, body)
        return self.rx_sae_confirm(body)

    def rx_sae_commit(self, status, body):
        h2e = status == 126
        if h2e != self.h2e:
            self.log.append(("sae-method-mismatch", status))
        group = struct.unpack("<H", body[:2])[0]
        if group != 19:
            return [self.auth_reply(3, 1, 77, body[:2])]
        rest = body[2:]
        if self.anti_clogging:
            token = b"cookie-" + hashlib.sha256(self.sta).digest()[:20]
            if h2e:
                container = bytes([255, len(token) + 1, 93]) + token
                have = rest[96:] == container
                rest = rest[:96]
            else:
                have = rest[:len(token)] == token
                if have:
                    rest = rest[len(token):]
                container = token
            if not have:
                self.log.append(("sae-token-required",))
                return [self.auth_reply(3, 1, 76, struct.pack("<H", 19) + container)]
            self.log.append(("sae-token-ok",))
        assert len(rest) >= 96, rest
        peer_scalar = int.from_bytes(rest[:32], "big")
        elem = (int.from_bytes(rest[32:64], "big"), int.from_bytes(rest[64:96], "big"))
        assert 1 < peer_scalar < N and on_curve(elem)
        pwe = (pwe_h2e if h2e else lambda s, p, a, b: pwe_hnp(p, a, b))(self.ssid, self.password, self.bssid, self.sta)
        rand = 2 + int.from_bytes(os.urandom(32), "big") % (N - 3)
        mask = 2 + int.from_bytes(os.urandom(32), "big") % (N - 3)
        scalar = (rand + mask) % N
        x, y = mul(mask, pwe)
        own = (x, P - y)
        k = mul(rand, add(mul(peer_scalar, pwe), elem))
        keyseed = h256(bytes(32), k[0].to_bytes(32, "big"))
        context = ((scalar + peer_scalar) % N).to_bytes(32, "big")
        keys = kdf(keyseed, "SAE KCK and PMK", context, 64)
        self.sae = dict(kck=keys[:32], pmk=keys[32:], scalar=scalar, elem=own, peer_scalar=peer_scalar, peer_elem=elem)
        self.log.append(("sae-commit", "h2e" if h2e else "hnp"))
        return [self.auth_reply(3, 1, 126 if h2e else 0, struct.pack("<H", 19) + scalar.to_bytes(32, "big") + pt_bytes(own))]

    def rx_sae_confirm(self, body):
        s = self.sae
        sc = body[:2]
        want = h256(s["kck"], sc, s["peer_scalar"].to_bytes(32, "big"), pt_bytes(s["peer_elem"]),
                    s["scalar"].to_bytes(32, "big"), pt_bytes(s["elem"]))
        if body[2:34] != want:
            self.log.append(("sae-bad-confirm",))
            self.sae_failed = True
            return [self.auth_reply(3, 2, 15)]
        self.pmk = s["pmk"]
        mine = h256(s["kck"], struct.pack("<H", 1), s["scalar"].to_bytes(32, "big"), pt_bytes(s["elem"]),
                    s["peer_scalar"].to_bytes(32, "big"), pt_bytes(s["peer_elem"]))
        self.log.append(("sae-confirmed",))
        return [self.auth_reply(3, 2, 0, struct.pack("<H", 1) + mine)]

    def rx_assoc(self, sa, body):
        self.sta = sa
        cap, listen = struct.unpack("<HH", body[:4])
        ies = body[4:]
        got = {}
        while len(ies) >= 2:
            got.setdefault(ies[0], ies[:2 + ies[1]])
            ies = ies[2 + ies[1]:]
        assert got[0][2:] == self.ssid
        out = self.mgmt(self.header(1) + struct.pack("<HHH", 0x411, 0, 0xc001) + ie(1, b"\x82\x84\x8b\x96")
                        + (ie(221, b"\x00\x50\xf2\x02\x01\x01\x00" + bytes(17)) if self.wmm else b""))
        self.log.append(("assoc",))
        if not self.has_rsn:
            return [out]
        rsne = got[48]
        assert rsne[2:4] == b"\x01\x00" and rsne[4:8] == SUITE(4) and rsne[10:14] == SUITE(4)
        self.akm = rsne[19]
        self.sta_caps = struct.unpack("<H", rsne[20:22])[0]
        self.sta_ie = rsne + got.get(244, b"")
        assert self.akm in self.akms
        if self.akm != AKM_SAE:
            self.pmk = hashlib.pbkdf2_hmac("sha1", self.password, self.ssid, 4096, 32)
        return [out, self.msg1()]

    # -------------------------------------------------------- EAPOL
    @property
    def version(self):
        return {AKM_PSK: 2, AKM_PSK256: 3, AKM_SAE: 0}[self.akm]

    def mic(self, frame):
        if self.akm == AKM_PSK:
            return hmac.new(self.ptk[:16], frame, hashlib.sha1).digest()[:16]
        return aes_cmac(self.ptk[:16], frame)

    def key_frame(self, info, nonce=bytes(32), data=b"", rsc=0, mic=True, replay=None, keylen=16):
        if replay is None:
            self.replay += 1
            replay = self.replay
        body = struct.pack(">BHHQ", 2, info | self.version, keylen, replay) + nonce + bytes(16) + \
            rsc.to_bytes(8, "little") + bytes(8) + bytes(16) + struct.pack(">H", len(data)) + data
        frame = struct.pack(">BBH", 2, 3, len(body)) + body
        if mic:
            frame = frame[:81] + self.mic(frame) + frame[97:]
        return frame

    def eapol(self, data):
        return Event(EV_EAPOL, data, DECRYPTED if self.keys_live else 0, self.freq, self.rssi)

    def msg1(self):
        return self.eapol(self.key_frame(0x0088, self.anonce, mic=False))

    def kdes(self, with_ie=True, rsne=None, rsnxe=None, gtk=True, igtk=True):
        out = b""
        if with_ie:
            out += (rsne if rsne is not None else self.rsne()) + (rsnxe if rsnxe is not None else self.rsnxe())
        if gtk:
            out += ie(221, b"\x00\x0f\xac\x01" + bytes([self.gtk_id, 0]) + self.gtk)
        if igtk and self.mfpc:
            out += ie(221, b"\x00\x0f\xac\x09" + struct.pack("<H", self.igtk_id) + self.ipn.to_bytes(6, "little") + self.igtk)
        if self.transition_disable is not None and with_ie:
            out += ie(221, b"\x50\x6f\x9a\x20" + bytes([self.transition_disable]))
        return out

    def wrap(self, data):
        if len(data) < 16 or len(data) % 8:
            data += b"\xdd"
            data += bytes(max(16 - len(data), -len(data) % 8))
        return keywrap.aes_key_wrap(self.ptk[16:32], data)

    def msg3(self, **kw):
        return self.eapol(self.key_frame(0x13c8, self.anonce, self.wrap(self.kdes(**kw)), rsc=self.gtk_rsc))

    def group1(self, **kw):
        return self.eapol(self.key_frame(0x1380, bytes(32), self.wrap(self.kdes(with_ie=False, **kw)), rsc=self.gtk_rsc))

    def rx_eapol(self, f):
        assert f[1] == 3 and f[4] == 2
        info, keylen, replay = struct.unpack(">HHQ", f[5:17])
        nonce, mic = f[17:49], f[81:97]
        n = struct.unpack(">H", f[97:99])[0]
        data = f[99:99 + n]
        assert info & 7 == self.version, (info, self.akm)
        zeroed = f[:81] + bytes(16) + f[97:]
        if info & 8 and not info & 0x200:                     # message 2
            a, b = sorted([self.bssid, self.sta])
            x, y = sorted([self.anonce, nonce])
            derive = prf_sha1 if self.akm == AKM_PSK else kdf
            self.ptk = derive(self.pmk, "Pairwise key expansion", a + b + x + y, 48)
            if self.mic(zeroed) != mic:
                self.log.append(("bad-mic-2",))
                if self.silent_on_bad_mic:
                    return []
                self.bad_mics += 1
                if self.bad_mics < 4:                          # retransmit message 1, then give up, as hostapd does
                    return [self.msg1()]
                return [self.deauth(reason=15)]
            assert data == self.sta_ie, (data.hex(), self.sta_ie.hex())
            assert replay == self.replay
            self.log.append(("msg2",))
            return [self.msg3(**self.msg3_args)]
        assert self.mic(zeroed) == mic, "station sent a bad MIC"
        assert replay == self.replay, (replay, self.replay)
        if info & 8:
            self.log.append(("msg4",))
            self.got_msg4 = True
        else:
            self.log.append(("group2",))
            self.group_acked = True
        return []

    msg3_args = {}

    # -------------------------------------------------------- protected management
    def deauth(self, reason=3, protected=False, broadcast=False, subtype=12):
        """unicast: protected=True models a CCMP frame the driver decrypted"""
        da = b"\xff" * 6 if broadcast else self.sta
        frame = self.header(subtype, da, protected=protected and not broadcast) + struct.pack("<H", reason)
        return self.mgmt(frame, DECRYPTED if protected and not broadcast else 0)

    def bip_deauth(self, reason=3, ipn=None, key=None):
        if ipn is None:
            self.ipn += 1
            ipn = self.ipn
        hdr = self.header(12, b"\xff" * 6)
        body = struct.pack("<H", reason) + ie(76, struct.pack("<H", self.igtk_id) + ipn.to_bytes(6, "little") + bytes(8))
        aad = hdr[:2] + hdr[4:22]
        mic = aes_cmac(key or self.igtk, aad + body)[:8]
        return self.mgmt(hdr + body[:-8] + mic)

    def sa_query(self, action, tid, protected=True):
        return self.mgmt(self.header(13, protected=protected) + bytes([8, action]) + struct.pack("<H", tid),
                         DECRYPTED if protected else 0)
