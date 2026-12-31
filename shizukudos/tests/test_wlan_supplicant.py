# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end host tests of the shzwlan service logic against the reference access point (wlan_ref_ap.py).
Usage: test_wlan_supplicant.py <harness binary> [test name ...]   (run_wlan_host.py builds the harness and calls this)."""
import os
import struct
import subprocess
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wlan_ref_ap import (AKM_PSK, AKM_PSK256, AKM_SAE, AP, EV_EAPOL, EV_LINK_LOST, EV_MGMT, EV_SCAN_DONE, Event)  # noqa: E402

HARNESS = None
OP_SCAN, OP_JOIN, OP_TX_MGMT, OP_TX_EAPOL, OP_ASSOC, OP_SET_KEY, OP_SET_PORT, OP_LEAVE, OP_RADIO = 3, 5, 6, 7, 8, 9, 10, 11, 12
KEY_PAIRWISE, KEY_GROUP, KEY_IGTK = 1, 2, 3
(INFO, SCAN, NETWORKS, PROFILE_LIST, PROFILE_SET, PROFILE_GET, PROFILE_DELETE, PROFILE_POSITION, CONNECT, DISCONNECT,
 QUERY, RADIO_SET, AUTOCONF_SET) = range(1, 14)
ACM_SCAN_COMPLETE, ACM_START, ACM_COMPLETE, ACM_ATTEMPT_FAIL, ACM_PROFILE, ACM_DISCONNECTED = 7, 9, 10, 11, 15, 21
REASON_MISMATCH = 0x48014
REASON_NOT_COMPATIBLE = 0x20001


def profile(name="testnet", ssid=None, auth="WPA2PSK", key="correct horse battery", mode="manual", transition=False,
            hidden=False, extra=""):
    ssid = ssid or name
    enc = "none" if auth == "open" else "AES"
    shared = "" if auth == "open" else ("<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
                                        "<keyMaterial>%s</keyMaterial></sharedKey>" % key)
    return ('<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
            "<name>%s</name><SSIDConfig><SSID><name>%s</name></SSID>%s</SSIDConfig><connectionType>ESS</connectionType>"
            "<connectionMode>%s</connectionMode><MSM><security><authEncryption><authentication>%s</authentication>"
            "<encryption>%s</encryption><useOneX>false</useOneX>%s</authEncryption>%s</security></MSM>%s</WLANProfile>"
            % (name, ssid, "<nonBroadcast>true</nonBroadcast>" if hidden else "", mode, auth, enc,
               "<transitionMode>true</transitionMode>" if transition else "", shared, extra))


class Station:
    def __init__(self, aps, store=None):
        args = [HARNESS] + ([store] if store else [])
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.aps = aps
        self.ap = None
        self.now = 1000
        self.ops = []
        self.events = []
        self.notes = []
        self.keys = []
        self.port = 0
        self.stores = []
        self.response = None
        self.intercept = None       # f(station, event) -> list of events actually delivered
        self.drop_scan = False
        self.tick()

    def close(self):
        self.p.stdin.close()
        err = self.p.stderr.read().decode(errors="replace")
        rc = self.p.wait(timeout=60)
        if rc != 0 or "ERROR: " in err or "runtime error" in err:
            raise AssertionError("harness rc=%d\n%s" % (rc, err[-4000:]))

    def read(self, n):
        b = self.p.stdout.read(n)
        if len(b) != n:
            raise AssertionError("harness died: " + self.p.stderr.read().decode(errors="replace")[-4000:])
        return b

    def command(self, kind, payload):
        self.p.stdin.write(kind + struct.pack("<I", len(payload)) + payload)
        self.p.stdin.flush()
        while True:
            k = self.read(1)
            data = self.read(struct.unpack("<I", self.read(4))[0])
            if k == b"D":
                self.state = struct.unpack("<I", data)[0]
                return
            if k == b"O":
                self.radio(struct.unpack("<I", data[:4])[0], data[4:])
            elif k == b"N":
                src, code, reason, mode, secure = struct.unpack("<IIIIB", data[:17])
                n = data[20]
                self.notes.append(dict(source=src, code=code, reason=reason, mode=mode, ssid=data[21:21 + n],
                                       profile=data[56:].split(b"\0")[0].decode()))
            elif k == b"S":
                self.stores.append(data)
            elif k == b"A":
                self.allowed = bool(data[0])
            elif k == b"P":
                err, reason = struct.unpack("<II", data[:8])
                self.response = (err, reason, data[8:])

    def radio(self, op, data):
        self.ops.append((op, data))
        if op == OP_SCAN:
            ssid = data[8:8 + struct.unpack("<I", data[4:8])[0]]
            if not self.drop_scan:
                for ap in self.aps:
                    self.events.append(ap.mgmt(ap.beacon(8)))
                    if not ap.hidden or ssid == ap.ssid:
                        self.events.append(ap.mgmt(ap.beacon(5)))
                self.events.append(Event(EV_SCAN_DONE))
        elif op == OP_JOIN:
            found = [a for a in self.aps if a.bssid == data[:6]]
            self.ap = found[0] if found else None
        elif op == OP_TX_MGMT and self.ap:
            self.events += self.ap.rx_mgmt(data)
        elif op == OP_TX_EAPOL and self.ap:
            self.events += self.ap.rx_eapol(data)
            if self.ap.got_msg4:
                self.ap.keys_live = True
        elif op == OP_SET_KEY:
            t, idx, cipher, n = data[:4]
            self.keys.append(dict(type=t, index=idx, cipher=cipher, key=data[4:4 + n], rsc=data[36:44]))
        elif op == OP_SET_PORT:
            self.port = struct.unpack("<I", data)[0]
        elif op == OP_LEAVE:
            self.port = 0

    def deliver(self, ev):
        self.command(b"E", struct.pack("<IIHb", ev.kind, ev.flags, ev.freq, ev.rssi) + ev.data)

    def pump(self):
        guard = 0
        while self.events:
            ev = self.events.pop(0)
            for e in (self.intercept(self, ev) if self.intercept else [ev]):
                self.deliver(e)
            guard += 1
            assert guard < 500, "event loop does not settle"

    def inject(self, *evs):
        self.events += evs
        self.pump()

    def tick(self):
        self.command(b"T", struct.pack("<Q", self.now))

    def advance(self, ms, step=100):
        end = self.now + ms
        while self.now < end:
            self.now += step
            self.tick()
            self.pump()

    def request(self, op, arg=0, payload=b""):
        self.command(b"R", struct.pack("<II", op, arg) + payload)
        rsp = self.response
        self.pump()
        return rsp

    def set_profile(self, xml, overwrite=1):
        return self.request(PROFILE_SET, overwrite, xml.encode())

    def connect(self, name, bssid=None, mode=0, xml=None):
        payload = struct.pack("<IB6sB", mode, 1 if bssid else 0, bssid or bytes(6), 0) + bytes(36)
        payload += name.encode().ljust(256, b"\0") + (xml.encode() if xml else b"")
        return self.request(CONNECT, 0, payload)

    def scan(self, ssid=b""):
        return self.request(SCAN, 0, bytes([len(ssid)]) + ssid.ljust(32, b"\0") + bytes(3))

    def networks(self):
        data = self.request(NETWORKS)[2]
        out = []
        for i in range(0, len(data), 304):
            r = data[i:i + 304]
            out.append(dict(ssid=r[1:1 + r[0]], security=r[33], count=r[34], quality=r[35], flags=r[37], transition=r[38],
                            reason=struct.unpack("<I", r[44:48])[0], profile=r[48:].split(b"\0")[0].decode()))
        return out

    def query(self):
        r = self.request(QUERY)[2]
        state, mode = struct.unpack("<II", r[:8])
        return dict(state=state, mode=mode, radio=r[8], security=r[9], mfp=r[11], bssid=r[20:26],
                    reason=struct.unpack("<I", r[64:68])[0], profile=r[68:].split(b"\0")[0].decode())

    def set_keys(self, kind):
        return [k for k in self.keys if k["type"] == kind]

    def notes_of(self, code):
        return [n for n in self.notes if n["code"] == code and n["source"] == 8]

    @property
    def connected(self):
        return self.state == 7 and self.port == 1


def joined(ap, xml=None, name=None, station=None, advance=3000):
    s = station or Station([ap])
    assert s.set_profile(xml or profile(ssid=ap.ssid.decode()))[0] == 0, s.response
    assert s.connect(name or "testnet")[0] == 0, s.response
    s.advance(advance)
    return s


def check_keys(s, ap):
    tk = s.set_keys(KEY_PAIRWISE)
    assert len(tk) == 1 and tk[0]["key"] == ap.ptk[32:48] and tk[0]["cipher"] == 4, tk
    g = s.set_keys(KEY_GROUP)
    assert len(g) == 1 and g[0]["key"] == ap.gtk and g[0]["index"] == ap.gtk_id, g
    assert g[0]["rsc"][:6] == ap.gtk_rsc.to_bytes(6, "little")
    i = s.set_keys(KEY_IGTK)
    if ap.sta_caps & 0x80:
        assert len(i) == 1 and i[0]["key"] == ap.igtk and i[0]["index"] == ap.igtk_id and i[0]["cipher"] == 6, i
    else:
        assert not i
    # message 4 must leave before the pairwise key is installed
    order = [op for op, d in s.ops if op in (OP_TX_EAPOL, OP_SET_KEY)]
    assert order[:3] == [OP_TX_EAPOL, OP_TX_EAPOL, OP_SET_KEY], order


# ------------------------------------------------------------------------------------------------ handshakes
def test_wpa2_psk():
    ap = AP()
    s = joined(ap)
    assert s.connected and ap.got_msg4, (s.state, ap.log)
    assert ap.akm == AKM_PSK and not ap.sta_caps & 0x80
    check_keys(s, ap)
    assert s.notes_of(ACM_COMPLETE)[-1]["reason"] == 0
    q = s.query()
    assert q["state"] == 1 and q["bssid"] == ap.bssid and q["profile"] == "testnet", q
    s.close()


def test_wpa2_psk_sha256_pmf():
    ap = AP(akms=(AKM_PSK, AKM_PSK256), mfpc=True)
    s = joined(ap)
    assert s.connected and ap.akm == AKM_PSK256 and ap.sta_caps & 0x80, (ap.akm, ap.log)
    check_keys(s, ap)
    s.close()


def test_wpa2_psk_sha1_pmf():
    ap = AP(mfpc=True)
    s = joined(ap)
    assert s.connected and ap.akm == AKM_PSK and ap.sta_caps & 0xc0 == 0x80
    check_keys(s, ap)
    s.close()


def sae_case(**kw):
    ap = AP(akms=(AKM_SAE,), mfpc=True, mfpr=True, **kw)
    s = joined(ap, profile(ssid="testnet", auth="WPA3SAE"), advance=6000)
    assert s.connected and ap.akm == AKM_SAE and ap.sta_caps & 0xc0 == 0xc0, (s.state, ap.log)
    check_keys(s, ap)
    return s, ap


def test_wpa3_sae_hunting_and_pecking():
    s, ap = sae_case()
    assert ("sae-commit", "hnp") in ap.log
    s.close()


def test_wpa3_sae_hash_to_element():
    s, ap = sae_case(h2e=True)
    assert ("sae-commit", "h2e") in ap.log
    s.close()


def test_sae_anti_clogging_hnp():
    s, ap = sae_case(anti_clogging=True)
    assert ("sae-token-required",) in ap.log and ("sae-token-ok",) in ap.log
    s.close()


def test_sae_anti_clogging_h2e():
    s, ap = sae_case(anti_clogging=True, h2e=True)
    assert ("sae-token-ok",) in ap.log and ("sae-commit", "h2e") in ap.log
    s.close()


def test_transition_mode_prefers_sae():
    ap = AP(akms=(AKM_PSK, AKM_SAE), mfpc=True)
    s = joined(ap, profile(auth="WPA3SAE", transition=True))
    assert s.connected and ap.akm == AKM_SAE, ap.log
    s.close()


def test_transition_profile_falls_back_to_wpa2_only_network():
    ap = AP()
    s = joined(ap, profile(auth="WPA3SAE", transition=True))
    assert s.connected and ap.akm == AKM_PSK, ap.log
    s.close()


def test_wpa3_profile_refuses_wpa2_network():
    ap = AP()
    s = joined(ap, profile(auth="WPA3SAE"), advance=40000)
    assert not s.connected and ("assoc",) not in ap.log
    assert s.query()["reason"] == REASON_NOT_COMPATIBLE, s.query()
    s.close()


def test_open_network():
    ap = AP(rsn=False, privacy=False)
    s = joined(ap, profile(auth="open"))
    assert s.connected and not s.keys, ap.log
    s.close()


def test_open_profile_refuses_secured_network():
    s = joined(AP(), profile(auth="open"), advance=30000)
    assert not s.connected and ("auth-open",) not in s.aps[0].log
    s.close()


def test_wep_and_tkip_are_refused():
    for ap in (AP(rsn=False, privacy=True), AP(group=2), AP(pairwise=2), AP(group=1), AP(akms=(1,)),
               AP(akms=(AKM_SAE,), mfpc=False)):
        s = joined(ap, profile(auth="WPA3SAE" if AKM_SAE in ap.akms else "WPA2PSK"), advance=30000)
        assert not s.connected and ("assoc",) not in ap.log and ("auth-open",) not in ap.log, ap.log
        n = s.networks()
        assert n and n[0]["flags"] & 1 == 0, n
        s.close()


def test_wrong_passphrase_wpa2():
    ap = AP(password=b"the real passphrase")
    s = joined(ap, advance=20000)
    assert not s.connected and not s.keys and ap.log.count(("bad-mic-2",)) == 4, ap.log
    assert s.notes_of(ACM_COMPLETE)[-1]["reason"] == REASON_MISMATCH, s.notes[-1]
    # one attempt: the passphrase is as wrong on a retry
    assert ap.log.count(("assoc",)) == 1
    s.close()


def test_silent_access_point_is_a_timeout():
    ap = AP(password=b"the real passphrase")
    ap.silent_on_bad_mic = True
    s = joined(ap, advance=12000)
    assert not s.connected and s.notes_of(ACM_COMPLETE)[-1]["reason"] == 0x38007, s.notes[-1]
    s.close()


def test_wrong_passphrase_sae():
    ap = AP(akms=(AKM_SAE,), mfpc=True, mfpr=True, password=b"the real passphrase")
    s = joined(ap, profile(auth="WPA3SAE"), advance=8000)
    assert not s.connected and not s.keys and ap.sae_failed
    assert s.notes_of(ACM_COMPLETE)[-1]["reason"] == REASON_MISMATCH, s.notes[-1]
    s.close()


def test_hidden_network():
    ap = AP()
    ap.hidden = True
    s = joined(ap, profile(hidden=True), advance=6000)
    assert s.connected, (s.state, ap.log)
    assert any(op == OP_SCAN and d[4] == 7 and d[8:15] == b"testnet" for op, d in s.ops), "no directed probe"
    s.close()


# ------------------------------------------------------------------------------------------------ downgrade, replay
def msg3_case(mutate, **apkw):
    ap = AP(akms=(AKM_SAE,), mfpc=True, mfpr=True, h2e=True, **apkw) if apkw.pop("sae", False) else AP(**apkw)
    ap.msg3_args = mutate(ap)
    s = joined(ap, profile(auth="WPA3SAE" if AKM_SAE in ap.akms else "WPA2PSK"), advance=1500)
    assert not s.keys and not s.connected, (s.keys, s.state)
    assert ("msg2",) in ap.log
    assert ("sta-deauth", 1) in ap.log, ap.log
    s.close()


def test_rsne_downgrade_in_msg3_aborts():
    msg3_case(lambda ap: dict(rsne=AP(akms=(AKM_PSK, AKM_PSK256), mfpc=True).rsne()))


def test_rsnxe_stripped_from_beacon_aborts():
    # the access point advertises no RSNXE, but authenticates one in message 3
    msg3_case(lambda ap: dict(rsnxe=b"\xf4\x01\x20"))


def test_msg3_without_rsne_aborts():
    msg3_case(lambda ap: dict(rsne=b""))


def test_msg3_without_igtk_under_pmf_aborts():
    msg3_case(lambda ap: dict(igtk=False), mfpc=True)


def test_bad_mic_msg3_is_dropped():
    ap = AP()

    def flip(st, ev):
        if ev.kind == EV_EAPOL and ev.data[5:7] == b"\x13\xca":
            return [Event(EV_EAPOL, ev.data[:81] + bytes([ev.data[81] ^ 1]) + ev.data[82:])]
        return [ev]
    s = Station([ap])
    s.intercept = flip
    joined(ap, station=s, advance=1000)
    assert not s.keys and not s.connected and ap.log.count(("msg4",)) == 0
    s.intercept = None
    s.inject(ap.msg3())                      # the retransmission with a good MIC completes
    assert s.connected and len(s.set_keys(KEY_PAIRWISE)) == 1
    s.close()


def test_msg3_retransmission_never_reinstalls():
    ap = AP(mfpc=True)
    seen = []

    def record(st, ev):
        if ev.kind == EV_EAPOL and ev.data[5:7] == b"\x13\xca":
            seen.append(ev.data)
        return [ev]
    s = Station([ap])
    s.intercept = record
    joined(ap, station=s)
    assert s.connected
    before = len(s.keys)
    msg4s = ap.log.count(("msg4",))
    s.inject(ap.msg3())                       # the AP missed message 4: higher replay counter
    assert ap.log.count(("msg4",)) == msg4s + 1 and len(s.keys) == before and s.connected
    txs = sum(1 for op, _ in s.ops if op == OP_TX_EAPOL)
    s.inject(Event(EV_EAPOL, seen[0]), Event(EV_EAPOL, seen[-1]))        # an attacker replays old frames
    assert sum(1 for op, _ in s.ops if op == OP_TX_EAPOL) == txs and len(s.keys) == before
    s.close()


def test_group_rekey_and_group_replay():
    ap = AP(mfpc=True)
    s = joined(ap)
    old = ap.group1()                          # same keys again
    s.inject(old)
    assert ap.group_acked and len(s.set_keys(KEY_GROUP)) == 1 and len(s.set_keys(KEY_IGTK)) == 1, "reinstalled the same key"
    ap.gtk, ap.gtk_id, ap.igtk, ap.igtk_id, ap.ipn = os.urandom(16), 2, os.urandom(16), 5, 9
    new = ap.group1()
    s.inject(new)
    g, i = s.set_keys(KEY_GROUP), s.set_keys(KEY_IGTK)
    assert len(g) == 2 and g[1]["key"] == ap.gtk and g[1]["index"] == 2 and len(i) == 2 and i[1]["index"] == 5
    acks = ap.log.count(("group2",))
    s.inject(new, old)                         # replays: no answer, no installation
    assert len(s.keys) == 1 + 2 + 2 and ap.log.count(("group2",)) == acks
    assert s.connected
    s.close()


def test_forged_msg1_after_connect_is_ignored():
    ap = AP()
    s = joined(ap)
    txs = sum(1 for op, _ in s.ops if op == OP_TX_EAPOL)
    forged = ap.key_frame(0x0088, os.urandom(32), mic=False)
    s.inject(Event(EV_EAPOL, forged, 0))        # unprotected
    assert sum(1 for op, _ in s.ops if op == OP_TX_EAPOL) == txs and s.connected
    s.close()


def test_malformed_eapol_is_ignored():
    ap = AP()
    s = joined(ap)
    for data in (b"", b"\x02\x03", os.urandom(98), os.urandom(400), ap.group1().data[:120]):
        s.inject(Event(EV_EAPOL, data, 1))
    assert s.connected and len(s.keys) == 2
    s.close()


# ------------------------------------------------------------------------------------------------ PMF
def pmf():
    ap = AP(akms=(AKM_SAE,), mfpc=True, mfpr=True)
    s = joined(ap, profile(auth="WPA3SAE"), advance=4000)
    assert s.connected
    ap.log.clear()
    return ap, s


def queries(ap):
    return [b for t, b in (x for x in ap.log if x[0] == "action") if b[0] == 8 and b[1] == 0]


def test_pmf_unprotected_deauth_starts_sa_query():
    ap, s = pmf()
    s.inject(ap.deauth(reason=7))
    assert s.connected and len(queries(ap)) == 1
    tid = struct.unpack("<H", queries(ap)[0][2:4])[0]
    s.inject(ap.sa_query(1, (tid + 1) & 0xffff))         # wrong transaction: keeps asking
    s.advance(400)
    assert len(queries(ap)) >= 2 and s.connected
    s.inject(ap.sa_query(1, tid, protected=False))        # unprotected answer does not count
    s.inject(ap.sa_query(1, tid))
    n = len(queries(ap))
    s.advance(2000)
    assert s.connected and len(queries(ap)) == n
    s.close()


def test_pmf_sa_query_timeout_disconnects_and_reconnects():
    ap, s = pmf()
    s.inject(ap.deauth(reason=6))
    s.advance(1100)
    assert s.notes_of(ACM_DISCONNECTED) and s.port == 0
    ap.reset()
    s.advance(8000)
    assert s.connected, (s.state, ap.log)
    s.close()


def test_pmf_other_unprotected_deauth_ignored():
    ap, s = pmf()
    s.inject(ap.deauth(reason=3), ap.deauth(reason=1, subtype=10), ap.deauth(reason=3, broadcast=True))
    s.advance(3000)
    assert s.connected and not queries(ap)
    s.close()


def test_pmf_bip_broadcast_deauth():
    ap, s = pmf()
    s.inject(ap.bip_deauth(key=os.urandom(16)))           # forged
    assert s.connected
    s.inject(ap.bip_deauth(ipn=1))                         # replayed packet number
    assert s.connected
    good = ap.bip_deauth()
    truncated = Event(EV_MGMT, good.data[:-1])
    s.inject(truncated)
    assert s.connected
    s.inject(good)
    assert not s.connected and s.notes_of(ACM_DISCONNECTED)
    s.close()


def test_pmf_protected_unicast_deauth_accepted():
    ap, s = pmf()
    s.inject(ap.deauth(reason=3, protected=True))
    assert not s.connected and s.notes_of(ACM_DISCONNECTED)
    s.close()


def test_pmf_answers_sa_query():
    ap, s = pmf()
    s.inject(ap.sa_query(0, 0x1234))
    assert [b for t, b in ap.log if t == "action"] == [b"\x08\x01\x34\x12"], ap.log
    s.close()


def test_without_pmf_deauth_disconnects():
    ap = AP()
    s = joined(ap)
    s.inject(ap.deauth(reason=3))
    assert not s.connected and s.notes_of(ACM_DISCONNECTED)
    s.close()


def test_deauth_from_stranger_ignored():
    ap = AP()
    s = joined(ap)
    other = AP(bssid=b"\x02\xaa\xbb\x00\x00\x09")
    other.sta = ap.sta
    s.inject(other.deauth())
    assert s.connected
    s.close()


# ------------------------------------------------------------------------------------------------ reconnect, profiles
def test_link_lost_reconnects_with_backoff():
    ap = AP()
    s = joined(ap)
    s.drop_scan = True
    s.aps = []
    joins = sum(1 for op, _ in s.ops if op == OP_JOIN)
    s.inject(Event(EV_LINK_LOST))
    assert not s.connected
    ap.reset()
    s.advance(500)
    assert sum(1 for op, _ in s.ops if op == OP_JOIN) == joins, "reconnected without waiting"
    s.drop_scan = False
    s.aps = [ap]
    s.advance(30000, 250)
    assert s.connected, (s.state, ap.log)
    s.close()


def test_user_disconnect_stays_disconnected():
    ap = AP()
    s = joined(ap, profile(mode="auto"))
    assert s.request(DISCONNECT)[0] == 0
    assert ("sta-deauth", 3) in ap.log and not s.connected
    ap.reset()
    s.advance(60000, 500)
    assert not s.connected
    assert s.connect("testnet")[0] == 0
    s.advance(3000)
    assert s.connected
    s.close()


def test_auto_connect_priority_and_signal():
    home = AP(ssid=b"home", bssid=b"\x02\xaa\xbb\x00\x00\x02", rssi=-70)
    home2 = AP(ssid=b"home", bssid=b"\x02\xaa\xbb\x00\x00\x03", rssi=-40)
    cafe = AP(ssid=b"cafe", bssid=b"\x02\xaa\xbb\x00\x00\x04", rssi=-20)
    s = Station([home, home2, cafe])
    s.request(AUTOCONF_SET, 0)
    assert s.set_profile(profile("home", mode="auto"))[0] == 0
    assert s.set_profile(profile("cafe", mode="auto"))[0] == 0
    s.request(AUTOCONF_SET, 1)
    s.advance(5000)
    assert s.connected and s.query()["bssid"] == home2.bssid, s.query()     # preference first, then signal
    s.request(DISCONNECT)
    assert s.request(PROFILE_POSITION, 0, b"cafe\0")[0] == 0
    s.request(AUTOCONF_SET, 1)
    s.advance(5000)
    assert s.connected and s.query()["profile"] == "cafe", s.query()
    n = {x["ssid"]: x for x in s.networks()}
    assert n[b"home"]["count"] == 2 and n[b"home"]["profile"] == "home" and n[b"cafe"]["flags"] & 1, n
    s.close()


def test_next_access_point_after_a_refusal():
    bad = AP(rssi=-30)
    bad.rx_auth = lambda sa, body: [bad.mgmt(bad.header(11) + struct.pack("<HHH", 0, 2, 17))]
    bad.sta = b"\x02\x11\x22\x33\x44\x55"
    good = AP(bssid=b"\x02\xaa\xbb\x00\x00\x07", rssi=-60)
    s = Station([bad, good])
    joined(good, station=s)
    assert s.connected and s.query()["bssid"] == good.bssid
    s.close()


def test_profile_store_and_requests():
    ap = AP()
    with tempfile.TemporaryDirectory() as d:
        store = os.path.join(d, "store")
        s = Station([ap], store)
        assert s.set_profile(profile(mode="auto"))[0] == 0
        assert s.set_profile(profile(name="sae", auth="WPA3SAE", key="sae only password"))[0] == 0
        assert s.set_profile(profile(), overwrite=0)[0] == 183
        data = open(store, "rb").read()
        assert b"correct horse" not in data, "the WPA2 passphrase reached the disk"
        import hashlib
        assert hashlib.pbkdf2_hmac("sha1", b"correct horse battery", b"testnet", 4096, 32).hex().upper().encode() in data
        assert b"sae only password" in data       # SAE needs the password itself
        xml = s.request(PROFILE_GET, 0, b"sae\0")[2]
        assert b"sae only password" not in xml and b"<protected>true</protected>" in xml
        assert s.request(PROFILE_GET, 0, b"nope\0")[0] == 1168
        assert s.set_profile(xml.rstrip(b"\0").decode())[0] == 0, "a profile read back must be settable"
        assert s.set_profile(xml.rstrip(b"\0").decode().replace("WPA3SAE", "WPA2PSK"))[0] == 1206, "kept key on a downgrade"
        s.close()
        ap.reset()
        s = Station([ap], store)                     # restart: profiles reload, the network is joined by itself
        s.advance(5000)
        assert s.connected and s.query()["profile"] == "testnet", (s.state, ap.log)
        assert s.request(PROFILE_DELETE, 0, b"testnet\0")[0] == 0 and not s.connected
        names = s.request(PROFILE_LIST)[2]
        assert len(names) == 256 and names.startswith(b"sae\0")
        s.close()


def test_sender_policy():
    s = Station([])
    info, scan, networks, plist, pset, pget, pdelete, position, connect, disconnect, query, radio, autoconf = range(1, 14)
    subscribe = 14
    looking = (info, networks, plist, pget, query, subscribe)
    changing = (scan, pset, pdelete, position, connect, disconnect, radio, autoconf)

    def allowed(op, flags, integrity):
        s.command(b"A", struct.pack("<III", op, flags, integrity))
        return s.allowed

    for op in looking + changing:
        assert allowed(op, 0, 0x2000) and allowed(op, 2, 0x3000), op
        assert not allowed(op, 1, 0x2000), ("sandboxed", op)
        assert not allowed(op, 4, 0x2000), ("unknown sender", op)
    assert all(allowed(op, 0, 0x1000) for op in looking)
    assert not any(allowed(op, 0, 0x1000) for op in changing)
    s.close()


def test_keyless_update_cannot_add_the_wpa2_fallback():
    s = Station([])
    assert s.set_profile(profile(name="sae", auth="WPA3SAE", key="sae only password"))[0] == 0
    xml = s.request(PROFILE_GET, 0, b"sae\0")[2].rstrip(b"\0").decode()
    wider = xml.replace("</useOneX>", "</useOneX><transitionMode>true</transitionMode>")
    assert wider != xml and s.set_profile(wider)[0] == 1206, "the kept passphrase would be used with WPA2"
    s.close()


def test_bad_profiles():
    s = Station([])
    bad = [
        "", "<WLANProfile>", "<a/>", profile(key="short"), profile(key="x" * 64), profile(auth="WPA2"),
        profile(auth="WPA2PSK").replace("AES", "TKIP"), profile(auth="shared"),
        profile().replace("<useOneX>false", "<useOneX>true"),
        '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">]>' + profile(),
        profile().replace("<protected>false", "<protected>true"),
        profile().replace("<name>testnet</name><SSIDConfig>", "<name>a</name><name>b</name><SSIDConfig>"),
        profile(ssid="s" * 33), "<WLANProfile>" * 50, profile() + "<WLANProfile/>",
    ]
    for x in bad:
        r = s.set_profile(x)
        assert r[0] in (1206, 87), (x[:120], r[:2])
    ok = profile(name="a &amp; &#x41;<!-- c -->", ssid="<![CDATA[net<1>]]>")
    assert s.set_profile(ok)[0] == 0, s.response
    assert s.request(PROFILE_LIST)[2].startswith(b"a & A\0")
    for op, payload in ((SCAN, b"\x40" + bytes(35)), (CONNECT, b"short"), (PROFILE_GET, b"x" * 300), (99, b""),
                        (PROFILE_POSITION, b"a & A\0")):
        r = s.request(op, 1000, payload)
        assert r[0] in (87, 50, 1168), (op, r[:2])
    s.close()


def test_radio_off():
    ap = AP()
    s = joined(ap, profile(mode="auto"))
    assert s.request(RADIO_SET, 0)[0] == 0
    assert not s.connected and (OP_RADIO, struct.pack("<I", 0)) in s.ops
    assert s.connect("testnet")[0] == 5023 and s.scan()[0] == 5023
    s.advance(20000, 500)
    assert not s.connected
    ap.reset()
    assert s.request(RADIO_SET, 1)[0] == 0
    s.advance(5000)
    assert s.connected, (s.state, ap.log)
    s.close()


def test_scan_without_done_times_out():
    s = Station([])
    s.drop_scan = True
    s.scan()
    s.advance(20000, 500)
    assert [n for n in s.notes if n["code"] == 8], "no scan_fail notification"
    s.close()


def main():
    global HARNESS
    HARNESS = sys.argv[1]
    wanted = sys.argv[2:]
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and (not wanted or n in wanted)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS", name)
        except Exception:
            failed += 1
            print("FAIL", name)
            traceback.print_exc()
    print("wlan supplicant: %d passed, %d failed" % (len(tests) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
