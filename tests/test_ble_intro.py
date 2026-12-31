"""BLE introduction handshake + Wi-Fi Aware token (daemon v8.36.0): nothing identifying moves over
GATT before both sides prove the pairing, and the Aware publish carries a resolvable token, never the key.

- no node-key bytes in any pre-auth GATT message (M1-M3, the M4 proof) or in an Aware token
- a stranger (client or server) gets nothing and is closed; a paired peer completes the exchange
- replayed nonces and replayed proofs are refused; other protocol versions fail closed
- live daemon: POST /api/ble/intro, GET /api/radio/aware-token, POST /api/radio/aware-resolve,
  POST /api/sync/peers {"rpa"}; GET /api/ble/introduction is gone

Run: python -m unittest tests/test_ble_intro.py -v
"""
import base64
import json
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "Admin"))
sys.path.insert(0, str(ROOT / "tests"))

import omni_ble_discovery_engine as ble  # noqa: E402
from test_telemetry_summary import Daemon, _OPENER, _http  # noqa: E402
from test_ble_met import hello_bytes, make_peer  # noqa: E402

MESH_KEY = bytes(range(32, 64))
A_ID, B_ID = "a1" * 32, "b2" * 32
V = ble.INTRO_VERSION


def _windows(hexkey: str, n: int = 4) -> set:
    raw = bytes.fromhex(hexkey)
    return {raw[i:i + n] for i in range(len(raw) - n + 1)}


def _leaks(data: bytes, *ids) -> bool:
    return any(w in data for i in ids for w in _windows(i)) or any(i.encode() in data for i in ids)


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def handshake(client, server, k_client, server_cands, pa=b'{"who":"a"}', pb=b'{"who":"b"}'):
    """Runs M1..M5; returns (transcript, client result, server result)."""
    sid_c, m1 = client.client_start(B_ID, k_client, pa)
    r2 = server.server_step(None, m1, server_cands, lambda _p: pb)
    r3 = client.client_step(sid_c, r2["reply"])
    r4 = server.server_step(r2["sid"], r3["reply"], server_cands, lambda _p: pb)
    r5 = client.client_step(sid_c, r4["reply"])
    r6 = server.server_step(r2["sid"], r5["reply"], server_cands, lambda _p: pb)
    return [m1, r2["reply"], r3["reply"], r4["reply"], r5["reply"]], r5, r6


class IntroEngineTests(unittest.TestCase):
    def setUp(self):
        self.k = ble.intro_key(MESH_KEY)
        self.c, self.s = ble.BleIntro(Clock()), ble.BleIntro(Clock())

    def test_paired_peers_complete_and_exchange_sealed_payloads(self):
        msgs, rc, rs = handshake(self.c, self.s, self.k, [(A_ID, self.k)])
        self.assertTrue(rc["done"] and rs["done"])
        self.assertEqual(rc["payload"], b'{"who":"b"}')     # client got the server's introduction
        self.assertEqual(rs["payload"], b'{"who":"a"}')     # server got the client's
        self.assertEqual(rs["peer"], A_ID)                  # the proof named the pairing
        self.assertTrue(all(m[0] == V for m in msgs))
        self.assertNotIn(b"who", msgs[3] + msgs[4])         # introductions travel sealed
        self.assertEqual(self.s.open_sessions(), 0)

    def test_no_key_bytes_before_mutual_proof(self):
        msgs, _, _ = handshake(self.c, self.s, self.k, [(A_ID, self.k)],
                               pa=json.dumps({"h": A_ID}).encode(), pb=json.dumps({"h": B_ID}).encode())
        pre_auth = msgs[0] + msgs[1] + msgs[2] + msgs[3][:2 + ble.INTRO_PROOF_BYTES]
        self.assertFalse(_leaks(pre_auth, A_ID, B_ID))
        self.assertFalse(_leaks(msgs[3] + msgs[4], A_ID, B_ID))      # sealed parts too
        self.assertFalse(any(w in b"".join(msgs) for w in _windows(MESH_KEY.hex())))
        self.assertFalse(any(w in b"".join(msgs) for w in _windows(self.k.hex())))

    def test_stranger_client_gets_nothing_and_is_closed(self):
        served = []
        stranger_k = ble.intro_key(b"s" * 32)
        sid_c, m1 = self.c.client_start(B_ID, stranger_k, b"x")
        r2 = self.s.server_step(None, m1, [(A_ID, self.k)], lambda p: served.append(p) or b"secret")
        self.assertEqual(len(r2["reply"]), 2 + ble.INTRO_NONCE_BYTES)        # only a random nonce
        r3 = self.c.client_step(sid_c, r2["reply"])
        with self.assertRaises(ble.IntroError):
            self.s.server_step(r2["sid"], r3["reply"], [(A_ID, self.k)], lambda p: served.append(p) or b"secret")
        self.assertEqual(served, [])                                          # payload never built
        self.assertEqual(self.s.open_sessions(), 0)                          # session dropped
        with self.assertRaises(ble.IntroError):                               # and stays dropped
            self.s.server_step(r2["sid"], r3["reply"], [(A_ID, self.k)], lambda p: b"secret")

    def test_stranger_server_cannot_pass_client_check(self):
        fake = ble.BleIntro(Clock())
        other = ble.intro_key(b"o" * 32)
        sid_c, m1 = self.c.client_start(B_ID, self.k, b"mine")
        r2 = fake.server_step(None, m1, [(A_ID, other)], lambda p: b"x")
        r3 = self.c.client_step(sid_c, r2["reply"])
        with self.assertRaises(ble.IntroError):                    # fake can't verify our proof
            fake.server_step(r2["sid"], r3["reply"], [(A_ID, other)], lambda p: b"x")
        forged = bytes([V, ble.M_ACCEPT]) + b"\0" * (ble.INTRO_PROOF_BYTES + 32)
        with self.assertRaises(ble.IntroError):                    # nor forge the server proof
            self.c.client_step(sid_c, forged)

    def test_replayed_nonce_and_proof_rejected(self):
        sid_c, m1 = self.c.client_start(B_ID, self.k, b"a")
        r2 = self.s.server_step(None, m1, [(A_ID, self.k)], lambda p: b"b")
        with self.assertRaises(ble.IntroError):                    # same M1 again
            self.s.server_step(None, m1, [(A_ID, self.k)], lambda p: b"b")
        r3 = self.c.client_step(sid_c, r2["reply"])
        # a recorded proof is bound to the old server nonce: useless in a new session
        sid2, m1b = ble.BleIntro(Clock()).client_start(B_ID, self.k, b"a")
        r2b = self.s.server_step(None, m1b, [(A_ID, self.k)], lambda p: b"b")
        with self.assertRaises(ble.IntroError):
            self.s.server_step(r2b["sid"], r3["reply"], [(A_ID, self.k)], lambda p: b"b")
        # a client refuses a server nonce it has seen before
        c2 = ble.BleIntro(Clock())
        s1, _ = c2.client_start(B_ID, self.k, b"a")
        c2.client_step(s1, r2["reply"])
        s2, _ = c2.client_start(B_ID, self.k, b"a")
        with self.assertRaises(ble.IntroError):
            c2.client_step(s2, r2["reply"])

    def test_version_mismatch_fails_closed(self):
        for other in {(V - 1) & 0xFF, (V + 1) & 0xFF, ble.RPA_FRAME_VERSION} - {V}:
            m1 = bytes([other, ble.M_HELLO]) + b"\1" * ble.INTRO_NONCE_BYTES
            with self.assertRaises(ble.IntroError):
                ble.BleIntro(Clock()).server_step(None, m1, [(A_ID, self.k)], lambda p: b"b")
            sid_c, good = self.c.client_start(B_ID, self.k, b"a")
            r2 = ble.BleIntro(Clock()).server_step(None, good, [(A_ID, self.k)], lambda p: b"b")
            with self.assertRaises(ble.IntroError):
                self.c.client_step(sid_c, bytes([other]) + r2["reply"][1:])
        with self.assertRaises(ble.IntroError):                    # a legacy plain-read blob is no message
            ble.BleIntro(Clock()).server_step(None, b'{"h":"' + A_ID.encode() + b'"}', [(A_ID, self.k)], lambda p: b"")

    def test_new_server_sessions_are_rate_limited_and_expire(self):
        clock = Clock()
        srv = ble.BleIntro(clock)
        ok = 0
        for _ in range(ble.INTRO_RATE_BURST + 3):
            _, m1 = ble.BleIntro(Clock()).client_start(B_ID, self.k, b"a")
            try:
                srv.server_step(None, m1, [(A_ID, self.k)], lambda p: b"b")
                ok += 1
            except ble.IntroError as e:
                self.assertIn(str(e), ("rate limited",))
        self.assertLessEqual(ok, min(ble.INTRO_RATE_BURST, ble.INTRO_MAX_SESSIONS))
        clock.t += ble.INTRO_SESSION_TTL_S + 1
        self.assertEqual(srv.open_sessions(), 0)


class AwareTokenTests(unittest.TestCase):
    def test_aware_token_resolves_for_peer_only_and_is_unlinkable(self):
        ka, kb = ble.aware_key(MESH_KEY), ble.rpa_key(MESH_KEY)
        self.assertNotEqual(ka, kb)
        self.assertNotEqual(ka, ble.intro_key(MESH_KEY))
        p = ble.rpa_period()
        frame = ble.build_rpa_frame([ka], A_ID, p)
        self.assertFalse(_leaks(frame, A_ID))
        self.assertEqual(ble.resolve_rpa_frame(frame, [(A_ID, ka)]), A_ID)
        self.assertIsNone(ble.resolve_rpa_frame(frame, [(A_ID, kb)]))          # BLE key can't link it
        self.assertIsNone(ble.resolve_rpa_frame(frame, [(A_ID, ble.aware_key(b"z" * 32))]))


class IntroDaemonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="omni_intro_"))
        cls.d = Daemon(cls.tmp, "intro")
        cls.sk, cls.peer = make_peer()
        omni = cls.d.home / ".omni"
        omni.mkdir(parents=True, exist_ok=True)
        mk = base64.urlsafe_b64encode(MESH_KEY).rstrip(b"=").decode()
        (omni / "paired_peers.json").write_text(json.dumps({"version": 1, "peers": [
            {"pubkey": cls.peer, "mesh_key": mk, "name": "peer", "host": "", "port": 5005,
             "paired_at": 1, "last_seen": 1}]}))
        cls.d.start()
        cls.k = ble.intro_key(MESH_KEY)

    @classmethod
    def tearDownClass(cls):
        cls.d.stop()

    def step(self, body):
        return _http(f"{self.d.ipc}/api/ble/intro", body)

    def my_intro(self, endpoints=None):
        ts = int(time.time() * 1000)
        return json.dumps({"h": self.peer, "m": self.d.mesh, "n": "Peer", "t": ts,
                           "s": self.sk.sign(hello_bytes(self.peer, self.d.mesh, ts)).hex(),
                           "e": endpoints or [{"h": "192.0.2.91", "p": 5005}]}).encode()

    def test_paired_peer_completes_exchange_with_daemon_server(self):
        me = ble.BleIntro()
        sid_c, m1 = me.client_start(self.d.node_id, self.k, self.my_intro())
        code, r2, _ = self.step({"role": "server", "msg": m1.hex()})
        self.assertEqual(code, 200, r2)
        self.assertFalse(r2["close"])
        self.assertFalse(_leaks(json.dumps(r2).encode(), self.d.node_id))
        r3 = me.client_step(sid_c, bytes.fromhex(r2["msg"]))
        code, r4, _ = self.step({"role": "server", "sid": r2["sid"], "msg": r3["reply"].hex(),
                                 "endpoints": [{"host": "192.0.2.5", "port": 5005}]})
        self.assertEqual(code, 200, r4)
        r5 = me.client_step(sid_c, bytes.fromhex(r4["msg"]))
        theirs = json.loads(r5["payload"])
        self.assertEqual(theirs["h"], self.d.node_id)                  # daemon's identity, after both proofs
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(theirs["h"])).verify(
            bytes.fromhex(theirs["s"]), hello_bytes(theirs["h"], theirs["m"], theirs["t"]))
        code, r6, _ = self.step({"role": "server", "sid": r2["sid"], "msg": r5["reply"].hex()})
        self.assertEqual(code, 200, r6)
        self.assertTrue(r6["done"] and r6["met"], r6)
        code, h, _ = _http(f"http://127.0.0.1:{self.d.ports['OMNI_TELEMETRY_PORT']}/api/v1/telemetry/node-health")
        self.assertIn(self.peer[:32], h["ble"]["met"]["prefixes"])
        self.assertIn("ble_intro_v3", h["features"])
        self.assertIn("aware_rpa", h["features"])

    def test_stranger_gets_nothing_from_daemon(self):
        me = ble.BleIntro()
        sid_c, m1 = me.client_start(self.d.node_id, ble.intro_key(b"q" * 32), b"{}")
        code, r2, _ = self.step({"role": "server", "msg": m1.hex()})
        self.assertEqual(code, 200, r2)
        r3 = me.client_step(sid_c, bytes.fromhex(r2["msg"]))
        code, r4, _ = self.step({"role": "server", "sid": r2["sid"], "msg": r3["reply"].hex()})
        self.assertEqual(code, 200, r4)
        self.assertTrue(r4["close"])
        self.assertEqual(r4["msg"], "")
        self.assertFalse(_leaks(json.dumps(r2).encode() + json.dumps(r4).encode(), self.d.node_id))
        # an unresolvable token gets no client session either
        junk = ble.build_rpa_frame([ble.rpa_key(b"q" * 32)], self.peer, ble.rpa_period()).hex()
        code, r, _ = self.step({"role": "client", "token": junk})
        self.assertEqual(code, 404, r)
        self.assertTrue(r["close"])

    def test_daemon_client_starts_only_for_paired_token(self):
        tok = ble.build_rpa_frame([ble.rpa_key(MESH_KEY)], self.peer, ble.rpa_period()).hex()
        code, r, _ = self.step({"role": "client", "token": tok})
        self.assertEqual(code, 200, r)
        m1 = bytes.fromhex(r["msg"])
        self.assertEqual((m1[0], m1[1], len(m1)), (V, ble.M_HELLO, 2 + ble.INTRO_NONCE_BYTES))

    def test_daemon_client_finishes_with_m5_and_registers_the_meet(self):
        """v8.36.3 regression (Dec 27 field test: Verde's line ended client_refused (http_200)): the daemon's
        last client answer is done=true, close=false and carries M5. Omni Node reads close=true as a refusal
        and drops the message, so with close=done the server phone never got the client's introduction."""
        tok = ble.build_rpa_frame([ble.rpa_key(MESH_KEY)], self.peer, ble.rpa_period()).hex()
        code, r1, _ = self.step({"role": "client", "token": tok,
                                 "endpoints": [{"host": "192.0.2.6", "port": 5005}]})
        self.assertEqual(code, 200, r1)
        srv = ble.BleIntro()
        cands = [(self.d.node_id, self.k)]
        r2 = srv.server_step(None, bytes.fromhex(r1["msg"]), cands, lambda _p: self.my_intro())
        code, r3, _ = self.step({"role": "client", "sid": r1["sid"], "msg": r2["reply"].hex()})
        self.assertEqual((code, r3["close"], r3["done"]), (200, False, False), r3)
        r4 = srv.server_step(r2["sid"], bytes.fromhex(r3["msg"]), cands, lambda _p: self.my_intro())
        code, r5, _ = self.step({"role": "client", "sid": r1["sid"], "msg": r4["reply"].hex()})
        self.assertEqual(code, 200, r5)
        self.assertTrue(r5["done"] and r5["met"], r5)
        self.assertFalse(r5["close"], r5)                 # finished, not refused
        self.assertNotIn("reason", r5)
        self.assertTrue(r5["msg"], r5)                    # M5 still has to reach the server phone
        r6 = srv.server_step(r2["sid"], bytes.fromhex(r5["msg"]), cands, lambda _p: self.my_intro())
        self.assertTrue(r6["done"], r6)
        self.assertEqual(json.loads(r6["payload"])["h"], self.d.node_id)     # server got our introduction
        # the meet is on the "People you met" surface source, under the pairing's name or the introduced one
        code, enc, _ = _http(f"{self.d.ipc}/api/encounters")
        self.assertEqual(code, 200, enc)
        mine = [e for e in enc["introduced"] if e["paired"]]
        self.assertEqual(len(mine), 1, enc)
        self.assertEqual(mine[0]["display_name"], "Peer")
        self.assertEqual(mine[0]["via"], "bluetooth")
        self.assertEqual(enc["introduced_count"], len(enc["introduced"]))
        self.assertEqual(enc["paired"], 1)
        self.assertTrue(enc["quiet"])                    # auto quiet once paired: no stranger encounters
        self.assertFalse(_leaks(json.dumps(enc["introduced"]).encode(), self.peer))   # no node key on the list
        # forgetting it uses the existing encounters route
        req = urllib.request.Request(f"{self.d.ipc}/api/encounters/{mine[0]['id']}", method="DELETE")
        with _OPENER.open(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        code, enc, _ = _http(f"{self.d.ipc}/api/encounters")
        self.assertEqual(enc["introduced_count"], 0, enc)

    def test_old_plain_introduction_endpoint_is_gone_and_old_version_closed(self):
        code, _, _ = _http(f"{self.d.ipc}/api/ble/introduction")
        self.assertEqual(code, 404)
        old = bytes([(V - 1) & 0xFF, ble.M_HELLO]) + b"\7" * ble.INTRO_NONCE_BYTES
        code, r, _ = self.step({"role": "server", "msg": old.hex()})
        self.assertTrue(r.get("close"), r)

    def test_aware_token_and_resolution(self):
        code, a, _ = _http(f"{self.d.ipc}/api/radio/aware-token")
        self.assertEqual(code, 200, a)
        self.assertTrue(a["enabled"])
        tok = bytes.fromhex(a["token_hex"])
        self.assertFalse(_leaks(tok + json.dumps(a).encode(), self.d.node_id))
        self.assertEqual(ble.resolve_rpa_frame(tok, [(self.d.node_id, ble.aware_key(MESH_KEY))]), self.d.node_id)
        peer_tok = ble.build_rpa_frame([ble.aware_key(MESH_KEY)], self.peer, ble.rpa_period()).hex()
        stranger = ble.build_rpa_frame([ble.aware_key(b"q" * 32)], self.peer, ble.rpa_period()).hex()
        code, r, _ = _http(f"{self.d.ipc}/api/radio/aware-resolve", {"seen": [peer_tok, stranger]})
        self.assertEqual((code, r["resolved"]), (200, [peer_tok]))
        code, r, _ = _http(f"{self.d.ipc}/api/sync/peers",
                           {"host": "fe80::9", "port": 5005, "transport": "wifi_aware", "rpa": stranger})
        self.assertEqual(code, 403, r)
        code, r, _ = _http(f"{self.d.ipc}/api/sync/peers",
                           {"host": "fe80::9", "port": 5005, "transport": "wifi_aware", "rpa": peer_tok})
        self.assertEqual(code, 200, r)


if __name__ == "__main__":
    unittest.main()
