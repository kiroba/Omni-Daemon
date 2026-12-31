"""Invitation v2 (daemon v8.37.0): the pairing QR no longer carries the mesh key.

Run: python3 -m unittest tests.test_invitation_v2 -v

Unit (no daemon):
  - a v2 payload is exactly {v, pk, s, c, a, n}: no "mk", and the one-time offer secret is 16 bytes
  - a v2 body that smuggles an "mk" field is refused, never half-trusted; unknown versions are refused
  - a v1 payload (daemons before 8.37.0) still parses, unchanged, as mode "qr" with its mesh key
  - the qr2 pairing secret is keyed by the offer secret and differs from the code and v1 secrets
Real daemons on loopback (own HOME each):
  - A shows a v2 QR, B scans it and pairs: both hold the same 32-byte mesh key, and that key appears
    nowhere in the QR text or in the loopback offer view; node-health lists feature pair_invite_v2
  - a QR with a tampered offer secret is "wrong code" (counts toward the lock) and pairs nothing
  - the same QR replayed by a third node after B used it pairs nothing (single use)
"""
import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daemon_harness import ADMIN, Daemon, http  # noqa: E402,F401
from test_quiet_mesh import QDaemon  # noqa: E402

import omni_quiet_mesh as qm  # noqa: E402


def body_of(payload: str) -> dict:
    return json.loads(qm.unb64u(payload[len(qm.QR_SCHEME):]))


def make_payload(body: dict) -> str:
    return qm.QR_SCHEME + qm.b64u(json.dumps(body, separators=(",", ":")).encode())


class PayloadV2(unittest.TestCase):
    def test_v2_fields_and_no_mesh_key(self):
        s = os.urandom(qm.OFFER_SECRET_LEN)
        p = qm.offer_payload("a" * 64, s, "123456", ["192.168.1.4:5005"], "Kiro PC")
        b = body_of(p)
        self.assertEqual(set(b), {"v", "pk", "s", "c", "a", "n"})
        self.assertEqual(b["v"], 2)
        self.assertNotIn("mk", b)
        d = qm.parse_payload(p)
        self.assertEqual((d["v"], d["mode"], d["offer_secret"], d["mesh_key"]), (2, "qr2", s, None))
        with self.assertRaises(ValueError):
            qm.offer_payload("a" * 64, os.urandom(32), "123456", [], "x")     # not a 16-byte offer secret

    def test_v2_with_mk_or_bad_secret_refused(self):
        b = body_of(qm.offer_payload("a" * 64, os.urandom(16), "123456", [], "x"))
        with self.assertRaises(ValueError):
            qm.parse_payload(make_payload(dict(b, mk=qm.b64u(os.urandom(32)))))
        for bad_s in ("", qm.b64u(os.urandom(8)), qm.b64u(os.urandom(32))):
            with self.assertRaises(ValueError):
                qm.parse_payload(make_payload(dict(b, s=bad_s)))
        for v in (0, 3, True, "2", None):
            with self.assertRaises(ValueError):
                qm.parse_payload(make_payload(dict(b, v=v)))

    def test_v1_still_parses_unchanged(self):
        mk = os.urandom(32)
        v1 = make_payload({"v": 1, "pk": "b" * 64, "mk": qm.b64u(mk), "c": "654321", "a": ["10.0.0.2:5005"],
                           "n": "old node"})
        d = qm.parse_payload(v1)
        self.assertEqual((d["v"], d["mode"], d["mesh_key"], d["code"], d["addrs"]),
                         (1, "qr", mk, "654321", [("10.0.0.2", 5005)]))
        with self.assertRaises(ValueError):          # a v1 body without its key is damaged, as before
            qm.parse_payload(make_payload({"v": 1, "pk": "b" * 64, "c": "654321"}))

    def test_qr2_secret(self):
        salt, s, mk = os.urandom(16), os.urandom(16), os.urandom(32)
        k2 = qm.pair_secret("qr2", salt, "123456", offer_secret=s)
        self.assertEqual(len(k2), 32)
        self.assertNotEqual(k2, qm.pair_secret("qr", salt, "123456", mk))
        self.assertNotEqual(k2, qm.pair_secret("code", salt, "123456", iters=1000))
        self.assertNotEqual(k2, qm.pair_secret("qr2", salt, "123456", offer_secret=os.urandom(16)))
        with self.assertRaises(ValueError):
            qm.pair_secret("qr2", salt, "123456")
        o = qm.PairOffer(60)
        self.assertEqual(o.secret("qr2"), qm.pair_secret("qr2", o.salt, o.code, offer_secret=o.qr_secret))
        self.assertNotEqual(o.qr_secret, o.mesh_key[:16])


class PairByV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp(prefix="omni_inv2_"))
        cls.a, cls.b, cls.c = QDaemon(cls.root, "va"), QDaemon(cls.root, "vb"), QDaemon(cls.root, "vc")
        for d in (cls.a, cls.b, cls.c):
            d.start()

    @classmethod
    def tearDownClass(cls):
        for d in (cls.a, cls.b, cls.c):
            d.stop()
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_1_tampered_secret_is_wrong_code(self):
        off = self.a.offer()
        b = body_of(off["payload"])
        forged = make_payload(dict(b, s=qm.b64u(os.urandom(16))))
        code, body = self.b.accept(payload=forged, host="127.0.0.1", port=self.a.p2p)
        self.assertEqual(code, 403, body)
        self.assertEqual(self.a.get("/api/pair/offer")[1]["attempts_left"], qm.PAIR_MAX_ATTEMPTS - 1)
        self.assertEqual(self.a.paired(), [])
        self.assertEqual(self.b.paired(), [])

    def test_2_v2_pairs_and_mk_never_in_qr(self):
        off = self.a.offer()
        b = body_of(off["payload"])
        self.assertEqual(b["v"], 2)
        self.assertNotIn("mk", b)
        code, body = self.b.accept(payload=off["payload"], host="127.0.0.1", port=self.a.p2p)
        self.assertEqual(code, 200, body)
        self.assertEqual(body["peer"]["pubkey"], self.a.node_id)
        sa, sb = self.a.store()["peers"], self.b.store()["peers"]
        self.assertEqual([p["pubkey"] for p in sa], [self.b.node_id])
        self.assertEqual([p["pubkey"] for p in sb], [self.a.node_id])
        self.assertEqual(sa[0]["mesh_key"], sb[0]["mesh_key"])
        mk = qm.unb64u(sb[0]["mesh_key"], 32)
        # Neither the QR text (decoded or not) nor the loopback offer view carries the key, in any encoding.
        decoded = qm.unb64u(off["payload"][len(qm.QR_SCHEME):])
        for enc in (qm.b64u(mk), base64.b64encode(mk).decode(), mk.hex()):
            self.assertNotIn(enc, off["payload"])
            self.assertNotIn(enc, decoded.decode())
            self.assertNotIn(enc, json.dumps(off))
        self.assertNotIn(mk, decoded)
        self.assertIn("pair_invite_v2", self.a.health()["features"])
        self.assertTrue(self.a.quiet()["active"])
        self.assertTrue(self.b.quiet()["active"])

    def test_3_replayed_qr_pairs_nothing(self):
        off = self.a.offer()
        code, body = self.c.accept(payload=off["payload"], host="127.0.0.1", port=self.a.p2p)
        self.assertEqual(code, 200, body)            # C uses this fresh offer
        code, body = self.b.accept(payload=off["payload"], host="127.0.0.1", port=self.a.p2p)
        self.assertNotEqual(code, 200, body)         # same QR again: the offer is spent
        self.assertEqual(sorted(p["pubkey"] for p in self.a.paired()), sorted([self.b.node_id, self.c.node_id]))


if __name__ == "__main__":
    unittest.main()
