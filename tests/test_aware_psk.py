"""Wi-Fi Aware data-path passphrase (daemon v8.36.1): per pairing and per session, never shared.

- no shared/app-wide passphrase constant remains in the daemon or the engine
- both sides of a pairing derive the same passphrase from the two rotating tokens (order-independent)
- the passphrase differs per pairing and per token pair (session); a stranger's key gives another value
- live daemon: POST /api/radio/aware-psk needs the local token, answers only a paired peer's token plus
  this node's own token, and gives strangers 404 with no passphrase

Run: python -m unittest tests/test_aware_psk.py -v
"""
import base64
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "Admin"))
sys.path.insert(0, str(ROOT / "tests"))

import omni_ble_discovery_engine as ble  # noqa: E402
from test_telemetry_summary import Daemon, _http  # noqa: E402
from test_ble_met import make_peer  # noqa: E402

MESH_KEY = bytes(range(64, 96))
OTHER_KEY = bytes(range(96, 128))
A_ID, B_ID = "a1" * 32, "b2" * 32


def tok(key, who):
    return ble.build_rpa_frame([ble.aware_key(key)], who, ble.rpa_period()).hex()


class AwarePassphraseTests(unittest.TestCase):
    def test_no_shared_passphrase_constant(self):
        for f in ("omni_ble_discovery_engine.py", "omni_live_daemon_server.py"):
            src = (ROOT / "Admin" / f).read_text(encoding="utf-8")
            self.assertNotIn("omniverse-mesh-dev", src)
            self.assertIsNone(re.search(r"AWARE_(PSK|PASSPHRASE)\s*=\s*['\"]", src), f)

    def test_both_sides_agree_and_format_is_valid(self):
        ta, tb = tok(MESH_KEY, A_ID), tok(MESH_KEY, B_ID)
        pa = ble.aware_passphrase(MESH_KEY, ta, tb)
        self.assertEqual(pa, ble.aware_passphrase(MESH_KEY, tb, ta))
        self.assertTrue(8 <= len(pa) <= 63 and pa.isascii() and pa.isprintable(), len(pa))
        self.assertEqual(len(base64.urlsafe_b64decode(pa + "=")), 32)

    def test_differs_per_pairing_and_session_and_stranger_cannot_derive(self):
        ta, tb = tok(MESH_KEY, A_ID), tok(MESH_KEY, B_ID)
        p1 = ble.aware_passphrase(MESH_KEY, ta, tb)
        self.assertNotEqual(p1, ble.aware_passphrase(OTHER_KEY, ta, tb))          # other pairing / stranger key
        ta2 = tok(MESH_KEY, A_ID)                                                  # next rotation (fresh nonce)
        self.assertNotEqual(ta, ta2)
        self.assertNotEqual(p1, ble.aware_passphrase(MESH_KEY, ta2, tb))
        self.assertNotEqual(ble.aware_psk_key(MESH_KEY), ble.aware_key(MESH_KEY))   # separate HKDF label
        for bad in ((ta, ta), ("00" * 20, tb), (ta, "zz")):
            with self.assertRaises(ValueError):
                ble.aware_passphrase(MESH_KEY, *bad)
        with self.assertRaises(ValueError):
            ble.aware_passphrase(b"", ta, tb)


class AwarePskDaemonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="omni_awarepsk_"))
        cls.d = Daemon(cls.tmp, "awarepsk")
        cls.sk, cls.peer = make_peer()
        omni = cls.d.home / ".omni"
        omni.mkdir(parents=True, exist_ok=True)
        mk = base64.urlsafe_b64encode(MESH_KEY).rstrip(b"=").decode()
        (omni / "paired_peers.json").write_text(json.dumps({"version": 1, "peers": [
            {"pubkey": cls.peer, "mesh_key": mk, "name": "peer", "host": "", "port": 5005,
             "paired_at": 1, "last_seen": 1}]}))
        cls.d.start()

    @classmethod
    def tearDownClass(cls):
        cls.d.stop()

    def psk(self, body, token=True):
        h = {}
        if token:
            h["X-Omni-Local-Token"] = (self.d.home / ".omni" / "local_token").read_text().strip()
        return _http(f"{self.d.ipc}/api/radio/aware-psk", body, headers=h)

    def own_token(self):
        code, a, _ = _http(f"{self.d.ipc}/api/radio/aware-token")
        self.assertEqual(code, 200, a)
        return a["token_hex"]

    def test_paired_peer_gets_same_passphrase_as_peer_derives(self):
        own, peer_tok = self.own_token(), tok(MESH_KEY, self.peer)
        code, r, raw = self.psk({"peer": peer_tok, "own": own})
        self.assertEqual(code, 200, r)
        self.assertEqual(r["passphrase"], ble.aware_passphrase(MESH_KEY, own, peer_tok))
        code, h, _ = _http(f"http://127.0.0.1:{self.d.ports['OMNI_TELEMETRY_PORT']}/api/v1/telemetry/node-health")
        self.assertIn("aware_psk", h["features"])
        self.assertNotIn(r["passphrase"], json.dumps(h))

    def test_stranger_and_wrong_own_token_get_nothing(self):
        own = self.own_token()
        code, r, raw = self.psk({"peer": tok(OTHER_KEY, self.peer), "own": own})
        self.assertEqual(code, 404, r)
        self.assertNotIn("passphrase", r)
        # an "own" token that isn't this node's under that pairing: refused
        code, r, _ = self.psk({"peer": tok(MESH_KEY, self.peer), "own": tok(MESH_KEY, A_ID)})
        self.assertEqual(code, 404, r)
        self.assertNotIn("passphrase", r)

    def test_local_token_required(self):
        code, r, _ = self.psk({"peer": tok(MESH_KEY, self.peer), "own": self.own_token()}, token=False)
        self.assertEqual(code, 401, r)
        self.assertNotIn("passphrase", r)


if __name__ == "__main__":
    unittest.main()
