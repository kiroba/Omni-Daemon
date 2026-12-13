"""BLE discovery (daemon v8.32.0; resolvable token v8.35.0): the 0xFFA0 advert
is a rotating token only paired peers resolve (no node-key bytes), the registry
keeps resolved paired peers in memory only, and the live daemon serves
GET /api/ble/advert, POST /api/ble/nearby + node-health "ble" without ever
making a peer out of a sighting.

Run: python -m unittest tests/test_ble_discovery.py -v
The live part reuses the telemetry test harness (real daemon subprocess).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADMIN = ROOT / "Admin"
sys.path.insert(0, str(ADMIN))
sys.path.insert(0, str(ROOT / "tests"))

import omni_ble_discovery_engine as ble  # noqa: E402
from test_telemetry_summary import Daemon, _http  # noqa: E402
import tempfile  # noqa: E402

NODE_ID = "b0ad355fd5e6aa11" + "22" * 24          # 64 hex chars, like a pubkey
PEER_PREFIX = "aa" * 16


MESH_KEY = bytes(range(32))
PEER_ID = "cc" * 32


def _windows(hexkey: str, n: int = 4) -> set:
    raw = bytes.fromhex(hexkey)
    return {raw[i:i + n] for i in range(len(raw) - n + 1)}


class BleEngineTests(unittest.TestCase):
    def setUp(self):
        self.k = ble.rpa_key(MESH_KEY)

    def test_no_node_key_bytes_in_any_advert(self):
        wins = _windows(NODE_ID)
        for period in range(200):
            for keys in ([self.k], [self.k, ble.rpa_key(b"x" * 32)], [ble.rpa_key(bytes([i]) * 32) for i in range(7)]):
                frame = ble.build_rpa_frame(keys, NODE_ID, period)
                self.assertEqual(len(frame), ble.RPA_FRAME_BYTES)
                self.assertFalse(any(w in frame for w in wins), "advert leaked node-key bytes")
        self.assertEqual(ble.OMNI_BLE_SERVICE_UUID, 0xFFA0)
        self.assertLessEqual(3 + 4 + 2 + 2 + ble.RPA_FRAME_BYTES, 31)       # legacy advert budget
        with self.assertRaises(ValueError):
            ble.build_rpa_frame([], NODE_ID, 1)                             # no shared key: no advert
        self.assertFalse(hasattr(ble, "encode_service_data"))              # the key-prefix encoder is gone

    def test_key_is_domain_separated(self):
        self.assertNotEqual(self.k, MESH_KEY)
        self.assertNotEqual(self.k, ble.rpa_key(MESH_KEY[::-1]))
        self.assertEqual(len(self.k), 32)

    def test_token_changes_across_periods(self):
        now = 1_800_000_000.0
        p = ble.rpa_period(now)
        frames = {ble.build_rpa_frame([self.k], NODE_ID, q) for q in (p, p + 1, p + 2)}
        self.assertEqual(len(frames), 3)
        adv = ble.RpaAdvert()
        a = adv.current(NODE_ID, [self.k], now=now)["frame"]
        self.assertEqual(adv.current(NODE_ID, [self.k], now=now + 10)["frame"], a)           # stable within a period
        later = (p + 1) * ble.RPA_PERIOD_S + ble.RPA_JITTER_S + 1
        self.assertNotEqual(adv.current(NODE_ID, [self.k], now=later)["frame"], a)           # rotated
        self.assertNotEqual(adv.current(NODE_ID, [self.k, ble.rpa_key(b"n" * 32)], now=later)["frame"], a)
        self.assertEqual(adv.current(NODE_ID, [], now=later)["frame"], b"")                  # pairings gone: off
        exp = ble.RpaAdvert().current(NODE_ID, [self.k], now=p * ble.RPA_PERIOD_S)["expires_in_s"]
        self.assertTrue(ble.RPA_PERIOD_S <= exp <= ble.RPA_PERIOD_S + ble.RPA_JITTER_S, exp)

    def test_known_peer_resolves_stranger_cannot(self):
        now = 1_800_000_000.0
        frame = ble.build_rpa_frame([self.k], NODE_ID, ble.rpa_period(now))
        self.assertEqual(ble.resolve_rpa_frame(frame, [(PEER_ID, self.k), (NODE_ID, self.k)], now=now), NODE_ID)
        self.assertEqual(ble.resolve_rpa_frame(frame.hex(), [(NODE_ID, self.k)], now=now), NODE_ID)
        self.assertIsNone(ble.resolve_rpa_frame(frame, [(NODE_ID, ble.rpa_key(b"s" * 32))], now=now))
        self.assertIsNone(ble.resolve_rpa_frame(frame, [(PEER_ID, self.k)], now=now))   # own advert != peer's
        many = [ble.rpa_key(bytes([i]) * 32) for i in range(7)]
        p = ble.rpa_period(now)
        hits = {i for q in range(p, p + 3)
                for i, k in enumerate(many)
                if ble.resolve_rpa_frame(ble.build_rpa_frame(many, NODE_ID, q), [(NODE_ID, k)],
                                         now=q * ble.RPA_PERIOD_S) == NODE_ID}
        self.assertEqual(hits, set(range(7)))                            # every pairing gets a slot

    def test_replay_rejected_after_grace(self):
        now = 1_800_000_000.0
        p = ble.rpa_period(now)
        frame = ble.build_rpa_frame([self.k], NODE_ID, p)
        cands = [(NODE_ID, self.k)]
        self.assertEqual(ble.resolve_rpa_frame(frame, cands, now=now + ble.RPA_PERIOD_S), NODE_ID)  # grace
        self.assertIsNone(ble.resolve_rpa_frame(frame, cands, now=now + 2 * ble.RPA_PERIOD_S))     # replay

    def test_fail_closed_on_other_frames(self):
        now = 1_800_000_000.0
        frame = ble.build_rpa_frame([self.k], NODE_ID, ble.rpa_period(now))
        cands = [(NODE_ID, self.k)]
        for bad in (bytes.fromhex(NODE_ID[:32]), b"\x01" + frame[1:], frame + b"\x00", frame[:-1], "zz", None, 5):
            self.assertIsNone(ble.resolve_rpa_frame(bad, cands, now=now), bad)

    def test_registry_keeps_peers_refuses_own_and_junk(self):
        reg = ble.BleNearbyRegistry(own_node_id=NODE_ID)
        self.assertFalse(reg.note(NODE_ID[:32]))          # own advertisement
        self.assertFalse(reg.note("zz" * 16))             # not hex
        self.assertFalse(reg.note("aa" * 8))              # too short
        self.assertTrue(reg.note(PEER_PREFIX))
        snap = reg.snapshot()
        self.assertEqual(snap["nearby"], 1)
        self.assertEqual(snap["prefixes"], [PEER_PREFIX])
        self.assertEqual(snap["rejected"], 3)

    def test_registry_expires_and_bounds(self):
        reg = ble.BleNearbyRegistry(ttl_s=90.0, max_entries=2)
        reg.note("aa" * 16, ts=1000.0)
        reg.note("bb" * 16, ts=1001.0)
        reg.note("cc" * 16, ts=1002.0)
        self.assertEqual(reg.snapshot(now=1003.0)["prefixes"], ["cc" * 16, "bb" * 16])
        self.assertEqual(reg.snapshot(now=2000.0)["nearby"], 0)   # all past the 90 s TTL


class BleDaemonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import base64
        import json
        cls.tmp = Path(tempfile.mkdtemp(prefix="omni_ble_"))
        cls.d = Daemon(cls.tmp, "ble")
        omni = cls.d.home / ".omni"
        omni.mkdir(parents=True, exist_ok=True)
        mk = base64.urlsafe_b64encode(MESH_KEY).rstrip(b"=").decode()
        (omni / "paired_peers.json").write_text(json.dumps({"version": 1, "peers": [
            {"pubkey": PEER_ID, "mesh_key": mk, "name": "peer", "host": "", "port": 5005,
             "paired_at": 1, "last_seen": 1}]}))
        cls.d.start()
        cls.d.tel = f"http://127.0.0.1:{cls.d.ports['OMNI_TELEMETRY_PORT']}"

    @classmethod
    def tearDownClass(cls):
        cls.d.stop()

    def test_advert_is_resolvable_token_without_key_bytes(self):
        code, a, _ = _http(f"{self.d.ipc}/api/ble/advert")
        self.assertEqual(code, 200, a)
        self.assertTrue(a["enabled"], a)
        self.assertEqual(a["service_uuid"][4:8], "FFA0")
        frame = bytes.fromhex(a["service_data_hex"])
        self.assertEqual(len(frame), ble.RPA_FRAME_BYTES)
        self.assertFalse(any(w in frame for w in _windows(self.d.node_id)))
        k = ble.rpa_key(MESH_KEY)
        self.assertEqual(ble.resolve_rpa_frame(frame, [(self.d.node_id, k)]), self.d.node_id)   # the peer can
        self.assertIsNone(ble.resolve_rpa_frame(frame, [(self.d.node_id, ble.rpa_key(b"z" * 32))]))

    def test_endpoint_health_and_no_peer_creation(self):
        k = ble.rpa_key(MESH_KEY)
        peer_frame = ble.build_rpa_frame([k], PEER_ID, ble.rpa_period()).hex()
        stranger = ble.build_rpa_frame([ble.rpa_key(b"q" * 32)], PEER_ID, ble.rpa_period()).hex()
        _, own, _ = _http(f"{self.d.ipc}/api/ble/advert")
        code, body, _ = _http(f"{self.d.ipc}/api/ble/nearby",
                              {"seen": [peer_frame, stranger, PEER_ID[:32], "junk", own["service_data_hex"]]})
        self.assertEqual(code, 200, body)
        self.assertEqual(body["kept"], 1, body)            # the paired peer resolves
        self.assertEqual(body["unresolved"], 4)            # stranger, legacy prefix, junk, own advert
        self.assertEqual(body["resolved"], [peer_frame])
        code, health, _ = _http(f"{self.d.tel}/api/v1/telemetry/node-health")
        self.assertEqual(code, 200)
        self.assertEqual(health["ble"]["nearby"], 1)
        self.assertEqual(health["ble"]["prefixes"], [PEER_ID[:32]])
        self.assertIn("ble_discovery", health["features"])
        self.assertIn("ble_rpa", health["features"])
        self.assertEqual(health["active_peers"], 0)       # a sighting is NOT a peer
        code, s, _ = self.d.summary()
        proto = self.d.proto(s, "ble_discovery")
        self.assertEqual(proto["nearby"], 1)
        self.assertGreaterEqual(proto["counts"]["reports"], 1)
        self.assertEqual(s["capabilities"]["ble_discovery"]["state"], "wired")

    def test_endpoint_rejects_bad_bodies(self):
        code, body, _ = _http(f"{self.d.ipc}/api/ble/nearby", {"seen": "nope"})
        self.assertEqual(code, 400, body)
        code, body, _ = _http(f"{self.d.ipc}/api/ble/nearby", {"seen": ["aa"] * 65})
        self.assertEqual(code, 400, body)


if __name__ == "__main__":
    unittest.main()
