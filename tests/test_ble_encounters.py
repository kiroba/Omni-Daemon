"""BLE encounters (daemon v8.35.0): the phone shell advertises the rotating encounter id over Bluetooth
(service 0xFFA3) and reports the ids it hears; the daemon finishes the meeting over whatever transport
already reaches the peer, with the existing /p2p/encounter handshake.
Run: python3 -m unittest tests.test_ble_encounters

Unit tests import the daemon in-process. TwoDaemonBle starts two real daemons on free temp ports WITHOUT
OMNI_OPEN_BEACON_TARGETS, so they never hear each other's UDP beacons (no shared Wi-Fi). Each is handed
the other as a radio peer (what Omni Node does for a Wi-Fi Aware data path), plus a dead decoy address,
and then the only way they meet is a Bluetooth sighting of the other's rotating id.
"""
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daemon_harness import Daemon, daemon_module, free_port, http  # noqa: E402
from daemon_version import DAEMON_VERSION  # noqa: E402

MESH = "ble-enc-test"


def _wait(pred, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if pred():
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return pred()


class Unit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = daemon_module()
        import omni_ble_discovery_engine as eng
        cls.eng = eng

    def setUp(self):
        e = self.m.ENCOUNTERS
        self._saved = (e.enabled, e.display_name)
        self.m.BLE_ENC.clear()

    def tearDown(self):
        e = self.m.ENCOUNTERS
        e.enabled, e.display_name = self._saved
        self.m.BLE_ENC.clear()

    def test_version_and_feature(self):
        self.assertEqual(self.m.VERSION, DAEMON_VERSION)
        self.assertGreaterEqual(tuple(map(int, self.m.VERSION.split("."))), (8, 35, 0))
        for f in ("encounters", "ble_discovery", "ble_encounters"):
            self.assertIn(f, self.m.NODE_FEATURES)

    def test_frame_fits_legacy_advert_and_round_trips(self):
        enc = "0123456789abcdef" * 2
        frame = self.eng.encode_enc_service_data(enc)
        self.assertEqual(len(frame), 17)
        self.assertEqual(frame[0], 1)
        # flags (3) + 16-bit UUID list (4) + service data AD (1 len + 1 type + 2 uuid + 17) <= 31
        self.assertLessEqual(3 + 4 + (4 + len(frame)), 31)
        self.assertEqual(self.eng.decode_enc_service_data(frame), enc)
        self.assertEqual(self.eng.decode_enc_service_data(frame.hex()), enc)
        for bad in (b"", frame[:-1], frame + b"\x00", b"\x02" + frame[1:], "zz", None, 5, bytes(16)):
            with self.subTest(bad=bad):
                self.assertIsNone(self.eng.decode_enc_service_data(bad))
        with self.assertRaises(ValueError):
            self.eng.encode_enc_service_data("ab")
        self.assertNotEqual(self.eng.ENC_SERVICE_UUID, self.eng.OMNI_BLE_SERVICE_UUID)
        self.assertEqual(self.eng.ENC_SERVICE_UUID_STR[4:8], "FFA3")

    def test_advert_only_while_on_and_carries_no_identity(self):
        m, e = self.m, self.m.ENCOUNTERS
        e.enabled = False
        a = m.ble_encounter_advert()
        self.assertEqual((a["enabled"], a["enc"], a["service_data_hex"]), (False, None, ""))
        e.enabled, e.display_name = True, "Tester"
        a = m.ble_encounter_advert()
        self.assertTrue(a["enabled"])
        self.assertRegex(a["enc"], r"^[0-9a-f]{32}$")
        self.assertEqual(a["service_data_hex"], "01" + a["enc"])
        self.assertTrue(e.is_my_beacon_id(a["enc"]))
        self.assertEqual(a["enc"], m.build_beacon().get("enc"))          # same id as the LAN beacon
        self.assertGreater(a["expires_in_s"], 0)
        blob = json.dumps(a)
        for secret in (m.STATE.node_id, m.STATE.node_id[:32], e.pubkey(), e.pubkey()[:32], "Tester"):
            self.assertNotIn(secret, blob)

    def test_sightings_validation_off_own_and_memory_only(self):
        m, e = self.m, self.m.ENCOUNTERS
        e.enabled = False
        self.assertEqual(m.ble_encounter_sightings({"seen": ["a" * 32]})[1], 409)
        e.enabled, e.display_name = True, "Tester"
        real = m._ble_encounter_kick
        m._ble_encounter_kick = lambda: False                       # no network in the unit test
        try:
            for bad in (None, [], {"seen": "x"}, {"seen": ["a" * 32] * 33}, {"seen": [], "mac": "x"}):
                with self.subTest(bad=bad):
                    self.assertEqual(m.ble_encounter_sightings(bad)[1], 400)
            own = e.beacon_id()
            resp, code = m.ble_encounter_sightings({"seen": ["B" * 32, own, "nothex", 7, "c" * 31]})
            self.assertEqual((code, resp["kept"], resp["ignored"]), (200, 1, 4), resp)
            self.assertEqual(m.BLE_ENC.pending(), ["b" * 32])
            # A finished handshake (LAN or BLE) takes the id off the pending list.
            e.finished("b" * 32)
            self.assertEqual(m.BLE_ENC.pending(), [])
            # Turning encounters off drops every sighting.
            m.ble_encounter_sightings({"seen": ["d" * 32]})
            self.assertEqual(m.BLE_ENC.view()["sightings"], 2)
            e.settings({"enabled": False})
            self.assertEqual(m.BLE_ENC.view()["sightings"], 0)
        finally:
            m._ble_encounter_kick = real
        self.assertIn("ble", m.encounters_list())

    def test_sightings_expire_and_are_bounded(self):
        s = self.m.BleEncounterSightings()
        self.m.ENCOUNTERS.enabled = True
        t0 = time.time()
        s.note(["a" * 32], now=t0)
        self.assertEqual(s.pending(now=t0 + 1), ["a" * 32])
        self.assertEqual(s.pending(now=t0 + self.m.BLE_ENC_TTL_S + 1), [])
        s.note([f"{i:032x}" for i in range(self.m.BLE_ENC_MAX + 10)][:32], now=t0)
        for chunk in range(0, self.m.BLE_ENC_MAX + 10, 32):
            s.note([f"{i:032x}" for i in range(chunk, chunk + 32)], now=t0 + chunk)
        self.assertLessEqual(len(s.seen), self.m.BLE_ENC_MAX)

    def test_probe_claims_rate_limited_per_enc_and_address(self):
        s = self.m.BleEncounterSightings()
        self.assertTrue(s.claim("a" * 32, "10.0.0.2", 5005))
        self.assertFalse(s.claim("a" * 32, "10.0.0.2", 5005))
        self.assertTrue(s.claim("a" * 32, "10.0.0.3", 5005))     # other address
        self.assertTrue(s.claim("b" * 32, "10.0.0.2", 5005))     # other id

    def test_loopback_only(self):
        for p in ("/api/encounters/ble", "/api/encounters/ble/sightings"):
            self.assertNotIn(p, self.m.REMOTE_GET_PATHS)
            self.assertNotIn(p, self.m.REMOTE_POST_PATHS)

    def test_core_hint_mentions_bluetooth_only_on_phones_with_the_feature(self):
        import omni_node_words as W
        self.assertIn("Bluetooth", W.ENC_HINT_BLE)
        self.assertNotIn("Bluetooth", W.ENC_HINT)
        self.assertIn("ENC_HINT_BLE", W.all_words())


class TwoDaemonBle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp(prefix="omni_ble_enc_"))
        env = {"OMNI_MESH_ID": MESH, "OMNI_ENCOUNTER_RETRY_S": "1", "OMNI_QUIET_MESH": "off",
               "OMNI_P2P_RATE_BURST": "500", "OMNI_P2P_RATE_PER_S": "200"}
        cls.A = Daemon(cls.root, "a", env=dict(env))
        cls.B = Daemon(cls.root, "b", env=dict(env))
        cls.A.start()
        cls.B.start()

    @classmethod
    def tearDownClass(cls):
        for d in (cls.A, cls.B):
            d.stop()
        shutil.rmtree(cls.root, ignore_errors=True)

    def enc(self, d):
        code, body = d.get("/api/encounters")
        self.assertEqual(code, 200, body)
        return body

    def test_meet_over_a_bluetooth_sighting(self):
        A, B = self.A, self.B
        h = http(f"{A.tel}/api/v1/telemetry/node-health")[1]
        self.assertEqual(h["version"], DAEMON_VERSION)
        self.assertIn("ble_encounters", h["features"])

        # Off: no id to advertise, sightings refused.
        code, adv = B.get("/api/encounters/ble")
        self.assertEqual((code, adv["enabled"], adv["enc"]), (200, False, None), adv)
        self.assertEqual(A.post("/api/encounters/ble/sightings", {"seen": ["a" * 32]})[0], 409)
        self.assertEqual(B.get("/api/encounters/ble", {"x": "1"})[0], 400)

        for d, name in ((A, "Kiro"), (B, "Jazz")):
            self.assertEqual(d.post("/api/encounters/settings", {"enabled": True, "display_name": name})[0], 200)
        time.sleep(3)
        self.assertEqual((self.enc(A)["count"], self.enc(B)["count"]), (0, 0))   # no shared Wi-Fi: nothing yet

        # What Omni Node does for a Wi-Fi Aware data path: hand each daemon the other's address. A dead
        # decoy comes first, so the sighting has to skip a wrong candidate.
        decoy = free_port()
        self.assertEqual(A.post("/api/sync/peers", {"host": "127.0.0.1", "port": decoy, "transport": "wifi_aware"})[0], 200)
        for d, other in ((A, B), (B, A)):
            code, r = d.post("/api/sync/peers", {"host": "127.0.0.1", "port": other.ports["OMNI_P2P_PORT"],
                                                 "transport": "wifi_aware"})
            self.assertEqual(code, 200, r)

        code, adv = B.get("/api/encounters/ble")
        self.assertEqual(code, 200, adv)
        self.assertTrue(adv["enabled"])
        self.assertEqual(adv["service_data_hex"], "01" + adv["enc"])
        for secret in (B.node_id, B.node_id[:32], "Jazz"):
            self.assertNotIn(secret, json.dumps(adv))

        # A's phone heard B's advertisement (plus its own and junk).
        own = A.get("/api/encounters/ble")[1]["enc"]
        code, r = A.post("/api/encounters/ble/sightings", {"seen": [adv["enc"], own, "zz"]})
        self.assertEqual((code, r["kept"], r["ignored"]), (200, 1, 2), r)
        self.assertGreaterEqual(r["candidates"], 2)

        self.assertTrue(_wait(lambda: self.enc(A)["count"] == 1 and self.enc(B)["count"] == 1),
                        (self.enc(A), self.enc(B)))
        self.assertEqual(self.enc(A)["encounters"][0]["display_name"], "Jazz")
        self.assertEqual(self.enc(B)["encounters"][0]["display_name"], "Kiro")
        ble = self.enc(A)["ble"]
        self.assertEqual(ble["resolved"], 1, ble)
        self.assertGreaterEqual(ble["probes"], 1)

        # Reporting the same id again doesn't re-run the meeting.
        r = A.post("/api/encounters/ble/sightings", {"seen": [adv["enc"]]})[1]
        self.assertEqual(r["pending"], 0, r)

        # Memory only: no enc id, address or port in the encounters store.
        raw = (A.home / ".omni" / "encounters.json").read_text(encoding="utf-8")
        for needle in (adv["enc"], "127.0.0.1", str(B.ports["OMNI_P2P_PORT"]), str(decoy), B.node_id):
            self.assertNotIn(needle, raw)

        # Off again: sightings refused, nothing to advertise.
        self.assertEqual(A.post("/api/encounters/settings", {"enabled": False})[0], 200)
        self.assertEqual(A.post("/api/encounters/ble/sightings", {"seen": [adv["enc"]]})[0], 409)
        self.assertFalse(A.get("/api/encounters/ble")[1]["enabled"])
        self.assertEqual(self.enc(A)["ble"]["sightings"], 0)


if __name__ == "__main__":
    unittest.main()
