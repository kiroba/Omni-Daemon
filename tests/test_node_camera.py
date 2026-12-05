"""Desktop camera QR scan (Omni Node 0.6.1): lifecycle, validation and the no-payload-in-logs rule.

Runs without a camera or OpenCV: the camera and the decoder are fakes.
"""
import ast
import re
import sys
import threading
import time
import unittest
from pathlib import Path

ADMIN = Path(__file__).resolve().parent.parent / "Admin"
sys.path.insert(0, str(ADMIN))
import omni_node_camera as CAM  # noqa: E402
import omni_node_words as W  # noqa: E402

GOOD = "omni://pair?p=eyJ2IjoxfQ"


class FakeCap:
    def __init__(self, frames):
        self.frames = list(frames)
        self.released = False
        self.reads = 0

    def read(self):
        self.reads += 1
        if not self.frames:
            return False, None
        return True, self.frames.pop(0)

    def release(self):
        self.released = True


class StalledCap:
    """0.6.5 regression: a camera that never delivers a frame. read() blocks forever, even after
    release(), so only a scan that never waits on read() itself can still time out or cancel."""
    def __init__(self):
        self.released = False
        self.reading = threading.Event()
        self._never = threading.Event()

    def read(self):
        self.reading.set()
        self._never.wait()
        return False, None

    def release(self):
        self.released = True


def run(cap, decode=lambda f: f if isinstance(f, str) else "", clock=None, timeout_s=60, stop_first=False):
    seen, out = [], []
    scan = CAM.CameraScan(open_camera=lambda: cap, decode=decode, timeout_s=timeout_s,
                          clock=clock or (lambda: 0.0))
    if stop_first:
        scan.stop()

    def done(o, t):
        out.append((o, t, cap.released if cap is not None else None))
    scan.start(seen.append, done)
    scan.join(5)
    return out[0], seen


class Validation(unittest.TestCase):
    def test_only_omni_pairing_text(self):
        self.assertTrue(CAM.is_pair_text(GOOD))
        for bad in ("", None, "omni://pair?p=", "omni://pair?x=1", "https://evil.example/omni://pair?p=x",
                    "123456", "omni://pair?p=a b", "omni://pair?p=" + "a" * 5000, b"omni://pair?p=x"):
            self.assertFalse(CAM.is_pair_text(bad), repr(bad)[:40])


class Lifecycle(unittest.TestCase):
    def test_reads_a_code_then_releases_before_reporting(self):
        cap = FakeCap([0, 0, GOOD, "never read"])
        (outcome, text, released), seen = run(cap, decode=lambda f: f if isinstance(f, str) else "")
        self.assertEqual((outcome, text, released), (CAM.READ, GOOD, True))
        self.assertEqual(cap.reads, 3)
        self.assertEqual(len(seen), 2)

    def test_not_an_omni_code_closes_the_camera(self):
        cap = FakeCap(["https://example.com"])
        (outcome, text, released), _ = run(cap)
        self.assertEqual((outcome, text, released), (CAM.NOT_OMNI, None, True))

    def test_no_camera_or_denied(self):
        (outcome, text, _), _ = run(None)
        self.assertEqual((outcome, text), (CAM.NO_CAMERA, None))

    def test_revoked_mid_scan_stops_without_retry(self):
        cap = FakeCap([0, 0])          # two frames, then the device stops giving frames
        (outcome, _, released), _ = run(cap, decode=lambda f: "")
        self.assertEqual((outcome, released), (CAM.LOST, True))
        self.assertEqual(cap.reads, 3)

    def test_times_out(self):
        t = iter([0.0] + [61.0] * 10)
        cap = FakeCap([0] * 10)
        (outcome, _, released), _ = run(cap, decode=lambda f: "", clock=lambda: next(t))
        self.assertEqual((outcome, released), (CAM.TIMEOUT, True))
        self.assertEqual(cap.reads, 0)

    def test_cancel(self):
        cap = FakeCap([0] * 1000)
        scan = CAM.CameraScan(open_camera=lambda: cap, decode=lambda f: "")
        out = []
        scan.start(lambda f: scan.stop(), lambda o, t: out.append((o, t, cap.released)))
        scan.join(5)
        self.assertEqual(out, [(CAM.CANCELLED, None, True)])

    def test_stalled_camera_still_times_out(self):
        cap = StalledCap()
        scan = CAM.CameraScan(open_camera=lambda: cap, decode=lambda f: "", timeout_s=0.3)
        out = []
        t0 = time.monotonic()
        scan.start(lambda f: None, lambda o, t: out.append((o, t, cap.released)))
        scan.join(3)
        self.assertEqual(out, [(CAM.TIMEOUT, None, True)])
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertFalse(scan.camera_open)

    def test_stalled_camera_still_cancels(self):
        cap = StalledCap()
        scan = CAM.CameraScan(open_camera=lambda: cap, decode=lambda f: "", timeout_s=60)
        out = []
        scan.start(lambda f: None, lambda o, t: out.append((o, t, cap.released)))
        self.assertTrue(cap.reading.wait(2), "read() never started")
        t0 = time.monotonic()
        scan.stop()                      # Cancel / Escape / close / focus loss mid-blocked-read
        scan.join(3)
        self.assertEqual(out, [(CAM.CANCELLED, None, True)])
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_cancel_before_opening_never_opens(self):
        opened = []
        scan = CAM.CameraScan(open_camera=lambda: opened.append(1), decode=lambda f: "")
        scan.stop()
        out = []
        scan.start(lambda f: None, lambda o, t: out.append(o))
        scan.join(5)
        self.assertEqual((out, opened), ([CAM.CANCELLED], []))

    def test_decoder_crash_is_lost_and_released(self):
        cap = FakeCap([0])
        (outcome, _, released), _ = run(cap, decode=lambda f: 1 / 0)
        self.assertEqual((outcome, released), (CAM.LOST, True))


class NoPayloadInLogs(unittest.TestCase):
    """Gate: greppable proof that the scan path never prints or logs (the QR carries the mesh key)."""
    LOGGY = re.compile(r"\b(print|logging|logger|log\.(debug|info|warning|error|exception))\s*[\(.]|sys\.std(out|err)")

    def _scan_sources(self):
        cam = (ADMIN / "omni_node_camera.py").read_text(encoding="utf-8")
        desk = (ADMIN / "omni_node_desktop.py").read_text(encoding="utf-8")
        start = desk.index("def pair_scan_dialog")
        end = desk.index("def pair_remove")
        return {"omni_node_camera.py": cam, "omni_node_desktop.py scan": desk[start:end]}

    def test_no_print_or_logging_in_scan_path(self):
        for name, src in self._scan_sources().items():
            self.assertIsNone(self.LOGGY.search(src), name)

    def test_camera_module_has_no_network_imports(self):
        tree = ast.parse((ADMIN / "omni_node_camera.py").read_text(encoding="utf-8"))
        names = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                names |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module:
                names.add(n.module.split(".")[0])
        self.assertFalse(names & {"socket", "urllib", "http", "requests", "ssl", "logging"}, names)

    def test_words(self):
        self.assertEqual(W.PAIR_SCAN, "Scan a code")
        self.assertEqual(W.PAIR_CAMERA_CLOSED, "Camera off.")
        self.assertEqual(W.PAIR_SCAN_NOT_OMNI, "That's not an Omni pairing code.")


if __name__ == "__main__":
    unittest.main()
