"""M2b pairing harness: success, unreachable, and reachable-but-refused targets.

The harness uses only loopback, allocates distinct ports through Daemon, keeps all pairing
secrets in memory, and owns cleanup through retained subprocess/socket objects.
"""
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daemon_harness import Daemon  # noqa: E402

import omni_node_words  # noqa: E402


class PairHarness(unittest.TestCase):
    def _daemon(self, root: Path, name: str) -> Daemon:
        return Daemon(root, name, env={"OMNI_QUIET_MESH": "auto"})

    def test_success(self):
        a = b = None
        import tempfile
        with tempfile.TemporaryDirectory(prefix="omni_pair_harness_success_") as tmp:
            root = Path(tmp)
            try:
                a, b = self._daemon(root, "success-a"), self._daemon(root, "success-b")
                a.start()
                b.start()
                offer_status, offer = a.post("/api/pair/offer", {})
                self.assertEqual(offer_status, 200)
                # Keep the code only in memory; never include it in diagnostics.
                accept_status, accept = b.post(
                    "/api/pair/accept",
                    {"code": offer["code"], "host": "127.0.0.1", "port": a.ports["OMNI_P2P_PORT"]},
                    timeout=40,
                )
                self.assertEqual(accept_status, 200)
                self.assertEqual(accept.get("status"), "OK")
                self.assertIn("peer", accept)
            finally:
                if b is not None:
                    b.stop()
                if a is not None:
                    a.stop()

    def test_unreachable_returns_pair_unreachable_within_budget(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="omni_pair_harness_unreachable_") as tmp:
            root = Path(tmp)
            b = self._daemon(root, "unreachable-b")
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(35)
            accepted = threading.Event()
            release = threading.Event()

            def hold_connection():
                conn = None
                try:
                    conn, _ = listener.accept()
                    accepted.set()
                    release.wait(12)
                except (OSError, socket.timeout):
                    pass
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass

            thread = threading.Thread(target=hold_connection, daemon=True)
            thread.start()
            try:
                b.start()
                started = time.monotonic()
                status, body = b.post(
                    "/api/pair/accept",
                    {"code": "000000", "host": "127.0.0.1", "port": listener.getsockname()[1]},
                    timeout=35,
                )
                elapsed = time.monotonic() - started
                self.assertTrue(accepted.is_set())
                self.assertEqual(status, 502)
                self.assertEqual(body.get("message"), omni_node_words.PAIR_UNREACHABLE)
                self.assertLess(elapsed, 28.0)
            finally:
                release.set()
                listener.close()
                thread.join(timeout=2)
                b.stop()

    def test_reachable_but_refused_is_not_pair_unreachable(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="omni_pair_harness_refused_") as tmp:
            root = Path(tmp)
            b = self._daemon(root, "refused-b")
            reserved = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reserved.bind(("127.0.0.1", 0))
            refused_port = reserved.getsockname()[1]
            reserved.close()
            try:
                b.start()
                status, body = b.post(
                    "/api/pair/accept",
                    {"code": "000000", "host": "127.0.0.1", "port": refused_port},
                    timeout=20,
                )
                self.assertEqual(status, 502)
                self.assertNotEqual(body.get("message"), omni_node_words.PAIR_UNREACHABLE)
            finally:
                b.stop()


if __name__ == "__main__":
    unittest.main()
