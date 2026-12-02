"""v8.33.5: QR addresses are read fresh, heard LAN devices are tried first, and an address that never
answers gives the plain 'keeps devices apart' message (issue Omni-Node-Daemon #26)."""
import errno
import os
import socket
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Admin"))
import omni_quiet_mesh as qm  # noqa: E402
import omni_live_daemon_server as d  # noqa: E402


class PairNoRoute(unittest.TestCase):
    def test_offer_puts_fresh_wifi_first_and_drops_public(self):
        addrs = d.offer_addresses("192.168.1.42", lambda _ip: ["10.20.30.40", "192.168.1.42", "8.8.4.4"],
                                  "100.101.102.103", 5005)
        self.assertEqual(addrs, ["192.168.1.42:5005", "10.20.30.40:5005", "100.101.102.103:5005"])

    def test_offer_no_private_falls_back(self):
        self.assertEqual(d.offer_addresses("203.0.113.9", lambda _ip: [], None, 5005), ["203.0.113.9:5005"])
        self.assertEqual(d.offer_addresses("127.0.0.1", lambda _ip: [], None, 5005), [])

    def test_heard_before_qr_without_repeats(self):
        order = d.pair_target_order([("192.168.1.7", 5005)], [("10.1.2.3", 5005), ("192.168.1.7", "5005")])
        self.assertEqual(order, [("192.168.1.7", 5005), ("10.1.2.3", 5005)])

    def test_unreachable_kinds(self):
        self.assertTrue(d._unreachable(urllib.error.URLError(OSError(errno.EHOSTUNREACH, "No route to host"))))
        self.assertTrue(d._unreachable(urllib.error.URLError(socket.timeout("timed out"))))
        self.assertTrue(d._unreachable(socket.timeout("timed out")))
        self.assertFalse(d._unreachable(urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED, "refused"))))
        self.assertFalse(d._unreachable(OSError("pairing answered 500")))

    @unittest.skipUnless(sys.platform.startswith("linux"), "getifaddrs reader is for Linux/Android")
    def test_getifaddrs_reads_loopback(self):
        found = qm._getifaddrs_v4()
        self.assertIn(("127.0.0.1", "255.0.0.0"), found)

    def test_interface_addresses_survives_blocked_if_nameindex(self):
        real = socket.if_nameindex
        socket.if_nameindex = lambda: (_ for _ in ()).throw(PermissionError(13, "netlink blocked"))
        try:
            self.assertIsInstance(qm.interface_addresses("192.168.1.5"), list)
            self.assertTrue(qm.interface_addresses("192.168.1.5"))
        finally:
            socket.if_nameindex = real


if __name__ == "__main__":
    unittest.main()
