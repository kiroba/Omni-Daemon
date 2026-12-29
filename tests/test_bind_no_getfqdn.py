"""Daemon v8.36.2: binding the HTTP servers never calls socket.getfqdn().

http.server.HTTPServer.server_bind does a reverse-DNS lookup (getfqdn) that can hang on macOS, so
the packaged daemon printed its banner and never reached serve_forever (Node #32 macOS CI). The
daemon's servers now bind like TCPServer and skip the lookup. Checked from the source with ast, so
the daemon is not imported or started here.

Run: python -m unittest tests.test_bind_no_getfqdn -v
"""
import ast
import socket
import socketserver
import unittest
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SRC = (ROOT / "Admin" / "omni_live_daemon_server.py").read_text(encoding="utf-8")


def _server_bind_src() -> str:
    for node in ast.walk(ast.parse(SRC)):
        if isinstance(node, ast.ClassDef) and node.name == "OmniHTTPServer":
            for f in node.body:
                if isinstance(f, ast.FunctionDef) and f.name == "server_bind":
                    return ast.get_source_segment(SRC, f)
    raise AssertionError("OmniHTTPServer.server_bind not found")


class BindNoGetfqdnTests(unittest.TestCase):
    def test_source_skips_httpserver_bind(self):
        body = _server_bind_src()
        self.assertIn("socketserver.TCPServer.server_bind(self)", body)
        self.assertNotIn("super().server_bind()", body)
        code = "\n".join(l.split("#")[0] for l in body.splitlines())
        self.assertNotIn("getfqdn", code)

    def test_same_bind_never_calls_getfqdn(self):
        """Run the same bind on a loopback server with getfqdn made to fail."""
        class S(ThreadingHTTPServer):
            def server_bind(self):
                socketserver.TCPServer.server_bind(self)
                self.server_name = str(self.server_address[0])
                self.server_port = self.server_address[1]

        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("getfqdn called")):
            srv = S(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            self.assertEqual(srv.server_name, "127.0.0.1")
            self.assertGreater(srv.server_port, 0)
        finally:
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
