"""Hostile input: payment credentials, raw HTTP requests, live transport."""
import base64
import json
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from x402pack import config, transport
from x402pack.antireplay import RateLimiter
from x402pack.payment import make_mock_payment, mock_signature, resource_hash
from x402pack.server import Pack, create_server
from x402pack.services import ServiceError, assert_public_url
from x402pack.transport import (MockTransport, TransportError, TransportTimeout,
                           UrllibTransport)

PATH = "/v1/security/command-guard"
BODY = b'{"command": "ls"}'


def new_pack(routes=None):
    return Pack(transport=MockTransport(routes or {}),
                limiter=RateLimiter(rate_per_sec=1e6, burst=1e6))


def credential(**changes):
    """A correctly signed credential for BODY with some fields replaced."""
    header = make_mock_payment("payer-1", "nonce-1", "1",
                               resource_hash("POST", PATH, BODY))
    payload = json.loads(base64.b64decode(header))
    payload.update(changes)
    payload["signature"] = mock_signature(payload)
    return payload


def send(pack, payload, body=BODY, path=PATH):
    header = base64.b64encode(json.dumps(payload).encode()).decode()
    return pack.handle_paid("POST", path, body, {"X-Payment": header}, "127.0.0.1")


class TestHostileCredentials(unittest.TestCase):
    def test_unusable_fields_are_402_and_claim_nothing(self):
        pack = new_pack()
        for field, values in {
            "amount": ("NaN", "sNaN", "Infinity", "-1", "", None, []),
            "validBefore": (float("inf"), float("nan"), 2 ** 63, "soon", None,
                            True, [], 1.5),
            "payer": (["a"], {"a": 1}, "", None, 7, "a b", "x" * 129),
            "nonce": (["a"], {"a": 1}, "", None, 7, "n\n", "a|b"),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    status, obj = send(pack, credential(**{field: value}))
                    self.assertEqual(status, 402, obj)
                    self.assertFalse(obj["billable"])
        self.assertEqual(pack.claims.events, [])

    def test_one_signature_cannot_stand_for_two_nonces(self):
        first = credential(payer="A", nonce="B|C")
        second = dict(first, payer="A|B", nonce="C")
        self.assertEqual(mock_signature(first), mock_signature(second))
        pack = new_pack()
        self.assertEqual([send(pack, p)[0] for p in (first, second)], [402, 402])

    def test_failed_work_is_not_settled_but_its_nonce_stays_used(self):
        body, path = b'{"url": "https://down.example/"}', "/v1/browse/extract"
        paid = credential(resourceHash=resource_hash("POST", path, body))
        for upstream in ({}, {"https://down.example/": (503, b"busy")}):
            pack = new_pack(upstream)
            status, obj = send(pack, paid, body, path)
            self.assertEqual((status, obj["ok"], obj["billable"]), (200, False, False))
            self.assertFalse(obj["payment"]["settled"])
            self.assertEqual(pack.claims.get("payer-1", "nonce-1")["settled"], 0)
            self.assertEqual(pack.claims.payer_stats()["total_deliveries"], 0)
            self.assertEqual(send(pack, paid, body, path)[0], 409)


class TestRawHttp(unittest.TestCase):
    def setUp(self):
        self.server = create_server(port=0, pack=new_pack())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _raw(self, data, shut=False):
        """Everything the server sends until it closes the connection."""
        with socket.create_connection(self.server.server_address, timeout=5) as conn:
            conn.sendall(data)
            if shut:
                conn.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    return out
                out += chunk

    def test_unknown_body_length_is_400_and_closes(self):
        for header in ("Content-Length: abc", "Content-Length: -1",
                       "Content-Length: +5", "Transfer-Encoding: chunked"):
            with self.subTest(header=header):
                out = self._raw(f"POST {PATH} HTTP/1.1\r\nHost: x\r\n{header}\r\n\r\n"
                                .encode())
                self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)
                self.assertIn(b"Connection: close", out)

    def test_huge_announced_body_is_413_without_waiting_for_it(self):
        out = self._raw(f"POST {PATH} HTTP/1.1\r\nHost: x\r\n"
                        f"Content-Length: {10 ** 12}\r\n\r\n".encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 413 "), out)

    def test_body_of_an_unknown_route_is_not_run_as_a_request(self):
        inner = b"GET /stats HTTP/1.1\r\nHost: x\r\n\r\n"
        out = self._raw(b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: %d"
                        b"\r\n\r\n%s" % (len(inner), inner), shut=True)
        self.assertEqual(out.count(b"HTTP/1.1 "), 1, out)
        self.assertIn(b"404", out)

    def test_bad_json_bodies_are_400(self):
        for body in (b"[" * 200000, b'{"a": NaN}', b"\xff", b"[]"):
            with self.subTest(body=body[:10]):
                out = self._raw(b"POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d"
                                b"\r\n\r\n%s" % (PATH.encode(), len(body), body),
                                shut=True)
                self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)

    def test_ipv6_loopback_is_usable_when_allowed(self):
        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        with mock.patch("http.server.HTTPServer.server_bind", lambda s: None), \
                mock.patch("socketserver.TCPServer.server_activate", lambda s: None):
            server = create_server("::1", 0, new_pack())
        self.assertEqual(server.socket.family, socket.AF_INET6)
        server.server_close()


class TestPublicTargets(unittest.TestCase):
    def test_every_spelling_of_an_internal_address_is_refused(self):
        for host in ("127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1",
                     "localhost", "localhost.", "a.localhost", "0.0.0.0", "10.0.0.1",
                     "169.254.169.254.", "100.64.0.1", "224.0.0.1", "[::1]", "[::]",
                     "[::ffff:127.0.0.1]", "[fe80::1]", "db.internal", "nas.local"):
            with self.subTest(host=host):
                with self.assertRaises(ServiceError) as caught:
                    assert_public_url(f"http://{host}/x")
                self.assertEqual(caught.exception.code, "ssrf_blocked")
        for url in (None, 5, "", "ftp://a.example/", "http://", "http://[::1"):
            with self.subTest(url=url):
                with self.assertRaises(ServiceError) as caught:
                    assert_public_url(url)
                self.assertEqual(caught.exception.code, "bad_url")
        for host in ("a.example", "8.8.8.8", "[2606:4700::1111]"):
            assert_public_url(f"https://{host}/")


class TestLiveTransport(unittest.TestCase):
    """UrllibTransport against a local server; only the target check, which
    would refuse a loopback address, is replaced."""

    def setUp(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/secret")
                elif self.path == "/big":
                    self.send_response(200)
                elif self.path == "/short":
                    self.send_response(200)
                    self.send_header("Content-Length", "10")
                else:
                    self.send_response(503)
                self.end_headers()
                self.wfile.write(b"x" * (200 if self.path == "/big" else 3))

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(self.headers["Content-Type"].encode())

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_internal_targets_are_refused_before_any_request(self):
        with self.assertRaises(TransportError):
            UrllibTransport().fetch(self.base + "/")
        answer = [(socket.AF_INET, 1, 6, "", ("10.0.0.7", 0))]
        with mock.patch.object(transport.socket, "getaddrinfo", lambda *a: answer):
            with self.assertRaisesRegex(TransportError, "non-public"):
                UrllibTransport().fetch("http://rebind.example/")

    def test_redirect_target_is_checked_too(self):
        seen = []

        def check(url):
            seen.append(url)
            if url.endswith("/secret"):
                raise TransportError("target is not public")
        with mock.patch.object(transport, "_check_target", check):
            with self.assertRaisesRegex(TransportError, "not public"):
                UrllibTransport().fetch(self.base + "/redirect")
        self.assertEqual(seen, [self.base + "/redirect", self.base + "/secret"])

    def test_responses(self):
        with mock.patch.object(transport, "_check_target", lambda url: None), \
                mock.patch.object(transport, "MAX_RESPONSE_BYTES", 100):
            get = UrllibTransport().fetch
            self.assertEqual(get(self.base + "/"), (503, b"xxx"))
            self.assertEqual(get(self.base + "/", method="POST", data=b"{}"),
                             (200, b"application/json"))
            with self.assertRaisesRegex(TransportError, "too large"):
                get(self.base + "/big")
            with self.assertRaisesRegex(TransportError, "cut short"):
                get(self.base + "/short")
            for error in (TimeoutError("slow"), socket.timeout("slow")):
                with mock.patch("urllib.request.OpenerDirector.open", side_effect=error):
                    with self.assertRaises(TransportTimeout):
                        get(self.base + "/")


if __name__ == "__main__":
    unittest.main()
