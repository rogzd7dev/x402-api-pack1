"""Injectable network transport. Business services never do I/O directly;
tests substitute MockTransport so the whole pack runs offline."""
import http.client
import ipaddress
import json
import socket
import urllib.error
import urllib.request
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}


class TransportError(Exception):
    pass


class TransportTimeout(TransportError):
    pass


def strict_loads(text):
    """json.loads for untrusted text: every failure is a ValueError, and the
    NaN/Infinity literals (not JSON) are refused."""
    def reject(name):
        raise ValueError(f"{name} is not valid JSON")
    try:
        return json.loads(text, parse_constant=reject)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


def is_public_host(host):
    """False for internal names and for any spelling of a non-public IP
    address, including the short, hex and integer forms resolvers accept."""
    host = (host or "").lower().rstrip(".")
    if (not host or host in _BLOCKED_HOSTNAMES
            or host.endswith((".local", ".internal", ".localhost"))):
        return False
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_aton(host))
        except (OSError, ValueError):
            return True  # an ordinary name; the live transport resolves it
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def _check_target(url):
    """Live requests only: refuse a URL whose host is, or resolves to, a
    non-public address."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not is_public_host(parsed.hostname):
        raise TransportError("target is not a public http(s) address")
    for info in socket.getaddrinfo(parsed.hostname, None):
        if not is_public_host(info[4][0]):
            raise TransportError("target resolves to a non-public address")


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_target(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Transport:
    """Interface: fetch(url, method='GET', data=None, timeout=10) ->
    (status:int, body:bytes). Implementations raise TransportTimeout /
    TransportError on failure."""

    def fetch(self, url, method="GET", data=None, timeout=10):
        raise NotImplementedError


class UrllibTransport(Transport):
    def fetch(self, url, method="GET", data=None, timeout=10):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", "x402-api-pack1/0.1")
        if data is not None:
            req.add_header("Content-Type", "application/json")
            req.add_header("Accept", "application/json, text/event-stream")
        opener = urllib.request.build_opener(_CheckedRedirects)
        try:
            _check_target(url)
            try:
                resp = opener.open(req, timeout=timeout)
            except urllib.error.HTTPError as e:
                resp = e  # an error status is still a response
            with resp:
                body = resp.read(MAX_RESPONSE_BYTES + 1)
                status = resp.status
                expected = resp.headers.get("Content-Length", "")
        except (TimeoutError, socket.timeout) as e:
            raise TransportTimeout(str(e))
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                raise TransportTimeout(str(e.reason))
            raise TransportError(str(e.reason))
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise TransportError(f"{type(e).__name__}: {e}")
        if len(body) > MAX_RESPONSE_BYTES:
            raise TransportError("response is too large")
        if expected.isdigit() and len(body) < int(expected):
            raise TransportError("response was cut short")
        return status, body


class MockTransport(Transport):
    """Deterministic offline transport keyed by exact URL. Records calls so
    tests can prove the 402 gate never triggers upstream work (rule 4)."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})  # url -> (status, bytes) or Exception
        self.calls = []

    def fetch(self, url, method="GET", data=None, timeout=10):
        self.calls.append({"url": url, "method": method})
        if url not in self.routes:
            raise TransportError(f"no mock route for {url}")
        entry = self.routes[url]
        if isinstance(entry, Exception):
            raise entry
        if callable(entry):
            return entry(method, data)
        return entry
