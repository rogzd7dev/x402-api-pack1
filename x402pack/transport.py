"""Injectable network transport. Business services never do I/O directly;
tests substitute MockTransport so the whole pack runs offline."""
import urllib.request
import urllib.error


class TransportError(Exception):
    pass


class TransportTimeout(TransportError):
    pass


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
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except TimeoutError as e:
            raise TransportTimeout(str(e))
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError):
                raise TransportTimeout(str(e.reason))
            raise TransportError(str(e.reason))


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
