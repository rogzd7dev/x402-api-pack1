"""HTTP layer (stdlib http.server only, loopback bind).

Middleware order enforces the Guardian rules structurally:
  1. rate limit first (rule 4) -- cheapest possible rejection;
  2. unpaid requests get a static 402 payload and NEVER reach business
     code or any upstream call (rule 4 cost isolation);
  3. mock verification incl. four-element binding (rule 3);
  4. atomic claim on (payer, nonce) -- replay loses here (rule 1);
  5. mock settle is recorded BEFORE the business result is delivered
     (rule 2, settle-before-deliver);
  6. delivery is marked with its billable flag; failed work is not billed
     (V4: settle only on successful 200 delivery).
"""
import json
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config
from .antireplay import ClaimStore, RateLimiter
from .payment import PaymentError, RecordingMockVerifier, parse_payment_header
from .services import SERVICES, ServiceError, price_for
from .transport import UrllibTransport


def payment_required_payload(path, price):
    return {
        "x402Version": config.X402_VERSION,
        "error": "payment_required",
        "accepts": [{
            "scheme": config.SCHEME,
            "network": config.NETWORK,
            "maxAmountRequired": str(price),
            "resource": path,
            "description": f"x402-api-pack1 paid endpoint {path}",
            "mimeType": "application/json",
            "payTo": config.PAY_TO,
            "maxTimeoutSeconds": config.MAX_TIMEOUT_SECONDS,
            "asset": config.ASSET_USDC_BASE,
            "extra": {"assetSymbol": config.ASSET_SYMBOL},
        }],
    }


def openapi_doc():
    paths = {}
    for path in SERVICES:
        paths[path] = {"post": {
            "summary": f"paid endpoint {path}",
            "parameters": [{"name": "X-Payment", "in": "header",
                            "required": True,
                            "schema": {"type": "string"}}],
            "responses": {"200": {"description": "result"},
                          "402": {"description": "payment required"}},
        }}
    paths["/healthz"] = {"get": {"summary": "health check",
                                 "responses": {"200": {"description": "ok"}}}}
    return {"openapi": "3.1.0",
            "info": {"title": "x402-api-pack1", "version": "0.1.0"},
            "paths": paths}


class Pack:
    """One pack instance: verifier + claim store + limiter + transport."""

    def __init__(self, transport=None, claim_store=None, limiter=None,
                 verifier=None):
        self.transport = transport if transport is not None else UrllibTransport()
        self.claims = claim_store if claim_store is not None else ClaimStore()
        self.limiter = limiter if limiter is not None else RateLimiter()
        self.verifier = verifier if verifier is not None else RecordingMockVerifier()

    # -- core paid-request pipeline (transport-agnostic, unit-testable) ----
    def handle_paid(self, method, path, body_bytes, headers, client_ip):
        if not self.limiter.allow(client_ip):
            return 429, {"ok": False, "error": "rate_limited", "billable": False}
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except (ValueError, UnicodeDecodeError):
            return 400, {"ok": False, "error": "invalid_json", "billable": False}
        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "invalid_json", "billable": False}
        price = price_for(path, body)
        header = headers.get("X-Payment") or headers.get("x-payment")
        if not header:
            # Rule 4: static 402, zero upstream/business work.
            return 402, payment_required_payload(path, price)
        try:
            payload = parse_payment_header(header)
            self.verifier.verify(payload, method, path, body_bytes, price)
        except PaymentError as e:
            return 402, {"ok": False, "error": e.code, "detail": e.detail,
                         "billable": False}
        payer, nonce = payload["payer"], payload["nonce"]
        # Rule 1: atomic claim -- a replayed (payer, nonce) loses here.
        if not self.claims.claim(payer, nonce, payload["validBefore"], path):
            return 409, {"ok": False, "error": "replay_detected",
                         "detail": "(payer, nonce) already claimed",
                         "billable": False}
        # Rule 2: settle (mock) is recorded before any delivery.
        self.claims.mark_settled(payer, nonce)
        service = SERVICES[path]
        try:
            status, result = service(body, self.transport)
        except ServiceError as e:
            result = {"ok": False, "error": e.code, "detail": e.detail,
                      "billable": False}
            status = e.status
        except Exception as e:  # business failure: never billed (V4)
            status, result = 500, {"ok": False, "error": "internal_error",
                                   "detail": str(e), "billable": False}
        billable = bool(result.get("billable")) and status == 200
        result["billable"] = billable
        result.setdefault("payment", {"payer": payer, "nonce": nonce,
                                      "amount": payload["amount"],
                                      "settled": True})
        self.claims.mark_delivered(payer, nonce, billable)
        return status, result


def make_handler(pack):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep demo logs clean
            pass

        def _send(self, status, obj):
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/healthz":
                self._send(200, {"ok": True})
            elif self.path == "/openapi.json":
                self._send(200, openapi_doc())
            elif self.path == "/stats":
                self._send(200, {"ok": True, **pack.claims.payer_stats()})
            else:
                self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path not in SERVICES:
                self._send(404, {"ok": False, "error": "not_found"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > config.MAX_BODY_BYTES:
                # Drain before responding so the client is not reset
                # mid-write; the cap still rejects before any business work.
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                self._send(413, {"ok": False, "error": "payload_too_large",
                                 "billable": False})
                return
            body_bytes = self.rfile.read(length) if length else b""
            headers = {k: v for k, v in self.headers.items()}
            status, obj = pack.handle_paid("POST", path, body_bytes, headers,
                                           self.client_address[0])
            self._send(status, obj)

    return Handler


def create_server(host="127.0.0.1", port=8895, pack=None):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("prototype servers bind to loopback only")
    pack = pack if pack is not None else Pack()
    return ThreadingHTTPServer((host, port), make_handler(pack))
