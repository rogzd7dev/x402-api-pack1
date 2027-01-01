"""x402 payment credential handling -- MOCK ONLY.

The verifier in this module is a recording mock: it checks the structural
fields of a payment credential and a deterministic mock signature (a plain
SHA-256 digest with a MOCK-SIG- prefix). It performs NO real cryptographic
signature verification, holds NO signing key, and never touches a chain.
It exists so the anti-replay middleware and the four-element binding checks
(Guardian rule 3) can be exercised deterministically in tests.
"""
import base64
import hashlib
import json
import re
import time
from decimal import Decimal, InvalidOperation

from . import config

MOCK_SIG_PREFIX = "MOCK-SIG-"
# No "|" here: it separates the signed fields, so allowing it would let one
# signature stand for two different (payer, nonce) pairs.
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


class PaymentError(Exception):
    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def resource_hash(method, path, body_bytes):
    """Bind a payment to one exact request (Guardian rule 3, element 4):
    EIP-3009 signatures do not cover the HTTP URL, so we bind the credential
    to method + path + a hash of the exact request body."""
    body_digest = hashlib.sha256(body_bytes or b"").hexdigest()
    return hashlib.sha256(f"{method} {path} {body_digest}".encode()).hexdigest()


def _canonical(payload):
    fields = ["payer", "nonce", "amount", "asset", "payTo", "validBefore",
              "resourceHash", "network"]
    return "|".join(str(payload.get(f, "")) for f in fields)


def mock_signature(payload):
    return MOCK_SIG_PREFIX + hashlib.sha256(_canonical(payload).encode()).hexdigest()[:40]


def make_mock_payment(payer, nonce, amount, resource, valid_seconds=300,
                      pay_to=None, asset=None, network=None, now=None):
    """Build a mock payment credential (demo/test helper, no real key)."""
    now = int(time.time()) if now is None else now
    payload = {
        "scheme": config.SCHEME,
        "network": network or config.NETWORK,
        "payer": payer,
        "nonce": nonce,
        "amount": str(amount),
        "asset": asset or config.ASSET_USDC_BASE,
        "payTo": pay_to if pay_to is not None else config.PAY_TO,
        "validBefore": now + valid_seconds,
        "resourceHash": resource,
    }
    payload["signature"] = mock_signature(payload)
    return base64.b64encode(json.dumps(payload).encode()).decode()


def parse_payment_header(header_value):
    if not header_value:
        raise PaymentError("missing_payment", "X-Payment header is required")
    try:
        raw = base64.b64decode(header_value, validate=True)
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        raise PaymentError("malformed_payment", "X-Payment is not base64 JSON")
    if not isinstance(payload, dict):
        raise PaymentError("malformed_payment", "payment payload must be an object")
    return payload


class RecordingMockVerifier:
    """Mock verifier: structural checks + mock signature + Guardian rule 3
    four-element binding. Every decision is appended to self.decisions."""

    def __init__(self, pay_to=None):
        self.pay_to = pay_to if pay_to is not None else config.PAY_TO
        self.decisions = []

    def verify(self, payload, method, path, body_bytes, price):
        """Returns the payload on success; raises PaymentError otherwise."""
        def fail(code, detail):
            self.decisions.append({"ok": False, "code": code,
                                   "payer": payload.get("payer"),
                                   "nonce": payload.get("nonce")})
            raise PaymentError(code, detail)

        sig = payload.get("signature", "")
        if not isinstance(sig, str) or not sig.startswith(MOCK_SIG_PREFIX):
            fail("bad_signature", "signature is not a recognised mock signature")
        if sig != mock_signature(payload):
            fail("bad_signature", "mock signature mismatch")
        # Rule 3 element 1: payTo must be our address.
        if payload.get("payTo") != self.pay_to:
            fail("payto_mismatch", "payTo does not match the server receiving address")
        # Rule 3 element 2: amount must cover the route price.
        try:
            amount = Decimal(str(payload.get("amount", "0")))
            required = Decimal(str(price))
        except InvalidOperation:
            fail("bad_amount", "amount is not a valid decimal")
        if not amount.is_finite():
            fail("bad_amount", "amount is not a finite decimal")
        if amount < required:
            fail("amount_too_low", f"amount {amount} below route price {required}")
        # Rule 3 element 3: asset must be Base USDC on the expected network.
        if payload.get("asset") != config.ASSET_USDC_BASE:
            fail("asset_mismatch", "asset is not Base USDC")
        if payload.get("network") != config.NETWORK:
            fail("network_mismatch", "network is not eip155:8453")
        # Rule 3 element 4: credential bound to this exact resource request.
        if payload.get("resourceHash") != resource_hash(method, path, body_bytes):
            fail("resource_mismatch", "payment not bound to this resource request")
        # Validity window.
        valid_before = payload.get("validBefore")
        if type(valid_before) is not int or valid_before >= 2 ** 63:
            fail("bad_validity", "validBefore is not an integer timestamp")
        if valid_before < int(time.time()):
            fail("payment_expired", "payment validBefore has passed")
        for field in ("payer", "nonce"):
            value = payload.get(field)
            if not isinstance(value, str) or not _ID_RE.fullmatch(value):
                fail("malformed_payment",
                     f"{field} must be 1-128 letters, digits or _ . : -")
        self.decisions.append({"ok": True, "code": "verified",
                               "payer": payload.get("payer"),
                               "nonce": payload.get("nonce")})
        return payload
