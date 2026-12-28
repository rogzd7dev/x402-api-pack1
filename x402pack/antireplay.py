"""Anti-replay and anti-abuse primitives (Guardian rules 1, 4 and 6).

Rule 1 -- Atomic Claim: a shared SQLite table keyed by (payer, nonce) with
INSERT ... ON CONFLICT DO NOTHING. Only the request that wins the insert
may execute business logic and settle. Rows are retained until the
payment's validBefore has fully expired; cleanup never removes live rows.

Rule 4 -- Front rate limiting / cost isolation: a per-IP token bucket that
runs before any payment or business work, so unpaid 402 probes stay cheap.

Rule 6 -- Self-brushing pollution monitoring: demand statistics derived
from the claim ledger (unique_payers, top_payer_share), test payers filtered.
"""
import sqlite3
import threading
import time
from collections import Counter

from . import config


class ClaimStore:
    """SQLite-backed atomic claim ledger (Guardian rule 1)."""

    def __init__(self, db_path=":memory:"):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS claims (
                    payer TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    valid_before INTEGER NOT NULL,
                    route TEXT NOT NULL,
                    settled INTEGER NOT NULL DEFAULT 0,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    billable INTEGER NOT NULL DEFAULT 0,
                    claimed_at INTEGER NOT NULL,
                    PRIMARY KEY (payer, nonce)
                )
                """
            )
            self._conn.commit()
        # Ordered event log so tests can assert settle-before-deliver order.
        self.events = []

    def claim(self, payer, nonce, valid_before, route):
        """Atomically claim (payer, nonce). True iff this caller won."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO claims (payer, nonce, valid_before, route, claimed_at)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(payer, nonce) DO NOTHING",
                (payer, nonce, int(valid_before), route, int(time.time())),
            )
            self._conn.commit()
            won = cur.rowcount == 1
            if won:
                self.events.append(("claim", payer, nonce))
            return won

    def mark_settled(self, payer, nonce):
        with self._lock:
            self._conn.execute(
                "UPDATE claims SET settled = 1 WHERE payer = ? AND nonce = ?",
                (payer, nonce))
            self._conn.commit()
            self.events.append(("settle", payer, nonce))

    def mark_delivered(self, payer, nonce, billable):
        with self._lock:
            self._conn.execute(
                "UPDATE claims SET delivered = 1, billable = ?"
                " WHERE payer = ? AND nonce = ?",
                (1 if billable else 0, payer, nonce))
            self._conn.commit()
            self.events.append(("deliver", payer, nonce))

    def get(self, payer, nonce):
        with self._lock:
            row = self._conn.execute(
                "SELECT payer, nonce, valid_before, route, settled, delivered,"
                " billable FROM claims WHERE payer = ? AND nonce = ?",
                (payer, nonce)).fetchone()
        if row is None:
            return None
        keys = ["payer", "nonce", "valid_before", "route", "settled",
                "delivered", "billable"]
        return dict(zip(keys, row))

    def cleanup(self, now=None):
        """Delete ONLY claims whose validBefore has fully expired (rule 1)."""
        now = int(time.time()) if now is None else now
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM claims WHERE valid_before < ?", (now,))
            self._conn.commit()
            return cur.rowcount

    def payer_stats(self):
        """Guardian rule 6: unique_payers and top_payer_share over settled,
        delivered claims, with test payers filtered out."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payer FROM claims WHERE settled = 1 AND delivered = 1"
            ).fetchall()
        payers = [r[0] for r in rows if r[0] not in config.TEST_PAYERS]
        total = len(payers)
        if total == 0:
            return {"unique_payers": 0, "total_deliveries": 0,
                    "top_payer_share": 0.0}
        counts = Counter(payers)
        top = counts.most_common(1)[0][1]
        return {"unique_payers": len(counts), "total_deliveries": total,
                "top_payer_share": round(top / total, 4)}


class RateLimiter:
    """Per-key token bucket (Guardian rule 4). Deterministic with an
    injectable clock for tests."""

    def __init__(self, rate_per_sec=5.0, burst=10, clock=None):
        self.rate = float(rate_per_sec)
        self.burst = float(burst)
        self.clock = clock or time.monotonic
        self._buckets = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True
            self._buckets[key] = (tokens, now)
            return False
