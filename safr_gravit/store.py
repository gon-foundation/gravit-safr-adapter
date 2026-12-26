"""State of the gateway in one SQLite database: processed envelope ids, executed
amounts, known counterparties, mandate events, the accepted verifier registry
and the audit log.

They share a database so that one transaction covers one decision: the envelope
id, the amount and the log entry are written together or not at all. The write
lock is taken before anything is read, so two gateways on the same file cannot
both pass the aggregate limit. SQLite serves processes on one host; gateways on
several hosts need a database server with the same transaction boundaries.
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS envelopes (envelope_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS executed (mandate_id TEXT NOT NULL, at_us INTEGER NOT NULL, amount TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS executed_by_mandate ON executed (mandate_id, at_us);
CREATE TABLE IF NOT EXISTS counterparties (agent_id TEXT, counterparty TEXT, PRIMARY KEY (agent_id, counterparty));
CREATE TABLE IF NOT EXISTS mandate_events (digest TEXT PRIMARY KEY, mandate_id TEXT NOT NULL, issuer TEXT NOT NULL,
    key_id TEXT NOT NULL, heartbeat INTEGER NOT NULL, at_us INTEGER NOT NULL, event TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_by_mandate ON mandate_events (mandate_id, issuer);
CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS registry (one INTEGER PRIMARY KEY CHECK (one = 1), serial INTEGER, digest TEXT NOT NULL);
"""
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def parse_time(s: str) -> datetime:
    t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError(f"time without a time zone: {s!r}")
    return t


def micros(s: str) -> int:
    return (parse_time(s) - EPOCH) // timedelta(microseconds=1)


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self._lock = threading.RLock()
        self._depth = 0

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """All or nothing. A nested call joins the outer transaction."""
        with self._lock:
            if self._depth == 0:
                self.db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self.db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if self._depth == 0:
                try:
                    self.db.execute("COMMIT")
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise

    def _rows(self, sql: str, *args: Any) -> List[tuple]:
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    def claim_envelope(self, envelope_id: str) -> bool:
        """True the first time an id is seen."""
        return self.db.execute("INSERT OR IGNORE INTO envelopes VALUES (?)", (envelope_id,)).rowcount == 1

    def spent(self, mandate_id: str, window_seconds: int, now: str) -> float:
        start = micros(now) - window_seconds * 1_000_000
        rows = self._rows("SELECT amount FROM executed WHERE mandate_id = ? AND at_us > ?", mandate_id, start)
        return sum(json.loads(a) for a, in rows)

    def add_executed(self, mandate_id: str, amount: float, now: str) -> None:
        self.db.execute("INSERT INTO executed VALUES (?, ?, ?)", (mandate_id, micros(now), json.dumps(amount)))

    def first_payment(self, agent_id: str, counterparty: str) -> bool:
        return self.db.execute("INSERT OR IGNORE INTO counterparties VALUES (?, ?)", (agent_id, counterparty)).rowcount == 1

    def add_event(self, digest: str, event: Dict[str, Any]) -> bool:
        """False if this event is already stored. Events are never changed or deleted."""
        return self.db.execute(
            "INSERT OR IGNORE INTO mandate_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            (digest, event["mandate_id"], event["issuer"], event["key_id"], event["event_type"] == "stream-verification",
             micros(event["event_timestamp"]), json.dumps(event, sort_keys=True))).rowcount == 1

    def events(self, mandate_id: str, issuer: str, now: str) -> List[Dict[str, Any]]:
        """Every suspension, resumption and revocation, and the latest heartbeat of
        each key up to `now` (one key may be revoked, so the latest of all is not enough)."""
        where = "FROM mandate_events WHERE mandate_id = ? AND issuer = ?"
        rows = self._rows(f"SELECT event {where} AND NOT heartbeat ORDER BY at_us, digest", mandate_id, issuer)
        rows += self._rows(f"SELECT event, MAX(at_us) {where} AND heartbeat AND at_us <= ? GROUP BY key_id ORDER BY key_id",
                           mandate_id, issuer, micros(now))
        return [json.loads(r[0]) for r in rows]

    def accepted_registry(self) -> Optional[Tuple[Optional[int], str]]:
        """(serial, digest) of the newest registry this gateway accepted, or None."""
        rows = self._rows("SELECT serial, digest FROM registry")
        return (rows[0][0], rows[0][1]) if rows else None

    def accept_registry(self, serial: Optional[int], digest: str) -> None:
        """Inside the transaction of the update check (docs/registry-rollback.md of the verifier)."""
        self.db.execute("INSERT OR REPLACE INTO registry VALUES (1, ?, ?)", (serial, digest))

    def add_entry(self, entry: Dict[str, Any]) -> None:
        self.db.execute("INSERT INTO log VALUES (?, ?)", (entry["seq"], json.dumps(entry, sort_keys=True, allow_nan=False)))

    def entries(self, start: int = 0) -> List[Dict[str, Any]]:
        return [json.loads(e) for e, in self._rows("SELECT entry FROM log WHERE seq >= ? ORDER BY seq", start)]

    def last_entry(self) -> List[Dict[str, Any]]:
        return [json.loads(e) for e, in self._rows("SELECT entry FROM log ORDER BY seq DESC LIMIT 1")]
