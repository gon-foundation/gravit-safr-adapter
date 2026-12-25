"""SAFR Audit Log: append-only, hash-chained, exported with an Ed25519 signature
so that an auditor can verify integrity without access to the platform.

The hash chain and the institution's signature show that an exported log was not
changed after export. They cannot show that the institution exported all of it:
whoever holds the log key can drop the last entries and sign the rest. That
needs a second party. A `Witness` sees every entry when it is written and signs
the length and head of the log; the auditor obtains that checkpoint from the
witness, not from the institution, and passes it to `verify_export`.
"""

import base64
import copy
import hashlib
import json
import threading
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .store import Store

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    """Raises ValueError for NaN and infinity, which are not JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _entry_hash(entry: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical({k: v for k, v in entry.items() if k != "entry_hash"})).hexdigest()


def _signed(statement: Dict[str, Any], key: Ed25519PrivateKey) -> Dict[str, Any]:
    return {"statement": statement, "signature": base64.b64encode(key.sign(canonical(statement))).decode()}


def _signature_ok(signed: Dict[str, Any], public_key: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            base64.b64decode(signed["signature"]), canonical(signed["statement"]))
    except (InvalidSignature, ValueError):
        return False
    return True


class Witness:
    """A party independent of the institution that follows one log. It accepts
    an entry only if it extends the log it has already seen, so it never signs
    two different histories. Sending it a known entry again is harmless."""

    def __init__(self, key: Ed25519PrivateKey, log_id: str) -> None:
        self._key = key
        self._log_id = log_id
        self._hashes: List[str] = []
        self._lock = threading.Lock()

    def position(self) -> Tuple[int, str]:
        """How many entries were seen, and the hash of the last one."""
        with self._lock:
            return len(self._hashes), self._head()

    def _head(self) -> str:
        return self._hashes[-1] if self._hashes else GENESIS

    def observe(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            seq, h = entry["seq"], entry["entry_hash"]
            if 0 <= seq < len(self._hashes) and self._hashes[seq] == h:
                return
            if seq != len(self._hashes) or entry["prev_hash"] != self._head() or _entry_hash(entry) != h:
                raise ValueError(f"entry {seq} does not extend the witnessed log")
            self._hashes.append(h)

    def checkpoint(self) -> Dict[str, Any]:
        with self._lock:
            return _signed({"type": "safr-log-checkpoint", "log_id": self._log_id, "entries": len(self._hashes),
                            "head": self._head()}, self._key)


def signed_export(entries: List[Dict[str, Any]], log_key: Ed25519PrivateKey, institution: str,
                  exported_at: str) -> Dict[str, Any]:
    head = entries[-1]["entry_hash"] if entries else GENESIS
    statement = {"institution": institution, "exported_at": exported_at, "entries": len(entries), "head": head}
    return {**_signed(statement, log_key), "entries": entries}


class AuditLog:
    """Kept in `store`, together with the rest of the gateway's state."""

    def __init__(self, witness: Optional[Witness] = None, store: Optional[Store] = None) -> None:
        self.witness = witness
        self.store = store if store is not None else Store()

    @property
    def entries(self) -> List[Dict[str, Any]]:
        """A copy: changing it does not change the log."""
        return self.store.entries()

    def write(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Adds an entry inside the caller's transaction. The caller sends it to
        the witness after the commit (send_to_witness)."""
        last = self.store.last_entry()
        e = {"seq": last[0]["seq"] + 1 if last else 0, "prev_hash": last[0]["entry_hash"] if last else GENESIS,
             "body": copy.deepcopy(body)}
        e["entry_hash"] = _entry_hash(e)
        self.store.add_entry(e)
        return e

    def check_against_witness(self) -> None:
        """Raises if the witness has seen entries that this log does not have:
        entries were removed or an old copy of the database was restored."""
        seen, head = self.witness.position() if self.witness is not None else (0, GENESIS)
        if seen == 0:
            return
        known = self.store.entries(seen - 1)
        if not known or known[0]["entry_hash"] != head:
            raise ValueError("the log does not contain every entry the witness has seen")

    def send_to_witness(self) -> None:
        """Sends every entry the witness does not have yet, so a witness that was
        unreachable catches up. An error reaches the caller."""
        if self.witness is not None:
            for e in self.store.entries(self.witness.position()[0]):
                self.witness.observe(e)

    def append(self, body: Dict[str, Any]) -> Dict[str, Any]:
        with self.store.transaction():
            self.check_against_witness()
            e = self.write(body)
        self.send_to_witness()
        return e

    def export(self, log_key: Ed25519PrivateKey, institution: str, exported_at: str) -> Dict[str, Any]:
        return signed_export(self.entries, log_key, institution, exported_at)


def verify_export(export: Dict[str, Any], institution_public_key: bytes,
                  checkpoint: Optional[Dict[str, Any]] = None,
                  witness_public_key: Optional[bytes] = None) -> Dict[str, Any]:
    """Offline check by an auditor: signature over the statement, every hash link,
    and that the signed head and count match the entries. No platform access needed.

    With a witness checkpoint it also checks that every witnessed entry is in the
    export. Without one, `complete_to` is None: missing last entries would not be
    noticed."""
    st = export["statement"]
    if not _signature_ok(export, institution_public_key):
        return {"ok": False, "reason": "export signature does not verify"}
    prev = GENESIS
    for i, e in enumerate(export["entries"]):
        if e["seq"] != i or e["prev_hash"] != prev or _entry_hash(e) != e["entry_hash"]:
            return {"ok": False, "reason": f"chain broken at entry {i}"}
        prev = e["entry_hash"]
    if prev != st["head"] or len(export["entries"]) != st["entries"]:
        return {"ok": False, "reason": "entries do not match the signed head"}
    complete_to = None
    if checkpoint is not None:
        cp = checkpoint["statement"]
        if (witness_public_key is None or not _signature_ok(checkpoint, witness_public_key)
                or cp.get("type") != "safr-log-checkpoint" or cp.get("log_id") != st["institution"]):
            return {"ok": False, "reason": "witness checkpoint does not verify"}
        n = cp["entries"]
        if len(export["entries"]) < n:
            return {"ok": False, "reason": f"export has {len(export['entries'])} entries, the witness saw {n}"}
        if (export["entries"][n - 1]["entry_hash"] if n else GENESIS) != cp["head"]:
            return {"ok": False, "reason": "export differs from the witnessed log"}
        complete_to = n
    return {"ok": True, "entries": st["entries"], "head": st["head"], "complete_to": complete_to}
