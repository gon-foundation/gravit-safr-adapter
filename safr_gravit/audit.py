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
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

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
    two different histories."""

    def __init__(self, key: Ed25519PrivateKey, log_id: str) -> None:
        self._key = key
        self._log_id = log_id
        self._entries = 0
        self._head = GENESIS

    def observe(self, entry: Dict[str, Any]) -> None:
        if (entry["seq"] != self._entries or entry["prev_hash"] != self._head
                or _entry_hash(entry) != entry["entry_hash"]):
            raise ValueError(f"entry {entry['seq']} does not extend the witnessed log")
        self._entries += 1
        self._head = entry["entry_hash"]

    def checkpoint(self) -> Dict[str, Any]:
        return _signed({"type": "safr-log-checkpoint", "log_id": self._log_id, "entries": self._entries,
                        "head": self._head}, self._key)


class AuditLog:
    def __init__(self, witness: Optional[Witness] = None) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.witness = witness

    def append(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Stores a copy and returns another, so no caller can change an entry
        afterwards. If the witness refuses or fails, nothing is written and the
        exception reaches the caller: no decision without a witnessed entry."""
        e = {"seq": len(self.entries), "prev_hash": self.entries[-1]["entry_hash"] if self.entries else GENESIS,
             "body": copy.deepcopy(body)}
        e["entry_hash"] = _entry_hash(e)
        if self.witness is not None:
            self.witness.observe(e)
        self.entries.append(e)
        return copy.deepcopy(e)

    def export(self, log_key: Ed25519PrivateKey, institution: str, exported_at: str) -> Dict[str, Any]:
        head = self.entries[-1]["entry_hash"] if self.entries else GENESIS
        statement = {"institution": institution, "exported_at": exported_at, "entries": len(self.entries), "head": head}
        return {**_signed(statement, log_key), "entries": copy.deepcopy(self.entries)}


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
