"""TEST keys only (derived from public seeds): agents, system-record operators,
the operator registry with its 3-of-5 test trust root, and the institution's
audit-log key. Never use outside this demonstration."""

import base64
import hashlib
import json
from typing import Any, Dict, Iterable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from gravit_verifier import EvidenceRecord
from gravit_verifier.mandate import mandate_event_signing_message
from gravit_verifier.registry import (TrustRoot, VerifierRegistry, key_id_for, registry_signing_message,
                                      signing_message)

# system-record producers (independent of the agent) -> operator legal entity
OPERATORS = {
    "bank-tool-gateway": "Example Bank Ltd (tool-call gateway)",
    "kyc-provider": "Example KYC Services Pte Ltd",
    "sanctions-screening": "Example Screening Services AG",
    "bank-kyc-subsidiary": "Example Bank KYC Pte Ltd",
    "mandate-office": "Example Bank Ltd (mandate office)",  # issues mandates and signs their events
}

# operator -> party that controls it (the institution's own due diligence)
CONTROL_GROUPS = {
    "Example Bank Ltd (tool-call gateway)": "Example Bank Ltd",
    "Example KYC Services Pte Ltd": "Example KYC Services Pte Ltd",
    "Example Screening Services AG": "Example Screening Services AG",
    "Example Bank KYC Pte Ltd": "Example Bank Ltd",  # another legal entity, but owned by the bank
}


def key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"gravit-safr-test:" + name.encode()).digest())


def pub(name: str) -> bytes:
    return key(name).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _doc(o) -> bytes:
    return (json.dumps(o, indent=1, sort_keys=True) + "\n").encode()


def registry(new_keys: Optional[Dict[str, tuple]] = None, revoked: Iterable[str] = (),
             serial: Optional[int] = None, expires: Optional[str] = None) -> VerifierRegistry:
    """`new_keys`: key name -> (operator, valid_from), as added by the root key holders later.
    `serial` and `expires`: registry_serial and registry_expires (verifier >= v0.12.0)."""
    keys = {n: (op, None) for n, op in OPERATORS.items()}
    keys.update(new_keys or {})
    roots = [f"root-{i}" for i in range(1, 6)]
    tr = TrustRoot.from_bytes(_doc({"trust_root_version": 1, "threshold": 3, "root_keys": [
        {"key_id": key_id_for(pub(r)), "public_key": base64.b64encode(pub(r)).decode()} for r in roots]}))
    reg = _doc({"registry_version": 1, "verifiers": [
        {"key_id": key_id_for(pub(n)), "public_key": base64.b64encode(pub(n)).decode(), "operator": op,
         "revoked": n in revoked, **({"valid_from": since} if since else {})}
        for n, (op, since) in keys.items()],
        **({"registry_serial": serial} if serial is not None else {}),
        **({"registry_expires": expires} if expires is not None else {})})
    msg = registry_signing_message(reg)
    sigs = "".join(f"{key_id_for(pub(r))} {base64.b64encode(key(r).sign(msg)).decode()}\n" for r in roots[:3])
    return VerifierRegistry.from_bytes(reg, sigs, tr)


def system_record(producer: str, artifact_id: str, step_hash: str, timestamp: str, theta: float = 0.95,
                  result=True) -> EvidenceRecord:
    """A signed, system-generated record on one step of an action trace. `result` is the
    producer's verdict: True = check passed, False = check failed, None = no verdict."""
    r = EvidenceRecord(record_id=f"{producer}:{artifact_id}", theta=theta, result=result, verifier_id=producer,
                       timestamp=timestamp, provenance=OPERATORS.get(producer, "unregistered"),
                       integrity_hash=step_hash, key_id=key_id_for(pub(producer)))
    r.signature = base64.b64encode(key(producer).sign(signing_message(artifact_id, r))).decode()
    return r


def mandate_event(mandate_id: str, event_type: str, timestamp: str, suspension_id: Optional[str] = None,
                  reason: Optional[str] = None, sign_as: str = "mandate-office",
                  issuer: str = OPERATORS["mandate-office"]) -> Dict[str, Any]:
    """A canonical mandate event signed by the issuer. `set_sha256` stands for the
    hash of the Security Event Token as received; there is no token in this demonstration."""
    e = {"mandate_id": mandate_id, "event_type": event_type, "event_timestamp": timestamp, "issuer": issuer}
    e.update({k: v for k, v in (("suspension_id", suspension_id), ("reason", reason)) if v is not None})
    e["set_sha256"] = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()
    e["key_id"] = key_id_for(pub(sign_as))
    e["signature"] = base64.b64encode(key(sign_as).sign(mandate_event_signing_message(e))).decode()
    return e
