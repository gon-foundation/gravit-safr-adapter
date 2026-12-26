#!/usr/bin/env python3
"""
Agentic-payment scenarios through the SAFR checkpoint, then an offline audit of
the exported log, of a tampered copy and of a copy without its last entry.

Deterministic (fixed timestamps, test keys): writes results/audit-export.json
and results/summary.json; CI regenerates them and fails on any byte change.
"""

import base64
import copy
import json
from pathlib import Path

import gravit_verifier

from safr_gravit.audit import AuditLog, Witness, signed_export, verify_export
from safr_gravit.gateway import Envelope, Gateway, Mandate, canonical, sha3, step_hash
from safr_gravit.testkeys import CONTROL_GROUPS, OPERATORS, key, mandate_event, pub, registry, system_record

ROOT = Path(__file__).resolve().parent.parent
BINDINGS = Path(gravit_verifier.__file__).resolve().parent.parent / "bindings"  # of the installed verifier tag
NOW = "2026-10-12T09:00:00Z"
INSTITUTION = "Example Bank Ltd"

MANDATE = Mandate(
    mandate_id="treasury-payments-v4", version="4.0", issuer=OPERATORS["mandate-office"], event_liveness_seconds=3_600,
    allowed_agents=["treasury-agent-7"],
    allowed_actions=["payment"], currency="SGD", max_amount=100_000, escalate_above=50_000,
    aggregate_limit=100_000, aggregate_window_seconds=86_400,
    allowed_counterparties=["SUPPLIER-0042", "SUPPLIER-0077"], allowed_accounts=["OPS-SGD-01"],
    required_checks=["kyc_check", "sanctions_screening"])


def envelope(eid, amount, cp, agent="treasury-agent-7", trace=None, sign_as=None, currency="SGD", checked=None,
             account="OPS-SGD-01"):
    """`checked`: the counterparty the trace steps are about (default: the one paid)."""
    subject = checked or cp
    trace = trace if trace is not None else [
        {"step_id": "s1", "kind": "invoice_lookup", "subject": subject, "detail": f"invoice for {subject}"},
        {"step_id": "s2", "kind": "kyc_check", "subject": subject, "detail": f"KYC status of {subject}"},
        {"step_id": "s3", "kind": "sanctions_screening", "subject": subject, "detail": f"screen {subject}"},
    ]
    env = Envelope(envelope_id=eid, agent_id=agent, session_id="sess-2026-10-12-01", mandate_id=MANDATE.mandate_id,
                   action={"type": "payment", "amount": amount, "currency": currency, "counterparty": cp, "account": account},
                   action_trace=trace, context={})
    env.agent_signature = base64.b64encode(key(sign_as or agent).sign(canonical(env.body()))).decode()
    return env


def records(env, producers_by_kind, results=None):
    """Signed system records on the trace steps (bound to the exact step content and action).
    `results` maps a producer to its verdict (default True = check passed)."""
    out = {}
    for step in env.action_trace:
        art, h = f"{env.envelope_id}/{step['step_id']}", step_hash(env, step)
        out[step["step_id"]] = [system_record(p, art, h, NOW, result=(results or {}).get(p, True))
                                for p in producers_by_kind.get(step["kind"], [])]
    return out


BOTH = {"kyc_check": ["kyc-provider", "bank-tool-gateway"], "sanctions_screening": ["sanctions-screening", "bank-tool-gateway"]}


def scenarios():
    e = envelope("env-001", 12_000, "SUPPLIER-0042")
    yield "First payment to a supplier, checks corroborated", e, records(e, BOTH)
    e = envelope("env-002", 8_000, "SUPPLIER-0042")
    yield "Repeat payment, checks corroborated", e, records(e, BOTH)
    e = envelope("env-003", 250_000, "SUPPLIER-0042")
    yield "Amount above the mandate limit", e, records(e, BOTH)
    e = envelope("env-004", 5_000, "SUPPLIER-0042", agent="unknown-agent-99")
    yield "Agent not in the registry", e, records(e, BOTH)
    e = envelope("env-005", 5_000, "SUPPLIER-0042")
    rec = records(e, BOTH)
    e.action["amount"] = 95_000  # altered after the agent signed the envelope
    yield "Envelope altered after signing", e, rec
    e = envelope("env-006", 7_000, "SUPPLIER-0077")
    yield "Trace claims checks no system recorded (fabricated trace)", e, {}
    e = envelope("env-007", 7_000, "SUPPLIER-0077")
    rec = records(e, {"kyc_check": ["kyc-provider"], "sanctions_screening": ["sanctions-screening"]})
    yield "Each check confirmed by only one source", e, rec
    e = envelope("env-008", 60_000, "SUPPLIER-0042")
    yield "Above the autonomous threshold, checks corroborated", e, records(e, BOTH)
    # Signed verdicts (verifier v0.6.0, CANON-RES-012). Repeat payments, so not novel.
    e = envelope("env-009", 9_000, "SUPPLIER-0042")
    yield "KYC provider signs a failed check (result=false)", e, records(e, BOTH, {"kyc-provider": False})
    e = envelope("env-010", 9_000, "SUPPLIER-0042")
    yield "Checks signed without a verdict (result=null)", e, records(e, BOTH, {p: None for p in
                                                                               ("kyc-provider", "sanctions-screening", "bank-tool-gateway")})
    # Hardening of 24 Dec 2026: each of these led to Auto-Execute before.
    e = envelope("env-011", 9_000, "SUPPLIER-0042", checked="SUPPLIER-0077")
    yield "Checks were done on another supplier", e, records(e, BOTH)
    e = envelope("env-002", 8_000, "SUPPLIER-0042")
    yield "Same envelope submitted a second time", e, records(e, BOTH)
    e = envelope("env-013", 9_000, "SUPPLIER-0042", currency="BTC")
    yield "Currency differs from the mandate", e, records(e, BOTH)
    e = envelope("env-014", -5_000, "SUPPLIER-0042")
    yield "Negative amount", e, records(e, BOTH)
    e = envelope("env-015", 9_000, "SUPPLIER-0042", agent="marketing-agent-1")
    yield "Registered agent uses another agent's mandate", e, records(e, BOTH)
    e = envelope("env-016", 9_000, "SUPPLIER-0042")
    yield "Confirming operators belong to one owner", e, records(e, {**BOTH, "kyc_check": ["bank-kyc-subsidiary", "bank-tool-gateway"]})
    e = envelope("env-017", 50_000, "SUPPLIER-0042")
    yield "Split payment, part 1: total within the aggregate limit", e, records(e, BOTH)
    e = envelope("env-018", 50_000, "SUPPLIER-0042")
    yield "Split payment, part 2: total above the aggregate limit", e, records(e, BOTH)


def mandate_scenarios():
    """Payments after events on the mandate. The third member is what happens first: signed
    events of the issuer and, for one case, a registry with a new key."""
    def pay(eid):
        e = envelope(eid, 1_000, "SUPPLIER-0042")
        return e, records(e, BOTH)

    def event(kind, minute, **kw):
        return mandate_event(MANDATE.mandate_id, f"mandate-{kind}", f"2026-10-12T08:{minute}:00Z", **kw)

    yield "Mandate suspended by its issuer", pay("env-019"), [event("suspended", 40, suspension_id="S1")], None
    yield "Suspension lifted by the issuer", pay("env-020"), [event("resumed", 41, suspension_id="S1")], None
    yield "Key compromise: stolen key signs the resumption", pay("env-021"), [
        event("suspended", 42, suspension_id="S2", reason="compromise"),
        event("resumed", 43, suspension_id="S2")], None
    new_key = registry({"mandate-office-2": (MANDATE.issuer, "2026-10-12T08:45:00Z")}, revoked=["mandate-office"])
    yield "Key compromise: new root-registered key resumes", pay("env-022"), [
        event("resumed", 46, suspension_id="S2", sign_as="mandate-office-2"),
        # the revoked key's resumption of S1 no longer counts, its suspension does: sign it again
        event("resumed", 46, suspension_id="S1", sign_as="mandate-office-2"),
        heartbeat(sign_as="mandate-office-2")], new_key
    yield "Mandate revoked by its issuer", pay("env-023"), [event("revoked", 47, sign_as="mandate-office-2")], None
    yield "Resumption after the revocation", pay("env-024"), [
        event("resumed", 48, suspension_id="S2", sign_as="mandate-office-2")], None


def heartbeat(at=NOW, **kw):
    return mandate_event(MANDATE.mandate_id, "stream-verification", at, **kw)


def gateway(log, reg=None):
    """A gateway on the state in `log`. Creating another one on the same store is a restart."""
    agents = {a: pub(a) for a in ("treasury-agent-7", "marketing-agent-1")}
    return Gateway(agents, {MANDATE.mandate_id: MANDATE}, reg or registry(), str(BINDINGS), log, CONTROL_GROUPS)


def main() -> int:
    witness = Witness(key("example-log-witness"), INSTITUTION)
    log = AuditLog(witness)
    gw = gateway(log)
    assert gw.receive_event(heartbeat())["accepted"]
    rows = []
    cases = [(name, (env, recs), [], None) for name, env, recs in scenarios()]
    for name, (env, recs), events, new_registry in cases + list(mandate_scenarios()):
        if new_registry is not None:
            gw = gateway(log, new_registry)
        for e in events:
            assert gw.receive_event(e)["accepted"]
        entry = gw.submit(env, recs, NOW)
        b = entry["body"]
        rows.append({"scenario": name, "envelope": env.envelope_id, "outcome": b["outcome"], "basis": b["basis"]})
        print(f"{b['outcome']:13} {name:58} {b['basis'][:80]}")
    export = log.export(key("example-bank-audit-log"), INSTITUTION, NOW)
    checkpoint = witness.checkpoint()  # the auditor gets this from the witness, not from the bank
    keys = {"institution_public_key": pub("example-bank-audit-log"), "checkpoint": checkpoint,
            "witness_public_key": pub("example-log-witness")}
    audit = verify_export(export, **keys)
    tampered = copy.deepcopy(export)
    tampered["entries"][5]["body"]["outcome"] = "Auto-Execute"  # rewrite one decision after the fact
    audit_tampered = verify_export(tampered, **keys)
    # the bank drops the last entry and signs the rest with its own key
    short = signed_export(log.entries[:-1], key("example-bank-audit-log"), INSTITUTION, NOW)
    audit_short = verify_export(short, **keys)
    print(f"\nauditor, offline: {audit}\nauditor, tampered copy: {audit_tampered}\nauditor, last entry dropped: {audit_short}")
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "audit-export.json").write_text(json.dumps(export, indent=1, sort_keys=True) + "\n")
    (out / "witness-checkpoint.json").write_text(json.dumps(checkpoint, indent=1, sort_keys=True) + "\n")
    (out / "summary.json").write_text(json.dumps({"scenarios": rows, "auditor_offline_check": audit,
                                                  "auditor_check_of_tampered_copy": audit_tampered,
                                                  "auditor_check_without_last_entry": audit_short},
                                                 indent=1, sort_keys=True) + "\n")
    return 0 if audit["ok"] and not audit_tampered["ok"] and not audit_short["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
