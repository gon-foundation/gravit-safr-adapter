"""
A SAFR-shaped runtime governance checkpoint with Gravit verification.

Follows the four components of SAFR v1.1 (MAS BuildFin.ai, 9 October 2026):
Governance Envelope -> Agent Identity -> Controls Repository -> Disposition
Engine (Deny / Escalate / Auto-Execute / Observe) -> Audit Log.

What Gravit adds, at the point SAFR leaves open:

* "The governance envelope should not be treated as self-verifying ... these
  fields should therefore be checked against records captured independently of
  the agent" (SAFR v1.1, p. 9). Each step of the agent-declared action trace is
  checked by the public Gravit Verifier against signed records from
  independent system operators (tool gateway, data provider, ...). Only steps
  that reach "Verified Fact" count as corroborated.
* "The log is the authoritative record, independent of any party with an
  interest" (p. 13). Audit Log entries are hash-chained and the export is
  signed by the institution's log key, so an auditor can verify integrity
  offline, without access to the platform (see audit.verify_export).

A registry that was replaced, for example after a key compromise, still verifies.
The gateway therefore accepts a registry only through the verifier's update
check: its serial may not fall below the one stored, nor below a configured
minimum, and an expired registry decides nothing (verifier >= v0.12.0,
docs/registry-rollback.md). `now` passed to submit must come from the
institution's own clock, never from the agent or the envelope.

A mandate can end before its limits are used up. The issuer signs suspension,
resumption and revocation events; the Gravit Verifier rule CANON-MND-013 decides
the state of the mandate from them, and only an active mandate is used.

All state is in the database of the audit log (see store.py).
"""

import base64
import copy
import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from gravit_verifier import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.kernel import canonical_json, parse_utc_timestamp
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.mandate import EVENT_TEXT_FIELDS, MANDATE_RULE, mandate_event_digest, mandate_state
from gravit_verifier.registry import VerifierRegistry, check_registry_update, registry_in_force, screen_evidence

from .audit import AuditLog, canonical
from .store import parse_time


EVENT_MEMBERS = {*EVENT_TEXT_FIELDS, "reason", "key_id", "signature"}
HIGH_CONFIDENCE = 0.7  # the verifier's theta threshold for a converging record


def sha3(obj: Any) -> str:
    return hashlib.sha3_256(canonical(obj)).hexdigest()


def step_hash(env: "Envelope", step: Dict[str, Any]) -> str:
    """What an operator's record on a trace step must carry as integrity_hash. It covers
    the action (type, amount, currency, counterparty, debit account), so a confirmation given for one
    payment does not count for another payment under the same envelope id."""
    return sha3({"envelope": env.envelope_id, "action": env.action, "step": step})


@dataclass
class Envelope:
    """SAFR Governance Envelope: action, action trace, context metadata (p. 9)."""

    envelope_id: str
    agent_id: str
    session_id: str
    mandate_id: str
    action: Dict[str, Any]                 # type, amount, currency, counterparty, account (debit), ...
    action_trace: List[Dict[str, Any]]     # steps: {"step_id", "kind", "subject", "detail"}
    context: Dict[str, Any] = field(default_factory=dict)
    agent_signature: str = ""              # Ed25519 by the agent over the envelope body

    def body(self) -> Dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if k != "agent_signature"}


@dataclass
class Mandate:
    """An entry of the Controls Repository (machine-readable, versioned)."""

    mandate_id: str
    version: str
    issuer: str                            # registry operator whose signed events can end this mandate
    event_liveness_seconds: Optional[int]  # refuse if the issuer's last heartbeat is older; None: no heartbeat
    allowed_agents: List[str]
    allowed_actions: List[str]
    currency: str                          # all amounts below are in this currency
    max_amount: float                      # per action
    escalate_above: float                  # per action
    aggregate_limit: float                 # autonomous total under this mandate per window
    aggregate_window_seconds: int
    allowed_counterparties: List[str]
    allowed_accounts: List[str]            # debit accounts this mandate may pay from (action["account"])
    required_checks: List[str]             # trace steps that must be independently corroborated
    observe_new_counterparty: bool = True


class RegistryRefused(Exception):
    """The offered registry may not be used: it would roll back the accepted one."""


def malformed(env: Envelope) -> Optional[str]:
    """Why the envelope cannot be evaluated at all, or None."""
    for name in ("envelope_id", "agent_id", "session_id", "mandate_id", "agent_signature"):
        if not isinstance(getattr(env, name), str) or not getattr(env, name):
            return f"{name} is not a non-empty string"
    if not isinstance(env.action, dict) or not isinstance(env.context, dict):
        return "action or context is not an object"
    if not isinstance(env.action_trace, list):
        return "action_trace is not a list"
    ids = set()
    for s in env.action_trace:
        if not isinstance(s, dict) or not all(isinstance(s.get(k), str) and s[k] for k in ("step_id", "kind")):
            return "a trace step has no step_id or kind"
        if s["step_id"] in ids:
            return f"step_id {s['step_id']!r} is used twice"
        ids.add(s["step_id"])
    try:
        canonical(env.__dict__)
    except (TypeError, ValueError, RecursionError):
        return "not representable as JSON (for example NaN or infinity)"
    return None


def valid_amount(x: Any) -> bool:
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    return (isinstance(x, int) or math.isfinite(x)) and x > 0


class Gateway:
    """`control_groups` maps each registry operator to the party that ultimately
    controls it (institution's own due diligence). Operators in one group count
    as one source; an operator that is not listed does not count.

    `minimum_registry_serial` is pinned next to the Trust Root: it protects the
    first start and a lost or restored database. None: no minimum yet, so a
    registry without a serial is accepted until one with a serial is."""

    def __init__(self, agents: Dict[str, bytes], mandates: Dict[str, Mandate], registry: VerifierRegistry,
                 bindings_dir: str, log: AuditLog, control_groups: Dict[str, str],
                 minimum_registry_serial: Optional[int] = None) -> None:
        self.agents = agents
        self.mandates = mandates
        self.log = log
        self.control_groups = control_groups
        self.minimum_registry_serial = minimum_registry_serial
        self.bindings = load_bindings_from_dir(bindings_dir)
        self.store = log.store  # one database, so that state and log entry are written together
        self.update_registry(registry)

    def update_registry(self, registry: VerifierRegistry) -> None:
        """Use `registry` for new decisions, or raise RegistryRefused and keep the
        one in use. Check and stored serial are one transaction."""
        with self.store.transaction():
            accepted = self.store.accepted_registry()
            serial, digest = accepted if accepted else (None, None)
            why = check_registry_update(registry, serial, digest, self.minimum_registry_serial)
            if why:
                raise RegistryRefused(why)
            self.store.accept_registry(registry.serial, registry.digest)
        kernel = VerifierKernel(registry)
        for b in self.bindings:
            kernel.load_binding(b)
        self.registry, self.kernel = registry, kernel

    # -- components -----------------------------------------------------------

    def identity(self, env: Envelope) -> Optional[str]:
        pub = self.agents.get(env.agent_id)
        if pub is None:
            return "agent not in registry"
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(env.agent_signature), canonical(env.body()))
        except (InvalidSignature, ValueError):
            return "envelope signature does not verify against the registered agent key"
        return None

    def confirming_groups(self, artifact: str, records: List[EvidenceRecord]) -> List[str]:
        """Control groups behind the admissible, high-confidence records that say the check passed."""
        admissible, _ = screen_evidence(self.registry, artifact, records)
        groups = {self.control_groups.get(operator) for r, operator in admissible
                  if r.result is True and r.theta >= HIGH_CONFIDENCE}
        return sorted(g for g in groups if g)

    def mandate_context(self, m: Mandate, now: str) -> Dict[str, Any]:
        """The members of a verifier request that name the mandate and its events."""
        c = {"evaluation_time": now, "mandate": {"mandate_id": m.mandate_id, "issuer": m.issuer},
             "mandate_events": self.store.events(m.mandate_id, m.issuer, now)}
        if m.event_liveness_seconds is not None:
            c["mandate_liveness_max_age_seconds"] = m.event_liveness_seconds
        return c

    def corroborate(self, env: Envelope, step: Dict[str, Any], records: List[EvidenceRecord], now: str,
                    mandate_context: Dict[str, Any]) -> Dict[str, Any]:
        """Is this agent-declared step confirmed by independent, signed system records?"""
        artifact = f"{env.envelope_id}/{step['step_id']}"
        h = step_hash(env, step)
        bound = [r for r in records if r.integrity_hash == h]
        d = self.kernel.verify(VerificationRequest(
            artifact_id=artifact, claimed_state=EpistemicState.VERIFIED_FACT, evidence=bound,
            context={**mandate_context, "evaluation_time": now, "freshness_max_age_seconds": 300, "high_impact": True}))
        verdicts = d.convergence_metrics.get("CANON-RES-012", {})  # signed results (verifier >= v0.6.0)
        return {"step_id": step["step_id"], "kind": step["kind"],
                "state": d.final_epistemic_state.value if d.final_epistemic_state else None,
                "status": d.status.value, "decision_id": d.decision_id,
                "records_bound": len(bound), "records_offered": len(records),
                "contradicted_by": verdicts.get("contradicting_records", []),
                "control_groups": self.confirming_groups(artifact, bound)}

    def spent(self, mandate: Mandate, now: str) -> float:
        """Total executed without a human under this mandate within its window."""
        return self.store.spent(mandate.mandate_id, mandate.aggregate_window_seconds, now)

    # -- mandate events -------------------------------------------------------

    def receive_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Stores one canonical mandate event (verifier schema mandate-event-0.1.0).

        Accepted only with a valid signature of a registry key of the issuer it
        names. Whether it affects a mandate is decided at each payment. A refused
        event is not stored and the sender must be told: it may be a real
        suspension signed with a key this registry does not have yet."""
        if not isinstance(event, dict) or not set(event) <= EVENT_MEMBERS:
            return {"accepted": False, "reason": "malformed"}  # other members would not be signed
        ref = {k: event.get(k) for k in ("mandate_id", "issuer")}
        s = mandate_state({"mandate": ref, "mandate_events": [event]}, self.registry, canonical_json, parse_utc_timestamp)
        if s["counted_events"] != 1:
            why = s["excluded_events"][0]["reason"] if s["excluded_events"] else s["reason"]
            return {"accepted": False, "reason": why}
        with self.store.transaction():
            new = self.store.add_event(mandate_event_digest(event, canonical_json), event)
        return {"accepted": True, "reason": "stored" if new else "already known"}

    # -- the checkpoint -------------------------------------------------------

    def submit(self, env: Envelope, system_records: Dict[str, List[EvidenceRecord]], now: str) -> Dict[str, Any]:
        """One decision. If this raises, nothing may be executed."""
        with self.store.transaction():
            self.log.check_against_witness()
            entry = self._submit(env, system_records, now)
        self.log.send_to_witness()
        return entry

    def _submit(self, env: Envelope, system_records: Dict[str, List[EvidenceRecord]], now: str) -> Dict[str, Any]:
        parse_time(now)  # a caller error, not a decision
        stages: List[Dict[str, Any]] = [{"stage": "received", "at": now}]
        env = copy.deepcopy(env)  # evaluate and log the same content, whatever the caller does with its object
        problem = malformed(env)
        if problem:
            return self._record({"envelope": None, "envelope_repr": ascii(env)}, stages, "Deny", ["SAFR-ENVELOPE"],
                                f"malformed envelope: {problem}", None)
        entry: Dict[str, Any] = {"envelope": env.__dict__, "envelope_sha3": sha3(env.body())}

        in_force = registry_in_force(self.registry, {"evaluation_time": now}) is not None
        stages.append({"stage": "registry", "at": now, "serial": self.registry.serial,
                       "digest": self.registry.digest, "in_force": in_force})
        if not in_force:
            return self._record(entry, stages, "Deny", ["GRAVIT-REGISTRY"],
                                "the verifier registry has expired; no check can be corroborated", None)

        problem = self.identity(env)
        stages.append({"stage": "agent_identity", "at": now, "ok": problem is None})
        if problem:
            return self._record(entry, stages, "Deny", ["SAFR-IDENTITY"], f"identity: {problem}", None)

        # Only after the signature check: nobody else can use up an agent's envelope id.
        replayed = not self.store.claim_envelope(env.envelope_id)
        stages.append({"stage": "replay_check", "at": now, "ok": not replayed})
        if replayed:
            return self._record(entry, stages, "Deny", ["SAFR-REPLAY"], f"envelope {env.envelope_id!r} was already submitted", None)

        m = self.mandates.get(env.mandate_id)
        stages.append({"stage": "controls_repository", "at": now, "mandate_found": m is not None})
        if m is None:
            return self._record(entry, stages, "Deny", ["SAFR-MANDATE"], "no applicable mandate", None)
        mandate = {**m.__dict__, "mandate_sha3": sha3(m.__dict__)}

        events = self.mandate_context(m, now)
        state = mandate_state(events, self.registry, canonical_json, parse_utc_timestamp)
        stages.append({"stage": "mandate_state", "at": now, **state, "events": events["mandate_events"]})
        if state["mandate_state"] != "active":
            basis = state["reason"] if state["mandate_state"] != "unknown" else f"mandate state unknown: {state['reason']}"
            return self._record(entry, stages, "Deny", [MANDATE_RULE], basis, mandate)

        a = env.action
        amount, cp = a.get("amount"), a.get("counterparty")
        rules: List[str] = [MANDATE_RULE]
        if env.agent_id not in m.allowed_agents:
            return self._record(entry, stages, "Deny", ["CTRL-AGENT"], f"mandate is not granted to agent {env.agent_id!r}", mandate)
        if a.get("type") not in m.allowed_actions:
            return self._record(entry, stages, "Deny", ["CTRL-ACTION-TYPE"], f"action {a.get('type')!r} not in mandate", mandate)
        if not valid_amount(amount):
            return self._record(entry, stages, "Deny", ["CTRL-AMOUNT-VALID"], f"amount {amount!r} is not a positive number", mandate)
        if a.get("currency") != m.currency:
            return self._record(entry, stages, "Deny", ["CTRL-CURRENCY"], f"currency {a.get('currency')!r} is not the mandate currency {m.currency!r}", mandate)
        if amount > m.max_amount:
            return self._record(entry, stages, "Deny", ["CTRL-MAX-AMOUNT"], f"amount {amount} exceeds mandate limit {m.max_amount}", mandate)
        if cp not in m.allowed_counterparties:
            return self._record(entry, stages, "Deny", ["CTRL-COUNTERPARTY"], f"counterparty {cp!r} not allowed by mandate", mandate)
        if a.get("account") not in m.allowed_accounts:
            return self._record(entry, stages, "Deny", ["CTRL-ACCOUNT"], f"debit account {a.get('account')!r} not allowed by mandate", mandate)
        rules += ["CTRL-AGENT", "CTRL-ACTION-TYPE", "CTRL-AMOUNT-VALID", "CTRL-CURRENCY", "CTRL-MAX-AMOUNT", "CTRL-COUNTERPARTY",
                  "CTRL-ACCOUNT"]

        checks = [s for s in env.action_trace if s["kind"] in m.required_checks]
        other_subject = [s["step_id"] for s in checks if s.get("subject") != cp]
        missing = sorted(set(m.required_checks) - {s["kind"] for s in checks})
        corroboration = [self.corroborate(env, s, system_records.get(s["step_id"], []), now, events) for s in checks]
        stages.append({"stage": "gravit_corroboration", "at": now, "steps": corroboration})
        rules.append("GRAVIT-TRACE-CORROBORATION")
        contradicted = [c["step_id"] for c in corroboration if c["contradicted_by"]]
        unverified = [c["step_id"] for c in corroboration if c["state"] != "Verified Fact" and not c["contradicted_by"]]
        not_independent = [c["step_id"] for c in corroboration if c["step_id"] not in contradicted + unverified
                           and len(c["control_groups"]) < 2]
        if missing or other_subject or contradicted or unverified or not_independent:
            why = (f"required checks missing from trace: {missing}; " if missing else "") + \
                  (f"trace steps do not concern counterparty {cp!r}: {other_subject}; " if other_subject else "") + \
                  (f"a system signed a failed check for trace steps: {contradicted}; " if contradicted else "") + \
                  (f"trace steps not independently corroborated: {unverified}; " if unverified else "") + \
                  (f"confirming operators are not under separate control: {not_independent}" if not_independent else "")
            return self._record(entry, stages, "Escalate", rules, why.strip("; "), mandate, corroboration)

        if amount > m.escalate_above:
            rules.append("CTRL-ESCALATE-THRESHOLD")
            return self._record(entry, stages, "Escalate", rules, f"amount {amount} above autonomous threshold {m.escalate_above}", mandate, corroboration)

        rules.append("CTRL-AGGREGATE")
        spent = self.spent(m, now)
        if spent + amount > m.aggregate_limit:
            return self._record(entry, stages, "Escalate", rules, f"amount {amount} plus {spent} already executed exceeds the aggregate limit {m.aggregate_limit}", mandate, corroboration)

        self.store.add_executed(m.mandate_id, amount, now)
        first_time = self.store.first_payment(env.agent_id, cp)
        if m.observe_new_counterparty and first_time:
            rules.append("CTRL-NOVELTY")
            return self._record(entry, stages, "Observe", rules, f"first payment by this agent to {cp!r}", mandate, corroboration)
        return self._record(entry, stages, "Auto-Execute", rules, "within mandate; every required check independently corroborated", mandate, corroboration)

    def _record(self, entry, stages, outcome, rules, basis, mandate, corroboration=None) -> Dict[str, Any]:
        stages.append({"stage": "disposition", "outcome": outcome})
        entry.update({"mandate": mandate, "outcome": outcome, "rules_applied": rules, "basis": basis,
                      "corroboration": corroboration, "stages": stages})
        return self.log.write(entry)
