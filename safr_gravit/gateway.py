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

The gateway keeps processed envelope ids, executed amounts and known
counterparties in memory. A deployment needs a durable store shared by all
gateway instances; after a restart this demonstration forgets them.
"""

import base64
import copy
import hashlib
import math
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from gravit_verifier import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.registry import VerifierRegistry, screen_evidence

from .audit import AuditLog, canonical


HIGH_CONFIDENCE = 0.7  # the verifier's theta threshold for a converging record


def parse_time(s: str) -> datetime:
    t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError(f"time without a time zone: {s!r}")
    return t


def sha3(obj: Any) -> str:
    return hashlib.sha3_256(canonical(obj)).hexdigest()


@dataclass
class Envelope:
    """SAFR Governance Envelope: action, action trace, context metadata (p. 9)."""

    envelope_id: str
    agent_id: str
    session_id: str
    mandate_id: str
    action: Dict[str, Any]                 # type, scope, parameters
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
    allowed_agents: List[str]
    allowed_actions: List[str]
    currency: str                          # all amounts below are in this currency
    max_amount: float                      # per action
    escalate_above: float                  # per action
    aggregate_limit: float                 # autonomous total under this mandate per window
    aggregate_window_seconds: int
    allowed_counterparties: List[str]
    required_checks: List[str]             # trace steps that must be independently corroborated
    observe_new_counterparty: bool = True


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
    as one source; an operator that is not listed does not count."""

    def __init__(self, agents: Dict[str, bytes], mandates: Dict[str, Mandate], registry: VerifierRegistry,
                 bindings_dir: str, log: AuditLog, control_groups: Dict[str, str]) -> None:
        self.agents = agents
        self.mandates = mandates
        self.log = log
        self.registry = registry
        self.control_groups = control_groups
        self.kernel = VerifierKernel(registry)
        for b in load_bindings_from_dir(bindings_dir):
            self.kernel.load_binding(b)
        self.seen_counterparties: Dict[str, set] = {}
        self.seen_envelopes: Set[str] = set()
        self.executed: Dict[str, List[Tuple[datetime, float]]] = {}  # mandate_id -> (time, amount)
        self._lock = threading.Lock()  # one decision at a time: checks and state updates belong together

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

    def corroborate(self, env: Envelope, step: Dict[str, Any], records: List[EvidenceRecord], now: str) -> Dict[str, Any]:
        """Is this agent-declared step confirmed by independent, signed system records?"""
        artifact = f"{env.envelope_id}/{step['step_id']}"
        step_hash = sha3({"envelope": env.envelope_id, "step": step})
        bound = [r for r in records if r.integrity_hash == step_hash]
        d = self.kernel.verify(VerificationRequest(
            artifact_id=artifact, claimed_state=EpistemicState.VERIFIED_FACT, evidence=bound,
            context={"evaluation_time": now, "freshness_max_age_seconds": 300, "high_impact": True}))
        verdicts = d.convergence_metrics.get("CANON-RES-012", {})  # signed results (verifier >= v0.6.0)
        return {"step_id": step["step_id"], "kind": step["kind"],
                "state": d.final_epistemic_state.value if d.final_epistemic_state else None,
                "status": d.status.value, "decision_id": d.decision_id,
                "records_bound": len(bound), "records_offered": len(records),
                "contradicted_by": verdicts.get("contradicting_records", []),
                "control_groups": self.confirming_groups(artifact, bound)}

    def spent(self, mandate: Mandate, now: str) -> float:
        """Total executed without a human under this mandate within its window."""
        start = parse_time(now) - timedelta(seconds=mandate.aggregate_window_seconds)
        return sum(amount for at, amount in self.executed.get(mandate.mandate_id, []) if at > start)

    # -- the checkpoint -------------------------------------------------------

    def submit(self, env: Envelope, system_records: Dict[str, List[EvidenceRecord]], now: str) -> Dict[str, Any]:
        with self._lock:
            return self._submit(env, system_records, now)

    def _submit(self, env: Envelope, system_records: Dict[str, List[EvidenceRecord]], now: str) -> Dict[str, Any]:
        parse_time(now)  # a caller error, not a decision
        stages: List[Dict[str, Any]] = [{"stage": "received", "at": now}]
        env = copy.deepcopy(env)  # evaluate and log the same content, whatever the caller does with its object
        problem = malformed(env)
        if problem:
            return self._record({"envelope": None, "envelope_repr": ascii(env)}, stages, "Deny", ["SAFR-ENVELOPE"],
                                f"malformed envelope: {problem}", None)
        entry: Dict[str, Any] = {"envelope": env.__dict__, "envelope_sha3": sha3(env.body())}

        problem = self.identity(env)
        stages.append({"stage": "agent_identity", "at": now, "ok": problem is None})
        if problem:
            return self._record(entry, stages, "Deny", ["SAFR-IDENTITY"], f"identity: {problem}", None)

        # Only after the signature check: nobody else can use up an agent's envelope id.
        replayed = env.envelope_id in self.seen_envelopes
        stages.append({"stage": "replay_check", "at": now, "ok": not replayed})
        if replayed:
            return self._record(entry, stages, "Deny", ["SAFR-REPLAY"], f"envelope {env.envelope_id!r} was already submitted", None)
        self.seen_envelopes.add(env.envelope_id)

        m = self.mandates.get(env.mandate_id)
        stages.append({"stage": "controls_repository", "at": now, "mandate_found": m is not None})
        if m is None:
            return self._record(entry, stages, "Deny", ["SAFR-MANDATE"], "no applicable mandate", None)
        mandate = {**m.__dict__, "mandate_sha3": sha3(m.__dict__)}

        a = env.action
        amount, cp = a.get("amount"), a.get("counterparty")
        rules: List[str] = []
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
        rules += ["CTRL-AGENT", "CTRL-ACTION-TYPE", "CTRL-AMOUNT-VALID", "CTRL-CURRENCY", "CTRL-MAX-AMOUNT", "CTRL-COUNTERPARTY"]

        checks = [s for s in env.action_trace if s["kind"] in m.required_checks]
        other_subject = [s["step_id"] for s in checks if s.get("subject") != cp]
        missing = sorted(set(m.required_checks) - {s["kind"] for s in checks})
        corroboration = [self.corroborate(env, s, system_records.get(s["step_id"], []), now) for s in checks]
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

        # Reserved before the log entry is written: if that fails, the total errs on the safe side.
        self.executed.setdefault(m.mandate_id, []).append((parse_time(now), amount))
        known = self.seen_counterparties.setdefault(env.agent_id, set())
        first_time = cp not in known
        known.add(cp)
        if m.observe_new_counterparty and first_time:
            rules.append("CTRL-NOVELTY")
            return self._record(entry, stages, "Observe", rules, f"first payment by this agent to {cp!r}", mandate, corroboration)
        return self._record(entry, stages, "Auto-Execute", rules, "within mandate; every required check independently corroborated", mandate, corroboration)

    def _record(self, entry, stages, outcome, rules, basis, mandate, corroboration=None) -> Dict[str, Any]:
        stages.append({"stage": "disposition", "outcome": outcome})
        entry.update({"mandate": mandate, "outcome": outcome, "rules_applied": rules, "basis": basis,
                      "corroboration": corroboration, "stages": stages})
        return self.log.append(entry)
