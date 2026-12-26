# SAFR × Gravit — verifiable runtime governance for agentic finance

A working reference adapter between **SAFR** (*Safeguards for Agentic Finance at Runtime*,
v1.1, 9 October 2026, developed by the financial industry under MAS's BuildFin.ai initiative)
and the public **[Gravit Verifier](https://github.com/gon-foundation/verifier)**.

SAFR defines *what* must hold at runtime: a Governance Envelope, Agent Identity, a Controls
Repository, a Disposition Engine with four outcomes, and a tamper-evident Audit Log. This adapter
shows *one way* to make two of its hardest requirements independently verifiable:

1. **The envelope is not self-verifying.** SAFR (p. 9): "Where feasible", action details and
   trace supplied by the agent "should therefore be checked against records captured independently
   of the agent".
   Here every required step of the agent's action trace (e.g. KYC check, sanctions screening) is
   checked by the Gravit Verifier against **signed records from independent system operators**,
   bound to the exact step content. A step counts as done only if it reaches *Verified Fact*
   (at least two registered operators, fresh, with provenance), names the counterparty that is
   paid, and is confirmed by operators under separate control.
2. **The log is the authoritative record.** SAFR (p. 13): "independent of any party with an
   interest". Audit Log entries are hash-chained and the export is signed with the
   institution's key, so an **auditor verifies it offline**, without access to the platform.
   A checkpoint signed by an independent witness shows that no last entries were left out.

## Run

```bash
make setup PYTHON=python3.12   # installs the Gravit Verifier at tag v0.12.0
make run                       # 24 scenarios + offline audit -> results/
make test
```

| # | Scenario | SAFR outcome |
|---|---|---|
| 1 | First payment to a supplier, checks corroborated | **Observe** (novel counterparty) |
| 2 | Repeat payment, checks corroborated | **Auto-Execute** |
| 3 | Amount above the mandate limit | **Deny** |
| 4 | Agent not in the registry | **Deny** (identity) |
| 5 | Envelope altered after the agent signed it | **Deny** (identity) |
| 6 | Trace claims checks that no system recorded (fabricated trace) | **Escalate** |
| 7 | Each check confirmed by only one source | **Escalate** |
| 8 | Above the autonomous threshold, checks corroborated | **Escalate** |
| 9 | KYC provider signs a failed check (`result=false`) | **Escalate** (check failed) |
| 10 | Checks signed without a verdict (`result=null`) | **Escalate** |
| 11 | Checks were done on another supplier than the one paid | **Escalate** |
| 12 | Same envelope submitted a second time | **Deny** (replay) |
| 13 | Currency differs from the mandate | **Deny** |
| 14 | Negative amount | **Deny** |
| 15 | Registered agent uses another agent's mandate | **Deny** |
| 16 | The two confirming operators belong to one owner | **Escalate** |
| 17 | Split payment, part 1: total within the aggregate limit | **Auto-Execute** |
| 18 | Split payment, part 2: total above the aggregate limit | **Escalate** |
| 19 | Mandate suspended by its issuer | **Deny** |
| 20 | Suspension lifted by the issuer | **Auto-Execute** |
| 21 | Suspended for key compromise, the stolen key signs the resumption | **Deny** |
| 22 | Resumption signed with a key the root key holders registered after the suspension | **Auto-Execute** |
| 23 | Mandate revoked by its issuer | **Deny** |
| 24 | Resumption after the revocation | **Deny** |

Scenarios 9 and 10 were added after Iman Schrock (EMILIA Protocol) showed that with verifier v0.5.0 a
signed `false` or `null` still led to Auto-Execute: the verifier ignored the signed result.
Fixed in verifier v0.6.0 (`CANON-RES-012`, `docs/signed-result.md` there). Escalating a failed
check rather than denying it is a configurable policy choice.

Scenarios 11 to 16 and 18 were added on 24 Dec 2026 after an internal review: each of these cases
led to Auto-Execute before. `tests/test_hardening.py` covers them and their variants (ten split
payments, NaN and infinite amounts, an operator with undeclared control).

Scenarios 19 to 24 show the mandate's own life cycle, described below.

Then: the exported log verifies offline; a copy in which one decision was rewritten afterwards
fails, and so does a copy without its last entry that the bank signed again. The second check needs
the witness checkpoint: without one, `verify_export` returns `complete_to: null`. CI regenerates `results/` and fails on any byte change.

## Mapping to SAFR v1.1

| SAFR element (page) | Requirement | In this adapter |
|---|---|---|
| Governance Envelope (p. 9) | action, action trace, context metadata; bound to agent, session, mandate; protected against alteration | `Envelope`, signed by the registered agent key; any change after signing → Deny |
| Envelope not self-verifying (p. 9) | check against records captured independently of the agent | Gravit Verifier over signed system records; ≥ 2 operators under separate control per required step, each step about the paid counterparty |
| Agent Identity (p. 10) | verify against the registry before any other evaluation; failure rejected and logged | registry lookup + signature check first; Deny with reason, logged |
| Controls Repository (pp. 10–11) | configurable rulebook; mandates in machine-readable form | `Mandate` (machine-readable): agents, actions, currency, counterparties, limit per action and aggregate limit per time window; issuer whose signed events suspend, resume or revoke it; logged with its SHA3-256 |
| Disposition Engine (pp. 11–12) | Deny / Escalate / Auto-Execute / Observe, specific reason recorded | all four, deterministic, rules applied and basis recorded |
| Audit Log (pp. 12–13) | tamper-evident, append-only; envelope, mandate, outcome, rules, basis, time per stage | hash-chained entries; signed export; witness checkpoint; offline verification. Elapsed time per stage is **not** measured: stages carry the evaluation time given by the caller |
| Multi-step workflows (p. 13) | no authority carried into the next step | each envelope evaluated independently and accepted once |

## Status — what this is and is not

- A runnable **reference adapter**, not a product and not an endorsement by MAS or any SAFR
  contributor. Keys are **test keys**; institutions, agents and operators are fictitious.
- Escalating (rather than denying) an uncorroborated trace is a configurable policy choice.
- Not covered: human-review workflow after Escalate, data minimisation and retention, key
  management of a real deployment, validity period of a mandate, rate
  limits, currency conversion.

## Mandate events

The mandate names its issuer, an operator of the verifier registry. The issuer signs events that
suspend, resume or revoke the mandate. `Gateway.receive_event` stores an event if its signature is
valid; at each payment the verifier rule `CANON-MND-013` decides the state from all stored events:

- only an **active** mandate is used; suspended, revoked and unknown lead to Deny;
- a revocation is final;
- after a suspension for key compromise only a key registered later by the root key holders can resume;
- with `event_liveness_seconds` set, the mandate is unknown when the issuer's last heartbeat is older.

The events and the resulting state are in the log entry, so an auditor can repeat the decision.

**When a key is revoked**, the suspensions it signed keep counting but its resumptions do not. The new
key must sign every earlier resumption again, otherwise a suspension lifted long ago is open again.

## Registry rollback

A registry that the root key holders replaced, for example to revoke a compromised key, still carries
valid root signatures. Whoever can hand the old one to the gateway would make the revoked key count
again. The gateway therefore accepts a registry only through the verifier's update check
(`check_registry_update`, verifier v0.12.0):

- at construction and in `Gateway.update_registry`, the serial and digest of the accepted registry are
  checked and stored in the same database transaction; a registry with a lower serial, or another
  registry with the same serial, raises `RegistryRefused` and the one in use stays;
- `minimum_registry_serial`, pinned next to the Trust Root, protects the first start and a lost or
  restored database; without it, a registry without a serial is accepted until one with a serial is;
- a registry past its `registry_expires` decides nothing: every payment is denied (`GRAVIT-REGISTRY`)
  and its envelope stays unused, so it can be submitted again after the registry is renewed;
- each log entry names the serial and digest of the registry it was decided with.

`now`, passed to `submit`, must come from the institution's clock, not from the agent: otherwise the
expiry protects nothing.

## Durable state

`AuditLog(witness, Store("gateway.db"))` keeps envelope ids, executed amounts, known counterparties,
mandate events, the accepted registry and the log in one SQLite file (`Store()` alone is in memory, for tests). One decision
is one transaction: after a crash either all of it is there or nothing. Gateways that open the same file
share one limit. A gateway refuses to decide if the witness has seen entries that its log lacks, for
example after an old copy of the database was restored.

## Known limits

- **Subject of a check.** The adapter compares the counterparty named in the trace step. That the
  check was really done on that counterparty is what the operators confirm with their signatures;
  an operator must compare the named subject with its own record before signing.
- **Action of a check.** An operator's record on a trace step carries a hash over the envelope id,
  the step and the action (type, amount, currency, counterparty), so a record given for one payment
  does not count for another under the same envelope id. Until 26 Dec 2026 the hash left out the
  action: records signed for a request of 1 SGD corroborated one of 50,000 SGD
  (`tests/test_action_binding.py`). The operator must still compare the action with its own record
  before signing; the hash only makes its signature cover what it compared.
- **Debit account.** The account a payment is debited from is part of the action (`action["account"]`) and must be
  listed in the mandate (`allowed_accounts`, rule `CTRL-ACCOUNT`). Until 27 Dec 2026 it was in the envelope
  context, outside the hash and unchecked: after the checks were confirmed, the agent could sign the same request
  with another account and the payment was executed automatically. Integrations that put the account elsewhere
  must move it into the action.
- **Common ownership.** Control groups are configured by the institution. An operator that is not
  listed does not count, but a wrong or concealed ownership entry is not detected.
- **One host.** SQLite serves gateways on one host. Several hosts need a database server with the same
  transaction boundaries. Whoever can write to the database can change the totals and delete events;
  removed log entries are noticed through the witness, changed totals are not.
- **Delivery of events.** The gateway takes canonical events (verifier schema `mandate-event-0.1.0`).
  Receiving Security Event Tokens over OpenID Shared Signals is not part of it. A revocation that was
  not delivered is unknown to the gateway; the heartbeat limits how long a silent stream is trusted.
  It does not reveal one withheld event while heartbeats continue.
- **After the decision.** An event that arrives between a decision and the execution of the payment
  does not stop that payment.
- **Aggregate limit.** Counts only what was executed without a human. The same payment in a new
  envelope with new checks is a new payment.
- **Withheld registry.** Within its validity period, a newer registry that is withheld from the gateway
  is not detected. The registries here carry no expiry; how often the root key holders must sign a new
  one is not decided yet.
- **Successor check.** The gateway stores serial and digest, not the previous registry, so the checks
  that compare keys with the previous registry (a key removed, an operator changed) are not applied.
- **Log completeness.** Holds up to the witness checkpoint, and only if the witness is independent
  of the institution. Here it is a test key in the same process.

Licence: Apache-2.0 · Gravit Open Network Foundation, Zürich.

## Verifier v0.12.0

26 Dec 2026: the adapter moved from verifier v0.11.0 to v0.12.0 and uses its registry update check.
The outcomes of all 24 scenarios did not change. The result files changed only because each log
entry now has a `registry` stage; with that stage removed, all 24 entries are identical to those
made with v0.11.0. `make setup` now installs each verifier tag in its own directory
(`.deps/verifier-<tag>`), so a changed tag is not silently served by an older copy.

## Verifier v0.11.0

24 Dec 2026: the adapter moved from verifier v0.9.0 to v0.11.0. The outcomes of scenarios 1 to 10 did
not change. v0.9.0 has a vulnerability (GHSA-8m5r-qjj5-7697, fixed in v0.9.1) that also affected this
adapter: with `verifier_id` removed from a signed refusal, the payment was executed.
`test_refusal_without_verifier_id_still_counts` covers it. The result files changed because the
mandate, the trace steps and the log format have new fields.
