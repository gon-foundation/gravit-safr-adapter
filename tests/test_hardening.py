"""Cases found on 24 Dec 2026 that led to Auto-Execute or to a clean audit before,
and the checks around them. Every test starts from a counterparty the agent has
already paid, so that Auto-Execute (not Observe) is the outcome to prevent."""

import base64
import copy
import math

import pytest

from safr_gravit.audit import AuditLog, Witness, verify_export
from safr_gravit.gateway import canonical
from safr_gravit.testkeys import key, pub, system_record
from scenarios.run import BOTH, INSTITUTION, MANDATE, NOW, envelope, gateway, heartbeat, records

BANK, WITNESS = "example-bank-audit-log", "example-log-witness"
CP = "SUPPLIER-0042"


@pytest.fixture
def gw():
    g = gateway(AuditLog(Witness(key(WITNESS), INSTITUTION)))
    assert g.receive_event(heartbeat())["accepted"]
    assert submit(g, envelope("warm-up", 10, CP)) == "Observe"
    return g


def submit(g, env, recs=None, now=NOW):
    return g.submit(env, records(env, BOTH) if recs is None else recs, now)["body"]["outcome"]


def rules(g):
    return g.log.entries[-1]["body"]["rules_applied"]


def test_baseline_executes(gw):
    assert submit(gw, envelope("e", 9_000, CP)) == "Auto-Execute"


def test_checks_on_another_supplier(gw):
    assert submit(gw, envelope("e", 9_000, CP, checked="SUPPLIER-0077")) == "Escalate"


def test_step_without_subject(gw):
    trace = [{"step_id": "s2", "kind": "kyc_check"}, {"step_id": "s3", "kind": "sanctions_screening"}]
    assert submit(gw, envelope("e", 9_000, CP, trace=trace)) == "Escalate"


def test_subject_changed_after_operators_signed(gw):
    other = envelope("e", 9_000, CP, checked="SUPPLIER-0077")
    assert submit(gw, envelope("e", 9_000, CP), records(other, BOTH)) == "Escalate"


def test_same_envelope_twice(gw):
    e = envelope("e", 9_000, CP)
    assert [submit(gw, e), submit(gw, e)] == ["Auto-Execute", "Deny"]
    assert rules(gw) == ["SAFR-REPLAY"]


def test_unsigned_envelope_does_not_use_up_the_id(gw):
    assert submit(gw, envelope("e", 9_000, CP, sign_as="someone-else")) == "Deny"
    assert submit(gw, envelope("e", 9_000, CP)) == "Auto-Execute"


def test_ten_split_payments_stay_within_the_aggregate_limit(gw):
    outcomes = [submit(gw, envelope(f"e{i}", 50_000, CP)) for i in range(10)]
    assert outcomes == ["Auto-Execute"] + ["Escalate"] * 9  # 10 + 50,000 + 50,000 > 100,000
    assert gw.spent(MANDATE, NOW) <= MANDATE.aggregate_limit


def test_aggregate_window_expires(gw):
    assert submit(gw, envelope("a", 50_000, CP)) == "Auto-Execute"
    assert submit(gw, envelope("b", 50_000, CP)) == "Escalate"
    later, e = "2026-10-13T09:00:01Z", envelope("c", 50_000, CP)
    gw.receive_event(heartbeat(later))
    recs = {s["step_id"]: [system_record(p, f"c/{s['step_id']}", records(e, BOTH)[s["step_id"]][0].integrity_hash, later)
                           for p in BOTH.get(s["kind"], [])] for s in e.action_trace}
    assert submit(gw, e, recs, later) == "Auto-Execute"


@pytest.mark.parametrize("currency", ["BTC", "sgd", None])
def test_wrong_currency(gw, currency):
    assert submit(gw, envelope("e", 9_000, CP, currency=currency)) == "Deny"


@pytest.mark.parametrize("amount", [-5_000, 0, True, "9000", None])
def test_invalid_amount(gw, amount):
    assert submit(gw, envelope("e", amount, CP)) == "Deny"


@pytest.mark.parametrize("amount", [math.nan, math.inf, -math.inf])
def test_amount_that_is_not_json(gw, amount):
    e = envelope("e", 9_000, CP)
    recs = records(e, BOTH)
    e.action["amount"] = amount
    assert submit(gw, e, recs) == "Deny"
    assert rules(gw) == ["SAFR-ENVELOPE"]
    canonical(gw.log.entries)  # the log itself stays valid JSON


def test_mandate_of_another_agent(gw):
    e = envelope("e", 9_000, CP, agent="marketing-agent-1")
    assert submit(gw, e) == "Deny"
    assert rules(gw) == ["CTRL-AGENT"]


SUBSIDIARY = {**BOTH, "kyc_check": ["bank-kyc-subsidiary", "bank-tool-gateway"]}


def test_operators_under_common_control(gw):
    e = envelope("e", 9_000, CP)
    assert submit(gw, e, records(e, SUBSIDIARY)) == "Escalate"


def test_common_control_with_a_third_independent_operator(gw):
    e = envelope("e", 9_000, CP)
    recs = records(e, {**BOTH, "kyc_check": SUBSIDIARY["kyc_check"] + ["kyc-provider"]})
    assert submit(gw, e, recs) == "Auto-Execute"


def test_operator_with_undeclared_control_does_not_count(gw):
    gw.control_groups = {k: v for k, v in gw.control_groups.items() if "KYC Services" not in k}
    assert submit(gw, envelope("e", 9_000, CP)) == "Escalate"


def test_refusal_without_verifier_id_still_counts(gw):
    """GHSA-8m5r-qjj5-7697: led to Auto-Execute with verifier v0.9.0."""
    e = envelope("e", 9_000, CP)
    recs = records(e, {**BOTH, "kyc_check": ["sanctions-screening", "bank-tool-gateway", "kyc-provider"]},
                   {"kyc-provider": False})
    next(r for r in recs["s2"] if r.verifier_id == "kyc-provider").verifier_id = None
    assert submit(gw, e, recs) == "Escalate"


# -- audit log ----------------------------------------------------------------


def export(log):
    return log.export(key(BANK), INSTITUTION, NOW)


def audit(log, checkpoint):
    return verify_export(export(log), pub(BANK), checkpoint, pub(WITNESS))


def drop_last_entry(log):
    log.store.db.execute("DELETE FROM log WHERE seq = (SELECT MAX(seq) FROM log)")


def test_last_entry_removed_before_export(gw):
    submit(gw, envelope("e", 9_000, CP))
    checkpoint = gw.log.witness.checkpoint()
    assert audit(gw.log, checkpoint)["complete_to"] == 2
    drop_last_entry(gw.log)
    assert not audit(gw.log, checkpoint)["ok"]
    without = verify_export(export(gw.log), pub(BANK))  # not detectable without the witness, and it says so
    assert without["ok"] and without["complete_to"] is None


def test_history_rewritten_and_signed_again(gw):
    checkpoint = gw.log.witness.checkpoint()
    other = AuditLog()
    other.append({"outcome": "Deny"})
    assert not audit(other, checkpoint)["ok"]


def test_checkpoint_must_be_signed_by_the_witness(gw):
    forged = copy.deepcopy(gw.log.witness.checkpoint())
    forged["signature"] = base64.b64encode(key(BANK).sign(canonical(forged["statement"]))).decode()
    assert not audit(gw.log, forged)["ok"]


def test_no_decision_on_a_log_that_lost_entries(gw):
    drop_last_entry(gw.log)
    with pytest.raises(ValueError):
        submit(gw, envelope("e", 9_000, CP))
    assert gw.log.entries == []


def test_witness_refuses_a_second_history(gw):
    other = AuditLog()
    other.append({"outcome": "Deny"})
    with pytest.raises(ValueError):
        gw.log.witness.observe(other.entries[0])


def test_caller_cannot_change_a_logged_entry(gw):
    e = envelope("e", 9_000, CP)
    returned = gw.submit(e, records(e, BOTH), NOW)
    e.action["amount"] = 1
    returned["body"]["outcome"] = "Deny"
    assert audit(gw.log, gw.log.witness.checkpoint())["ok"]
    assert gw.log.entries[-1]["body"]["envelope"]["action"]["amount"] == 9_000


@pytest.mark.parametrize("change", [
    {"action": "pay"}, {"action_trace": [{"kind": "kyc_check"}]}, {"agent_id": ["x"]}, {"agent_signature": None},
    {"action_trace": [{"step_id": "s", "kind": "a"}, {"step_id": "s", "kind": "b"}]}])
def test_malformed_envelope_is_denied_and_logged(gw, change):
    e = envelope("e", 9_000, CP)
    for name, value in change.items():
        setattr(e, name, value)
    assert submit(gw, e, {}) == "Deny"
    assert rules(gw) == ["SAFR-ENVELOPE"]
