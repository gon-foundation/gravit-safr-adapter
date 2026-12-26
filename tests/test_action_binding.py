"""Operator records on a trace step are bound to the action they were given for.

Before, the integrity_hash covered the envelope id and the step only: records
signed for a request of 1 SGD also corroborated a request of 50,000 SGD under the
same envelope id, and the payment was executed."""

import pytest

from safr_gravit.audit import AuditLog
from scenarios.run import BOTH, NOW, envelope, gateway, heartbeat, records

CP = "SUPPLIER-0042"


@pytest.fixture
def gw():
    g = gateway(AuditLog())
    assert g.receive_event(heartbeat())["accepted"]
    return g


@pytest.mark.parametrize("signed_for,submitted", [(1, 50_000), (50_000, 40_000), (12_000, 12_001)])
def test_records_for_another_amount_do_not_count(gw, signed_for, submitted):
    recs = records(envelope("pay-x", signed_for, CP), BOTH)
    body = gw.submit(envelope("pay-x", submitted, CP), recs, NOW)["body"]
    assert body["outcome"] == "Escalate"
    assert "not independently corroborated" in body["basis"]
    assert all(c["records_bound"] == 0 for c in body["corroboration"])


def test_records_for_the_same_action_still_count(gw):
    e = envelope("pay-y", 50_000, CP)
    body = gw.submit(e, records(e, BOTH), NOW)["body"]
    assert body["outcome"] == "Observe"  # first payment to this counterparty, executed
    assert all(c["records_bound"] == 2 for c in body["corroboration"])


def test_debit_account_swapped_after_the_checks_does_not_count(gw):
    """Records collected for one debit account; the agent then signs the same request
    with another account. Before 27 Dec 2026 the account was in the envelope context,
    outside the hash, and the payment was executed automatically."""
    recs = records(envelope("pay-acc", 10_000, CP), BOTH)
    body = gw.submit(envelope("pay-acc", 10_000, CP, account="OPS-SGD-02"), recs, NOW)["body"]
    assert body["outcome"] == "Deny" and body["rules_applied"] == ["CTRL-ACCOUNT"]


def test_records_for_another_allowed_account_do_not_count(gw):
    from scenarios.run import MANDATE
    gw.mandates[MANDATE.mandate_id] = MANDATE.__class__(**{**MANDATE.__dict__, "allowed_accounts": ["OPS-SGD-01", "OPS-SGD-02"]})
    recs = records(envelope("pay-acc2", 10_000, CP), BOTH)
    body = gw.submit(envelope("pay-acc2", 10_000, CP, account="OPS-SGD-02"), recs, NOW)["body"]
    assert body["outcome"] == "Escalate" and all(c["records_bound"] == 0 for c in body["corroboration"])


def test_account_not_in_mandate_is_denied(gw):
    e = envelope("pay-acc3", 10_000, CP, account="OPS-SGD-99")
    body = gw.submit(e, records(e, BOTH), NOW)["body"]
    assert body["outcome"] == "Deny" and "debit account" in body["basis"]
