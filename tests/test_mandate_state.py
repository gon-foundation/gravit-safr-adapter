"""Mandate events (verifier rule CANON-MND-013) and state that survives a restart."""

import shutil
import threading

import pytest

from safr_gravit.audit import AuditLog, Witness
from safr_gravit.store import Store
from safr_gravit.testkeys import OPERATORS, key, mandate_event, pub, registry
from scenarios.run import BOTH, INSTITUTION, MANDATE, NOW, envelope, gateway, heartbeat, records

CP = "SUPPLIER-0042"
NEW_KEY = {"mandate-office-2": (MANDATE.issuer, "2026-10-12T08:45:00Z")}


def ev(kind, time="08:40:00", **kw):
    return mandate_event(kw.pop("mandate_id", MANDATE.mandate_id), f"mandate-{kind}", f"2026-10-12T{time}Z", **kw)


def pay(g, eid, amount=1_000):
    e = envelope(eid, amount, CP)
    return g.submit(e, records(e, BOTH), NOW)["body"]["outcome"]


def last(g):
    return g.log.entries[-1]["body"]


@pytest.fixture
def gw():
    g = gateway(AuditLog())
    assert g.receive_event(heartbeat())["accepted"]
    assert pay(g, "warm-up") == "Observe"
    return g


# -- mandate events -----------------------------------------------------------


def test_revoked_mandate_stays_revoked(gw):
    gw.receive_event(ev("revoked"))
    assert pay(gw, "a") == "Deny"
    assert last(gw)["rules_applied"] == ["CANON-MND-013"] and "revoked" in last(gw)["basis"]
    gw.receive_event(ev("resumed", "08:50:00", suspension_id="S"))
    assert pay(gw, "b") == "Deny"


def test_resumption_closes_only_its_own_suspension(gw):
    for s in ("S1", "S2"):
        gw.receive_event(ev("suspended", suspension_id=s))
    gw.receive_event(ev("resumed", "08:41:00", suspension_id="S1"))
    assert pay(gw, "a") == "Deny"
    gw.receive_event(ev("resumed", "08:42:00", suspension_id="S2"))
    assert pay(gw, "b") == "Auto-Execute"


@pytest.mark.parametrize("valid_from,outcome", [
    ("2026-10-12T08:45:00Z", "Auto-Execute"), ("2026-10-12T08:30:00Z", "Deny"), (None, "Deny")])
def test_after_compromise_only_a_later_key_resumes(gw, valid_from, outcome):
    gw.receive_event(ev("suspended", suspension_id="S", reason="compromise"))
    gw.receive_event(ev("resumed", "08:41:00", suspension_id="S"))
    assert pay(gw, "a") == "Deny"
    g = gateway(gw.log, registry({"mandate-office-2": (MANDATE.issuer, valid_from)}, revoked=["mandate-office"]))
    assert pay(g, "b") == "Deny"  # revoking the stolen key does not lift the suspension
    g.receive_event(heartbeat(sign_as="mandate-office-2"))
    g.receive_event(ev("resumed", "08:50:00", suspension_id="S", sign_as="mandate-office-2"))
    assert pay(g, "c") == outcome


def test_key_revocation_reopens_suspensions_that_key_had_lifted(gw):
    """The verifier keeps counting a revoked key's suspensions but not its resumptions, so the
    new key must sign the earlier resumptions again. Until then the mandate stays suspended."""
    gw.receive_event(ev("suspended", suspension_id="S"))
    gw.receive_event(ev("resumed", "08:41:00", suspension_id="S"))
    assert pay(gw, "a") == "Auto-Execute"
    g = gateway(gw.log, registry(NEW_KEY, revoked=["mandate-office"]))
    g.receive_event(heartbeat(sign_as="mandate-office-2"))
    assert pay(g, "b") == "Deny"
    g.receive_event(ev("resumed", "08:50:00", suspension_id="S", sign_as="mandate-office-2"))
    assert pay(g, "c") == "Auto-Execute"


def test_no_heartbeat_no_payment():
    g = gateway(AuditLog())
    assert pay(g, "a") == "Deny"
    g.receive_event(heartbeat("2026-10-12T07:59:59Z"))  # one second too old
    assert pay(g, "b") == "Deny"
    g.receive_event(heartbeat("2026-10-12T09:00:01Z"))  # from the future
    assert pay(g, "c") == "Deny"
    g.receive_event(heartbeat("2026-10-12T08:00:00Z"))
    assert pay(g, "d") == "Observe"


def test_event_of_another_mandate_or_issuer_has_no_effect(gw):
    assert gw.receive_event(ev("revoked", mandate_id="other"))["accepted"]
    assert gw.receive_event(ev("revoked", sign_as="kyc-provider", issuer=OPERATORS["kyc-provider"]))["accepted"]
    assert pay(gw, "a") == "Auto-Execute"


def test_events_that_are_refused(gw):
    forged = ev("revoked", sign_as="kyc-provider")  # names the issuer, signed by somebody else
    changed = {**ev("suspended", suspension_id="S"), "event_type": "mandate-resumed"}
    unsigned_member = {**ev("revoked"), "note": "x"}
    for e in (forged, changed, unsigned_member, {}, None, "revoked", ev("revoked", sign_as="unknown")):
        assert not gw.receive_event(e)["accepted"]
    assert pay(gw, "a") == "Auto-Execute"


def test_event_received_twice_is_stored_once(gw):
    e = ev("suspended", suspension_id="S")
    assert [gw.receive_event(e)["reason"] for _ in range(2)] == ["stored", "already known"]


def test_log_entry_shows_the_events_the_decision_used(gw):
    e = ev("suspended", suspension_id="S")
    gw.receive_event(e)
    pay(gw, "a")
    stage = next(s for s in last(gw)["stages"] if s["stage"] == "mandate_state")
    assert stage["mandate_state"] == "suspended" and e in stage["events"]


# -- durable state ------------------------------------------------------------


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "gateway.db")


def open_gateway(path, witness=None, reg=None):
    return gateway(AuditLog(witness, Store(path)), reg)


def test_restart_keeps_limits_envelopes_events_and_log(path):
    witness = Witness(key("example-log-witness"), INSTITUTION)
    g = open_gateway(path, witness)
    g.receive_event(heartbeat())
    assert pay(g, "a", 50_000) == "Observe"
    g.log.store.close()

    g = open_gateway(path, witness)
    assert pay(g, "a", 50_000) == "Deny"  # same envelope
    assert pay(g, "b", 50_000) == "Auto-Execute"  # counterparty is known; total is now 100,000
    assert pay(g, "c", 1) == "Escalate"
    g.receive_event(ev("revoked"))
    g.log.store.close()

    g = open_gateway(path, witness)
    assert pay(g, "d", 1) == "Deny"
    assert [e["seq"] for e in g.log.entries] == list(range(5))
    assert witness.position() == (5, g.log.entries[-1]["entry_hash"])


def test_two_gateways_share_one_limit(path):
    first = open_gateway(path)
    first.receive_event(heartbeat())
    assert pay(first, "warm-up", 1) == "Observe"
    gateways, outcomes = [first, open_gateway(path)], []

    def run(i):
        outcomes.append(pay(gateways[i % 2], f"e{i}", 50_000))

    threads = [threading.Thread(target=run, args=(i,)) for i in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(outcomes) == ["Auto-Execute"] + ["Escalate"] * 9
    assert first.spent(MANDATE, NOW) == 50_001


def test_revocation_received_by_one_gateway_stops_the_other(path):
    a, b = open_gateway(path), open_gateway(path)
    a.receive_event(heartbeat())
    assert pay(b, "x") == "Observe"
    a.receive_event(ev("revoked"))
    assert pay(b, "y") == "Deny"


def test_failed_write_leaves_no_trace(gw, monkeypatch):
    before = gw.spent(MANDATE, NOW)
    with monkeypatch.context() as mp:
        mp.setattr(gw.store, "add_entry", lambda e: (_ for _ in ()).throw(OSError("disk full")))
        with pytest.raises(OSError):
            pay(gw, "a")
    assert gw.spent(MANDATE, NOW) == before
    assert pay(gw, "a") == "Auto-Execute"  # the envelope id was not used up


def test_restored_old_database_is_noticed(path, tmp_path):
    witness = Witness(key("example-log-witness"), INSTITUTION)
    g = open_gateway(path, witness)
    g.receive_event(heartbeat())
    pay(g, "a", 50_000)
    g.log.store.close()
    old = str(tmp_path / "old.db")
    shutil.copy(path, old)
    g = open_gateway(path, witness)
    pay(g, "b", 50_000)
    with pytest.raises(ValueError):
        pay(open_gateway(old, witness), "c", 50_000)


def test_unreachable_witness_blocks_and_then_catches_up(gw, monkeypatch):
    gw.log.witness = Witness(key("example-log-witness"), INSTITUTION)
    with monkeypatch.context() as mp:
        mp.setattr(gw.log.witness, "observe", lambda e: (_ for _ in ()).throw(ConnectionError()))
        with pytest.raises(ConnectionError):
            pay(gw, "a")
    assert pay(gw, "b") == "Auto-Execute"
    assert gw.log.witness.position()[0] == len(gw.log.entries) == 3
