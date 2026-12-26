"""Registry rollback: the gateway accepts a registry only through the verifier's
update check (verifier >= v0.12.0, docs/registry-rollback.md), stores serial and
digest in its database, and decides nothing with an expired registry."""

import pytest

from safr_gravit.audit import AuditLog
from safr_gravit.gateway import RegistryRefused
from safr_gravit.store import Store
from safr_gravit.testkeys import registry
from scenarios.run import BOTH, MANDATE, NOW, envelope, gateway, heartbeat, records

CP = "SUPPLIER-0042"


def pay(g, eid, amount=1_000, now=NOW):
    e = envelope(eid, amount, CP)
    return g.submit(e, records(e, BOTH), now)["body"]


def gateway_with_minimum(log, reg, minimum):
    from scenarios.run import BINDINGS, CONTROL_GROUPS, Gateway, pub
    agents = {a: pub(a) for a in ("treasury-agent-7", "marketing-agent-1")}
    return Gateway(agents, {MANDATE.mandate_id: MANDATE}, reg, str(BINDINGS), log, CONTROL_GROUPS,
                   minimum_registry_serial=minimum)


def test_registry_without_serial_is_accepted_and_stored():
    log = AuditLog()
    reg = registry()
    gateway(log, reg)
    assert log.store.accepted_registry() == (None, reg.digest)


def test_restart_with_an_older_serial_is_refused(tmp_path):
    db = str(tmp_path / "gw.db")
    gateway(AuditLog(store=Store(db)), registry(serial=2))
    with pytest.raises(RegistryRefused, match="lower than the accepted serial"):
        gateway(AuditLog(store=Store(db)), registry(serial=1))
    assert Store(db).accepted_registry()[0] == 2


def test_same_serial_other_content_is_refused():
    log = AuditLog()
    gateway(log, registry(serial=2))
    with pytest.raises(RegistryRefused, match="another registry has the accepted serial"):
        gateway(log, registry(serial=2, revoked=["kyc-provider"]))


def test_no_serial_after_a_serial_was_accepted_is_refused():
    log = AuditLog()
    gateway(log, registry(serial=2))
    with pytest.raises(RegistryRefused, match="no serial"):
        gateway(log, registry())


def test_update_replaces_the_registry_only_if_newer():
    log = AuditLog()
    g = gateway(log, registry(serial=2))
    old = g.registry
    with pytest.raises(RegistryRefused):
        g.update_registry(registry(serial=1))
    assert g.registry is old and log.store.accepted_registry() == (2, old.digest)
    new = registry(serial=3, revoked=["kyc-provider"])
    g.update_registry(new)
    assert g.registry is new and log.store.accepted_registry() == (3, new.digest)


def test_minimum_serial_protects_a_fresh_database():
    with pytest.raises(RegistryRefused, match="no serial"):
        gateway_with_minimum(AuditLog(), registry(), 5)
    with pytest.raises(RegistryRefused, match="lower than the configured minimum"):
        gateway_with_minimum(AuditLog(), registry(serial=4), 5)
    log = AuditLog()
    gateway_with_minimum(log, registry(serial=5), 5)
    assert log.store.accepted_registry()[0] == 5


def test_rollback_after_a_revocation_cannot_reactivate_the_key():
    """The case the check exists for: serial 3 revokes a key, serial 2 did not."""
    log = AuditLog()
    g = gateway(log, registry(serial=2))
    revoking = registry(serial=3, revoked=["kyc-provider"])
    g.update_registry(revoking)
    with pytest.raises(RegistryRefused):
        g.update_registry(registry(serial=2))
    assert g.registry is revoking


def test_expired_registry_decides_nothing_and_uses_nothing_up():
    log = AuditLog()
    g = gateway(log, registry(expires="2026-10-12T08:59:59Z"))
    assert g.receive_event(heartbeat())["accepted"]
    body = pay(g, "late")
    assert body["outcome"] == "Deny" and body["rules_applied"] == ["GRAVIT-REGISTRY"]
    assert "expired" in body["basis"]
    assert log.store.claim_envelope("late"), "a refused envelope must stay usable after the registry is renewed"


def test_registry_in_force_until_its_expiry():
    g = gateway(AuditLog(), registry(expires="2026-10-12T09:00:00Z"))
    assert g.receive_event(heartbeat())["accepted"]
    body = pay(g, "on-time")
    assert body["outcome"] == "Observe"  # first payment to this counterparty, every check corroborated
    stage = next(s for s in body["stages"] if s["stage"] == "registry")
    assert stage["in_force"] is True and stage["digest"] == g.registry.digest
