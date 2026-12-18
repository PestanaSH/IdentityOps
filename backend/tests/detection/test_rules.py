"""Unit tests for every detection rule: positive, negative and edge cases on hand-built snapshots."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from app.detection.engine import run_rules
from app.detection.rules.governance import (
    ExcessiveGroupMemberships,
    MetadataInconsistencies,
    MissingManagerOrOwner,
)
from app.detection.rules.hygiene import ExpiredButEnabledAccount, InactiveEnabledAccount, StaleActivitySignals
from app.detection.rules.privilege import PrivilegedAccountWithoutOwner, PrivilegedGroupMembership
from app.detection.scoring import compute
from app.detection.snapshot import DirectorySnapshot, GroupRecord, IdentityRecord
from app.domain import AttrState, Confidence, Severity

NOW = datetime(2026, 12, 1, tzinfo=UTC)
BASE = "DC=test,DC=example"
DOMAIN_SID = "S-1-5-21-1-2-3"
ALL_ATTRS = [
    "enabled",
    "last_logon",
    "password_last_set",
    "account_expires",
    "when_created",
    "manager",
    "owner",
    "department",
    "title",
    "user_principal_name",
    "display_name",
    "description",
    "admin_count",
]
_counter = 0


def ago(days: int) -> datetime:
    return NOW - timedelta(days=days)


def user(
    sam: str = "", *, ou: str = "OU=Users", states: dict[str, AttrState] | None = None, **kw: Any
) -> IdentityRecord:
    """Build an identity. Attribute states default to PRESENT when a value is given, EMPTY otherwise."""
    global _counter
    _counter += 1
    sam = sam or f"user{_counter}"
    defaults: dict[str, Any] = {
        "enabled": True,
        "when_created": ago(1000),
        "last_logon_at": ago(5),
        "password_last_set_at": ago(30),
        "manager_dn": "CN=Boss,OU=Users,DC=outside-scope,DC=example",
        "department": "Finance",
        "user_principal_name": f"{sam}@test.example",
        "display_name": sam.title(),
    }
    defaults.update(kw)
    field_to_attr = {
        "enabled": "enabled",
        "when_created": "when_created",
        "last_logon_at": "last_logon",
        "password_last_set_at": "password_last_set",
        "account_expires_at": "account_expires",
        "manager_dn": "manager",
        "owner": "owner",
        "department": "department",
        "title": "title",
        "user_principal_name": "user_principal_name",
        "display_name": "display_name",
        "description": "description",
        "admin_count": "admin_count",
    }
    attr: dict[str, AttrState] = {}
    for f, a in field_to_attr.items():
        v = defaults.get(f)
        attr[a] = AttrState.PRESENT if v is not None else AttrState.EMPTY
    if defaults.get("account_expires_at") is None:
        attr["account_expires"] = AttrState.NEVER
    attr.update(states or {})
    return IdentityRecord(
        object_guid=f"00000000-0000-4000-8000-{_counter:012d}",
        sam_account_name=sam,
        distinguished_name=f"CN={sam},{ou},{BASE}",
        ou_dn=f"{ou},{BASE}",
        attr=attr,
        **{k: v for k, v in defaults.items() if k in field_to_attr},
    )


def group(name: str, sid: str | None = None, members: list[str] | None = None) -> GroupRecord:
    global _counter
    _counter += 1
    return GroupRecord(
        object_guid=f"10000000-0000-4000-8000-{_counter:012d}",
        sam_account_name=name,
        name=name,
        distinguished_name=f"CN={name},{BASE}",
        object_sid=sid,
        member_guids=members or [],
    )


def snap(
    identities: list[IdentityRecord], groups: list[GroupRecord] | None = None, **kw: Any
) -> DirectorySnapshot:
    return DirectorySnapshot(
        now=NOW,
        domain="test.example",
        identities=identities,
        groups=groups or [],
        scope_base_dns=[BASE],
        **kw,
    ).resolve()


def fired(rule: Any, s: DirectorySnapshot) -> dict[str, Any]:
    return {d.object_label.lower(): d for d in rule.evaluate(s)}


# ------------------------------------------------------------------------------------------ scoring
def test_scoring_is_explicit_and_capped() -> None:
    sev, score, bd = compute(Severity.HIGH, [], Confidence.HIGH)
    assert (sev, score) == (Severity.HIGH, 75.0)
    assert bd["formula"] == "score = severity_weight x confidence_factor"
    from app.detection.scoring import Adjustment

    sev, score, _ = compute(Severity.CRITICAL, [Adjustment(3, "x")], Confidence.MEDIUM)
    assert sev == Severity.CRITICAL and score == 80.0  # capped at critical
    sev, _, _ = compute(Severity.LOW, [Adjustment(-5, "x")], Confidence.LOW)
    assert sev == Severity.INFORMATIONAL  # floored


# ------------------------------------------------------------------------------------------ IO-AD-001
class TestInactive:
    rule = InactiveEnabledAccount()

    def test_fires_for_enabled_account_inactive_beyond_threshold(self) -> None:
        f = fired(self.rule, snap([user("old", last_logon_at=ago(200))]))
        assert "old" in f
        d = f["old"]
        assert d.severity == Severity.MEDIUM and d.confidence == Confidence.HIGH
        assert d.evidence["days_since_last_logon"] == 200
        assert "compromised" not in (d.title + d.description).lower()

    def test_threshold_boundary(self) -> None:
        f = fired(
            self.rule, snap([user("at", last_logon_at=ago(180)), user("below", last_logon_at=ago(179))])
        )
        assert "at" in f and "below" not in f

    def test_disabled_account_does_not_fire(self) -> None:
        assert not fired(self.rule, snap([user("dis", enabled=False, last_logon_at=ago(500))]))

    def test_unknown_enabled_state_does_not_fire(self) -> None:
        u = user("unk", last_logon_at=ago(500), states={"enabled": AttrState.NOT_COLLECTED})
        assert not fired(self.rule, snap([u]))

    def test_not_collected_logon_does_not_fire(self) -> None:
        u = user("nc", last_logon_at=None, states={"last_logon": AttrState.NOT_COLLECTED})
        assert not fired(self.rule, snap([u]))

    def test_never_logged_on_old_account_medium_confidence(self) -> None:
        u = user("never", last_logon_at=None, when_created=ago(90), states={"last_logon": AttrState.NEVER})
        d = fired(self.rule, snap([u]))["never"]
        assert d.confidence == Confidence.MEDIUM and d.evidence["account_age_days"] == 90

    def test_never_logged_on_within_grace_does_not_fire(self) -> None:
        u = user("new", last_logon_at=None, when_created=ago(10), states={"last_logon": AttrState.NEVER})
        assert not fired(self.rule, snap([u]))

    def test_never_logged_on_unknown_creation_low_confidence(self) -> None:
        u = user(
            "x",
            last_logon_at=None,
            when_created=None,
            states={"last_logon": AttrState.NEVER, "when_created": AttrState.NOT_COLLECTED},
        )
        assert fired(self.rule, snap([u]))["x"].confidence == Confidence.LOW

    def test_privileged_account_is_escalated(self) -> None:
        u = user("adm", last_logon_at=ago(300))
        da = group("Domain Admins", f"{DOMAIN_SID}-512", [u.object_guid])
        d = fired(self.rule, snap([u], [da]))["adm"]
        assert d.severity == Severity.HIGH
        assert d.score_breakdown["adjustments"][0]["levels"] == 1


# ------------------------------------------------------------------------------------------ IO-AD-002
class TestStale:
    rule = StaleActivitySignals()

    def test_logon_in_stale_window(self) -> None:
        d = fired(self.rule, snap([user("s", last_logon_at=ago(120))]))["s"]
        assert d.evidence["signals"][0]["signal"] == "logon_approaching_inactivity"
        assert d.severity == Severity.LOW

    def test_old_password_with_recent_logon(self) -> None:
        d = fired(self.rule, snap([user("p", password_last_set_at=ago(400))]))["p"]
        assert [s["signal"] for s in d.evidence["signals"]] == ["password_not_changed"]

    def test_both_signals(self) -> None:
        d = fired(self.rule, snap([user("b", last_logon_at=ago(100), password_last_set_at=ago(800))]))["b"]
        assert len(d.evidence["signals"]) == 2

    def test_no_overlap_with_inactive_rule(self) -> None:
        assert not fired(self.rule, snap([user("i", last_logon_at=ago(200), password_last_set_at=ago(900))]))

    def test_healthy_account_negative(self) -> None:
        assert not fired(self.rule, snap([user("h", last_logon_at=ago(89), password_last_set_at=ago(365))]))

    def test_unknown_logon_lowers_confidence(self) -> None:
        u = user(
            "u",
            last_logon_at=None,
            password_last_set_at=ago(500),
            states={"last_logon": AttrState.NOT_COLLECTED},
        )
        assert fired(self.rule, snap([u]))["u"].confidence == Confidence.MEDIUM


# ------------------------------------------------------------------------------------------ IO-AD-003
class TestPrivilegedMembership:
    rule = PrivilegedGroupMembership()

    def test_direct_tier0_by_sid(self) -> None:
        u = user("adm")
        da = group("Domain Admins", f"{DOMAIN_SID}-512", [u.object_guid])
        d = fired(self.rule, snap([u], [da]))["adm"]
        assert d.severity == Severity.HIGH and d.confidence == Confidence.HIGH
        assert d.evidence["privileged_groups"][0]["matched_by"] == "sid"

    def test_localised_name_still_matched_by_sid(self) -> None:
        u = user("adm")
        g = group("Administradores", "S-1-5-32-544", [u.object_guid])
        assert "adm" in fired(self.rule, snap([u], [g]))

    def test_nested_membership_with_path(self) -> None:
        u = user("eng")
        team = group("Infra-Team", None, [u.object_guid])
        mid = group("Tier0-Ops", None, [team.object_guid])
        da = group("Domain Admins", f"{DOMAIN_SID}-512", [mid.object_guid])
        d = fired(self.rule, snap([u], [team, mid, da]))["eng"]
        pg = d.evidence["privileged_groups"][0]
        assert pg["via"] == "nested" and pg["path"] == ["Infra-Team", "Tier0-Ops", "Domain Admins"]

    def test_membership_cycle_is_safe(self) -> None:
        u = user("cyc")
        g1 = group("G1", None, [u.object_guid])
        g2 = group("G2", None, [g1.object_guid])
        g1.member_guids.append(g2.object_guid)  # cycle G1 <-> G2
        da = group("Domain Admins", f"{DOMAIN_SID}-512", [g2.object_guid])
        assert "cyc" in fired(self.rule, snap([u], [g1, g2, da]))

    def test_operator_group_is_medium(self) -> None:
        u = user("bk")
        g = group("Backup Operators", "S-1-5-32-551", [u.object_guid])
        assert fired(self.rule, snap([u], [g]))["bk"].severity == Severity.MEDIUM

    def test_disabled_member_downgraded(self) -> None:
        u = user("old", enabled=False)
        da = group("Domain Admins", f"{DOMAIN_SID}-512", [u.object_guid])
        assert fired(self.rule, snap([u], [da]))["old"].severity == Severity.LOW

    def test_name_only_match_lowers_confidence(self) -> None:
        u = user("dns")
        g = group("DnsAdmins", None, [u.object_guid])
        assert fired(self.rule, snap([u], [g]))["dns"].confidence == Confidence.MEDIUM

    def test_lookalike_name_with_other_rid_not_privileged(self) -> None:
        u = user("x")
        g = group("Domain Admins Archive", f"{DOMAIN_SID}-1500", [u.object_guid])
        assert not fired(self.rule, snap([u], [g]))

    def test_non_privileged_negative(self) -> None:
        u = user("n")
        g = group("APP-Finance", f"{DOMAIN_SID}-1600", [u.object_guid])
        assert not fired(self.rule, snap([u], [g]))


# ------------------------------------------------------------------------------------------ IO-AD-004
class TestPrivilegedWithoutOwner:
    rule = PrivilegedAccountWithoutOwner()

    def _priv(self, u: IdentityRecord, sid: str = f"{DOMAIN_SID}-512") -> DirectorySnapshot:
        return snap([u], [group("G", sid, [u.object_guid])])

    def test_tier0_without_owner_is_critical(self) -> None:
        u = user("adm", manager_dn=None, owner=None)
        d = fired(self.rule, self._priv(u))["adm"]
        assert d.severity == Severity.CRITICAL and d.score == 100.0

    def test_operator_without_owner_is_high(self) -> None:
        u = user("svc", manager_dn=None, owner=None)
        assert fired(self.rule, self._priv(u, "S-1-5-32-551"))["svc"].severity == Severity.HIGH

    def test_owner_present_negative(self) -> None:
        assert not fired(self.rule, self._priv(user("a", manager_dn=None, owner="jdoe")))

    def test_manager_present_negative(self) -> None:
        assert not fired(self.rule, self._priv(user("a", owner=None)))

    def test_ownership_not_collected_is_not_asserted(self) -> None:
        u = user("a", manager_dn=None, owner=None, states={"owner": AttrState.NOT_COLLECTED})
        assert not fired(self.rule, self._priv(u))

    def test_disabled_negative(self) -> None:
        assert not fired(self.rule, self._priv(user("a", enabled=False, manager_dn=None, owner=None)))

    def test_non_privileged_negative(self) -> None:
        assert not fired(self.rule, snap([user("a", manager_dn=None, owner=None)]))


# ------------------------------------------------------------------------------------------ IO-AD-005
class TestMissingManager:
    rule = MissingManagerOrOwner()

    def test_fires_when_manager_empty(self) -> None:
        d = fired(self.rule, snap([user("m", manager_dn=None, department=None)]))["m"]
        assert d.evidence["department_also_missing"] is True and d.severity == Severity.LOW

    def test_owner_suffices(self) -> None:
        assert not fired(self.rule, snap([user("m", manager_dn=None, owner="it-team")]))

    def test_manager_not_collected_does_not_fire(self) -> None:
        u = user("m", manager_dn=None, states={"manager": AttrState.NOT_COLLECTED})
        assert not fired(self.rule, snap([u]))

    def test_disabled_negative(self) -> None:
        assert not fired(self.rule, snap([user("m", manager_dn=None, enabled=False)]))

    def test_privileged_is_left_to_io_ad_004(self) -> None:
        u = user("adm", manager_dn=None)
        assert not fired(self.rule, snap([u], [group("DA", f"{DOMAIN_SID}-512", [u.object_guid])]))


# ------------------------------------------------------------------------------------------ IO-AD-006
class TestExpired:
    rule = ExpiredButEnabledAccount()

    def test_expired_enabled_fires(self) -> None:
        d = fired(self.rule, snap([user("c", account_expires_at=ago(10))]))["c"]
        assert d.evidence["days_since_expiry"] == 10

    def test_future_expiry_negative(self) -> None:
        assert not fired(self.rule, snap([user("c", account_expires_at=NOW + timedelta(days=5))]))

    def test_never_expires_negative(self) -> None:
        assert not fired(self.rule, snap([user("c")]))

    def test_expired_disabled_negative(self) -> None:
        assert not fired(self.rule, snap([user("c", account_expires_at=ago(10), enabled=False)]))


# ------------------------------------------------------------------------------------------ IO-AD-007
class TestExcessiveGroups:
    rule = ExcessiveGroupMemberships()

    def _with_groups(self, u: IdentityRecord, n: int) -> list[GroupRecord]:
        return [group(f"G{i}", None, [u.object_guid]) for i in range(n)]

    def test_threshold(self) -> None:
        a, b = user("a"), user("b")
        s = snap([a, b], self._with_groups(a, 25) + self._with_groups(b, 24))
        f = fired(self.rule, s)
        assert "a" in f and "b" not in f
        assert f["a"].evidence["direct_group_count"] == 25

    def test_double_threshold_escalates(self) -> None:
        a = user("a")
        assert fired(self.rule, snap([a], self._with_groups(a, 50)))["a"].severity == Severity.MEDIUM

    def test_effective_threshold_via_nesting(self) -> None:
        a = user("a")
        g0 = group("G0", None, [a.object_guid])
        parents = [group(f"P{i}", None, [g0.object_guid]) for i in range(49)]  # one direct, 49 via nesting
        d = fired(self.rule, snap([a], [g0, *parents]))["a"]
        assert d.evidence["effective_group_count"] == 50 and d.evidence["direct_group_count"] == 1

    def test_memberships_not_collected(self) -> None:
        a = user("a")
        assert not fired(self.rule, snap([a], self._with_groups(a, 30), memberships_collected=False))


# ------------------------------------------------------------------------------------------ IO-AD-008
class TestMetadata:
    rule = MetadataInconsistencies()

    def _checks(self, s: DirectorySnapshot, sam: str) -> set[str]:
        f = fired(self.rule, s)
        return {c["check"] for c in f[sam].evidence["inconsistencies"]} if sam in f else set()

    def test_enabled_in_disabled_ou(self) -> None:
        assert self._checks(snap([user("x", ou="OU=Disabled Users")]), "x") == {
            "enabled_in_deprovisioning_ou"
        }

    def test_disabled_in_disabled_ou_negative(self) -> None:
        assert self._checks(snap([user("x", ou="OU=Disabled Users", enabled=False)]), "x") == set()

    def test_manager_disabled(self) -> None:
        boss = user("boss", enabled=False)
        emp = user("emp", manager_dn=boss.distinguished_name)
        assert "manager_disabled" in self._checks(snap([boss, emp]), "emp")

    def test_manager_dangling_in_scope_only(self) -> None:
        a = user("a", manager_dn=f"CN=Ghost,OU=Users,{BASE}")
        b = user("b", manager_dn="CN=Ext,DC=other,DC=example")
        s = snap([a, b])
        assert "manager_not_found" in self._checks(s, "a")
        assert self._checks(s, "b") == set()

    def test_time_inconsistencies(self) -> None:
        a = user("a", when_created=ago(10), last_logon_at=ago(30))
        b = user("b", password_last_set_at=NOW + timedelta(days=30))
        c = user("c", when_created=ago(100), account_expires_at=ago(200))
        s = snap([a, b, c])
        assert "logon_before_creation" in self._checks(s, "a")
        assert "password_last_set_in_future" in self._checks(s, "b")
        assert "expiry_before_creation" in self._checks(s, "c")

    def test_missing_upn_only_when_collected(self) -> None:
        a = user("a", user_principal_name=None)
        b = user("b", user_principal_name=None, states={"user_principal_name": AttrState.NOT_COLLECTED})
        s = snap([a, b])
        assert self._checks(s, "a") == {"enabled_without_upn"}
        assert self._checks(s, "b") == set()

    def test_consistent_account_negative(self) -> None:
        boss = user("boss2")
        assert self._checks(snap([boss, user("ok", manager_dn=boss.distinguished_name)]), "ok") == set()


# ------------------------------------------------------------------------------------------ graph limits
def test_excessive_nesting_depth_is_rejected() -> None:
    from app.detection.snapshot import MAX_NESTING_DEPTH, GraphLimitError

    a = user("deep")
    chain = [group("C0", None, [a.object_guid])]
    for i in range(1, MAX_NESTING_DEPTH + 3):
        chain.append(group(f"C{i}", None, [chain[-1].object_guid]))
    with pytest.raises(GraphLimitError):
        snap([a], chain)


def test_nesting_at_the_limit_is_accepted() -> None:
    from app.detection.snapshot import MAX_NESTING_DEPTH

    a = user("ok")
    chain = [group("D0", None, [a.object_guid])]
    for i in range(1, MAX_NESTING_DEPTH):
        chain.append(group(f"D{i}", None, [chain[-1].object_guid]))
    chain.append(group("Domain Admins", f"{DOMAIN_SID}-512", [chain[-1].object_guid]))
    s = snap([a], chain)
    assert s.identities[0].is_privileged


def test_material_digest_changes_when_privilege_grows_at_same_severity() -> None:
    rule = PrivilegedGroupMembership()
    u1 = user("svc")
    bo = group("Backup Operators", "S-1-5-32-551", [u1.object_guid])
    before = fired(rule, snap([u1], [bo]))["svc"]
    u2 = user("svc")
    u2.object_guid = u1.object_guid
    bo2 = group("Backup Operators", "S-1-5-32-551", [u2.object_guid])
    bo2.object_guid = bo.object_guid
    ao = group("Account Operators", "S-1-5-32-548", [u2.object_guid])
    after = fired(rule, snap([u2], [bo2, ao]))["svc"]
    assert before.severity == after.severity == Severity.MEDIUM
    assert before.material_digest != after.material_digest


def test_material_digest_stable_for_identical_facts() -> None:
    rule = InactiveEnabledAccount()
    a = fired(rule, snap([user("x", last_logon_at=ago(200))]))["x"]
    b = fired(rule, snap([user("x", last_logon_at=ago(260))]))["x"]  # more days, same fact: still inactive
    assert a.material_digest == b.material_digest


# ------------------------------------------------------------------------------------------ engine
def test_engine_orders_by_score_and_is_deterministic() -> None:
    u1 = user("z", last_logon_at=ago(300), manager_dn=None, owner=None)
    da = group("Domain Admins", f"{DOMAIN_SID}-512", [u1.object_guid])
    s = snap([u1, user("y", last_logon_at=ago(120))], [da])
    r1 = [(d.rule_id, d.object_label, d.score) for d in run_rules(s)]
    r2 = [(d.rule_id, d.object_label, d.score) for d in run_rules(s)]
    assert r1 == r2
    scores = [x[2] for x in r1]
    assert scores == sorted(scores, reverse=True)


@pytest.mark.parametrize(
    "cls",
    [
        InactiveEnabledAccount,
        StaleActivitySignals,
        PrivilegedGroupMembership,
        PrivilegedAccountWithoutOwner,
        MissingManagerOrOwner,
        ExpiredButEnabledAccount,
        ExcessiveGroupMemberships,
        MetadataInconsistencies,
    ],
)
def test_rule_metadata_complete(cls: Any) -> None:
    for attr in (
        "rule_id",
        "version",
        "name",
        "category",
        "default_severity",
        "description",
        "rationale",
        "recommendation",
    ):
        assert getattr(cls, attr), f"{cls.__name__}.{attr} missing"
    assert "compromised" not in (cls.description + cls.recommendation).lower()
