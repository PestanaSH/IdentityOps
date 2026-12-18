"""Synthetic dataset + collection contract + normalisation."""

from __future__ import annotations

import copy
import json
from collections import defaultdict

import pytest
from pydantic import ValidationError

from app.demo.generator import generate
from app.detection.engine import run_rules
from app.domain import AttrState
from app.schemas.collection import CollectionDocument
from app.services.normalize import attr_state, normalize, parent_dn, split_dn
from tests.conftest import FIXED_NOW

ALL_RULES = [f"IO-AD-00{i}" for i in range(1, 9)]


@pytest.fixture(scope="module")
def demo():  # type: ignore[no-untyped-def]
    raw, scenarios = generate(now=FIXED_NOW)
    doc = CollectionDocument.model_validate(raw)
    norm = normalize(doc, FIXED_NOW)
    return raw, scenarios, norm, run_rules(norm.snapshot)


def test_every_rule_has_planted_scenarios_and_they_fire_exactly(demo) -> None:  # type: ignore[no-untyped-def]
    _, scenarios, _, drafts = demo
    fired: dict[str, set[str]] = defaultdict(set)
    for d in drafts:
        fired[d.rule_id].add(d.evidence["identity"]["sam_account_name"])
    for rule in ALL_RULES:
        assert scenarios.get(rule), f"no planted scenario for {rule}"
        assert fired[rule] == set(scenarios[rule]), f"{rule}: fired != planted"


def test_negative_controls_do_not_fire(demo) -> None:  # type: ignore[no-untyped-def]
    _, scenarios, _, drafts = demo
    fired = {(d.rule_id, d.evidence["identity"]["sam_account_name"]) for d in drafts}
    negatives = {k: v for k, v in scenarios.items() if k.endswith("-negative")}
    assert negatives
    for key, sams in negatives.items():
        rule = key.removesuffix("-negative")
        for sam in sams:
            assert (rule, sam) not in fired, f"negative control {sam} fired {rule}"


def test_generator_is_deterministic_and_clearly_synthetic(demo) -> None:  # type: ignore[no-untyped-def]
    raw, *_ = demo
    raw2, _ = generate(now=FIXED_NOW)
    assert json.dumps(raw, sort_keys=True) == json.dumps(raw2, sort_keys=True)
    assert raw["synthetic"] is True
    assert raw["environment"]["domain_dns_name"].endswith(".example")
    assert "SYNTHETIC" in raw["scope"]["description"]


def test_dataset_covers_required_population(demo) -> None:  # type: ignore[no-untyped-def]
    raw, _, norm, _ = demo
    users = raw["users"]
    assert len(users) >= 200
    assert any(u["enabled"] is False for u in users)
    assert len({u["department"] for u in users if u["department"]}) >= 8
    assert len(raw["computers"]) >= 50
    assert len(raw["organizational_units"]) >= 10
    assert norm.stats["unresolved_members"] == 0
    assert sum(1 for i in norm.snapshot.identities if i.is_privileged) >= 10


def test_history_drift_keeps_object_identity_stable() -> None:
    cur, _ = generate(now=FIXED_NOW)
    old, sc = generate(now=FIXED_NOW, history_extra=5)
    assert [u["object_guid"] for u in cur["users"]] == [u["object_guid"] for u in old["users"]]
    assert len(sc["history-drift"]) == 5


def test_no_secret_like_fields_in_dataset(demo) -> None:  # type: ignore[no-untyped-def]
    raw, *_ = demo
    blob = json.dumps(raw).lower()
    for forbidden in ("unicodepwd", "ntlm", "lmhash", 'password":', "dbcspwd", "supplementalcredentials"):
        assert forbidden not in blob


# ------------------------------------------------------------------------------------------- contract
def _minimal() -> dict:  # type: ignore[type-arg]
    return {
        "contract_version": "1.0",
        "collector": {"name": "test", "version": "1"},
        "collected_at": "2026-11-30T10:00:00Z",
        "environment": {"domain_dns_name": "corp.example"},
        "scope": {"base_dns": ["DC=corp,DC=example"]},
        "collected_attributes": {"user": ["enabled", "last_logon"], "computer": []},
        "users": [
            {
                "object_guid": "11111111-1111-4111-8111-111111111111",
                "distinguished_name": "CN=A,DC=corp,DC=example",
                "sam_account_name": "a",
                "enabled": True,
                "last_logon": None,
            }
        ],
    }


def test_contract_rejects_unknown_fields_such_as_secrets() -> None:
    doc = _minimal()
    doc["users"][0]["unicodePwd"] = "x"
    with pytest.raises(ValidationError):
        CollectionDocument.model_validate(doc)


def test_contract_rejects_unknown_collected_attribute() -> None:
    doc = _minimal()
    doc["collected_attributes"]["user"].append("password_hash")
    with pytest.raises(ValidationError):
        CollectionDocument.model_validate(doc)


@pytest.mark.parametrize(
    "path,value",
    [
        (("users", 0, "object_guid"), "not-a-guid"),
        (("users", 0, "sam_account_name"), "x" * 300),
        (("environment", "domain_dns_name"), "corp.example; DROP TABLE"),
        (("contract_version",), "2.0"),
    ],
)
def test_contract_field_validation(path, value) -> None:  # type: ignore[no-untyped-def]
    doc = copy.deepcopy(_minimal())
    target = doc
    for p in path[:-1]:
        target = target[p]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        CollectionDocument.model_validate(doc)


def test_attribute_state_semantics() -> None:
    collected = {"last_logon", "manager", "account_expires"}
    assert attr_state("last_logon", None, collected) == AttrState.NEVER
    assert attr_state("account_expires", "never", collected) == AttrState.NEVER
    assert attr_state("manager", None, collected) == AttrState.EMPTY
    assert attr_state("manager", "  ", collected) == AttrState.EMPTY
    assert attr_state("department", "IT", collected) == AttrState.NOT_COLLECTED
    assert attr_state("manager", "CN=x", collected) == AttrState.PRESENT


def test_normalisation_unknown_vs_never() -> None:
    norm = normalize(CollectionDocument.model_validate(_minimal()), FIXED_NOW)
    ident = norm.snapshot.identities[0]
    assert ident.state("last_logon") == AttrState.NEVER  # collected, null => never logged on
    assert ident.state("manager") == AttrState.NOT_COLLECTED  # not requested => unknown
    assert ident.manager_dn is None


def test_dn_parsing_handles_escaped_commas() -> None:
    dn = r"CN=Doe\, John,OU=Sales,DC=corp,DC=example"
    assert split_dn(dn)[0] == r"CN=Doe\, John"
    assert parent_dn(dn) == "OU=Sales,DC=corp,DC=example"


def test_unresolved_and_duplicate_members_are_counted() -> None:
    doc = _minimal()
    doc["users"].append(dict(doc["users"][0]))  # duplicate guid
    doc["groups"] = [
        {
            "object_guid": "22222222-2222-4222-8222-222222222222",
            "distinguished_name": "CN=G,DC=corp,DC=example",
            "sam_account_name": "G",
            "name": "G",
            "members": ["CN=A,DC=corp,DC=example", "CN=ForeignSP,DC=other,DC=example"],
        }
    ]
    norm = normalize(CollectionDocument.model_validate(doc), FIXED_NOW)
    assert norm.stats["duplicate_objects_skipped"] == 1
    assert norm.stats["unresolved_members"] == 1
    assert norm.stats["membership_edges"] == 1
