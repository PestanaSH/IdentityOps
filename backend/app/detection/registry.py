"""Ordered catalogue of detection rules. The ruleset version changes whenever any rule version changes."""

from app.detection.rules.base import Rule
from app.detection.rules.governance import (
    ExcessiveGroupMemberships,
    MetadataInconsistencies,
    MissingManagerOrOwner,
)
from app.detection.rules.hygiene import (
    ExpiredButEnabledAccount,
    InactiveEnabledAccount,
    StaleActivitySignals,
)
from app.detection.rules.privilege import PrivilegedAccountWithoutOwner, PrivilegedGroupMembership

RULESET_VERSION = "2026.12.1"

RULE_CLASSES: tuple[type[Rule], ...] = (
    InactiveEnabledAccount,
    StaleActivitySignals,
    PrivilegedGroupMembership,
    PrivilegedAccountWithoutOwner,
    MissingManagerOrOwner,
    ExpiredButEnabledAccount,
    ExcessiveGroupMemberships,
    MetadataInconsistencies,
)


def build_rules() -> list[Rule]:
    return [cls() for cls in RULE_CLASSES]
