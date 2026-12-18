import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, ClassVar

from app.detection.scoring import Adjustment, compute
from app.detection.snapshot import DirectorySnapshot, FindingDraft, IdentityRecord
from app.domain import AttrState, Confidence, ObjectType, RiskCategory, Severity


class Rule(ABC):
    rule_id: ClassVar[str]
    version: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[RiskCategory]
    default_severity: ClassVar[Severity]
    description: ClassVar[str]
    rationale: ClassVar[str]
    recommendation: ClassVar[str]
    default_parameters: ClassVar[dict[str, Any]] = {}

    def __init__(self, parameters: dict[str, Any] | None = None) -> None:
        self.parameters = {**self.default_parameters, **(parameters or {})}

    def material(self, evidence: dict[str, Any]) -> Any:
        """Rule-specific facts that must stay identical for an accepted risk to carry over. Override."""
        return None

    @abstractmethod
    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]: ...

    # ------------------------------------------------------------------ helpers
    def finding(
        self,
        identity: IdentityRecord,
        *,
        title: str,
        description: str,
        evidence: dict[str, Any],
        confidence: Confidence,
        adjustments: list[Adjustment] | None = None,
        base: Severity | None = None,
    ) -> FindingDraft:
        severity, score, breakdown = compute(base or self.default_severity, adjustments or [], confidence)
        material = {
            "rule_version": self.version,
            "severity": severity.value,
            "facts": self.material(evidence),
        }
        digest = hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()
        evidence = {
            "identity": identity_evidence(identity),
            **evidence,
            "rule_parameters": self.parameters,
        }
        return FindingDraft(
            rule_id=self.rule_id,
            rule_version=self.version,
            object_type=ObjectType.USER,
            object_guid=identity.object_guid,
            object_label=identity.label,
            category=self.category,
            severity=severity,
            confidence=confidence,
            score=score,
            title=title,
            description=description,
            evidence=evidence,
            score_breakdown=breakdown,
            recommendation=self.recommendation,
            material_digest=digest,
        )


def privileged_adjustment(identity: IdentityRecord) -> list[Adjustment]:
    if identity.is_privileged:
        groups = ", ".join(p.name for p in identity.privileged_groups)
        return [Adjustment(1, f"Account holds privileged group membership ({groups})")]
    return []


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def days_between(later: datetime, earlier: datetime) -> int:
    return (later - earlier).days


def identity_evidence(i: IdentityRecord) -> dict[str, Any]:
    """The attribute values (and their provenance) every finding carries, as collected."""
    return {
        "sam_account_name": i.sam_account_name,
        "distinguished_name": i.distinguished_name,
        "enabled": i.enabled,
        "enabled_state": i.state("enabled").value,
        "privileged": i.is_privileged,
    }


def attr_value(i: IdentityRecord, name: str, value: Any) -> dict[str, Any]:
    state = i.state(name)
    if isinstance(value, datetime):
        value = value.isoformat()
    return {"value": value if state == AttrState.PRESENT else None, "state": state.value}
