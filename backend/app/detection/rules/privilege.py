"""Privileged access rules."""

from typing import Any

from app.detection.rules.base import Rule, attr_value
from app.detection.scoring import Adjustment
from app.detection.snapshot import DirectorySnapshot, FindingDraft
from app.domain import AttrState, Confidence, RiskCategory, Severity


class PrivilegedGroupMembership(Rule):
    rule_id = "IO-AD-003"
    version = "1.0.0"
    name = "Privileged group membership"
    category = RiskCategory.PRIVILEGED_ACCESS
    default_severity = Severity.HIGH
    description = (
        "User account that is a direct or nested member of a privileged AD group (Domain/Enterprise/"
        "Schema Admins, BUILTIN\\Administrators, operator groups, ...)."
    )
    rationale = (
        "Privileged memberships are the highest-impact identity exposure. Each one should be known, "
        "justified, owned and reviewed. Nested memberships are often invisible in day-to-day "
        "administration."
    )
    recommendation = (
        "Validate that the membership is required and approved. Prefer dedicated admin accounts, "
        "remove nested paths that grant unintended privilege, and include the account in periodic "
        "privileged-access reviews."
    )

    def material(self, evidence: dict[str, Any]) -> Any:
        # Any new privileged group (even at the same severity) invalidates an earlier acceptance.
        return sorted((g["group_guid"], g["tier"]) for g in evidence.get("privileged_groups", []))

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for i in snapshot.identities:
            if not i.privileged_groups:
                continue
            base = Severity.HIGH if i.is_tier0 else Severity.MEDIUM
            adjustments: list[Adjustment] = []
            enabled_state = i.state("enabled")
            if enabled_state == AttrState.PRESENT and i.enabled is False:
                adjustments.append(
                    Adjustment(-2, "Account is disabled: membership is dormant but should still be removed")
                )
            nested = [p for p in i.privileged_groups if p.via == "nested"]
            name_only = any(p.matched_by == "name" for p in i.privileged_groups)
            if enabled_state != AttrState.PRESENT or name_only:
                confidence = Confidence.MEDIUM
            else:
                confidence = Confidence.HIGH
            first = i.privileged_groups[0].name
            more = len(i.privileged_groups) - 1
            title = f"Member of privileged group {first}" + (f" (+{more} more)" if more else "")
            out.append(
                self.finding(
                    i,
                    title=title,
                    description=(
                        f"The account is a member of {len(i.privileged_groups)} privileged group(s)"
                        + (f", {len(nested)} of them only through nesting." if nested else ".")
                    ),
                    evidence={
                        "privileged_groups": [p.as_dict() for p in i.privileged_groups],
                        "tier0": i.is_tier0,
                        "matched_by_name_only": name_only,
                    },
                    confidence=confidence,
                    adjustments=adjustments,
                    base=base,
                )
            )
        return out


class PrivilegedAccountWithoutOwner(Rule):
    rule_id = "IO-AD-004"
    version = "1.0.0"
    name = "Privileged account without an identified owner"
    category = RiskCategory.PRIVILEGED_ACCESS
    default_severity = Severity.HIGH
    description = (
        "Privileged, non-disabled account for which both `manager` and `owner` were collected and are empty."
    )
    rationale = (
        "Privileged accounts with no accountable person cannot be reviewed, recertified or "
        "deprovisioned reliably, and are a classic sign of orphaned admin or service accounts."
    )
    recommendation = (
        "Identify and record an accountable owner (manager or owner attribute / CMDB). If no owner can be "
        "found, treat the account as orphaned and plan its removal from privileged groups."
    )

    def material(self, evidence: dict[str, Any]) -> Any:
        return sorted(evidence.get("privileged_groups", []))

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for i in snapshot.identities:
            if not i.is_privileged:
                continue
            if i.state("enabled") == AttrState.PRESENT and i.enabled is False:
                continue
            m_state, o_state = i.state("manager"), i.state("owner")
            if AttrState.PRESENT in (m_state, o_state):
                continue
            if AttrState.NOT_COLLECTED in (m_state, o_state):
                continue  # ownership unknown -> do not assert it is missing
            adjustments = []
            if i.is_tier0 and i.state("enabled") == AttrState.PRESENT:
                adjustments.append(Adjustment(1, "Enabled Tier 0 account (domain-level control)"))
            confidence = Confidence.HIGH if i.state("enabled") == AttrState.PRESENT else Confidence.MEDIUM
            out.append(
                self.finding(
                    i,
                    title="Privileged account has no identified owner",
                    description="Neither a manager nor an owner is recorded for this privileged account.",
                    evidence={
                        "manager": attr_value(i, "manager", i.manager_dn),
                        "owner": attr_value(i, "owner", i.owner),
                        "privileged_groups": [p.name for p in i.privileged_groups],
                        "tier0": i.is_tier0,
                    },
                    confidence=confidence,
                    adjustments=adjustments,
                )
            )
        return out
