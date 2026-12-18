"""Governance, access-sprawl and data-quality rules."""

from statistics import median
from typing import Any

from app.detection.rules.base import Rule, attr_value, privileged_adjustment
from app.detection.scoring import Adjustment
from app.detection.snapshot import DirectorySnapshot, FindingDraft, IdentityRecord
from app.domain import AttrState, Confidence, RiskCategory, Severity


def _enabled(i: IdentityRecord) -> bool:
    return i.state("enabled") == AttrState.PRESENT and i.enabled is True


class MissingManagerOrOwner(Rule):
    rule_id = "IO-AD-005"
    version = "1.0.0"
    name = "Missing manager or ownership information"
    category = RiskCategory.GOVERNANCE
    default_severity = Severity.LOW
    description = (
        "Enabled, non-privileged account whose `manager` attribute was collected and is empty, and that "
        "has no recorded owner. Privileged accounts are covered by IO-AD-004."
    )
    rationale = (
        "Without a manager or owner, access reviews and leaver processes have nobody to ask, so stale "
        "access persists."
    )
    recommendation = (
        "Populate the manager (or owner, for non-personal accounts) from the HR system or CMDB, or "
        "confirm the account is no longer needed."
    )

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for i in snapshot.identities:
            if not _enabled(i) or i.is_privileged:
                continue
            if i.state("manager") != AttrState.EMPTY or i.state("owner") == AttrState.PRESENT:
                continue
            dept_state = i.state("department")
            out.append(
                self.finding(
                    i,
                    title="No manager or owner recorded",
                    description="The account is enabled and has no manager or owner attribute.",
                    evidence={
                        "manager": attr_value(i, "manager", i.manager_dn),
                        "owner": attr_value(i, "owner", i.owner),
                        "department": attr_value(i, "department", i.department),
                        "department_also_missing": dept_state == AttrState.EMPTY,
                    },
                    confidence=Confidence.HIGH,
                )
            )
        return out


class ExcessiveGroupMemberships(Rule):
    rule_id = "IO-AD-007"
    version = "1.0.0"
    name = "Potentially excessive group memberships"
    category = RiskCategory.ACCESS_SPRAWL
    default_severity = Severity.LOW
    description = (
        "Non-disabled account with at least `direct_threshold` direct or `effective_threshold` effective "
        "(including nested) group memberships. The department median is shown for context."
    )
    rationale = (
        "Accumulated group memberships ('privilege creep') usually come from role changes without access "
        "removal. The thresholds are heuristics and should be tuned per environment."
    )
    recommendation = (
        "Review the memberships with the user's manager and remove those not required by the current role. "
        "Compare with peers in the same department."
    )
    default_parameters = {"direct_threshold": 25, "effective_threshold": 50}

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        if not snapshot.memberships_collected:
            return []
        p = self.parameters
        by_dept: dict[str, list[int]] = {}
        for i in snapshot.identities:
            if _enabled(i) and i.department:
                by_dept.setdefault(i.department, []).append(len(i.direct_groups))
        out: list[FindingDraft] = []
        for i in snapshot.identities:
            if i.state("enabled") == AttrState.PRESENT and i.enabled is False:
                continue
            direct, effective = len(i.direct_groups), len(i.effective_groups)
            if direct < p["direct_threshold"] and effective < p["effective_threshold"]:
                continue
            adjustments: list[Adjustment] = []
            if direct >= 2 * p["direct_threshold"]:
                adjustments.append(Adjustment(1, "Direct memberships are at least twice the threshold"))
            peers = by_dept.get(i.department or "", [])
            dept_median = median(peers) if len(peers) >= 3 else None
            evidence: dict[str, Any] = {
                "direct_group_count": direct,
                "effective_group_count": effective,
                "department": i.department,
                "department_median_direct_groups": dept_median,
                "department_peer_count": len(peers),
                "sample_direct_groups": sorted(
                    g.name for gid in i.direct_groups[:15] if (g := snapshot.group(gid)) is not None
                ),
            }
            out.append(
                self.finding(
                    i,
                    title=f"{direct} direct / {effective} effective group memberships",
                    description=(
                        f"The account has {direct} direct and {effective} effective group memberships "
                        f"(thresholds {p['direct_threshold']} / {p['effective_threshold']})."
                    ),
                    evidence=evidence,
                    confidence=Confidence.MEDIUM,
                    adjustments=adjustments,
                )
            )
        return out


class MetadataInconsistencies(Rule):
    rule_id = "IO-AD-008"
    version = "1.0.0"
    name = "Suspicious inconsistencies in account metadata"
    category = RiskCategory.DATA_QUALITY
    default_severity = Severity.LOW
    description = (
        "Account whose collected attributes contradict each other or the directory structure: enabled "
        "account in a deprovisioning OU, manager that is disabled or missing, timestamps out of order, "
        "expiry before creation, or an enabled account without a UPN."
    )
    rationale = (
        "Contradictory metadata usually reveals a broken lifecycle step (e.g. a leaver moved to a "
        "'Disabled' OU but never disabled) and makes other controls unreliable."
    )
    recommendation = (
        "Investigate each inconsistency listed in the evidence and correct the lifecycle step that "
        "produced it. These are data-quality issues, not indicators of compromise."
    )
    default_parameters = {
        "deprovisioning_ou_keywords": ["disabled", "leavers", "terminated", "former", "deprovision"],
        "clock_skew_tolerance_days": 1,
    }

    def material(self, evidence: dict[str, Any]) -> Any:
        return sorted(c["check"] for c in evidence.get("inconsistencies", []))

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        keywords = [k.lower() for k in self.parameters["deprovisioning_ou_keywords"]]
        tol = self.parameters["clock_skew_tolerance_days"]
        for i in snapshot.identities:
            checks = self._checks(i, snapshot, keywords, tol)
            if not checks:
                continue
            out.append(
                self.finding(
                    i,
                    title=f"{len(checks)} metadata inconsistenc{'y' if len(checks) == 1 else 'ies'}",
                    description="; ".join(c["detail"] for c in checks),
                    evidence={"inconsistencies": checks},
                    confidence=Confidence.HIGH,
                    adjustments=privileged_adjustment(i),
                )
            )
        return out

    @staticmethod
    def _checks(
        i: IdentityRecord, snap: DirectorySnapshot, keywords: list[str], tol: int
    ) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []
        enabled = _enabled(i)
        if enabled and i.ou_dn:
            ou_names = [
                part.split("=", 1)[1].lower()
                for part in i.ou_dn.split(",")
                if part.strip().upper().startswith("OU=") and "=" in part
            ]
            hit = next((k for k in keywords if any(k in name for name in ou_names)), None)
            if hit:
                checks.append(
                    {
                        "check": "enabled_in_deprovisioning_ou",
                        "detail": f"Enabled account is located in a deprovisioning OU ({i.ou_dn})",
                        "ou_dn": i.ou_dn,
                    }
                )
        if enabled and i.state("manager") == AttrState.PRESENT and i.manager_dn:
            mgr = snap.identity_by_dn(i.manager_dn)
            if mgr is None and snap.in_scope(i.manager_dn):
                checks.append(
                    {
                        "check": "manager_not_found",
                        "detail": "Manager DN does not resolve to any account in the collected scope",
                        "manager_dn": i.manager_dn,
                    }
                )
            elif mgr is not None and mgr.state("enabled") == AttrState.PRESENT and mgr.enabled is False:
                checks.append(
                    {
                        "check": "manager_disabled",
                        "detail": f"Manager account '{mgr.sam_account_name}' is disabled",
                        "manager_dn": i.manager_dn,
                    }
                )
        created = i.when_created if i.state("when_created") == AttrState.PRESENT else None
        if (
            created
            and i.state("last_logon") == AttrState.PRESENT
            and i.last_logon_at
            and (created - i.last_logon_at).days > tol
        ):
            checks.append(
                {
                    "check": "logon_before_creation",
                    "detail": "Last logon is earlier than the account creation date",
                    "when_created": created.isoformat(),
                    "last_logon": i.last_logon_at.isoformat(),
                }
            )
        for attr, val in (("password_last_set", i.password_last_set_at), ("when_created", created)):
            if val and i.state(attr) == AttrState.PRESENT and (val - snap.now).days > tol:
                checks.append(
                    {
                        "check": f"{attr}_in_future",
                        "detail": f"{attr} is in the future ({val.isoformat()})",
                    }
                )
        if (
            created
            and i.state("account_expires") == AttrState.PRESENT
            and i.account_expires_at
            and i.account_expires_at < created
        ):
            checks.append(
                {
                    "check": "expiry_before_creation",
                    "detail": "Account expiration date precedes the creation date",
                    "account_expires": i.account_expires_at.isoformat(),
                    "when_created": created.isoformat(),
                }
            )
        if enabled and i.state("user_principal_name") == AttrState.EMPTY:
            checks.append(
                {
                    "check": "enabled_without_upn",
                    "detail": "Enabled account has no userPrincipalName",
                }
            )
        return checks
