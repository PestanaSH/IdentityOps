"""Account hygiene rules: inactivity, stale activity signals, expired-but-enabled accounts."""

from typing import Any

from app.detection.rules.base import Rule, attr_value, days_between, privileged_adjustment
from app.detection.scoring import Adjustment
from app.detection.snapshot import DirectorySnapshot, FindingDraft, IdentityRecord
from app.domain import AttrState, Confidence, RiskCategory, Severity


def _is_enabled(i: IdentityRecord) -> bool:
    """True only when the collector positively reported the account as enabled."""
    return i.state("enabled") == AttrState.PRESENT and i.enabled is True


class InactiveEnabledAccount(Rule):
    rule_id = "IO-AD-001"
    version = "1.0.0"
    name = "Inactive enabled user account"
    category = RiskCategory.ACCOUNT_HYGIENE
    default_severity = Severity.MEDIUM
    description = (
        "Enabled user account with no recorded logon for at least `inactive_days` days, or that has "
        "never logged on and was created more than `new_account_grace_days` days ago."
    )
    rationale = (
        "Unused but enabled accounts expand the attack surface: nobody notices if they are misused. "
        "Inactivity alone does NOT indicate compromise."
    )
    recommendation = (
        "Confirm with the account owner or the user's manager whether the account is still required. "
        "If not, disable it through your joiner-mover-leaver process. If it is a service account, record "
        "its owner and purpose. IdentityOps does not change the directory."
    )
    default_parameters = {"inactive_days": 180, "new_account_grace_days": 30}

    def material(self, evidence: dict[str, Any]) -> Any:
        return "never_logged_on" if "days_since_last_logon" not in evidence else "inactive"

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        inactive_days: int = self.parameters["inactive_days"]
        grace: int = self.parameters["new_account_grace_days"]
        for i in snapshot.identities:
            if not _is_enabled(i):
                continue
            logon_state = i.state("last_logon")
            evidence: dict[str, Any] = {
                "last_logon": attr_value(i, "last_logon", i.last_logon_at),
                "when_created": attr_value(i, "when_created", i.when_created),
                "assessment_time": snapshot.now.isoformat(),
            }
            if logon_state == AttrState.PRESENT and i.last_logon_at is not None:
                days = days_between(snapshot.now, i.last_logon_at)
                if days < inactive_days:
                    continue
                evidence["days_since_last_logon"] = days
                out.append(
                    self.finding(
                        i,
                        title=f"Enabled account inactive for {days} days",
                        description=(
                            f"The account is enabled but its last replicated logon was {days} days ago "
                            f"(threshold: {inactive_days})."
                        ),
                        evidence=evidence,
                        confidence=Confidence.HIGH,
                        adjustments=privileged_adjustment(i),
                    )
                )
            elif logon_state == AttrState.NEVER:
                created_state = i.state("when_created")
                if created_state == AttrState.PRESENT and i.when_created is not None:
                    age = days_between(snapshot.now, i.when_created)
                    if age < grace:
                        continue
                    evidence["account_age_days"] = age
                    confidence = Confidence.MEDIUM
                    detail = f"was created {age} days ago and has never logged on"
                else:
                    confidence = Confidence.LOW
                    detail = "has never logged on; its creation date is unknown"
                out.append(
                    self.finding(
                        i,
                        title="Enabled account has never logged on",
                        description=f"The account is enabled, {detail}.",
                        evidence=evidence,
                        confidence=confidence,
                        adjustments=privileged_adjustment(i),
                    )
                )
            # NOT_COLLECTED / EMPTY: logon data unknown -> no finding
        return out


class StaleActivitySignals(Rule):
    rule_id = "IO-AD-002"
    version = "1.0.0"
    name = "Enabled account with stale activity signals"
    category = RiskCategory.ACCOUNT_HYGIENE
    default_severity = Severity.LOW
    description = (
        "Enabled account that is not yet inactive (see IO-AD-001) but shows early staleness signals: "
        "last logon between `stale_logon_days` and `inactive_days` days ago, and/or a password not "
        "changed for more than `password_max_age_days` days."
    )
    rationale = (
        "Accounts drifting towards disuse, or with long-lived passwords, are candidates for review "
        "before they become dormant. These are signals, not proof of misuse."
    )
    recommendation = (
        "Verify the account is still in active use and that its password age complies with your policy. "
        "Long-lived passwords are typical for service accounts: confirm the owner and consider gMSA."
    )
    default_parameters = {"stale_logon_days": 90, "inactive_days": 180, "password_max_age_days": 365}

    def material(self, evidence: dict[str, Any]) -> Any:
        return sorted(s["signal"] for s in evidence.get("signals", []))

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        p = self.parameters
        for i in snapshot.identities:
            if not _is_enabled(i):
                continue
            logon_state = i.state("last_logon")
            if logon_state == AttrState.NEVER:
                continue  # handled by IO-AD-001
            signals: list[dict[str, Any]] = []
            if logon_state == AttrState.PRESENT and i.last_logon_at is not None:
                days = days_between(snapshot.now, i.last_logon_at)
                if days >= p["inactive_days"]:
                    continue  # handled by IO-AD-001
                if days >= p["stale_logon_days"]:
                    signals.append({"signal": "logon_approaching_inactivity", "days_since_last_logon": days})
            pwd_state = i.state("password_last_set")
            if pwd_state == AttrState.PRESENT and i.password_last_set_at is not None:
                age = days_between(snapshot.now, i.password_last_set_at)
                if age > p["password_max_age_days"]:
                    signals.append({"signal": "password_not_changed", "password_age_days": age})
            if not signals:
                continue
            unknown = [
                a
                for a, s in (("last_logon", logon_state), ("password_last_set", pwd_state))
                if s == AttrState.NOT_COLLECTED
            ]
            confidence = Confidence.MEDIUM if unknown else Confidence.HIGH
            names = ", ".join(s["signal"].replace("_", " ") for s in signals)
            out.append(
                self.finding(
                    i,
                    title=f"Stale activity signals: {names}",
                    description=f"The account is enabled and shows {len(signals)} staleness signal(s).",
                    evidence={
                        "signals": signals,
                        "last_logon": attr_value(i, "last_logon", i.last_logon_at),
                        "password_last_set": attr_value(i, "password_last_set", i.password_last_set_at),
                        "attributes_not_collected": unknown,
                    },
                    confidence=confidence,
                    adjustments=privileged_adjustment(i),
                )
            )
        return out


class ExpiredButEnabledAccount(Rule):
    rule_id = "IO-AD-006"
    version = "1.0.0"
    name = "Enabled account past its expiration date"
    category = RiskCategory.ACCOUNT_HYGIENE
    default_severity = Severity.MEDIUM
    description = "Account whose `accountExpires` date is in the past but which is still enabled."
    rationale = (
        "AD blocks authentication for expired accounts, but an enabled expired account shows a gap in "
        "the leaver process: extending the expiry date silently restores all of its access."
    )
    recommendation = (
        "Confirm whether the person or contract has ended. If so, disable the account and remove its "
        "group memberships according to your deprovisioning procedure."
    )

    def evaluate(self, snapshot: DirectorySnapshot) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for i in snapshot.identities:
            if not _is_enabled(i):
                continue
            if i.state("account_expires") != AttrState.PRESENT or i.account_expires_at is None:
                continue  # never / not collected -> nothing to assess
            if i.account_expires_at >= snapshot.now:
                continue
            days = days_between(snapshot.now, i.account_expires_at)
            adjustments: list[Adjustment] = privileged_adjustment(i)
            out.append(
                self.finding(
                    i,
                    title=f"Account expired {days} days ago but is still enabled",
                    description=(
                        f"accountExpires was {i.account_expires_at.date().isoformat()}; the account "
                        "remains enabled."
                    ),
                    evidence={
                        "account_expires": attr_value(i, "account_expires", i.account_expires_at),
                        "days_since_expiry": days,
                    },
                    confidence=Confidence.HIGH,
                    adjustments=adjustments,
                )
            )
        return out
