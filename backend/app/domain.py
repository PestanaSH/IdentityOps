"""Domain vocabulary shared by the API, persistence and detection layers."""

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


ROLE_RANK: dict[Role, int] = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


SEVERITY_ORDER: list[Severity] = [
    Severity.INFORMATIONAL,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    OPEN = "open"
    UNDER_INVESTIGATION = "under_investigation"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"


class RiskCategory(StrEnum):
    ACCOUNT_HYGIENE = "account_hygiene"
    PRIVILEGED_ACCESS = "privileged_access"
    GOVERNANCE = "governance"
    ACCESS_SPRAWL = "access_sprawl"
    DATA_QUALITY = "data_quality"


class AssessmentSource(StrEnum):
    DEMO = "demo"
    IMPORT = "import"


class AssessmentStatus(StrEnum):
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class AttrState(StrEnum):
    """Provenance of an attribute value on a directory object.

    present        - collected and has a value
    empty          - collected, attribute is empty/unset in the directory
    never          - collected, directory sentinel meaning "never" (e.g. accountExpires=never,
                     lastLogonTimestamp absent because the account never logged on)
    not_collected  - the collector did not request/receive this attribute; the value is UNKNOWN
    """

    PRESENT = "present"
    EMPTY = "empty"
    NEVER = "never"
    NOT_COLLECTED = "not_collected"


class ObjectType(StrEnum):
    USER = "user"
    GROUP = "group"
    COMPUTER = "computer"
