"""Collection document — data contract v1 between a collector (or the demo generator) and the API.

Security properties enforced here:
* `extra="forbid"` everywhere: a collector cannot smuggle attributes outside the allow-list (e.g. secrets).
* Hard caps on string lengths and list sizes to bound memory/CPU per import.
* Attribute provenance: `collected_attributes` lists which optional attributes the collector requested.
  An attribute absent from that list is NOT_COLLECTED (unknown); `null` means collected-but-empty; the
  literal "never" is the directory's "never" sentinel.
"""

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

CONTRACT_VERSION = "1.0"
MAX_MEMBERSHIP_EDGES = 1_000_000

DN = Annotated[str, StringConstraints(min_length=3, max_length=1024, strip_whitespace=True)]
Name = Annotated[str, StringConstraints(min_length=1, max_length=256, strip_whitespace=True)]
OptText = Annotated[str, StringConstraints(max_length=1024, strip_whitespace=True)] | None
Guid = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F-]{32,36}$")]
Sid = Annotated[str, StringConstraints(pattern=r"^S-1-[0-9-]{1,120}$")]
TimestampValue = datetime | Literal["never"] | None

USER_OPTIONAL_ATTRIBUTES: frozenset[str] = frozenset(
    {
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
        "object_sid",
    }
)
COMPUTER_OPTIONAL_ATTRIBUTES: frozenset[str] = frozenset(
    {"enabled", "last_logon", "operating_system", "operating_system_version", "dns_hostname", "object_sid"}
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _utc(v: object) -> object:
    if isinstance(v, datetime) and v.tzinfo is None:
        return v.replace(tzinfo=UTC)
    return v


class CollectorInfo(_Strict):
    name: Name
    version: Annotated[str, StringConstraints(min_length=1, max_length=50)]


class EnvironmentInfo(_Strict):
    domain_dns_name: Annotated[
        str, StringConstraints(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9.-]+$")
    ]
    domain_sid: Sid | None = None
    forest_dns_name: Annotated[str, StringConstraints(max_length=255)] | None = None


class ScopeInfo(_Strict):
    base_dns: list[DN] = Field(min_length=1, max_length=50)
    description: Annotated[str, StringConstraints(max_length=500)] | None = None


class CollectedAttributes(_Strict):
    user: list[str] = Field(default_factory=list, max_length=64)
    computer: list[str] = Field(default_factory=list, max_length=64)
    group_memberships: bool = True

    @field_validator("user")
    @classmethod
    def _known_user_attrs(cls, v: list[str]) -> list[str]:
        unknown = set(v) - USER_OPTIONAL_ATTRIBUTES
        if unknown:
            raise ValueError(f"unknown user attributes: {sorted(unknown)}")
        return v

    @field_validator("computer")
    @classmethod
    def _known_computer_attrs(cls, v: list[str]) -> list[str]:
        unknown = set(v) - COMPUTER_OPTIONAL_ATTRIBUTES
        if unknown:
            raise ValueError(f"unknown computer attributes: {sorted(unknown)}")
        return v


class OURecord(_Strict):
    distinguished_name: DN
    name: Name


class UserRecord(_Strict):
    object_guid: Guid
    object_sid: Sid | None = None
    distinguished_name: DN
    sam_account_name: Name
    user_principal_name: Annotated[str, StringConstraints(max_length=320)] | None = None
    display_name: Annotated[str, StringConstraints(max_length=256)] | None = None
    department: Annotated[str, StringConstraints(max_length=256)] | None = None
    title: Annotated[str, StringConstraints(max_length=256)] | None = None
    manager: DN | None = None
    owner: Annotated[str, StringConstraints(max_length=256)] | None = None
    description: OptText = None
    enabled: bool | None = None
    admin_count: bool | None = None
    when_created: datetime | None = None
    last_logon: TimestampValue = None
    password_last_set: TimestampValue = None
    account_expires: TimestampValue = None

    _tz = field_validator("when_created", "last_logon", "password_last_set", "account_expires", mode="after")(
        _utc
    )


class GroupRecord(_Strict):
    object_guid: Guid
    object_sid: Sid | None = None
    distinguished_name: DN
    sam_account_name: Name
    name: Name
    description: OptText = None
    group_scope: Literal["domain_local", "global", "universal", "builtin"] | None = None
    is_security: bool | None = None
    members: list[DN] = Field(default_factory=list, max_length=100_000)


class ComputerRecord(_Strict):
    object_guid: Guid
    object_sid: Sid | None = None
    distinguished_name: DN
    name: Name
    dns_hostname: Annotated[str, StringConstraints(max_length=512)] | None = None
    operating_system: Annotated[str, StringConstraints(max_length=256)] | None = None
    operating_system_version: Annotated[str, StringConstraints(max_length=128)] | None = None
    enabled: bool | None = None
    last_logon: TimestampValue = None

    _tz = field_validator("last_logon", mode="after")(_utc)


class CollectionDocument(_Strict):
    contract_version: Literal["1.0"]
    collector: CollectorInfo
    collected_at: datetime
    synthetic: bool = False
    environment: EnvironmentInfo
    scope: ScopeInfo
    collected_attributes: CollectedAttributes
    organizational_units: list[OURecord] = Field(default_factory=list, max_length=50_000)
    users: list[UserRecord] = Field(max_length=200_000)
    groups: list[GroupRecord] = Field(default_factory=list, max_length=100_000)
    computers: list[ComputerRecord] = Field(default_factory=list, max_length=200_000)

    _tz = field_validator("collected_at", mode="after")(_utc)

    @model_validator(mode="after")
    def _aggregate_limits(self) -> "CollectionDocument":
        edges = sum(len(g.members) for g in self.groups)
        if edges > MAX_MEMBERSHIP_EDGES:
            raise ValueError(f"too many membership edges ({edges} > {MAX_MEMBERSHIP_EDGES})")
        return self
