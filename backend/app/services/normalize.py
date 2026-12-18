"""Pure normalisation: CollectionDocument (contract v1) -> attribute-state-aware records + snapshot."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.detection.snapshot import DirectorySnapshot, GroupRecord, IdentityRecord
from app.domain import AttrState, ObjectType
from app.schemas.collection import CollectionDocument, ComputerRecord, UserRecord

# contract attribute -> attribute-state key used throughout the app
_NEVER_WHEN_NULL = {"last_logon", "account_expires"}  # AD: absent lastLogonTimestamp == never logged on


def split_dn(dn: str) -> list[str]:
    """Split a DN into RDNs, honouring backslash-escaped commas (e.g. CN=Doe\\, John,OU=...)."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in dn:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def parent_dn(dn: str) -> str | None:
    parts = split_dn(dn)
    return ",".join(parts[1:]) if len(parts) > 1 else None


def attr_state(name: str, value: Any, collected: set[str]) -> AttrState:
    if name not in collected:
        return AttrState.NOT_COLLECTED
    if value == "never":
        return AttrState.NEVER
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return AttrState.NEVER if name in _NEVER_WHEN_NULL else AttrState.EMPTY
    return AttrState.PRESENT


def _dt(value: datetime | str | None, state: AttrState) -> datetime | None:
    return value if state == AttrState.PRESENT and isinstance(value, datetime) else None


@dataclass
class NormalizedIdentity:
    record: IdentityRecord
    object_sid: str | None


@dataclass
class NormalizedComputer:
    object_guid: str
    object_sid: str | None
    distinguished_name: str
    name: str
    dns_hostname: str | None
    operating_system: str | None
    operating_system_version: str | None
    ou_dn: str | None
    enabled: bool | None
    last_logon_at: datetime | None
    attribute_status: dict[str, str]


@dataclass
class MembershipEdge:
    group_guid: str
    member_type: ObjectType
    member_guid: str
    member_dn: str
    member_name: str


@dataclass
class NormalizedCollection:
    snapshot: DirectorySnapshot
    identities: list[NormalizedIdentity]
    groups: list[GroupRecord]
    group_meta: dict[str, dict[str, Any]]
    computers: list[NormalizedComputer]
    ous: list[tuple[str, str, str | None]]
    edges: list[MembershipEdge]
    stats: dict[str, Any] = field(default_factory=dict)


def _identity(u: UserRecord, collected: set[str]) -> NormalizedIdentity:
    values: dict[str, Any] = {
        "enabled": u.enabled,
        "last_logon": u.last_logon,
        "password_last_set": u.password_last_set,
        "account_expires": u.account_expires,
        "when_created": u.when_created,
        "manager": u.manager,
        "owner": u.owner,
        "department": u.department,
        "title": u.title,
        "user_principal_name": u.user_principal_name,
        "display_name": u.display_name,
        "description": u.description,
        "admin_count": u.admin_count,
        "object_sid": u.object_sid,
    }
    states = {k: attr_state(k, v, collected) for k, v in values.items()}

    def present(key: str) -> Any:
        return values[key] if states[key] == AttrState.PRESENT else None

    rec = IdentityRecord(
        object_guid=u.object_guid.lower(),
        sam_account_name=u.sam_account_name,
        distinguished_name=u.distinguished_name,
        attr=states,
        user_principal_name=present("user_principal_name"),
        display_name=present("display_name"),
        ou_dn=parent_dn(u.distinguished_name),
        department=present("department"),
        title=present("title"),
        manager_dn=present("manager"),
        owner=present("owner"),
        description=present("description"),
        enabled=present("enabled"),
        admin_count=present("admin_count"),
        when_created=_dt(u.when_created, states["when_created"]),
        last_logon_at=_dt(u.last_logon, states["last_logon"]),
        password_last_set_at=_dt(u.password_last_set, states["password_last_set"]),
        account_expires_at=_dt(u.account_expires, states["account_expires"]),
    )
    return NormalizedIdentity(record=rec, object_sid=present("object_sid"))


def _computer(c: ComputerRecord, collected: set[str]) -> NormalizedComputer:
    values: dict[str, Any] = {
        "enabled": c.enabled,
        "last_logon": c.last_logon,
        "operating_system": c.operating_system,
        "operating_system_version": c.operating_system_version,
        "dns_hostname": c.dns_hostname,
        "object_sid": c.object_sid,
    }
    states = {k: attr_state(k, v, collected) for k, v in values.items()}

    def present(key: str) -> Any:
        return values[key] if states[key] == AttrState.PRESENT else None

    return NormalizedComputer(
        object_guid=c.object_guid.lower(),
        object_sid=present("object_sid"),
        distinguished_name=c.distinguished_name,
        name=c.name,
        dns_hostname=present("dns_hostname"),
        operating_system=present("operating_system"),
        operating_system_version=present("operating_system_version"),
        ou_dn=parent_dn(c.distinguished_name),
        enabled=present("enabled"),
        last_logon_at=_dt(c.last_logon, states["last_logon"]),
        attribute_status={k: s.value for k, s in states.items()},
    )


def normalize(doc: CollectionDocument, now: datetime) -> NormalizedCollection:
    user_attrs = set(doc.collected_attributes.user)
    comp_attrs = set(doc.collected_attributes.computer)

    identities: list[NormalizedIdentity] = []
    seen_guids: set[str] = set()
    duplicates = 0
    for u in doc.users:
        ni = _identity(u, user_attrs)
        if ni.record.object_guid in seen_guids:
            duplicates += 1
            continue
        seen_guids.add(ni.record.object_guid)
        identities.append(ni)

    computers: list[NormalizedComputer] = []
    for c in doc.computers:
        nc = _computer(c, comp_attrs)
        if nc.object_guid in seen_guids:
            duplicates += 1
            continue
        seen_guids.add(nc.object_guid)
        computers.append(nc)

    # DN -> (type, guid, name) for membership resolution
    dn_index: dict[str, tuple[ObjectType, str, str]] = {}
    for ni in identities:
        dn_index[ni.record.distinguished_name.lower()] = (
            ObjectType.USER,
            ni.record.object_guid,
            ni.record.sam_account_name,
        )
    for nc in computers:
        dn_index[nc.distinguished_name.lower()] = (ObjectType.COMPUTER, nc.object_guid, nc.name)
    groups: list[GroupRecord] = []
    group_meta: dict[str, dict[str, Any]] = {}
    for g in doc.groups:
        guid = g.object_guid.lower()
        if guid in seen_guids:
            duplicates += 1
            continue
        seen_guids.add(guid)
        dn_index[g.distinguished_name.lower()] = (ObjectType.GROUP, guid, g.name)
        groups.append(
            GroupRecord(
                object_guid=guid,
                sam_account_name=g.sam_account_name,
                name=g.name,
                distinguished_name=g.distinguished_name,
                object_sid=g.object_sid,
            )
        )
        group_meta[guid] = {
            "description": g.description,
            "group_scope": g.group_scope,
            "is_security": g.is_security,
            "ou_dn": parent_dn(g.distinguished_name),
        }

    edges: list[MembershipEdge] = []
    unresolved = 0
    memberships_collected = doc.collected_attributes.group_memberships
    if memberships_collected:
        by_guid = {gr.object_guid: gr for gr in groups}
        for g in doc.groups:
            gr = by_guid.get(g.object_guid.lower())
            if gr is None:
                continue
            for member_dn in dict.fromkeys(g.members):  # de-duplicate, keep order
                hit = dn_index.get(member_dn.lower())
                if hit is None:
                    unresolved += 1  # foreign security principal or out-of-scope object
                    continue
                mtype, mguid, mname = hit
                gr.member_guids.append(mguid)
                edges.append(MembershipEdge(gr.object_guid, mtype, mguid, member_dn, mname))

    ous = [(o.distinguished_name, o.name, parent_dn(o.distinguished_name)) for o in doc.organizational_units]

    snapshot = DirectorySnapshot(
        now=now,
        domain=doc.environment.domain_dns_name,
        identities=[ni.record for ni in identities],
        groups=groups,
        scope_base_dns=list(doc.scope.base_dns),
        memberships_collected=memberships_collected,
    ).resolve()

    stats = {
        "users": len(identities),
        "groups": len(groups),
        "computers": len(computers),
        "organizational_units": len(ous),
        "membership_edges": len(edges),
        "unresolved_members": unresolved,
        "duplicate_objects_skipped": duplicates,
    }
    return NormalizedCollection(snapshot, identities, groups, group_meta, computers, ous, edges, stats)
