"""Catalogue of privileged Active Directory groups.

Matching prefers well-known SIDs / RIDs because group *names* are localised (e.g. "Administradores")
and can be renamed. Name matching is a fallback, and findings produced from a name match carry lower
confidence.

References: Microsoft "Appendix B: Privileged Accounts and Groups in Active Directory" and the
well-known SID list (MS-DTYP 2.4.2.4).
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PrivilegedGroupDef:
    name: str
    tier: str  # "tier0": direct control of the domain/forest; "operator": can escalate to tier0
    builtin_sid: str | None = None  # full SID for BUILTIN groups
    domain_rid: int | None = None  # RID appended to the domain SID


PRIVILEGED_GROUPS: tuple[PrivilegedGroupDef, ...] = (
    PrivilegedGroupDef("Domain Admins", "tier0", domain_rid=512),
    PrivilegedGroupDef("Enterprise Admins", "tier0", domain_rid=519),
    PrivilegedGroupDef("Schema Admins", "tier0", domain_rid=518),
    PrivilegedGroupDef("Administrators", "tier0", builtin_sid="S-1-5-32-544"),
    PrivilegedGroupDef("Group Policy Creator Owners", "tier0", domain_rid=520),
    PrivilegedGroupDef("Key Admins", "tier0", domain_rid=526),
    PrivilegedGroupDef("Enterprise Key Admins", "tier0", domain_rid=527),
    PrivilegedGroupDef("Account Operators", "operator", builtin_sid="S-1-5-32-548"),
    PrivilegedGroupDef("Server Operators", "operator", builtin_sid="S-1-5-32-549"),
    PrivilegedGroupDef("Print Operators", "operator", builtin_sid="S-1-5-32-550"),
    PrivilegedGroupDef("Backup Operators", "operator", builtin_sid="S-1-5-32-551"),
    PrivilegedGroupDef("DnsAdmins", "operator"),  # no fixed RID; name match only
)

_BY_BUILTIN_SID = {g.builtin_sid.upper(): g for g in PRIVILEGED_GROUPS if g.builtin_sid}
_BY_RID = {g.domain_rid: g for g in PRIVILEGED_GROUPS if g.domain_rid is not None}
_BY_NAME = {g.name.lower(): g for g in PRIVILEGED_GROUPS}


def _lookup(sid: str | None, sam_account_name: str) -> tuple[PrivilegedGroupDef, str, str] | None:
    """Return (definition, matched_by, reason) for a catalogue group, preferring SID over name."""
    if sid:
        sid_u = sid.strip().upper()
        if sid_u in _BY_BUILTIN_SID:
            d = _BY_BUILTIN_SID[sid_u]
            return d, "sid", f"Well-known SID {sid_u} ({d.name})"
        if sid_u.startswith("S-1-5-21-"):
            try:
                rid = int(sid_u.rsplit("-", 1)[1])
            except ValueError:
                rid = -1
            if rid in _BY_RID:
                d = _BY_RID[rid]
                return d, "sid", f"Well-known RID {rid} ({d.name})"
    d_name = _BY_NAME.get(sam_account_name.strip().lower())
    if d_name:
        return d_name, "name", f"Group name matches '{d_name.name}' (no SID match)"
    return None


def classify_group(sid: str | None, sam_account_name: str) -> tuple[str | None, str | None, str | None]:
    """Return (tier, matched_by, reason) or (None, None, None) if the group is not in the catalogue."""
    hit = _lookup(sid, sam_account_name)
    if hit is None:
        return None, None, None
    d, matched_by, reason = hit
    return d.tier, matched_by, reason


def catalogue_rank(sid: str | None, sam_account_name: str) -> int:
    """Position in PRIVILEGED_GROUPS (most significant first); 99 if not a catalogue group."""
    hit = _lookup(sid, sam_account_name)
    return PRIVILEGED_GROUPS.index(hit[0]) if hit else 99
