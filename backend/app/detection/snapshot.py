"""In-memory, I/O-free view of one directory collection, consumed by detection rules."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.detection.limits import check_deadline
from app.domain import AttrState, Confidence, ObjectType, RiskCategory, Severity

MAX_NESTING_DEPTH = 32  # deeper group nesting is rejected at ingestion (and matches the API closure CTE)
WORK_BUDGET = 20_000_000  # upper bound on closure work per snapshot (defence against crafted graphs)


class GraphLimitError(ValueError):
    """The membership graph exceeds the supported nesting depth or processing budget."""


@dataclass(slots=True)
class PrivilegedGroupRef:
    group_guid: str
    name: str
    tier: str  # "tier0" | "operator"
    matched_by: str  # "sid" | "name"
    via: str  # "direct" | "nested"
    path: list[str]  # group names from the user's direct group up to the privileged group

    def as_dict(self) -> dict[str, Any]:
        return {
            "group_guid": self.group_guid,
            "name": self.name,
            "tier": self.tier,
            "matched_by": self.matched_by,
            "via": self.via,
            "path": self.path,
        }


@dataclass(slots=True)
class IdentityRecord:
    object_guid: str
    sam_account_name: str
    distinguished_name: str
    attr: dict[str, AttrState]
    user_principal_name: str | None = None
    display_name: str | None = None
    ou_dn: str | None = None
    department: str | None = None
    title: str | None = None
    manager_dn: str | None = None
    owner: str | None = None
    description: str | None = None
    enabled: bool | None = None
    admin_count: bool | None = None
    when_created: datetime | None = None
    last_logon_at: datetime | None = None
    password_last_set_at: datetime | None = None
    account_expires_at: datetime | None = None
    # Derived by DirectorySnapshot.resolve()
    direct_groups: list[str] = field(default_factory=list)
    effective_groups: set[str] = field(default_factory=set)
    privileged_groups: list[PrivilegedGroupRef] = field(default_factory=list)

    def state(self, attribute: str) -> AttrState:
        return self.attr.get(attribute, AttrState.NOT_COLLECTED)

    @property
    def label(self) -> str:
        return self.display_name or self.sam_account_name

    @property
    def is_privileged(self) -> bool:
        return bool(self.privileged_groups)

    @property
    def is_tier0(self) -> bool:
        return any(p.tier == "tier0" for p in self.privileged_groups)


@dataclass(slots=True)
class GroupRecord:
    object_guid: str
    sam_account_name: str
    name: str
    distinguished_name: str
    object_sid: str | None = None
    member_guids: list[str] = field(default_factory=list)  # direct members (any type)
    # Derived
    privilege_tier: str | None = None
    privilege_matched_by: str | None = None
    privilege_reason: str | None = None


@dataclass(slots=True)
class FindingDraft:
    rule_id: str
    rule_version: str
    object_type: ObjectType
    object_guid: str
    object_label: str
    category: RiskCategory
    severity: Severity
    confidence: Confidence
    score: float
    title: str
    description: str
    evidence: dict[str, Any]
    score_breakdown: dict[str, Any]
    recommendation: str
    # Digest of the facts that define WHAT was accepted (rule version, severity, rule-specific material).
    # Accepted-risk decisions are carried over only while this digest is unchanged.
    material_digest: str = ""


@dataclass(slots=True)
class DirectorySnapshot:
    now: datetime
    domain: str
    identities: list[IdentityRecord]
    groups: list[GroupRecord]
    scope_base_dns: list[str] = field(default_factory=list)
    memberships_collected: bool = True

    _by_dn: dict[str, IdentityRecord] = field(default_factory=dict, init=False, repr=False)
    _groups_by_guid: dict[str, GroupRecord] = field(default_factory=dict, init=False, repr=False)
    _anc_cache: dict[str, list[tuple[str, list[str]]]] = field(default_factory=dict, init=False, repr=False)
    _work: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        self._by_dn = {i.distinguished_name.lower(): i for i in self.identities}
        self._groups_by_guid = {g.object_guid: g for g in self.groups}

    # ------------------------------------------------------------------ lookups
    def identity_by_dn(self, dn: str | None) -> IdentityRecord | None:
        return self._by_dn.get(dn.lower()) if dn else None

    def group(self, guid: str) -> GroupRecord | None:
        return self._groups_by_guid.get(guid)

    def in_scope(self, dn: str) -> bool:
        dn_l = dn.lower()
        return any(dn_l.endswith(b.lower()) for b in self.scope_base_dns)

    # --------------------------------------------------------------- resolution
    def resolve(self) -> DirectorySnapshot:
        """Compute direct/effective group membership and privileged-group exposure (with nesting paths)."""
        from app.detection.privileged import catalogue_rank, classify_group

        for g in self.groups:
            tier, matched_by, reason = classify_group(g.object_sid, g.sam_account_name)
            g.privilege_tier, g.privilege_matched_by, g.privilege_reason = tier, matched_by, reason

        rank = {g.object_guid: catalogue_rank(g.object_sid, g.sam_account_name) for g in self.groups}

        # parent index: member guid -> groups it is a direct member of
        parents: dict[str, list[str]] = {}
        for g in self.groups:
            for m in g.member_guids:
                parents.setdefault(m, []).append(g.object_guid)

        # Groups that inherit privilege by being nested into a privileged group
        for g in self.groups:
            if g.privilege_tier:
                continue
            for anc_guid, path in self._ancestors(g.object_guid, parents):
                anc = self._groups_by_guid[anc_guid]
                if anc.privilege_tier:
                    g.privilege_tier = anc.privilege_tier
                    g.privilege_matched_by = anc.privilege_matched_by
                    g.privilege_reason = f"Nested in {anc.name} via {' > '.join(path)}"
                    break

        for ident in self.identities:
            direct = [gid for gid in parents.get(ident.object_guid, []) if gid in self._groups_by_guid]
            ident.direct_groups = sorted(set(direct))
            effective: set[str] = set()
            privileged: dict[str, PrivilegedGroupRef] = {}
            for d in ident.direct_groups:
                d_group = self._groups_by_guid[d]
                effective.add(d)
                self._record_privilege(d_group, d_group, [d_group.name], "direct", privileged)
                ancestors = self._ancestors(d, parents)
                self._charge(len(ancestors))
                for anc_guid, path in ancestors:
                    effective.add(anc_guid)
                    anc = self._groups_by_guid[anc_guid]
                    self._record_privilege(anc, d_group, [d_group.name, *path], "nested", privileged)
            ident.effective_groups = effective
            ident.privileged_groups = sorted(
                privileged.values(),
                key=lambda p: (p.tier != "tier0", rank.get(p.group_guid, 99), p.name),
            )
        return self

    @staticmethod
    def _record_privilege(
        group: GroupRecord,
        _entry: GroupRecord,
        path: list[str],
        via: str,
        acc: dict[str, PrivilegedGroupRef],
    ) -> None:
        # Only the catalogue groups themselves (not groups that merely inherit privilege) are reported as
        # the privileged target; inherited groups appear in the nesting path.
        if not group.privilege_tier or (group.privilege_reason or "").startswith("Nested in"):
            return
        existing = acc.get(group.object_guid)
        if existing and (existing.via == "direct" or len(existing.path) <= len(path)):
            return
        acc[group.object_guid] = PrivilegedGroupRef(
            group_guid=group.object_guid,
            name=group.name,
            tier=group.privilege_tier,
            matched_by=group.privilege_matched_by or "name",
            via=via,
            path=path,
        )

    def _charge(self, units: int) -> None:
        before = self._work
        self._work += units
        if self._work >> 12 != before >> 12:  # every ~4k units of work
            check_deadline()
        if self._work > WORK_BUDGET:
            raise GraphLimitError(
                "Group membership graph is too large to analyse (processing budget exceeded)"
            )

    def _ancestors(self, guid: str, parents: dict[str, list[str]]) -> list[tuple[str, list[str]]]:
        """BFS up the membership graph (memoised per group). Returns (ancestor_guid, path of names).

        Cycle-safe; paths are shortest paths. Raises GraphLimitError when nesting is deeper than
        MAX_NESTING_DEPTH or the cumulative work exceeds WORK_BUDGET.
        """
        cached = self._anc_cache.get(guid)
        if cached is not None:
            return cached
        out: list[tuple[str, list[str]]] = []
        seen = {guid}
        queue: deque[tuple[str, list[str]]] = deque([(guid, [])])
        while queue:
            current, path = queue.popleft()
            for p in parents.get(current, []):
                self._charge(1)
                if p in seen or p not in self._groups_by_guid:
                    continue
                if len(path) >= MAX_NESTING_DEPTH:
                    raise GraphLimitError(
                        f"Group nesting deeper than {MAX_NESTING_DEPTH} levels is not supported"
                    )
                seen.add(p)
                p_path = [*path, self._groups_by_guid[p].name]
                out.append((p, p_path))
                queue.append((p, p_path))
        self._anc_cache[guid] = out
        return out
