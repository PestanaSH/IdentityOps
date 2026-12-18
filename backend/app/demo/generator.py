"""Deterministic SYNTHETIC Active Directory dataset generator.

All names, domains and identifiers are fictitious. Domains use the reserved `.example` TLD (RFC 2606) and
the domain SID is synthetic. The output is a CollectionDocument (contract v1) flagged `synthetic=true`, so it
flows through exactly the same validation, normalisation and detection pipeline as a real import.

Each detection rule has explicitly planted positive scenarios AND negative controls (accounts that look
similar but must NOT fire). `SCENARIOS` documents them and is asserted by the test-suite.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

FIRST = [
    "Ana",
    "Bruno",
    "Carla",
    "Diego",
    "Elena",
    "Felipe",
    "Gabriela",
    "Hugo",
    "Isabel",
    "João",
    "Karina",
    "Lucas",
    "Marina",
    "Nicolas",
    "Olivia",
    "Paulo",
    "Queila",
    "Rafael",
    "Sofia",
    "Tiago",
    "Ursula",
    "Vitor",
    "Wanda",
    "Xavier",
    "Yara",
    "Zeca",
    "Amelia",
    "Bernard",
    "Chloe",
    "Daniel",
    "Emma",
    "Frank",
    "Grace",
    "Henry",
    "Ivy",
    "Jack",
    "Kate",
    "Leo",
    "Mia",
    "Noah",
    "Oscar",
    "Priya",
    "Quinn",
    "Ravi",
]
LAST = [
    "Almeida",
    "Barros",
    "Costa",
    "Duarte",
    "Esteves",
    "Ferraz",
    "Gomes",
    "Hartmann",
    "Ito",
    "Jensen",
    "Klein",
    "Lopes",
    "Moreau",
    "Nakamura",
    "Okafor",
    "Pereira",
    "Quintana",
    "Ribeiro",
    "Silva",
    "Tanaka",
    "Ueda",
    "Vargas",
    "Weber",
    "Xu",
    "Yilmaz",
    "Zanetti",
    "Becker",
    "Novak",
    "Rossi",
    "Santos",
]
DEPARTMENTS = ["Finance", "Human Resources", "IT", "Sales", "Engineering", "Operations", "Legal", "Marketing"]
APPS = [
    "SAP",
    "Salesforce",
    "Jira",
    "Confluence",
    "PowerBI",
    "Workday",
    "ServiceNow",
    "GitLab",
    "Tableau",
    "Concur",
    "SharePoint",
    "Dynamics",
]
SHARES = [
    "Finance",
    "HR",
    "Projects",
    "Legal",
    "Engineering",
    "Marketing",
    "Archive",
    "Public",
    "Exec",
    "Payroll",
    "Audit",
    "Contracts",
]


def _ou_slug(dept: str) -> str:
    return dept.replace(" ", "")


@dataclass
class _User:
    sam: str
    display: str
    ou: str
    department: str | None
    manager: str | None
    enabled: bool
    last_logon: datetime | str | None
    pwd_last_set: datetime | str | None
    when_created: datetime
    account_expires: datetime | str | None = "never"
    owner: str | None = None
    upn: bool = True
    title: str | None = None
    admin_count: bool = False
    rid: int | None = None
    dn: str = ""
    guid: str = ""
    sid: str = ""
    tags: set[str] = field(default_factory=set)


@dataclass
class _Group:
    name: str
    ou_dn: str
    description: str
    scope: str = "global"
    security: bool = True
    sid: str = ""
    dn: str = ""
    guid: str = ""
    members: list[str] = field(default_factory=list)  # refs: "u:<sam>" | "g:<group name>"


class SyntheticADBuilder:
    def __init__(
        self, domain: str, seed: int, now: datetime, scale: float = 1.0, history_extra: int = 0
    ) -> None:
        self.rng = random.Random(seed)
        # Separate RNG for historical drift so that object GUIDs stay stable across snapshots
        self.history_rng = random.Random(seed * 7919 + history_extra)
        self.history_extra = history_extra
        self.domain = domain
        self.base = ",".join(f"DC={p}" for p in domain.split("."))
        self.now = now
        self.scale = scale
        a, b, c = (self.rng.randint(1_000_000_000, 4_000_000_000) for _ in range(3))
        self.domain_sid = f"S-1-5-21-{a}-{b}-{c}"
        self.next_rid = 1100
        self.users: dict[str, _User] = {}
        self.groups: dict[str, _Group] = {}
        self.computers: list[dict[str, Any]] = []
        self.ous: list[tuple[str, str]] = []
        self.scenarios: dict[str, list[str]] = {}
        self._names: set[str] = set()
        self.reserved: set[str] = set()

    # ---------------------------------------------------------------- helpers
    def _guid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def _rid(self) -> int:
        self.next_rid += 1
        return self.next_rid

    def days_ago(self, lo: int, hi: int | None = None) -> datetime:
        d = lo if hi is None else self.rng.randint(lo, hi)
        return (self.now - timedelta(days=d, minutes=self.rng.randint(0, 1440))).replace(microsecond=0)

    def ou(self, path: list[str]) -> str:
        dn = ",".join([*(f"OU={p}" for p in reversed(path)), self.base])
        if dn not in {o[0] for o in self.ous}:
            self.ous.append((dn, path[-1]))
        return dn

    def mark(self, scenario: str, sam: str) -> None:
        self.scenarios.setdefault(scenario, []).append(sam)

    def person_name(self) -> tuple[str, str]:
        for _ in range(500):
            f, l_ = self.rng.choice(FIRST), self.rng.choice(LAST)
            sam = f"{f[0]}{l_}".lower().replace("ã", "a").replace("ç", "c")
            if sam not in self._names:
                self._names.add(sam)
                return sam, f"{f} {l_}"
        n = len(self._names)
        self._names.add(f"user{n}")
        return f"user{n}", f"User {n}"

    def add_user(self, u: _User) -> _User:
        u.dn = f"CN={u.display},{u.ou}"
        u.guid = self._guid()
        u.sid = f"{self.domain_sid}-{u.rid or self._rid()}"
        self.users[u.sam] = u
        return u

    def add_group(self, g: _Group, rid: int | None = None, builtin_sid: str | None = None) -> _Group:
        g.dn = f"CN={g.name},{g.ou_dn}"
        g.guid = self._guid()
        g.sid = builtin_sid or f"{self.domain_sid}-{rid or self._rid()}"
        self.groups[g.name] = g
        return g

    def member(self, group: str, *refs: str) -> None:
        for ref in refs:
            if ref not in self.groups[group].members:
                self.groups[group].members.append(ref)

    # ---------------------------------------------------------------- build
    def build(self) -> dict[str, Any]:
        self._structure()
        heads = self._people()
        self._privileged(heads)
        self._scenarios(heads)
        self._history_drift()
        self._memberships()
        self._computers()
        return self._document()

    def _structure(self) -> None:
        self.ou(["Corp"])
        self.ou(["Corp", "Users"])
        for d in DEPARTMENTS:
            self.ou(["Corp", "Users", _ou_slug(d)])
        for p in (
            ["Corp", "Admin Accounts"],
            ["Corp", "Service Accounts"],
            ["Corp", "Disabled Users"],
            ["Corp", "Contractors"],
            ["Corp", "Groups"],
            ["Corp", "Computers"],
            ["Corp", "Computers", "Workstations"],
            ["Corp", "Computers", "Servers"],
        ):
            self.ou(p)
        builtin = f"CN=Builtin,{self.base}"
        users_cn = f"CN=Users,{self.base}"
        grp_ou = self.ou(["Corp", "Groups"])
        for name, rid in (
            ("Domain Admins", 512),
            ("Enterprise Admins", 519),
            ("Schema Admins", 518),
            ("Group Policy Creator Owners", 520),
            ("Key Admins", 526),
        ):
            self.add_group(_Group(name, users_cn, f"Built-in {name}"), rid=rid)
        for name, sid in (
            ("Administrators", "S-1-5-32-544"),
            ("Account Operators", "S-1-5-32-548"),
            ("Server Operators", "S-1-5-32-549"),
            ("Backup Operators", "S-1-5-32-551"),
            ("Print Operators", "S-1-5-32-550"),
        ):
            self.add_group(_Group(name, builtin, f"Built-in {name}", scope="builtin"), builtin_sid=sid)
        self.add_group(_Group("DnsAdmins", users_cn, "DNS Administrators", scope="domain_local"))
        # Nested privilege paths
        self.add_group(_Group("IT-Tier0-Operations", grp_ou, "Infrastructure operations team"))
        self.add_group(_Group("Helpdesk-Account-Ops", grp_ou, "Helpdesk password reset team"))
        self.add_group(_Group("IT-Infrastructure", grp_ou, "Infrastructure engineers"))
        self.member("Domain Admins", "g:IT-Tier0-Operations")
        self.member("IT-Tier0-Operations", "g:IT-Infrastructure")
        self.member("Account Operators", "g:Helpdesk-Account-Ops")
        self.member("Administrators", "g:Domain Admins", "g:Enterprise Admins")
        for d in DEPARTMENTS:
            self.add_group(_Group(f"GG-{_ou_slug(d)}", grp_ou, f"All members of {d}"))
        for app in APPS:
            self.add_group(_Group(f"APP-{app}-Users", grp_ou, f"{app} application users"))
            self.add_group(_Group(f"APP-{app}-Power", grp_ou, f"{app} power users"))
        for share in SHARES:
            self.add_group(_Group(f"FS-{share}-RO", grp_ou, f"File share {share} read"))
            self.add_group(_Group(f"FS-{share}-RW", grp_ou, f"File share {share} modify"))
        self.add_group(_Group("DL-All-Staff", grp_ou, "All staff distribution list", "universal", False))

    def _people(self) -> dict[str, _User]:
        ceo_sam, ceo_name = self.person_name()
        ceo = self.add_user(
            _User(
                ceo_sam,
                ceo_name,
                self.ou(["Corp", "Users"]),
                "Executive",
                None,
                True,
                self.days_ago(0, 3),
                self.days_ago(20, 120),
                self.days_ago(1500, 2500),
                title="Chief Executive Officer",
            )
        )
        heads: dict[str, _User] = {"Executive": ceo}
        self.mark(
            "IO-AD-005", ceo.sam
        )  # top of the hierarchy has no manager: realistic, triage as accepted risk
        per_dept = max(12, int(26 * self.scale))  # >= 12 so every planted IT role has a person
        for d in DEPARTMENTS:
            ou_dn = self.ou(["Corp", "Users", _ou_slug(d)])
            sam, name = self.person_name()
            head = self.add_user(
                _User(
                    sam,
                    name,
                    ou_dn,
                    d,
                    f"u:{ceo.sam}",
                    True,
                    self.days_ago(0, 5),
                    self.days_ago(10, 300),
                    self.days_ago(400, 2400),
                    title=f"Head of {d}",
                )
            )
            heads[d] = head
            for _ in range(per_dept):
                sam, name = self.person_name()
                self.add_user(
                    _User(
                        sam,
                        name,
                        ou_dn,
                        d,
                        f"u:{head.sam}",
                        True,
                        self.days_ago(0, 30),
                        self.days_ago(5, 330),
                        self.days_ago(750, 2400),
                        title=self.rng.choice(
                            ["Analyst", "Specialist", "Coordinator", "Engineer", "Manager", "Associate"]
                        ),
                    )
                )
        return heads

    def _privileged(self, heads: dict[str, _User]) -> None:
        adm_ou = self.ou(["Corp", "Admin Accounts"])
        svc_ou = self.ou(["Corp", "Service Accounts"])
        it_head = heads["IT"]
        builtin_admin = self.add_user(
            _User(
                "Administrator",
                "Administrator",
                f"CN=Users,{self.base}",
                None,
                None,
                True,
                self.days_ago(2),
                self.days_ago(900),
                self.days_ago(3000),
                admin_count=True,
                rid=500,
                upn=False,
            )
        )
        self.member("Domain Admins", f"u:{builtin_admin.sam}")
        self.member("Administrators", f"u:{builtin_admin.sam}")
        self.mark("IO-AD-003", "Administrator")
        self.mark("IO-AD-004", "Administrator")
        # Realistic: built-in admin with a years-old password and no UPN
        self.mark("IO-AD-002", "Administrator")
        self.mark("IO-AD-008", "Administrator")

        it_staff = [u for u in self.users.values() if u.department == "IT" and u is not it_head]
        self.reserved.update(u.sam for u in it_staff[:10])
        it_people = it_staff[:5]
        for idx, person in enumerate(it_people):
            sam = f"adm-{person.sam}"
            owned = idx not in (3,)
            adm = self.add_user(
                _User(
                    sam,
                    f"{person.display} (Admin)",
                    adm_ou,
                    "IT",
                    f"u:{it_head.sam}" if owned else None,
                    True,
                    self.days_ago(0, 20),
                    self.days_ago(30, 200),
                    self.days_ago(200, 1200),
                    owner=person.sam if owned else None,
                    admin_count=True,
                )
            )
            group = ["Domain Admins", "Enterprise Admins", "Domain Admins", "Domain Admins", "Schema Admins"][
                idx
            ]
            self.member(group, f"u:{adm.sam}")
            self.mark("IO-AD-003", sam)
            if not owned:
                self.mark("IO-AD-004", sam)
        # Privileged admin account that is ALSO inactive -> escalated IO-AD-001
        dormant = self.add_user(
            _User(
                "adm-legacy-ops",
                "Legacy Ops Admin",
                adm_ou,
                "IT",
                None,
                True,
                self.days_ago(410),
                self.days_ago(1400),
                self.days_ago(2000),
                admin_count=True,
            )
        )
        self.member("Domain Admins", f"u:{dormant.sam}")
        for r in ("IO-AD-001", "IO-AD-002-negative", "IO-AD-003", "IO-AD-004"):
            self.mark(r, dormant.sam)

        # Service accounts
        svc_backup = self.add_user(
            _User(
                "svc-backup",
                "Backup Service",
                svc_ou,
                None,
                None,
                True,
                self.days_ago(1),
                self.days_ago(1100),
                self.days_ago(1800),
            )
        )
        self.member("Backup Operators", f"u:{svc_backup.sam}")
        for r in ("IO-AD-002", "IO-AD-003", "IO-AD-004"):
            self.mark(r, svc_backup.sam)
        svc_sql = self.add_user(
            _User(
                "svc-sql-prod",
                "SQL Production Service",
                svc_ou,
                None,
                None,
                True,
                self.days_ago(0),
                self.days_ago(200),
                self.days_ago(900),
                owner=it_head.sam,
            )
        )
        self.member("Server Operators", f"u:{svc_sql.sam}")
        self.mark("IO-AD-003", svc_sql.sam)
        self.mark("IO-AD-004-negative", svc_sql.sam)  # privileged but owned
        svc_web = self.add_user(
            _User(
                "svc-intranet",
                "Intranet App Pool",
                svc_ou,
                None,
                None,
                True,
                self.days_ago(0),
                self.days_ago(100),
                self.days_ago(700),
                owner=it_head.sam,
            )
        )
        self.mark("IO-AD-005-negative", svc_web.sam)  # has owner, no manager

        # Nested privilege: engineers in IT-Infrastructure -> IT-Tier0-Operations -> Domain Admins
        infra = it_staff[5:7]
        for u in infra:
            self.member("IT-Infrastructure", f"u:{u.sam}")
            self.mark("IO-AD-003", u.sam)
            self.mark("nested-privilege", u.sam)
        helpdesk = it_staff[7:9]
        for u in helpdesk:
            self.member("Helpdesk-Account-Ops", f"u:{u.sam}")
            self.mark("IO-AD-003", u.sam)
            self.mark("nested-privilege", u.sam)
        dns_admin = it_staff[9]
        self.member("DnsAdmins", f"u:{dns_admin.sam}")
        self.mark("IO-AD-003", dns_admin.sam)

    def _pick(self, dept: str | None, exclude: set[str], n: int) -> list[_User]:
        """Pick n ordinary employees (not heads, admins, service accounts or contractors) not used yet."""
        pool = [
            u
            for u in self.users.values()
            if u.enabled
            and u.sam not in exclude
            and u.department in DEPARTMENTS
            and (dept is None or u.department == dept)
            and u.title is not None
            and not u.title.startswith("Head")
            and not u.sam.startswith(("adm-", "svc-", "ext-"))
        ]
        self.rng.shuffle(pool)
        chosen = pool[:n]
        exclude.update(u.sam for u in chosen)
        return chosen

    def _scenarios(self, heads: dict[str, _User]) -> None:
        used: set[str] = {sam for sams in self.scenarios.values() for sam in sams} | self.reserved
        # IO-AD-001: inactive >= 180 days
        for u in self._pick(None, used, 12):
            u.last_logon = self.days_ago(185, 700)
            self.mark("IO-AD-001", u.sam)
        # IO-AD-001: never logged on, created long ago
        for u in self._pick(None, used, 3):
            u.last_logon, u.when_created = None, self.days_ago(60, 300)
            self.mark("IO-AD-001", u.sam)
        # negative: never logged on but brand-new account (grace period)
        for u in self._pick(None, used, 2):
            u.last_logon, u.when_created, u.pwd_last_set = None, self.days_ago(3, 10), self.days_ago(3)
            self.mark("IO-AD-001-negative", u.sam)
        # negative: inactive but DISABLED (no hygiene finding)
        for u in self._pick(None, used, 2):
            u.last_logon, u.enabled = self.days_ago(400, 600), False
            u.ou = self.ou(["Corp", "Disabled Users"])
            self.mark("IO-AD-001-negative", u.sam)
        # IO-AD-002: logon 90-179 days ago
        for u in self._pick(None, used, 8):
            u.last_logon = self.days_ago(95, 170)
            self.mark("IO-AD-002", u.sam)
        # IO-AD-002: active but password older than 365 days
        for u in self._pick(None, used, 6):
            u.last_logon, u.pwd_last_set = self.days_ago(0, 10), self.days_ago(400, 900)
            self.mark("IO-AD-002", u.sam)
        # negative: last logon exactly 89 days ago, recent password
        for u in self._pick(None, used, 1):
            u.last_logon, u.pwd_last_set = self.days_ago(89), self.days_ago(30)
            self.mark("IO-AD-002-negative", u.sam)
        # IO-AD-005: no manager
        for i, u in enumerate(self._pick(None, used, 10)):
            u.manager = None
            if i < 3:
                u.department = None
            self.mark("IO-AD-005", u.sam)
        # IO-AD-006: contractors expired but enabled
        ctr_ou = self.ou(["Corp", "Contractors"])
        for i in range(6):
            sam, name = self.person_name()
            sam = f"ext-{sam}"
            expired = i < 4
            u = self.add_user(
                _User(
                    sam,
                    f"{name} (Contractor)",
                    ctr_ou,
                    self.rng.choice(DEPARTMENTS),
                    f"u:{heads['Operations'].sam}",
                    True,
                    self.days_ago(0, 40),
                    self.days_ago(20, 200),
                    self.days_ago(200, 500),
                    account_expires=self.days_ago(5, 120) if expired else self.days_ago(-180),
                )
            )
            self.mark("IO-AD-006" if expired else "IO-AD-006-negative", u.sam)
        # Disabled leavers (some still in groups)
        dis_ou = self.ou(["Corp", "Disabled Users"])
        for u in self._pick(None, used, 20):
            u.enabled, u.ou, u.last_logon = False, dis_ou, self.days_ago(30, 400)
            u.tags.add("leaver")
        # Disabled user still in Domain Admins -> IO-AD-003 downgraded to LOW
        sam, name = self.person_name()
        old_admin = self.add_user(
            _User(
                f"adm-{sam}",
                f"{name} (Former Admin)",
                dis_ou,
                "IT",
                None,
                False,
                self.days_ago(500),
                self.days_ago(700),
                self.days_ago(1800),
                admin_count=True,
            )
        )
        self.member("Domain Admins", f"u:{old_admin.sam}")
        self.mark("IO-AD-003", old_admin.sam)
        self.mark("IO-AD-004-negative", old_admin.sam)  # disabled -> no ownership finding
        # IO-AD-008: enabled but in Disabled Users OU
        for u in self._pick(None, used, 3):
            u.ou = dis_ou
            self.mark("IO-AD-008", u.sam)
        # IO-AD-008: manager is a disabled account
        disabled_mgr = next(u for u in self.users.values() if "leaver" in u.tags)
        for u in self._pick(None, used, 2):
            u.manager = f"u:{disabled_mgr.sam}"
            self.mark("IO-AD-008", u.sam)
        # IO-AD-008: dangling manager DN inside the collected scope
        for u in self._pick(None, used, 1):
            u.manager = f"CN=Departed Manager,{self.ou(['Corp', 'Users'])}"
            self.mark("IO-AD-008", u.sam)
        # IO-AD-008: enabled without UPN; last logon before creation
        for u in self._pick(None, used, 2):
            u.upn = False
            self.mark("IO-AD-008", u.sam)
        for u in self._pick(None, used, 1):
            u.when_created, u.last_logon = self.days_ago(20), self.days_ago(45)
            self.mark("IO-AD-008", u.sam)
        # IO-AD-007: excessive memberships
        for u in self._pick("Finance", used, 2) + self._pick("Sales", used, 2):
            u.tags.add("sprawl")
            self.mark("IO-AD-007", u.sam)

    def _history_drift(self) -> None:
        """Older snapshots contain extra stale accounts that were cleaned up later (demonstrates trends)."""
        if self.history_extra <= 0:
            return
        used = {sam for sams in self.scenarios.values() for sam in sams} | self.reserved
        pool = sorted(
            u.sam
            for u in self.users.values()
            if u.enabled
            and u.sam not in used
            and u.department in DEPARTMENTS
            and u.title is not None
            and not u.title.startswith("Head")
            and not u.sam.startswith(("adm-", "svc-", "ext-"))
        )
        for sam in self.history_rng.sample(pool, min(self.history_extra, len(pool))):
            u = self.users[sam]
            u.last_logon = self.now - timedelta(days=self.history_rng.randint(190, 500))
            self.mark("history-drift", sam)

    def _memberships(self) -> None:
        all_access = [g for g in self.groups if g.startswith(("APP-", "FS-"))]
        for u in self.users.values():
            if u.sam.startswith(("adm-", "svc-")) or u.sam == "Administrator":
                continue
            if u.department and u.department in DEPARTMENTS:
                self.member(f"GG-{_ou_slug(u.department)}", f"u:{u.sam}")
            self.member("DL-All-Staff", f"u:{u.sam}")
            count = self.rng.randint(1, 6)
            if "sprawl" in u.tags:
                count = self.rng.randint(30, 56)
            for g in self.rng.sample(all_access, min(count, len(all_access))):
                self.member(g, f"u:{u.sam}")

    def _computers(self) -> None:
        ws_ou, srv_ou = (
            self.ou(["Corp", "Computers", "Workstations"]),
            self.ou(["Corp", "Computers", "Servers"]),
        )
        n_ws = max(10, int(60 * self.scale))
        for i in range(n_ws):
            stale = i % 9 == 0
            self.computers.append(
                self._computer(
                    f"WS-{1000 + i}",
                    ws_ou,
                    self.rng.choice(["Windows 11 Enterprise", "Windows 10 Enterprise"]),
                    self.days_ago(120, 400) if stale else self.days_ago(0, 14),
                )
            )
        servers = [
            ("SRV-DC01", "Windows Server 2022 Datacenter"),
            ("SRV-DC02", "Windows Server 2022 Datacenter"),
            ("SRV-FILE01", "Windows Server 2019 Standard"),
            ("SRV-SQL01", "Windows Server 2019 Standard"),
            ("SRV-APP01", "Windows Server 2016 Standard"),
            ("SRV-LEGACY01", "Windows Server 2012 R2 Standard"),
            ("SRV-WEB01", "Windows Server 2022 Standard"),
            ("SRV-BKP01", "Windows Server 2019 Standard"),
        ]
        for name, os_name in servers:
            self.computers.append(self._computer(name, srv_ou, os_name, self.days_ago(0, 3)))

    def _computer(self, name: str, ou_dn: str, os_name: str, last_logon: datetime) -> dict[str, Any]:
        return {
            "object_guid": self._guid(),
            "object_sid": f"{self.domain_sid}-{self._rid()}",
            "distinguished_name": f"CN={name},{ou_dn}",
            "name": name,
            "dns_hostname": f"{name.lower()}.{self.domain}",
            "operating_system": os_name,
            "enabled": True,
            "last_logon": last_logon.isoformat(),
        }

    def _document(self) -> dict[str, Any]:
        def ts(v: datetime | str | None) -> str | None:
            return v.isoformat() if isinstance(v, datetime) else v

        for u in self.users.values():
            u.dn = f"CN={u.display},{u.ou}"  # final OU after scenario planting
        for g in self.groups.values():
            g.dn = f"CN={g.name},{g.ou_dn}"

        def resolve(ref: str | None) -> str | None:
            if ref is None:
                return None
            if ref.startswith("u:"):
                return self.users[ref[2:]].dn
            if ref.startswith("g:"):
                return self.groups[ref[2:]].dn
            return ref  # raw DN (e.g. deliberately dangling manager reference)

        users = []
        for u in self.users.values():
            users.append(
                {
                    "object_guid": u.guid,
                    "object_sid": u.sid,
                    "distinguished_name": u.dn,
                    "sam_account_name": u.sam,
                    "user_principal_name": f"{u.sam}@{self.domain}" if u.upn else None,
                    "display_name": u.display,
                    "department": u.department,
                    "title": u.title,
                    "manager": resolve(u.manager),
                    "owner": u.owner,
                    "enabled": u.enabled,
                    "admin_count": u.admin_count,
                    "when_created": ts(u.when_created),
                    "last_logon": ts(u.last_logon),
                    "password_last_set": ts(u.pwd_last_set),
                    "account_expires": ts(u.account_expires),
                }
            )
        groups = [
            {
                "object_guid": g.guid,
                "object_sid": g.sid,
                "distinguished_name": g.dn,
                "sam_account_name": g.name,
                "name": g.name,
                "description": g.description,
                "group_scope": g.scope,
                "is_security": g.security,
                "members": [resolve(m) for m in g.members],
            }
            for g in self.groups.values()
        ]
        return {
            "contract_version": "1.0",
            "collector": {"name": "identityops-demo-generator", "version": "1.0.0"},
            "collected_at": self.now.isoformat(),
            "synthetic": True,
            "environment": {
                "domain_dns_name": self.domain,
                "domain_sid": self.domain_sid,
                "forest_dns_name": self.domain,
            },
            "scope": {"base_dns": [self.base], "description": "SYNTHETIC demo dataset - not real data"},
            "collected_attributes": {
                # 'description' is intentionally NOT collected to demonstrate the not_collected state
                "user": [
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
                    "admin_count",
                    "object_sid",
                ],
                "computer": ["enabled", "last_logon", "operating_system", "dns_hostname", "object_sid"],
                "group_memberships": True,
            },
            "organizational_units": [{"distinguished_name": dn, "name": n} for dn, n in self.ous],
            "users": users,
            "groups": groups,
            "computers": self.computers,
        }


def generate(
    domain: str = "northbridge.example",
    seed: int = 42,
    now: datetime | None = None,
    scale: float = 1.0,
    history_extra: int = 0,
) -> tuple[dict[str, Any], dict[str, list[str]]]:
    """Return (collection_document, scenarios). `scenarios` maps rule ids (and '-negative' controls) to SAMs.

    `history_extra` > 0 produces an "older" snapshot of the same population with that many extra inactive
    accounts, used to seed a realistic risk trend.
    """
    builder = SyntheticADBuilder(
        domain, seed, (now or datetime.now(UTC)).replace(microsecond=0), scale, history_extra
    )
    doc = builder.build()
    return doc, builder.scenarios
