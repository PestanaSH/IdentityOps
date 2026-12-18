# Detection Rules — ruleset `2026.12.1`

Source of truth: `backend/app/detection/rules/*.py`. The catalogue is synchronised into `detection_rules` at startup.
Every rule is **deterministic**, uses only collected attributes, and records its parameters in each finding's
`evidence.rule_parameters`.

## Principles

1. **Unknown ≠ false.** If an attribute a rule needs is `not_collected`, or `enabled` is unknown, the rule does not
   fire, or it fires with lower confidence where that is documented below.
2. **Evidence-first.** Every finding carries the attribute values and states that triggered it, the identity's DN,
   SAM and enabled state, and the parameters used.
3. **No verdicts.** Findings never state or imply that an account is compromised. A unit test checks that rule
   texts never say "compromised".
4. **Reference time** = the collection's `collected_at`, not the import time, so evidence is judged as of when it
   was collected.

## Scoring (explainable)

```
final_severity = shift(base_severity, Σ adjustment levels)        # clamped to [informational, critical]
score          = SEVERITY_WEIGHT[final_severity] × CONFIDENCE_FACTOR[confidence]
```

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| critical | 100 | | high | 1.0 |
| high | 75 | | medium | 0.8 |
| medium | 50 | | low | 0.6 |
| low | 25 | | | |
| informational | 5 | | | |

Each finding stores `score_breakdown` (base severity, each adjustment with its reason, final severity, weight,
confidence factor, formula), and the UI shows it under "Why this severity". The score ranks findings *within a
tenant*. It is **not** an industry-standard or certified risk metric, and IdentityOps does not compute an
organisation-wide "risk score".

## Privileged group catalogue

`backend/app/detection/privileged.py`. Matching uses well-known SID/RID first, because names are localised
(e.g. *Administradores*) and can be renamed. A name match is the fallback and lowers confidence.

| Group | Tier | Match |
|---|---|---|
| Enterprise Admins / Domain Admins / Schema Admins | tier0 | RID 519 / 512 / 518 |
| Administrators (BUILTIN) | tier0 | S-1-5-32-544 |
| Group Policy Creator Owners / Key Admins / Enterprise Key Admins | tier0 | RID 520 / 526 / 527 |
| Account / Server / Print / Backup Operators | operator | S-1-5-32-548 / 549 / 550 / 551 |
| DnsAdmins | operator | name only (no fixed RID) |

**Nesting** is resolved with a cycle-safe BFS over the membership graph. Evidence shows the full path,
e.g. `IT-Infrastructure › IT-Tier0-Operations › Domain Admins`.

---

## IO-AD-001 — Inactive enabled user account
- **Category:** account_hygiene · **Base severity:** medium · **Parameters:** `inactive_days=180`, `new_account_grace_days=30`
- **Fires when** `enabled` is *present and true* AND either:
  - `last_logon` is present and ≥ `inactive_days` before the collection time (**confidence high**), or
  - `last_logon` is `never`, and `when_created` is present and ≥ `new_account_grace_days` old (**medium**), or
    `when_created` is unknown (**low**).
- **Does not fire:** disabled accounts, unknown enabled state, `last_logon` not collected, or never-logged-on
  accounts younger than the grace period.
- **Adjustment:** +1 if the account is privileged.
- **Why 180 days:** `lastLogonTimestamp` replicates with up to about 14 days of lag, so short thresholds are noisy. 90 days is
  handled by IO-AD-002.

## IO-AD-002 — Enabled account with stale activity signals
- **Category:** account_hygiene · **Base:** low · **Parameters:** `stale_logon_days=90`, `inactive_days=180`, `password_max_age_days=365`
- **Signals:** last logon between 90 and 179 days ago; password last set more than 365 days ago.
- **Fires when** the account is enabled and has ≥ 1 signal, and does **not** qualify for IO-AD-001. The two rules
  do not overlap.
- **Confidence:** high if both attributes were collected; medium if one was not.
- **Adjustment:** +1 if privileged.

## IO-AD-003 — Privileged group membership
- **Category:** privileged_access · **Base:** high when any tier0 group is involved, otherwise medium.
- **Fires for** every identity with direct or nested membership in a catalogue group, **including disabled
  accounts**: a dormant privileged membership still needs removing.
- **Adjustments:** −2 if the account is disabled (so tier0 becomes low).
- **Confidence:** high when every group was matched by SID and the enabled state is known; otherwise medium.
- Evidence: each group with tier, `matched_by`, `via` (direct or nested) and `path`.

## IO-AD-004 — Privileged account without an identified owner
- **Category:** privileged_access · **Base:** high
- **Fires when** the account is privileged, not disabled, and **both** `manager` and `owner` were collected and are empty.
- **Does not fire** when either attribute is not collected: ownership is unknown, not missing.
- **Adjustment:** +1 for an enabled tier0 account, which becomes **critical**. That is the only path to critical in
  this ruleset.

## IO-AD-005 — Missing manager or ownership information
- **Category:** governance · **Base:** low
- **Fires when** the account is enabled and **not privileged** (privileged accounts are covered by IO-AD-004),
  `manager` was collected and is empty, and no owner is present.
- Evidence includes whether `department` is also empty.
- Expected false positive: the top of the hierarchy (e.g. the CEO). Triage it as *Accepted Risk*, and the decision is
  carried over to later assessments.

## IO-AD-006 — Enabled account past its expiration date
- **Category:** account_hygiene · **Base:** medium
- **Fires when** the account is enabled and `account_expires` is present and in the past (`never` is ignored).
- AD already blocks authentication for expired accounts. The finding shows a gap in the leaver process: extending the date
  silently restores all of the account's access.
- **Adjustment:** +1 if privileged.

## IO-AD-007 — Potentially excessive group memberships
- **Category:** access_sprawl · **Base:** low · **Parameters:** `direct_threshold=25`, `effective_threshold=50`
- **Fires when** the account is not disabled and has ≥ 25 direct **or** ≥ 50 effective (nested) memberships.
- **Adjustment:** +1 when direct memberships are ≥ 2 × threshold.
- **Confidence:** medium, because the thresholds are heuristics. Evidence includes the department median (when at least 3 peers
  exist) to support peer comparison.
- Skipped entirely if group memberships were not collected.

## IO-AD-008 — Suspicious inconsistencies in account metadata
- **Category:** data_quality · **Base:** low · **Parameters:** `deprovisioning_ou_keywords`, `clock_skew_tolerance_days=1`
- One finding per account, listing every inconsistency found:

| Check | Condition |
|---|---|
| `enabled_in_deprovisioning_ou` | enabled account in an OU whose name contains disabled / leavers / terminated / former / deprovision |
| `manager_disabled` | the manager resolves to a disabled account |
| `manager_not_found` | manager DN is **inside the collected scope** but does not resolve (out-of-scope managers are ignored) |
| `logon_before_creation` | last logon earlier than `whenCreated` (beyond tolerance) |
| `password_last_set_in_future` / `when_created_in_future` | timestamp after the collection time |
| `expiry_before_creation` | `accountExpires` earlier than `whenCreated` |
| `enabled_without_upn` | enabled account whose UPN was collected and is empty |

- **Adjustment:** +1 if privileged.

---

## Test coverage

`backend/tests/detection/test_rules.py` has positive, negative and edge-case tests for every rule (boundaries,
unknown states, nesting, cycles, localised names, look-alike names). `backend/tests/demo/` asserts that the
synthetic dataset triggers **exactly** the planted accounts for every rule and that no negative control fires.

## Adding a rule

1. Subclass `Rule` in `app/detection/rules/`, set the metadata, and implement `evaluate()`.
2. Register it in `app/detection/registry.py` and bump `RULESET_VERSION`.
3. Add positive and negative tests, plus planted scenarios in `app/demo/generator.py`.
4. Document it here.
