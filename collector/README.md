# IdentityOps collection architecture

> **Status:** the data contract and the server-side import are implemented and tested. The **Windows collector is a
> stub**: it has not been implemented or validated against a real Active Directory, and it refuses to run.
> No real AD connection has been tested.

## Operating modes

| Mode | Status | How data arrives |
|---|---|---|
| **Demo** | Implemented and tested | `POST /api/v1/assessments/demo` or `python -m app.cli seed-demo`. The synthetic generator emits a contract-v1 document flagged `synthetic: true` |
| **Authorized AD assessment** | Contract and import implemented; collector is a stub | Collector writes a contract-v1 JSON file. An admin uploads it with `POST /api/v1/assessments/import` |

Both modes use the same validation → normalisation → detection → persistence pipeline.

## Data contract v1

- JSON Schema: [`contract/collection-v1.schema.json`](contract/collection-v1.schema.json), generated from
  `backend/app/schemas/collection.py`, which is the source of truth.
- Example: [`contract/sample-collection.synthetic.json`](contract/sample-collection.synthetic.json) (synthetic).

Key rules:
- `extra = forbid` on every object. Unknown fields are rejected, so the server refuses any attribute outside the
  allow-list, including secrets.
- `collected_attributes.user` lists which optional attributes were requested. That list drives attribute provenance:

| Value in record | Attribute in `collected_attributes`? | Stored state |
|---|---|---|
| a value | yes | `present` |
| `null` / empty string | yes | `empty`; `never` for `last_logon` and `account_expires` |
| `"never"` | yes | `never` |
| anything | **no** | `not_collected` (unknown; rules depending on it do not fire) |

- `synthetic: true` is accepted **only** through demo mode. The import endpoint rejects it, so demo data
  cannot be mislabeled as a real assessment.
- Limits: 200k users, 100k groups, 200k computers, 100k members per group; the request body is limited by `MAX_IMPORT_BYTES`.

### AD attribute mapping

| Contract field | LDAP attribute | Conversion |
|---|---|---|
| `object_guid` | `objectGUID` | GUID string |
| `object_sid` | `objectSid` | SDDL string `S-1-5-21-…` |
| `enabled` | `userAccountControl` | `not (uac & 0x2)` |
| `last_logon` | `lastLogonTimestamp` | FILETIME → ISO-8601 UTC; absent → `null` (never) |
| `password_last_set` | `pwdLastSet` | FILETIME; `0` → `"never"` |
| `account_expires` | `accountExpires` | `0` / `0x7FFFFFFFFFFFFFFF` → `"never"` |
| `manager` | `manager` | DN |
| `owner` | *(no standard attribute)* | agreed `extensionAttributeN` or CMDB join |
| group `members` | `member` | DNs; use ranged retrieval (`member;range=…`) for large groups |

## Security requirements for the real collector

1. **Read-only.** LDAP search operations only. IdentityOps never remediates.
2. **Least privilege.** Use a dedicated, non-administrative domain account; default read access is enough for the
   allow-list. Do not use Domain Admin.
3. **Secure transport.** LDAPS, or StartTLS with signing and sealing. Upload over HTTPS only.
4. **Explicit authorization.** `-AuthorizationReference` is mandatory, and the collection scope
   (`-SearchBase`) must match what the customer authorised. Both are recorded in the document `scope`.
5. **Minimal data.** Collect only the allow-listed attributes. Never collect `unicodePwd`, password history,
   `supplementalCredentials`, LAPS attributes or Kerberos keys.
6. **No secrets in logs.** Never log the credential, and do not persist it.
7. **Audit trail.** Every import is recorded in `audit_events` (`assessment.import`) with actor, IP and statistics.
8. **Error handling.** Partial collections must be flagged. The future `collection_errors` field is a contract v1.1 item.

## Future work (not implemented)

- Implement `Invoke-IdentityOpsCollector.ps1` (or a .NET / Python `ldap3` collector) and validate it in a lab domain.
- Per-tenant collector API tokens (scoped to `assessments:import`) instead of an interactive admin session.
- Signed collection documents, so tampering between collection and upload can be detected.
- Asynchronous ingestion worker for very large directories.
