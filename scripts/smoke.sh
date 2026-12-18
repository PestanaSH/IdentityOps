#!/usr/bin/env bash
# End-to-end smoke test against a running stack (default: through the frontend proxy).
# Usage: SEED_DEMO_PASSWORD=... scripts/smoke.sh [base_url]
set -euo pipefail
BASE="${1:-http://localhost:${FRONTEND_PORT:-3000}}"
API="$BASE/api/v1"
PASS="${SEED_DEMO_PASSWORD:?set SEED_DEMO_PASSWORD (the demo password)}"
JAR="$(mktemp)"; OUT="$(mktemp -d)"; trap 'rm -rf "$JAR" "$OUT"' EXIT
ok() { printf '  \033[32mOK\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; exit 1; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

echo "IdentityOps smoke test against $BASE"
[ "$(code "$API/health/ready")" = 200 ] && ok "backend ready" || fail "backend not ready"
[ "$(code "$API/dashboard/summary")" = 401 ] && ok "unauthenticated request rejected" || fail "auth not enforced"
login_body() { python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$1" "$PASS"; }
ANALYST_BODY="$(login_body analyst@northbridge.example)"
OTHER_BODY="$(login_body admin@southfield.example)"
[ "$(code -c "$JAR" -H 'content-type: application/json' -X POST "$API/auth/login" -d "$ANALYST_BODY")" = 200 ] \
  && ok "analyst login" || fail "login"
CSRF="$(awk '/io_csrf/ {print $7}' "$JAR")"
N="$(curl -s -b "$JAR" "$API/dashboard/summary" | json 'd["total_identities"]')"
[ "$N" -gt 0 ] && ok "dashboard from backend data ($N identities)" || fail "dashboard empty (run seed-demo)"
LATEST="$(curl -s -b "$JAR" "$API/assessments/latest" | json 'd["completed"]["status"]')"
[ "$LATEST" = completed ] && ok "latest completed assessment endpoint" || fail "latest assessment endpoint"
FID="$(curl -s -b "$JAR" "$API/findings?severity=medium&status=open&page_size=1" | json 'd["items"][0]["id"]')"
[ "$(code -b "$JAR" -X PATCH -H 'content-type: application/json' "$API/findings/$FID/status" \
      -d '{"status":"under_investigation"}')" = 403 ] && ok "CSRF enforced" || fail "CSRF not enforced"
[ "$(code -b "$JAR" -X PATCH -H 'content-type: application/json' -H "X-CSRF-Token: $CSRF" \
      "$API/findings/$FID/status" -d '{"status":"under_investigation"}')" = 200 ] && ok "finding moved to under_investigation" || fail "status change"
[ "$(code -b "$JAR" -X POST -H 'content-type: application/json' -H "X-CSRF-Token: $CSRF" \
      "$API/findings/$FID/notes" -d '{"body":"smoke test note"}')" = 201 ] && ok "analyst note added" || fail "note"
IID="$(curl -s -b "$JAR" "$API/identities?privileged=true&page_size=1" | json 'd["items"][0]["id"]')"
[ "$(code -b "$JAR" "$API/identities/$IID")" = 200 ] && ok "identity explorer detail" || fail "identity detail"
curl -s -b "$JAR" -o "$OUT/e.pdf" "$API/reports/executive.pdf"; head -c4 "$OUT/e.pdf" | grep -q '%PDF' && ok "executive PDF" || fail "pdf"
curl -s -b "$JAR" -o "$OUT/f.csv" "$API/reports/findings.csv"; [ "$(wc -l < "$OUT/f.csv")" -gt 1 ] && ok "findings CSV" || fail "csv"
[ "$(code -b "$JAR" -X POST -H 'content-type: application/json' -H "X-CSRF-Token: $CSRF" \
      "$API/assessments/demo" -d '{}')" = 403 ] && ok "analyst cannot run admin action" || fail "rbac"
JAR2="$(mktemp)"
curl -s -o /dev/null -c "$JAR2" -H 'content-type: application/json' -X POST "$API/auth/login" -d "$OTHER_BODY"
[ "$(code -b "$JAR2" "$API/findings/$FID")" = 404 ] && ok "cross-tenant access returns 404" || fail "tenant isolation"
rm -f "$JAR2"
[ "$(code -b "$JAR" -X POST -H "X-CSRF-Token: $CSRF" "$API/auth/logout")" = 204 ] && ok "logout" || fail "logout"
[ "$(code -b "$JAR" "$API/auth/me")" = 401 ] && ok "session revoked" || fail "session still valid"
echo "All smoke checks passed."
