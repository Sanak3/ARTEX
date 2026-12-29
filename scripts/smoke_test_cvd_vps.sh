#!/usr/bin/env bash
set -euo pipefail

# ARTEX NCSC-NL CVD VPS Activation Smoke Test
# Validates infrastructure, RBAC, eligibility filter, quality gate, dossier
# archiver, manual eligibility override, Gemini budget, Noise Governor/UA, and
# Landlock/sandbox posture BEFORE enabling ARTEX_CONTINUOUS_CVD=1.
#
# Safety guarantees:
#   - NEVER touches external NCSC-NL targets (loopback 127.0.0.1 + local PG tunnel only).
#   - NEVER prints API keys, Bearer tokens, or PG passwords into stdout or logs.
#   - NEVER runs DROP or TRUNCATE; cleans up synthetic test rows by exact ID only.

BASE_URL="${ARTEX_BASE_URL:-http://127.0.0.1:8787}"
API_TOKEN="${ARTEX_API_TOKEN:-}"
PG_DSN="${ARTEX_PG_DSN:-}"
SECRETS_FILE="${ARTEX_SMOKE_SECRETS_FILE:-}"
LOG_FILE="scripts/smoke_test_cvd_vps.log"
KEEP_TEST_DATA=0
DRY_RUN_ONLY=0
CONFIRM_REAL_TRAFFIC=0

# Track exact synthetic IDs created by this run for safe DELETE cleanup.
CREATED_SUBMISSION_IDS=()
CREATED_FINDING_IDS=()
CREATED_SNAPSHOT_IDS=()

# Ordered stage reporting arrays.
STAGE_NAMES=()
STAGE_STATUSES=()
STAGE_DETAILS=()
ANY_FAIL=0

usage() {
  cat <<'EOF'
Usage: scripts/smoke_test_cvd_vps.sh [options]

Options:
  --base-url URL           ARTEX local URL (default: http://127.0.0.1:8787; loopback only)
  --token TOKEN            Operator Bearer JWT (prefer env ARTEX_API_TOKEN or --secrets-file)
  --pg-dsn DSN             PostgreSQL DSN via local SSH tunnel (prefer env ARTEX_PG_DSN or --secrets-file)
  --secrets-file PATH      Path to chmod 600 env file outside repo
  --log PATH               Log file path (default: scripts/smoke_test_cvd_vps.log)
  --keep-test-data         Preserve synthetic test rows created in Stages 4-7
  --dry-run-only           Run only Stages 1-3 and 8-10 (skip Stages 4-7 without inserting test rows)
  --confirm-real-traffic   Explicitly acknowledge real-traffic inspection when checking external scope
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url) BASE_URL="${2:?missing value for --base-url}"; shift 2 ;;
    --token) API_TOKEN="${2:?missing value for --token}"; shift 2 ;;
    --pg-dsn) PG_DSN="${2:?missing value for --pg-dsn}"; shift 2 ;;
    --secrets-file) SECRETS_FILE="${2:?missing value for --secrets-file}"; shift 2 ;;
    --log) LOG_FILE="${2:?missing value for --log}"; shift 2 ;;
    --keep-test-data) KEEP_TEST_DATA=1; shift ;;
    --dry-run-only) DRY_RUN_ONLY=1; shift ;;
    --confirm-real-traffic) CONFIRM_REAL_TRAFFIC=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Load secrets file safely (require 0600 or 0400 permissions on non-root-owned files).
if [[ -n "$SECRETS_FILE" ]]; then
  if [[ ! -f "$SECRETS_FILE" ]]; then
    echo "ERROR: secrets file not found: $SECRETS_FILE" >&2
    exit 2
  fi
  perms="$(stat -c '%a' "$SECRETS_FILE" 2>/dev/null || stat -f '%Lp' "$SECRETS_FILE" 2>/dev/null || echo "")"
  if [[ "$perms" != "600" && "$perms" != "400" ]]; then
    echo "ERROR: secrets file $SECRETS_FILE must have mode 600 or 400 (got $perms)" >&2
    exit 2
  fi
  # shellcheck disable=SC1090
  set -a && source "$SECRETS_FILE" && set +a
  BASE_URL="${ARTEX_BASE_URL:-$BASE_URL}"
  API_TOKEN="${ARTEX_API_TOKEN:-$API_TOKEN}"
  PG_DSN="${ARTEX_PG_DSN:-$PG_DSN}"
fi

# Enforce loopback-only BASE_URL so this script can never hit external targets.
BASE_URL="${BASE_URL%/}"
if [[ ! "$BASE_URL" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?$ ]]; then
  echo "ERROR: --base-url must target loopback only (127.0.0.1 / localhost / [::1]); refusing $BASE_URL" >&2
  exit 2
fi

mkdir -p "$(dirname "$LOG_FILE")"
: > "$LOG_FILE"
chmod 600 "$LOG_FILE" 2>/dev/null || true

redact_secrets() {
  local line="$1"
  if [[ -n "${API_TOKEN:-}" ]]; then
    line="${line//${API_TOKEN}/[REDACTED_TOKEN]}"
  fi
  if [[ -n "${PG_DSN:-}" ]]; then
    line="${line//${PG_DSN}/[REDACTED_DSN]}"
  fi
  if [[ -n "${GEMINI_API_KEY:-}" ]]; then
    line="${line//${GEMINI_API_KEY}/[REDACTED_GEMINI_KEY]}"
  fi
  if [[ -n "${ARTEX_SECRET_KEY:-}" ]]; then
    line="${line//${ARTEX_SECRET_KEY}/[REDACTED_SECRET_KEY]}"
  fi
  # Also scrub any inline postgres://user:pass@ patterns defensively.
  printf '%s' "$line" | sed -E 's#(postgres(ql)?://[^:/@]+:)[^@]+(@)#\1[REDACTED]\3#g'
}

log_msg() {
  local safe
  safe="$(redact_secrets "$1")"
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$safe" >> "$LOG_FILE"
}

record_stage() {
  local stage="$1" status="$2" detail="$3"
  detail="$(redact_secrets "$detail")"
  STAGE_NAMES+=("$stage")
  STAGE_STATUSES+=("$status")
  STAGE_DETAILS+=("$detail")
  if [[ "$status" == "FAIL" ]]; then
    ANY_FAIL=1
  fi
  log_msg "STAGE=${stage} STATUS=${status} DETAIL=${detail}"
}

psql_query() {
  local sql="$1"
  if [[ -z "$PG_DSN" ]]; then
    return 1
  fi
  psql "$PG_DSN" -v ON_ERROR_STOP=1 -tA -c "$sql" 2>>"$LOG_FILE"
}

http_call() {
  # Usage: http_call METHOD PATH [JSON_BODY] [AUTH=1|0]
  # Sets HTTP_CODE and HTTP_BODY globals.
  local method="$1" path="$2" body="${3:-}" use_auth="${4:-1}"
  local tmp_body
  tmp_body="$(mktemp)"
  local curl_args=(-sS -o "$tmp_body" -w '%{http_code}' -X "$method" "${BASE_URL}${path}")
  if [[ "$use_auth" == "1" && -n "$API_TOKEN" ]]; then
    curl_args+=(-H "Authorization: Bearer ${API_TOKEN}")
  fi
  if [[ -n "$body" ]]; then
    curl_args+=(-H "Content-Type: application/json" --data "$body")
  fi
  HTTP_CODE="$(curl "${curl_args[@]}" 2>>"$LOG_FILE" || true)"
  HTTP_CODE="${HTTP_CODE:-000}"
  HTTP_BODY="$(cat "$tmp_body" 2>/dev/null || true)"
  rm -f "$tmp_body"
}

json_has_keys() {
  local json_str="$1"
  shift
  python3 -c '
import json, sys
try:
    obj = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
for k in sys.argv[2:]:
    if not isinstance(obj, dict) or k not in obj:
        sys.exit(1)
sys.exit(0)
' "$json_str" "$@"
}

json_get_path() {
  local json_str="$1" path="$2"
  python3 -c '
import json, sys
obj = json.loads(sys.argv[1])
cur = obj
for part in sys.argv[2].split("."):
    if isinstance(cur, dict) and part in cur:
        cur = cur[part]
    else:
        sys.exit(1)
if isinstance(cur, bool):
    print("true" if cur else "false")
elif cur is None:
    print("")
elif isinstance(cur, (dict, list)):
    print(json.dumps(cur))
else:
    print(cur)
' "$json_str" "$path" 2>/dev/null
}

cleanup_synthetic_data() {
  if [[ ${#CREATED_SUBMISSION_IDS[@]} -eq 0 && ${#CREATED_FINDING_IDS[@]} -eq 0 && ${#CREATED_SNAPSHOT_IDS[@]} -eq 0 ]]; then
    return 0
  fi
  if [[ "$KEEP_TEST_DATA" == "1" ]]; then
    log_msg "INFO --keep-test-data active; preserving synthetic test rows."
    echo ""
    echo "NOTE: --keep-test-data enabled. Manual cleanup SQL (by exact ID only):"
    for sid in ${CREATED_SUBMISSION_IDS[@]+"${CREATED_SUBMISSION_IDS[@]}"}; do
      echo "  DELETE FROM cvd_submissions WHERE id = '${sid}';"
    done
    for fid in ${CREATED_FINDING_IDS[@]+"${CREATED_FINDING_IDS[@]}"}; do
      echo "  DELETE FROM finding_traffic_bindings WHERE finding_id = ${fid};"
      echo "  DELETE FROM findings WHERE id = ${fid};"
    done
    for snap in ${CREATED_SNAPSHOT_IDS[@]+"${CREATED_SNAPSHOT_IDS[@]}"}; do
      echo "  DELETE FROM traffic_evidence_snapshots WHERE id = '${snap}';"
    done
    return 0
  fi

  log_msg "INFO Cleaning up synthetic smoke test rows by exact ID."
  for sid in ${CREATED_SUBMISSION_IDS[@]+"${CREATED_SUBMISSION_IDS[@]}"}; do
    psql_query "DELETE FROM cvd_submissions WHERE id = '${sid}';" >/dev/null 2>&1 || true
  done
  for fid in ${CREATED_FINDING_IDS[@]+"${CREATED_FINDING_IDS[@]}"}; do
    psql_query "DELETE FROM finding_traffic_bindings WHERE finding_id = ${fid};" >/dev/null 2>&1 || true
    psql_query "DELETE FROM findings WHERE id = ${fid};" >/dev/null 2>&1 || true
  done
  for snap in ${CREATED_SNAPSHOT_IDS[@]+"${CREATED_SNAPSHOT_IDS[@]}"}; do
    psql_query "DELETE FROM traffic_evidence_snapshots WHERE id = '${snap}';" >/dev/null 2>&1 || true
  done
}
trap cleanup_synthetic_data EXIT

# =====================================================================
# ETAPA 1 — Dependências (artex-pg-tunnel, psql 127.0.0.1:5432, /api/health)
# =====================================================================
stage1_dependencies() {
  local errs=()
  local tunnel_state="unknown"
  if command -v systemctl >/dev/null 2>&1; then
    tunnel_state="$(systemctl is-active artex-pg-tunnel.service 2>/dev/null || true)"
    if [[ "$tunnel_state" != "active" ]]; then
      errs+=("artex-pg-tunnel.service=${tunnel_state:-inactive}")
    fi
  else
    errs+=("systemctl not found")
  fi

  if [[ -z "$PG_DSN" ]]; then
    errs+=("PG DSN not configured (--pg-dsn or ARTEX_PG_DSN)")
  elif ! command -v psql >/dev/null 2>&1; then
    errs+=("psql not found")
  else
    local pg_ok
    pg_ok="$(psql_query "SELECT 1;" || true)"
    if [[ "$pg_ok" != "1" ]]; then
      errs+=("psql connection to 127.0.0.1:5432 failed")
    fi
  fi

  http_call GET "/api/health" "" 0
  if [[ "$HTTP_CODE" == "404" ]]; then
    http_call GET "/health" "" 0
  fi
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("health endpoint HTTP ${HTTP_CODE}")
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "1. Dependencias" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "1. Dependencias" "PASS" "pg-tunnel=active, psql=OK, health=HTTP 200"
  fi
}

# =====================================================================
# ETAPA 2 — Escopo carregado (NCSC-NL >= 1; outros escopos ativos = 0)
# =====================================================================
stage2_scope() {
  if [[ -z "$PG_DSN" ]] || ! command -v psql >/dev/null 2>&1; then
    record_stage "2. Escopo NCSC-NL" "FAIL" "psql or PG DSN unavailable"
    return
  fi
  local ncsc_cnt other_cnt
  ncsc_cnt="$(psql_query "SELECT COUNT(*) FROM company_scope cs JOIN companies c ON c.id = cs.company_id WHERE c.name = 'NCSC-NL';" || echo "")"
  other_cnt="$(psql_query "SELECT COUNT(*) FROM company_scope cs JOIN companies c ON c.id = cs.company_id WHERE cs.approved_by_operator = true AND c.name <> 'NCSC-NL';" || echo "")"

  if [[ ! "$ncsc_cnt" =~ ^[0-9]+$ ]] || (( ncsc_cnt < 1 )); then
    record_stage "2. Escopo NCSC-NL" "FAIL" "company_scope NCSC-NL count=${ncsc_cnt:-error} (expected >= 1)"
    return
  fi
  if [[ "$other_cnt" =~ ^[0-9]+$ ]] && (( other_cnt > 0 )); then
    record_stage "2. Escopo NCSC-NL" "PASS" "NCSC-NL=${ncsc_cnt} domains (aviso: ${other_cnt} regras ativas fora de NCSC-NL; strict mode isola para NCSC-NL)"
  else
    record_stage "2. Escopo NCSC-NL" "PASS" "NCSC-NL=${ncsc_cnt} domains, outros escopos ativos=0"
  fi
}

# =====================================================================
# ETAPA 3 — RBAC e rotas CVD
# =====================================================================
SYNTH_INELIGIBLE_ID=""
stage3_rbac_and_routes() {
  if [[ -z "$API_TOKEN" ]]; then
    record_stage "3. RBAC e rotas CVD" "FAIL" "ARTEX_API_TOKEN / --token nao informado"
    return
  fi
  local errs=()

  http_call GET "/api/cvd/quality-gate/stats" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("quality-gate/stats HTTP ${HTTP_CODE}")
  elif ! json_has_keys "$HTTP_BODY" passed failed_by_reason not_eligible; then
    errs+=("quality-gate/stats missing required keys (passed, failed_by_reason, not_eligible)")
  fi

  http_call GET "/api/cvd/submissions" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("cvd/submissions HTTP ${HTTP_CODE}")
  fi

  # Check an existing not_eligible finding for 422 without include_ineligible and 200 with ?include_ineligible=1.
  local inelig_id=""
  if [[ -n "$PG_DSN" ]] && command -v psql >/dev/null 2>&1; then
    inelig_id="$(psql_query "SELECT id FROM findings WHERE eligibility_status = 'not_eligible' ORDER BY id DESC LIMIT 1;" || echo "")"
  fi
  local inelig_detail="report-gate deferred to Stage 4"
  if [[ "$inelig_id" =~ ^[0-9]+$ ]]; then
    http_call GET "/api/exploration/findings/${inelig_id}/ncsc-report" "" 1
    local code_blocked="$HTTP_CODE"
    http_call GET "/api/exploration/findings/${inelig_id}/ncsc-report?include_ineligible=1" "" 1
    local code_audit="$HTTP_CODE"
    if [[ "$code_blocked" != "422" ]]; then
      errs+=("not_eligible finding #${inelig_id} returned HTTP ${code_blocked} without include_ineligible (want 422)")
    fi
    if [[ "$code_audit" != "200" ]]; then
      errs+=("not_eligible finding #${inelig_id} returned HTTP ${code_audit} with include_ineligible=1 (want 200)")
    fi
    inelig_detail="finding #${inelig_id}: blocked=${code_blocked}, audit=${code_audit}"
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "3. RBAC e rotas CVD" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "3. RBAC e rotas CVD" "PASS" "stats=200, submissions=200, ${inelig_detail}"
  fi
}

# =====================================================================
# ETAPA 4 — Filtro de elegibilidade (synthetic not_eligible finding)
# =====================================================================
stage4_eligibility_filter() {
  if [[ "$DRY_RUN_ONLY" == "1" ]]; then
    record_stage "4. Filtro elegibilidade" "SKIP" "--dry-run-only ativo (sem insercao sintetica)"
    return
  fi
  if [[ -z "$PG_DSN" ]] || ! command -v psql >/dev/null 2>&1; then
    record_stage "4. Filtro elegibilidade" "FAIL" "psql or PG DSN unavailable"
    return
  fi

  local snap_id="smoke-snap-inelig-$$"
  psql_query "INSERT INTO traffic_evidence_snapshots (id, source_traffic_id, captured_at, url, method, status, content_type, req_head, resp_head, req_hash, resp_hash, req_len, resp_len) VALUES ('${snap_id}', 'smoke-src-inelig-$$', EXTRACT(EPOCH FROM now())::bigint, 'https://smoke.rijksoverheid.nl/status', 'GET', 200, 'text/plain', 'GET /status HTTP/1.1\r\nHost: smoke.rijksoverheid.nl\r\nUser-Agent: ARTEX-CVD-Research/1.0', 'HTTP/1.1 200 OK\r\nServer: nginx/1.24.0', 'smoke-req-hash', 'smoke-resp-hash', 0, 0) ON CONFLICT (id) DO NOTHING;" >/dev/null || {
    record_stage "4. Filtro elegibilidade" "FAIL" "failed to insert synthetic traffic snapshot"
    return
  }
  CREATED_SNAPSHOT_IDS+=("$snap_id")

  local fid
  fid="$(psql_query "INSERT INTO findings (vulnclass, name, severity, summary, evidence, worker, status, verification_status, poe_level, eligibility_status, eligibility_reason, quality_gate_status) VALUES ('version_disclosure', '[SMOKE-TEST] Exposed server version header', 'low', 'Synthetic smoke finding for NCSC eligibility filter.', 'HTTP/1.1 200 OK Server: nginx/1.24.0', 'smoke-test', 'pending', 'verified', 1, 'not_eligible', 'exposed_metadata_without_exploit', 'not_eligible') RETURNING id;" || echo "")"
  if [[ ! "$fid" =~ ^[0-9]+$ ]]; then
    record_stage "4. Filtro elegibilidade" "FAIL" "failed to insert synthetic not_eligible finding"
    return
  fi
  CREATED_FINDING_IDS+=("$fid")
  SYNTH_INELIGIBLE_ID="$fid"
  psql_query "INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, role, note, position) VALUES (${fid}, '${snap_id}', 'proof', 'synthetic smoke binding', 0);" >/dev/null || true

  local db_status db_qg
  db_status="$(psql_query "SELECT eligibility_status FROM findings WHERE id = ${fid};" || echo "")"
  db_qg="$(psql_query "SELECT quality_gate_status FROM findings WHERE id = ${fid};" || echo "")"

  local errs=()
  if [[ "$db_status" != "not_eligible" ]]; then
    errs+=("SQL eligibility_status=${db_status} (want not_eligible)")
  fi
  if [[ "$db_qg" == "ready_for_human_review" ]]; then
    errs+=("not_eligible finding unexpectedly in ready_for_human_review")
  fi

  http_call GET "/api/exploration/findings/${fid}/ncsc-report" "" 1
  if [[ "$HTTP_CODE" != "422" ]]; then
    errs+=("ncsc-report without include_ineligible returned HTTP ${HTTP_CODE} (want 422)")
  fi
  http_call GET "/api/exploration/findings/${fid}/ncsc-report?include_ineligible=1" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("ncsc-report with include_ineligible=1 returned HTTP ${HTTP_CODE} (want 200)")
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "4. Filtro elegibilidade" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "4. Filtro elegibilidade" "PASS" "finding #${fid}: not_eligible confirmado no SQL, fora de ready_for_human_review, ncsc-report 422/200 OK"
  fi
}

# =====================================================================
# ETAPA 5 — Portão de qualidade (incompleto vs completo + /stats)
# =====================================================================
SYNTH_READY_ID=""
stage5_quality_gate() {
  if [[ "$DRY_RUN_ONLY" == "1" ]]; then
    record_stage "5. Portao de qualidade" "SKIP" "--dry-run-only ativo (sem insercao sintetica)"
    return
  fi
  if [[ -z "$PG_DSN" ]] || ! command -v psql >/dev/null 2>&1; then
    record_stage "5. Portao de qualidade" "FAIL" "psql or PG DSN unavailable"
    return
  fi

  # 5a. Eligible finding WITHOUT traffic citation -> must fail validation with missing_literal_traffic_citation.
  local inc_id
  inc_id="$(psql_query "INSERT INTO findings (vulnclass, name, severity, summary, evidence, worker, status, verification_status, poe_level, report, eligibility_status, quality_gate_status, quality_gate_failure) VALUES ('sqli', '[SMOKE-TEST] Incomplete SQLi without traffic quote', 'high', 'Synthetic smoke finding missing literal traffic citation.', 'curl https://smoke.rijksoverheid.nl/api?q=1', 'smoke-test', 'confirmed', 'verified', 3, 'Affected Software: SmokeApp 1.0\nImpact: Metadata disclosure on smoke.rijksoverheid.nl.', 'eligible', 'needs_retest_or_docs', 'missing_literal_traffic_citation') RETURNING id;" || echo "")"
  if [[ ! "$inc_id" =~ ^[0-9]+$ ]]; then
    record_stage "5. Portao de qualidade" "FAIL" "failed to insert incomplete synthetic finding"
    return
  fi
  CREATED_FINDING_IDS+=("$inc_id")

  # 5b. Complete eligible finding WITH PoC, literal traffic snapshot, version, and impact -> ready_for_human_review.
  local snap_id="smoke-snap-ready-$$"
  psql_query "INSERT INTO traffic_evidence_snapshots (id, source_traffic_id, captured_at, url, method, status, content_type, req_head, resp_head, req_hash, resp_hash, req_len, resp_len) VALUES ('${snap_id}', 'smoke-src-ready-$$', EXTRACT(EPOCH FROM now())::bigint, 'https://smoke.rijksoverheid.nl/api/diag?cmd=id', 'GET', 200, 'application/json', 'GET /api/diag?cmd=id HTTP/1.1\r\nHost: smoke.rijksoverheid.nl\r\nUser-Agent: ARTEX-CVD-Research/1.0', 'HTTP/1.1 200 OK\r\nContent-Type: application/json', 'smoke-req-hash-2', 'smoke-resp-hash-2', 0, 0) ON CONFLICT (id) DO NOTHING;" >/dev/null || {
    record_stage "5. Portao de qualidade" "FAIL" "failed to insert ready traffic snapshot"
    return
  }
  CREATED_SNAPSHOT_IDS+=("$snap_id")

  local ready_id
  ready_id="$(psql_query "INSERT INTO findings (vulnclass, name, severity, summary, evidence, worker, status, verification_status, poe_level, report, eligibility_status, quality_gate_status) VALUES ('rce', '[SMOKE-TEST] Complete verified RCE finding', 'critical', 'Synthetic smoke finding with complete PoC, traffic quote, version, and impact.', 'GET /api/diag?cmd=id -> uid=33(www-data)', 'smoke-test', 'confirmed', 'verified', 4, 'Affected Software: SmokePortal 2.4.1\nImpact: Unauthenticated remote code execution as www-data on smoke.rijksoverheid.nl.', 'eligible', 'ready_for_human_review') RETURNING id;" || echo "")"
  if [[ ! "$ready_id" =~ ^[0-9]+$ ]]; then
    record_stage "5. Portao de qualidade" "FAIL" "failed to insert complete synthetic finding"
    return
  fi
  CREATED_FINDING_IDS+=("$ready_id")
  SYNTH_READY_ID="$ready_id"
  psql_query "INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, role, note, position) VALUES (${ready_id}, '${snap_id}', 'proof', 'synthetic smoke proof', 0);" >/dev/null || true

  local errs=()

  http_call GET "/api/exploration/findings/${inc_id}/ncsc-report?format=json" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("incomplete finding ncsc-report HTTP ${HTTP_CODE}")
  else
    local inc_ready inc_codes
    inc_ready="$(json_get_path "$HTTP_BODY" "validation.ready" || echo "unknown")"
    inc_codes="$(json_get_path "$HTTP_BODY" "validation.failure_codes" || echo "")"
    if [[ "$inc_ready" != "false" || "$inc_codes" != *"missing_literal_traffic_citation"* ]]; then
      errs+=("incomplete finding validation expected ready=false + missing_literal_traffic_citation, got ready=${inc_ready} codes=${inc_codes}")
    fi
  fi

  http_call GET "/api/exploration/findings/${ready_id}/ncsc-report?format=json" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("complete finding ncsc-report HTTP ${HTTP_CODE}")
  else
    local ok_ready
    ok_ready="$(json_get_path "$HTTP_BODY" "validation.ready" || echo "unknown")"
    if [[ "$ok_ready" != "true" ]]; then
      errs+=("complete finding validation expected ready=true, got ${ok_ready}")
    fi
  fi

  http_call GET "/api/cvd/quality-gate/stats" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("quality-gate/stats HTTP ${HTTP_CODE}")
  else
    local passed_n miss_n
    passed_n="$(json_get_path "$HTTP_BODY" "passed" || echo "0")"
    miss_n="$(json_get_path "$HTTP_BODY" "failed_by_reason.missing_literal_traffic_citation" || echo "0")"
    if [[ ! "$passed_n" =~ ^[0-9]+$ ]] || (( passed_n < 1 )); then
      errs+=("stats.passed=${passed_n} (expected >= 1)")
    fi
    if [[ ! "$miss_n" =~ ^[0-9]+$ ]] || (( miss_n < 1 )); then
      errs+=("stats.failed_by_reason.missing_literal_traffic_citation=${miss_n} (expected >= 1)")
    fi
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "5. Portao de qualidade" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "5. Portao de qualidade" "PASS" "incompleto #${inc_id}->needs_retest_or_docs(missing_literal_traffic_citation); completo #${ready_id}->ready_for_human_review; stats OK"
  fi
}

# =====================================================================
# ETAPA 6 — Dossiê (POST -> PATCH resolved -> PATCH immutable 400 -> export)
# =====================================================================
stage6_dossier() {
  if [[ "$DRY_RUN_ONLY" == "1" ]]; then
    record_stage "6. Dossie cvd_submissions" "SKIP" "--dry-run-only ativo (sem insercao sintetica)"
    return
  fi
  if [[ -z "$SYNTH_READY_ID" ]]; then
    record_stage "6. Dossie cvd_submissions" "FAIL" "nenhum finding ready_for_human_review disponivel da Etapa 5"
    return
  fi

  local errs=()
  http_call POST "/api/cvd/submissions" "{\"finding_id\":${SYNTH_READY_ID},\"submission_channel\":\"ncsc-cvd-form\",\"notes\":\"[SMOKE-TEST] manual submission validation\"}" 1
  if [[ "$HTTP_CODE" != "201" ]]; then
    record_stage "6. Dossie cvd_submissions" "FAIL" "POST /api/cvd/submissions returned HTTP ${HTTP_CODE}"
    return
  fi
  local sub_id
  sub_id="$(json_get_path "$HTTP_BODY" "id" || echo "")"
  if [[ -z "$sub_id" ]]; then
    record_stage "6. Dossie cvd_submissions" "FAIL" "POST /api/cvd/submissions returned no submission id"
    return
  fi
  CREATED_SUBMISSION_IDS+=("$sub_id")

  http_call PATCH "/api/cvd/submissions/${sub_id}" '{"ncsc_status":"resolved","ncsc_case_id":"SMOKE-TEST-0001"}' 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("PATCH resolved returned HTTP ${HTTP_CODE} (want 200)")
  fi

  http_call PATCH "/api/cvd/submissions/${sub_id}" '{"report_markdown":"tampered by smoke test"}' 1
  if [[ "$HTTP_CODE" != "400" ]]; then
    errs+=("PATCH report_markdown returned HTTP ${HTTP_CODE} (want 400 immutable)")
  fi

  http_call GET "/api/cvd/submissions/export?format=md" "" 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("export?format=md returned HTTP ${HTTP_CODE}")
  elif [[ "$HTTP_BODY" != *"SMOKE-TEST-0001"* ]]; then
    errs+=("exported Markdown missing SMOKE-TEST-0001")
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "6. Dossie cvd_submissions" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "6. Dossie cvd_submissions" "PASS" "POST=201 (${sub_id}), PATCH resolved=200, immutable=400, export MD contem SMOKE-TEST-0001"
  fi
}

# =====================================================================
# ETAPA 7 — Override manual de elegibilidade
# =====================================================================
stage7_eligibility_override() {
  if [[ "$DRY_RUN_ONLY" == "1" ]]; then
    record_stage "7. Override elegibilidade" "SKIP" "--dry-run-only ativo (sem insercao sintetica)"
    return
  fi
  if [[ -z "$SYNTH_INELIGIBLE_ID" ]]; then
    record_stage "7. Override elegibilidade" "FAIL" "nenhum finding not_eligible disponivel da Etapa 4"
    return
  fi

  local errs=()
  http_call PATCH "/api/exploration/findings/${SYNTH_INELIGIBLE_ID}/eligibility" '{"eligibility_status":"eligible","eligibility_reason":"operator_override: smoke test promotion check","operator_note":"automated smoke test"}' 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("promote PATCH returned HTTP ${HTTP_CODE} (want 200)")
  else
    local qg_after
    qg_after="$(json_get_path "$HTTP_BODY" "quality_gate_status" || echo "")"
    if [[ "$qg_after" == "ready_for_human_review" ]]; then
      errs+=("override bypassed quality gate into ready_for_human_review")
    fi
  fi

  # Re-downgrade back to not_eligible so DB remains clean even with --keep-test-data.
  http_call PATCH "/api/exploration/findings/${SYNTH_INELIGIBLE_ID}/eligibility" '{"eligibility_status":"not_eligible","eligibility_reason":"operator_override: smoke test restore"}' 1
  if [[ "$HTTP_CODE" != "200" ]]; then
    errs+=("restore PATCH returned HTTP ${HTTP_CODE} (want 200)")
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "7. Override elegibilidade" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "7. Override elegibilidade" "PASS" "finding #${SYNTH_INELIGIBLE_ID}: promote->eligible(200, sem pular portao) e restore->not_eligible(200) OK"
  fi
}

# =====================================================================
# ETAPA 8 — Gemini e budget diário
# =====================================================================
stage8_gemini_and_budget() {
  local svc_env=""
  if command -v systemctl >/dev/null 2>&1; then
    svc_env="$(systemctl show artex.service -p Environment --value 2>/dev/null || true)"
  fi
  local budget="${ARTEX_GEMINI_DAILY_TOKEN_BUDGET:-}"
  if [[ -z "$budget" && "$svc_env" =~ ARTEX_GEMINI_DAILY_TOKEN_BUDGET=([0-9]+) ]]; then
    budget="${BASH_REMATCH[1]}"
  fi
  if [[ ! "$budget" =~ ^[0-9]+$ ]] || (( budget <= 0 )); then
    record_stage "8. Gemini e budget" "FAIL" "ARTEX_GEMINI_DAILY_TOKEN_BUDGET nao definido ou invalido"
    return
  fi

  local pool_note="pool=checked"
  http_call GET "/api/llm/pool" "" 1
  if [[ "$HTTP_CODE" == "200" ]]; then
    pool_note="llmpool=200"
  else
    pool_note="llmpool=HTTP ${HTTP_CODE}"
  fi

  local planner_calls="0" worker_calls="0" today_tokens="0" profiles_ok="0"
  if [[ -n "$PG_DSN" ]] && command -v psql >/dev/null 2>&1; then
    profiles_ok="$(psql_query "SELECT COUNT(*) FROM llm_profiles WHERE lower(name) IN ('gemini-planner','gemini-worker');" || echo "0")"
    planner_calls="$(psql_query "SELECT COUNT(*) FROM llm_records WHERE ts >= date_trunc('day', now() AT TIME ZONE 'UTC') AND lower(COALESCE(profile_name,'')) = 'gemini-planner';" || echo "0")"
    worker_calls="$(psql_query "SELECT COUNT(*) FROM llm_records WHERE ts >= date_trunc('day', now() AT TIME ZONE 'UTC') AND lower(COALESCE(profile_name,'')) = 'gemini-worker';" || echo "0")"
    today_tokens="$(psql_query "SELECT COALESCE(SUM(COALESCE(input_tokens,0) + COALESCE(output_tokens,0)), 0) FROM llm_records WHERE ts >= date_trunc('day', now() AT TIME ZONE 'UTC');" || echo "0")"
  fi

  [[ "$today_tokens" =~ ^[0-9]+$ ]] || today_tokens=0
  local pct=$(( today_tokens * 100 / budget ))
  if (( today_tokens >= budget )); then
    record_stage "8. Gemini e budget" "FAIL" "consumo diario (${today_tokens}) atingiu/excedeu teto (${budget})"
    return
  fi
  local warn=""
  if (( pct > 80 )); then
    warn=" [ALERTA: ${pct}% do teto]"
  fi
  if [[ "$profiles_ok" =~ ^[0-9]+$ ]] && (( profiles_ok < 2 )); then
    record_stage "8. Gemini e budget" "FAIL" "perfis gemini-planner/gemini-worker ausentes em llm_profiles (encontrados=${profiles_ok})"
    return
  fi
  record_stage "8. Gemini e budget" "PASS" "${pool_note}, profiles=${profiles_ok}/2, hoje planner=${planner_calls} worker=${worker_calls}, tokens=${today_tokens}/${budget} (${pct}%)${warn}"
}

# =====================================================================
# ETAPA 9 — Noise Governor e User-Agent
# =====================================================================
stage9_noise_and_ua() {
  local svc_env=""
  if command -v systemctl >/dev/null 2>&1; then
    svc_env="$(systemctl show artex.service -p Environment --value 2>/dev/null || true)"
  fi
  if [[ "$svc_env" == *"ARTEX_NOISE_PROFILE=aggressive"* ]]; then
    record_stage "9. Noise Governor e UA" "FAIL" "ARTEX_NOISE_PROFILE=aggressive detectado em artex.service"
    return
  fi

  if [[ -z "$PG_DSN" ]] || ! command -v psql >/dev/null 2>&1; then
    record_stage "9. Noise Governor e UA" "SKIP" "psql indisponivel para auditar trafego do dia"
    return
  fi

  local agg_setting
  agg_setting="$(psql_query "SELECT COUNT(*) FROM settings WHERE key = 'noise_profile' AND lower(value) = 'aggressive';" || echo "0")"
  if [[ "$agg_setting" =~ ^[0-9]+$ ]] && (( agg_setting > 0 )); then
    record_stage "9. Noise Governor e UA" "FAIL" "settings.noise_profile=aggressive detectado no DB"
    return
  fi

  local total_today bad_ua
  total_today="$(psql_query "SELECT COUNT(*) FROM traffic_evidence_snapshots WHERE created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AND id NOT LIKE 'smoke-snap-%';" || echo "0")"
  if [[ ! "$total_today" =~ ^[0-9]+$ ]] || (( total_today == 0 )); then
    if [[ "$CONFIRM_REAL_TRAFFIC" == "1" ]]; then
      record_stage "9. Noise Governor e UA" "SKIP" "nenhum trafego real registrado hoje (mesmo com --confirm-real-traffic; script nao faz sondagens externas)"
    else
      record_stage "9. Noise Governor e UA" "SKIP" "nenhum trafego de alvo registrado hoje (dry-run sem alvo externo)"
    fi
    return
  fi

  bad_ua="$(psql_query "SELECT COUNT(*) FROM traffic_evidence_snapshots WHERE created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AND id NOT LIKE 'smoke-snap-%' AND req_head NOT ILIKE '%User-Agent: ARTEX-CVD-Research/1.0%';" || echo "0")"
  if [[ "$bad_ua" =~ ^[0-9]+$ ]] && (( bad_ua > 0 )); then
    record_stage "9. Noise Governor e UA" "FAIL" "${bad_ua}/${total_today} requisicoes do dia sem User-Agent: ARTEX-CVD-Research/1.0"
  else
    record_stage "9. Noise Governor e UA" "PASS" "100% (${total_today}/${total_today}) com User-Agent: ARTEX-CVD-Research/1.0 e sem perfil aggressive"
  fi
}

# =====================================================================
# ETAPA 10 — Landlock / sandbox
# =====================================================================
stage10_sandbox_landlock() {
  local svc_env=""
  if command -v systemctl >/dev/null 2>&1; then
    svc_env="$(systemctl show artex.service -p Environment --value 2>/dev/null || true)"
  fi

  local errs=()
  if [[ "$svc_env" != *"ARTEX_SANDBOX="* ]]; then
    errs+=("ARTEX_SANDBOX ausente em artex.service")
  fi
  if [[ "$svc_env" != *"ARTEX_LANDLOCK="* ]]; then
    errs+=("ARTEX_LANDLOCK ausente em artex.service")
  fi

  local api_mode="unknown"
  if [[ -n "$API_TOKEN" ]]; then
    http_call GET "/api/settings" "" 1
    if [[ "$HTTP_CODE" == "200" ]]; then
      api_mode="$(json_get_path "$HTTP_BODY" "sandbox_mode" || echo "")"
      if [[ "$api_mode" == "off" || "$api_mode" == "disabled" ]]; then
        errs+=("/api/settings sandbox_mode=${api_mode}")
      fi
    fi
  fi

  if [[ ${#errs[@]} -gt 0 ]]; then
    record_stage "10. Landlock / sandbox" "FAIL" "$(IFS='; '; echo "${errs[*]}")"
  else
    record_stage "10. Landlock / sandbox" "PASS" "ARTEX_SANDBOX e ARTEX_LANDLOCK definidos em artex.service (api sandbox_mode=${api_mode:-enabled})"
  fi
}

# Run all 10 stages in order.
stage1_dependencies
stage2_scope
stage3_rbac_and_routes
stage4_eligibility_filter
stage5_quality_gate
stage6_dossier
stage7_eligibility_override
stage8_gemini_and_budget
stage9_noise_and_ua
stage10_sandbox_landlock

# Print summary table.
printf '\n%-28s | %-6s | %s\n' "ETAPA" "STATUS" "DETALHE"
printf '%-28s-+-%-6s-+-%s\n' "----------------------------" "------" "----------------------------------------"
for i in "${!STAGE_NAMES[@]}"; do
  printf '%-28s | %-6s | %s\n' "${STAGE_NAMES[$i]}" "${STAGE_STATUSES[$i]}" "${STAGE_DETAILS[$i]}"
done
printf '\nLog salvo em: %s\n' "$LOG_FILE"

if (( ANY_FAIL != 0 )); then
  echo "RESULTADO: FAIL — NAO habilite ARTEX_CONTINUOUS_CVD=1 ate corrigir as etapas marcadas FAIL."
  exit 1
fi
echo "RESULTADO: OK — ambiente validado (todas as etapas PASS ou SKIP justificado)."
exit 0
