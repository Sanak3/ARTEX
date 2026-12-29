#!/usr/bin/env bash
# Bootstrap ARTEX for 24/7 NCSC-NL Coordinated Vulnerability Disclosure (CVD)
# operation using dual-tier Gemini profiles (gemini-planner / gemini-worker).
#
# Idempotent: safe to re-run to refresh the NCSC-NL scope allowlist and verify
# database readiness before starting/restarting systemd service artex.service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ENV_FILE="${ARTEX_ENV_FILE:-/etc/artex/artex.env}"
if [[ -f "${ENV_FILE}" ]]; then
    # shellcheck disable=SC1090
    set -a && source "${ENV_FILE}" && set +a
elif [[ -f "${REPO_ROOT}/.env" ]]; then
    # shellcheck disable=SC1091
    set -a && source "${REPO_ROOT}/.env" && set +a
fi

if [[ -z "${ARTEX_PG_DSN:-}" ]]; then
    echo "ERROR: ARTEX_PG_DSN is not set. Configure ${ENV_FILE} or .env first." >&2
    exit 1
fi

DUTCH_DOMAINS_FILE="${1:-}"

echo "[1/4] Checking PostgreSQL connectivity..."
psql "${ARTEX_PG_DSN}" -v ON_ERROR_STOP=1 -c "SELECT now();" >/dev/null

echo "[2/4] Loading NCSC-NL CVD scope allowlist into PostgreSQL..."
if [[ -n "${DUTCH_DOMAINS_FILE}" && -f "${DUTCH_DOMAINS_FILE}" ]]; then
    echo "      Importing official dutch-domains list from ${DUTCH_DOMAINS_FILE}..."
    if command -v import-dutch-domains >/dev/null 2>&1; then
        import-dutch-domains --input "${DUTCH_DOMAINS_FILE}" --company "NCSC-NL" --apply
    else
        (cd "${REPO_ROOT}" && go run ./cmd/import-dutch-domains --input "${DUTCH_DOMAINS_FILE}" --company "NCSC-NL" --apply)
    fi
else
    psql "${ARTEX_PG_DSN}" -v ON_ERROR_STOP=1 -f "${REPO_ROOT}/scripts/seed_ncsc_nl_scope.sql"
fi

echo "[3/4] Seeding Gemini dual-tier profiles (gemini-planner / gemini-worker) and quiet CVD defaults..."
psql "${ARTEX_PG_DSN}" -v ON_ERROR_STOP=1 -f "${REPO_ROOT}/scripts/seed_gemini_ncsc.sql"

echo "[4/4] Verifying scope allowlist & agent bindings..."
psql "${ARTEX_PG_DSN}" -v ON_ERROR_STOP=1 -c "
SELECT c.name AS company, COUNT(cs.id) AS scope_domains
FROM companies c
LEFT JOIN company_scope cs ON cs.company_id = c.id AND cs.kind = 'domain'
WHERE c.name = 'NCSC-NL'
GROUP BY c.name;

SELECT a.key AS agent, p.name AS profile, p.format, p.model, p.pool_exclude
FROM agents a
LEFT JOIN llm_profiles p ON p.id = a.llm_profile_id
WHERE a.key IN ('planner','mainagent','goals','worker','retester','reporter')
ORDER BY a.key;
"

cat <<'EOF'

Bootstrap complete.
Next steps:
  1. Store your GEMINI_API_KEY in the Web UI (System -> LLM Profiles) for encrypted-at-rest
     storage, or set GEMINI_API_KEY in /etc/artex/artex.env (chmod 600).
  2. Keep ARTEX_STRICT_SCOPE_COMPANY=NCSC-NL, ARTEX_NOISE_PROFILE=quiet,
     ARTEX_TARGET_USER_AGENT=ARTEX-CVD-Research/1.0, and ARTEX_GEMINI_DAILY_TOKEN_BUDGET set.
  3. Enable ARTEX_CONTINUOUS_CVD=1 once dry-run validation succeeds, then start systemd:
       sudo systemctl enable --now artex-pg-tunnel.service artex.service artex-scope-refresh.timer
       journalctl -u artex -f
EOF
