#!/usr/bin/env bash
set -euo pipefail

# Local mock test suite for scripts/smoke_test_cvd_vps.sh.
# Uses a local Python HTTP mock server (127.0.0.1 ephemeral port) and fake
# systemctl/psql shims backed by a temporary SQLite DB — zero external network
# calls and zero production PostgreSQL dependency.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMOKE_SCRIPT="${ROOT_DIR}/scripts/smoke_test_cvd_vps.sh"

TMP_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

MOCK_BIN="${TMP_DIR}/bin"
mkdir -p "$MOCK_BIN"
STATE_DB="${TMP_DIR}/mock_state.db"
PORT_FILE="${TMP_DIR}/mock_port"
FAIL_HEALTH_FLAG="${TMP_DIR}/fail_health"

# Initialize SQLite backing store mirroring the exact tables queried by smoke_test_cvd_vps.sh.
python3 - "$STATE_DB" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
cur = conn.cursor()
cur.executescript("""
CREATE TABLE companies (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
CREATE TABLE company_scope (id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, domain TEXT, approved_by_operator INTEGER DEFAULT 1);
CREATE TABLE findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vulnclass TEXT, name TEXT, severity TEXT, summary TEXT, evidence TEXT,
  worker TEXT, status TEXT, verification_status TEXT, poe_level INTEGER,
  report TEXT DEFAULT '', eligibility_status TEXT DEFAULT '',
  eligibility_reason TEXT DEFAULT '', quality_gate_status TEXT DEFAULT '',
  quality_gate_failure TEXT DEFAULT '', updated_by TEXT DEFAULT ''
);
CREATE TABLE traffic_evidence_snapshots (
  id TEXT PRIMARY KEY, source_traffic_id TEXT, captured_at INTEGER, url TEXT,
  method TEXT, status INTEGER, content_type TEXT, req_head TEXT, resp_head TEXT,
  req_hash TEXT, resp_hash TEXT, req_len INTEGER, resp_len INTEGER,
  created_at TEXT DEFAULT (datetime('now'))
);
CREATE TABLE finding_traffic_bindings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, snapshot_id TEXT,
  role TEXT, note TEXT, position INTEGER
);
CREATE TABLE cvd_submissions (
  id TEXT PRIMARY KEY, finding_id INTEGER, company_scope TEXT, report_markdown TEXT,
  report_json TEXT, ncsc_case_id TEXT, ncsc_status TEXT, notes TEXT
);
CREATE TABLE llm_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT);
CREATE TABLE llm_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, profile_name TEXT,
  input_tokens INTEGER, output_tokens INTEGER, ts TEXT DEFAULT (datetime('now'))
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);

INSERT INTO companies (name) VALUES ('NCSC-NL');
INSERT INTO company_scope (company_id, domain, approved_by_operator) VALUES (1, 'rijksoverheid.nl', 1);
INSERT INTO llm_profiles (name) VALUES ('gemini-planner'), ('gemini-worker');
INSERT INTO llm_records (profile_name, input_tokens, output_tokens) VALUES ('gemini-planner', 1200, 300), ('gemini-worker', 800, 200);
INSERT INTO settings (key, value) VALUES ('noise_profile', 'quiet');
""")
conn.commit()
conn.close()
PY

# Start local HTTP mock server on 127.0.0.1:0 (ephemeral port).
python3 - "$STATE_DB" "$PORT_FILE" "$FAIL_HEALTH_FLAG" <<'PY' &
import http.server, json, os, re, sqlite3, sys, urllib.parse, uuid

db_path, port_file, fail_health_flag = sys.argv[1], sys.argv[2], sys.argv[3]
EXPECTED_TOKEN = "mock-secret-bearer-token-999"

def get_db():
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_json(self, code, payload):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def check_auth(self):
        if self.headers.get("Authorization") != f"Bearer {EXPECTED_TOKEN}":
            self.send_json(401, {"error": "unauthorized"})
            return False
        return True

    def read_json(self):
        n = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(n).decode() or "{}")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        p = parsed.path

        if p in ("/api/health", "/health"):
            if os.path.exists(fail_health_flag):
                self.send_json(500, {"status": "unhealthy"})
            else:
                self.send_json(200, {"status": "ok"})
            return

        if not self.check_auth():
            return

        conn = get_db()
        try:
            if p == "/api/cvd/quality-gate/stats":
                rows = conn.execute("SELECT eligibility_status, quality_gate_status, quality_gate_failure FROM findings").fetchall()
                passed = 0
                not_elig = 0
                failed = {}
                for r in rows:
                    if r["eligibility_status"] == "not_eligible" or r["quality_gate_status"] == "not_eligible":
                        not_elig += 1
                    elif r["quality_gate_status"] == "ready_for_human_review":
                        passed += 1
                    elif r["quality_gate_status"] == "needs_retest_or_docs":
                        for c in (r["quality_gate_failure"] or "").split(","):
                            c = c.strip()
                            if c:
                                failed[c] = failed.get(c, 0) + 1
                self.send_json(200, {"passed": passed, "failed_by_reason": failed, "not_eligible": not_elig})
                return

            if p == "/api/cvd/submissions":
                rows = [dict(r) for r in conn.execute("SELECT * FROM cvd_submissions").fetchall()]
                self.send_json(200, {"submissions": rows, "count": len(rows)})
                return

            if p == "/api/cvd/submissions/export":
                rows = [dict(r) for r in conn.execute("SELECT * FROM cvd_submissions").fetchall()]
                lines = ["# NCSC-NL CVD Dossier"]
                for r in rows:
                    lines.append(f"- Case: {r.get('ncsc_case_id') or ''} Status: {r.get('ncsc_status')}")
                raw = "\n".join(lines).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if p == "/api/llm/pool":
                self.send_json(200, {"status": "ok", "profiles": ["gemini-planner", "gemini-worker"]})
                return

            if p == "/api/settings":
                self.send_json(200, {"sandbox_mode": "required", "noise_profile": "quiet"})
                return

            m = re.match(r"^/api/exploration/findings/(\d+)/ncsc-report$", p)
            if m:
                fid = int(m.group(1))
                row = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
                if not row:
                    self.send_json(404, {"error": "not found"})
                    return
                if row["eligibility_status"] == "not_eligible" and qs.get("include_ineligible", ["0"])[0] != "1":
                    self.send_json(422, {"error": "finding is not_eligible"})
                    return
                bindings = conn.execute("SELECT COUNT(*) FROM finding_traffic_bindings WHERE finding_id = ?", (fid,)).fetchone()[0]
                if bindings == 0:
                    val = {"ready": False, "failure_codes": ["missing_literal_traffic_citation"]}
                else:
                    val = {"ready": True, "failure_codes": []}
                if qs.get("format", ["md"])[0] == "json":
                    self.send_json(200, {"report": {"finding_id": fid, "auto_submit_allowed": False}, "validation": val})
                else:
                    raw = b"# NCSC-NL CVD Report\n> HUMAN REVIEW REQUIRED"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/markdown")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                return

            self.send_json(404, {"error": "unknown route"})
        finally:
            conn.close()

    def do_POST(self):
        if not self.check_auth():
            return
        if self.path == "/api/cvd/submissions":
            body = self.read_json()
            sid = str(uuid.uuid4())
            conn = get_db()
            conn.execute(
                "INSERT INTO cvd_submissions (id, finding_id, company_scope, report_markdown, report_json, ncsc_status, notes) VALUES (?,?,?,?,?,?,?)",
                (sid, body["finding_id"], "NCSC-NL", "# Snapshot", "{}", "submitted", body.get("notes", "")),
            )
            conn.commit()
            conn.close()
            self.send_json(201, {"id": sid, "finding_id": body["finding_id"], "ncsc_status": "submitted"})
            return
        self.send_json(404, {"error": "unknown route"})

    def do_PATCH(self):
        if not self.check_auth():
            return
        body = self.read_json()
        conn = get_db()
        try:
            m = re.match(r"^/api/cvd/submissions/([^/]+)$", self.path)
            if m:
                sid = m.group(1)
                if "report_markdown" in body or "report_json" in body:
                    self.send_json(400, {"error": "report snapshot is immutable after submission"})
                    return
                conn.execute(
                    "UPDATE cvd_submissions SET ncsc_status = COALESCE(?, ncsc_status), ncsc_case_id = COALESCE(?, ncsc_case_id) WHERE id = ?",
                    (body.get("ncsc_status"), body.get("ncsc_case_id"), sid),
                )
                conn.commit()
                self.send_json(200, {"id": sid, "ncsc_status": body.get("ncsc_status"), "ncsc_case_id": body.get("ncsc_case_id")})
                return

            m = re.match(r"^/api/exploration/findings/(\d+)/eligibility$", self.path)
            if m:
                fid = int(m.group(1))
                st = body.get("eligibility_status", "")
                reason = body.get("eligibility_reason", "")
                if st not in ("eligible", "not_eligible") or not reason.startswith("operator_override:"):
                    self.send_json(400, {"error": "invalid override"})
                    return
                next_qg = "" if st == "eligible" else "not_eligible"
                conn.execute(
                    "UPDATE findings SET eligibility_status = ?, eligibility_reason = ?, quality_gate_status = ?, updated_by = 'mock-op' WHERE id = ?",
                    (st, reason, next_qg, fid),
                )
                conn.commit()
                self.send_json(200, {
                    "finding_id": fid,
                    "eligibility_status": st,
                    "eligibility_reason": reason,
                    "quality_gate_status": next_qg,
                    "operator_override": True,
                })
                return

            self.send_json(404, {"error": "unknown route"})
        finally:
            conn.close()

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 40); do
  [[ -s "$PORT_FILE" ]] && break
  sleep 0.1
done
MOCK_PORT="$(cat "$PORT_FILE")"
MOCK_URL="http://127.0.0.1:${MOCK_PORT}"

# Fake systemctl shim.
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "is-active" && "$2" == "artex-pg-tunnel.service" ]]; then
  echo "active"
  exit 0
fi
if [[ "$1" == "show" && "$2" == "artex.service" ]]; then
  echo "ARTEX_SANDBOX=required ARTEX_LANDLOCK=1 ARTEX_NOISE_PROFILE=quiet ARTEX_GEMINI_DAILY_TOKEN_BUDGET=2000000"
  exit 0
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

# Fake psql shim translating the smoke script's PG queries onto the temporary SQLite DB.
cat > "${MOCK_BIN}/psql" <<EOF
#!/usr/bin/env python3
import re, sqlite3, sys

db_path = "${STATE_DB}"
sql = ""
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "-c" and i + 1 < len(args):
        sql = args[i + 1]

# Minimal PG -> SQLite syntax translations for smoke script queries.
s = sql
s = re.sub(r"EXTRACT\(EPOCH FROM now\(\)\)::bigint", "strftime('%s','now')", s, flags=re.I)
s = re.sub(r"date_trunc\('day',\s*now\(\)\s*AT TIME ZONE 'UTC'\)", "date('now')", s, flags=re.I)
s = re.sub(r"\bILIKE\b", "LIKE", s, flags=re.I)
s = re.sub(r"\bapproved_by_operator\s*=\s*true\b", "approved_by_operator = 1", s, flags=re.I)

conn = sqlite3.connect(db_path)
cur = conn.cursor()
cur.execute(s)
rows = cur.fetchall()
conn.commit()
conn.close()
for r in rows:
    print("|".join("" if v is None else str(v) for v in r))
EOF
chmod +x "${MOCK_BIN}/psql"

export PATH="${MOCK_BIN}:${PATH}"
TOKEN="mock-secret-bearer-token-999"
DSN="postgres://artex:super-secret-db-pass@127.0.0.1:5432/artex?sslmode=disable"

echo "=== Case 1: All stages PASS/SKIP -> exit 0 + cleanup + no secrets in log ==="
LOG1="${TMP_DIR}/run1.log"
"$SMOKE_SCRIPT" --base-url "$MOCK_URL" --token "$TOKEN" --pg-dsn "$DSN" --log "$LOG1"
if grep -qE "super-secret-db-pass|mock-secret-bearer-token-999" "$LOG1"; then
  echo "FAIL: secret leaked into log file!" >&2
  exit 1
fi
rem_f="$(sqlite3 "$STATE_DB" "SELECT COUNT(*) FROM findings;")"
rem_s="$(sqlite3 "$STATE_DB" "SELECT COUNT(*) FROM cvd_submissions;")"
if [[ "$rem_f" != "0" || "$rem_s" != "0" ]]; then
  echo "FAIL: expected synthetic rows cleaned up (findings=${rem_f}, submissions=${rem_s})" >&2
  exit 1
fi

echo "=== Case 2: Simulated health 500 -> exit 1 with stage 1 marked FAIL ==="
touch "$FAIL_HEALTH_FLAG"
LOG2="${TMP_DIR}/run2.log"
set +e
OUT2="$("$SMOKE_SCRIPT" --base-url "$MOCK_URL" --token "$TOKEN" --pg-dsn "$DSN" --dry-run-only --log "$LOG2" 2>&1)"
RC2=$?
set -e
rm -f "$FAIL_HEALTH_FLAG"
if [[ "$RC2" -eq 0 ]]; then
  echo "FAIL: expected exit code != 0 when health returns 500" >&2
  exit 1
fi
if ! grep -q "1. Dependencias.*| FAIL" <<<"$OUT2"; then
  echo "FAIL: stage 1 not marked FAIL in output:" >&2
  echo "$OUT2" >&2
  exit 1
fi

echo "=== Case 3: --dry-run-only skips Stages 4-7 and exits 0 ==="
LOG3="${TMP_DIR}/run3.log"
OUT3="$("$SMOKE_SCRIPT" --base-url "$MOCK_URL" --token "$TOKEN" --pg-dsn "$DSN" --dry-run-only --log "$LOG3")"
for st in "4. Filtro elegibilidade" "5. Portao de qualidade" "6. Dossie cvd_submissions" "7. Override elegibilidade"; do
  if ! grep -q "${st}.*| SKIP" <<<"$OUT3"; then
    echo "FAIL: expected ${st} to be SKIP in --dry-run-only mode" >&2
    echo "$OUT3" >&2
    exit 1
  fi
done
rem_f="$(sqlite3 "$STATE_DB" "SELECT COUNT(*) FROM findings;")"
if [[ "$rem_f" != "0" ]]; then
  echo "FAIL: --dry-run-only must not insert synthetic findings (got ${rem_f})" >&2
  exit 1
fi

echo "=== Case 4: --keep-test-data preserves synthetic records ==="
LOG4="${TMP_DIR}/run4.log"
"$SMOKE_SCRIPT" --base-url "$MOCK_URL" --token "$TOKEN" --pg-dsn "$DSN" --keep-test-data --log "$LOG4" >/dev/null
kept_f="$(sqlite3 "$STATE_DB" "SELECT COUNT(*) FROM findings;")"
kept_s="$(sqlite3 "$STATE_DB" "SELECT COUNT(*) FROM cvd_submissions;")"
if [[ "$kept_f" -lt 3 || "$kept_s" -lt 1 ]]; then
  echo "FAIL: --keep-test-data did not preserve synthetic rows (findings=${kept_f}, submissions=${kept_s})" >&2
  exit 1
fi

echo "ALL SMOKE TEST SUITE CHECKS PASSED (4/4)."
