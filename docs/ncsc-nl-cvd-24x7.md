# ARTEX 24/7 NCSC-NL CVD Operations Guide (Gemini)

This guide covers configuring and running **ARTEX** 24/7 on a VPS with **Google AI Gemini** as the dual-tier LLM engine under strict **NCSC-NL Coordinated Vulnerability Disclosure (CVD)** guardrails.

---

## 1. Dual-Tier Gemini LLM Architecture

ARTEX isolates high-reasoning orchestration from execution workers via `llmpool.RoleRouter` (`llmpool/router.go`) and `agent.FromEnvForRole` (`agent/provider.go`):

| Tier | Agent Keys | Profile / Model | Fallback Policy |
| --- | --- | --- | --- |
| **Orchestrator** | `planner`, `mainagent`, `goals`, `reporter`, `finding_review`, `retester` | `gemini-planner` (default `gemini-3.8-flash`; legacy `Carbon` still supported) | **Never** falls back to worker tier (`pool_exclude = true`) |
| **Worker** | `worker`, `worker-*`, `triage`, `initial_triage`, `executor` | `gemini-worker` (default `gemini-3.8-flash`; legacy `Neon` / `Hydrogen` still supported) | **Never** spills into planner tier |

- **Wire protocol:** Google AI's official OpenAI-compatible Chat Completions endpoint (`https://generativelanguage.googleapis.com/v1beta/openai`) with streaming and full function calling.
- **Gemini `code_execution` sandbox notice:** Google AI's built-in `code_execution` sandbox is **stateless** and has **no public internet access**. Never rely on it for target network probes; all real target HTTP/scanner traffic must originate from ARTEX workers through the local recording MITM proxy (`127.0.0.1:8788`).
- **API key hygiene:** Store `GEMINI_API_KEY` either encrypted at rest in PostgreSQL (via the Web UI **System → LLM Profiles**) or in `/etc/artex/artex.env` (`chmod 600`). At startup, `server.ScrubSecretEnv()` strips `GEMINI_API_KEY` and all other secret env vars before child shell processes or MCP servers can spawn.
- **Budgets:**
  - Per-task: `ARTEX_TASK_BUDGET_TOKENS=500000`, `ARTEX_TASK_BUDGET_TURNS=80` (active by default)
  - Per-intent: `ARTEX_INTENT_BUDGET_TOKENS=120000`, `ARTEX_INTENT_BUDGET_TURNS=20` (active by default)
  - Daily Gemini ceiling: `ARTEX_GEMINI_DAILY_TOKEN_BUDGET=2000000` (UTC day; `llmpool.DailyTokenBudget` pauses further LLM calls until UTC midnight without failing over across tiers).

---

## 2. Strict NCSC-NL CVD Safeguards

Setting `ARTEX_STRICT_SCOPE_COMPANY=NCSC-NL` enables four interlocked safeguards that **cannot** be bypassed by individual tasks or API settings:

1. **Mandatory Strict Target Gate (`intercept/target_gate.go`, `intercept/target_dial.go`, `intercept/target_redirect.go`):**
   - Automatically forced on for every task.
   - Blocks any hostname outside `company_scope` (`NCSC-NL` / Rijksoverheid allowlist), bare IP literals, CIDRs, and third-party redirect hops with `TARGET_OUT_OF_SCOPE`.
   - Re-resolves DNS fresh at dial time (`PinnedDialer`), blocks private/loopback/link-local/CGNAT IPs (`out_of_scope_private_ip` against DNS rebinding), and connects only to the verified public IP addresses.
   - Fails closed if `company_scope` is empty.
2. **Conservative Noise Governor (`egress/egress.go`, `server/server.go`):**
   - Defaults to `quiet`: **2 req/s per host**, burst **4**, **1 request in-flight per host**, jitter, and exponential backoff on `429`/`503`.
   - **`aggressive` is strictly forbidden** in strict CVD mode (rejected by `PUT /api/settings`, downgraded to `quiet` in env/runtime).
   - Enforces identifiable User-Agent `ARTEX-CVD-Research/1.0` (`ARTEX_TARGET_USER_AGENT`) and rejects generic client defaults (`curl/`, `Go-http-client/`, etc.).
3. **Human-in-the-Loop Interception Gate (`intercept/`, `guard/`):**
   - Intrusive commands (e.g. `nmap` with active scripts, `sqlmap`) continue to require human approval via the local Web UI (`http://127.0.0.1:8787`).
4. **Explicit CVD Prohibitions in Agent Prompts (`agent/noise_profile.go`):**
   - Every planner/worker prompt injects explicit NCSC-NL prohibitions: **no brute-force / credential stuffing**, **no DoS / availability degradation**, **no spray-and-pray exploitation**, and **minimal non-destructive PoC** (e.g., `id`/`whoami`, version metadata, or at most 1 masked record).

---

## 3. Continuous 24/7 Loop & NCSC Reporting Workflow

When `ARTEX_CONTINUOUS_CVD=1` is enabled, `server/cvd_scheduler.go` runs inside the existing scheduler loop (`server/scheduler.go`):

1. Verifies the `NCSC-NL` scope allowlist is loaded and daily Gemini budget remains.
2. Respects `ARTEX_CONTINUOUS_CVD_MAX_ACTIVE` (default `1`) and `ARTEX_CONTINUOUS_CVD_INTERVAL_MIN` (default `60`).
3. Schedules the highest-priority **in-scope** work item (every candidate verified via `db.DomainMatchesScope`):
   - **Priority 1:** Retest of findings marked `unverified`, `cannot_confirm`, or `fixed`.
   - **Priority 2:** High attack-surface assets (`endpoint` with parameters, exposed HTTP `service`).
   - **Priority 3:** Newly discovered or stale in-scope `subdomain` / `root_domain` assets for quiet recon.
4. **Finding Lifecycle & Manual Submission:**
   - Worker discovers finding → `finding_recorder` links proxy traffic evidence → `retester` verifies reproducibility.
   - Export ready-to-review NCSC report via API:
     - Markdown: `GET /api/exploration/findings/{id}/ncsc-report?format=md`
     - JSON + structural check: `GET /api/exploration/findings/{id}/ncsc-report?format=json`
   - Run pre-submission review against `scripts/submission_review/rules/strict-vdp.json`:
     ```bash
     REVIEW_API=https://generativelanguage.googleapis.com/v1beta/openai \
     REVIEW_API_KEY="$GEMINI_API_KEY" \
     REVIEW_MODEL=gemini-3.8-flash \
     python3 scripts/submission_review/review.py \
       --report ncsc-finding-42.md \
       --rules scripts/submission_review/rules/strict-vdp.json
     ```
   - **No auto-submission:** A human operator reviews the verified report and submits manually via the official NCSC-NL CVD form.

---

## 4. NCSC-NL Eligibility Filter (`report/eligibility.go` & `agent/finding_workflow.go`)

Every finding recorded in strict CVD mode is evaluated by `report.IsNCSCEligible` via `agent.EvaluateFindingEligibility` before it can become a report candidate:

| Exclusion Rule | Reason Code | Behavior |
| --- | --- | --- |
| Out of `company_scope` (`NCSC-NL`) or domain allowlist | `out_of_ncsc_scope` | Marked `not_eligible` (defense-in-depth alongside Target Gate) |
| Exposed software version, IP, hostname, or username only without exploitation | `exposed_metadata_without_exploit` | Downgraded to `informational`, `not_eligible` |
| Missing HTTP security headers (CSP, HSTS, X-Frame-Options, etc.) without exploit chain | `missing_security_headers_without_impact` | Downgraded to `informational`, `not_eligible` |
| Self-XSS or XSS on static page with no victim vector | `static_or_self_xss` | Downgraded to `informational`, `not_eligible` |
| Information disclosure without unauthorized access, privilege escalation, or C/I/D impact | `non_impactful_info_disclosure` | Downgraded to `informational`, `not_eligible` |
| Unrealistic scenario (purely theoretical, undemonstrable victim interaction, already-privileged access) | `unrealistic_exploitation_scenario` | Downgraded to `informational`, `not_eligible` |
| Retester could not reproduce (`inconclusive`/`fixed`/`cannot_confirm`) or missing PoC/impact | `no_viable_poc` | Marked `not_eligible` |

- **Non-destructive audit retention:** `not_eligible` findings are **never deleted**. They stay stored in `findings` (`eligibility_status = 'not_eligible'`, `eligibility_reason = ...`) and linked in the exploration graph via a `yields` edge (eligible findings link via `proves`) with structured `slog` audit logs so an operator can review or override manually.
- `GET /api/exploration/findings/{id}/ncsc-report` refuses `not_eligible` findings with HTTP `422` unless `?include_ineligible=1` is explicitly passed for manual inspection.

---

## 5. Quality Gate in `cvd_scheduler` & Metrics

Before promoting any eligible finding to the human review queue, `server/cvd_scheduler.go` runs `EvaluateFindingQualityGate`:

1. Verifies NCSC-NL eligibility (`IsNCSCEligible`). Findings marked `not_eligible` are **never** promoted.
2. Builds the draft report via `report.BuildNCSCReport` (`AutoSubmitAllowed: false`, `ReviewRequired: true`).
3. Validates the draft via `report.ValidateNCSCReport` against `scripts/submission_review/rules/strict-vdp.json`.
4. **Pass (`Ready == true`):** transitions the finding to `quality_gate_status = 'ready_for_human_review'`, making it ready for operator review via `GET /api/exploration/findings/{id}/ncsc-report`.
5. **Fail (`Ready == false`):** transitions the finding to `quality_gate_status = 'needs_retest_or_docs'` with machine-readable `quality_gate_failure` codes (e.g., `missing_literal_traffic_citation`, `poc_not_reproducible`, `impact_not_stated`, `missing_software_version`, `missing_affected_host`) and schedules a Priority-1 `documentation_retest` worker intent naming the exact missing items.

### Quality-Gate Metrics Endpoint

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8787/api/cvd/quality-gate/stats
```

Example response:
```json
{
  "passed": 4,
  "failed_by_reason": {
    "missing_literal_traffic_citation": 2,
    "impact_not_stated": 1
  },
  "not_eligible": 11
}
```

---

## 6. Annual Dossier Archiver (`cvd_submissions`)

Because NCSC-NL no longer issues individual "letters of recognition", ARTEX provides an immutable submission archive (`cvd_submissions` table in `db/migrations/cvd_submissions.sql`) to build a verifiable **annual CVD dossier** for portfolio/CV use.

> **No auto-submission:** None of these endpoints contact NCSC-NL. The human operator submits manually through the official NCSC-NL CVD form and then records and tracks the case in ARTEX.

### Endpoints (all require `perm.Authenticated`)

| Method & Path | Purpose |
| --- | --- |
| `POST /api/cvd/submissions` | Archives a manual submission (`finding_id`, `submission_channel`, `notes`, optional `company_scope`, `submitted_at`, `version`, `impact`). Captures immutable `report_markdown` + `report_json` snapshots, records `submitted_by` from the authenticated session, and sets `ncsc_status = "submitted"`. Rejects non-`NCSC-NL` `company_scope` with HTTP `400` in strict mode and rejects `not_eligible` findings with HTTP `422`. |
| `PATCH /api/cvd/submissions/{id}` | Updates post-submission tracking fields (`ncsc_case_id`, `ncsc_status`, `ncsc_response_excerpt`, `wall_of_fame_year`, `wall_of_fame_url`, `notes`) and records `updated_by` + `updated_at`. Attempting to modify `report_markdown` or `report_json` fails with HTTP `400` (also enforced by a PostgreSQL `BEFORE UPDATE` trigger). Valid `ncsc_status` values: `submitted`, `acknowledged`, `in_review`, `resolved`, `not_eligible`, `duplicate`, `closed`. |
| `GET /api/cvd/submissions` | Lists archived submissions with optional query filters: `ncsc_status`, `wall_of_fame_year`, `company_scope`, `year`. |
| `GET /api/cvd/submissions/export?format=md\|json` | Exports the annual dossier (`year=2026`, optional `company_scope`, `ncsc_status`, `wall_of_fame_year`) with summary table, NCSC case IDs, status, official response excerpts, Wall of Fame links, and immutable report snapshots. |

### Workflow & Export Example

```bash
# 1. After submitting manually on the official NCSC-NL CVD form, archive the submission:
curl -s -X POST http://127.0.0.1:8787/api/cvd/submissions \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "finding_id": 42,
    "submission_channel": "ncsc-cvd-form",
    "notes": "Submitted manually after human review."
  }'

# 2. Once NCSC assigns a case ID, resolves the issue, and publishes the Wall of Fame:
curl -s -X PATCH http://127.0.0.1:8787/api/cvd/submissions/<SUBMISSION_UUID> \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "ncsc_case_id": "NCSC-2026-0142",
    "ncsc_status": "resolved",
    "ncsc_response_excerpt": "Vulnerability confirmed and remediated by the Rijksoverheid system owner.",
    "wall_of_fame_year": 2026,
    "wall_of_fame_url": "https://www.ncsc.nl/hall-of-fame/2026"
  }'

# 3. Export the annual dossier (Markdown or JSON):
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8787/api/cvd/submissions/export?format=md&year=2026" \
  -o ncsc-nl-cvd-dossier-2026.md
```

Example Markdown dossier output:
```markdown
# NCSC-NL Coordinated Vulnerability Disclosure — Annual Dossier (2026)

- **Program / Scope**: NCSC-NL (Rijksoverheid CVD)
- **Generated At (UTC)**: 2026-12-29T18:00:00Z
- **Total Submissions**: 1

## Summary Table

| # | Submission ID | Finding ID | NCSC Case ID | Status | Submitted At (UTC) | Channel | Wall of Fame |
|---|---------------|------------|--------------|--------|--------------------|---------|--------------|
| 1 | `...` | #42 | NCSC-2026-0142 | `resolved` | 2026-11-05T10:00:00Z | ncsc-cvd-form | [2026](https://www.ncsc.nl/hall-of-fame/2026) |
```

---

## 7. VPS Deployment with systemd

### Prerequisites
- Linux VPS with systemd, `psql`, and `ssh` (if connecting to a remote PostgreSQL instance over SSH tunnel).
- Built ARTEX binaries (`artex`, `import-dutch-domains`, `ingest-recon`):
  ```bash
  ./build.sh
  sudo install -m 0755 artex /usr/local/bin/artex
  go build -o import-dutch-domains ./cmd/import-dutch-domains
  go build -o ingest-recon ./cmd/ingest-recon
  sudo install -m 0755 import-dutch-domains /usr/local/bin/import-dutch-domains
  sudo install -m 0755 ingest-recon /usr/local/bin/ingest-recon
  sudo mkdir -p /opt/artex /etc/artex
  sudo cp -r skills scripts /opt/artex/
  ```

### Configure `/etc/artex/config.json` & `/etc/artex/artex.env`
```bash
sudo cp config.example.json /etc/artex/config.json
sudo cp .env.example /etc/artex/artex.env
sudo chmod 600 /etc/artex/artex.env /etc/artex/config.json
# Edit /etc/artex/artex.env to set ARTEX_PG_DSN, ARTEX_SECRET_KEY, GEMINI_API_KEY
```

### Configure Remote PostgreSQL SSH Tunnel (if DB is on a separate VPS)
Create `/etc/artex/pg-tunnel.env` (`chmod 600`):
```bash
ARTEX_PG_SSH_TARGET=artex-db@your-postgres-vps.example
ARTEX_PG_SSH_KEY=/etc/artex/pg_tunnel_ed25519
```

### Install & Start systemd Units
```bash
sudo cp deploy/systemd/artex-pg-tunnel.service /etc/systemd/system/
sudo cp deploy/systemd/artex.service /etc/systemd/system/
sudo cp deploy/systemd/artex-scope-refresh.service /etc/systemd/system/
sudo cp deploy/systemd/artex-scope-refresh.timer /etc/systemd/system/
sudo systemctl daemon-reload

# 1. Start PostgreSQL tunnel first
sudo systemctl enable --now artex-pg-tunnel.service

# 2. Bootstrap NCSC-NL scope & Gemini dual-tier profiles (idempotent)
sudo ARTEX_ENV_FILE=/etc/artex/artex.env /opt/artex/scripts/bootstrap_ncsc_24x7.sh

# 3. Start ARTEX and daily scope refresh timer
sudo systemctl enable --now artex.service artex-scope-refresh.timer
```

### Monitoring & Operations
```bash
# Live logs
journalctl -u artex -f

# Check PostgreSQL tunnel and daily scope refresh timer
systemctl status artex-pg-tunnel.service artex.service artex-scope-refresh.timer
systemctl list-timers artex-scope-refresh.timer

# Access Web UI safely from your workstation via SSH port-forward (UI stays bound to 127.0.0.1:8787)
ssh -N -L 8787:127.0.0.1:8787 user@your-artex-vps
```
