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

## 4. VPS Deployment with systemd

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
