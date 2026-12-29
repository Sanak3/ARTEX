-- Idempotent seed script for dual-tier Gemini LLM routing profiles
-- (gemini-planner / gemini-worker) and strict NCSC-NL CVD defaults in PostgreSQL.
--
-- Prerequisites:
--   - Schema applied (db/schema.sql or initial artex startup).
--   - Configure GEMINI_API_KEY via Web UI (System -> LLM Profiles) so it is
--     encrypted at rest by db.SaveProfile / db.InitSecrets, or set GEMINI_API_KEY
--     in /etc/artex/artex.env (scrubbed from child shells after startup).
--
-- Usage:
--   psql "$ARTEX_PG_DSN" -v ON_ERROR_STOP=1 -f scripts/seed_gemini_ncsc.sql

BEGIN;

INSERT INTO llm_profiles (
    name,
    format,
    base_url,
    model,
    context_window_k,
    thinking_type,
    reasoning_effort,
    priority,
    pool_exclude,
    streaming
) VALUES
    -- gemini-planner is excluded from the shared failover pool (pool_exclude = true)
    -- so execution workers can NEVER spill over into planner quota.
    ('gemini-planner', 'gemini', 'https://generativelanguage.googleapis.com/v1beta/openai', 'gemini-3.8-flash', 1000, 'enabled',  'high', 100, true,  true),
    ('gemini-worker',  'gemini', 'https://generativelanguage.googleapis.com/v1beta/openai', 'gemini-3.8-flash', 1000, 'disabled', '',      50, false, true)
ON CONFLICT (name) DO UPDATE SET
    format           = EXCLUDED.format,
    base_url         = EXCLUDED.base_url,
    model            = EXCLUDED.model,
    context_window_k = EXCLUDED.context_window_k,
    thinking_type    = EXCLUDED.thinking_type,
    reasoning_effort = EXCLUDED.reasoning_effort,
    priority         = EXCLUDED.priority,
    pool_exclude     = EXCLUDED.pool_exclude,
    streaming        = EXCLUDED.streaming;

-- Assign gemini-worker as default fallback only if no default profile exists yet.
UPDATE llm_profiles
SET is_default = true
WHERE name = 'gemini-worker'
  AND NOT EXISTS (SELECT 1 FROM llm_profiles WHERE is_default);

-- Bind Orchestrator / Planner / Goal Decomposer / Findings Review exclusively to
-- gemini-planner, and execution Worker exclusively to gemini-worker.
INSERT INTO agents (key, name, role, builtin, enabled, llm_profile_id)
VALUES
    ('planner',   'Planner',         'planner', true, true, (SELECT id FROM llm_profiles WHERE name = 'gemini-planner')),
    ('mainagent', 'Main',            'main',    true, true, (SELECT id FROM llm_profiles WHERE name = 'gemini-planner')),
    ('goals',     'Goal Decomposer', 'goals',   true, true, (SELECT id FROM llm_profiles WHERE name = 'gemini-planner')),
    ('worker',    'Worker',          'worker',  true, true, (SELECT id FROM llm_profiles WHERE name = 'gemini-worker'))
ON CONFLICT (key) DO UPDATE SET
    llm_profile_id = EXCLUDED.llm_profile_id;

UPDATE agents
SET llm_profile_id = (SELECT id FROM llm_profiles WHERE name = 'gemini-planner')
WHERE key IN ('reporter', 'auto', 'pentest', 'retester');

-- Enforce conservative NCSC-NL CVD defaults in persisted settings:
-- quiet noise profile (<=2 req/s per host, 1 in-flight) and proxy traffic capture on.
INSERT INTO settings (key, value) VALUES
    ('noise_profile',         'quiet'),
    ('traffic_capture',       'true'),
    ('agent_traffic_binding', 'true'),
    ('llm_pool_bind_fallback','false')
ON CONFLICT (key) DO UPDATE SET
    value = EXCLUDED.value;

COMMIT;
