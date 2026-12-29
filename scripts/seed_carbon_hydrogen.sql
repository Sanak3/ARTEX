-- Idempotent seed script for dual-tier LLM routing profiles (Carbon / Hydrogen)
-- and agent bindings in PostgreSQL.
--
-- Prerequisites:
--   - Schema applied (db/schema.sql or artex startup).
--   - Configure provider credentials (api_key, base_url, format, model) via the
--     Web UI (System -> LLM Profiles) after seeding so secrets are encrypted at rest
--     by db.SaveProfile / db.InitSecrets.
--
-- Usage:
--   psql "$ARTEX_PG_DSN" -v ON_ERROR_STOP=1 -f scripts/seed_carbon_hydrogen.sql

BEGIN;

INSERT INTO llm_profiles (
    name,
    format,
    model,
    context_window_k,
    thinking_type,
    reasoning_effort,
    priority,
    pool_exclude,
    streaming
) VALUES
    -- Carbon is excluded from the shared failover pool (pool_exclude = true) so
    -- execution workers can never spill over into Carbon quota; it is reserved
    -- exclusively for explicitly bound orchestration, planner, and findings-review roles.
    ('Carbon',   'openai', 'carbon-orchestrator', 200, 'enabled',  'high', 100, true,  true),
    ('Hydrogen', 'openai', 'hydrogen-worker',     128, 'disabled', '',      50, false, true)
ON CONFLICT (name) DO UPDATE SET
    format           = EXCLUDED.format,
    model            = EXCLUDED.model,
    context_window_k = EXCLUDED.context_window_k,
    thinking_type    = EXCLUDED.thinking_type,
    reasoning_effort = EXCLUDED.reasoning_effort,
    priority         = EXCLUDED.priority,
    pool_exclude     = EXCLUDED.pool_exclude,
    streaming        = EXCLUDED.streaming;

-- Assign Hydrogen (worker tier) as the default fallback profile only when no
-- default exists yet, respecting uq_llm_one_default and preventing unbound
-- execution roles from defaulting to Carbon.
UPDATE llm_profiles
SET is_default = true
WHERE name = 'Hydrogen'
  AND NOT EXISTS (SELECT 1 FROM llm_profiles WHERE is_default);

-- Bind orchestrator / planner / findings-review roles (planner, mainagent, goals,
-- reporter) exclusively to Carbon, and execution/triage role (worker) to Hydrogen
-- (swap model to Neon in UI or via .env if using Neon IDs).
INSERT INTO agents (key, name, role, builtin, enabled, llm_profile_id)
VALUES
    ('planner',   'Planner',         'planner', true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('mainagent', 'Main',            'main',    true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('goals',     'Goal Decomposer', 'goals',   true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('worker',    'Worker',          'worker',  true, true, (SELECT id FROM llm_profiles WHERE name = 'Hydrogen'))
ON CONFLICT (key) DO UPDATE SET
    llm_profile_id = EXCLUDED.llm_profile_id;

-- If the report writer / findings reviewer agent already exists, bind it to Carbon too.
UPDATE agents
SET llm_profile_id = (SELECT id FROM llm_profiles WHERE name = 'Carbon')
WHERE key IN ('reporter', 'auto', 'pentest');

COMMIT;
