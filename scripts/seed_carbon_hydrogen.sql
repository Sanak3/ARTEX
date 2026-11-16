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
    ('Carbon',   'openai', 'carbon-orchestrator', 200, 'enabled',  'high', 100, false, true),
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

-- Assign Carbon as the default fallback profile only when no default exists yet,
-- respecting uq_llm_one_default (partial unique index on is_default WHERE is_default).
UPDATE llm_profiles
SET is_default = true
WHERE name = 'Carbon'
  AND NOT EXISTS (SELECT 1 FROM llm_profiles WHERE is_default);

-- Bind orchestrator roles (planner, mainagent, goals) to Carbon and execution
-- role (worker) to Hydrogen. Safe to execute before or after db.seedBuiltins().
INSERT INTO agents (key, name, role, builtin, enabled, llm_profile_id)
VALUES
    ('planner',   'Planner',         'planner', true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('mainagent', 'Main',            'main',    true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('goals',     'Goal Decomposer', 'goals',   true, true, (SELECT id FROM llm_profiles WHERE name = 'Carbon')),
    ('worker',    'Worker',          'worker',  true, true, (SELECT id FROM llm_profiles WHERE name = 'Hydrogen'))
ON CONFLICT (key) DO UPDATE SET
    llm_profile_id = EXCLUDED.llm_profile_id;

COMMIT;
