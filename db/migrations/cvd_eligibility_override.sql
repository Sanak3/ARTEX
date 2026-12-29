-- Operator audit metadata for manual NCSC-NL eligibility overrides on findings.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS updated_by TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
