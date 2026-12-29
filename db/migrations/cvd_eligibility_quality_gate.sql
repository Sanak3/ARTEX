-- NCSC-NL CVD eligibility and quality-gate metadata persisted on findings.
-- Findings marked not_eligible are retained for operator audit and never deleted.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS eligibility_status   TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS eligibility_reason   TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS quality_gate_status  TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS quality_gate_failure TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_findings_eligibility_status ON findings(eligibility_status);
CREATE INDEX IF NOT EXISTS idx_findings_quality_gate_status ON findings(quality_gate_status);
