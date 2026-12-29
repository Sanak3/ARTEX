-- Annual NCSC-NL CVD submission dossier archive (replaces discontinued letter of recognition).
-- Records manual operator submissions only; ARTEX never auto-submits to NCSC-NL.
CREATE TABLE IF NOT EXISTS cvd_submissions (
    id                    UUID PRIMARY KEY,
    finding_id            BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    company_scope         TEXT NOT NULL,
    report_markdown       TEXT NOT NULL,
    report_json           JSONB NOT NULL,
    submitted_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    submission_channel    TEXT NOT NULL DEFAULT 'ncsc-cvd-form',
    ncsc_case_id          TEXT,
    ncsc_status           TEXT NOT NULL DEFAULT 'submitted'
        CHECK (ncsc_status IN ('submitted','acknowledged','in_review','resolved','not_eligible','duplicate','closed')),
    ncsc_response_excerpt TEXT,
    wall_of_fame_year     INT,
    wall_of_fame_url      TEXT,
    notes                 TEXT,
    submitted_by          TEXT NOT NULL DEFAULT '',
    updated_by            TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cvd_submissions_finding ON cvd_submissions(finding_id);
CREATE INDEX IF NOT EXISTS idx_cvd_submissions_status ON cvd_submissions(ncsc_status);
CREATE INDEX IF NOT EXISTS idx_cvd_submissions_wof_year ON cvd_submissions(wall_of_fame_year);
CREATE INDEX IF NOT EXISTS idx_cvd_submissions_scope ON cvd_submissions(company_scope, submitted_at DESC);

-- Enforce report snapshot immutability at the database level once submitted.
CREATE OR REPLACE FUNCTION prevent_cvd_submission_snapshot_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.report_markdown IS DISTINCT FROM OLD.report_markdown
       OR NEW.report_json IS DISTINCT FROM OLD.report_json THEN
        RAISE EXCEPTION 'cvd_submissions report snapshot is immutable after submission';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_cvd_submissions_immutable_snapshot ON cvd_submissions;
CREATE TRIGGER trg_cvd_submissions_immutable_snapshot
    BEFORE UPDATE ON cvd_submissions
    FOR EACH ROW EXECUTE FUNCTION prevent_cvd_submission_snapshot_mutation();
