package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCVDSubmissions_CRUDScopeAndSnapshotImmutability(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryCVDSubmissionStore("NCSC-NL")

	snapJSON := json.RawMessage(`{"finding_id":42,"title":"RCE on portal.rijksoverheid.nl","auto_submit_allowed":false}`)
	snapMD := "# NCSC-NL CVD Vulnerability Report\n\n> **HUMAN REVIEW REQUIRED — DO NOT AUTO-SUBMIT.**\n"
	note := "Submitted manually via NCSC-NL CVD web form."

	// 1. Strict scope enforcement: reject non-NCSC-NL company_scope.
	if _, err := store.CreateCVDSubmission(ctx, CreateCVDSubmissionInput{
		FindingID:      42,
		CompanyScope:   "OTHER-CORP",
		ReportMarkdown: snapMD,
		ReportJSON:     snapJSON,
		SubmittedBy:    "operator-alice",
	}); !errors.Is(err, ErrInvalidSubmissionScope) {
		t.Fatalf("expected ErrInvalidSubmissionScope for OTHER-CORP, got %v", err)
	}

	// 2. Create valid NCSC-NL submission.
	submittedAt := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	created, err := store.CreateCVDSubmission(ctx, CreateCVDSubmissionInput{
		FindingID:         42,
		CompanyScope:      "NCSC-NL",
		ReportMarkdown:    snapMD,
		ReportJSON:        snapJSON,
		SubmittedAt:       submittedAt,
		SubmissionChannel: "ncsc-cvd-form",
		Notes:             &note,
		SubmittedBy:       "operator-alice",
	})
	if err != nil {
		t.Fatalf("CreateCVDSubmission: %v", err)
	}
	if created.ID == "" || created.NCSCStatus != NCSCStatusSubmitted || created.SubmittedBy != "operator-alice" {
		t.Fatalf("unexpected created submission: %+v", created)
	}

	// Mutating caller-owned slice/struct must not mutate stored immutable snapshot.
	created.ReportMarkdown = "TAMPERED"
	created.ReportJSON[0] = 'X'

	fetched, err := store.GetCVDSubmission(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetCVDSubmission: %v", err)
	}
	if fetched.ReportMarkdown != snapMD || string(fetched.ReportJSON) != string(snapJSON) {
		t.Fatalf("snapshot was mutated: md=%q json=%s", fetched.ReportMarkdown, string(fetched.ReportJSON))
	}

	// 3. Invalid status rejected.
	badStatus := "auto_accepted"
	if _, err := store.UpdateCVDSubmission(ctx, created.ID, UpdateCVDSubmissionInput{
		NCSCStatus: &badStatus,
	}); !errors.Is(err, ErrInvalidNCSCStatus) {
		t.Fatalf("expected ErrInvalidNCSCStatus, got %v", err)
	}

	// 4. Valid PATCH updates tracking metadata while keeping snapshot immutable.
	caseID := "NCSC-2026-0142"
	resolved := NCSCStatusResolved
	excerpt := "Thank you for reporting this vulnerability; remediation has been deployed."
	wofYear := 2026
	wofURL := "https://www.ncsc.nl/hall-of-fame/2026"
	updated, err := store.UpdateCVDSubmission(ctx, created.ID, UpdateCVDSubmissionInput{
		NCSCCaseID:          &caseID,
		NCSCStatus:          &resolved,
		NCSCResponseExcerpt: &excerpt,
		WallOfFameYear:      &wofYear,
		WallOfFameURL:       &wofURL,
		UpdatedBy:           "operator-bob",
	})
	if err != nil {
		t.Fatalf("UpdateCVDSubmission: %v", err)
	}
	if updated.NCSCStatus != NCSCStatusResolved || updated.NCSCCaseID == nil || *updated.NCSCCaseID != caseID {
		t.Fatalf("update did not persist case/status: %+v", updated)
	}
	if updated.WallOfFameYear == nil || *updated.WallOfFameYear != 2026 || updated.WallOfFameURL == nil || *updated.WallOfFameURL != wofURL {
		t.Fatalf("update did not persist Wall of Fame metadata: %+v", updated)
	}
	if updated.UpdatedBy != "operator-bob" {
		t.Fatalf("expected updated_by=operator-bob, got %q", updated.UpdatedBy)
	}
	if updated.ReportMarkdown != snapMD || string(updated.ReportJSON) != string(snapJSON) {
		t.Fatalf("snapshot changed after update: md=%q json=%s", updated.ReportMarkdown, string(updated.ReportJSON))
	}

	// 5. List filtering by status, wall_of_fame_year, and company_scope.
	list, err := store.ListCVDSubmissions(ctx, CVDSubmissionFilter{
		NCSCStatus:     NCSCStatusResolved,
		WallOfFameYear: &wofYear,
		CompanyScope:   "NCSC-NL",
	})
	if err != nil {
		t.Fatalf("ListCVDSubmissions: %v", err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("expected 1 filtered submission, got %+v", list)
	}

	otherYear := 2025
	empty, err := store.ListCVDSubmissions(ctx, CVDSubmissionFilter{WallOfFameYear: &otherYear})
	if err != nil {
		t.Fatalf("ListCVDSubmissions(2025): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected 0 submissions for 2025, got %d", len(empty))
	}
}

func TestCVDSubmissionsMigrationEmbedded(t *testing.T) {
	ms, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatalf("loadMigrations(migrationsFS): %v", err)
	}
	var foundSubmissions, foundEligibility, foundOverride bool
	for _, m := range ms {
		if m.name == "cvd_submissions.sql" {
			foundSubmissions = true
			if !strings.Contains(m.sql, "CREATE TABLE IF NOT EXISTS cvd_submissions") ||
				!strings.Contains(m.sql, "prevent_cvd_submission_snapshot_mutation") {
				t.Fatalf("cvd_submissions.sql missing expected DDL/immutability trigger")
			}
		}
		if m.name == "cvd_eligibility_quality_gate.sql" {
			foundEligibility = true
		}
		if m.name == "cvd_eligibility_override.sql" {
			foundOverride = true
		}
	}
	if !foundSubmissions {
		t.Fatal("cvd_submissions.sql was not loaded by db/migrate.go")
	}
	if !foundEligibility {
		t.Fatal("cvd_eligibility_quality_gate.sql was not loaded by db/migrate.go")
	}
	if !foundOverride {
		t.Fatal("cvd_eligibility_override.sql was not loaded by db/migrate.go")
	}
}
