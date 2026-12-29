package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func newTestCVDSubmissionServer(t *testing.T, findings map[int64]*db.DBFinding) *Server {
	t.Helper()
	t.Setenv("ARTEX_STRICT_SCOPE_COMPANY", "NCSC-NL")
	return &Server{
		cvdSubmissions: db.NewMemoryCVDSubmissionStore("NCSC-NL"),
		cvdFindingLookup: func(_ context.Context, id int64) (*db.DBFinding, error) {
			return findings[id], nil
		},
	}
}

func TestCVDSubmissions_EndpointsStrictScopeAndImmutability(t *testing.T) {
	now := time.Date(2026, 8, 12, 14, 0, 0, 0, time.UTC)
	readyFinding := &db.DBFinding{
		ID:                 301,
		Name:               "Remote Code Execution in Citizen Export API",
		VulnClass:          "rce",
		Severity:           "critical",
		Status:             db.FindingConfirmed,
		VerificationStatus: "verified",
		PoELevel:           4,
		Summary:            "Command injection executes benign `id` on portal.rijksoverheid.nl.",
		Evidence:           "GET /api/export?fmt=;id -> uid=33(www-data)",
		Report:             "Affected Software: ExportAPI 2.1.0\nImpact: Unauthenticated remote code execution as www-data on portal.rijksoverheid.nl.",
		EligibilityStatus:  report.EligibilityEligible,
		QualityGateStatus:  QualityGateReadyForHumanReview,
		CreatedAt:          now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   1,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method:   "GET",
					URL:      "https://portal.rijksoverheid.nl/api/export?fmt=;id",
					Status:   200,
					ReqHead:  "GET /api/export?fmt=;id HTTP/1.1\r\nHost: portal.rijksoverheid.nl\r\nUser-Agent: ARTEX-CVD-Research/1.0",
					RespHead: "HTTP/1.1 200 OK\r\nContent-Type: text/plain",
				},
			},
		},
	}
	ineligibleFinding := &db.DBFinding{
		ID:                302,
		Name:              "Exposed Server Version Header",
		VulnClass:         "version_disclosure",
		Severity:          "low",
		EligibilityStatus: report.EligibilityNotEligible,
		EligibilityReason: report.ReasonExposedMetadataWithoutExploit,
		CreatedAt:         now,
	}

	srv := newTestCVDSubmissionServer(t, map[int64]*db.DBFinding{
		301: readyFinding,
		302: ineligibleFinding,
	})

	// 1. Strict mode rejects company_scope outside NCSC-NL with HTTP 400.
	badScopeReq := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cvd/submissions", strings.NewReader(`{"finding_id":301,"company_scope":"OTHER-CO","submission_channel":"ncsc-cvd-form"}`)),
		Principal{Username: "operator-alice"},
	)
	rec := httptest.NewRecorder()
	srv.handleCreateCVDSubmission(rec, badScopeReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-NCSC-NL company_scope, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Ineligible finding cannot be archived as an NCSC-NL submission (HTTP 422).
	ineligReq := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cvd/submissions", strings.NewReader(`{"finding_id":302,"submission_channel":"ncsc-cvd-form"}`)),
		Principal{Username: "operator-alice"},
	)
	rec = httptest.NewRecorder()
	srv.handleCreateCVDSubmission(rec, ineligReq)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for not_eligible finding, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Valid POST creates immutable snapshot with status=submitted and operator audit.
	createBody := `{"finding_id":301,"submission_channel":"ncsc-cvd-form","notes":"Submitted via NCSC-NL web intake","submitted_at":"2026-08-12T15:00:00Z"}`
	createReq := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cvd/submissions", strings.NewReader(createBody)),
		Principal{Username: "operator-alice"},
	)
	rec = httptest.NewRecorder()
	srv.handleCreateCVDSubmission(rec, createReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/cvd/submissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created db.CVDSubmission
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created submission: %v", err)
	}
	if created.ID == "" || created.NCSCStatus != db.NCSCStatusSubmitted || created.CompanyScope != "NCSC-NL" || created.SubmittedBy != "operator-alice" {
		t.Fatalf("unexpected created submission: %+v", created)
	}
	if !strings.Contains(created.ReportMarkdown, "HUMAN REVIEW REQUIRED — DO NOT AUTO-SUBMIT") {
		t.Fatalf("archived report snapshot missing human-review banner: %s", created.ReportMarkdown)
	}

	// 4. Attempting to mutate report_markdown via PATCH is rejected with HTTP 400.
	tamperReq := withPrincipal(
		httptest.NewRequest(http.MethodPatch, "/api/cvd/submissions/"+created.ID, strings.NewReader(`{"report_markdown":"altered"}`)),
		Principal{Username: "operator-alice"},
	)
	tamperReq.SetPathValue("id", created.ID)
	rec = httptest.NewRecorder()
	srv.handleUpdateCVDSubmission(rec, tamperReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on report_markdown mutation attempt, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Valid PATCH transitions to resolved with NCSC case ID + Wall of Fame link.
	patchBody := `{
		"ncsc_case_id": "NCSC-2026-0991",
		"ncsc_status": "resolved",
		"ncsc_response_excerpt": "Vulnerability confirmed and remediated by Rijksoverheid team.",
		"wall_of_fame_year": 2026,
		"wall_of_fame_url": "https://www.ncsc.nl/wall-of-fame/2026#researcher"
	}`
	patchReq := withPrincipal(
		httptest.NewRequest(http.MethodPatch, "/api/cvd/submissions/"+created.ID, strings.NewReader(patchBody)),
		Principal{Username: "operator-bob"},
	)
	patchReq.SetPathValue("id", created.ID)
	rec = httptest.NewRecorder()
	srv.handleUpdateCVDSubmission(rec, patchReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/cvd/submissions/{id} status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated db.CVDSubmission
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.NCSCStatus != db.NCSCStatusResolved || updated.NCSCCaseID == nil || *updated.NCSCCaseID != "NCSC-2026-0991" {
		t.Fatalf("PATCH did not update fields: %+v", updated)
	}
	if updated.ReportMarkdown != created.ReportMarkdown {
		t.Fatalf("PATCH altered immutable report snapshot")
	}
	if updated.UpdatedBy != "operator-bob" {
		t.Fatalf("expected updated_by=operator-bob, got %q", updated.UpdatedBy)
	}

	// 6. GET /api/cvd/submissions with filters returns the record.
	listReq := httptest.NewRequest(http.MethodGet, "/api/cvd/submissions?ncsc_status=resolved&wall_of_fame_year=2026&company_scope=NCSC-NL", nil)
	rec = httptest.NewRecorder()
	srv.handleListCVDSubmissions(rec, listReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/cvd/submissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Submissions []db.CVDSubmission `json:"submissions"`
		Count       int                `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listResp.Count != 1 || listResp.Submissions[0].ID != created.ID {
		t.Fatalf("unexpected list response: %+v", listResp)
	}

	// 7. Export Markdown dossier includes case ID, status, Wall of Fame URL, response excerpt, and snapshot.
	expMDReq := httptest.NewRequest(http.MethodGet, "/api/cvd/submissions/export?format=md&year=2026", nil)
	rec = httptest.NewRecorder()
	srv.handleExportCVDSubmissions(rec, expMDReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/cvd/submissions/export?format=md status=%d body=%s", rec.Code, rec.Body.String())
	}
	md := rec.Body.String()
	for _, want := range []string{
		"Annual Dossier (2026)",
		"NCSC-2026-0991",
		"`resolved`",
		"https://www.ncsc.nl/wall-of-fame/2026#researcher",
		"Vulnerability confirmed and remediated",
		"Remote Code Execution in Citizen Export API",
		"HUMAN REVIEW REQUIRED — DO NOT AUTO-SUBMIT",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("exported Markdown dossier missing %q:\n%s", want, md)
		}
	}

	// 8. Export JSON dossier includes complete record.
	expJSONReq := httptest.NewRequest(http.MethodGet, "/api/cvd/submissions/export?format=json&year=2026", nil)
	rec = httptest.NewRecorder()
	srv.handleExportCVDSubmissions(rec, expJSONReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/cvd/submissions/export?format=json status=%d body=%s", rec.Code, rec.Body.String())
	}
	var jsonDossier struct {
		SchemaVersion string             `json:"schema_version"`
		Count         int                `json:"count"`
		Submissions   []db.CVDSubmission `json:"submissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &jsonDossier); err != nil {
		t.Fatalf("decode JSON dossier: %v", err)
	}
	if jsonDossier.SchemaVersion != "ncsc-nl-cvd-dossier-v1" || jsonDossier.Count != 1 || *jsonDossier.Submissions[0].NCSCCaseID != "NCSC-2026-0991" {
		t.Fatalf("unexpected JSON dossier: %+v", jsonDossier)
	}
}

// TestCVDLifecycleIntegration_ReadyToDossierExport tests the complete pipeline:
// finding passes eligibility + quality gate -> ready_for_human_review ->
// operator registers manual submission (submitted) -> PATCH resolved with
// ncsc_case_id -> annual dossier export includes the complete record.
func TestCVDLifecycleIntegration_ReadyToDossierExport(t *testing.T) {
	rulesPath := filepath.Join("..", "scripts", "submission_review", "rules", "strict-vdp.json")
	rules, err := report.LoadStrictVDPRules(rulesPath)
	if err != nil {
		t.Fatalf("LoadStrictVDPRules: %v", err)
	}
	now := time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC)
	finding := &db.DBFinding{
		ID:                 501,
		Name:               "Authenticated IDOR Exposing Citizen Record Metadata",
		VulnClass:          "idor",
		Severity:           "high",
		Status:             db.FindingConfirmed,
		VerificationStatus: "verified",
		PoELevel:           3,
		Summary:            "Missing object-level authorization on /api/v2/cases/{id} allows accessing another citizen's case (verified on 1 masked test record).",
		Evidence:           "GET /api/v2/cases/1002 with Session A returns Case 1002 owned by User B (1 masked record verified).",
		Report:             "Affected Software: CasePortal 5.3.0\nImpact: Unauthorized cross-account read access to citizen case metadata on mijn.overheid.nl.",
		CreatedAt:          now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   10,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method:   "GET",
					URL:      "https://mijn.overheid.nl/api/v2/cases/1002",
					Status:   200,
					ReqHead:  "GET /api/v2/cases/1002 HTTP/1.1\r\nHost: mijn.overheid.nl\r\nUser-Agent: ARTEX-CVD-Research/1.0",
					RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json",
				},
			},
		},
	}

	// Step 1: Eligibility + Quality Gate -> ready_for_human_review.
	dec := EvaluateFindingQualityGate("NCSC-NL", []string{"overheid.nl", "rijksoverheid.nl"}, finding, reportOptionsFromFinding(finding), rules, "reproduced")
	if dec.Status != QualityGateReadyForHumanReview || !dec.ReadyForHumanReview {
		t.Fatalf("finding must reach ready_for_human_review, got %+v", dec)
	}
	finding.EligibilityStatus = report.EligibilityEligible
	finding.QualityGateStatus = dec.Status

	srv := newTestCVDSubmissionServer(t, map[int64]*db.DBFinding{501: finding})
	srv.qualityGateTracker().Record(dec)

	// Step 2: Operator registers manual submission -> status=submitted.
	postBody, _ := json.Marshal(map[string]any{
		"finding_id":         501,
		"submission_channel": "ncsc-cvd-form",
		"submitted_at":       "2026-11-05T10:00:00Z",
		"notes":              "Manually submitted after human review.",
	})
	rec := httptest.NewRecorder()
	srv.handleCreateCVDSubmission(rec, withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cvd/submissions", bytes.NewReader(postBody)),
		Principal{Username: "researcher-1"},
	))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST submission status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sub db.CVDSubmission
	if err := json.Unmarshal(rec.Body.Bytes(), &sub); err != nil {
		t.Fatalf("decode submission: %v", err)
	}
	if sub.NCSCStatus != db.NCSCStatusSubmitted {
		t.Fatalf("expected submitted status, got %q", sub.NCSCStatus)
	}

	// Step 3: PATCH to resolved with ncsc_case_id.
	patchReq := withPrincipal(
		httptest.NewRequest(http.MethodPatch, "/api/cvd/submissions/"+sub.ID, strings.NewReader(`{"ncsc_case_id":"NCSC-2026-2048","ncsc_status":"resolved","wall_of_fame_year":2026,"wall_of_fame_url":"https://www.ncsc.nl/hall-of-fame/2026"}`)),
		Principal{Username: "researcher-1"},
	)
	patchReq.SetPathValue("id", sub.ID)
	rec = httptest.NewRecorder()
	srv.handleUpdateCVDSubmission(rec, patchReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH submission status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Step 4: Annual dossier export includes the complete resolved record.
	rec = httptest.NewRecorder()
	srv.handleExportCVDSubmissions(rec, httptest.NewRequest(http.MethodGet, "/api/cvd/submissions/export?format=md&year=2026", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "NCSC-2026-2048") ||
		!strings.Contains(rec.Body.String(), "Authenticated IDOR Exposing Citizen Record Metadata") ||
		!strings.Contains(rec.Body.String(), "https://www.ncsc.nl/hall-of-fame/2026") {
		t.Fatalf("exported dossier missing expected case/report/WoF fields:\n%s", rec.Body.String())
	}
}
