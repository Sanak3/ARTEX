package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestSelectNextCVDWorkPriorityAndStrictScope(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	allowed := []string{"rijksoverheid.nl", "ncsc.nl"}

	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "evil.example.com"},
		{ID: 2, Type: "root_domain", Domain: "rijksoverheid.nl"},
		{ID: 3, Type: "subdomain", Domain: "portal.rijksoverheid.nl"},
		{ID: 4, Type: "service", Domain: "portal.rijksoverheid.nl", URL: "https://portal.rijksoverheid.nl"},
		{ID: 5, Type: "endpoint", Domain: "portal.rijksoverheid.nl", URL: "https://portal.rijksoverheid.nl/api/search?q=1"},
		{ID: 6, Type: "endpoint", Domain: "attacker.example", URL: "https://attacker.example/api/search?q=1"},
	}
	findings := []*db.DBFinding{
		// Out-of-scope finding must be ignored completely.
		{ID: 10, Name: "Out of scope bug", VerificationStatus: "unverified", AssetIDs: []int64{1}},
		// In-scope finding needing retest -> Priority 1.
		{ID: 11, Name: "SQLi candidate", VerificationStatus: "unverified", AssetIDs: []int64{5}},
	}

	// 1. Retest of in-scope unverified finding wins first.
	checked := map[string]time.Time{}
	w := SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now)
	if w == nil || w.Kind != CVDWorkRetest || w.FindingID != 11 || w.TargetHost != "portal.rijksoverheid.nl" {
		t.Fatalf("pick 1 = %+v, want retest finding #11 on portal.rijksoverheid.nl", w)
	}
	checked[w.TargetKey] = now

	// 2. Next highest priority: high attack-surface parameterized endpoint (never attacker.example).
	w = SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now)
	if w == nil || w.Kind != CVDWorkAttackSurface || w.AssetID != 5 || w.TargetHost != "portal.rijksoverheid.nl" {
		t.Fatalf("pick 2 = %+v, want attack_surface asset #5", w)
	}
	checked[w.TargetKey] = now

	// 3. Next: exposed HTTP service.
	w = SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now)
	if w == nil || w.Kind != CVDWorkAttackSurface || w.AssetID != 4 {
		t.Fatalf("pick 3 = %+v, want attack_surface service #4", w)
	}
	checked[w.TargetKey] = now

	// 4. Next: subdomain recon.
	w = SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now)
	if w == nil || w.Kind != CVDWorkRecon || w.AssetID != 3 {
		t.Fatalf("pick 4 = %+v, want recon subdomain #3", w)
	}
	checked[w.TargetKey] = now

	// 5. Next: root_domain recon.
	w = SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now)
	if w == nil || w.Kind != CVDWorkRecon || w.AssetID != 2 {
		t.Fatalf("pick 5 = %+v, want recon root_domain #2", w)
	}
	checked[w.TargetKey] = now

	// 6. All in-scope targets recently checked -> nil (out-of-scope assets #1 and #6 are NEVER picked).
	if w = SelectNextCVDWork("NCSC-NL", allowed, assets, findings, checked, 24*time.Hour, now); w != nil {
		t.Fatalf("expected nil after all in-scope items checked, got %+v", w)
	}

	// Empty allowlist fails closed -> nil.
	if w = SelectNextCVDWork("NCSC-NL", nil, assets, findings, map[string]time.Time{}, 24*time.Hour, now); w != nil {
		t.Fatalf("empty allowlist must fail closed, got %+v", w)
	}
}

func TestScrubSecretEnvRemovesGeminiKeys(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "gem-secret")
	t.Setenv("ARTEX_LLM_GEMINI_API_KEY", "gem-secret-2")
	ScrubSecretEnv()
	if os.Getenv("GEMINI_API_KEY") != "" || os.Getenv("ARTEX_LLM_GEMINI_API_KEY") != "" {
		t.Fatal("ScrubSecretEnv did not scrub Gemini API key env vars")
	}
}

func TestCVDQualityGate_PassFailAndStats(t *testing.T) {
	rulesPath := filepath.Join("..", "scripts", "submission_review", "rules", "strict-vdp.json")
	rules, err := report.LoadStrictVDPRules(rulesPath)
	if err != nil {
		t.Fatalf("LoadStrictVDPRules: %v", err)
	}
	allowed := []string{"rijksoverheid.nl", "overheid.nl"}
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)

	// 1. Complete verified finding -> ready_for_human_review.
	complete := &db.DBFinding{
		ID:                 201,
		Name:               "Remote Code Execution in Export API",
		VulnClass:          "rce",
		Severity:           "critical",
		Status:             db.FindingConfirmed,
		VerificationStatus: "verified",
		PoELevel:           4,
		Summary:            "Unauthenticated command injection executes benign `id` on portal.rijksoverheid.nl.",
		Evidence:           "GET /api/export?fmt=;id -> uid=33(www-data)",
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
	decPass := EvaluateFindingQualityGate("NCSC-NL", allowed, complete, report.NCSCReportOptions{
		AffectedSoftwareVersion: "ExportAPI 2.1.0",
		Impact:                  "Unauthenticated remote code execution as www-data on portal.rijksoverheid.nl.",
		TrafficBodies:           map[int64]report.NCSCTrafficPair{1: {ResponseExcerpt: "uid=33(www-data)"}},
		GeneratedAt:             now,
	}, rules, "reproduced")
	if decPass.Status != QualityGateReadyForHumanReview || !decPass.ReadyForHumanReview {
		t.Fatalf("complete finding must pass quality gate, got %+v", decPass)
	}

	// 2. Verified finding missing literal traffic citation -> returns to retest/docs with missing_literal_traffic_citation.
	noTraffic := &db.DBFinding{
		ID:                 202,
		Name:               "SQL injection in /api/records",
		VulnClass:          "sqli",
		Severity:           "high",
		Status:             db.FindingConfirmed,
		VerificationStatus: "verified",
		PoELevel:           3,
		Summary:            "SQL injection extracts PostgreSQL version() on data.overheid.nl.",
		Evidence:           "curl 'https://data.overheid.nl/api/records?id=1%20UNION%20SELECT%20version()'",
		CreatedAt:          now,
		AssetIDs:           []int64{5},
	}
	decFail := EvaluateFindingQualityGate("NCSC-NL", allowed, noTraffic, report.NCSCReportOptions{
		AffectedHost:            "data.overheid.nl",
		AffectedSoftwareVersion: "DataPortal 4.0.1",
		Impact:                  "Read access to backend database metadata via unauthenticated SQL injection.",
		GeneratedAt:             now,
	}, rules, "reproduced")
	if decFail.Status != QualityGateNeedsRetestOrDocs || decFail.ReadyForHumanReview {
		t.Fatalf("missing traffic finding must fail quality gate, got %+v", decFail)
	}
	if !slices.Contains(decFail.FailureCodes, report.FailMissingLiteralTrafficQuote) {
		t.Fatalf("expected %s in failure codes, got %v", report.FailMissingLiteralTrafficQuote, decFail.FailureCodes)
	}
	if decFail.ComplementationWork == nil || !strings.Contains(decFail.ComplementationWork.Goal, report.FailMissingLiteralTrafficQuote) {
		t.Fatalf("expected complementation work mentioning %s, got %+v", report.FailMissingLiteralTrafficQuote, decFail.ComplementationWork)
	}

	// 3. Ineligible finding (missing security headers) -> not_eligible, NEVER promoted.
	ineligible := &db.DBFinding{
		ID:                 203,
		Name:               "Missing HTTP security headers (CSP, HSTS)",
		VulnClass:          "missing_security_headers",
		Severity:           "low",
		VerificationStatus: "verified",
		PoELevel:           1,
		Summary:            "Application omits Content-Security-Policy and Strict-Transport-Security headers.",
		Evidence:           "HTTP/1.1 200 OK",
		CreatedAt:          now,
	}
	decIneligible := EvaluateFindingQualityGate("NCSC-NL", allowed, ineligible, report.NCSCReportOptions{
		AffectedHost: "portal.rijksoverheid.nl",
		GeneratedAt:  now,
	}, rules, "")
	if decIneligible.Status != QualityGateNotEligible || decIneligible.ReadyForHumanReview || decIneligible.Eligible {
		t.Fatalf("missing-headers finding must be not_eligible, got %+v", decIneligible)
	}

	// 4. Verify SelectNextCVDWork skips not_eligible & ready_for_human_review and schedules documentation retest for failed gate.
	assets := []*db.Asset{
		{ID: 5, Type: "endpoint", Domain: "data.overheid.nl", URL: "https://data.overheid.nl/api/records?id=1"},
	}
	complete.QualityGateStatus = QualityGateReadyForHumanReview
	noTraffic.QualityGateStatus = QualityGateNeedsRetestOrDocs
	noTraffic.QualityGateFailure = strings.Join(decFail.FailureCodes, ",")
	ineligible.EligibilityStatus = report.EligibilityNotEligible
	ineligible.QualityGateStatus = QualityGateNotEligible

	work := SelectNextCVDWork("NCSC-NL", allowed, assets, []*db.DBFinding{ineligible, complete, noTraffic}, map[string]time.Time{}, 24*time.Hour, now)
	if work == nil || work.Kind != CVDWorkDocumentation || work.FindingID != 202 {
		t.Fatalf("expected documentation_retest work for finding #202, got %+v", work)
	}
	if !slices.Contains(work.QualityGateFailure, report.FailMissingLiteralTrafficQuote) {
		t.Fatalf("expected failure code in scheduled work item, got %+v", work.QualityGateFailure)
	}

	// 5. Verify GET /api/cvd/quality-gate/stats reports passed, failed_by_reason, not_eligible.
	srv := &Server{}
	tr := srv.qualityGateTracker()
	tr.Record(decPass)
	tr.Record(decFail)
	tr.Record(decIneligible)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/cvd/quality-gate/stats", nil)
	srv.handleCVDQualityGateStats(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/cvd/quality-gate/stats status=%d body=%s", rec.Code, rec.Body.String())
	}
	var stats CVDQualityGateStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.Passed != 1 || stats.NotEligible != 1 || stats.FailedByReason[report.FailMissingLiteralTrafficQuote] != 1 {
		t.Fatalf("unexpected quality-gate stats: %+v", stats)
	}
}
