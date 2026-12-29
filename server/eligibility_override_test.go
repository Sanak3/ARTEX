package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

type fakeOverrideEdge struct {
	from    int64
	rel     string
	to      int64
	state   string
	origin  string
	payload map[string]any
}

type fakeEligibilityOverrideStore struct {
	mu            sync.Mutex
	findings      map[int64]*db.DBFinding
	scopeDomains  map[string][]string
	assetHosts    map[int64]string
	nextNodeID    int64
	edges         []fakeOverrideEdge
	updateCalls   int
}

func newFakeEligibilityOverrideStore() *fakeEligibilityOverrideStore {
	return &fakeEligibilityOverrideStore{
		findings:     map[int64]*db.DBFinding{},
		scopeDomains: map[string][]string{"NCSC-NL": {"rijksoverheid.nl", "overheid.nl"}},
		assetHosts:   map[int64]string{},
		nextNodeID:   900,
	}
}

func (f *fakeEligibilityOverrideStore) GetFindingForOverride(_ context.Context, id int64) (*db.DBFinding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.findings[id]
	if row == nil {
		return nil, nil
	}
	cp := *row
	return &cp, nil
}

func (f *fakeEligibilityOverrideStore) UpdateFindingEligibilityOverride(_ context.Context, id int64, status, reason, updatedBy, nextQualityGateStatus string) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateCalls++
	now := time.Now().UTC()
	if row := f.findings[id]; row != nil {
		row.EligibilityStatus = status
		row.EligibilityReason = reason
		row.UpdatedBy = updatedBy
		row.UpdatedAt = now
		row.QualityGateStatus = nextQualityGateStatus
	}
	return now, nil
}

func (f *fakeEligibilityOverrideStore) RecordOverrideGraph(_ context.Context, findingNodeID int64, rel string, payload map[string]any, state, origin string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextNodeID++
	cp := map[string]any{}
	for k, v := range payload {
		cp[k] = v
	}
	f.edges = append(f.edges, fakeOverrideEdge{
		from:    findingNodeID,
		rel:     rel,
		to:      f.nextNodeID,
		state:   state,
		origin:  origin,
		payload: cp,
	})
	return f.nextNodeID, nil
}

func (f *fakeEligibilityOverrideStore) FindingAllowedScopeDomains(_ context.Context, companyName string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.scopeDomains[companyName]...), nil
}

func (f *fakeEligibilityOverrideStore) AssetHostByID(_ context.Context, assetID int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.assetHosts[assetID]
}

func int64Ptr(v int64) *int64 { return &v }

func TestFindingEligibilityOverride_AllCases(t *testing.T) {
	t.Setenv("ARTEX_STRICT_SCOPE_COMPANY", "NCSC-NL")

	// Capture slog output to verify structured audit logging.
	var logBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	store := newFakeEligibilityOverrideStore()
	now := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)

	store.findings[101] = &db.DBFinding{
		ID:                 101,
		NodeID:             int64Ptr(501),
		Name:               "Exposed version chained to known RCE",
		VulnClass:          "version_disclosure",
		Severity:           "medium",
		VerificationStatus: "verified",
		PoELevel:           3,
		Summary:            "Observed vulnerable build on portal.rijksoverheid.nl with confirmed chain.",
		Evidence:           "GET /api/info HTTP/1.1 -> vulnerable build + PoC",
		EligibilityStatus:  report.EligibilityNotEligible,
		EligibilityReason:  report.ReasonExposedMetadataWithoutExploit + ": initial filter",
		QualityGateStatus:  QualityGateNotEligible,
		CreatedAt:          now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   1,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://portal.rijksoverheid.nl/api/info",
					Status: 200,
				},
			},
		},
	}
	store.findings[102] = &db.DBFinding{
		ID:                 102,
		NodeID:             int64Ptr(502),
		Name:               "IDOR on mijn.overheid.nl",
		VulnClass:          "idor",
		Severity:           "high",
		VerificationStatus: "verified",
		EligibilityStatus:  report.EligibilityEligible,
		QualityGateStatus:  QualityGateReadyForHumanReview,
		CreatedAt:          now,
		UpdatedAt:          now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   2,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://mijn.overheid.nl/api/cases/1",
					Status: 200,
				},
			},
		},
	}
	store.findings[103] = &db.DBFinding{
		ID:                103,
		NodeID:            int64Ptr(503),
		Name:              "Out-of-scope vendor bug",
		VulnClass:         "rce",
		Severity:          "critical",
		EligibilityStatus: report.EligibilityNotEligible,
		EligibilityReason: report.ReasonOutOfNCSCScope + ": external host",
		CreatedAt:         now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   3,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "GET",
					URL:    "https://evil.external.example/api",
					Status: 200,
				},
			},
		},
	}

	srv := &Server{cvdEligibilityOverride: store}

	doPatch := func(id string, body string, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/"+id+"/eligibility", strings.NewReader(body))
		req.SetPathValue("id", id)
		if user != "" {
			req = withPrincipal(req, Principal{Username: user})
		}
		rec := httptest.NewRecorder()
		srv.handleFindingEligibilityOverride(rec, req)
		return rec
	}

	// 1. Promote not_eligible -> eligible: DB updated, proves edge + operator_override:true, audit log emitted, quality gate NOT skipped.
	t.Run("promote not_eligible to eligible", func(t *testing.T) {
		logBuf.Reset()
		rec := doPatch("101", `{"eligibility_status":"eligible","eligibility_reason":"operator_override: confirmed exploit chain against internal parser","operator_note":"reviewed by lead analyst"}`, "operator-alice")
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp["eligibility_status"] != "eligible" || resp["operator_override"] != true || resp["updated_by"] != "operator-alice" {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if resp["quality_gate_status"] == QualityGateReadyForHumanReview {
			t.Fatalf("override MUST NOT bypass quality gate into ready_for_human_review")
		}
		row := store.findings[101]
		if row.EligibilityStatus != "eligible" || row.UpdatedBy != "operator-alice" || row.QualityGateStatus != "" {
			t.Fatalf("unexpected persisted finding: %+v", row)
		}
		if len(store.edges) != 1 || store.edges[0].from != 501 || store.edges[0].rel != db.RelProves || store.edges[0].payload["operator_override"] != true {
			t.Fatalf("unexpected graph edge: %+v", store.edges)
		}
		logLine := logBuf.String()
		for _, want := range []string{"cvd_finding_eligibility_override", "finding_id=101", "from_status=not_eligible", "to_status=eligible", "operator=operator-alice", "operator_note=\"reviewed by lead analyst\""} {
			if !strings.Contains(logLine, want) {
				t.Errorf("audit log missing %q:\n%s", want, logLine)
			}
		}

		// Confirm cvd_scheduler still runs quality gate on the promoted finding (incomplete traffic quote -> needs_retest_or_docs).
		rulesPath := filepath.Join("..", "scripts", "submission_review", "rules", "strict-vdp.json")
		rules, err := report.LoadStrictVDPRules(rulesPath)
		if err != nil {
			t.Fatalf("LoadStrictVDPRules: %v", err)
		}
		dec := EvaluateFindingQualityGate("NCSC-NL", []string{"rijksoverheid.nl", "overheid.nl"}, row, report.NCSCReportOptions{
			AffectedSoftwareVersion: "Parser 1.0.2",
			Impact:                  "Confirmed remote code execution chain on portal.rijksoverheid.nl.",
		}, rules, "reproduced")
		if dec.Status != QualityGateNeedsRetestOrDocs || dec.ReadyForHumanReview {
			t.Fatalf("promoted finding without literal traffic quote must fail quality gate, got %+v", dec)
		}
		if !slices.Contains(dec.FailureCodes, report.FailMissingLiteralTrafficQuote) {
			t.Fatalf("expected %s, got %v", report.FailMissingLiteralTrafficQuote, dec.FailureCodes)
		}
	})

	// 2. Downgrade eligible -> not_eligible: DB updated, yields edge.
	t.Run("downgrade eligible to not_eligible", func(t *testing.T) {
		edgesBefore := len(store.edges)
		rec := doPatch("101", `{"eligibility_status":"not_eligible","eligibility_reason":"operator_override: false lead after deeper review"}`, "operator-bob")
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		row := store.findings[101]
		if row.EligibilityStatus != report.EligibilityNotEligible || row.QualityGateStatus != QualityGateNotEligible || row.UpdatedBy != "operator-bob" {
			t.Fatalf("unexpected downgraded finding: %+v", row)
		}
		if len(store.edges) != edgesBefore+1 {
			t.Fatalf("expected new yields edge, got %d edges", len(store.edges))
		}
		last := store.edges[len(store.edges)-1]
		if last.rel != db.RelYields || last.payload["operator_override"] != true {
			t.Fatalf("expected yields edge with operator_override:true, got %+v", last)
		}
	})

	// 3. Invalid eligibility_status -> 400.
	t.Run("invalid eligibility_status returns 400", func(t *testing.T) {
		rec := doPatch("101", `{"eligibility_status":"approved","eligibility_reason":"operator_override: test"}`, "operator-alice")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("want 400, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 4. Missing operator_override: prefix -> 400 with exact message.
	t.Run("missing operator_override prefix returns 400", func(t *testing.T) {
		rec := doPatch("101", `{"eligibility_status":"eligible","eligibility_reason":"manual check ok"}`, "operator-alice")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "eligibility_reason must start with 'operator_override:'") {
			t.Fatalf("want 400 with prefix message, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 5. operator_note > 500 chars -> 400.
	t.Run("operator_note exceeding 500 chars returns 400", func(t *testing.T) {
		longNote := strings.Repeat("a", 501)
		body, _ := json.Marshal(map[string]string{
			"eligibility_status": "eligible",
			"eligibility_reason": "operator_override: valid reason",
			"operator_note":      longNote,
		})
		rec := doPatch("101", string(body), "operator-alice")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("want 400 for >500 char note, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 6. Unknown JSON field rejected (strict unmarshal anti mass-assignment) -> 400.
	t.Run("unknown JSON field returns 400", func(t *testing.T) {
		rec := doPatch("101", `{"eligibility_status":"eligible","eligibility_reason":"operator_override: ok","quality_gate_status":"ready_for_human_review"}`, "operator-alice")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("want 400 for unknown field, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 7. Non-existent finding -> 404.
	t.Run("missing finding returns 404", func(t *testing.T) {
		rec := doPatch("99999", `{"eligibility_status":"eligible","eligibility_reason":"operator_override: test"}`, "operator-alice")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("want 404, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 8. Out-of-scope finding in strict mode -> 403.
	t.Run("out-of-scope finding in strict mode returns 403", func(t *testing.T) {
		rec := doPatch("103", `{"eligibility_status":"eligible","eligibility_reason":"operator_override: try promote out of scope"}`, "operator-alice")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("want 403 for out-of-scope finding, got %d body=%s", rec.Code, rec.Body.String())
		}
	})

	// 9. Override on eligible finding already in ready_for_human_review -> 200 no-op, no new edge, audit logged.
	t.Run("already eligible and ready_for_human_review is no-op", func(t *testing.T) {
		edgesBefore := len(store.edges)
		updatesBefore := store.updateCalls
		logBuf.Reset()
		rec := doPatch("102", `{"eligibility_status":"eligible","eligibility_reason":"operator_override: confirm already ready"}`, "operator-alice")
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200 no-op, got %d body=%s", rec.Code, rec.Body.String())
		}
		if len(store.edges) != edgesBefore {
			t.Fatalf("no-op must not add graph edge: before=%d after=%d", edgesBefore, len(store.edges))
		}
		if store.updateCalls != updatesBefore {
			t.Fatalf("no-op must not write DB update: before=%d after=%d", updatesBefore, store.updateCalls)
		}
		if !strings.Contains(logBuf.String(), "noop=true") {
			t.Fatalf("expected noop=true in audit log, got:\n%s", logBuf.String())
		}
	})

	// 10. Unauthenticated request against full RBAC router returns 401 or 403.
	t.Run("unauthenticated request rejected by RBAC", func(t *testing.T) {
		authSrv := &Server{
			cvdEligibilityOverride: store,
			jwtKey:                 []byte("0123456789abcdef0123456789abcdef"),
		}
		h := authSrv.Handler()
		req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/101/eligibility",
			strings.NewReader(`{"eligibility_status":"eligible","eligibility_reason":"operator_override: unauth"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Fatalf("unauthenticated PATCH must return 401 or 403, got %d body=%s", rec.Code, rec.Body.String())
		}
	})
}
