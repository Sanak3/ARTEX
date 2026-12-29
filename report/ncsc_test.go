package report

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

type labTransport func(*http.Request) (*http.Response, error)

func (f labTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestCVDDryRunEndToEndControlledLab simulates a full controlled lab dry-run
// without touching any external network:
//  1. Sends requests through the quiet Noise Governor with ARTEX-CVD-Research/1.0 UA;
//  2. Verifies User-Agent and quiet rate limiting / max-1 in-flight;
//  3. Captures exact HTTP request/response traffic and binds it to a verified finding;
//  4. Renders NCSC-NL Markdown & JSON reports with PoC and verbatim traffic quote;
//  5. Validates against scripts/submission_review/rules/strict-vdp.json.
func TestCVDDryRunEndToEndControlledLab(t *testing.T) {
	t.Setenv("ARTEX_STRICT_SCOPE_COMPANY", "NCSC-NL")
	t.Setenv("ARTEX_NOISE_PROFILE", "quiet")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ARTEX-CVD-Research/1.0")

	prof := egress.ProfileFromEnv()
	if prof.Name != "quiet" || prof.UserAgent != "ARTEX-CVD-Research/1.0" {
		t.Fatalf("egress profile = %+v, want quiet + ARTEX-CVD-Research/1.0", prof)
	}
	gov := egress.New(prof)

	var (
		capturedReqHead  string
		capturedRespHead string
		capturedRespBody string
		observedUA       string
		inflight         atomic.Int32
		peakInflight     atomic.Int32
	)
	mockLab := labTransport(func(req *http.Request) (*http.Response, error) {
		cur := inflight.Add(1)
		for {
			p := peakInflight.Load()
			if cur <= p || peakInflight.CompareAndSwap(p, cur) {
				break
			}
		}
		defer inflight.Add(-1)

		observedUA = req.Header.Get("User-Agent")
		capturedReqHead = req.Method + " " + req.URL.RequestURI() + " HTTP/1.1\r\nHost: " + req.URL.Host + "\r\nUser-Agent: " + observedUA
		body := `{"status":"exposed","uid":"uid=33(www-data) gid=33(www-data)","version":"LabPortal 2.4.1"}`
		capturedRespHead = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Lab-Server: LabPortal/2.4.1"
		capturedRespBody = body
		return &http.Response{
			StatusCode: 200,
			Header: http.Header{
				"Content-Type": []string{"application/json"},
				"X-Lab-Server": []string{"LabPortal/2.4.1"},
			},
			Body:    io.NopCloser(strings.NewReader(body)),
			Request: req,
		}, nil
	})

	client := &http.Client{Transport: gov.Transport("dry-run-lab", mockLab)}
	req, _ := http.NewRequest(http.MethodGet, "https://lab.rijksoverheid.nl/api/v1/diag?cmd=id", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("controlled lab probe failed: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if observedUA != "ARTEX-CVD-Research/1.0" {
		t.Fatalf("outbound User-Agent = %q, want ARTEX-CVD-Research/1.0", observedUA)
	}
	if peakInflight.Load() > 1 {
		t.Fatalf("peak in-flight = %d, want <= 1", peakInflight.Load())
	}
	if !strings.Contains(string(gotBody), "uid=33(www-data)") {
		t.Fatalf("unexpected lab body: %s", string(gotBody))
	}

	// Simulate a verified finding with bound proxy traffic evidence.
	now := time.Date(2026, 12, 29, 15, 30, 0, 0, time.UTC)
	finding := &db.DBFinding{
		ID:                 42,
		Name:               "Remote Command Injection in Diagnostic Endpoint",
		VulnClass:          "Remote Code Execution (RCE)",
		Severity:           "critical",
		Status:             db.FindingConfirmed,
		VerificationStatus: "verified",
		PoELevel:           4,
		Summary:            "Unauthenticated command injection in /api/v1/diag allows remote command execution on lab.rijksoverheid.nl.",
		Evidence:           "curl -H 'User-Agent: ARTEX-CVD-Research/1.0' 'https://lab.rijksoverheid.nl/api/v1/diag?cmd=id'",
		CreatedAt:          now,
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   7,
				Role: "proof",
				Note: "Benign id proof captured through ARTEX recording proxy.",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method:   "GET",
					URL:      "https://lab.rijksoverheid.nl/api/v1/diag?cmd=id",
					Status:   200,
					ReqHead:  capturedReqHead,
					RespHead: capturedRespHead,
				},
			},
		},
	}

	doc := BuildNCSCReport(finding, NCSCReportOptions{
		AffectedSoftwareVersion: "LabPortal 2.4.1 (latest released version at time of writing)",
		Impact:                  "Remote unauthenticated execution of benign `id` command returned `uid=33(www-data)` (1 of 1 diagnostic parameters injectable); testing stopped immediately after minimal proof.",
		TrafficBodies: map[int64]NCSCTrafficPair{
			7: {ResponseExcerpt: capturedRespBody},
		},
		GeneratedAt: now,
	})

	md := NCSCReportMarkdown(doc)
	for _, want := range []string{
		"HUMAN REVIEW REQUIRED — DO NOT AUTO-SUBMIT",
		"lab.rijksoverheid.nl",
		"LabPortal 2.4.1",
		"cmd=id",
		"User-Agent: ARTEX-CVD-Research/1.0",
		"uid=33(www-data)",
		"Proportionality",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("NCSC Markdown missing %q:\n%s", want, md)
		}
	}

	rawJSON, err := NCSCReportJSON(doc)
	if err != nil {
		t.Fatalf("NCSCReportJSON: %v", err)
	}
	var decoded NCSCReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal NCSC JSON: %v", err)
	}
	if !decoded.ReviewRequired || decoded.AutoSubmitAllowed {
		t.Fatalf("human review guard violated: review=%v auto=%v", decoded.ReviewRequired, decoded.AutoSubmitAllowed)
	}

	// Validate against the real strict-vdp.json rules file in this repository.
	rulesPath := filepath.Join("..", "scripts", "submission_review", "rules", "strict-vdp.json")
	rules, err := LoadStrictVDPRules(rulesPath)
	if err != nil {
		t.Fatalf("LoadStrictVDPRules(%s): %v", rulesPath, err)
	}
	verdict := ValidateNCSCReport(doc, rules)
	if !verdict.Ready {
		t.Fatalf("verified finding failed strict-vdp validation: gaps=%v", verdict.Gaps)
	}

	// Negative check: an unverified missing-header finding MUST fail strict-vdp validation.
	badFinding := &db.DBFinding{
		ID:                 99,
		Name:               "Missing Security Header CSP",
		VulnClass:          "Missing Security Header",
		Severity:           "low",
		VerificationStatus: "unverified",
		CreatedAt:          now,
	}
	badDoc := BuildNCSCReport(badFinding, NCSCReportOptions{GeneratedAt: now})
	badVerdict := ValidateNCSCReport(badDoc, rules)
	if badVerdict.Ready || len(badVerdict.Gaps) == 0 {
		t.Fatalf("rejected/unverified finding should fail strict-vdp validation, got %+v", badVerdict)
	}
}

func TestValidateNCSCReport_RejectsMissingRequiredFields(t *testing.T) {
	rulesPath := filepath.Join("..", "scripts", "submission_review", "rules", "strict-vdp.json")
	rules, err := LoadStrictVDPRules(rulesPath)
	if err != nil {
		t.Fatalf("LoadStrictVDPRules: %v", err)
	}
	baseReport := func() NCSCReport {
		return NCSCReport{
			SchemaVersion:           "ncsc-nl-cvd-v1",
			PolicyReference:         "NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid)",
			ReviewRequired:          true,
			AutoSubmitAllowed:       false,
			FindingID:               77,
			Title:                   "Remote Command Injection in Export Service",
			VulnClass:               "rce",
			Severity:                "critical",
			VerificationStatus:      "verified",
			PoELevel:                4,
			AffectedHost:            "portal.rijksoverheid.nl",
			AffectedSoftwareVersion: "ExportService 3.1.2",
			Summary:                 "Unauthenticated command injection executes benign id command.",
			ProofOfConcept:          "GET /export?fmt=;id HTTP/1.1\nHost: portal.rijksoverheid.nl",
			Impact:                  "Unauthenticated remote code execution as www-data on portal.rijksoverheid.nl.",
			Proportionality:         DefaultProportionalityStatement,
			TrafficEvidence: []NCSCTrafficEvidence{
				{
					BindingID:       1,
					Role:            "proof",
					Method:          "GET",
					URL:             "https://portal.rijksoverheid.nl/export?fmt=;id",
					Status:          200,
					RequestHead:     "GET /export?fmt=;id HTTP/1.1\r\nHost: portal.rijksoverheid.nl",
					ResponseHead:    "HTTP/1.1 200 OK",
					ResponseExcerpt: "uid=33(www-data)",
				},
			},
		}
	}

	if v := ValidateNCSCReport(baseReport(), rules); !v.Ready || len(v.FailureCodes) != 0 {
		t.Fatalf("baseline report should pass, got %+v", v)
	}

	containsCode := func(codes []string, want string) bool {
		for _, c := range codes {
			if c == want {
				return true
			}
		}
		return false
	}

	t.Run("missing PoC", func(t *testing.T) {
		r := baseReport()
		r.ProofOfConcept = ""
		v := ValidateNCSCReport(r, rules)
		if v.Ready || !containsCode(v.FailureCodes, FailPoCNotReproducible) {
			t.Fatalf("expected %s, got %+v", FailPoCNotReproducible, v)
		}
	})

	t.Run("missing impact", func(t *testing.T) {
		r := baseReport()
		r.Impact = ""
		v := ValidateNCSCReport(r, rules)
		if v.Ready || !containsCode(v.FailureCodes, FailImpactNotStated) {
			t.Fatalf("expected %s, got %+v", FailImpactNotStated, v)
		}
	})

	t.Run("missing traffic evidence completely", func(t *testing.T) {
		r := baseReport()
		r.TrafficEvidence = nil
		v := ValidateNCSCReport(r, rules)
		if v.Ready || !containsCode(v.FailureCodes, FailMissingLiteralTrafficQuote) {
			t.Fatalf("expected %s, got %+v", FailMissingLiteralTrafficQuote, v)
		}
	})

	t.Run("traffic evidence without literal quotes", func(t *testing.T) {
		r := baseReport()
		r.TrafficEvidence = []NCSCTrafficEvidence{{BindingID: 1, Role: "proof", Method: "GET", URL: "https://portal.rijksoverheid.nl/export", Status: 200}}
		v := ValidateNCSCReport(r, rules)
		if v.Ready || !containsCode(v.FailureCodes, FailMissingLiteralTrafficQuote) {
			t.Fatalf("expected %s, got %+v", FailMissingLiteralTrafficQuote, v)
		}
	})
}
