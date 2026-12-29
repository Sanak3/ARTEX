package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func validNCSCFindingFixture() Finding {
	return Finding{
		ID:                  42,
		Title:               "Remote Code Execution via unsanitized template parameter",
		VulnClass:           "rce",
		Severity:            "critical",
		Summary:             "Unauthenticated command execution on portal.rijksoverheid.nl allowing execution of arbitrary OS commands.",
		Evidence:            "curl -s 'https://portal.rijksoverheid.nl/api/render?tpl={{id}}' -> uid=33(www-data)",
		ProofOfConcept:      "GET /api/render?tpl={{id}} HTTP/1.1\nHost: portal.rijksoverheid.nl",
		Impact:              "Remote unauthenticated code execution under www-data on a Rijksoverheid web application.",
		AffectedHost:        "portal.rijksoverheid.nl",
		CompanyScope:        "NCSC-NL",
		AllowedScopeDomains: []string{"rijksoverheid.nl", "overheid.nl"},
		VerificationStatus:  "verified",
		RetestVerdict:       "reproduced",
		PoELevel:            4,
		TrafficCount:        2,
		ExploitDemonstrated: true,
	}
}

func TestIsNCSCEligible_PositiveCases(t *testing.T) {
	t.Run("verified RCE with benign PoC in scope", func(t *testing.T) {
		f := validNCSCFindingFixture()
		ok, reason := IsNCSCEligible(f)
		if !ok || reason != "" {
			t.Fatalf("expected eligible, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("authenticated stored XSS impacting admin session", func(t *testing.T) {
		f := validNCSCFindingFixture()
		f.Title = "Stored XSS in citizen feedback portal affecting authenticated administrators"
		f.VulnClass = "stored_xss"
		f.Severity = "high"
		f.Summary = "Submitted payload executes in the authenticated administrator review console, enabling session hijacking."
		f.Impact = "Compromise of authenticated Rijksoverheid administrator session."
		f.PoELevel = 3
		ok, reason := IsNCSCEligible(f)
		if !ok || reason != "" {
			t.Fatalf("expected eligible stored XSS, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("information disclosure leaking production .env credentials", func(t *testing.T) {
		f := validNCSCFindingFixture()
		f.Title = "Information disclosure via exposed .env file containing database credentials"
		f.VulnClass = "information_disclosure"
		f.Severity = "high"
		f.Summary = "Publicly accessible /.env exposes database password and API key enabling unauthorized access."
		f.Impact = "Direct compromise of backend database confidentiality and integrity."
		f.PoELevel = 3
		ok, reason := IsNCSCEligible(f)
		if !ok || reason != "" {
			t.Fatalf("expected eligible credential exposure, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("FindingFromDB preserves in-scope verified finding", func(t *testing.T) {
		dbf := &db.DBFinding{
			ID:                 101,
			Name:               "SQL injection in /api/search",
			VulnClass:          "sqli",
			Severity:           "high",
			Summary:            "Boolean and metadata SQL injection returning version() on search endpoint.",
			Evidence:           "GET /api/search?q=1'+UNION+SELECT+version()-- -> PostgreSQL 16.2",
			VerificationStatus: "verified",
			PoELevel:           3,
			TrafficBindings: []db.FindingTrafficBinding{
				{ID: 1, Snapshot: db.TrafficEvidenceSnapshot{URL: "https://data.overheid.nl/api/search?q=1"}},
			},
		}
		nf := FindingFromDB(dbf, "NCSC-NL", []string{"overheid.nl"}, "reproduced")
		ok, reason := IsNCSCEligible(nf)
		if !ok || reason != "" {
			t.Fatalf("expected FindingFromDB to be eligible, got ok=%v reason=%q", ok, reason)
		}
	})
}

func TestIsNCSCEligible_ExclusionRules(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*Finding)
		wantPrefix string
	}{
		{
			name: "exposed software version without exploit",
			mutate: func(f *Finding) {
				f.Title = "Software version disclosure via Server header (nginx 1.24.0)"
				f.VulnClass = "version_disclosure"
				f.Severity = "low"
				f.Summary = "Server response header reveals nginx version 1.24.0."
				f.Evidence = "HTTP/1.1 200 OK\nServer: nginx/1.24.0"
				f.ProofOfConcept = "curl -I https://portal.rijksoverheid.nl"
				f.Impact = "Attacker learns web server version."
				f.PoELevel = 1
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonExposedMetadataWithoutExploit,
		},
		{
			name: "exposed internal IP / hostname / username without exploit",
			mutate: func(f *Finding) {
				f.Title = "Username enumeration on login form"
				f.VulnClass = "username_enumeration"
				f.Severity = "low"
				f.Summary = "Login error differentiates existing and non-existing usernames."
				f.PoELevel = 1
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonExposedMetadataWithoutExploit,
		},
		{
			name: "missing security headers without exploit chain",
			mutate: func(f *Finding) {
				f.Title = "Missing HTTP security headers (CSP, HSTS, X-Frame-Options)"
				f.VulnClass = "missing_security_headers"
				f.Severity = "low"
				f.Summary = "Application responses omit Content-Security-Policy and Strict-Transport-Security headers."
				f.PoELevel = 1
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonMissingSecurityHeadersWithoutImp,
		},
		{
			name: "self-XSS",
			mutate: func(f *Finding) {
				f.Title = "Self-XSS in user profile preview"
				f.VulnClass = "self-xss"
				f.Severity = "low"
				f.Summary = "User can inject script into their own preview field."
				f.PoELevel = 2
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonStaticOrSelfXSS,
		},
		{
			name: "XSS on static page without victim vector",
			mutate: func(f *Finding) {
				f.Title = "Reflected XSS on unauthenticated static page"
				f.VulnClass = "xss"
				f.Severity = "medium"
				f.Summary = "Script reflects on a static HTML brochure page with no sessions and no victim vector."
				f.PoELevel = 2
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonStaticOrSelfXSS,
		},
		{
			name: "non-impactful information disclosure",
			mutate: func(f *Finding) {
				f.Title = "Information disclosure via verbose error stack trace"
				f.VulnClass = "information_disclosure"
				f.Severity = "low"
				f.Summary = "Malformed query parameter prints framework stack trace lines."
				f.Evidence = "HTTP 500 Internal Server Error at App\\Controller::index()"
				f.ProofOfConcept = "GET /search?page=abc"
				f.Impact = "Reveals internal class names."
				f.PoELevel = 1
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonNonImpactfulInfoDisclosure,
		},
		{
			name: "unrealistic exploitation scenario (already privileged / theoretical)",
			mutate: func(f *Finding) {
				f.Title = "Theoretical race condition in admin panel export"
				f.VulnClass = "race_condition"
				f.Severity = "medium"
				f.Summary = "Purely theoretical race condition that requires administrator access to trigger."
				f.PoELevel = 1
				f.ExploitDemonstrated = false
			},
			wantPrefix: ReasonUnrealisticExploitationScenario,
		},
		{
			name: "out of NCSC-NL company_scope",
			mutate: func(f *Finding) {
				f.CompanyScope = "ACME-CORP"
			},
			wantPrefix: ReasonOutOfNCSCScope,
		},
		{
			name: "out of NCSC-NL domain allowlist",
			mutate: func(f *Finding) {
				f.AffectedHost = "app.external-vendor.example"
			},
			wantPrefix: ReasonOutOfNCSCScope,
		},
		{
			name: "retester could not reproduce",
			mutate: func(f *Finding) {
				f.RetestVerdict = "inconclusive"
			},
			wantPrefix: ReasonNoViablePoC,
		},
		{
			name: "missing PoC evidence",
			mutate: func(f *Finding) {
				f.Evidence = ""
				f.ProofOfConcept = ""
				f.Report = ""
			},
			wantPrefix: ReasonNoViablePoC,
		},
		{
			name: "missing impact hypothesis",
			mutate: func(f *Finding) {
				f.Impact = ""
				f.Summary = ""
			},
			wantPrefix: ReasonNoViablePoC,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validNCSCFindingFixture()
			tc.mutate(&f)
			ok, reason := IsNCSCEligible(f)
			if ok {
				t.Fatalf("expected ineligible (%s), got eligible", tc.wantPrefix)
			}
			if !strings.HasPrefix(reason, tc.wantPrefix) {
				t.Fatalf("expected reason starting with %q, got %q", tc.wantPrefix, reason)
			}
			if gotCode := EligibilityReasonCode(reason); gotCode != tc.wantPrefix {
				t.Fatalf("EligibilityReasonCode(%q) = %q, want %q", reason, gotCode, tc.wantPrefix)
			}
		})
	}
}
