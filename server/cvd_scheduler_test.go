package server

import (
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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
