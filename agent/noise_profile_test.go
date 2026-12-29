package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

func TestRenderNoiseProfileOff(t *testing.T) {
	t.Parallel()
	for _, p := range []egress.Profile{{}, {Name: "off"}, {Name: "off", RPS: 5}} {
		if got := renderNoiseProfile(p); got != "" {
			t.Errorf("renderNoiseProfile(%+v) = %q, want empty", p, got)
		}
	}
}

func TestRenderNoiseProfileTable(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		rps     int
		conc    int
		delay   int
		timing  string
		retries string
		sql     string
	}{
		{"quiet", 2, 1, 500, "-T2", "2", "0.5"},
		{"balanced", 5, 2, 200, "-T3", "2", "0.2"},
		{"aggressive", 20, 4, 50, "-T4", "1", "0.05"},
	} {
		got := renderNoiseProfile(egress.Profiles[c.name])
		for _, want := range []string{
			noiseProfileHeader + c.name,
			fmt.Sprintf("- nmap: %s --max-rate %d --max-retries %s", c.timing, c.rps, c.retries),
			fmt.Sprintf("- nuclei: -rate-limit %d -c %d", c.rps, c.conc),
			fmt.Sprintf("- httpx: -rl %d -t %d", c.rps, c.conc),
			fmt.Sprintf("- katana: -rl %d -c %d", c.rps, c.conc),
			fmt.Sprintf("- ffuf: -rate %d -t %d", c.rps, c.conc),
			fmt.Sprintf("- dalfox scan: --rate-limit %d --workers %d", c.rps, c.conc),
			fmt.Sprintf("- sqlmap: --delay=%s --threads=1", c.sql),
			fmt.Sprintf("User-Agent: %s", egress.DefaultVDPUserAgent),
			fmt.Sprintf("at least %d ms between requests", c.delay),
			"ARTEX paces its own WebFetch, http custom tool and enrich traffic with this profile. With traffic capture on, Bash commands that use the capture proxy (curl, wget, python-requests) are paced too, by rate and jitter; raw scanners such as nmap and commands that bypass the proxy are not. These flags remain the brake: do not rely on the proxy.",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in:\n%s", c.name, want, got)
			}
		}
	}
}

func TestRenderNoiseProfileEnforcesExplicitIdentifiableUserAgent(t *testing.T) {
	p := egress.Profiles["quiet"]
	p.UserAgent = "Go-http-client/1.1"
	got := renderNoiseProfile(p)
	if !strings.Contains(got, `User-Agent: `+egress.DefaultVDPUserAgent) {
		t.Fatalf("generic UA not replaced with DefaultVDPUserAgent:\n%s", got)
	}
	p.UserAgent = "ARTEX-NCSC-NL-CVD/2.0 (security@example.nl)"
	got = renderNoiseProfile(p)
	if !strings.Contains(got, `User-Agent: ARTEX-NCSC-NL-CVD/2.0 (security@example.nl)`) {
		t.Fatalf("custom identifiable UA missing from noise profile block:\n%s", got)
	}
}

// Verify prompt builders reflect the active egress profile: off suppresses the
// block, while quiet (including the default ProfileFromEnv fallback) and
// balanced emit the matching rate-control guidance. Pure orchestration prompts
// (mainagent, auto) have no Bash/WebFetch and omit the scanner noise block.
func TestPromptBuildersNoiseBlock(t *testing.T) {
	builders := map[string]func() string{
		"planner": func() string { return plannerSystem("goal", "/data", "/work") },
		"worker":  func() string { return workerSystem("", "", "/data", "/run") },
		"pentest": func() string { return chatSystem("pentest", "/data", "/work") },
		"chat":    func() string { return chatSystem("assistant", "/data", "/work") },
	}
	orchestrators := map[string]func() string{
		"mainagent": func() string { return mainAgentSystem("goal", "/data", "/work") },
		"auto":      func() string { return chatSystem("auto", "/data", "/work") },
	}
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	// Default ProfileFromEnv() falls back to quiet when ARTEX_NOISE_PROFILE is empty.
	t.Setenv("ARTEX_NOISE_PROFILE", "")
	egress.SetProfile(egress.ProfileFromEnv())
	for name, build := range builders {
		if got := build(); !strings.Contains(got, noiseProfileHeader+"quiet") {
			t.Errorf("%s with default profile missing quiet noise block", name)
		}
	}
	// The block follows the current profile, not the environment.
	t.Setenv("ARTEX_NOISE_PROFILE", "aggressive")
	egress.SetProfile(egress.Profile{Name: "off"})
	for name, build := range builders {
		if got := build(); strings.Contains(got, noiseProfileHeader) {
			t.Errorf("%s with profile off contains the noise block", name)
		}
	}
	for _, profile := range []string{"quiet", "balanced"} {
		egress.SetProfile(egress.Profiles[profile])
		for name, build := range builders {
			got := build()
			if !strings.Contains(got, noiseProfileHeader+profile) || strings.Contains(got, noiseProfileHeader+"aggressive") {
				t.Errorf("%s after SetProfile(%s) is missing its block or shows the env profile", name, profile)
			}
		}
		for name, build := range orchestrators {
			if got := build(); strings.Contains(got, noiseProfileHeader) {
				t.Errorf("orchestrator %s after SetProfile(%s) should not receive scanner noise block", name, profile)
			}
		}
	}
}

func TestStrictCVDPolicyBlock(t *testing.T) {
	if got := renderCVDPolicyBlock("NCSC-NL", false); got != "" {
		t.Fatalf("non-strict CVD block should be empty, got %q", got)
	}
	got := renderCVDPolicyBlock("NCSC-NL", true)
	for _, want := range []string{
		"NCSC-NL",
		"Rijksoverheid",
		"NO brute-force",
		"NO Denial-of-Service",
		"NO spray-and-pray",
		"stateless and has no public internet access",
		"Never auto-submit to NCSC",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("strict CVD policy block missing %q:\n%s", want, got)
		}
	}
}
