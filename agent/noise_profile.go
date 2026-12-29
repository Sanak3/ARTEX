package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// noiseProfileHeader starts the code-owned noise block. The block is appended to
// every agent prompt that can launch Bash; with no profile it is empty, so the
// prompts stay byte-for-byte unchanged by default.
const noiseProfileHeader = "[Noise profile: "

// cvdPolicyHeader starts the code-owned NCSC-NL CVD compliance block appended
// whenever strict CVD scope mode is active (ARTEX_STRICT_SCOPE_COMPANY or
// ARTEX_CVD_STRICT).
const cvdPolicyHeader = "\n\n[CVD Policy Guardrails — Strict Mode: "

// noiseProfileBlock returns the low-and-slow guidance for the current noise
// profile (the noise_profile setting, else ARTEX_NOISE_PROFILE), plus the
// strict CVD compliance block when ARTEX_STRICT_SCOPE_COMPANY / ARTEX_CVD_STRICT
// is active. It is read at each prompt build, so a changed setting shows in the
// next prompt. The text is code-owned and carries no target data.
func noiseProfileBlock() string {
	return renderNoiseProfile(egress.CurrentProfile()) + renderCVDPolicyBlock(strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY")), egress.StrictCVDMode())
}

// renderCVDPolicyBlock renders mandatory Coordinated Vulnerability Disclosure
// prohibitions and reporting requirements when strict CVD mode is active.
func renderCVDPolicyBlock(scopeCompany string, strict bool) string {
	if !strict {
		return ""
	}
	if scopeCompany == "" {
		scopeCompany = "NCSC-NL"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s]\n", cvdPolicyHeader, scopeCompany)
	fmt.Fprintf(&b, "Scope: operate strictly within the authorized %s allowlist (Rijksoverheid / company_scope). Never target, scan, or follow redirects to out-of-scope hosts or non-public/internal IPs unless explicitly authorized.\n", scopeCompany)
	b.WriteString("Explicit CVD Prohibitions (NEVER violate):\n")
	b.WriteString("- NO brute-force attacks or credential stuffing.\n")
	b.WriteString("- NO Denial-of-Service (DoS), load testing, or actions that can degrade service availability.\n")
	b.WriteString("- NO spray-and-pray or exploitation of vulnerabilities not proven applicable to the specific target.\n")
	b.WriteString("- NO excessive data collection: stop at the strict minimum proof (benign PoC such as `id`/`whoami`, version metadata, or at most 1 masked record). Never exfiltrate bulk user data or modify production state.\n")
	b.WriteString("- Network isolation: Gemini's code_execution sandbox is stateless and has no public internet access; ALL real target interactions must run through ARTEX workers and the recording MITM proxy.\n")
	b.WriteString("- Reporting & human control: every verified finding must document affected software/version, a remote non-destructive PoC, captured HTTP traffic evidence, and concrete measured impact. Never auto-submit to NCSC — prepare reports for human review.\n")
	return b.String()
}

// renderNoiseProfile renders the block for one profile. It is pure: tests cover
// every profile without touching the environment.
func renderNoiseProfile(p egress.Profile) string {
	if p.Name == "" || p.Name == "off" || p.RPS <= 0 {
		return ""
	}
	rps := int(p.RPS + 0.5)
	if rps < 1 {
		rps = 1
	}
	conc := p.MaxPerHost
	if conc < 1 {
		conc = 1
	}
	// The profile's delay between requests is 1/RPS (500 ms, 200 ms, 50 ms).
	delayMS := int((time.Second / time.Duration(rps)) / time.Millisecond)
	delaySec := strconv.FormatFloat(1/float64(rps), 'f', -1, 64)
	inFlight := fmt.Sprintf("%d requests", conc)
	if conc == 1 {
		inFlight = "1 request"
	}
	// nmap and masscan count packets, not requests; the profile's RPS is used as a
	// deliberately conservative packet cap.
	timing := map[string]string{"quiet": "-T2", "balanced": "-T3", "aggressive": "-T4"}[p.Name]
	if timing == "" {
		timing = "-T3"
	}
	retries := "2"
	if p.Name == "aggressive" {
		retries = "1"
	}

	ua := egress.ResolveUserAgent(p.UserAgent)

	var b strings.Builder
	fmt.Fprintf(&b, "%s%s. Operator setting, not a target fact.]\n", noiseProfileHeader, p.Name)
	b.WriteString("Scan at a reduced rate. When you run one of these scanners, use the flags exactly:\n")
	fmt.Fprintf(&b, "- nmap: %s --max-rate %d --max-retries %s\n", timing, rps, retries)
	fmt.Fprintf(&b, "- nuclei: -rate-limit %d -c %d -H \"User-Agent: %s\"\n", rps, conc, ua)
	fmt.Fprintf(&b, "- httpx: -rl %d -t %d -H \"User-Agent: %s\"\n", rps, conc, ua)
	fmt.Fprintf(&b, "- katana: -rl %d -c %d -H \"User-Agent: %s\"\n", rps, conc, ua)
	fmt.Fprintf(&b, "- ffuf: -rate %d -t %d -H \"User-Agent: %s\"\n", rps, conc, ua)
	fmt.Fprintf(&b, "- dalfox scan: --rate-limit %d --workers %d -H \"User-Agent: %s\"\n", rps, conc, ua)
	fmt.Fprintf(&b, "- sqlmap: --delay=%s --threads=1 --user-agent=\"%s\"\n", delaySec, ua)
	fmt.Fprintf(&b, "Always identify outbound HTTP traffic explicitly with User-Agent: %s (never use a generic client default such as Go-http-client, curl, or Wget).\n", ua)
	fmt.Fprintf(&b, "For any other tool, stay at or below %d requests per second per host, at most %s in flight, and at least %d ms between requests, using the tool's own rate or delay flag. Keep bbot within the same limits with its own rate settings, and do not enable active modules the program policy does not allow.\n", rps, inFlight, delayMS)
	b.WriteString("Prefer passive and read-only checks; test one host at a time; do not run two scanners against the same host in parallel; on 429 or 503 stop and back off; never raise the rate to meet a deadline.\n")
	b.WriteString("ARTEX paces its own WebFetch, http custom tool and enrich traffic with this profile. With traffic capture on, Bash commands that use the capture proxy (curl, wget, python-requests) are paced too, by rate and jitter; raw scanners such as nmap and commands that bypass the proxy are not. These flags remain the brake: do not rely on the proxy.\n")
	return b.String()
}
