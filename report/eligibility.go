package report

import (
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Eligibility status values persisted on findings.eligibility_status.
const (
	EligibilityEligible    = "eligible"
	EligibilityNotEligible = "not_eligible"
)

// Machine-readable rejection prefixes returned by IsNCSCEligible.
const (
	ReasonOutOfNCSCScope                    = "out_of_ncsc_scope"
	ReasonExposedMetadataWithoutExploit     = "exposed_metadata_without_exploit"
	ReasonMissingSecurityHeadersWithoutImp  = "missing_security_headers_without_impact"
	ReasonStaticOrSelfXSS                   = "static_or_self_xss"
	ReasonNonImpactfulInfoDisclosure        = "non_impactful_info_disclosure"
	ReasonUnrealisticExploitationScenario   = "unrealistic_exploitation_scenario"
	ReasonNoViablePoC                       = "no_viable_poc"
)

// Finding is the normalized input evaluated by IsNCSCEligible against the
// NCSC-NL Coordinated Vulnerability Disclosure (CVD) eligibility rules.
type Finding struct {
	ID                  int64
	Title               string
	VulnClass           string
	Severity            string
	Summary             string
	Evidence            string
	Report              string
	ProofOfConcept      string
	Impact              string
	AffectedHost        string
	CompanyScope        string
	AllowedScopeDomains []string
	VerificationStatus  string
	RetestVerdict       string // "", "reproduced", "fixed", "inconclusive", "cannot_confirm"
	PoELevel            int
	TrafficCount        int
	ExploitDemonstrated bool
}

// FindingFromDB converts a persisted db.DBFinding into a normalized report.Finding.
func FindingFromDB(f *db.DBFinding, companyScope string, allowedScopeDomains []string, retestVerdict string) Finding {
	if f == nil {
		return Finding{
			CompanyScope:        strings.TrimSpace(companyScope),
			AllowedScopeDomains: allowedScopeDomains,
			RetestVerdict:       strings.TrimSpace(retestVerdict),
		}
	}
	host := ""
	for _, b := range f.TrafficBindings {
		if u, err := url.Parse(b.Snapshot.URL); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			break
		}
	}
	trafficCount := f.TrafficCount
	if len(f.TrafficBindings) > trafficCount {
		trafficCount = len(f.TrafficBindings)
	}
	return Finding{
		ID:                  f.ID,
		Title:               findingTitle(f),
		VulnClass:           strings.TrimSpace(f.VulnClass),
		Severity:            strings.TrimSpace(f.Severity),
		Summary:             strings.TrimSpace(f.Summary),
		Evidence:            strings.TrimSpace(f.Evidence),
		Report:              strings.TrimSpace(f.Report),
		ProofOfConcept:      strings.TrimSpace(f.Evidence),
		AffectedHost:        host,
		CompanyScope:        strings.TrimSpace(companyScope),
		AllowedScopeDomains: allowedScopeDomains,
		VerificationStatus:  strings.TrimSpace(f.VerificationStatus),
		RetestVerdict:       strings.TrimSpace(retestVerdict),
		PoELevel:            f.PoELevel,
		TrafficCount:        trafficCount,
		ExploitDemonstrated: f.PoELevel >= 3 && strings.EqualFold(strings.TrimSpace(f.VerificationStatus), "verified"),
	}
}

// IsNCSCEligible evaluates whether a finding meets NCSC-NL Coordinated
// Vulnerability Disclosure eligibility criteria. It returns (true, "") when
// eligible, or (false, "<reason_code>: <explanation>") when the finding must be
// downgraded / excluded from the human submission queue.
func IsNCSCEligible(f Finding) (bool, string) {
	// 1. Strict NCSC-NL company_scope & domain allowlist check (defense in depth alongside Target Gate).
	if cs := strings.TrimSpace(f.CompanyScope); cs != "" && !strings.EqualFold(cs, "NCSC-NL") {
		return false, ReasonOutOfNCSCScope + ": company_scope must be NCSC-NL"
	}
	if len(f.AllowedScopeDomains) > 0 {
		host := strings.TrimSpace(f.AffectedHost)
		if host == "" || !db.DomainMatchesScope(host, f.AllowedScopeDomains) {
			return false, ReasonOutOfNCSCScope + ": affected host is outside the authorized NCSC-NL scope"
		}
	}

	claim := strings.ToLower(strings.Join([]string{f.VulnClass, f.Title}, " "))
	claimWithSummary := strings.ToLower(strings.Join([]string{f.VulnClass, f.Title, f.Summary}, " "))
	fullText := strings.ToLower(strings.Join([]string{f.VulnClass, f.Title, f.Summary, f.Evidence, f.ProofOfConcept, f.Impact, f.Report}, " "))

	directExploit := hasDirectExploitClaim(f, claim)

	// 2. Exposed software version, IP, hostname, or username only without direct exploitation.
	if matchesAny(claim, exposedMetadataPatterns) && !directExploit {
		return false, ReasonExposedMetadataWithoutExploit + ": exposed software version, IP, hostname, or username without direct exploitation is not eligible"
	}

	// 3. Missing HTTP security headers without demonstrable exploit chain / impact.
	if matchesAny(claimWithSummary, missingSecurityHeaderPatterns) && !hasHeaderExploitChain(f, claim) {
		return false, ReasonMissingSecurityHeadersWithoutImp + ": missing security headers without a demonstrable exploit chain are not eligible"
	}

	// 4. Static-page XSS or Self-XSS (no vector impacting another user).
	if isStaticOrSelfXSS(claim, claimWithSummary, fullText) {
		return false, ReasonStaticOrSelfXSS + ": Self-XSS and XSS on static pages without a vector affecting another user are not eligible"
	}

	// 5. Unrealistic exploitation scenario (theoretical, undemonstrable victim interaction, already-privileged).
	if matchesAny(fullText, unrealisticScenarioPatterns) && !directExploit {
		return false, ReasonUnrealisticExploitationScenario + ": finding relies on a theoretical, already-privileged, or undemonstrable exploitation scenario"
	}

	// 6. Information disclosure without unauthorized access, privilege escalation, or concrete C/I/D impact.
	if isNonImpactfulInfoDisclosure(f, claim, fullText) {
		return false, ReasonNonImpactfulInfoDisclosure + ": information disclosure does not demonstrate unauthorized access, privilege escalation, or C/I/D impact"
	}

	// 7. Missing viable PoC, failed/inconclusive retest, or missing impact hypothesis.
	if ok, reason := hasViablePoCAndImpact(f); !ok {
		return false, reason
	}

	return true, ""
}

// EligibilityReasonCode extracts the machine-readable prefix before ":".
func EligibilityReasonCode(reason string) string {
	reason = strings.TrimSpace(reason)
	if idx := strings.IndexByte(reason, ':'); idx > 0 {
		return strings.TrimSpace(reason[:idx])
	}
	return reason
}

var exposedMetadataPatterns = []string{
	"version disclosure",
	"software version disclosure",
	"software version exposed",
	"exposed software version",
	"exposed version",
	"server version",
	"banner grabbing",
	"server banner",
	"x-powered-by",
	"ip disclosure",
	"internal ip disclosure",
	"exposed ip",
	"ip address exposed",
	"hostname disclosure",
	"hostname exposed",
	"exposed hostname",
	"username enumeration",
	"user enumeration",
	"exposed username",
	"username exposed",
	"email enumeration",
}

var missingSecurityHeaderPatterns = []string{
	"missing security header",
	"missing http security header",
	"missing csp",
	"missing content-security-policy",
	"missing hsts",
	"missing strict-transport-security",
	"missing x-frame-options",
	"missing x-content-type-options",
	"missing referrer-policy",
	"missing permissions-policy",
	"x-frame-options header not set",
	"hsts not enabled",
	"csp header missing",
	"absence of security headers",
}

var unrealisticScenarioPatterns = []string{
	"purely theoretical",
	"theoretical vulnerability",
	"theoretical race condition",
	"race condition without poc",
	"speculative finding",
	"hypothetical impact",
	"no realistic exploit",
	"undemonstrable victim interaction",
	"requires victim to manually paste",
	"requires user to paste",
	"social engineering required",
	"physical access required",
	"local physical access",
	"requires already-privileged",
	"requires already privileged",
	"requires existing admin",
	"requires administrator access",
	"requires root access",
	"authenticated admin only",
	"missing spf",
	"missing dkim",
	"missing dmarc",
	"permissive spf",
	"weak ssl cipher",
	"weak tls cipher",
	"expiring certificate",
	"clickjacking on non-sensitive",
	"absence of rate limiting",
	"missing rate limit",
}

var infoDisclosureClaimPatterns = []string{
	"information disclosure",
	"info disclosure",
	"information exposure",
	"information leak",
	"stack trace",
	"debug output",
	"error message disclosure",
	"directory listing",
	"robots.txt",
	"phpinfo",
	"verbose error",
}

var highImpactDisclosureSignals = []string{
	"credential",
	"password",
	"api key",
	"api_key",
	"secret key",
	"private key",
	"-----begin",
	"access token",
	"session token",
	"bearer ",
	".env",
	".git/config",
	"database dump",
	".sql",
	"pii",
	"bsn",
	"citizen data",
	"unauthorized access",
	"privilege escalation",
	"account takeover",
	"admin panel",
	"confidentiality",
	"integrity",
	"availability",
	"arbitrary file read",
	"/etc/passwd",
}

var directExploitClasses = []string{
	"rce",
	"remote code execution",
	"command injection",
	"code execution",
	"sql injection",
	"sqli",
	"authentication bypass",
	"auth bypass",
	"broken access control",
	"idor",
	"ssrf",
	"server-side request forgery",
	"arbitrary file read",
	"local file inclusion",
	"lfi",
	"path traversal",
	"subdomain takeover",
	"privilege escalation",
	"deserialization",
	"xxe",
	"ssti",
	"account takeover",
}

func matchesAny(haystack string, patterns []string) bool {
	for _, p := range patterns {
		if strings.Contains(haystack, p) {
			return true
		}
	}
	return false
}

func hasDirectExploitClaim(f Finding, claim string) bool {
	if f.ExploitDemonstrated || f.PoELevel >= 3 {
		return true
	}
	return matchesAny(claim, directExploitClasses)
}

func hasHeaderExploitChain(f Finding, claim string) bool {
	if f.ExploitDemonstrated && f.PoELevel >= 3 {
		return true
	}
	if matchesAny(claim, directExploitClasses) && f.PoELevel >= 3 {
		return true
	}
	return false
}

func isStaticOrSelfXSS(claim, claimWithSummary, fullText string) bool {
	if strings.Contains(fullText, "self-xss") || strings.Contains(fullText, "self xss") || strings.Contains(fullText, "selfxss") {
		return true
	}
	isXSS := strings.Contains(claimWithSummary, "xss") || strings.Contains(claimWithSummary, "cross-site scripting") || strings.Contains(claimWithSummary, "cross site scripting")
	if !isXSS {
		return false
	}
	staticSignals := []string{
		"static page",
		"static site",
		"static html",
		"unauthenticated static",
		"no other user",
		"no victim vector",
		"only affects the attacker",
		"only affects attacker",
		"attacker's own browser",
		"without affecting another user",
	}
	return matchesAny(fullText, staticSignals)
}

func isNonImpactfulInfoDisclosure(f Finding, claim, fullText string) bool {
	if !matchesAny(claim, infoDisclosureClaimPatterns) {
		return false
	}
	if f.ExploitDemonstrated || f.PoELevel >= 3 {
		return false
	}
	if matchesAny(fullText, highImpactDisclosureSignals) {
		return false
	}
	return true
}

func hasViablePoCAndImpact(f Finding) (bool, string) {
	switch strings.ToLower(strings.TrimSpace(f.RetestVerdict)) {
	case "inconclusive", "fixed", "cannot_confirm", "cannot confirm", "not_reproducible", "failed":
		return false, ReasonNoViablePoC + ": retester could not reproduce the vulnerability (" + strings.TrimSpace(f.RetestVerdict) + ")"
	}
	switch strings.ToLower(strings.TrimSpace(f.VerificationStatus)) {
	case "false_positive", "cannot_confirm", "cannot confirm", "blocked", "not_assessed":
		return false, ReasonNoViablePoC + ": verification status is not reproducible (" + strings.TrimSpace(f.VerificationStatus) + ")"
	}

	poc := firstNonEmpty(f.ProofOfConcept, f.Evidence, f.Report)
	if poc == "" {
		return false, ReasonNoViablePoC + ": missing viable proof of concept or reproduction evidence"
	}
	lowPoC := strings.ToLower(poc)
	if strings.Contains(lowPoC, "no poc") || strings.Contains(lowPoC, "poc unavailable") || strings.Contains(lowPoC, "could not reproduce") || strings.Contains(lowPoC, "unreproducible") {
		return false, ReasonNoViablePoC + ": evidence states no reproducible proof of concept exists"
	}

	impact := firstNonEmpty(f.Impact, f.Summary)
	if impact == "" {
		return false, ReasonNoViablePoC + ": missing impact hypothesis or vulnerability summary"
	}
	return true, ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
