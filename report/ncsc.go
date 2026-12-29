package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// NCSCTrafficPair carries optional decoded HTTP request/response excerpts for a
// FindingTrafficBinding (indexed by binding ID).
type NCSCTrafficPair struct {
	RequestExcerpt  string
	ResponseExcerpt string
}

// NCSCReportOptions supplies optional structured metadata when rendering a
// finding into an NCSC-NL CVD submission draft.
type NCSCReportOptions struct {
	AffectedHost            string
	AffectedSoftwareVersion string
	ProofOfConcept          string
	Impact                  string
	Proportionality         string
	Remediation             string
	TrafficBodies           map[int64]NCSCTrafficPair
	GeneratedAt             time.Time
}

// NCSCTrafficEvidence captures one HTTP request/response proof linked to a finding.
type NCSCTrafficEvidence struct {
	BindingID       int64  `json:"binding_id"`
	Role            string `json:"role"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Status          int    `json:"status"`
	RequestHead     string `json:"request_head,omitempty"`
	ResponseHead    string `json:"response_head,omitempty"`
	RequestExcerpt  string `json:"request_excerpt,omitempty"`
	ResponseExcerpt string `json:"response_excerpt,omitempty"`
	Note            string `json:"note,omitempty"`
}

// NCSCReport is a structured Coordinated Vulnerability Disclosure report ready
// for human review and manual submission to the NCSC-NL CVD intake form.
type NCSCReport struct {
	SchemaVersion           string                `json:"schema_version"`
	PolicyReference         string                `json:"policy_reference"`
	ReviewRequired          bool                  `json:"review_required"`
	AutoSubmitAllowed       bool                  `json:"auto_submit_allowed"`
	FindingID               int64                 `json:"finding_id"`
	Title                   string                `json:"title"`
	VulnClass               string                `json:"vuln_class"`
	Severity                string                `json:"severity"`
	Status                  string                `json:"status"`
	VerificationStatus      string                `json:"verification_status"`
	PoELevel                int                   `json:"poe_level"`
	AffectedHost            string                `json:"affected_host"`
	AffectedSoftwareVersion string                `json:"affected_software_version"`
	Summary                 string                `json:"summary"`
	ProofOfConcept          string                `json:"proof_of_concept"`
	Impact                  string                `json:"impact"`
	Proportionality         string                `json:"proportionality"`
	Remediation             string                `json:"remediation,omitempty"`
	DetailedReport          string                `json:"detailed_report,omitempty"`
	TrafficEvidence         []NCSCTrafficEvidence `json:"traffic_evidence"`
	FoundAt                 time.Time             `json:"found_at"`
	GeneratedAt             time.Time             `json:"generated_at"`
}

// DefaultProportionalityStatement states the standard NCSC-NL CVD minimal-impact posture.
const DefaultProportionalityStatement = "Testing followed NCSC-NL Coordinated Vulnerability Disclosure proportionality guidelines: strictly bounded to authorized Rijksoverheid scope, quiet rate limit (<=2 req/s per host, 1 in-flight), identifiable User-Agent, no brute-force or DoS, and stopped at the minimum non-destructive proof of concept without bulk data collection or modification."

// BuildNCSCReport constructs an NCSC-NL CVD submission draft from a DBFinding.
// ReviewRequired is always true and AutoSubmitAllowed is always false.
func BuildNCSCReport(f *db.DBFinding, opt NCSCReportOptions) NCSCReport {
	now := opt.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r := NCSCReport{
		SchemaVersion:           "ncsc-nl-cvd-v1",
		PolicyReference:         "NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid)",
		ReviewRequired:          true,
		AutoSubmitAllowed:       false,
		FindingID:               f.ID,
		Title:                   findingTitle(f),
		VulnClass:               strings.TrimSpace(f.VulnClass),
		Severity:                nz(f.Severity, "info"),
		Status:                  nz(f.Status, "pending"),
		VerificationStatus:      nz(f.VerificationStatus, "unverified"),
		PoELevel:                f.PoELevel,
		AffectedHost:            strings.TrimSpace(opt.AffectedHost),
		AffectedSoftwareVersion: strings.TrimSpace(opt.AffectedSoftwareVersion),
		Summary:                 strings.TrimSpace(f.Summary),
		ProofOfConcept:          strings.TrimSpace(opt.ProofOfConcept),
		Impact:                  strings.TrimSpace(opt.Impact),
		Proportionality:         nz(opt.Proportionality, DefaultProportionalityStatement),
		Remediation:             strings.TrimSpace(opt.Remediation),
		DetailedReport:          strings.TrimSpace(f.Report),
		FoundAt:                 f.CreatedAt.UTC(),
		GeneratedAt:             now.UTC(),
	}
	if r.ProofOfConcept == "" {
		r.ProofOfConcept = strings.TrimSpace(f.Evidence)
	}
	for _, b := range f.TrafficBindings {
		ev := NCSCTrafficEvidence{
			BindingID:    b.ID,
			Role:         b.Role,
			Method:       b.Snapshot.Method,
			URL:          b.Snapshot.URL,
			Status:       b.Snapshot.Status,
			RequestHead:  strings.TrimSpace(b.Snapshot.ReqHead),
			ResponseHead: strings.TrimSpace(b.Snapshot.RespHead),
			Note:         strings.TrimSpace(b.Note),
		}
		if pair, ok := opt.TrafficBodies[b.ID]; ok {
			ev.RequestExcerpt = strings.TrimSpace(pair.RequestExcerpt)
			ev.ResponseExcerpt = strings.TrimSpace(pair.ResponseExcerpt)
		}
		if r.AffectedHost == "" && b.Snapshot.URL != "" {
			if u, err := url.Parse(b.Snapshot.URL); err == nil && u.Hostname() != "" {
				r.AffectedHost = u.Hostname()
			}
		}
		r.TrafficEvidence = append(r.TrafficEvidence, ev)
	}
	return r
}

// NCSCReportMarkdown renders r as an English Markdown report ready for human
// review and copy-paste submission to the NCSC-NL CVD form.
func NCSCReportMarkdown(r NCSCReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# NCSC-NL CVD Vulnerability Report — [%s] %s\n\n", strings.ToUpper(nz(r.Severity, "info")), nz(r.Title, "Untitled Finding"))
	b.WriteString("> **HUMAN REVIEW REQUIRED — DO NOT AUTO-SUBMIT.** Verify scope, proportionality, and sensitive data redaction before submitting manually via the official NCSC-NL CVD form.\n\n")

	b.WriteString("## Metadata\n\n")
	fmt.Fprintf(&b, "- **Finding ID**: #%d\n", r.FindingID)
	fmt.Fprintf(&b, "- **Vulnerability Class**: %s\n", nz(r.VulnClass, "Unspecified"))
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(r.Severity, "info"))
	fmt.Fprintf(&b, "- **Verification Status**: %s (PoE level %d)\n", nz(r.VerificationStatus, "unverified"), r.PoELevel)
	fmt.Fprintf(&b, "- **Affected Host / System**: %s\n", nz(r.AffectedHost, "(verify target host)"))
	fmt.Fprintf(&b, "- **Affected Software & Version**: %s\n", nz(r.AffectedSoftwareVersion, "(specify exact software/version observed)"))
	fmt.Fprintf(&b, "- **Observed At (UTC)**: %s\n", r.FoundAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Generated At (UTC)**: %s\n\n", r.GeneratedAt.UTC().Format(time.RFC3339))

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "%s\n\n", nz(r.Summary, "_No summary provided._"))

	b.WriteString("## Non-Destructive Proof of Concept (Remote Perspective)\n\n")
	if r.ProofOfConcept != "" {
		fmt.Fprintf(&b, "```\n%s\n```\n\n", r.ProofOfConcept)
	} else {
		b.WriteString("_PoC required before submission._\n\n")
	}

	b.WriteString("## Captured HTTP Traffic Evidence\n\n")
	if len(r.TrafficEvidence) == 0 {
		b.WriteString("_No proxy traffic bindings attached._\n\n")
	} else {
		for i, ev := range r.TrafficEvidence {
			fmt.Fprintf(&b, "### Evidence %d — %s (`%s %s` → HTTP %d)\n\n", i+1, nz(ev.Role, "proof"), ev.Method, strings.ReplaceAll(ev.URL, "`", "%60"), ev.Status)
			if ev.Note != "" {
				fmt.Fprintf(&b, "- **Note**: %s\n\n", ev.Note)
			}
			if ev.RequestHead != "" || ev.RequestExcerpt != "" {
				b.WriteString("**Request:**\n\n```http\n")
				if ev.RequestHead != "" {
					b.WriteString(ev.RequestHead)
					if ev.RequestExcerpt != "" {
						b.WriteString("\n\n")
					}
				}
				if ev.RequestExcerpt != "" {
					b.WriteString(ev.RequestExcerpt)
				}
				b.WriteString("\n```\n\n")
			}
			if ev.ResponseHead != "" || ev.ResponseExcerpt != "" {
				b.WriteString("**Response:**\n\n```http\n")
				if ev.ResponseHead != "" {
					b.WriteString(ev.ResponseHead)
					if ev.ResponseExcerpt != "" {
						b.WriteString("\n\n")
					}
				}
				if ev.ResponseExcerpt != "" {
					b.WriteString(ev.ResponseExcerpt)
				}
				b.WriteString("\n```\n\n")
			}
		}
	}

	b.WriteString("## Measured Impact\n\n")
	fmt.Fprintf(&b, "%s\n\n", nz(r.Impact, "_Quantify concrete demonstrated impact before submission._"))

	b.WriteString("## CVD Proportionality Compliance\n\n")
	fmt.Fprintf(&b, "%s\n\n", nz(r.Proportionality, DefaultProportionalityStatement))

	if r.Remediation != "" {
		b.WriteString("## Recommended Remediation\n\n")
		fmt.Fprintf(&b, "%s\n\n", r.Remediation)
	}
	if r.DetailedReport != "" {
		b.WriteString("## Additional Technical Notes\n\n")
		b.WriteString(r.DetailedReport)
		b.WriteString("\n")
	}
	return b.String()
}

// NCSCReportJSON marshals r as indented JSON for tooling and audit archiving.
func NCSCReportJSON(r NCSCReport) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// StrictVDPRules mirrors the JSON structure of scripts/submission_review/rules/strict-vdp.json.
type StrictVDPRules struct {
	Name               string            `json:"name"`
	Version            string            `json:"version"`
	AcceptedClasses    []string          `json:"accepted_classes"`
	RejectedClasses    []string          `json:"rejected_classes"`
	FormatRequirements map[string]string `json:"format_requirements"`
}

// Machine-readable failure codes produced by ValidateNCSCReport and consumed by
// the CVD scheduler quality gate.
const (
	FailHumanReviewGuard            = "human_review_guard_violated"
	FailPoCNotReproducible          = "poc_not_reproducible"
	FailMissingAffectedHost         = "missing_affected_host"
	FailMissingSoftwareVersion      = "missing_software_version"
	FailMissingLiteralTrafficQuote  = "missing_literal_traffic_citation"
	FailImpactNotStated             = "impact_not_stated"
	FailMissingProportionality      = "missing_proportionality"
	FailRejectedVulnClass           = "rejected_vuln_class"
)

// NCSCValidationResult summarizes deterministic pre-submission checks aligned
// with scripts/submission_review/rules/strict-vdp.json.
type NCSCValidationResult struct {
	Ready        bool     `json:"ready"`
	RulesVer     string   `json:"rules_version,omitempty"`
	Gaps         []string `json:"gaps,omitempty"`
	FailureCodes []string `json:"failure_codes,omitempty"`
}

// LoadStrictVDPRules reads and parses a strict-vdp.json rules file.
func LoadStrictVDPRules(path string) (StrictVDPRules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return StrictVDPRules{}, err
	}
	var rules StrictVDPRules
	if err := json.Unmarshal(raw, &rules); err != nil {
		return StrictVDPRules{}, err
	}
	return rules, nil
}

// ValidateNCSCReport runs deterministic pre-submission eligibility and
// completeness checks against rules (typically scripts/submission_review/rules/strict-vdp.json).
func ValidateNCSCReport(r NCSCReport, rules StrictVDPRules) NCSCValidationResult {
	res := NCSCValidationResult{RulesVer: rules.Version}
	seenCode := map[string]bool{}
	addGap := func(code, msg string) {
		res.Gaps = append(res.Gaps, msg)
		if code != "" && !seenCode[code] {
			seenCode[code] = true
			res.FailureCodes = append(res.FailureCodes, code)
		}
	}

	if !r.ReviewRequired || r.AutoSubmitAllowed {
		addGap(FailHumanReviewGuard, "human review must be required and auto-submission disabled")
	}
	if !strings.EqualFold(r.VerificationStatus, "verified") {
		addGap(FailPoCNotReproducible, fmt.Sprintf("finding verification_status is %q; only verified findings are ready for NCSC submission", r.VerificationStatus))
	}
	if strings.TrimSpace(r.AffectedHost) == "" {
		addGap(FailMissingAffectedHost, "missing affected host/system")
	}
	if strings.TrimSpace(r.AffectedSoftwareVersion) == "" {
		addGap(FailMissingSoftwareVersion, "missing affected software/version (required by strict-vdp format_requirements.version)")
	}
	if strings.TrimSpace(r.ProofOfConcept) == "" {
		addGap(FailPoCNotReproducible, "missing non-destructive Proof of Concept")
	}
	if len(r.TrafficEvidence) == 0 {
		addGap(FailMissingLiteralTrafficQuote, "missing captured HTTP traffic evidence bound to finding")
	} else {
		hasQuote := false
		for _, ev := range r.TrafficEvidence {
			if ev.RequestHead != "" || ev.ResponseHead != "" || ev.RequestExcerpt != "" || ev.ResponseExcerpt != "" {
				hasQuote = true
				break
			}
		}
		if !hasQuote {
			addGap(FailMissingLiteralTrafficQuote, "attached traffic evidence lacks request/response verbatim quotes")
		}
	}
	if strings.TrimSpace(r.Impact) == "" {
		addGap(FailImpactNotStated, "missing concrete measured impact")
	}
	if strings.TrimSpace(r.Proportionality) == "" {
		addGap(FailMissingProportionality, "missing CVD proportionality compliance statement")
	}

	// Reject clearly excluded classes listed in strict-vdp.json.
	hay := strings.ToLower(r.VulnClass + " " + r.Title)
	for _, pat := range []struct {
		needle string
		label  string
	}{
		{"missing security header", "missing HTTP security headers"},
		{"missing csp", "missing HTTP security headers"},
		{"missing hsts", "missing HTTP security headers"},
		{"spf", "email configuration (SPF/DKIM/DMARC)"},
		{"dkim", "email configuration (SPF/DKIM/DMARC)"},
		{"dmarc", "email configuration (SPF/DKIM/DMARC)"},
		{"weak cipher", "SSL/TLS configuration practices"},
		{"banner grabbing", "software version disclosure without exploit"},
		{"version disclosure", "software version disclosure without exploit"},
		{"self-xss", "Self-XSS"},
		{"clickjacking", "clickjacking"},
		{"brute force", "brute-force / rate-limit testing"},
		{"brute-force", "brute-force / rate-limit testing"},
		{"denial of service", "DoS testing"},
	} {
		if strings.Contains(hay, pat.needle) {
			addGap(FailRejectedVulnClass, fmt.Sprintf("finding class/title matches strict-vdp rejected class (%s)", pat.label))
			break
		}
	}

	res.Ready = len(res.Gaps) == 0
	return res
}
