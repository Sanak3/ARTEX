package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

const (
	schedKeyCVDLastCycle = "cvd_last_cycle_at"
	schedKeyCVDChecked   = "cvd_checked_targets"
)

// CVDSchedulerConfig controls the optional continuous 24/7 CVD loop.
type CVDSchedulerConfig struct {
	Enabled      bool
	CompanyName  string
	Interval     time.Duration
	MaxActive    int
	RecheckAfter time.Duration
}

// CVDSchedulerConfigFromEnv resolves the continuous CVD configuration.
// Disabled by default (ARTEX_CONTINUOUS_CVD=1 enables it).
func CVDSchedulerConfigFromEnv() CVDSchedulerConfig {
	enabled := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_CONTINUOUS_CVD"))) {
	case "1", "true", "on", "yes":
		enabled = true
	}
	company := strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY"))
	if company == "" {
		company = "NCSC-NL"
	}
	intervalMin := 60
	if raw := strings.TrimSpace(os.Getenv("ARTEX_CONTINUOUS_CVD_INTERVAL_MIN")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 5 {
			intervalMin = n
		}
	}
	maxActive := 1
	if raw := strings.TrimSpace(os.Getenv("ARTEX_CONTINUOUS_CVD_MAX_ACTIVE")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 {
			maxActive = n
		}
	}
	return CVDSchedulerConfig{
		Enabled:      enabled,
		CompanyName:  company,
		Interval:     time.Duration(intervalMin) * time.Minute,
		MaxActive:    maxActive,
		RecheckAfter: 24 * time.Hour,
	}
}

// CVDWorkKind identifies why a continuous CVD cycle selected a target.
type CVDWorkKind string

const (
	CVDWorkRetest        CVDWorkKind = "retest"
	CVDWorkDocumentation CVDWorkKind = "documentation_retest"
	CVDWorkAttackSurface CVDWorkKind = "attack_surface"
	CVDWorkRecon         CVDWorkKind = "recon"
)

// Quality gate statuses persisted on findings.quality_gate_status.
const (
	QualityGateReadyForHumanReview = "ready_for_human_review"
	QualityGateNeedsRetestOrDocs   = "needs_retest_or_docs"
	QualityGateNotEligible         = "not_eligible"
)

// CVDWorkItem is one prioritized, scope-verified unit of continuous CVD work.
type CVDWorkItem struct {
	Kind               CVDWorkKind
	Priority           int // lower is higher priority (1=retest/docs, 2=attack_surface, 3=recon)
	TargetKey          string
	TargetHost         string
	FindingID          int64
	AssetID            int64
	QualityGateFailure []string
	Description        string
	Goal               string
}

// QualityGateDecision captures the result of evaluating a finding against the
// NCSC-NL eligibility filter and strict-vdp.json report quality gate.
type QualityGateDecision struct {
	FindingID           int64                       `json:"finding_id"`
	Status              string                      `json:"status"`
	Eligible            bool                        `json:"eligible"`
	EligibilityReason   string                      `json:"eligibility_reason,omitempty"`
	ReadyForHumanReview bool                        `json:"ready_for_human_review"`
	FailureCodes        []string                    `json:"quality_gate_failure,omitempty"`
	Gaps                []string                    `json:"gaps,omitempty"`
	Report              *report.NCSCReport          `json:"report,omitempty"`
	Validation          report.NCSCValidationResult `json:"validation"`
	ComplementationWork *CVDWorkItem                `json:"-"`
}

// CVDQualityGateStats is returned by GET /api/cvd/quality-gate/stats.
type CVDQualityGateStats struct {
	Passed         int            `json:"passed"`
	FailedByReason map[string]int `json:"failed_by_reason"`
	NotEligible    int            `json:"not_eligible"`
}

type cvdQualityGateTracker struct {
	mu        sync.RWMutex
	decisions map[int64]QualityGateDecision
}

func newCVDQualityGateTracker() *cvdQualityGateTracker {
	return &cvdQualityGateTracker{
		decisions: make(map[int64]QualityGateDecision),
	}
}

func (tr *cvdQualityGateTracker) Record(d QualityGateDecision) {
	if tr == nil || d.FindingID <= 0 {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.decisions[d.FindingID] = d
}

func (tr *cvdQualityGateTracker) HydrateFromFindings(findings []*db.DBFinding) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, f := range findings {
		if f == nil || f.ID <= 0 {
			continue
		}
		if _, exists := tr.decisions[f.ID]; exists {
			continue
		}
		switch {
		case strings.EqualFold(f.EligibilityStatus, report.EligibilityNotEligible) ||
			strings.EqualFold(f.QualityGateStatus, QualityGateNotEligible):
			tr.decisions[f.ID] = QualityGateDecision{
				FindingID:         f.ID,
				Status:            QualityGateNotEligible,
				Eligible:          false,
				EligibilityReason: f.EligibilityReason,
			}
		case strings.EqualFold(f.QualityGateStatus, QualityGateReadyForHumanReview):
			tr.decisions[f.ID] = QualityGateDecision{
				FindingID:           f.ID,
				Status:              QualityGateReadyForHumanReview,
				Eligible:            true,
				ReadyForHumanReview: true,
			}
		case strings.EqualFold(f.QualityGateStatus, QualityGateNeedsRetestOrDocs):
			tr.decisions[f.ID] = QualityGateDecision{
				FindingID:    f.ID,
				Status:       QualityGateNeedsRetestOrDocs,
				Eligible:     true,
				FailureCodes: splitFailureCodes(f.QualityGateFailure),
			}
		}
	}
}

func (tr *cvdQualityGateTracker) Snapshot() CVDQualityGateStats {
	out := CVDQualityGateStats{
		FailedByReason: map[string]int{},
	}
	if tr == nil {
		return out
	}
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	for _, d := range tr.decisions {
		switch d.Status {
		case QualityGateReadyForHumanReview:
			out.Passed++
		case QualityGateNotEligible:
			out.NotEligible++
		case QualityGateNeedsRetestOrDocs:
			if len(d.FailureCodes) == 0 {
				out.FailedByReason["unspecified"]++
				continue
			}
			for _, code := range d.FailureCodes {
				if c := strings.TrimSpace(code); c != "" {
					out.FailedByReason[c]++
				}
			}
		}
	}
	return out
}

func splitFailureCodes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// EvaluateFindingQualityGate gates promotion to the human review queue:
//  1. Rejects findings failing report.IsNCSCEligible (or already marked not_eligible).
//  2. Renders the NCSC-NL submission draft via report.BuildNCSCReport.
//  3. Validates the draft via report.ValidateNCSCReport against strict-vdp.json.
//  4. Promotes passing findings to ready_for_human_review; routes failing findings
//     back to retest/documentation with explicit failure codes so a worker can
//     collect the missing evidence.
func EvaluateFindingQualityGate(
	companyName string,
	allowedDomains []string,
	f *db.DBFinding,
	opt report.NCSCReportOptions,
	rules report.StrictVDPRules,
	retestVerdict string,
) QualityGateDecision {
	if f == nil {
		return QualityGateDecision{Status: QualityGateNotEligible, Eligible: false, EligibilityReason: "nil finding"}
	}
	if strings.EqualFold(strings.TrimSpace(f.EligibilityStatus), report.EligibilityNotEligible) {
		return QualityGateDecision{
			FindingID:         f.ID,
			Status:            QualityGateNotEligible,
			Eligible:          false,
			EligibilityReason: f.EligibilityReason,
		}
	}

	nf := report.FindingFromDB(f, companyName, allowedDomains, retestVerdict)
	if opt.AffectedHost != "" && nf.AffectedHost == "" {
		nf.AffectedHost = strings.TrimSpace(opt.AffectedHost)
	}
	if opt.ProofOfConcept != "" && nf.ProofOfConcept == "" {
		nf.ProofOfConcept = strings.TrimSpace(opt.ProofOfConcept)
	}
	if opt.Impact != "" && nf.Impact == "" {
		nf.Impact = strings.TrimSpace(opt.Impact)
	}
	// Honor an explicit operator override promoting a finding to eligible,
	// while still enforcing strict NCSC-NL scope and NEVER skipping
	// BuildNCSCReport + ValidateNCSCReport below.
	operatorPromoted := strings.EqualFold(strings.TrimSpace(f.EligibilityStatus), report.EligibilityEligible) &&
		strings.HasPrefix(strings.TrimSpace(f.EligibilityReason), operatorOverridePrefix)
	if operatorPromoted {
		if cs := strings.TrimSpace(nf.CompanyScope); cs != "" && !strings.EqualFold(cs, "NCSC-NL") {
			return QualityGateDecision{
				FindingID:         f.ID,
				Status:            QualityGateNotEligible,
				Eligible:          false,
				EligibilityReason: report.ReasonOutOfNCSCScope + ": company_scope must be NCSC-NL",
			}
		}
		if len(allowedDomains) > 0 && (nf.AffectedHost == "" || !db.DomainMatchesScope(nf.AffectedHost, allowedDomains)) {
			return QualityGateDecision{
				FindingID:         f.ID,
				Status:            QualityGateNotEligible,
				Eligible:          false,
				EligibilityReason: report.ReasonOutOfNCSCScope + ": affected host is outside the authorized NCSC-NL scope",
			}
		}
	} else if ok, reason := report.IsNCSCEligible(nf); !ok {
		return QualityGateDecision{
			FindingID:         f.ID,
			Status:            QualityGateNotEligible,
			Eligible:          false,
			EligibilityReason: reason,
		}
	}

	doc := report.BuildNCSCReport(f, opt)
	val := report.ValidateNCSCReport(doc, rules)
	if val.Ready {
		return QualityGateDecision{
			FindingID:           f.ID,
			Status:              QualityGateReadyForHumanReview,
			Eligible:            true,
			ReadyForHumanReview: true,
			Report:              &doc,
			Validation:          val,
		}
	}

	host := doc.AffectedHost
	if host == "" {
		host = nf.AffectedHost
	}
	failureCSV := strings.Join(val.FailureCodes, ", ")
	work := &CVDWorkItem{
		Kind:               CVDWorkDocumentation,
		Priority:           1,
		TargetKey:          fmt.Sprintf("finding:%d", f.ID),
		TargetHost:         host,
		FindingID:          f.ID,
		QualityGateFailure: append([]string(nil), val.FailureCodes...),
		Description: fmt.Sprintf("[CVD Quality-Gate Retest · %s] Complete missing evidence for finding #%d (%s)",
			companyName, f.ID, strings.TrimSpace(f.Name)),
		Goal: fmt.Sprintf("Finding #%d failed the NCSC-NL quality gate (quality_gate_failure: %s). Re-verify and complement the finding on authorized %s host %s under strict quiet CVD policy (<=2 req/s, identifiable User-Agent, non-destructive PoC only) so every strict-vdp.json requirement is satisfied. Do not auto-submit.",
			f.ID, failureCSV, companyName, host),
	}
	return QualityGateDecision{
		FindingID:           f.ID,
		Status:              QualityGateNeedsRetestOrDocs,
		Eligible:            true,
		ReadyForHumanReview: false,
		FailureCodes:        val.FailureCodes,
		Gaps:                val.Gaps,
		Report:              &doc,
		Validation:          val,
		ComplementationWork: work,
	}
}

// reportOptionsFromFinding extracts optional structured version/impact hints
// already documented in f.Report without fabricating absent values.
func reportOptionsFromFinding(f *db.DBFinding) report.NCSCReportOptions {
	opt := report.NCSCReportOptions{GeneratedAt: time.Now().UTC()}
	if f == nil || strings.TrimSpace(f.Report) == "" {
		return opt
	}
	for _, line := range strings.Split(f.Report, "\n") {
		trim := strings.TrimSpace(line)
		low := strings.ToLower(trim)
		switch {
		case opt.AffectedSoftwareVersion == "" && strings.HasPrefix(low, "affected software"):
			if _, val, ok := strings.Cut(trim, ":"); ok {
				opt.AffectedSoftwareVersion = strings.TrimSpace(strings.TrimPrefix(val, "**"))
			}
		case opt.AffectedSoftwareVersion == "" && strings.HasPrefix(low, "- **affected software"):
			if _, val, ok := strings.Cut(trim, ":"); ok {
				opt.AffectedSoftwareVersion = strings.TrimSpace(strings.TrimPrefix(val, "**"))
			}
		case opt.Impact == "" && strings.HasPrefix(low, "impact:"):
			if _, val, ok := strings.Cut(trim, ":"); ok {
				opt.Impact = strings.TrimSpace(val)
			}
		case opt.Impact == "" && strings.HasPrefix(low, "- **impact"):
			if _, val, ok := strings.Cut(trim, ":"); ok {
				opt.Impact = strings.TrimSpace(strings.TrimPrefix(val, "**"))
			}
		}
	}
	return opt
}

// SelectNextCVDWork picks the highest-priority in-scope work item for the
// continuous CVD loop:
//  1. Findings needing retest/re-verification (unverified / cannot confirm / fixed recheck).
//  2. High attack-surface assets (endpoints with query/parameters, exposed HTTP services).
//  3. Newly discovered or stale in-scope domains/subdomains for passive/quiet recon.
//
// Every candidate is strictly filtered through db.DomainMatchesScope(host, allowedDomains)
// so out-of-scope targets can never be scheduled.
func SelectNextCVDWork(
	companyName string,
	allowedDomains []string,
	assets []*db.Asset,
	findings []*db.DBFinding,
	lastChecked map[string]time.Time,
	recheckAfter time.Duration,
	now time.Time,
) *CVDWorkItem {
	if len(allowedDomains) == 0 {
		return nil
	}
	if recheckAfter <= 0 {
		recheckAfter = 24 * time.Hour
	}
	recentlyChecked := func(key string) bool {
		if ts, ok := lastChecked[key]; ok && now.Sub(ts) < recheckAfter {
			return true
		}
		return false
	}

	assetByID := make(map[int64]*db.Asset, len(assets))
	for _, a := range assets {
		if a != nil {
			assetByID[a.ID] = a
		}
	}

	// Priority 1: findings requiring retest or quality-gate documentation complementation.
	// Findings marked not_eligible are NEVER promoted to human review or scheduled here.
	var retestCandidates []*CVDWorkItem
	for _, f := range findings {
		if f == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(f.EligibilityStatus), report.EligibilityNotEligible) ||
			strings.EqualFold(strings.TrimSpace(f.QualityGateStatus), QualityGateNotEligible) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(f.QualityGateStatus), QualityGateReadyForHumanReview) {
			continue
		}
		vs := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
		st := strings.ToLower(strings.TrimSpace(f.Status))
		if st == db.FindingFalsePositive || st == db.FindingIgnored || st == db.FindingDuplicate || st == db.FindingRiskAccepted {
			continue
		}
		needsDocs := strings.EqualFold(strings.TrimSpace(f.QualityGateStatus), QualityGateNeedsRetestOrDocs)
		needsRetest := vs == "unverified" || vs == "cannot_confirm" || vs == "cannot confirm" || st == db.FindingFixed
		if !needsRetest && !needsDocs {
			continue
		}
		host := findingScopeHost(f, assetByID)
		if host == "" || !db.DomainMatchesScope(host, allowedDomains) {
			continue
		}
		key := fmt.Sprintf("finding:%d", f.ID)
		if recentlyChecked(key) {
			continue
		}
		if needsDocs {
			codes := splitFailureCodes(f.QualityGateFailure)
			retestCandidates = append(retestCandidates, &CVDWorkItem{
				Kind:               CVDWorkDocumentation,
				Priority:           1,
				TargetKey:          key,
				TargetHost:         host,
				FindingID:          f.ID,
				QualityGateFailure: codes,
				Description: fmt.Sprintf("[CVD Quality-Gate Retest · %s] Complete missing evidence for finding #%d (%s) on %s",
					companyName, f.ID, strings.TrimSpace(f.Name), host),
				Goal: fmt.Sprintf("Finding #%d failed the NCSC-NL quality gate (quality_gate_failure: %s). Re-verify and complement the finding on authorized %s host %s under strict quiet CVD policy (<=2 req/s, identifiable User-Agent, non-destructive PoC only). Attach verbatim HTTP traffic evidence, reproducible PoC, software version, and concrete impact. Do not auto-submit.",
					f.ID, strings.Join(codes, ", "), companyName, host),
			})
			continue
		}
		retestCandidates = append(retestCandidates, &CVDWorkItem{
			Kind:       CVDWorkRetest,
			Priority:   1,
			TargetKey:  key,
			TargetHost: host,
			FindingID:  f.ID,
			Description: fmt.Sprintf("[CVD Retest · %s] Re-verify finding #%d (%s) on %s",
				companyName, f.ID, strings.TrimSpace(f.Name), host),
			Goal: fmt.Sprintf("Re-verify finding #%d on authorized %s host %s under strict quiet CVD policy (<=2 req/s, identifiable User-Agent, non-destructive PoC only). Confirm reproducibility with captured HTTP traffic evidence or mark Fixed/Cannot confirm. Do not auto-submit.",
				f.ID, companyName, host),
		})
	}
	if len(retestCandidates) > 0 {
		sort.SliceStable(retestCandidates, func(i, j int) bool {
			return retestCandidates[i].FindingID < retestCandidates[j].FindingID
		})
		return retestCandidates[0]
	}

	// Priority 2: high attack-surface assets (endpoints with parameters, then endpoints/services).
	type scoredAsset struct {
		asset *db.Asset
		host  string
		score int
		key   string
	}
	var surface []scoredAsset
	var recon []scoredAsset

	for _, a := range assets {
		if a == nil {
			continue
		}
		host := assetScopeHost(a)
		if host == "" || !db.DomainMatchesScope(host, allowedDomains) {
			continue
		}
		key := fmt.Sprintf("asset:%s:%s", a.Type, host)
		if a.URL != "" {
			key = fmt.Sprintf("asset:%s:%s", a.Type, a.URL)
		}
		if recentlyChecked(key) {
			continue
		}
		switch a.Type {
		case "endpoint":
			score := 20
			if strings.Contains(a.URL, "?") || strings.Contains(a.URL, "=") || strings.Contains(strings.ToLower(a.URL), "/api/") {
				score = 30
			}
			surface = append(surface, scoredAsset{asset: a, host: host, score: score, key: key})
		case "service":
			score := 15
			if strings.HasPrefix(strings.ToLower(a.URL), "http") {
				score = 25
			}
			surface = append(surface, scoredAsset{asset: a, host: host, score: score, key: key})
		case "subdomain", "root_domain":
			score := 10
			if a.Type == "subdomain" {
				score = 12
			}
			recon = append(recon, scoredAsset{asset: a, host: host, score: score, key: key})
		}
	}

	if len(surface) > 0 {
		sort.SliceStable(surface, func(i, j int) bool {
			if surface[i].score != surface[j].score {
				return surface[i].score > surface[j].score
			}
			return surface[i].asset.ID < surface[j].asset.ID
		})
		pick := surface[0]
		target := pick.host
		if pick.asset.URL != "" {
			target = pick.asset.URL
		}
		return &CVDWorkItem{
			Kind:        CVDWorkAttackSurface,
			Priority:    2,
			TargetKey:   pick.key,
			TargetHost:  pick.host,
			AssetID:     pick.asset.ID,
			Description: fmt.Sprintf("[CVD Surface · %s] Assess exposed %s %s", companyName, pick.asset.Type, target),
			Goal: fmt.Sprintf("Perform quiet, non-destructive vulnerability assessment of authorized %s %s %s. Bind every confirmed finding to captured HTTP proxy traffic and software version metadata. Strictly obey NCSC-NL CVD prohibitions (no brute-force, no DoS, no out-of-scope redirects). Prepare human-review report only.",
				companyName, pick.asset.Type, target),
		}
	}

	if len(recon) > 0 {
		sort.SliceStable(recon, func(i, j int) bool {
			if recon[i].score != recon[j].score {
				return recon[i].score > recon[j].score
			}
			return recon[i].asset.ID < recon[j].asset.ID
		})
		pick := recon[0]
		return &CVDWorkItem{
			Kind:        CVDWorkRecon,
			Priority:    3,
			TargetKey:   pick.key,
			TargetHost:  pick.host,
			AssetID:     pick.asset.ID,
			Description: fmt.Sprintf("[CVD Recon · %s] Passive/quiet recon & service discovery for %s", companyName, pick.host),
			Goal: fmt.Sprintf("Perform passive and quiet-rate recon (<=2 req/s, identifiable User-Agent) on authorized %s asset %s. Record discovered subdomains, services, software versions, and endpoints into the asset graph without leaving scope. Do not run intrusive scanners without human approval.",
				companyName, pick.host),
		}
	}

	return nil
}

func assetScopeHost(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if strings.TrimSpace(a.Domain) != "" {
		return strings.TrimSpace(a.Domain)
	}
	if strings.TrimSpace(a.URL) != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if strings.TrimSpace(a.RootDomain) != "" {
		return strings.TrimSpace(a.RootDomain)
	}
	return ""
}

func findingScopeHost(f *db.DBFinding, assetByID map[int64]*db.Asset) string {
	for _, b := range f.TrafficBindings {
		if u, err := url.Parse(b.Snapshot.URL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	for _, aid := range f.AssetIDs {
		if h := assetScopeHost(assetByID[aid]); h != "" {
			return h
		}
	}
	return ""
}

// stepContinuousCVD drives one bounded tick of the 24/7 NCSC-NL CVD loop when
// ARTEX_CONTINUOUS_CVD=1 is enabled.
func (sc *Scheduler) stepContinuousCVD() {
	cfg := CVDSchedulerConfigFromEnv()
	if !cfg.Enabled || sc.pg == nil || sc.s == nil || sc.s.m == nil {
		return
	}
	if !sc.s.engine.Ready() {
		return
	}
	if sc.s.llmDailyBudget != nil {
		if err := sc.s.llmDailyBudget.Check(); err != nil {
			return // daily Gemini token cap reached; resume automatically next UTC day
		}
	}

	now := time.Now().UTC()
	if raw := sc.mustState(schedKeyCVDLastCycle); raw != "" {
		if last, err := time.Parse(time.RFC3339, raw); err == nil && now.Sub(last) < cfg.Interval {
			return
		}
	}

	// Count currently active (non-terminal, non-paused) tasks to stay bounded.
	active := 0
	for _, t := range sc.s.m.List() {
		ls := t.lifecycleSnapshot()
		if !isTerminalStatus(ls.Status) && !ls.Paused {
			active++
		}
	}
	if active >= cfg.MaxActive {
		return
	}

	co, err := sc.pg.Companies().GetCompanyByName(cfg.CompanyName)
	if err != nil || co == nil {
		log.Printf("[cvd-loop] company %q not found in DB — load seed_ncsc_nl_scope.sql or run import-dutch-domains first", cfg.CompanyName)
		_ = sc.pg.SetSchedState(schedKeyCVDLastCycle, now.Format(time.RFC3339))
		return
	}
	domains, err := sc.pg.Companies().ListCompanyScopeDomains(cfg.CompanyName)
	if err != nil || len(domains) == 0 {
		log.Printf("[cvd-loop] no scope domains configured for %q; refusing to schedule", cfg.CompanyName)
		_ = sc.pg.SetSchedState(schedKeyCVDLastCycle, now.Format(time.RFC3339))
		return
	}

	assets, _ := sc.pg.Assets().QueryByCompany(co.ID, "", 500, 0)
	findings, _ := sc.pg.ListFindings(200)
	sc.evaluateFindingsQualityGate(cfg.CompanyName, domains, findings)
	checked := sc.loadCVDChecked()

	item := SelectNextCVDWork(cfg.CompanyName, domains, assets, findings, checked, cfg.RecheckAfter, now)
	_ = sc.pg.SetSchedState(schedKeyCVDLastCycle, now.Format(time.RFC3339))
	if item == nil {
		return
	}

	task, err := sc.s.m.CreateTaskWithOptions(item.Description, item.Goal, db.TaskCreateOptions{
		Name:            fmt.Sprintf("CVD %s · %s", item.Kind, item.TargetHost),
		CompanyIDs:      []int64{co.ID},
		TargetGate:      boolPtr(true),
		TimeoutSeconds:  3600,
		CoverageEnabled: boolPtr(true),
	})
	if err != nil {
		log.Printf("[cvd-loop] create task for %s failed: %v", item.TargetKey, err)
		return
	}
	checked[item.TargetKey] = now
	sc.saveCVDChecked(checked)
	log.Printf("[cvd-loop] scheduled %s task #%s for %s (%s)", item.Kind, task.ID, item.TargetHost, cfg.CompanyName)
	sc.s.reconcileConcurrency()
}

func boolPtr(v bool) *bool { return &v }

func (sc *Scheduler) loadCVDChecked() map[string]time.Time {
	out := map[string]time.Time{}
	raw := sc.mustState(schedKeyCVDChecked)
	if raw == "" {
		return out
	}
	var m map[string]string
	if json.Unmarshal([]byte(raw), &m) == nil {
		for k, v := range m {
			if ts, err := time.Parse(time.RFC3339, v); err == nil {
				out[k] = ts
			}
		}
	}
	return out
}

func (sc *Scheduler) saveCVDChecked(in map[string]time.Time) {
	m := make(map[string]string, len(in))
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour)
	for k, v := range in {
		if v.After(cutoff) {
			m[k] = v.UTC().Format(time.RFC3339)
		}
	}
	if b, err := json.Marshal(m); err == nil {
		_ = sc.pg.SetSchedState(schedKeyCVDChecked, string(b))
	}
}

func (sc *Scheduler) evaluateFindingsQualityGate(companyName string, allowedDomains []string, findings []*db.DBFinding) {
	if sc == nil || sc.s == nil {
		return
	}
	rules, _ := report.LoadStrictVDPRules(filepath.Join("scripts", "submission_review", "rules", "strict-vdp.json"))
	tracker := sc.s.qualityGateTracker()
	for _, f := range findings {
		if f == nil {
			continue
		}
		if strings.EqualFold(f.QualityGateStatus, QualityGateReadyForHumanReview) {
			tracker.Record(QualityGateDecision{
				FindingID:           f.ID,
				Status:              QualityGateReadyForHumanReview,
				Eligible:            true,
				ReadyForHumanReview: true,
			})
			continue
		}
		// Load full report + bound traffic for verified findings before gating.
		target := f
		if sc.pg != nil && strings.EqualFold(strings.TrimSpace(f.VerificationStatus), "verified") {
			if full, err := sc.pg.GetFinding(f.ID); err == nil && full != nil {
				target = full
			}
			if ft, err := sc.pg.GetFindingTraffic(sc.s.ctx, f.ID); err == nil && ft != nil {
				target.TrafficBindings = ft.Bindings
			}
		}
		dec := EvaluateFindingQualityGate(companyName, allowedDomains, target, reportOptionsFromFinding(target), rules, "")
		tracker.Record(dec)
		f.QualityGateStatus = dec.Status
		f.QualityGateFailure = strings.Join(dec.FailureCodes, ",")
		if !dec.Eligible {
			f.EligibilityStatus = report.EligibilityNotEligible
			f.EligibilityReason = dec.EligibilityReason
			if sc.pg != nil {
				_ = sc.pg.UpdateFindingEligibility(f.ID, report.EligibilityNotEligible, dec.EligibilityReason)
				_ = sc.pg.UpdateFindingQualityGate(f.ID, QualityGateNotEligible, nil)
			}
			continue
		}
		if sc.pg != nil {
			_ = sc.pg.UpdateFindingEligibility(f.ID, report.EligibilityEligible, "")
			_ = sc.pg.UpdateFindingQualityGate(f.ID, dec.Status, dec.FailureCodes)
		}
	}
}

func (s *Server) qualityGateTracker() *cvdQualityGateTracker {
	s.cvdQualityGateMu.Lock()
	defer s.cvdQualityGateMu.Unlock()
	if s.cvdQualityGate == nil {
		s.cvdQualityGate = newCVDQualityGateTracker()
	}
	return s.cvdQualityGate
}

// handleCVDQualityGateStats serves GET /api/cvd/quality-gate/stats.
func (s *Server) handleCVDQualityGateStats(w http.ResponseWriter, r *http.Request) {
	tr := s.qualityGateTracker()
	if s.m != nil && s.m.pg != nil {
		if findings, err := s.m.pg.ListFindings(500); err == nil {
			tr.HydrateFromFindings(findings)
		}
	}
	writeJSON(w, http.StatusOK, tr.Snapshot())
}
