package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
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
	CVDWorkAttackSurface CVDWorkKind = "attack_surface"
	CVDWorkRecon         CVDWorkKind = "recon"
)

// CVDWorkItem is one prioritized, scope-verified unit of continuous CVD work.
type CVDWorkItem struct {
	Kind        CVDWorkKind
	Priority    int // lower is higher priority (1=retest, 2=attack_surface, 3=recon)
	TargetKey   string
	TargetHost  string
	FindingID   int64
	AssetID     int64
	Description string
	Goal        string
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

	// Priority 1: findings requiring retest (status=fixed or verification_status in unverified/blocked/cannot_confirm).
	var retestCandidates []*CVDWorkItem
	for _, f := range findings {
		if f == nil {
			continue
		}
		vs := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
		st := strings.ToLower(strings.TrimSpace(f.Status))
		if st == db.FindingFalsePositive || st == db.FindingIgnored || st == db.FindingDuplicate || st == db.FindingRiskAccepted {
			continue
		}
		needsRetest := vs == "unverified" || vs == "cannot_confirm" || vs == "cannot confirm" || st == db.FindingFixed
		if !needsRetest {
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
