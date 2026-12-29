package llmpool

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// Routing tiers enforced by RoleRouter:
//   - RoleOrchestrator: gemini-planner / Carbon (exclusively orchestration,
//     planner, goal decomposition, and findings review/reporting).
//   - RoleWorker: gemini-worker / Neon / Hydrogen (execution workers and
//     initial triage).
const (
	RoleOrchestrator = "orchestrator"
	RoleWorker       = "worker"
)

// ErrRolePoolUnavailable is returned when no healthy pool exists for the
// requested role tier. RoleRouter intentionally refuses cross-tier fallback so
// workers cannot burn orchestrator/planner quota and orchestration does not
// silently degrade to a worker model.
var ErrRolePoolUnavailable = errors.New("llmpool: no pool configured for role")

// RoleForAgent maps an agent key or logical task role onto its isolated routing
// tier.
func RoleForAgent(agentKey string) string {
	k := strings.ToLower(strings.TrimSpace(agentKey))
	switch k {
	case "planner", "gemini-planner", "gemini_planner", "mainagent", "main", "goals", "reporter", "reviewer", "finding_review", "findings_review", "orchestrator", "auto", "pentest":
		return RoleOrchestrator
	case "worker", "gemini-worker", "gemini_worker", "triage", "initial_triage", "executor":
		return RoleWorker
	}
	if strings.HasPrefix(k, "worker") || strings.Contains(k, "triage") || strings.Contains(k, "gemini-worker") || strings.Contains(k, "gemini_worker") {
		return RoleWorker
	}
	return RoleOrchestrator
}

// inferMemberRole determines a member's tier from its explicit Role field or,
// when unset, from its profile/model name (gemini-planner / Carbon ->
// orchestrator; gemini-worker / Neon / Hydrogen -> worker).
func inferMemberRole(m *Member) string {
	if m == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(m.Role)) {
	case RoleOrchestrator, "planner", "gemini-planner", "gemini_planner", "carbon", "review":
		return RoleOrchestrator
	case RoleWorker, "gemini-worker", "gemini_worker", "triage", "neon", "hydrogen":
		return RoleWorker
	}
	hay := strings.ToLower(m.Name + " " + m.Model)
	switch {
	case strings.Contains(hay, "gemini-planner"), strings.Contains(hay, "gemini_planner"), strings.Contains(hay, "gemini planner"):
		return RoleOrchestrator
	case strings.Contains(hay, "gemini-worker"), strings.Contains(hay, "gemini_worker"), strings.Contains(hay, "gemini worker"):
		return RoleWorker
	case strings.Contains(hay, "carbon"):
		return RoleOrchestrator
	case strings.Contains(hay, "neon"), strings.Contains(hay, "hydrogen"):
		return RoleWorker
	default:
		return ""
	}
}

// RoleRouter routes LLM requests to strictly isolated failover pools per tier:
// gemini-planner / Carbon exclusively serves orchestration, planning, and
// findings review, while gemini-worker / Neon / Hydrogen exclusively serves
// execution workers and initial triage.
type RoleRouter struct {
	orchestrator *Pool
	worker       *Pool
	dailyBudget  *DailyTokenBudget
}

// NewRoleRouter partitions members into isolated orchestrator (gemini-planner /
// Carbon) and worker (gemini-worker / Neon / Hydrogen) pools sharing health.
// Members without a recognized role are ignored rather than leaked across tiers.
func NewRoleRouter(members []*Member, health *Registry) *RoleRouter {
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	var orch, work []*Member
	for _, m := range members {
		if m == nil {
			continue
		}
		switch inferMemberRole(m) {
		case RoleOrchestrator:
			orch = append(orch, m)
		case RoleWorker:
			work = append(work, m)
		}
	}
	return &RoleRouter{
		orchestrator: New(orch, health),
		worker:       New(work, health),
		dailyBudget:  NewDailyTokenBudget(DailyBudgetFromEnv()),
	}
}

// SetDailyBudget attaches (or clears, with nil) a process-wide daily token
// budget enforced across every provider handed out by ProviderForAgent.
func (r *RoleRouter) SetDailyBudget(b *DailyTokenBudget) {
	if r == nil {
		return
	}
	r.dailyBudget = b
}

// DailyBudget returns the active daily token budget, or nil when unlimited.
func (r *RoleRouter) DailyBudget() *DailyTokenBudget {
	if r == nil {
		return nil
	}
	return r.dailyBudget
}

// PoolForAgent returns the isolated failover Pool for agentKey, or nil when
// that tier has no configured members.
func (r *RoleRouter) PoolForAgent(agentKey string) *Pool {
	if r == nil {
		return nil
	}
	if RoleForAgent(agentKey) == RoleWorker {
		return r.worker
	}
	return r.orchestrator
}

// ProviderForAgent returns the isolated llm.Provider for agentKey, or an error
// wrapping ErrRolePoolUnavailable if no member is configured for that tier.
// When a DailyTokenBudget is installed on r, the returned provider enforces it.
func (r *RoleRouter) ProviderForAgent(agentKey string) (llm.Provider, error) {
	role := RoleForAgent(agentKey)
	p := r.PoolForAgent(agentKey)
	if p == nil {
		return nil, fmt.Errorf("%w: %s (agent %q)", ErrRolePoolUnavailable, role, agentKey)
	}
	return r.dailyBudget.Wrap(p), nil
}
