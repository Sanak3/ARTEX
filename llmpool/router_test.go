package llmpool

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestRoleRouterIsolatesCarbonAndWorkerTiers(t *testing.T) {
	carbon := okProv("carbon", "carbon-reply")
	neon := okProv("neon", "neon-reply")
	hydrogen := okProv("hydrogen", "hydrogen-reply")

	router := NewRoleRouter([]*Member{
		{ID: 1, Name: "Carbon", Model: "carbon-orchestrator", Rank: RankActive, Role: RoleOrchestrator, Prov: carbon},
		{ID: 2, Name: "Neon", Model: "neon-worker", Rank: RankActive, Role: RoleWorker, Prov: neon},
		{ID: 3, Name: "Hydrogen", Model: "hydrogen-worker", Rank: 50, Role: RoleWorker, Prov: hydrogen},
	}, NewRegistry(nil, nil))

	// Orchestration, planner, and findings review exclusively route to Carbon.
	for _, agentKey := range []string{"planner", "mainagent", "goals", "reporter", "finding_review", "orchestrator"} {
		p := router.PoolForAgent(agentKey)
		if p == nil {
			t.Fatalf("%s: expected orchestrator pool, got nil", agentKey)
		}
		if len(p.Members()) != 1 || p.Head().Name != "Carbon" {
			t.Fatalf("%s: pool members = %+v, want Carbon only", agentKey, p.Members())
		}
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "carbon-reply" {
			t.Fatalf("%s: got (%q, %v), want (carbon-reply, nil)", agentKey, got, err)
		}
	}

	// Execution workers and initial triage route strictly to Neon/Hydrogen, never Carbon.
	for _, agentKey := range []string{"worker", "worker-1", "triage", "initial_triage", "executor"} {
		p := router.PoolForAgent(agentKey)
		if p == nil {
			t.Fatalf("%s: expected worker pool, got nil", agentKey)
		}
		for _, m := range p.Members() {
			if m.Name == "Carbon" {
				t.Fatalf("%s: Carbon leaked into worker pool", agentKey)
			}
		}
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "neon-reply" {
			t.Fatalf("%s: got (%q, %v), want (neon-reply, nil)", agentKey, got, err)
		}
	}
}

func TestRoleRouterWorkerFailoverNeverSpillsIntoCarbon(t *testing.T) {
	carbon := okProv("carbon", "carbon-reply")
	neonFail := failProv("neon", 402)
	hydrogenOK := okProv("hydrogen", "hydrogen-reply")

	router := NewRoleRouter([]*Member{
		{ID: 1, Name: "Carbon", Model: "carbon-orchestrator", Rank: RankActive, Prov: carbon},
		{ID: 2, Name: "Neon", Model: "neon-worker", Rank: RankActive, Prov: neonFail},
		{ID: 3, Name: "Hydrogen", Model: "hydrogen-worker", Rank: 50, Prov: hydrogenOK},
	}, NewRegistry(nil, nil))

	// Worker fails over Neon -> Hydrogen, never touches Carbon.
	prov, err := router.ProviderForAgent("worker")
	if err != nil {
		t.Fatalf("ProviderForAgent(worker): %v", err)
	}
	got, err := drain(prov.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "hydrogen-reply" {
		t.Fatalf("worker failover = (%q, %v), want (hydrogen-reply, nil)", got, err)
	}
	if carbon.calls != 0 {
		t.Fatalf("worker failover called Carbon %d times, want 0", carbon.calls)
	}

	// If no worker tier is configured, ProviderForAgent refuses rather than falling back to Carbon.
	carbonOnly := NewRoleRouter([]*Member{
		{ID: 1, Name: "Carbon", Model: "carbon-orchestrator", Rank: RankActive, Prov: carbon},
	}, NewRegistry(nil, nil))
	if _, err := carbonOnly.ProviderForAgent("worker"); !errors.Is(err, ErrRolePoolUnavailable) {
		t.Fatalf("carbon-only worker lookup: err = %v, want ErrRolePoolUnavailable", err)
	}
}

func TestRoleRouterIsolatesGeminiPlannerAndWorker(t *testing.T) {
	t.Setenv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "0")
	t.Setenv("ARTEX_LLM_DAILY_TOKEN_BUDGET", "0")

	planner := okProv("gemini-planner", "gemini-planner-reply")
	worker := okProv("gemini-worker", "gemini-worker-reply")

	router := NewRoleRouter([]*Member{
		{ID: 10, Name: "gemini-planner", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: planner},
		{ID: 11, Name: "gemini-worker", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: worker},
	}, NewRegistry(nil, nil))

	for _, key := range []string{"planner", "gemini-planner", "mainagent", "goals", "reporter", "finding_review"} {
		prov, err := router.ProviderForAgent(key)
		if err != nil {
			t.Fatalf("%s: ProviderForAgent err = %v", key, err)
		}
		got, err := drain(prov.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "gemini-planner-reply" {
			t.Fatalf("%s: got (%q, %v), want (gemini-planner-reply, nil)", key, got, err)
		}
	}

	for _, key := range []string{"worker", "worker-1", "gemini-worker", "triage", "initial_triage", "executor"} {
		prov, err := router.ProviderForAgent(key)
		if err != nil {
			t.Fatalf("%s: ProviderForAgent err = %v", key, err)
		}
		got, err := drain(prov.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "gemini-worker-reply" {
			t.Fatalf("%s: got (%q, %v), want (gemini-worker-reply, nil)", key, got, err)
		}
	}

	// Strict isolation: a failing gemini-worker never falls back to gemini-planner,
	// and a missing gemini-planner never falls back to gemini-worker.
	failingWorker := failProv("gemini-worker", 429)
	plannerSpy := okProv("gemini-planner", "planner-only")
	iso := NewRoleRouter([]*Member{
		{ID: 10, Name: "gemini-planner", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: plannerSpy},
		{ID: 11, Name: "gemini-worker", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: failingWorker},
	}, NewRegistry(nil, nil))
	wProv, err := iso.ProviderForAgent("worker")
	if err != nil {
		t.Fatalf("ProviderForAgent(worker): %v", err)
	}
	if _, err := drain(wProv.Stream(context.Background(), llm.CompletionRequest{})); err == nil {
		t.Fatal("expected worker pool error, got nil")
	}
	if plannerSpy.calls != 0 {
		t.Fatalf("failing gemini-worker spilled into gemini-planner (%d calls)", plannerSpy.calls)
	}

	workerOnly := NewRoleRouter([]*Member{
		{ID: 11, Name: "gemini-worker", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: worker},
	}, NewRegistry(nil, nil))
	if _, err := workerOnly.ProviderForAgent("planner"); !errors.Is(err, ErrRolePoolUnavailable) {
		t.Fatalf("worker-only planner lookup: err = %v, want ErrRolePoolUnavailable", err)
	}
}
