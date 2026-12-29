package llmpool

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type meteredProv struct {
	reply string
	usage llm.Usage
	calls int
}

func (m *meteredProv) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		m.calls++
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: m.usage.InputTokens}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: m.reply}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{InputTokens: m.usage.InputTokens, OutputTokens: m.usage.OutputTokens}}, nil)
	}
}

func (m *meteredProv) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m.calls++
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(m.reply)}}, "end_turn", m.usage, nil
}

func TestDailyTokenBudgetCapsAndResetsNextUTCDay(t *testing.T) {
	now := time.Date(2026, 12, 29, 23, 55, 0, 0, time.UTC)
	budget := newDailyTokenBudgetWithClock(1000, func() time.Time { return now })

	inner := &meteredProv{reply: "ok", usage: llm.Usage{InputTokens: 400, OutputTokens: 200}}
	wrapped := budget.Wrap(inner)

	// Call 1 (Stream): 600 tokens used -> succeeds.
	got, err := drain(wrapped.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "ok" {
		t.Fatalf("call 1 Stream = (%q, %v), want (ok, nil)", got, err)
	}
	if budget.Used() != 600 || budget.Remaining() != 400 {
		t.Fatalf("after call 1: used=%d rem=%d, want 600/400", budget.Used(), budget.Remaining())
	}

	// Call 2 (Complete): +600 = 1200 tokens -> succeeds (starts under cap), exhausts budget.
	_, _, _, err = wrapped.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("call 2 Complete err = %v, want nil", err)
	}
	if budget.Used() != 1200 || budget.Remaining() != 0 {
		t.Fatalf("after call 2: used=%d rem=%d, want 1200/0", budget.Used(), budget.Remaining())
	}

	// Call 3: blocked before touching inner provider.
	if _, err := drain(wrapped.Stream(context.Background(), llm.CompletionRequest{})); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("call 3 Stream err = %v, want ErrDailyBudgetExceeded", err)
	}
	if _, _, _, err := wrapped.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("call 3 Complete err = %v, want ErrDailyBudgetExceeded", err)
	}
	if inner.calls != 2 {
		t.Fatalf("inner calls = %d, want 2 (blocked calls must not hit API)", inner.calls)
	}

	// Advance past UTC midnight -> counter resets cleanly.
	now = now.Add(10 * time.Minute)
	if budget.Used() != 0 || budget.Remaining() != 1000 {
		t.Fatalf("next UTC day: used=%d rem=%d, want 0/1000", budget.Used(), budget.Remaining())
	}
	if _, err := drain(wrapped.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("post-reset Stream err = %v, want nil", err)
	}
	if inner.calls != 3 {
		t.Fatalf("post-reset inner calls = %d, want 3", inner.calls)
	}
}

func TestDailyBudgetFromEnvParsing(t *testing.T) {
	t.Setenv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "")
	t.Setenv("ARTEX_LLM_DAILY_TOKEN_BUDGET", "")
	if got := DailyBudgetFromEnv(); got != 0 {
		t.Fatalf("unset = %d, want 0", got)
	}
	t.Setenv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "1500000")
	if got := DailyBudgetFromEnv(); got != 1500000 {
		t.Fatalf("gemini env = %d, want 1500000", got)
	}
	t.Setenv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "unlimited")
	if got := DailyBudgetFromEnv(); got != 0 {
		t.Fatalf("unlimited = %d, want 0", got)
	}
}

func TestRoleRouterEnforcesSharedDailyBudgetWithoutCrossTierFailover(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	budget := newDailyTokenBudgetWithClock(500, func() time.Time { return now })

	planner := &meteredProv{reply: "planner-ok", usage: llm.Usage{InputTokens: 300, OutputTokens: 250}}
	worker := &meteredProv{reply: "worker-ok", usage: llm.Usage{InputTokens: 100, OutputTokens: 50}}

	router := NewRoleRouter([]*Member{
		{ID: 1, Name: "gemini-planner", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: planner},
		{ID: 2, Name: "gemini-worker", Model: "gemini-3.8-flash", Format: "gemini", Rank: RankActive, Prov: worker},
	}, NewRegistry(nil, nil))
	router.SetDailyBudget(budget)

	pProv, err := router.ProviderForAgent("planner")
	if err != nil {
		t.Fatalf("ProviderForAgent(planner): %v", err)
	}
	if got, err := drain(pProv.Stream(context.Background(), llm.CompletionRequest{})); err != nil || got != "planner-ok" {
		t.Fatalf("planner call = (%q, %v)", got, err)
	}

	// Daily cap (500) is now exhausted (550 used); worker must be blocked immediately.
	wProv, err := router.ProviderForAgent("worker")
	if err != nil {
		t.Fatalf("ProviderForAgent(worker): %v", err)
	}
	if _, err := drain(wProv.Stream(context.Background(), llm.CompletionRequest{})); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("worker after daily cap = %v, want ErrDailyBudgetExceeded", err)
	}
	if worker.calls != 0 {
		t.Fatalf("worker called %d times after daily cap, want 0", worker.calls)
	}
}
