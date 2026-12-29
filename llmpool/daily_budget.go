package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// DefaultGeminiDailyTokenBudget is the recommended daily token budget for 24/7
// Gemini CVD operation when configured via config.json or .env.
const DefaultGeminiDailyTokenBudget int64 = 2_000_000

// ErrDailyBudgetExceeded is returned when the daily LLM token budget has been
// exhausted for the current UTC day. It is non-failover: callers pause until
// the next UTC day (or operator increase) rather than spilling across tiers.
var ErrDailyBudgetExceeded = errors.New("llmpool: daily token budget exceeded")

// DailyTokenBudget enforces a thread-safe UTC-day token cap across LLM calls.
// Limit <= 0 means unlimited.
type DailyTokenBudget struct {
	limit int64
	now   func() time.Time

	mu   sync.Mutex
	day  string // YYYY-MM-DD (UTC)
	used int64
}

// NewDailyTokenBudget builds a DailyTokenBudget with the given UTC-day token
// limit. Returns nil when limit <= 0 (unlimited).
func NewDailyTokenBudget(limit int64) *DailyTokenBudget {
	if limit <= 0 {
		return nil
	}
	return newDailyTokenBudgetWithClock(limit, time.Now)
}

func newDailyTokenBudgetWithClock(limit int64, now func() time.Time) *DailyTokenBudget {
	if limit <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &DailyTokenBudget{
		limit: limit,
		now:   now,
		day:   now().UTC().Format("2006-01-02"),
	}
}

// DailyBudgetFromEnv parses ARTEX_GEMINI_DAILY_TOKEN_BUDGET (falling back to
// ARTEX_LLM_DAILY_TOKEN_BUDGET). Returns 0 (unlimited) when unset, "0", "off",
// or "unlimited".
func DailyBudgetFromEnv() int64 {
	for _, key := range []string{"ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "ARTEX_LLM_DAILY_TOKEN_BUDGET"} {
		raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if raw == "" {
			continue
		}
		if raw == "0" || raw == "off" || raw == "unlimited" || raw == "false" {
			return 0
		}
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func (b *DailyTokenBudget) rolloverLocked() {
	today := b.now().UTC().Format("2006-01-02")
	if b.day != today {
		b.day = today
		b.used = 0
	}
}

// Limit returns the configured daily token cap (0 if nil).
func (b *DailyTokenBudget) Limit() int64 {
	if b == nil {
		return 0
	}
	return b.limit
}

// Used returns tokens consumed during the current UTC day.
func (b *DailyTokenBudget) Used() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rolloverLocked()
	return b.used
}

// Remaining returns tokens left in the current UTC day (never negative).
func (b *DailyTokenBudget) Remaining() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rolloverLocked()
	if b.used >= b.limit {
		return 0
	}
	return b.limit - b.used
}

// Check returns nil when daily budget remains, or an error wrapping
// ErrDailyBudgetExceeded when exhausted.
func (b *DailyTokenBudget) Check() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rolloverLocked()
	if b.used >= b.limit {
		return fmt.Errorf("%w: used %d of %d tokens for UTC day %s", ErrDailyBudgetExceeded, b.used, b.limit, b.day)
	}
	return nil
}

// Record adds u's input+output tokens to the current UTC day's spend.
func (b *DailyTokenBudget) Record(u llm.Usage) {
	if b == nil {
		return
	}
	delta := int64(u.InputTokens + u.OutputTokens)
	if delta <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rolloverLocked()
	b.used += delta
}

// Wrap returns an llm.Provider that checks b before each request and records
// token usage upon completion. If b or p is nil, p is returned unchanged.
func (b *DailyTokenBudget) Wrap(p llm.Provider) llm.Provider {
	if b == nil || p == nil {
		return p
	}
	return &dailyBudgetProvider{inner: p, budget: b}
}

type dailyBudgetProvider struct {
	inner  llm.Provider
	budget *DailyTokenBudget
}

func (d *dailyBudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if err := d.budget.Check(); err != nil {
		return func(yield func(llm.StreamEvent, error) bool) {
			yield(llm.StreamEvent{}, err)
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		var usage llm.Usage
		defer func() { d.budget.Record(usage) }()
		for ev, err := range d.inner.Stream(ctx, req) {
			if err == nil {
				switch ev.Type {
				case llm.SEMessageStart:
					usage.Add(ev.Usage)
				case llm.SEMessageDelta:
					usage.MergeEcho(ev.Usage)
				}
			}
			if !yield(ev, err) {
				return
			}
			if err != nil {
				return
			}
		}
	}
}

func (d *dailyBudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := d.budget.Check(); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, sr, usage, err := d.inner.Complete(ctx, req)
	d.budget.Record(usage)
	return msg, sr, usage, err
}
