package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

// A config file that exists but is not valid JSON must fail loudly, not run with
// defaults (or report "no database config") as if the file were absent.
func TestMalformedConfigIsAnError(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	// What install.sh used to write for a password containing a double quote.
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"h","password":"a"b","dbname":"d"},"skill_dir":"/s"}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_SKILL_DIR", "")

	if _, _, err := PostgresDSN(); err == nil || !strings.Contains(err.Error(), "parse config file") {
		t.Fatalf("PostgresDSN: want a parse error, got %v", err)
	}
	if d, err := SkillDir(); err == nil {
		t.Fatalf("SkillDir: want a parse error, got dir %q", d)
	}
	if _, err := Load(); err == nil {
		t.Fatal("Load: want a parse error")
	}
}

func TestLLMRoutingConfigDefaultsAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	for _, k := range []string{
		"ARTEX_LLM_PROVIDER", "ARTEX_LLM_BASE_URL",
		"ARTEX_LLM_ORCHESTRATOR_PROVIDER", "ARTEX_LLM_ORCHESTRATOR_MODEL", "ARTEX_LLM_ORCHESTRATOR_BASE_URL",
		"ARTEX_LLM_CARBON_PROVIDER", "ARTEX_LLM_CARBON_MODEL", "ARTEX_LLM_CARBON_BASE_URL",
		"ARTEX_LLM_WORKER_PROVIDER", "ARTEX_LLM_WORKER_MODEL", "ARTEX_LLM_WORKER_BASE_URL",
		"ARTEX_LLM_NEON_MODEL", "ARTEX_LLM_HYDROGEN_MODEL",
	} {
		t.Setenv(k, "")
	}

	// Defaults when config file is absent: Carbon orchestrator, Neon worker.
	r, err := LLMRoutingConfig()
	if err != nil {
		t.Fatalf("default LLMRoutingConfig: %v", err)
	}
	if r.Orchestrator.Model != DefaultOrchestratorModel || r.Worker.Model != DefaultWorkerModel {
		t.Fatalf("defaults = %+v, want orchestrator=%q worker=%q", r, DefaultOrchestratorModel, DefaultWorkerModel)
	}

	// Config file overrides defaults.
	os.WriteFile(cfgPath, []byte(`{"llm_routing":{"orchestrator":{"provider":"openai","model":"carbon-v2"},"worker":{"provider":"openai","model":"hydrogen-v1"}}}`), 0o644)
	r, err = LLMRoutingConfig()
	if err != nil {
		t.Fatalf("from file: %v", err)
	}
	if r.Orchestrator.Model != "carbon-v2" || r.Worker.Model != "hydrogen-v1" {
		t.Fatalf("from file = %+v", r)
	}

	// Environment variables override config file.
	t.Setenv("ARTEX_LLM_CARBON_MODEL", "carbon-pro")
	t.Setenv("ARTEX_LLM_NEON_MODEL", "neon-fast")
	r, err = LLMRoutingConfig()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if r.Orchestrator.Model != "carbon-pro" || r.Worker.Model != "neon-fast" {
		t.Fatalf("from env = %+v", r)
	}
}

func TestLLMRoutingConfigGeminiProfilesAndDailyBudget(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	for _, k := range []string{
		"ARTEX_LLM_PROVIDER", "ARTEX_LLM_BASE_URL",
		"ARTEX_LLM_ORCHESTRATOR_PROVIDER", "ARTEX_LLM_ORCHESTRATOR_MODEL", "ARTEX_LLM_ORCHESTRATOR_BASE_URL",
		"ARTEX_LLM_CARBON_PROVIDER", "ARTEX_LLM_CARBON_MODEL", "ARTEX_LLM_CARBON_BASE_URL",
		"ARTEX_LLM_WORKER_PROVIDER", "ARTEX_LLM_WORKER_MODEL", "ARTEX_LLM_WORKER_BASE_URL",
		"ARTEX_LLM_NEON_MODEL", "ARTEX_LLM_HYDROGEN_MODEL",
		"ARTEX_GEMINI_PLANNER_MODEL", "ARTEX_GEMINI_WORKER_MODEL", "ARTEX_GEMINI_BASE_URL",
		"ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "ARTEX_LLM_DAILY_TOKEN_BUDGET",
	} {
		t.Setenv(k, "")
	}

	os.WriteFile(cfgPath, []byte(`{
		"llm_routing": {
			"orchestrator": {"name":"gemini-planner","provider":"gemini","model":"gemini-3.8-flash"},
			"worker": {"name":"gemini-worker","provider":"gemini","model":"gemini-3.8-flash"},
			"daily_token_budget": 2000000
		}
	}`), 0o644)

	r, err := LLMRoutingConfig()
	if err != nil {
		t.Fatalf("gemini config: %v", err)
	}
	if r.Orchestrator.Provider != "gemini" || r.Orchestrator.Name != "gemini-planner" || r.Orchestrator.BaseURL != DefaultGeminiBaseURL {
		t.Fatalf("orchestrator = %+v", r.Orchestrator)
	}
	if r.Worker.Provider != "gemini" || r.Worker.Name != "gemini-worker" || r.Worker.BaseURL != DefaultGeminiBaseURL {
		t.Fatalf("worker = %+v", r.Worker)
	}
	if r.DailyTokenBudget != 2000000 {
		t.Fatalf("daily_token_budget = %d, want 2000000", r.DailyTokenBudget)
	}

	// Env overrides for Gemini models and daily budget.
	t.Setenv("ARTEX_GEMINI_PLANNER_MODEL", "gemini-3.8-pro")
	t.Setenv("ARTEX_GEMINI_WORKER_MODEL", "gemini-3.8-flash-lite")
	t.Setenv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "750000")
	r, err = LLMRoutingConfig()
	if err != nil {
		t.Fatalf("gemini env override: %v", err)
	}
	if r.Orchestrator.Model != "gemini-3.8-pro" || r.Worker.Model != "gemini-3.8-flash-lite" || r.DailyTokenBudget != 750000 {
		t.Fatalf("env override = %+v", r)
	}
}
