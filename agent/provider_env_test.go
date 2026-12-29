package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// ARTEX_LLM_PROVIDER is matched regardless of case and surrounding spaces. A
// miss used to fall through to anthropic: "Ollama" then sent ANTHROPIC_API_KEY
// to the Ollama base URL.
func TestFromEnvProviderIsCaseInsensitive(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	for _, tc := range []struct {
		env  string
		want llm.Format
		key  string
	}{
		{"Ollama", FormatOllama, ""},
		{" OLLAMA ", FormatOllama, ""},
		{"OpenAI", llm.FormatOpenAI, "sk-oai"},
		{"OpenAI-Responses", llm.FormatOpenAIResponses, "sk-oai"},
		{"Anthropic", llm.FormatAnthropic, "sk-ant-secret"},
	} {
		t.Setenv("ARTEX_LLM_PROVIDER", tc.env)
		c, ok := FromEnv()
		if !ok {
			t.Fatalf("%q: FromEnv returned ok=false", tc.env)
		}
		if c.Format != tc.want || c.APIKey != tc.key {
			t.Fatalf("%q: format=%v key=%q, want format=%v key=%q", tc.env, c.Format, c.APIKey, tc.want, tc.key)
		}
	}
}

func TestFromEnvForRoleRoutesCarbonAndWorkerModels(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-shared")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example/v1")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_ORCHESTRATOR_MODEL", "")
	t.Setenv("ARTEX_LLM_CARBON_MODEL", "carbon-orchestrator-id")
	t.Setenv("ARTEX_LLM_WORKER_MODEL", "")
	t.Setenv("ARTEX_LLM_NEON_MODEL", "neon-worker-id")
	t.Setenv("ARTEX_LLM_HYDROGEN_MODEL", "hydrogen-worker-id")

	// Planner, mainagent, goals, and reporter (findings review) must all get Carbon.
	for _, agentKey := range []string{"planner", "mainagent", "goals", "reporter", "finding_review"} {
		c, ok := FromEnvForRole(agentKey)
		if !ok {
			t.Fatalf("%s: FromEnvForRole returned ok=false", agentKey)
		}
		if c.Model != "carbon-orchestrator-id" || c.ThinkingType != "enabled" || c.ReasoningEffort != "high" {
			t.Fatalf("%s: got model=%q thinking=%q effort=%q, want Carbon orchestrator", agentKey, c.Model, c.ThinkingType, c.ReasoningEffort)
		}
	}

	// Execution workers and initial triage must get Neon (or Hydrogen when Neon unset), never Carbon.
	for _, agentKey := range []string{"worker", "worker-1", "triage", "initial_triage"} {
		c, ok := FromEnvForRole(agentKey)
		if !ok {
			t.Fatalf("%s: FromEnvForRole returned ok=false", agentKey)
		}
		if c.Model != "neon-worker-id" || c.ThinkingType != "disabled" {
			t.Fatalf("%s: got model=%q thinking=%q, want Neon worker", agentKey, c.Model, c.ThinkingType)
		}
	}

	// Hydrogen fallback when Neon is unset.
	t.Setenv("ARTEX_LLM_NEON_MODEL", "")
	c, ok := FromEnvForRole("worker")
	if !ok || c.Model != "hydrogen-worker-id" {
		t.Fatalf("worker hydrogen fallback: ok=%v model=%q", ok, c.Model)
	}
}

func TestFromEnvGeminiAndRoleRouting(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "gem-secret-key")
	t.Setenv("ARTEX_LLM_PROVIDER", "gemini")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_GEMINI_BASE_URL", "")
	t.Setenv("ARTEX_LLM_ORCHESTRATOR_MODEL", "")
	t.Setenv("ARTEX_LLM_WORKER_MODEL", "")
	t.Setenv("ARTEX_LLM_CARBON_MODEL", "")
	t.Setenv("ARTEX_LLM_NEON_MODEL", "")
	t.Setenv("ARTEX_LLM_HYDROGEN_MODEL", "")
	t.Setenv("ARTEX_GEMINI_PLANNER_MODEL", "gemini-3.8-pro")
	t.Setenv("ARTEX_GEMINI_WORKER_MODEL", "gemini-3.8-flash")

	// Global FromEnv resolves FormatGemini + Google AI OpenAI-compatible base URL.
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv(gemini) returned ok=false")
	}
	if c.Format != FormatGemini || c.Provider() != "gemini" || c.APIKey != "gem-secret-key" || c.BaseURL != DefaultGeminiBaseURL {
		t.Fatalf("FromEnv(gemini) = %+v", c)
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider(gemini) failed: %v", err)
	}

	// Role-based routing isolates gemini-planner vs gemini-worker.
	pCfg, ok := FromEnvForRole("planner")
	if !ok || pCfg.Format != FormatGemini || pCfg.Model != "gemini-3.8-pro" || pCfg.ThinkingType != "enabled" {
		t.Fatalf("FromEnvForRole(planner) = (%+v, %v)", pCfg, ok)
	}
	wCfg, ok := FromEnvForRole("worker")
	if !ok || wCfg.Format != FormatGemini || wCfg.Model != "gemini-3.8-flash" || wCfg.ThinkingType != "disabled" {
		t.Fatalf("FromEnvForRole(worker) = (%+v, %v)", wCfg, ok)
	}

	// ConfigFrom normalizes trailing /chat/completions and defaults BaseURL.
	uiCfg := ConfigFrom("Gemini", "gemini-3.8-flash", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "k", "")
	if uiCfg.Format != FormatGemini || uiCfg.BaseURL != DefaultGeminiBaseURL || uiCfg.Provider() != "gemini" {
		t.Fatalf("ConfigFrom(gemini) = %+v", uiCfg)
	}
}
