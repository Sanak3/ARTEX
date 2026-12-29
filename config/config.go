// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// LLMRoleProfile configures the LLM provider/model bound to one logical role.
type LLMRoleProfile struct {
	Name          string `json:"name,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Model         string `json:"model,omitempty"`
	BaseURL       string `json:"base_url,omitempty"`
	CodeExecution bool   `json:"code_execution,omitempty"`
}

// LLMRouting separates high-reasoning orchestration (gemini-planner / Carbon:
// planner, orchestration, findings review) from execution/triage workers
// (gemini-worker / Neon / Hydrogen), and optionally caps daily token spend for
// unattended 24/7 operation.
type LLMRouting struct {
	Orchestrator     LLMRoleProfile `json:"orchestrator,omitempty"`
	Worker           LLMRoleProfile `json:"worker,omitempty"`
	DailyTokenBudget int64          `json:"daily_token_budget,omitempty"`
}

// Default role model IDs used when neither environment variables nor
// config.json override them.
const (
	DefaultOrchestratorModel  = "carbon"
	DefaultWorkerModel        = "neon"
	DefaultGeminiPlannerModel = "gemini-3.8-flash"
	DefaultGeminiWorkerModel  = "gemini-3.8-flash"
	DefaultGeminiBaseURL      = "https://generativelanguage.googleapis.com/v1beta/openai"
)

// Config is the on-disk config file shape.
type Config struct {
	Database   Database   `json:"database"`
	SkillDir   string     `json:"skill_dir"`
	LLMRouting LLMRouting `json:"llm_routing,omitempty"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// KeyDir holds jwt.key and secret.key: ARTEX_JWT_KEY_DIR (the Docker image points
// it at the /app/keys volume) or the base dir. Never the browsable data dir.
func KeyDir() string {
	dir := strings.TrimSpace(os.Getenv("ARTEX_JWT_KEY_DIR"))
	if dir == "" {
		dir = BaseDir()
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing file yields a zero Config (so
// callers fall back to defaults). A file that exists but cannot be read or parsed
// is an error: ignoring it would run with defaults the operator did not choose.
func Load() (Config, error) {
	var c Config
	path := Path()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read config file %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
	}
	return c, nil
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() (string, error) {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else {
		c, err := Load()
		if err != nil {
			return "", err
		}
		if v := strings.TrimSpace(c.SkillDir); v != "" {
			d = v
		} else {
			d = filepath.Join(BaseDir(), "skills")
		}
	}
	_ = os.MkdirAll(d, 0o755)
	return d, nil
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		return v, "environment variable ARTEX_PG_DSN", nil
	}
	c, err := Load()
	if err != nil {
		return "", "", err
	}
	db := c.Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "config file " + Path() + " (database fields)", nil
	}
	return "", "", fmt.Errorf("no database config found: the environment variable ARTEX_PG_DSN is not set, and config file %s provides no database (dsn or host/user/dbname). Create the config file or set the environment variable and retry", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// LLMRoutingConfig resolves the dual-tier LLM routing configuration with
// precedence: environment variables > config file (llm_routing) > built-in
// defaults (Carbon for orchestrator/planner/findings review; Neon for workers
// and initial triage).
func LLMRoutingConfig() (LLMRouting, error) {
	c, err := Load()
	if err != nil {
		return LLMRouting{}, err
	}
	r := c.LLMRouting

	firstEnv := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(os.Getenv(k)); v != "" {
				return v
			}
		}
		return ""
	}

	if v := firstEnv("ARTEX_LLM_ORCHESTRATOR_PROVIDER", "ARTEX_LLM_CARBON_PROVIDER", "ARTEX_LLM_PROVIDER"); v != "" {
		r.Orchestrator.Provider = v
	}
	if v := firstEnv("ARTEX_LLM_ORCHESTRATOR_MODEL", "ARTEX_GEMINI_PLANNER_MODEL", "ARTEX_LLM_CARBON_MODEL"); v != "" {
		r.Orchestrator.Model = v
	}
	if v := firstEnv("ARTEX_LLM_ORCHESTRATOR_BASE_URL", "ARTEX_GEMINI_BASE_URL", "ARTEX_LLM_CARBON_BASE_URL", "ARTEX_LLM_BASE_URL"); v != "" {
		r.Orchestrator.BaseURL = v
	}
	if strings.EqualFold(strings.TrimSpace(r.Orchestrator.Provider), "gemini") {
		if strings.TrimSpace(r.Orchestrator.Name) == "" {
			r.Orchestrator.Name = "gemini-planner"
		}
		if strings.TrimSpace(r.Orchestrator.Model) == "" {
			r.Orchestrator.Model = DefaultGeminiPlannerModel
		}
		if strings.TrimSpace(r.Orchestrator.BaseURL) == "" {
			r.Orchestrator.BaseURL = DefaultGeminiBaseURL
		}
	}
	if strings.TrimSpace(r.Orchestrator.Model) == "" {
		r.Orchestrator.Model = DefaultOrchestratorModel
	}

	if v := firstEnv("ARTEX_LLM_WORKER_PROVIDER", "ARTEX_LLM_PROVIDER"); v != "" {
		r.Worker.Provider = v
	}
	if v := firstEnv("ARTEX_LLM_WORKER_MODEL", "ARTEX_GEMINI_WORKER_MODEL", "ARTEX_LLM_NEON_MODEL", "ARTEX_LLM_HYDROGEN_MODEL"); v != "" {
		r.Worker.Model = v
	}
	if v := firstEnv("ARTEX_LLM_WORKER_BASE_URL", "ARTEX_GEMINI_BASE_URL", "ARTEX_LLM_BASE_URL"); v != "" {
		r.Worker.BaseURL = v
	}
	if strings.EqualFold(strings.TrimSpace(r.Worker.Provider), "gemini") {
		if strings.TrimSpace(r.Worker.Name) == "" {
			r.Worker.Name = "gemini-worker"
		}
		if strings.TrimSpace(r.Worker.Model) == "" {
			r.Worker.Model = DefaultGeminiWorkerModel
		}
		if strings.TrimSpace(r.Worker.BaseURL) == "" {
			r.Worker.BaseURL = DefaultGeminiBaseURL
		}
	}
	if strings.TrimSpace(r.Worker.Model) == "" {
		r.Worker.Model = DefaultWorkerModel
	}
	if v := firstEnv("ARTEX_GEMINI_DAILY_TOKEN_BUDGET", "ARTEX_LLM_DAILY_TOKEN_BUDGET"); v != "" {
		low := strings.ToLower(v)
		if low == "0" || low == "off" || low == "unlimited" || low == "false" {
			r.DailyTokenBudget = 0
		} else if n, parseErr := strconv.ParseInt(v, 10, 64); parseErr == nil && n > 0 {
			r.DailyTokenBudget = n
		}
	}
	if v := firstEnv("ARTEX_GEMINI_CODE_EXECUTION"); v != "" {
		on := strings.ToLower(v) == "1" || strings.ToLower(v) == "true" || strings.ToLower(v) == "on"
		r.Orchestrator.CodeExecution = on
		r.Worker.CodeExecution = on
	}
	return r, nil
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}
