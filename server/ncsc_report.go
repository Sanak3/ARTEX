package server

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/report"
)

// handleFindingNCSCReport exports a single finding as a ready-to-review NCSC-NL
// CVD submission report in Markdown (default) or JSON (?format=json). It NEVER
// submits externally; the operator reviews and submits manually.
func (s *Server) handleFindingNCSCReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if ft, err := pg.GetFindingTraffic(r.Context(), id); err == nil && ft != nil {
		f.TrafficBindings = ft.Bindings
	}

	// Best-effort read of small verbatim HTTP excerpts from encrypted evidence store.
	bodies := map[int64]report.NCSCTrafficPair{}
	store := s.evidenceStore()
	const maxExcerpt = 4096
	for _, b := range f.TrafficBindings {
		var pair report.NCSCTrafficPair
		if rc, _, err := store.OpenBody(b.Snapshot, "request"); err == nil {
			if raw, err := io.ReadAll(io.LimitReader(rc, maxExcerpt)); err == nil {
				pair.RequestExcerpt = string(raw)
			}
			_ = rc.Close()
		}
		if rc, _, err := store.OpenBody(b.Snapshot, "response"); err == nil {
			if raw, err := io.ReadAll(io.LimitReader(rc, maxExcerpt)); err == nil {
				pair.ResponseExcerpt = string(raw)
			}
			_ = rc.Close()
		}
		bodies[b.ID] = pair
	}

	doc := report.BuildNCSCReport(f, report.NCSCReportOptions{
		AffectedSoftwareVersion: r.URL.Query().Get("version"),
		Impact:                  r.URL.Query().Get("impact"),
		TrafficBodies:           bodies,
		GeneratedAt:             time.Now().UTC(),
	})

	// Optional structural validation against strict-vdp.json when present next to workspace.
	var validation *report.NCSCValidationResult
	if rules, err := report.LoadStrictVDPRules(filepath.Join("scripts", "submission_review", "rules", "strict-vdp.json")); err == nil {
		v := report.ValidateNCSCReport(doc, rules)
		validation = &v
	}

	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "json":
		out := map[string]any{"report": doc}
		if validation != nil {
			out["validation"] = validation
		}
		writeJSON(w, 200, out)
	default:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="ncsc-finding-%d.md"`, f.ID))
		_, _ = io.WriteString(w, report.NCSCReportMarkdown(doc))
	}
}
