package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func (s *Server) cvdSubmissionStore() db.CVDSubmissionStore {
	if s.cvdSubmissions != nil {
		return s.cvdSubmissions
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

func (s *Server) lookupCVDFinding(ctx context.Context, findingID int64) (*db.DBFinding, error) {
	if s.cvdFindingLookup != nil {
		return s.cvdFindingLookup(ctx, findingID)
	}
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	f, err := s.m.pg.GetFindingContext(ctx, findingID)
	if err != nil || f == nil {
		return f, err
	}
	if ft, err := s.m.pg.GetFindingTraffic(ctx, findingID); err == nil && ft != nil {
		f.TrafficBindings = ft.Bindings
	}
	return f, nil
}

// handleCreateCVDSubmission serves POST /api/cvd/submissions.
// It archives an immutable snapshot of a manual submission made by the human
// operator on the official NCSC-NL CVD form. ARTEX NEVER contacts NCSC-NL or
// performs automated submission.
func (s *Server) handleCreateCVDSubmission(w http.ResponseWriter, r *http.Request) {
	store := s.cvdSubmissionStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "submission store unavailable")
		return
	}

	var req struct {
		FindingID         int64   `json:"finding_id"`
		CompanyScope      string  `json:"company_scope"`
		SubmissionChannel string  `json:"submission_channel"`
		SubmittedAt       string  `json:"submitted_at"`
		Notes             *string `json:"notes"`
		Version           string  `json:"version"`
		Impact            string  `json:"impact"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.FindingID <= 0 {
		writeErr(w, http.StatusBadRequest, "finding_id is required")
		return
	}

	strictScope := strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY"))
	scope := strings.TrimSpace(req.CompanyScope)
	if scope == "" {
		if strictScope != "" {
			scope = strictScope
		} else {
			scope = "NCSC-NL"
		}
	}
	if err := db.ValidateSubmissionScope(scope, strictScope); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var submittedAt time.Time
	if raw := strings.TrimSpace(req.SubmittedAt); raw != "" {
		ts, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "submitted_at must be RFC3339")
			return
		}
		submittedAt = ts.UTC()
	} else {
		submittedAt = time.Now().UTC()
	}

	f, err := s.lookupCVDFinding(r.Context(), req.FindingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	if strings.EqualFold(strings.TrimSpace(f.EligibilityStatus), report.EligibilityNotEligible) {
		writeErr(w, http.StatusUnprocessableEntity, "cannot archive NCSC-NL submission for a finding marked not_eligible")
		return
	}
	if strings.EqualFold(strings.TrimSpace(f.QualityGateStatus), QualityGateNeedsRetestOrDocs) {
		writeErr(w, http.StatusUnprocessableEntity, "finding has not passed the CVD quality gate ("+f.QualityGateFailure+")")
		return
	}

	opt := reportOptionsFromFinding(f)
	if v := strings.TrimSpace(req.Version); v != "" {
		opt.AffectedSoftwareVersion = v
	}
	if imp := strings.TrimSpace(req.Impact); imp != "" {
		opt.Impact = imp
	}
	if s.m != nil && s.m.pg != nil && len(f.TrafficBindings) > 0 {
		bodies := map[int64]report.NCSCTrafficPair{}
		evStore := s.evidenceStore()
		const maxExcerpt = 4096
		for _, b := range f.TrafficBindings {
			var pair report.NCSCTrafficPair
			if rc, _, err := evStore.OpenBody(b.Snapshot, "request"); err == nil {
				if raw, err := io.ReadAll(io.LimitReader(rc, maxExcerpt)); err == nil {
					pair.RequestExcerpt = string(raw)
				}
				_ = rc.Close()
			}
			if rc, _, err := evStore.OpenBody(b.Snapshot, "response"); err == nil {
				if raw, err := io.ReadAll(io.LimitReader(rc, maxExcerpt)); err == nil {
					pair.ResponseExcerpt = string(raw)
				}
				_ = rc.Close()
			}
			bodies[b.ID] = pair
		}
		opt.TrafficBodies = bodies
	}
	opt.GeneratedAt = submittedAt

	doc := report.BuildNCSCReport(f, opt)
	// Defense-in-depth: guarantee auto-submit remains permanently disabled on archived snapshots.
	doc.ReviewRequired = true
	doc.AutoSubmitAllowed = false
	md := report.NCSCReportMarkdown(doc)
	rawJSON, err := report.NCSCReportJSON(doc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "marshal report snapshot: "+err.Error())
		return
	}

	operator := s.approver(r)
	sub, err := store.CreateCVDSubmission(r.Context(), db.CreateCVDSubmissionInput{
		FindingID:         f.ID,
		CompanyScope:      scope,
		ReportMarkdown:    md,
		ReportJSON:        rawJSON,
		SubmittedAt:       submittedAt,
		SubmissionChannel: req.SubmissionChannel,
		Notes:             req.Notes,
		SubmittedBy:       operator,
	})
	if err != nil {
		if errors.Is(err, db.ErrInvalidSubmissionScope) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, sub)
}

// handleUpdateCVDSubmission serves PATCH /api/cvd/submissions/{id}.
// Only post-submission tracking fields may be modified; report snapshots are immutable.
func (s *Server) handleUpdateCVDSubmission(w http.ResponseWriter, r *http.Request) {
	store := s.cvdSubmissionStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "submission store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "submission id is required")
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if _, hasMD := rawMap["report_markdown"]; hasMD {
		writeErr(w, http.StatusBadRequest, db.ErrSnapshotImmutable.Error())
		return
	}
	if _, hasJSON := rawMap["report_json"]; hasJSON {
		writeErr(w, http.StatusBadRequest, db.ErrSnapshotImmutable.Error())
		return
	}

	var req struct {
		NCSCCaseID          *string `json:"ncsc_case_id"`
		NCSCStatus          *string `json:"ncsc_status"`
		NCSCResponseExcerpt *string `json:"ncsc_response_excerpt"`
		WallOfFameYear      *int    `json:"wall_of_fame_year"`
		WallOfFameURL       *string `json:"wall_of_fame_url"`
		Notes               *string `json:"notes"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	if req.NCSCStatus != nil && !db.ValidNCSCStatus(*req.NCSCStatus) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid ncsc_status %q", *req.NCSCStatus))
		return
	}

	sub, err := store.UpdateCVDSubmission(r.Context(), id, db.UpdateCVDSubmissionInput{
		NCSCCaseID:          req.NCSCCaseID,
		NCSCStatus:          req.NCSCStatus,
		NCSCResponseExcerpt: req.NCSCResponseExcerpt,
		WallOfFameYear:      req.WallOfFameYear,
		WallOfFameURL:       req.WallOfFameURL,
		Notes:               req.Notes,
		UpdatedBy:           s.approver(r),
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrSubmissionNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		case errors.Is(err, db.ErrInvalidNCSCStatus):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, sub)
}

func parseCVDSubmissionFilter(r *http.Request) (db.CVDSubmissionFilter, error) {
	q := r.URL.Query()
	var filter db.CVDSubmissionFilter
	if st := strings.TrimSpace(q.Get("ncsc_status")); st != "" {
		if !db.ValidNCSCStatus(st) {
			return filter, fmt.Errorf("invalid ncsc_status %q", st)
		}
		filter.NCSCStatus = strings.ToLower(st)
	}
	if raw := strings.TrimSpace(q.Get("wall_of_fame_year")); raw != "" {
		y, err := strconv.Atoi(raw)
		if err != nil || y < 2000 || y > 2100 {
			return filter, fmt.Errorf("invalid wall_of_fame_year %q", raw)
		}
		filter.WallOfFameYear = &y
	}
	if raw := strings.TrimSpace(q.Get("year")); raw != "" {
		y, err := strconv.Atoi(raw)
		if err != nil || y < 2000 || y > 2100 {
			return filter, fmt.Errorf("invalid year %q", raw)
		}
		filter.Year = &y
	}
	if cs := strings.TrimSpace(q.Get("company_scope")); cs != "" {
		filter.CompanyScope = cs
	}
	return filter, nil
}

// handleListCVDSubmissions serves GET /api/cvd/submissions.
func (s *Server) handleListCVDSubmissions(w http.ResponseWriter, r *http.Request) {
	store := s.cvdSubmissionStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "submission store unavailable")
		return
	}
	filter, err := parseCVDSubmissionFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := store.ListCVDSubmissions(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []*db.CVDSubmission{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"submissions": items,
		"count":       len(items),
	})
}

// handleExportCVDSubmissions serves GET /api/cvd/submissions/export?format=md|json.
// Exports the annual NCSC-NL CVD researcher dossier (replacing the discontinued
// letter of recognition) with full report snapshots, NCSC case IDs, status,
// official response excerpts, and Wall of Fame links.
func (s *Server) handleExportCVDSubmissions(w http.ResponseWriter, r *http.Request) {
	store := s.cvdSubmissionStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "submission store unavailable")
		return
	}
	filter, err := parseCVDSubmissionFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := store.ListCVDSubmissions(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []*db.CVDSubmission{}
	}

	now := time.Now().UTC()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "md"
	}

	yearLabel := "all"
	if filter.Year != nil {
		yearLabel = strconv.Itoa(*filter.Year)
	} else if filter.WallOfFameYear != nil {
		yearLabel = strconv.Itoa(*filter.WallOfFameYear)
	}

	switch format {
	case "json":
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version":   "ncsc-nl-cvd-dossier-v1",
			"policy_reference": "NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid)",
			"generated_at":     now.Format(time.RFC3339),
			"year":             yearLabel,
			"company_scope":    filter.CompanyScope,
			"count":            len(items),
			"submissions":      items,
		})
	case "md", "markdown":
		md := renderCVDDossierMarkdown(items, yearLabel, filter.CompanyScope, now)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ncsc-nl-cvd-dossier-%s.md"`, yearLabel))
		_, _ = io.WriteString(w, md)
	default:
		writeErr(w, http.StatusBadRequest, "format must be md or json")
	}
}

func renderCVDDossierMarkdown(items []*db.CVDSubmission, yearLabel, scope string, generatedAt time.Time) string {
	var b strings.Builder
	scopeTitle := scope
	if scopeTitle == "" {
		scopeTitle = "NCSC-NL"
	}
	fmt.Fprintf(&b, "# NCSC-NL Coordinated Vulnerability Disclosure — Annual Dossier (%s)\n\n", yearLabel)
	fmt.Fprintf(&b, "- **Program / Scope**: %s (Rijksoverheid CVD)\n", scopeTitle)
	fmt.Fprintf(&b, "- **Generated At (UTC)**: %s\n", generatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Total Submissions**: %d\n\n", len(items))

	if len(items) == 0 {
		b.WriteString("_No CVD submissions archived for the selected filter._\n")
		return b.String()
	}

	b.WriteString("## Summary Table\n\n")
	b.WriteString("| # | Submission ID | Finding ID | NCSC Case ID | Status | Submitted At (UTC) | Channel | Wall of Fame |\n")
	b.WriteString("|---|---------------|------------|--------------|--------|--------------------|---------|--------------|\n")
	for i, s := range items {
		caseID := "—"
		if s.NCSCCaseID != nil && strings.TrimSpace(*s.NCSCCaseID) != "" {
			caseID = *s.NCSCCaseID
		}
		wof := "—"
		if s.WallOfFameYear != nil && s.WallOfFameURL != nil && strings.TrimSpace(*s.WallOfFameURL) != "" {
			wof = fmt.Sprintf("[%d](%s)", *s.WallOfFameYear, *s.WallOfFameURL)
		} else if s.WallOfFameYear != nil {
			wof = strconv.Itoa(*s.WallOfFameYear)
		} else if s.WallOfFameURL != nil && strings.TrimSpace(*s.WallOfFameURL) != "" {
			wof = *s.WallOfFameURL
		}
		fmt.Fprintf(&b, "| %d | `%s` | #%d | %s | `%s` | %s | %s | %s |\n",
			i+1, s.ID, s.FindingID, caseID, s.NCSCStatus,
			s.SubmittedAt.UTC().Format(time.RFC3339), s.SubmissionChannel, wof)
	}
	b.WriteString("\n---\n\n")

	for i, s := range items {
		caseLabel := "Pending NCSC Case ID"
		if s.NCSCCaseID != nil && strings.TrimSpace(*s.NCSCCaseID) != "" {
			caseLabel = *s.NCSCCaseID
		}
		fmt.Fprintf(&b, "## Submission %d — %s (Finding #%d)\n\n", i+1, caseLabel, s.FindingID)
		fmt.Fprintf(&b, "- **Submission ID**: `%s`\n", s.ID)
		fmt.Fprintf(&b, "- **Company Scope**: %s\n", s.CompanyScope)
		fmt.Fprintf(&b, "- **NCSC Case ID**: %s\n", caseLabel)
		fmt.Fprintf(&b, "- **NCSC Status**: `%s`\n", s.NCSCStatus)
		fmt.Fprintf(&b, "- **Submission Channel**: %s\n", s.SubmissionChannel)
		fmt.Fprintf(&b, "- **Submitted At (UTC)**: %s\n", s.SubmittedAt.UTC().Format(time.RFC3339))
		if s.SubmittedBy != "" {
			fmt.Fprintf(&b, "- **Submitted By**: %s\n", s.SubmittedBy)
		}
		if s.WallOfFameYear != nil {
			fmt.Fprintf(&b, "- **Wall of Fame Year**: %d\n", *s.WallOfFameYear)
		}
		if s.WallOfFameURL != nil && strings.TrimSpace(*s.WallOfFameURL) != "" {
			fmt.Fprintf(&b, "- **Wall of Fame URL**: %s\n", *s.WallOfFameURL)
		}
		if s.NCSCResponseExcerpt != nil && strings.TrimSpace(*s.NCSCResponseExcerpt) != "" {
			fmt.Fprintf(&b, "\n### Official NCSC Response Excerpt\n\n> %s\n", strings.ReplaceAll(strings.TrimSpace(*s.NCSCResponseExcerpt), "\n", "\n> "))
		}
		if s.Notes != nil && strings.TrimSpace(*s.Notes) != "" {
			fmt.Fprintf(&b, "\n### Operator Notes\n\n%s\n", strings.TrimSpace(*s.Notes))
		}
		b.WriteString("\n### Immutable Report Snapshot\n\n")
		b.WriteString(strings.TrimSpace(s.ReportMarkdown))
		b.WriteString("\n\n---\n\n")
	}
	return b.String()
}
