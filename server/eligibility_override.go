package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

const (
	operatorOverridePrefix = "operator_override:"
	maxOperatorNoteRunes   = 500
)

// cvdEligibilityOverrideStore abstracts persistence, graph linking, and scope
// lookup for PATCH /api/exploration/findings/{id}/eligibility so unit tests
// can exercise the full handler and RBAC without live PostgreSQL.
type cvdEligibilityOverrideStore interface {
	GetFindingForOverride(ctx context.Context, id int64) (*db.DBFinding, error)
	UpdateFindingEligibilityOverride(ctx context.Context, id int64, status, reason, updatedBy, nextQualityGateStatus string) (time.Time, error)
	RecordOverrideGraph(ctx context.Context, findingNodeID int64, rel string, payload map[string]any, state, origin string) (int64, error)
	FindingAllowedScopeDomains(ctx context.Context, companyName string) ([]string, error)
	AssetHostByID(ctx context.Context, assetID int64) string
}

type pgEligibilityOverrideStore struct {
	pg *db.DB
}

func (p pgEligibilityOverrideStore) GetFindingForOverride(ctx context.Context, id int64) (*db.DBFinding, error) {
	f, err := p.pg.GetFindingContext(ctx, id)
	if err != nil || f == nil {
		return f, err
	}
	if ft, err := p.pg.GetFindingTraffic(ctx, id); err == nil && ft != nil {
		f.TrafficBindings = ft.Bindings
	}
	return f, nil
}

func (p pgEligibilityOverrideStore) UpdateFindingEligibilityOverride(ctx context.Context, id int64, status, reason, updatedBy, nextQualityGateStatus string) (time.Time, error) {
	return p.pg.UpdateFindingEligibilityOverride(ctx, id, status, reason, updatedBy, nextQualityGateStatus)
}

func (p pgEligibilityOverrideStore) RecordOverrideGraph(ctx context.Context, findingNodeID int64, rel string, payload map[string]any, state, origin string) (int64, error) {
	return p.pg.RecordFindingEligibilityOverrideGraph(ctx, findingNodeID, rel, payload, state, origin)
}

func (p pgEligibilityOverrideStore) FindingAllowedScopeDomains(_ context.Context, companyName string) ([]string, error) {
	return p.pg.Companies().ListCompanyScopeDomains(companyName)
}

func (p pgEligibilityOverrideStore) AssetHostByID(_ context.Context, assetID int64) string {
	assets, err := p.pg.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(assets) == 0 || assets[0] == nil {
		return ""
	}
	return assetScopeHost(assets[0])
}

func (s *Server) eligibilityOverrideStore() cvdEligibilityOverrideStore {
	if s.cvdEligibilityOverride != nil {
		return s.cvdEligibilityOverride
	}
	if s.m != nil && s.m.pg != nil {
		return pgEligibilityOverrideStore{pg: s.m.pg}
	}
	return nil
}

type eligibilityOverrideRequest struct {
	EligibilityStatus string `json:"eligibility_status"`
	EligibilityReason string `json:"eligibility_reason"`
	OperatorNote      string `json:"operator_note"`
}

func decodeStrictEligibilityOverride(r io.Reader) (eligibilityOverrideRequest, error) {
	var req eligibilityOverrideRequest
	dec := json.NewDecoder(io.LimitReader(r, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, err
	}
	// Reject trailing tokens after the single JSON object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return req, errors.New("unexpected trailing data after JSON body")
	}
	return req, nil
}

// handleFindingEligibilityOverride serves PATCH /api/exploration/findings/{id}/eligibility.
//
// Allows an authenticated operator to manually promote a not_eligible finding to
// eligible (or downgrade an eligible finding to not_eligible) with mandatory
// operator_override justification and full audit trail.
//
// Security invariants:
//   - NEVER triggers an automated report or outbound NCSC network call.
//   - NEVER bypasses the CVD quality gate (ValidateNCSCReport remains mandatory
//     before ready_for_human_review).
//   - Rejects overrides on out-of-scope findings with HTTP 403 in strict mode
//     (ARTEX_STRICT_SCOPE_COMPANY=NCSC-NL).
func (s *Server) handleFindingEligibilityOverride(w http.ResponseWriter, r *http.Request) {
	store := s.eligibilityOverrideStore()
	if store == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}

	req, err := decodeStrictEligibilityOverride(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}

	toStatus := strings.ToLower(strings.TrimSpace(req.EligibilityStatus))
	if toStatus != report.EligibilityEligible && toStatus != report.EligibilityNotEligible {
		writeErr(w, http.StatusBadRequest, "eligibility_status must be 'eligible' or 'not_eligible'")
		return
	}

	reason := strings.TrimSpace(req.EligibilityReason)
	if !strings.HasPrefix(reason, operatorOverridePrefix) {
		writeErr(w, http.StatusBadRequest, "eligibility_reason must start with 'operator_override:'")
		return
	}
	if strings.TrimSpace(strings.TrimPrefix(reason, operatorOverridePrefix)) == "" {
		writeErr(w, http.StatusBadRequest, "eligibility_reason must include a justification after 'operator_override:'")
		return
	}

	note := strings.TrimSpace(req.OperatorNote)
	if utf8.RuneCountInString(note) > maxOperatorNoteRunes {
		writeErr(w, http.StatusBadRequest, "operator_note exceeds maximum length of 500 characters")
		return
	}

	f, err := store.GetFindingForOverride(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}

	// Strict scope enforcement: forbid operator override on out-of-scope findings.
	if strictCo := strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY")); strictCo != "" {
		if !s.findingInStrictScope(r.Context(), store, strictCo, f) {
			writeErr(w, http.StatusForbidden, "override forbidden: finding is outside strict company_scope "+strictCo)
			return
		}
	}

	now := time.Now().UTC()
	operator := s.approver(r)
	fromStatus := strings.TrimSpace(f.EligibilityStatus)

	// No-op when finding is already eligible AND ready_for_human_review:
	// do not mutate DB or create a redundant graph edge, only log audit event.
	if toStatus == report.EligibilityEligible &&
		strings.EqualFold(fromStatus, report.EligibilityEligible) &&
		strings.EqualFold(strings.TrimSpace(f.QualityGateStatus), QualityGateReadyForHumanReview) {
		slog.Info("cvd_finding_eligibility_override",
			"finding_id", f.ID,
			"from_status", fromStatus,
			"to_status", toStatus,
			"eligibility_reason", reason,
			"operator_note", note,
			"operator", operator,
			"noop", true,
			"timestamp", now.Format(time.RFC3339),
		)
		updatedAt := f.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = now
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"finding_id":          f.ID,
			"eligibility_status":  f.EligibilityStatus,
			"eligibility_reason":  f.EligibilityReason,
			"quality_gate_status": f.QualityGateStatus,
			"updated_at":          updatedAt.UTC().Format(time.RFC3339),
			"updated_by":          f.UpdatedBy,
			"operator_override":   true,
			"noop":                true,
		})
		return
	}

	// Determine next quality_gate_status WITHOUT ever skipping the quality gate:
	// - Promoting to eligible clears a prior not_eligible gate status so the
	//   cvd_scheduler runs EvaluateFindingQualityGate on its next pass.
	// - Downgrading to not_eligible immediately marks quality_gate_status = not_eligible
	//   so the finding cannot remain in the human review queue.
	nextQG := strings.TrimSpace(f.QualityGateStatus)
	if toStatus == report.EligibilityEligible {
		if strings.EqualFold(nextQG, QualityGateNotEligible) {
			nextQG = ""
		}
	} else {
		nextQG = QualityGateNotEligible
	}

	updatedAt, err := store.UpdateFindingEligibilityOverride(r.Context(), f.ID, toStatus, reason, operator, nextQG)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updatedAt.IsZero() {
		updatedAt = now
	}

	edgeRel := db.RelProves
	nodeState := "confirmed"
	if toStatus == report.EligibilityNotEligible {
		edgeRel = db.RelYields
		nodeState = "informational"
	}
	var decNodeID int64
	if f.NodeID != nil && *f.NodeID > 0 {
		payload := map[string]any{
			"kind":                 "ncsc_eligibility_decision",
			"finding_id":           f.ID,
			"finding_node_id":      *f.NodeID,
			"from_status":          fromStatus,
			"eligibility_status":   toStatus,
			"eligibility_reason":   reason,
			"operator_note":        note,
			"operator":             operator,
			"operator_override":    true,
			"candidate_for_report": toStatus == report.EligibilityEligible,
			"timestamp":            updatedAt.UTC().Format(time.RFC3339),
		}
		if nid, gerr := store.RecordOverrideGraph(r.Context(), *f.NodeID, edgeRel, payload, nodeState, operator); gerr != nil {
			slog.Warn("cvd_finding_eligibility_override_graph_failed", "finding_id", f.ID, "error", gerr)
		} else {
			decNodeID = nid
		}
	}

	if toStatus == report.EligibilityNotEligible {
		s.qualityGateTracker().Record(QualityGateDecision{
			FindingID:           f.ID,
			Status:              QualityGateNotEligible,
			Eligible:            false,
			EligibilityReason:   reason,
			ReadyForHumanReview: false,
		})
	}

	slog.Info("cvd_finding_eligibility_override",
		"finding_id", f.ID,
		"from_status", fromStatus,
		"to_status", toStatus,
		"eligibility_reason", reason,
		"operator_note", note,
		"operator", operator,
		"edge_rel", edgeRel,
		"decision_node_id", decNodeID,
		"noop", false,
		"timestamp", updatedAt.UTC().Format(time.RFC3339),
	)

	writeJSON(w, http.StatusOK, map[string]any{
		"finding_id":          f.ID,
		"eligibility_status":  toStatus,
		"eligibility_reason":  reason,
		"quality_gate_status": nextQG,
		"updated_at":          updatedAt.UTC().Format(time.RFC3339),
		"updated_by":          operator,
		"operator_override":   true,
		"graph_edge_rel":      edgeRel,
		"decision_node_id":    decNodeID,
	})
}

func (s *Server) findingInStrictScope(ctx context.Context, store cvdEligibilityOverrideStore, strictCompany string, f *db.DBFinding) bool {
	if f == nil {
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(f.EligibilityReason)), report.ReasonOutOfNCSCScope) {
		return false
	}
	allowed, err := store.FindingAllowedScopeDomains(ctx, strictCompany)
	if err != nil || len(allowed) == 0 {
		// Fail closed in strict mode when scope allowlist cannot be confirmed.
		return false
	}
	var host string
	for _, b := range f.TrafficBindings {
		if u, perr := url.Parse(b.Snapshot.URL); perr == nil && u.Hostname() != "" {
			host = u.Hostname()
			break
		}
	}
	if host == "" {
		for _, aid := range f.AssetIDs {
			if h := store.AssetHostByID(ctx, aid); h != "" {
				host = h
				break
			}
		}
	}
	if host == "" {
		return false
	}
	return db.DomainMatchesScope(host, allowed)
}
