package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// NCSC submission lifecycle statuses stored in cvd_submissions.ncsc_status.
const (
	NCSCStatusSubmitted    = "submitted"
	NCSCStatusAcknowledged = "acknowledged"
	NCSCStatusInReview     = "in_review"
	NCSCStatusResolved     = "resolved"
	NCSCStatusNotEligible  = "not_eligible"
	NCSCStatusDuplicate    = "duplicate"
	NCSCStatusClosed       = "closed"
)

var (
	ErrInvalidSubmissionScope = errors.New("company_scope violates strict CVD scope policy")
	ErrInvalidNCSCStatus      = errors.New("invalid ncsc_status")
	ErrSubmissionNotFound     = errors.New("cvd submission not found")
	ErrSnapshotImmutable      = errors.New("report snapshot is immutable after submission")
)

// ValidNCSCStatus reports whether s is one of the allowed cvd_submissions.ncsc_status enum values.
func ValidNCSCStatus(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case NCSCStatusSubmitted,
		NCSCStatusAcknowledged,
		NCSCStatusInReview,
		NCSCStatusResolved,
		NCSCStatusNotEligible,
		NCSCStatusDuplicate,
		NCSCStatusClosed:
		return true
	default:
		return false
	}
}

// ValidateSubmissionScope enforces that companyScope is non-empty and matches
// strictScopeCompany when strict mode is enabled (e.g. ARTEX_STRICT_SCOPE_COMPANY=NCSC-NL).
func ValidateSubmissionScope(companyScope, strictScopeCompany string) error {
	scope := strings.TrimSpace(companyScope)
	strict := strings.TrimSpace(strictScopeCompany)
	if scope == "" {
		return fmt.Errorf("%w: company_scope is required", ErrInvalidSubmissionScope)
	}
	if strict != "" && !strings.EqualFold(scope, strict) {
		return fmt.Errorf("%w: got %q, must be %q in strict mode", ErrInvalidSubmissionScope, scope, strict)
	}
	return nil
}

// CVDSubmission represents one manually submitted NCSC-NL CVD report archived
// for the annual researcher dossier. ReportMarkdown and ReportJSON are
// immutable snapshots captured at submission time.
type CVDSubmission struct {
	ID                  string          `json:"id"`
	FindingID           int64           `json:"finding_id"`
	CompanyScope        string          `json:"company_scope"`
	ReportMarkdown      string          `json:"report_markdown"`
	ReportJSON          json.RawMessage `json:"report_json"`
	SubmittedAt         time.Time       `json:"submitted_at"`
	SubmissionChannel   string          `json:"submission_channel"`
	NCSCCaseID          *string         `json:"ncsc_case_id,omitempty"`
	NCSCStatus          string          `json:"ncsc_status"`
	NCSCResponseExcerpt *string         `json:"ncsc_response_excerpt,omitempty"`
	WallOfFameYear      *int            `json:"wall_of_fame_year,omitempty"`
	WallOfFameURL       *string         `json:"wall_of_fame_url,omitempty"`
	Notes               *string         `json:"notes,omitempty"`
	SubmittedBy         string          `json:"submitted_by,omitempty"`
	UpdatedBy           string          `json:"updated_by,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// CreateCVDSubmissionInput supplies the immutable report snapshot and operator
// metadata when registering a manual CVD submission.
type CreateCVDSubmissionInput struct {
	FindingID         int64
	CompanyScope      string
	ReportMarkdown    string
	ReportJSON        json.RawMessage
	SubmittedAt       time.Time
	SubmissionChannel string
	Notes             *string
	SubmittedBy       string
}

// UpdateCVDSubmissionInput updates mutable post-submission tracking fields
// (case ID, status, official response excerpt, Wall of Fame recognition, notes).
// ReportMarkdown and ReportJSON are intentionally omitted to enforce snapshot immutability.
type UpdateCVDSubmissionInput struct {
	NCSCCaseID          *string
	NCSCStatus          *string
	NCSCResponseExcerpt *string
	WallOfFameYear      *int
	WallOfFameURL       *string
	Notes               *string
	UpdatedBy           string
}

// CVDSubmissionFilter filters archived submissions for list and dossier export.
type CVDSubmissionFilter struct {
	NCSCStatus     string
	WallOfFameYear *int
	CompanyScope   string
	Year           *int
	FindingID      int64
}

// CVDSubmissionStore is implemented by *DB (PostgreSQL) and MemoryCVDSubmissionStore (tests).
type CVDSubmissionStore interface {
	CreateCVDSubmission(ctx context.Context, in CreateCVDSubmissionInput) (*CVDSubmission, error)
	GetCVDSubmission(ctx context.Context, id string) (*CVDSubmission, error)
	UpdateCVDSubmission(ctx context.Context, id string, in UpdateCVDSubmissionInput) (*CVDSubmission, error)
	ListCVDSubmissions(ctx context.Context, filter CVDSubmissionFilter) ([]*CVDSubmission, error)
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func prepareCreateCVDSubmission(in CreateCVDSubmissionInput, strictScope string) (*CVDSubmission, error) {
	if in.FindingID <= 0 {
		return nil, errors.New("finding_id must be positive")
	}
	if err := ValidateSubmissionScope(in.CompanyScope, strictScope); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.ReportMarkdown) == "" {
		return nil, errors.New("report_markdown snapshot is required")
	}
	if len(in.ReportJSON) == 0 || !json.Valid(in.ReportJSON) {
		return nil, errors.New("valid report_json snapshot is required")
	}
	id, err := newUUIDv4()
	if err != nil {
		return nil, fmt.Errorf("generate submission uuid: %w", err)
	}
	now := time.Now().UTC()
	submittedAt := in.SubmittedAt.UTC()
	if submittedAt.IsZero() {
		submittedAt = now
	}
	channel := strings.TrimSpace(in.SubmissionChannel)
	if channel == "" {
		channel = "ncsc-cvd-form"
	}
	return &CVDSubmission{
		ID:                id,
		FindingID:         in.FindingID,
		CompanyScope:      strings.TrimSpace(in.CompanyScope),
		ReportMarkdown:    in.ReportMarkdown,
		ReportJSON:        append(json.RawMessage(nil), in.ReportJSON...),
		SubmittedAt:       submittedAt,
		SubmissionChannel: channel,
		NCSCStatus:        NCSCStatusSubmitted,
		Notes:             cloneStrPtr(in.Notes),
		SubmittedBy:       strings.TrimSpace(in.SubmittedBy),
		UpdatedBy:         strings.TrimSpace(in.SubmittedBy),
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

// CreateCVDSubmission inserts an immutable submission snapshot into PostgreSQL.
func (d *DB) CreateCVDSubmission(ctx context.Context, in CreateCVDSubmissionInput) (*CVDSubmission, error) {
	sub, err := prepareCreateCVDSubmission(in, strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY")))
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err = d.ExecContext(ctx, `
		INSERT INTO cvd_submissions (
			id, finding_id, company_scope, report_markdown, report_json,
			submitted_at, submission_channel, ncsc_status, notes,
			submitted_by, updated_by, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,$12,$13)`,
		sub.ID, sub.FindingID, sub.CompanyScope, sub.ReportMarkdown, string(sub.ReportJSON),
		sub.SubmittedAt, sub.SubmissionChannel, sub.NCSCStatus, sub.Notes,
		sub.SubmittedBy, sub.UpdatedBy, sub.CreatedAt, sub.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return sub, nil
}

// GetCVDSubmission retrieves one archived CVD submission by UUID.
func (d *DB) GetCVDSubmission(ctx context.Context, id string) (*CVDSubmission, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	row := d.QueryRowContext(ctx, `
		SELECT id::text, finding_id, company_scope, report_markdown, report_json::text,
		       submitted_at, submission_channel, ncsc_case_id, ncsc_status,
		       ncsc_response_excerpt, wall_of_fame_year, wall_of_fame_url,
		       notes, submitted_by, updated_by, created_at, updated_at
		FROM cvd_submissions
		WHERE id = $1::uuid`, strings.TrimSpace(id))
	sub, err := scanCVDSubmission(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSubmissionNotFound
	}
	return sub, err
}

// UpdateCVDSubmission updates mutable tracking metadata (case ID, status,
// official response excerpt, Wall of Fame fields, notes) without ever altering
// the immutable report_markdown / report_json snapshot.
func (d *DB) UpdateCVDSubmission(ctx context.Context, id string, in UpdateCVDSubmissionInput) (*CVDSubmission, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if in.NCSCStatus != nil && !ValidNCSCStatus(*in.NCSCStatus) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidNCSCStatus, *in.NCSCStatus)
	}
	sets := []string{"updated_at = $1"}
	args := []any{time.Now().UTC()}
	add := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if in.NCSCCaseID != nil {
		add("ncsc_case_id", strings.TrimSpace(*in.NCSCCaseID))
	}
	if in.NCSCStatus != nil {
		add("ncsc_status", strings.ToLower(strings.TrimSpace(*in.NCSCStatus)))
	}
	if in.NCSCResponseExcerpt != nil {
		add("ncsc_response_excerpt", *in.NCSCResponseExcerpt)
	}
	if in.WallOfFameYear != nil {
		add("wall_of_fame_year", *in.WallOfFameYear)
	}
	if in.WallOfFameURL != nil {
		add("wall_of_fame_url", strings.TrimSpace(*in.WallOfFameURL))
	}
	if in.Notes != nil {
		add("notes", *in.Notes)
	}
	if u := strings.TrimSpace(in.UpdatedBy); u != "" {
		add("updated_by", u)
	}

	args = append(args, strings.TrimSpace(id))
	q := fmt.Sprintf(`
		UPDATE cvd_submissions
		SET %s
		WHERE id = $%d::uuid
		RETURNING id::text, finding_id, company_scope, report_markdown, report_json::text,
		          submitted_at, submission_channel, ncsc_case_id, ncsc_status,
		          ncsc_response_excerpt, wall_of_fame_year, wall_of_fame_url,
		          notes, submitted_by, updated_by, created_at, updated_at`,
		strings.Join(sets, ", "), len(args))
	sub, err := scanCVDSubmission(d.QueryRowContext(ctx, q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSubmissionNotFound
	}
	return sub, err
}

// ListCVDSubmissions lists archived submissions matching filter, ordered newest first.
func (d *DB) ListCVDSubmissions(ctx context.Context, filter CVDSubmissionFilter) ([]*CVDSubmission, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var conds []string
	var args []any
	if s := strings.ToLower(strings.TrimSpace(filter.NCSCStatus)); s != "" {
		if !ValidNCSCStatus(s) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidNCSCStatus, s)
		}
		args = append(args, s)
		conds = append(conds, fmt.Sprintf("ncsc_status = $%d", len(args)))
	}
	if filter.WallOfFameYear != nil {
		args = append(args, *filter.WallOfFameYear)
		conds = append(conds, fmt.Sprintf("wall_of_fame_year = $%d", len(args)))
	}
	if cs := strings.TrimSpace(filter.CompanyScope); cs != "" {
		args = append(args, cs)
		conds = append(conds, fmt.Sprintf("lower(company_scope) = lower($%d)", len(args)))
	}
	if filter.FindingID > 0 {
		args = append(args, filter.FindingID)
		conds = append(conds, fmt.Sprintf("finding_id = $%d", len(args)))
	}
	if filter.Year != nil {
		args = append(args, *filter.Year)
		conds = append(conds, fmt.Sprintf("(EXTRACT(YEAR FROM submitted_at AT TIME ZONE 'UTC')::int = $%d OR wall_of_fame_year = $%d)", len(args), len(args)))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := d.QueryContext(ctx, `
		SELECT id::text, finding_id, company_scope, report_markdown, report_json::text,
		       submitted_at, submission_channel, ncsc_case_id, ncsc_status,
		       ncsc_response_excerpt, wall_of_fame_year, wall_of_fame_url,
		       notes, submitted_by, updated_by, created_at, updated_at
		FROM cvd_submissions`+where+`
		ORDER BY submitted_at DESC, created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*CVDSubmission
	for rows.Next() {
		sub, err := scanCVDSubmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func scanCVDSubmission(s interface{ Scan(...any) error }) (*CVDSubmission, error) {
	var (
		sub        CVDSubmission
		reportJSON string
		caseID     sql.NullString
		excerpt    sql.NullString
		wofYear    sql.NullInt64
		wofURL     sql.NullString
		notes      sql.NullString
	)
	if err := s.Scan(
		&sub.ID, &sub.FindingID, &sub.CompanyScope, &sub.ReportMarkdown, &reportJSON,
		&sub.SubmittedAt, &sub.SubmissionChannel, &caseID, &sub.NCSCStatus,
		&excerpt, &wofYear, &wofURL,
		&notes, &sub.SubmittedBy, &sub.UpdatedBy, &sub.CreatedAt, &sub.UpdatedAt,
	); err != nil {
		return nil, err
	}
	sub.ReportJSON = json.RawMessage(reportJSON)
	if caseID.Valid {
		v := caseID.String
		sub.NCSCCaseID = &v
	}
	if excerpt.Valid {
		v := excerpt.String
		sub.NCSCResponseExcerpt = &v
	}
	if wofYear.Valid {
		v := int(wofYear.Int64)
		sub.WallOfFameYear = &v
	}
	if wofURL.Valid {
		v := wofURL.String
		sub.WallOfFameURL = &v
	}
	if notes.Valid {
		v := notes.String
		sub.Notes = &v
	}
	return &sub, nil
}

// MemoryCVDSubmissionStore is an in-memory CVDSubmissionStore used by unit and
// HTTP handler tests when PostgreSQL is not running locally. It enforces the
// exact same validation, strict scope check, status enum, and snapshot
// immutability semantics as the PostgreSQL implementation.
type MemoryCVDSubmissionStore struct {
	mu          sync.RWMutex
	strictScope string
	items       map[string]*CVDSubmission
}

// NewMemoryCVDSubmissionStore creates an empty in-memory submission store.
// When strictScope is non-empty (or ARTEX_STRICT_SCOPE_COMPANY is set), only
// submissions matching that company_scope are accepted.
func NewMemoryCVDSubmissionStore(strictScope string) *MemoryCVDSubmissionStore {
	return &MemoryCVDSubmissionStore{
		strictScope: strings.TrimSpace(strictScope),
		items:       make(map[string]*CVDSubmission),
	}
}

func (m *MemoryCVDSubmissionStore) effectiveStrictScope() string {
	if m.strictScope != "" {
		return m.strictScope
	}
	return strings.TrimSpace(os.Getenv("ARTEX_STRICT_SCOPE_COMPANY"))
}

func (m *MemoryCVDSubmissionStore) CreateCVDSubmission(_ context.Context, in CreateCVDSubmissionInput) (*CVDSubmission, error) {
	sub, err := prepareCreateCVDSubmission(in, m.effectiveStrictScope())
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[sub.ID] = cloneCVDSubmission(sub)
	return cloneCVDSubmission(sub), nil
}

func (m *MemoryCVDSubmissionStore) GetCVDSubmission(_ context.Context, id string) (*CVDSubmission, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sub, ok := m.items[strings.TrimSpace(id)]
	if !ok {
		return nil, ErrSubmissionNotFound
	}
	return cloneCVDSubmission(sub), nil
}

func (m *MemoryCVDSubmissionStore) UpdateCVDSubmission(_ context.Context, id string, in UpdateCVDSubmissionInput) (*CVDSubmission, error) {
	if in.NCSCStatus != nil && !ValidNCSCStatus(*in.NCSCStatus) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidNCSCStatus, *in.NCSCStatus)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sub, ok := m.items[strings.TrimSpace(id)]
	if !ok {
		return nil, ErrSubmissionNotFound
	}
	if in.NCSCCaseID != nil {
		v := strings.TrimSpace(*in.NCSCCaseID)
		sub.NCSCCaseID = &v
	}
	if in.NCSCStatus != nil {
		sub.NCSCStatus = strings.ToLower(strings.TrimSpace(*in.NCSCStatus))
	}
	if in.NCSCResponseExcerpt != nil {
		v := *in.NCSCResponseExcerpt
		sub.NCSCResponseExcerpt = &v
	}
	if in.WallOfFameYear != nil {
		v := *in.WallOfFameYear
		sub.WallOfFameYear = &v
	}
	if in.WallOfFameURL != nil {
		v := strings.TrimSpace(*in.WallOfFameURL)
		sub.WallOfFameURL = &v
	}
	if in.Notes != nil {
		v := *in.Notes
		sub.Notes = &v
	}
	if u := strings.TrimSpace(in.UpdatedBy); u != "" {
		sub.UpdatedBy = u
	}
	sub.UpdatedAt = time.Now().UTC()
	return cloneCVDSubmission(sub), nil
}

func (m *MemoryCVDSubmissionStore) ListCVDSubmissions(_ context.Context, filter CVDSubmissionFilter) ([]*CVDSubmission, error) {
	if s := strings.ToLower(strings.TrimSpace(filter.NCSCStatus)); s != "" && !ValidNCSCStatus(s) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidNCSCStatus, s)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*CVDSubmission
	for _, sub := range m.items {
		if filter.NCSCStatus != "" && !strings.EqualFold(sub.NCSCStatus, strings.TrimSpace(filter.NCSCStatus)) {
			continue
		}
		if filter.WallOfFameYear != nil {
			if sub.WallOfFameYear == nil || *sub.WallOfFameYear != *filter.WallOfFameYear {
				continue
			}
		}
		if filter.CompanyScope != "" && !strings.EqualFold(sub.CompanyScope, strings.TrimSpace(filter.CompanyScope)) {
			continue
		}
		if filter.FindingID > 0 && sub.FindingID != filter.FindingID {
			continue
		}
		if filter.Year != nil {
			y := *filter.Year
			matchSub := sub.SubmittedAt.UTC().Year() == y
			matchWof := sub.WallOfFameYear != nil && *sub.WallOfFameYear == y
			if !matchSub && !matchWof {
				continue
			}
		}
		out = append(out, cloneCVDSubmission(sub))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].SubmittedAt.Equal(out[j].SubmittedAt) {
			return out[i].SubmittedAt.After(out[j].SubmittedAt)
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func cloneStrPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func cloneIntPtr(n *int) *int {
	if n == nil {
		return nil
	}
	v := *n
	return &v
}

func cloneCVDSubmission(s *CVDSubmission) *CVDSubmission {
	if s == nil {
		return nil
	}
	cp := *s
	cp.ReportJSON = append(json.RawMessage(nil), s.ReportJSON...)
	cp.NCSCCaseID = cloneStrPtr(s.NCSCCaseID)
	cp.NCSCResponseExcerpt = cloneStrPtr(s.NCSCResponseExcerpt)
	cp.WallOfFameYear = cloneIntPtr(s.WallOfFameYear)
	cp.WallOfFameURL = cloneStrPtr(s.WallOfFameURL)
	cp.Notes = cloneStrPtr(s.Notes)
	return &cp
}
