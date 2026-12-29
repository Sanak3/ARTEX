package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	actool "github.com/Autumn-27/norma/tool"
)

func TestFindingWorkflowSharedAssemblyAndSwitch(t *testing.T) {
	oldPolicy, oldResolve, oldAugment := FindingTrafficBindingEnabled(), ToolResolve(), ToolAugment()
	t.Cleanup(func() {
		SetFindingTrafficBindingEnabled(oldPolicy)
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
	})
	SetToolAugment(nil)
	on := false
	SetFindingTrafficBindingEnabled(func() bool { return on })
	ts := NewToolSet(nil, "fixture")
	SetToolResolve(func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		out := make([]actool.CoreTool, len(base))
		for i, tool := range base {
			out[i] = DecorateTool(tool, "CUSTOM DESCRIPTION", tool.InputSchema())
		}
		return out
	})
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "custom-agent"} {
		for _, enabled := range []bool{false, true, false} {
			on = enabled
			out, def, cleanup := AugmentTools(t.Context(), role, []actool.CoreTool{ts.addFinding(), ts.addHint()})
			cleanup()
			system, _ := deferredSystem("USER CUSTOM PROMPT", def)
			if !strings.HasPrefix(system[0], "USER CUSTOM PROMPT") {
				t.Fatal("custom prompt replaced")
			}
			if strings.Contains(system[0], "traffic_refs") != on {
				t.Fatalf("%s: guidance ignored switch: %v", role, on)
			}
			if !on {
				// The switch strips the tool and the schema, so the tool descriptions
				// must say so: otherwise the agent chases bind_finding_traffic, which
				// is not in its toolset, and burns turns on it.
				if def.FindingGuidance != "" {
					t.Fatalf("%s: disabled deployment must keep the standing guidance empty, got %q", role, def.FindingGuidance)
				}
				noted := false
				for _, tool := range out {
					if !strings.Contains(tool.Description(), "automatic traffic binding is OFF") {
						continue
					}
					noted = true
					// The tool that carries traffic parameters is the one whose
					// schema lost them, so it must name the absent tool.
					if tool.Name() == "report_finding" && !strings.Contains(tool.Description(), "bind_finding_traffic") {
						t.Fatalf("%s: report_finding note must name the absent tool", role)
					}
				}
				if !noted {
					t.Fatalf("%s: disabled deployment must state on the tools that binding is off", role)
				}
			}
			if on && (!strings.Contains(system[0], "TCP") || !strings.Contains(system[0], "evidence_hint_id")) {
				t.Fatal("missing optional/handoff contract")
			}
			for _, tool := range out {
				if !strings.HasPrefix(tool.Description(), "CUSTOM DESCRIPTION") {
					t.Fatal("custom description replaced")
				}
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				json.Unmarshal(raw, &schema)
				props := schema["properties"].(map[string]any)
				if (props["traffic_refs"] != nil) != on {
					t.Fatalf("%s: binding schema ignored switch", role)
				}
				if tool.Name() == "add_hint" {
					nested := props["hints"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
					if (nested["traffic_refs"] != nil) != on {
						t.Fatal("nested hint schema ignored switch")
					}
				}
			}
		}
	}
	on = true
	SetToolResolve(func(context.Context, string, []actool.CoreTool) []actool.CoreTool { return nil })
	out, def, cleanup := AugmentTools(t.Context(), "planner", []actool.CoreTool{ts.addFinding()})
	defer cleanup()
	if len(out) != 0 || def.FindingGuidance != "" {
		t.Fatal("reintroduced disabled tool or its guidance")
	}
}

func TestFindingWorkflowToolsTrafficCaptureOffNotice(t *testing.T) {
	oldPolicy, oldCapture, oldResolve, oldAugment := FindingTrafficBindingEnabled(), TrafficCaptureEnabled(), ToolResolve(), ToolAugment()
	t.Cleanup(func() {
		SetFindingTrafficBindingEnabled(oldPolicy)
		SetTrafficCaptureEnabled(oldCapture)
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)
	ts := NewToolSet(nil, "fixture")
	base := []actool.CoreTool{ts.proveGoal(), ts.addFinding(), ts.addHint()}

	for _, binding := range []bool{false, true} {
		SetFindingTrafficBindingEnabled(func() bool { return binding })

		calls := 0
		SetTrafficCaptureEnabled(func() bool {
			calls++
			return false
		})
		outOff, _, clOff := AugmentTools(t.Context(), "planner", base)
		clOff()
		if calls != 1 {
			t.Fatalf("binding=%v: capture hook called %d times for %d tools, want 1", binding, calls, len(base))
		}
		for _, tool := range outOff {
			desc := tool.Description()
			switch tool.Name() {
			case "prove_goal", "report_finding":
				if !strings.Contains(desc, "traffic capture is currently OFF") {
					t.Fatalf("binding=%v %s: expected capture-off notice in description, got %q", binding, tool.Name(), desc)
				}
			case "add_hint":
				if strings.Contains(desc, "traffic capture is currently OFF") {
					t.Fatalf("binding=%v add_hint: unexpected capture-off notice", binding)
				}
			}
		}

		SetTrafficCaptureEnabled(func() bool { return true })
		outOn, _, clOn := AugmentTools(t.Context(), "planner", base)
		clOn()
		for _, tool := range outOn {
			if strings.Contains(tool.Description(), "traffic capture is currently OFF") {
				t.Fatalf("binding=%v %s: unexpected capture-off notice when capture is ON", binding, tool.Name())
			}
		}
	}
}

func TestDiffIdentityRespectsReporterBindingSwitch(t *testing.T) {
	tool := actool.Build(actool.Spec{Name: "diff_identity"})
	old := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })
	for _, enabled := range []bool{false, true} {
		SetFindingTrafficBindingEnabled(func() bool { return enabled })
		tools, _ := findingWorkflowTools("reporter", []actool.CoreTool{tool})
		if (len(tools) == 1) != enabled {
			t.Fatalf("reporter diff tool visibility ignored binding switch %v", enabled)
		}
	}
}

type fakeEligibilityStore struct {
	nextNodeID int64
	statuses   map[int64]string
	reasons    map[int64]string
	nodes      map[int64]map[string]any
	edges      []struct {
		from int64
		rel  string
		to   int64
	}
}

func newFakeEligibilityStore() *fakeEligibilityStore {
	return &fakeEligibilityStore{
		nextNodeID: 100,
		statuses:   map[int64]string{},
		reasons:    map[int64]string{},
		nodes:      map[int64]map[string]any{},
	}
}

func (s *fakeEligibilityStore) UpdateFindingEligibility(findingID int64, status, reason string) error {
	s.statuses[findingID] = status
	s.reasons[findingID] = reason
	return nil
}

func (s *fakeEligibilityStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	s.nextNodeID++
	cp := map[string]any{"_kind": kind, "_state": state, "_origin": origin}
	for k, v := range payload {
		cp[k] = v
	}
	s.nodes[s.nextNodeID] = cp
	return s.nextNodeID, nil
}

func (s *fakeEligibilityStore) Link(fromID int64, rel string, toID int64) error {
	s.edges = append(s.edges, struct {
		from int64
		rel  string
		to   int64
	}{from: fromID, rel: rel, to: toID})
	return nil
}

func TestEvaluateFindingEligibility_WorkflowIntegration(t *testing.T) {
	store := newFakeEligibilityStore()

	// Case 1: exposed software version without exploit -> not_eligible, preserved as informational, yields edge.
	versionFinding := report.Finding{
		ID:                  11,
		Title:               "Exposed software version in Server header (Apache/2.4.57)",
		VulnClass:           "version_disclosure",
		Severity:            "low",
		Summary:             "HTTP response header exposes Apache/2.4.57 version string.",
		Evidence:            "HTTP/1.1 200 OK\nServer: Apache/2.4.57",
		AffectedHost:        "www.rijksoverheid.nl",
		CompanyScope:        "NCSC-NL",
		AllowedScopeDomains: []string{"rijksoverheid.nl"},
		PoELevel:            1,
	}
	dec1 := EvaluateFindingEligibility(versionFinding, 11, 501, "worker-1", store)
	if dec1.Eligible || dec1.CandidateForReport {
		t.Fatalf("exposed version must not be eligible: %+v", dec1)
	}
	if dec1.EligibilityStatus != report.EligibilityNotEligible {
		t.Fatalf("got status %q, want %q", dec1.EligibilityStatus, report.EligibilityNotEligible)
	}
	if dec1.EffectiveSeverity != "informational" {
		t.Fatalf("expected informational downgrade, got %q", dec1.EffectiveSeverity)
	}
	if dec1.GraphEdgeRel != db.RelYields {
		t.Fatalf("expected yields edge for informational finding, got %q", dec1.GraphEdgeRel)
	}
	if store.statuses[11] != report.EligibilityNotEligible || !strings.HasPrefix(store.reasons[11], report.ReasonExposedMetadataWithoutExploit) {
		t.Fatalf("persisted status=%q reason=%q", store.statuses[11], store.reasons[11])
	}
	if len(store.edges) != 1 || store.edges[0].from != 501 || store.edges[0].rel != db.RelYields || store.edges[0].to != dec1.DecisionNodeID {
		t.Fatalf("unexpected graph edges for ineligible finding: %+v", store.edges)
	}

	// Case 2: benign RCE PoC on in-scope Rijksoverheid endpoint -> eligible, proves edge.
	rceFinding := report.Finding{
		ID:                  12,
		Title:               "Remote Code Execution via command injection in report generator",
		VulnClass:           "rce",
		Severity:            "critical",
		Summary:             "Unauthenticated command injection executes benign `id` command on portal.rijksoverheid.nl.",
		Evidence:            "POST /api/export format=';id' -> uid=33(www-data) gid=33(www-data)",
		ProofOfConcept:      "curl -s -X POST https://portal.rijksoverheid.nl/api/export -d 'format=;id'",
		Impact:              "Unauthenticated remote code execution as www-data on a Rijksoverheid system.",
		AffectedHost:        "portal.rijksoverheid.nl",
		CompanyScope:        "NCSC-NL",
		AllowedScopeDomains: []string{"rijksoverheid.nl"},
		VerificationStatus:  "verified",
		RetestVerdict:       "reproduced",
		PoELevel:            4,
		TrafficCount:        2,
		ExploitDemonstrated: true,
	}
	dec2 := EvaluateFindingEligibility(rceFinding, 12, 502, "worker-1", store)
	if !dec2.Eligible || !dec2.CandidateForReport {
		t.Fatalf("benign RCE PoC in scope must be eligible: %+v", dec2)
	}
	if dec2.EligibilityStatus != report.EligibilityEligible {
		t.Fatalf("got status %q, want %q", dec2.EligibilityStatus, report.EligibilityEligible)
	}
	if dec2.GraphEdgeRel != db.RelProves {
		t.Fatalf("expected proves edge for eligible finding, got %q", dec2.GraphEdgeRel)
	}
	if store.statuses[12] != report.EligibilityEligible {
		t.Fatalf("persisted status=%q, want eligible", store.statuses[12])
	}
	if len(store.edges) != 2 || store.edges[1].from != 502 || store.edges[1].rel != db.RelProves || store.edges[1].to != dec2.DecisionNodeID {
		t.Fatalf("unexpected graph edges for eligible finding: %+v", store.edges)
	}
}

// TestFindingEligibilityOverride_DoesNotSkipQualityGate verifies that manually
// promoting a previously not_eligible finding via operator_override keeps the
// strict-vdp quality gate mandatory (ValidateNCSCReport still rejects missing
// PoC/traffic/impact until evidence is completed).
func TestFindingEligibilityOverride_DoesNotSkipQualityGate(t *testing.T) {
	store := newFakeEligibilityStore()
	f := report.Finding{
		ID:                  21,
		Title:               "Exposed software version with suspected chain",
		VulnClass:           "version_disclosure",
		Severity:            "low",
		Summary:             "Response header exposes legacy build.",
		Evidence:            "HTTP/1.1 200 OK\nServer: LegacyApp/1.0",
		AffectedHost:        "portal.rijksoverheid.nl",
		CompanyScope:        "NCSC-NL",
		AllowedScopeDomains: []string{"rijksoverheid.nl"},
		PoELevel:            1,
	}
	dec := EvaluateFindingEligibility(f, 21, 601, "worker-1", store)
	if dec.Eligible || store.statuses[21] != report.EligibilityNotEligible {
		t.Fatalf("expected initial not_eligible, got dec=%+v status=%q", dec, store.statuses[21])
	}

	// Simulate operator manual override promoting eligibility only (not quality_gate_status).
	if err := store.UpdateFindingEligibility(21, report.EligibilityEligible, "operator_override: confirmed exploit chain"); err != nil {
		t.Fatalf("UpdateFindingEligibility: %v", err)
	}

	// Next pass must still validate the report via ValidateNCSCReport: missing
	// verified status, traffic quotes, and impact must fail the quality gate.
	doc := report.BuildNCSCReport(&db.DBFinding{
		ID:                 21,
		Name:               f.Title,
		VulnClass:          "rce",
		Severity:           "high",
		Summary:            f.Summary,
		Evidence:           f.Evidence,
		VerificationStatus: "unverified",
		EligibilityStatus:  store.statuses[21],
		EligibilityReason:  store.reasons[21],
	}, report.NCSCReportOptions{AffectedHost: f.AffectedHost})
	val := report.ValidateNCSCReport(doc, report.StrictVDPRules{Version: "v2-ncsc-nl-cvd"})
	if val.Ready || len(val.FailureCodes) == 0 {
		t.Fatalf("manual eligibility override must not bypass ValidateNCSCReport, got %+v", val)
	}
}
