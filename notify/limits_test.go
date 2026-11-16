package notify

import (
	"strings"
	"testing"
)

// This file covers the configurable render limits (Message.Limits). The summary
// length and the number of assets listed used to be the fixed constants 120 / 3;
// they now come from the caller, with 0 meaning "no truncation" and nil meaning
// "the old defaults".

// limitsItem returns an item whose summary (200 characters) and asset list (8)
// both exceed the defaults. It contains no markdown/HTML metacharacters, so
// every renderer emits the text verbatim and one set of assertions fits all.
func limitsItem() Item {
	assets := make([]string, 8)
	for i := range assets {
		assets[i] = "host" + itoa(i+1)
	}
	return Item{Severity: "high", Name: "title", Summary: strings.Repeat("Z", 200), Assets: assets}
}

// limitsRenderings returns the rendered body of each active channel family
// that enforces render limits.
func limitsRenderings(t *testing.T, m Message) map[string]string {
	t.Helper()
	tg, _ := telegramHTML(m)
	return map[string]string{
		"telegram": tg,
		"email":    htmlBody(m, 0),
	}
}

func TestMessageLimitsApplyToSinglePush(t *testing.T) {
	cases := []struct {
		name  string
		lim   *Limits
		must  []string
		wrong []string
	}{
		{
			name:  "unset keeps the 120 / 3 defaults",
			lim:   nil,
			must:  []string{strings.Repeat("Z", 119) + ellipsis, "host1, host2, host3 and 5 more"},
			wrong: []string{strings.Repeat("Z", 120), "host4"},
		},
		{
			name:  "zero means no truncation",
			lim:   &Limits{},
			must:  []string{strings.Repeat("Z", 200), "host7, host8"},
			wrong: []string{ellipsis, " more"},
		},
		{
			name:  "custom values",
			lim:   &Limits{SummaryRunes: 10, AssetsShown: 1},
			must:  []string{strings.Repeat("Z", 9) + ellipsis, "host1 and 7 more"},
			wrong: []string{strings.Repeat("Z", 10), "host2"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Message{Items: []Item{limitsItem()}, Limits: tc.lim}
			for channel, got := range limitsRenderings(t, m) {
				for _, want := range tc.must {
					if !strings.Contains(got, want) {
						t.Errorf("%s: missing %q:\n%s", channel, want, got)
					}
				}
				for _, bad := range tc.wrong {
					if strings.Contains(got, bad) {
						t.Errorf("%s: %q should not appear:\n%s", channel, bad, got)
					}
				}
			}
		})
	}
}

// TestMessageLimitsApplyToDigestAssets covers the digest lines, which list the
// assets too. The digest summary is not governed by Limits.SummaryRunes: it
// stays at its own fixed 60 characters (markdown and email), a digest being a
// list of one-liners.
func TestMessageLimitsApplyToDigestAssets(t *testing.T) {
	m := Message{Batch: true, Items: []Item{limitsItem()}}
	for channel, got := range limitsRenderings(t, m) {
		if !strings.Contains(got, "host1, host2, host3 and 5 more") {
			t.Errorf("%s: unset should keep 3 assets:\n%s", channel, got)
		}
	}
	m.Limits = &Limits{}
	for channel, got := range limitsRenderings(t, m) {
		if !strings.Contains(got, "host7, host8") || strings.Contains(got, " more") {
			t.Errorf("%s: 0 should list every asset:\n%s", channel, got)
		}
		if strings.Contains(got, strings.Repeat("Z", 60)) {
			t.Errorf("%s: the digest summary should stay within 60 characters:\n%s", channel, got)
		}
	}
}
