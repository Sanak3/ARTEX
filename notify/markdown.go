package notify

import "fmt"

// Shared message title and rendering limit constants consumed by the active
// channel adapters (webhook, telegram, email).

// DefaultMaxAssetsShown is the default maximum number of assets listed in a
// notification item (Limits.AssetsShown).
const DefaultMaxAssetsShown = 3

// DefaultMaxSummaryRunes is the default character limit for the item summary
// field (Limits.SummaryRunes).
const DefaultMaxSummaryRunes = 120

// markdownTitle returns the unescaped notification title shared across channel
// adapters (Telegram HTML, generic webhook JSON payload, and email subject).
// Output-specific escaping is applied by each adapter independently to avoid
// cross-format escaping artifacts.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vulnerability digest · %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Vulnerability notification"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}
