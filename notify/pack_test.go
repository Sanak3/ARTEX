package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPackItemCountAlwaysKeepsAtLeastOneItem(t *testing.T) {
	m := batchMsg(5)
	kept := packItemCount(m.Items, 10, 0, "", runeSize, func(it Item, idx int) string {
		return telegramBatchLine(it, idx+1, m.limits())
	})
	if kept != 1 {
		t.Fatalf("at least 1 item must be kept when budget is exhausted, got %d", kept)
	}
}

func TestTelegramPackingUsesRuneBudget(t *testing.T) {
	m := batchMsg(200)
	text, kept := telegramHTML(m)
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("body of %d characters exceeds the limit of %d", n, telegramTextLimit)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("only a part should fit, got %d", kept)
	}
	if !strings.Contains(text, "next message") {
		t.Fatalf("should state that more items are not included:\n%.300s", text)
	}
}

func TestWebhookAndEmailRenderAllBatchItems(t *testing.T) {
	m := batchMsg(7)
	body, err := renderWebhookBody("", m)
	if err != nil {
		t.Fatalf("renderWebhookBody failed: %v", err)
	}
	html := htmlBody(m, 0)
	for i := 1; i <= len(m.Items); i++ {
		name := "vuln" + itoa(i)
		if !strings.Contains(body, name) {
			t.Fatalf("webhook payload omitted item %s", name)
		}
		if !strings.Contains(html, name) {
			t.Fatalf("email HTML body omitted item %s", name)
		}
	}
}

// TestTelegramTitleHasNoMarkdownEscapes ensures unescaped titles do not gain
// markdown escape backslashes when rendered inside Telegram HTML.
func TestTelegramTitleHasNoMarkdownEscapes(t *testing.T) {
	m := Message{Items: []Item{{Severity: "high", Name: "alert(1) *important*"}}}
	text, _ := telegramHTML(m)
	if strings.Contains(text, `\(`) || strings.Contains(text, `\*`) {
		t.Fatalf("unexpected backslash escapes appeared in Telegram body:\n%s", text)
	}
}
