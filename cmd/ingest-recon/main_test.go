package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDryRunDnsxAndHttpx(t *testing.T) {
	dir := t.TempDir()
	dnsxPath := filepath.Join(dir, "dnsx.jsonl")
	httpxPath := filepath.Join(dir, "httpx.jsonl")

	dnsxData := `{"host":"portal.rijksoverheid.nl","a":["145.220.1.5"],"cname":["edge.rijksoverheid.nl"],"status_code":"NOERROR"}` + "\n"
	httpxData := `{"url":"https://portal.rijksoverheid.nl","status_code":200,"title":"Rijksoverheid","tech":["Nginx"],"content_length":4096,"a":["145.220.1.5"]}` + "\n"

	if err := os.WriteFile(dnsxPath, []byte(dnsxData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(httpxPath, []byte(httpxData), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--dry-run", "--dnsx", dnsxPath, "--httpx", httpxPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exited %d: %s", code, stderr.String())
	}
	got := stdout.String()
	if !strings.Contains(got, "events=2") || !strings.Contains(got, "subdomain=2") || !strings.Contains(got, "service=1") {
		t.Fatalf("unexpected dry-run output: %q", got)
	}
}
