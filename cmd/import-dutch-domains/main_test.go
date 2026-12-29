package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseDomainStreamsNormalizesAndExtractsApex(t *testing.T) {
	inputA := `
# Dutch government security.txt verified domains
https://www.rijksoverheid.nl/.well-known/security.txt
http://OVERHEID.NL:8443/path?x=1 # inline comment
*.mijnoverheid.nl
belastingdienst.nl.
192.0.2.10
invalid_label!
not-a-tld
https://nl/only-tld
`
	inputB := `
digid.nl
portal.digid.nl/login
WWW.RIJKSOVERHEID.NL
`
	inv, err := parseDomainStreams(strings.NewReader(inputA), strings.NewReader(inputB))
	if err != nil {
		t.Fatalf("parseDomainStreams: %v", err)
	}
	wantApex := []string{"belastingdienst.nl", "digid.nl", "mijnoverheid.nl", "overheid.nl", "rijksoverheid.nl"}
	if !slices.Equal(inv.ApexDomains, wantApex) {
		t.Fatalf("ApexDomains = %v, want %v", inv.ApexDomains, wantApex)
	}
	wantSubs := []subdomainEntry{
		{Domain: "portal.digid.nl", RootDomain: "digid.nl"},
		{Domain: "www.rijksoverheid.nl", RootDomain: "rijksoverheid.nl"},
	}
	if !slices.Equal(inv.Subdomains, wantSubs) {
		t.Fatalf("Subdomains = %+v, want %+v", inv.Subdomains, wantSubs)
	}
	if inv.Skipped != 4 {
		t.Fatalf("Skipped = %d, want 4", inv.Skipped)
	}
}

func TestRunGeneratesIdempotentSQLFile(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "domains 4 real")
	outPath := filepath.Join(dir, "seed.sql")
	if err := os.WriteFile(inPath, []byte("https://www.politie.nl/.well-known/security.txt\ndefensie.nl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"--company", "NCSC-NL", "--sql-out", outPath, inPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exited %d: %s", code, stderr.String())
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	sqlText := string(gotBytes)
	for _, want := range []string{
		"ON CONFLICT (nkey) DO UPDATE",
		"VALUES ('NCSC-NL', 'ncsc-nl')",
		"'domain', 'defensie.nl', '*.defensie.nl'",
		"'domain', 'politie.nl', '*.politie.nl'",
		"ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING",
		"INSERT INTO assets (type, domain, root_domain, company_id, company_source)",
		"VALUES ('subdomain', 'www.politie.nl', 'politie.nl', '', v_company_id, 'scope')",
	} {
		if !strings.Contains(sqlText, want) {
			t.Fatalf("SQL output missing %q:\n%s", want, sqlText)
		}
	}
}

func TestImportDutchDomainsHandles200SecurityTxtVerifiedDomains(t *testing.T) {
	var b strings.Builder
	b.WriteString("\uFEFF# NCSC-NL security.txt verified domains\n")
	for i := 1; i <= 200; i++ {
		b.WriteString("https://www.min-" + string(rune('a'+(i%26))) + "-" + strings.Repeat("0", 0) + strings.TrimSpace(func(n int) string {
			// deterministic decimal digits without extra imports
			d := []byte{}
			for x := n; x > 0; x /= 10 {
				d = append([]byte{byte('0' + x%10)}, d...)
			}
			return string(d)
		}(i)) + ".nl/.well-known/security.txt\n")
	}
	inv, err := parseDomainStreams(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("parseDomainStreams(200): %v", err)
	}
	if len(inv.ApexDomains) != 200 || len(inv.Subdomains) != 200 || inv.Skipped != 0 {
		t.Fatalf("200-domain parse: apex=%d sub=%d skipped=%d, want 200/200/0", len(inv.ApexDomains), len(inv.Subdomains), inv.Skipped)
	}
	sqlText := renderSeedSQL(defaultCompanyName, defaultScopeReason, inv)
	if got := strings.Count(sqlText, "INSERT INTO company_scope"); got != 200 {
		t.Fatalf("company_scope inserts = %d, want 200", got)
	}
}
