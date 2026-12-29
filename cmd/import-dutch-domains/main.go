// Command import-dutch-domains parses security.txt-verified Dutch government
// domain lists (e.g. dutch-domains `domains` and `domains 4 real`), extracts
// normalized registrable apex domains and subdomains, generates an idempotent
// PostgreSQL seed script, and optionally applies the scope and initial asset
// inventory directly to PostgreSQL.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	defaultCompanyName = "NCSC-NL"
	defaultScopeReason = "NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)"
)

type parsedDomainInventory struct {
	ApexDomains []string
	Subdomains  []subdomainEntry
	TotalLines  int
	Skipped     int
}

type subdomainEntry struct {
	Domain     string
	RootDomain string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import-dutch-domains", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		company   = fs.String("company", defaultCompanyName, "target organization name in companies table")
		reason    = fs.String("reason", defaultScopeReason, "scope attribution reason recorded in company_scope")
		sqlOut    = fs.String("sql-out", "", "optional output path for the generated idempotent PostgreSQL seed SQL")
		apply     = fs.Bool("apply", false, "apply company, company_scope rules, and initial assets directly to PostgreSQL")
		dsnFlag   = fs.String("dsn", "", "PostgreSQL DSN override (defaults to ARTEX_PG_DSN / config.json)")
		taskID    = fs.Int64("task-id", 0, "optional task ID to associate with inserted assets")
		readStdin = fs.Bool("stdin", false, "read domain lines from standard input")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if !*readStdin && len(files) == 0 {
		fmt.Fprintln(stderr, "error: provide at least one input file path or pass --stdin")
		return 2
	}

	var readers []io.Reader
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	if *readStdin {
		readers = append(readers, stdin)
	}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "error opening %s: %v\n", path, err)
			return 1
		}
		closers = append(closers, f)
		readers = append(readers, f)
	}

	inv, err := parseDomainStreams(readers...)
	if err != nil {
		fmt.Fprintf(stderr, "error reading domain inputs: %v\n", err)
		return 1
	}

	if *sqlOut != "" {
		sqlText := renderSeedSQL(*company, *reason, inv)
		if err := os.WriteFile(*sqlOut, []byte(sqlText), 0o644); err != nil {
			fmt.Fprintf(stderr, "error writing SQL output %s: %v\n", *sqlOut, err)
			return 1
		}
		fmt.Fprintf(stdout, "generated SQL seed %s (apex=%d, subdomains=%d, skipped=%d)\n",
			*sqlOut, len(inv.ApexDomains), len(inv.Subdomains), inv.Skipped)
	}

	if *apply {
		dsn := strings.TrimSpace(*dsnFlag)
		if dsn == "" {
			dsn, _, err = config.PostgresDSN()
			if err != nil {
				fmt.Fprintf(stderr, "error resolving PostgreSQL DSN: %v\n", err)
				return 1
			}
		}
		if err := applyInventoryPG(dsn, *company, *reason, *taskID, inv, stdout); err != nil {
			fmt.Fprintf(stderr, "error applying inventory to PostgreSQL: %v\n", err)
			return 1
		}
	}

	if *sqlOut == "" && !*apply {
		_, _ = io.WriteString(stdout, renderSeedSQL(*company, *reason, inv))
	}
	return 0
}

func parseDomainStreams(readers ...io.Reader) (parsedDomainInventory, error) {
	apexSet := make(map[string]bool)
	subMap := make(map[string]string)
	var inv parsedDomainInventory

	for _, r := range readers {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			inv.TotalLines++
			host, ok := normalizeDomainLine(scanner.Text())
			if !ok {
				if strings.TrimSpace(stripInlineComment(scanner.Text())) != "" {
					inv.Skipped++
				}
				continue
			}
			apex, _ := db.RootDomain(host)
			if suf, icann := publicsuffix.PublicSuffix(apex); icann && suf == apex {
				inv.Skipped++
				continue
			}
			apexSet[apex] = true
			if host != apex {
				subMap[host] = apex
			}
		}
		if err := scanner.Err(); err != nil {
			return inv, err
		}
	}

	inv.ApexDomains = make([]string, 0, len(apexSet))
	for a := range apexSet {
		inv.ApexDomains = append(inv.ApexDomains, a)
	}
	sort.Strings(inv.ApexDomains)

	inv.Subdomains = make([]subdomainEntry, 0, len(subMap))
	for d, r := range subMap {
		inv.Subdomains = append(inv.Subdomains, subdomainEntry{Domain: d, RootDomain: r})
	}
	sort.Slice(inv.Subdomains, func(i, j int) bool {
		return inv.Subdomains[i].Domain < inv.Subdomains[j].Domain
	})
	return inv, nil
}

func stripInlineComment(line string) string {
	// Stop only at comment delimiters preceded by whitespace or at column 0 so URL
	// fragments still pass through url.Parse before fragment stripping.
	trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ""
	}
	if idx := strings.Index(trimmed, " #"); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	if idx := strings.Index(trimmed, "\t#"); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	return trimmed
}

// normalizeDomainLine extracts a lower-case IDNA ASCII DNS hostname from a
// domain list entry, stripping protocols, paths, ports, comments, and wildcard prefixes.
func normalizeDomainLine(raw string) (string, bool) {
	line := stripInlineComment(raw)
	if line == "" {
		return "", false
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		line = fields[0]
	}
	if strings.HasPrefix(line, "//") {
		line = "https:" + line
	} else if !strings.Contains(line, "://") {
		line = "https://" + line
	}
	u, err := url.Parse(line)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := strings.TrimSpace(u.Hostname())
	for strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
	}
	host = db.DomainKey(host)
	if host == "" || net.ParseIP(host) != nil {
		return "", false
	}
	asciiHost, err := idna.Lookup.ToASCII(host)
	if err != nil || !isValidHostname(asciiHost) {
		return "", false
	}
	return asciiHost, true
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func companyNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}

func sqlQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func renderSeedSQL(companyName, reason string, inv parsedDomainInventory) string {
	var b strings.Builder
	b.WriteString("-- Seed idempotente de escopo e inventario inicial (NCSC-NL / dutch-domains)\n")
	b.WriteString("-- Regras de dominio em company_scope normalizam para o apex registravel (cs.domain),\n")
	b.WriteString("-- atribuindo o apex e todos os subdominios (*.apex.nl) via assets.root_domain = cs.domain.\n")
	b.WriteString("-- Gerado por: cmd/import-dutch-domains\n\n")
	b.WriteString("BEGIN;\n\nDO $$\nDECLARE\n    v_company_id BIGINT;\nBEGIN\n")
	b.WriteString(fmt.Sprintf(`    INSERT INTO companies (name, nkey)
    VALUES (%s, %s)
    ON CONFLICT (nkey) DO UPDATE SET
        name       = EXCLUDED.name,
        updated_at = now()
    RETURNING id INTO v_company_id;

`, sqlQuote(strings.TrimSpace(companyName)), sqlQuote(companyNKey(companyName))))

	if len(inv.ApexDomains) > 0 {
		b.WriteString("    -- 1. Regras de escopo por dominio registravel (cobre apex.nl e *.apex.nl)\n")
		for _, apex := range inv.ApexDomains {
			b.WriteString(fmt.Sprintf(
				"    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', %s, %s, %s) ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;\n",
				sqlQuote(apex), sqlQuote("*."+apex), sqlQuote(reason),
			))
		}
		b.WriteString("\n    -- 2. Ativos iniciais de inventario (root_domain)\n")
		for _, apex := range inv.ApexDomains {
			b.WriteString(fmt.Sprintf(`    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', %s, %s, v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
`, sqlQuote(apex), sqlQuote(apex)))
		}
	}

	if len(inv.Subdomains) > 0 {
		b.WriteString("\n    -- 3. Subdominios iniciais de inventario\n")
		for _, sub := range inv.Subdomains {
			b.WriteString(fmt.Sprintf(`    INSERT INTO assets (type, domain, root_domain, record_type, company_id, company_source)
    VALUES ('subdomain', %s, %s, '', v_company_id, 'scope')
    ON CONFLICT (domain, COALESCE(record_type, '')) WHERE type = 'subdomain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
`, sqlQuote(sub.Domain), sqlQuote(sub.RootDomain)))
		}
	}

	b.WriteString("END $$;\n\nCOMMIT;\n")
	return b.String()
}

func applyInventoryPG(dsn, companyName, reason string, taskID int64, inv parsedDomainInventory, stdout io.Writer) error {
	store, err := db.Open(dsn)
	if err != nil {
		return err
	}
	defer store.Close()

	cs := store.Companies()
	as := store.Assets()

	companyID, created, err := cs.UpsertCompany(strings.TrimSpace(companyName), "")
	if err != nil {
		return fmt.Errorf("upsert company %q: %w", companyName, err)
	}

	inputs := make([]db.ScopeInput, 0, len(inv.ApexDomains))
	for _, apex := range inv.ApexDomains {
		inputs = append(inputs, db.ScopeInput{Kind: "domain", Value: apex})
	}
	added, skipped, invalid, validationErrs, err := cs.AddScopeInputsChecked(companyID, inputs, reason, true)
	if err != nil {
		return fmt.Errorf("add company_scope: %w", err)
	}
	if len(validationErrs) > 0 {
		return fmt.Errorf("scope validation errors (%d): %s", invalid, strings.Join(validationErrs, "; "))
	}

	var rootsUpserted, subsUpserted int
	for _, apex := range inv.ApexDomains {
		id, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: apex, TaskID: taskID})
		if err != nil {
			return fmt.Errorf("upsert root_domain %s: %w", apex, err)
		}
		if err := as.AssignAssetCompanyIfUnowned(id, companyID); err != nil {
			return err
		}
		rootsUpserted++
	}
	for _, sub := range inv.Subdomains {
		id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: sub.Domain, TaskID: taskID})
		if err != nil {
			return fmt.Errorf("upsert subdomain %s: %w", sub.Domain, err)
		}
		if err := as.AssignAssetCompanyIfUnowned(id, companyID); err != nil {
			return err
		}
		subsUpserted++
	}

	fmt.Fprintf(stdout, "applied company=%q (id=%d, created=%v): scope added=%d skipped=%d; assets root_domain=%d subdomain=%d\n",
		companyName, companyID, created, added, skipped, rootsUpserted, subsUpserted)
	return nil
}
