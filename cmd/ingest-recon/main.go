// Command ingest-recon imports ProjectDiscovery JSONL scanner outputs (dnsx,
// httpx, nuclei) idempotently into ARTEX PostgreSQL assets bound to a target
// organization (default: NCSC-NL).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	if strings.TrimSpace(v) != "" {
		*s = append(*s, v)
	}
	return nil
}

type ingestSource struct {
	format string
	path   string
}

type ingestCounters struct {
	Events     int
	Skipped    int
	Oversized  int
	RootDomain int
	Subdomain  int
	IP         int
	Service    int
	Errors     int
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ingest-recon", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dnsxFiles   stringList
		httpxFiles  stringList
		nucleiFiles stringList
		companyName = fs.String("company", "NCSC-NL", "target organization name in companies table")
		companyID   = fs.Int64("company-id", 0, "explicit target company_id (overrides --company lookup)")
		createCo    = fs.Bool("create-company", true, "create organization in companies if missing when --company is used")
		bindUnowned = fs.Bool("bind-unowned", true, "explicitly bind upserted assets with NULL company_id to the target organization")
		taskID      = fs.Int64("task-id", 0, "optional task ID to associate with imported assets")
		dsnFlag     = fs.String("dsn", "", "PostgreSQL DSN override (defaults to ARTEX_PG_DSN / config.json)")
		dryRun      = fs.Bool("dry-run", false, "parse and validate JSONL inputs without connecting to PostgreSQL")
	)
	fs.Var(&dnsxFiles, "dnsx", "path to dnsx -json/-jsonl file (repeatable)")
	fs.Var(&httpxFiles, "httpx", "path to httpx -json/-jsonl file (repeatable)")
	fs.Var(&nucleiFiles, "nuclei", "path to nuclei -jsonl file (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	var sources []ingestSource
	for _, p := range dnsxFiles {
		sources = append(sources, ingestSource{format: "dnsx-jsonl", path: p})
	}
	for _, p := range httpxFiles {
		sources = append(sources, ingestSource{format: "httpx-jsonl", path: p})
	}
	for _, p := range nucleiFiles {
		sources = append(sources, ingestSource{format: "nuclei-jsonl", path: p})
	}
	if len(sources) == 0 {
		fmt.Fprintln(stderr, "error: specify at least one --dnsx, --httpx, or --nuclei JSONL file")
		return 2
	}

	parsed, err := parseSources(sources)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *dryRun {
		var totals ingestCounters
		for _, res := range parsed {
			totals.Events += res.Events
			totals.Skipped += res.Skipped
			totals.Oversized += res.Oversized
			for _, a := range res.Assets {
				switch a.Type {
				case "root_domain":
					totals.RootDomain++
				case "subdomain":
					totals.Subdomain++
				case "ip":
					totals.IP++
				case "service":
					totals.Service++
				}
			}
		}
		fmt.Fprintf(stdout, "dry-run ok: events=%d skipped=%d oversized=%d parsed_assets(subdomain=%d ip=%d service=%d root_domain=%d)\n",
			totals.Events, totals.Skipped, totals.Oversized, totals.Subdomain, totals.IP, totals.Service, totals.RootDomain)
		return 0
	}

	dsn := strings.TrimSpace(*dsnFlag)
	if dsn == "" {
		dsn, _, err = config.PostgresDSN()
		if err != nil {
			fmt.Fprintf(stderr, "error resolving PostgreSQL DSN: %v\n", err)
			return 1
		}
	}

	store, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintf(stderr, "error opening PostgreSQL: %v\n", err)
		return 1
	}
	defer store.Close()

	cid, err := resolveTargetCompany(store.Companies(), *companyID, *companyName, *createCo)
	if err != nil {
		fmt.Fprintf(stderr, "error resolving organization: %v\n", err)
		return 1
	}

	counters := persistScanResults(store.Assets(), parsed, cid, *taskID, *bindUnowned, stderr)
	fmt.Fprintf(stdout, "ingested for company_id=%d: events=%d skipped=%d oversized=%d upserted(subdomain=%d ip=%d service=%d root_domain=%d) errors=%d\n",
		cid, counters.Events, counters.Skipped, counters.Oversized,
		counters.Subdomain, counters.IP, counters.Service, counters.RootDomain, counters.Errors)
	if counters.Errors > 0 {
		return 1
	}
	return 0
}

func parseSources(sources []ingestSource) ([]*agent.ScanParseResult, error) {
	out := make([]*agent.ScanParseResult, 0, len(sources))
	for _, src := range sources {
		f, err := os.Open(src.path)
		if err != nil {
			return nil, fmt.Errorf("open %s (%s): %w", src.path, src.format, err)
		}
		res, parseErr := agent.ParseScanOutput(src.format, f)
		_ = f.Close()
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s (%s): %w", src.path, src.format, parseErr)
		}
		out = append(out, res)
	}
	return out, nil
}

func resolveTargetCompany(cs *db.CompanyStore, companyID int64, name string, createIfMissing bool) (int64, error) {
	if companyID > 0 {
		c, err := cs.GetCompany(companyID)
		if err != nil {
			return 0, err
		}
		if c == nil {
			return 0, fmt.Errorf("company id %d not found", companyID)
		}
		return c.ID, nil
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return 0, fmt.Errorf("company name or --company-id is required")
	}
	c, err := cs.GetCompanyByName(trimmed)
	if err != nil {
		return 0, err
	}
	if c != nil {
		return c.ID, nil
	}
	if !createIfMissing {
		return 0, fmt.Errorf("company %q not found", trimmed)
	}
	id, _, err := cs.UpsertCompany(trimmed, "")
	return id, err
}

func persistScanResults(as *db.AssetStore, results []*agent.ScanParseResult, companyID, taskID int64, bindUnowned bool, stderr io.Writer) ingestCounters {
	var c ingestCounters
	for _, res := range results {
		c.Events += res.Events
		c.Skipped += res.Skipped
		c.Oversized += res.Oversized
		for _, a := range res.Assets {
			var (
				id  int64
				err error
			)
			switch a.Type {
			case "root_domain":
				id, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: a.Domain, TaskID: taskID})
				if err == nil {
					c.RootDomain++
				}
			case "subdomain":
				id, err = as.UpsertSubdomain(db.UpsertSubdomainReq{
					Domain:      a.Domain,
					RecordType:  a.RecordType,
					RecordValue: a.RecordValue,
					TaskID:      taskID,
				})
				if err == nil {
					c.Subdomain++
				}
			case "ip":
				id, err = as.UpsertIP(db.UpsertIPReq{
					IP:           a.IP,
					BoundDomains: a.BoundDomains,
					OpenPorts:    a.OpenPorts,
					TaskID:       taskID,
				})
				if err == nil {
					c.IP++
				}
			case "service":
				if a.URL != "" {
					id, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
						URL:           a.URL,
						Technologies:  a.Technologies,
						StatusCode:    a.StatusCode,
						ContentLength: a.ContentLength,
						PageTitle:     a.PageTitle,
						IP:            a.IP,
						TaskID:        taskID,
					})
				} else {
					id, err = as.UpsertOtherService(db.UpsertOtherServiceReq{
						Domain:      a.Domain,
						IP:          a.IP,
						Port:        a.Port,
						ServiceName: a.ServiceName,
						TaskID:      taskID,
					})
				}
				if err == nil {
					c.Service++
				}
			default:
				continue
			}
			if err != nil {
				c.Errors++
				fmt.Fprintf(stderr, "upsert %s failed: %v\n", a.Type, err)
				continue
			}
			if bindUnowned && companyID > 0 {
				if err := as.AssignAssetCompanyIfUnowned(id, companyID); err != nil {
					c.Errors++
					fmt.Fprintf(stderr, "bind asset #%d to company #%d failed: %v\n", id, companyID, err)
				}
			}
		}
	}
	return c
}
