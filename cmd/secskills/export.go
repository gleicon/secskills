package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/gleicon/secskills/internal/exposure"
	"github.com/gleicon/secskills/internal/finding"
	"github.com/gleicon/secskills/internal/report"
	"github.com/gleicon/secskills/internal/workspace"
)

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	format := fs.String("format", "sarif", "sarif | cyclonedx | hosts")
	output := fs.String("output", "", "write to path (default stdout)")
	pos, err := workspace.ParseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("usage: secskills export <target> [--format sarif|cyclonedx|hosts] [--output f]")
	}
	target := pos[0]
	wd, err := workspace.Workdir(target)
	if err != nil {
		return err
	}
	// hosts: per-IP line inventory (ip, ptr, tls cn/san, ports, findings, owner)
	// from observations — works even with zero findings.
	if *format == "hosts" {
		csvOut, err := exposure.HostsCSV(wd)
		if err != nil {
			return err
		}
		if *output == "" {
			fmt.Print(csvOut)
			return nil
		}
		return os.WriteFile(*output, []byte(csvOut), 0o644)
	}
	findings := report.LoadOrLatest(target, wd)
	if len(findings) == 0 {
		return fmt.Errorf("no findings for %s", target)
	}
	for i := range findings {
		finding.EnsureEvidenceFields(&findings[i])
		finding.EnforceSeverityPolicy(&findings[i])
	}
	var doc any
	switch *format {
	case "sarif":
		doc = report.BuildSARIF(target, findings)
	case "cyclonedx", "cdx", "vex":
		doc = report.BuildCycloneDX(target, findings)
	default:
		return fmt.Errorf("unknown format %q (sarif|cyclonedx)", *format)
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if *output == "" {
		fmt.Println(string(b))
		return nil
	}
	return os.WriteFile(*output, b, 0o644)
}
