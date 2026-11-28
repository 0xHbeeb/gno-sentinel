package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/habib/gno-sentinel/pkg/analyzer"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "text", "Output format: text|json|markdown")
	strict := fs.Bool("strict", false, "Exit with code 2 if any HIGH or CRITICAL finding is detected")
	registry := fs.String("registry", "", "Companion registry realm path on onyx-1 to generate gnokey maketx call command")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: expected exactly one <path> argument")
		fmt.Fprintln(stderr, "usage: gno-sentinel scan [--format text|json|markdown] [--strict] [--registry <realm_path>] <path>")
		return 1
	}

	target := fs.Arg(0)
	report, err := analyzer.ScanPath(target)
	if err != nil {
		fmt.Fprintf(stderr, "scan error: %v\n", err)
		return 1
	}

	switch strings.ToLower(*format) {
	case "text":
		renderText(stdout, report)
		if *registry != "" {
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, buildRegistryCommand(*registry, report))
		}
	case "markdown":
		renderMarkdown(stdout, report)
		if *registry != "" {
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, "### Onyx-1 Registry Attestation Command")
			fmt.Fprintln(stdout, "```bash")
			fmt.Fprintln(stdout, buildRegistryCommand(*registry, report))
			fmt.Fprintln(stdout, "```")
		}
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "json encode error: %v\n", err)
			return 1
		}
		if *registry != "" {
			fmt.Fprintln(stderr, buildRegistryCommand(*registry, report))
		}
	default:
		fmt.Fprintf(stderr, "unsupported format %q (expected text|json|markdown)\n", *format)
		return 1
	}

	if *strict && (report.Summary.High > 0 || report.Summary.Critical > 0) {
		return 2
	}
	return 0
}

func renderText(w io.Writer, r analyzer.Report) {
	fmt.Fprintf(w, "=== gno-sentinel Security Audit ===\n")
	fmt.Fprintf(w, "Target       : %s\n", r.Target)
	fmt.Fprintf(w, "Files Scanned: %d\n", r.FilesScanned)
	fmt.Fprintf(w, "Source SHA256: %s\n", r.SourceSHA256)
	fmt.Fprintf(w, "Score / Grade: %d/100 (%s)\n", r.Score, r.Grade)
	fmt.Fprintf(w, "Summary      : %d total (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d, INFO=%d)\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info)

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nNo security findings detected.")
		return
	}

	fmt.Fprintln(w, "\nFindings:")
	for i, f := range r.Findings {
		fmt.Fprintf(w, "\n[%d] [%s] %s - %s\n", i+1, f.Severity, f.RuleID, f.Title)
		fmt.Fprintf(w, "    Location   : %s:%d\n", f.File, f.Line)
		if f.Snippet != "" {
			fmt.Fprintf(w, "    Code       : %s\n", f.Snippet)
		}
		fmt.Fprintf(w, "    Description: %s\n", f.Description)
		fmt.Fprintf(w, "    Remediation: %s\n", f.Remediation)
	}
}

func renderMarkdown(w io.Writer, r analyzer.Report) {
	fmt.Fprintf(w, "# gno-sentinel Security Audit Report\n\n")
	fmt.Fprintf(w, "- **Target:** `%s`\n", r.Target)
	fmt.Fprintf(w, "- **Files Scanned:** %d\n", r.FilesScanned)
	fmt.Fprintf(w, "- **Source SHA256:** `%s`\n", r.SourceSHA256)
	fmt.Fprintf(w, "- **Score:** %d/100 (**Grade %s**)\n", r.Score, r.Grade)
	fmt.Fprintf(w, "- **Summary:** %d total (CRITICAL: %d, HIGH: %d, MEDIUM: %d, LOW: %d, INFO: %d)\n\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info)

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No security findings detected.")
		return
	}

	fmt.Fprintln(w, "## Findings")
	fmt.Fprintln(w, "| # | Severity | Rule | Location | Title |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	for i, f := range r.Findings {
		fmt.Fprintf(w, "| %d | %s | `%s` | `%s:%d` | %s |\n", i+1, f.Severity, f.RuleID, f.File, f.Line, f.Title)
	}

	for i, f := range r.Findings {
		fmt.Fprintf(w, "\n### %d. [%s] %s: %s\n", i+1, f.Severity, f.RuleID, f.Title)
		fmt.Fprintf(w, "- **Location:** `%s:%d`\n", f.File, f.Line)
		if f.Snippet != "" {
			fmt.Fprintf(w, "- **Snippet:** `%s`\n", f.Snippet)
		}
		fmt.Fprintf(w, "- **Description:** %s\n", f.Description)
		fmt.Fprintf(w, "- **Remediation:** %s\n", f.Remediation)
	}
}

func buildRegistryCommand(realmPath string, r analyzer.Report) string {
	highCount := r.Summary.Critical + r.Summary.High
	notes := fmt.Sprintf("Scanned %d file(s) via gno-sentinel", r.FilesScanned)
	return fmt.Sprintf(
		`gnokey maketx call -pkgpath %q -func "PublishAudit" -args %q -args %q -args "%d" -args %q -args "%d" -args "%d" -args "%d" -args %q -gas-fee "1000000ugnot" -gas-wanted "6000000" -broadcast -chainid "onyx-1" -remote "https://rpc.latest.testnets.gno.land:443" <KEY_NAME>`,
		realmPath,
		r.Target,
		r.SourceSHA256,
		r.Score,
		r.Grade,
		highCount,
		r.Summary.Medium,
		r.Summary.Low,
		notes,
	)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "gno-sentinel — Static Security & Inter-Realm Vulnerability Scanner for Gno.land")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  gno-sentinel scan [flags] <path>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --format string     Output format: text|json|markdown (default \"text\")")
	fmt.Fprintln(w, "  --strict            Exit with code 2 if any HIGH or CRITICAL finding is detected")
	fmt.Fprintln(w, "  --registry string   Print ready-to-run gnokey maketx call for onyx-1 registry realm")
}
