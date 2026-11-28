package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type sourceEntry struct {
	absPath string
	relPath string
}

// ScanPath scans a single .gno file or a directory of .gno files (recursively)
// and returns a deterministic security audit Report.
func ScanPath(target string) (Report, error) {
	info, err := os.Stat(target)
	if err != nil {
		return Report{}, fmt.Errorf("stat target %q: %w", target, err)
	}

	entries, err := collectGnoFiles(target, info)
	if err != nil {
		return Report{}, err
	}
	if len(entries) == 0 {
		return Report{}, fmt.Errorf("no non-test .gno files found in %q", target)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].relPath < entries[j].relPath
	})

	hasher := sha256.New()
	parsed := make([]*parsedFile, 0, len(entries))
	pkgVars := make(map[string]bool)

	for _, entry := range entries {
		raw, err := os.ReadFile(entry.absPath)
		if err != nil {
			return Report{}, fmt.Errorf("read %q: %w", entry.absPath, err)
		}

		// Normalize CRLF -> LF for cross-OS deterministic source hashing.
		normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
		hasher.Write([]byte(entry.relPath))
		hasher.Write([]byte{0})
		hasher.Write([]byte(normalized))
		hasher.Write([]byte{0})

		fset := token.NewFileSet()
		fileAST, err := parser.ParseFile(fset, entry.relPath, normalized, parser.ParseComments)
		if err != nil {
			return Report{}, fmt.Errorf("parse %q: %w", entry.relPath, err)
		}

		collectPkgVars(fileAST, pkgVars)
		parsed = append(parsed, &parsedFile{
			RelPath: entry.relPath,
			Lines:   strings.Split(normalized, "\n"),
			Fset:    fset,
			AST:     fileAST,
		})
	}

	findings := make([]Finding, 0)
	for _, pf := range parsed {
		findings = append(findings, analyzeFile(pf, pkgVars)...)
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	summary := buildSummary(findings)
	score := computeScore(findings)
	grade := computeGrade(score)

	return Report{
		Target:       target,
		FilesScanned: len(parsed),
		SourceSHA256: hex.EncodeToString(hasher.Sum(nil)),
		Score:        score,
		Grade:        grade,
		Findings:     findings,
		Summary:      summary,
	}, nil
}

func collectGnoFiles(target string, info fs.FileInfo) ([]sourceEntry, error) {
	if !info.IsDir() {
		if !isNonTestGno(info.Name()) {
			return nil, fmt.Errorf("target %q is not a non-test .gno file", target)
		}
		return []sourceEntry{{
			absPath: target,
			relPath: filepath.ToSlash(filepath.Base(target)),
		}}, nil
	}

	var entries []sourceEntry
	err := filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != target {
				return filepath.SkipDir
			}
			return nil
		}
		if !isNonTestGno(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(target, path)
		if err != nil {
			return err
		}
		entries = append(entries, sourceEntry{
			absPath: path,
			relPath: filepath.ToSlash(rel),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", target, err)
	}
	return entries, nil
}

func isNonTestGno(name string) bool {
	if !strings.HasSuffix(name, ".gno") {
		return false
	}
	return !strings.HasSuffix(name, "_test.gno") && !strings.HasSuffix(name, "_filetest.gno")
}

func collectPkgVars(fileAST *ast.File, pkgVars map[string]bool) {
	for _, decl := range fileAST.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, ident := range vs.Names {
				if ident.Name != "_" {
					pkgVars[ident.Name] = true
				}
			}
		}
	}
}

func buildSummary(findings []Finding) Summary {
	var s Summary
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		case SeverityInfo:
			s.Info++
		}
	}
	s.Total = len(findings)
	return s
}

func computeScore(findings []Finding) int {
	score := 100
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			score -= 25
		case SeverityHigh:
			score -= 15
		case SeverityMedium:
			score -= 8
		case SeverityLow:
			score -= 3
		}
	}
	if score < 0 {
		return 0
	}
	return score
}

func computeGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}
