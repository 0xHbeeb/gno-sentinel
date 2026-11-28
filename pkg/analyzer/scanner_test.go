package analyzer_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/habib/gno-sentinel/pkg/analyzer"
)

func scanSnippet(t *testing.T, filename, code string) analyzer.Report {
	t.Helper()
	dir := t.TempDir()
	full := filepath.Join(dir, filename)
	if err := os.WriteFile(full, []byte(code), 0o600); err != nil {
		t.Fatalf("write temp gno file: %v", err)
	}
	report, err := analyzer.ScanPath(dir)
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	return report
}

func hasRule(report analyzer.Report, ruleID string) bool {
	for _, f := range report.Findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestGNO001_OriginCaller(t *testing.T) {
	vuln := `package realm
import "chain/runtime"
func Auth(cur realm) string {
	return string(runtime.OriginCaller())
}`
	repVuln := scanSnippet(t, "vuln.gno", vuln)
	if !hasRule(repVuln, "GNO-001") {
		t.Fatalf("expected GNO-001 finding for runtime.OriginCaller(), got %+v", repVuln.Findings)
	}

	safe := `package realm
func Auth(cur realm) string {
	return string(cur.Previous().Address())
}`
	repSafe := scanSnippet(t, "safe.gno", safe)
	if hasRule(repSafe, "GNO-001") {
		t.Fatalf("did not expect GNO-001 finding for cur.Previous().Address(), got %+v", repSafe.Findings)
	}
}

func TestGNO002_LegacyStdAndUnsafeRuntime(t *testing.T) {
	vulnStd := `package realm
import "std"
func Who(cur realm) string {
	std.AssertOriginCall()
	return string(std.PreviousRealm().Address())
}`
	repStd := scanSnippet(t, "legacy_std.gno", vulnStd)
	if !hasRule(repStd, "GNO-002") {
		t.Fatalf("expected GNO-002 for legacy std calls, got %+v", repStd.Findings)
	}

	vulnUnsafe := `package realm
import "chain/runtime/unsafe"
func Who(cur realm) {
	_ = unsafe.OriginCaller
}`
	repUnsafe := scanSnippet(t, "unsafe_rt.gno", vulnUnsafe)
	if !hasRule(repUnsafe, "GNO-002") {
		t.Fatalf("expected GNO-002 for chain/runtime/unsafe import, got %+v", repUnsafe.Findings)
	}

	safe := `package realm
import "chain/runtime"
func Who(cur realm) string {
	_ = runtime.ChainID()
	return string(cur.Previous().Address())
}`
	repSafe := scanSnippet(t, "modern.gno", safe)
	if hasRule(repSafe, "GNO-002") {
		t.Fatalf("did not expect GNO-002 for modern chain/runtime, got %+v", repSafe.Findings)
	}
}

func TestGNO003_ExportedMissingCurRealm(t *testing.T) {
	vuln := `package realm
var count int
func Inc() {
	count++
}`
	repVuln := scanSnippet(t, "missing_realm.gno", vuln)
	if !hasRule(repVuln, "GNO-003") {
		t.Fatalf("expected GNO-003 for exported state mutation without cur realm, got %+v", repVuln.Findings)
	}

	safeWithRealm := `package realm
var count int
func Inc(cur realm) {
	count++
}`
	repSafe := scanSnippet(t, "with_realm.gno", safeWithRealm)
	if hasRule(repSafe, "GNO-003") {
		t.Fatalf("did not expect GNO-003 when cur realm is present, got %+v", repSafe.Findings)
	}

	safeReadOnly := `package realm
var count int
func GetCount() int {
	return count
}`
	repRead := scanSnippet(t, "readonly.gno", safeReadOnly)
	if hasRule(repRead, "GNO-003") {
		t.Fatalf("did not expect GNO-003 for read-only exported getter, got %+v", repRead.Findings)
	}
}

func TestGNO004_PanicInRender(t *testing.T) {
	vuln := `package realm
func Render(path string) string {
	if path == "" {
		panic("empty path")
	}
	return path
}`
	repVuln := scanSnippet(t, "render_panic.gno", vuln)
	if !hasRule(repVuln, "GNO-004") {
		t.Fatalf("expected GNO-004 for panic in Render, got %+v", repVuln.Findings)
	}

	safe := `package realm
func helper() {
	panic("not in render")
}
func Render(path string) string {
	if path == "" {
		return "empty"
	}
	return path
}`
	repSafe := scanSnippet(t, "render_safe.gno", safe)
	if hasRule(repSafe, "GNO-004") {
		t.Fatalf("did not expect GNO-004 when Render has no panic, got %+v", repSafe.Findings)
	}
}

func TestGNO005_ChecksEffectsInteractions(t *testing.T) {
	vuln := `package realm
var balances = map[string]int64{}
func Withdraw(cur realm, amt int64) {
	caller := string(cur.Previous().Address())
	banker.SendCoins(cur.Previous().Address(), amt)
	balances[caller] -= amt
}`
	repVuln := scanSnippet(t, "cei_bad.gno", vuln)
	if !hasRule(repVuln, "GNO-005") {
		t.Fatalf("expected GNO-005 for state mutation after SendCoins, got %+v", repVuln.Findings)
	}

	vulnCross := `package realm
var synced bool
func Sync(cur realm) {
	cross(otherRealmFunc)()
	synced = true
}`
	repCross := scanSnippet(t, "cei_cross.gno", vulnCross)
	if !hasRule(repCross, "GNO-005") {
		t.Fatalf("expected GNO-005 for state mutation after cross(), got %+v", repCross.Findings)
	}

	safe := `package realm
var balances = map[string]int64{}
func Withdraw(cur realm, amt int64) {
	caller := string(cur.Previous().Address())
	balances[caller] -= amt
	banker.SendCoins(cur.Previous().Address(), amt)
}`
	repSafe := scanSnippet(t, "cei_good.gno", safe)
	if hasRule(repSafe, "GNO-005") {
		t.Fatalf("did not expect GNO-005 when effects precede interactions, got %+v", repSafe.Findings)
	}
}

func TestGNO006_HardcodedAddrAndRenderLoopSprintf(t *testing.T) {
	vulnAddr := `package realm
var admin = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"`
	repAddr := scanSnippet(t, "addr.gno", vulnAddr)
	if !hasRule(repAddr, "GNO-006") {
		t.Fatalf("expected GNO-006 for hardcoded bech32 address, got %+v", repAddr.Findings)
	}

	vulnSprintf := `package realm
import "fmt"
var items = []string{"a", "b"}
func Render(path string) string {
	out := ""
	for _, it := range items {
		out += fmt.Sprintf("%s\n", it)
	}
	return out
}`
	repSprintf := scanSnippet(t, "loop_sprintf.gno", vulnSprintf)
	if !hasRule(repSprintf, "GNO-006") {
		t.Fatalf("expected GNO-006 for fmt.Sprintf inside Render loop, got %+v", repSprintf.Findings)
	}

	safe := `package realm
import "strings"
var items = []string{"a", "b"}
func Render(path string) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(it)
	}
	return b.String()
}`
	repSafe := scanSnippet(t, "safe_render.gno", safe)
	if hasRule(repSafe, "GNO-006") {
		t.Fatalf("did not expect GNO-006 for clean Render loop without hardcoded addr, got %+v", repSafe.Findings)
	}
}

func TestSourceSHA256DeterminismAndTestFileExclusion(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	files := map[string]string{
		"a.gno":         "package p\nvar A = 1\n",
		"sub/b.gno":     "package p\nvar B = 2\n",
		"a_test.gno":    "package p\nvar secret = \"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\"\n",
		"b_filetest.gno": "package main\nfunc main() {}\n",
	}

	for _, d := range []string{dir1, dir2} {
		if err := os.MkdirAll(filepath.Join(d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, content := range files {
			if err := os.WriteFile(filepath.Join(d, filepath.FromSlash(rel)), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	r1, err := analyzer.ScanPath(dir1)
	if err != nil {
		t.Fatalf("ScanPath dir1: %v", err)
	}
	r2, err := analyzer.ScanPath(dir2)
	if err != nil {
		t.Fatalf("ScanPath dir2: %v", err)
	}

	if r1.FilesScanned != 2 {
		t.Fatalf("expected 2 non-test files scanned, got %d", r1.FilesScanned)
	}
	if r1.SourceSHA256 == "" || r1.SourceSHA256 != r2.SourceSHA256 {
		t.Fatalf("expected deterministic non-empty SourceSHA256, got %q vs %q", r1.SourceSHA256, r2.SourceSHA256)
	}
	if r1.Summary.Total != 0 {
		t.Fatalf("expected test files to be excluded from findings, got %+v", r1.Findings)
	}
}

func TestExamplesContrast(t *testing.T) {
	vulnReport, err := analyzer.ScanPath(filepath.Join("..", "..", "examples", "vulnerable_vault.gno"))
	if err != nil {
		t.Fatalf("scan vulnerable_vault.gno: %v", err)
	}
	for _, rule := range []string{"GNO-001", "GNO-002", "GNO-003", "GNO-004", "GNO-005", "GNO-006"} {
		if !hasRule(vulnReport, rule) {
			t.Errorf("vulnerable_vault.gno missing expected rule %s", rule)
		}
	}
	if vulnReport.Score >= 70 {
		t.Errorf("expected vulnerable_vault.gno score < 70, got %d (%s)", vulnReport.Score, vulnReport.Grade)
	}

	safeReport, err := analyzer.ScanPath(filepath.Join("..", "..", "examples", "safe_vault.gno"))
	if err != nil {
		t.Fatalf("scan safe_vault.gno: %v", err)
	}
	if safeReport.Summary.Total != 0 || safeReport.Score != 100 || safeReport.Grade != "A" {
		t.Errorf("expected safe_vault.gno to score 100 (Grade A) with 0 findings, got score=%d grade=%s findings=%+v",
			safeReport.Score, safeReport.Grade, safeReport.Findings)
	}
}
