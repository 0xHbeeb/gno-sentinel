package analyzer

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

type ruleMeta struct {
	ID          string
	Title       string
	Severity    Severity
	Description string
	Remediation string
}

var ruleCatalog = map[string]ruleMeta{
	"GNO-001": {
		ID:          "GNO-001",
		Title:       "Unsafe OriginCaller() Usage",
		Severity:    SeverityHigh,
		Description: "Using OriginCaller() allows intermediate malicious realms to phish or spoof user intent during cross-realm calls.",
		Remediation: "Accept `cur realm` as a function parameter and use `cur.Previous().Address()` to authenticate the immediate caller.",
	},
	"GNO-002": {
		ID:          "GNO-002",
		Title:       "Legacy std or Unsafe Runtime Import/Usage",
		Severity:    SeverityMedium,
		Description: "Importing legacy `std` or `chain/runtime/unsafe`, or calling deprecated `std` realm helpers (`PreviousRealm`, `CurrentRealm`, `AssertOriginCall`, `GetOrigCaller`), violates modern Gno inter-realm security semantics.",
		Remediation: "Migrate to `chain/runtime` and standard `cur realm` / `crossing()` patterns instead of legacy `std` or `chain/runtime/unsafe`.",
	},
	"GNO-003": {
		ID:          "GNO-003",
		Title:       "Exported State-Mutating Function Missing `cur realm`",
		Severity:    SeverityHigh,
		Description: "Exported realm functions that mutate package-level state or transfer coins (`SendCoins`) without accepting a `cur realm` parameter bypass Gno's explicit inter-realm crossing model.",
		Remediation: "Add `cur realm` as the first parameter of the exported function so cross-realm state transitions are explicit.",
	},
	"GNO-004": {
		ID:          "GNO-004",
		Title:       "Panic Inside Render() Function",
		Severity:    SeverityMedium,
		Description: "Calling `panic(...)` inside `Render()` can cause denial-of-service on `gnoweb` and break realm UI rendering.",
		Remediation: "Return a descriptive fallback or error message string instead of panicking inside `Render()`.",
	},
	"GNO-005": {
		ID:          "GNO-005",
		Title:       "Checks-Effects-Interactions (CEI) Violation",
		Severity:    SeverityHigh,
		Description: "Mutating package-level state after calling `cross(...)` or `SendCoins(...)` exposes the realm to reentrancy and inconsistent state bugs.",
		Remediation: "Perform all validation checks and package-level state updates before invoking `cross(...)` or `SendCoins(...)`.",
	},
	"GNO-006": {
		ID:          "GNO-006",
		Title:       "Hardcoded Bech32 Address or fmt.Sprintf in Render Loop",
		Severity:    SeverityLow,
		Description: "Hardcoded Gno bech32 addresses (`g1...`) reduce configurability and auditability; calling `fmt.Sprintf` inside a `Render()` loop increases gas/CPU overhead.",
		Remediation: "Store addresses in configurable realm state initialized via constructor/governance, and use `strings.Builder` or pre-allocated buffers in `Render()` loops.",
	},
}

var (
	bech32AddrRegex = regexp.MustCompile(`\bg1[0-9a-z]{38}\b`)
	legacyStdFuncs  = map[string]bool{
		"PreviousRealm":    true,
		"CurrentRealm":     true,
		"AssertOriginCall": true,
		"GetOrigCaller":    true,
	}
)

type parsedFile struct {
	RelPath string
	Lines   []string
	Fset    *token.FileSet
	AST     *ast.File
}

func (pf *parsedFile) snippetAt(line int) string {
	if line <= 0 || line > len(pf.Lines) {
		return ""
	}
	return strings.TrimSpace(pf.Lines[line-1])
}

func (pf *parsedFile) newFinding(ruleID string, pos token.Pos, customDesc string) Finding {
	meta := ruleCatalog[ruleID]
	line := pf.Fset.Position(pos).Line
	desc := meta.Description
	if customDesc != "" {
		desc = customDesc
	}
	return Finding{
		RuleID:      meta.ID,
		Title:       meta.Title,
		Severity:    meta.Severity,
		File:        pf.RelPath,
		Line:        line,
		Snippet:     pf.snippetAt(line),
		Description: desc,
		Remediation: meta.Remediation,
	}
}

func analyzeFile(pf *parsedFile, pkgVars map[string]bool) []Finding {
	var findings []Finding
	findings = append(findings, checkImportsAndLegacyStd(pf)...)
	findings = append(findings, checkOriginCaller(pf)...)
	findings = append(findings, checkHardcodedAddresses(pf)...)

	for _, decl := range pf.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		locals := collectLocalNames(fn)
		findings = append(findings, checkExportedMissingRealm(pf, fn, pkgVars, locals)...)
		findings = append(findings, checkRenderRules(pf, fn)...)
		findings = append(findings, checkCEIViolation(pf, fn, pkgVars, locals)...)
	}
	return findings
}

// checkOriginCaller implements GNO-001.
func checkOriginCaller(pf *parsedFile) []Finding {
	var findings []Finding
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			if fun.Sel.Name == "OriginCaller" {
				findings = append(findings, pf.newFinding("GNO-001", call.Pos(), ""))
			}
		case *ast.Ident:
			if fun.Name == "OriginCaller" {
				findings = append(findings, pf.newFinding("GNO-001", call.Pos(), ""))
			}
		}
		return true
	})
	return findings
}

// checkImportsAndLegacyStd implements GNO-002.
func checkImportsAndLegacyStd(pf *parsedFile) []Finding {
	var findings []Finding
	var stdImportPos token.Pos
	stdAliases := map[string]bool{"std": true}

	for _, imp := range pf.AST.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if path == "chain/runtime/unsafe" || strings.HasSuffix(path, "/chain/runtime/unsafe") {
			findings = append(findings, pf.newFinding(
				"GNO-002",
				imp.Pos(),
				"Importing `chain/runtime/unsafe` bypasses standard Gno inter-realm safety guarantees.",
			))
			continue
		}
		if path == "std" {
			stdImportPos = imp.Pos()
			if imp.Name != nil && imp.Name.Name != "." && imp.Name.Name != "_" {
				stdAliases[imp.Name.Name] = true
			}
		}
	}

	legacyCallCount := 0
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if stdAliases[pkgIdent.Name] && legacyStdFuncs[sel.Sel.Name] {
			legacyCallCount++
			findings = append(findings, pf.newFinding(
				"GNO-002",
				call.Pos(),
				"Legacy `std."+sel.Sel.Name+"()` call detected; migrate to `cur realm` / `chain/runtime` semantics.",
			))
		}
		return true
	})

	if stdImportPos.IsValid() && legacyCallCount == 0 {
		findings = append(findings, pf.newFinding(
			"GNO-002",
			stdImportPos,
			"Legacy `std` package imported; prefer `chain/runtime`, `chain`, and `cur realm` in modern Gno realms.",
		))
	}

	return findings
}

// checkExportedMissingRealm implements GNO-003.
func checkExportedMissingRealm(pf *parsedFile, fn *ast.FuncDecl, pkgVars, locals map[string]bool) []Finding {
	if fn.Recv != nil {
		return nil
	}
	name := fn.Name.Name
	if !ast.IsExported(name) || name == "Render" || name == "init" {
		return nil
	}
	if hasRealmParam(fn) {
		return nil
	}

	var mutationPos token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if mutationPos.IsValid() {
			return false
		}
		if isPkgMutationNode(n, pkgVars, locals) || isSendCoinsCall(n) {
			mutationPos = n.Pos()
			return false
		}
		return true
	})

	if mutationPos.IsValid() {
		return []Finding{pf.newFinding(
			"GNO-003",
			fn.Pos(),
			"Exported function `"+name+"` mutates package-level state or calls `SendCoins` without a `cur realm` parameter.",
		)}
	}
	return nil
}

// checkRenderRules implements GNO-004 (panic in Render) and loop fmt.Sprintf part of GNO-006.
func checkRenderRules(pf *parsedFile, fn *ast.FuncDecl) []Finding {
	if fn.Recv != nil || fn.Name.Name != "Render" {
		return nil
	}
	var findings []Finding
	var checkBlock func(node ast.Node, inLoop bool)
	checkBlock = func(node ast.Node, inLoop bool) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.ForStmt:
				if stmt.Body != nil {
					checkBlock(stmt.Body, true)
				}
				return false
			case *ast.RangeStmt:
				if stmt.Body != nil {
					checkBlock(stmt.Body, true)
				}
				return false
			case *ast.CallExpr:
				if ident, ok := stmt.Fun.(*ast.Ident); ok && ident.Name == "panic" {
					findings = append(findings, pf.newFinding("GNO-004", stmt.Pos(), ""))
				}
				if inLoop {
					if sel, ok := stmt.Fun.(*ast.SelectorExpr); ok {
						if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" && sel.Sel.Name == "Sprintf" {
							findings = append(findings, pf.newFinding(
								"GNO-006",
								stmt.Pos(),
								"`fmt.Sprintf` called inside a `Render()` loop, which can cause excessive allocations and gas/CPU overhead.",
							))
						}
					}
				}
			}
			return true
		})
	}
	checkBlock(fn.Body, false)
	return findings
}

// checkCEIViolation implements GNO-005.
func checkCEIViolation(pf *parsedFile, fn *ast.FuncDecl, pkgVars, locals map[string]bool) []Finding {
	var findings []Finding
	reportedLines := make(map[int]bool)

	var scanStmts func(stmts []ast.Stmt, interacted bool) bool
	scanStmts = func(stmts []ast.Stmt, interacted bool) bool {
		for _, stmt := range stmts {
			if interacted {
				ast.Inspect(stmt, func(n ast.Node) bool {
					if isPkgMutationNode(n, pkgVars, locals) {
						line := pf.Fset.Position(n.Pos()).Line
						if !reportedLines[line] {
							reportedLines[line] = true
							findings = append(findings, pf.newFinding("GNO-005", n.Pos(), ""))
						}
					}
					return true
				})
			}

			switch s := stmt.(type) {
			case *ast.BlockStmt:
				interacted = scanStmts(s.List, interacted)
			case *ast.IfStmt:
				thenInteracted := scanStmts(s.Body.List, interacted)
				elseInteracted := false
				if s.Else != nil {
					switch e := s.Else.(type) {
					case *ast.BlockStmt:
						elseInteracted = scanStmts(e.List, interacted)
					case *ast.IfStmt:
						elseInteracted = scanStmts([]ast.Stmt{e}, interacted)
					}
				}
				if (thenInteracted && !endsWithReturn(s.Body.List)) || elseInteracted {
					interacted = true
				}
			case *ast.ForStmt:
				if scanStmts(s.Body.List, interacted) {
					interacted = true
				}
			case *ast.RangeStmt:
				if scanStmts(s.Body.List, interacted) {
					interacted = true
				}
			default:
				if !interacted && containsInteraction(stmt) {
					interacted = true
				}
			}
		}
		return interacted
	}

	scanStmts(fn.Body.List, false)
	return findings
}

// checkHardcodedAddresses implements the hardcoded bech32 address part of GNO-006.
func checkHardcodedAddresses(pf *parsedFile) []Finding {
	var findings []Finding
	ast.Inspect(pf.AST, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			val = lit.Value
		}
		if bech32AddrRegex.MatchString(val) {
			findings = append(findings, pf.newFinding(
				"GNO-006",
				lit.Pos(),
				"Hardcoded Gno bech32 address detected in string literal.",
			))
		}
		return true
	})
	return findings
}

func hasRealmParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "realm" {
			return true
		}
	}
	return false
}

func collectLocalNames(fn *ast.FuncDecl) map[string]bool {
	locals := make(map[string]bool)
	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			for _, name := range field.Names {
				locals[name.Name] = true
			}
		}
	}
	if fn.Type != nil && fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			for _, name := range field.Names {
				locals[name.Name] = true
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if s.Tok == token.DEFINE {
				for _, lhs := range s.Lhs {
					if ident, ok := lhs.(*ast.Ident); ok {
						locals[ident.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range s.Names {
				locals[name.Name] = true
			}
		}
		return true
	})
	return locals
}

func isPkgMutationNode(n ast.Node, pkgVars, locals map[string]bool) bool {
	switch node := n.(type) {
	case *ast.AssignStmt:
		if node.Tok == token.DEFINE {
			return false
		}
		for _, lhs := range node.Lhs {
			if root := rootIdentName(lhs); root != "" && pkgVars[root] && !locals[root] {
				return true
			}
		}
	case *ast.IncDecStmt:
		if root := rootIdentName(node.X); root != "" && pkgVars[root] && !locals[root] {
			return true
		}
	case *ast.CallExpr:
		if ident, ok := node.Fun.(*ast.Ident); ok && ident.Name == "delete" && len(node.Args) > 0 {
			if root := rootIdentName(node.Args[0]); root != "" && pkgVars[root] && !locals[root] {
				return true
			}
		}
	}
	return false
}

func rootIdentName(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.IndexExpr:
			expr = e.X
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
}

func containsInteraction(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if isSendCoinsCall(n) || isCrossCall(n) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isSendCoinsCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		return fun.Sel.Name == "SendCoins"
	case *ast.Ident:
		return fun.Name == "SendCoins"
	}
	return false
}

func isCrossCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name == "cross"
	case *ast.SelectorExpr:
		return fun.Sel.Name == "cross"
	}
	return false
}

func endsWithReturn(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	_, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	return ok
}
