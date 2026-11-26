// Copyright (c) 2026 Linx Software, Inc.
//
// linx-agent-sa is licensed under Mulan PSL v2.
//
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//
// http://license.coscl.org.cn/MulanPSL2
//
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

package python

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	pathpkg "path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Sensitive dictionary (frozen, table 29).
var (
	dangerousAPIs = map[string]bool{
		"builtins.eval": true, "builtins.exec": true, "builtins.compile": true,
		"os.system":        true,
		"subprocess.Popen": true, "subprocess.run": true, "subprocess.call": true,
		"subprocess.check_call": true, "subprocess.check_output": true,
	}
	networkSinks = map[string]bool{
		"requests.get": true, "requests.post": true, "requests.put": true,
		"requests.delete": true, "requests.patch": true, "requests.head": true,
		"requests.request": true, "urllib.request.urlopen": true,
		"urllib.request.Request": true, "urllib.request.urlretrieve": true,
		"socket.send": true, "socket.sendall": true, "socket.connect": true,
		"httpx.get": true, "httpx.post": true, "httpx.request": true,
		"http.client.HTTPConnection.request": true,
	}
	logSinks = map[string]bool{
		"logging.Logger.debug": true, "logging.Logger.info": true,
		"logging.Logger.warning": true, "logging.Logger.error": true,
		"logging.Logger.critical": true, "logging.Logger.exception": true,
		"print": true, "builtins.print": true,
	}
	fileSinks = map[string]bool{
		"builtins.open":           true,
		"pathlib.Path.write_text": true, "pathlib.Path.write_bytes": true,
	}
	sensitiveSources = map[string]bool{
		"os.getenv": true, "os.environ.get": true,
		"builtins.input": true,
	}
	sensitiveRoots = map[string]bool{
		"/etc/shadow": true, "/etc/sudoers": true,
	}
)

var (
	pemPrivateKeyPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	awsAccessKeyPattern  = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	githubTokenPattern   = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}\b`)
	openAITokenPattern   = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)
	secretNamePattern    = regexp.MustCompile(`(?i)(?:^|[_-])(api[_-]?key|access[_-]?key|secret|token|password|passwd|private[_-]?key|credential)(?:$|[_-])`)
)

// walkCalls traverses in stable source order, resolving API identity and
// evaluating arguments; unresolved targets produce diagnostics. It also
// collects function-scoped local constants for evaluation.
func walkCalls(f *fileState, n Node, unitID string) {
	if f == nil || n == nil || !f.checkContext() {
		return
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if !f.checkContext() {
			return
		}
		c := n.NamedChild(i)
		switch c.Kind() {
		case "call":
			evalCall(f, c, unitID, n)
			for j := uint(0); j < c.NamedChildCount(); j++ {
				walkCalls(f, c.NamedChild(j), unitID)
			}
		case "function_definition":
			if f.scopes != nil {
				fnID := unitID
				if f.unitByNode != nil {
					if resolved := f.unitByNode[c.ID()]; resolved != "" {
						fnID = resolved
					}
				}
				f.withCurrentFn(c, fnID, func() {
					f.localsFor(c)
					findCallsIn(f, c, fnID)
				})
			}
		case "class_definition":
			if f.scopes != nil {
				classID := unitID
				if f.unitByNode != nil {
					if resolved := f.unitByNode[c.ID()]; resolved != "" {
						classID = resolved
					}
				}
				f.withCurrentFn(c, classID, func() {
					f.localsFor(c)
					findCallsIn(f, c, classID)
				})
			}
		case "decorated_definition":
			// Visit the wrapper so its function/class child is dispatched with
			// its own CodeUnit, rather than walking that child's body as the parent.
			walkCalls(f, c, unitID)
		default:
			walkCalls(f, c, unitID)
		}
	}
}

// findCallsIn isolates calls inside a function definition with its own unit id.
func findCallsIn(f *fileState, fn Node, fnUnitID string) {
	if f == nil || fn == nil || !f.checkContext() {
		return
	}
	for i := uint(0); i < fn.NamedChildCount(); i++ {
		if !f.checkContext() {
			return
		}
		c := fn.NamedChild(i)
		switch c.Kind() {
		case "call":
			evalCall(f, c, fnUnitID, fn)
			for j := uint(0); j < c.NamedChildCount(); j++ {
				walkCalls(f, c.NamedChild(j), fnUnitID)
			}
		case "function_definition":
			nestedID := fnUnitID
			if f.unitByNode != nil {
				if resolved := f.unitByNode[c.ID()]; resolved != "" {
					nestedID = resolved
				}
			}
			f.withCurrentFn(c, nestedID, func() {
				f.localsFor(c)
				findCallsIn(f, c, nestedID)
			})
		default:
			walkCalls(f, c, fnUnitID)
		}
	}
}

// localsFor collects `NAME = literal` constants within a function body in
// source order. Later assignments do not retroactively affect earlier calls.
func (f *fileState) localsFor(fn Node) {
	f.localConstants = map[string][]localConstant{}
	body := fn.ChildByFieldName("body")
	if body == nil {
		return
	}
	var assignments []Node
	collectConstantAssignments(body, &assignments)
	sort.SliceStable(assignments, func(i, j int) bool {
		return assignments[i].StartByte() < assignments[j].StartByte()
	})
	values := map[string]string{}
	for _, assignment := range assignments {
		left := assignment.ChildByFieldName("left")
		if left == nil {
			continue
		}
		if left.Kind() != "identifier" {
			for _, name := range assignedNames(f.extractor, left) {
				delete(values, name)
				f.localConstants[name] = append(f.localConstants[name], localConstant{start: writeInvalidationStart(assignment)})
			}
			continue
		}
		name := f.extractor.text(left)
		// Loop headers, augmented writes, and conditional/repeated writes are
		// not inevitable. Invalidate rather than treating the last source-order
		// assignment as a proven constant.
		if uncertainLocalWrite(assignment) {
			delete(values, name)
			f.localConstants[name] = append(f.localConstants[name], localConstant{
				start: writeInvalidationStart(assignment), valid: false,
			})
			continue
		}
		right := assignment.ChildByFieldName("right")
		if right == nil {
			continue
		}
		ev := evalExpression(f.extractor, right, values)
		if !ev.Static || !isStaticScalarKind(ev.Kind) {
			delete(values, name)
			f.localConstants[name] = append(f.localConstants[name], localConstant{
				start: writeInvalidationStart(assignment), valid: false,
			})
			continue
		}
		values[name] = ev.Value
		f.localConstants[name] = append(f.localConstants[name], localConstant{
			value: ev.Value, start: assignment.StartByte(), valid: true,
		})
	}
}

type localConstant struct {
	value string
	start uint
	valid bool
}

type localAPIBinding struct {
	name     string
	identity string
	start    uint
}

// buildLocalAPIAliases records simple `name = imported.api` bindings in
// source order. Empty identities are retained as invalidations, so a later
// ordinary assignment cannot accidentally resurrect an older API binding.
func (f *fileState) buildLocalAPIAliases(root Node) {
	f.localAPIAliases = map[uintptr][]localAPIBinding{}
	var buildScope func(Node, Node, uintptr)
	buildScope = func(scopeNode, body Node, scopeID uintptr) {
		if body == nil {
			return
		}
		assignments := []Node{}
		collectConstantAssignments(body, &assignments)
		sort.SliceStable(assignments, func(i, j int) bool {
			return assignments[i].StartByte() < assignments[j].StartByte()
		})
		if scopeNode != nil {
			f.currentFn = scopeNode
		} else {
			f.currentFn = nil
		}
		for _, assignment := range assignments {
			left := assignment.ChildByFieldName("left")
			right := assignment.ChildByFieldName("right")
			if left == nil || left.Kind() != "identifier" {
				continue
			}
			identity := ""
			if !uncertainLocalWrite(assignment) && right != nil {
				if api, _, _, level := resolveAPI(f, right); api != "" && level != contract.FactUnresolved {
					identity = api
				}
			}
			name := f.extractor.text(left)
			f.localAPIAliases[scopeID] = append(f.localAPIAliases[scopeID], localAPIBinding{
				name:     name,
				identity: identity,
				start:    assignment.StartByte(),
			})
		}
	}
	buildScope(nil, root, 0)
	var visit func(Node)
	visit = func(n Node) {
		if n == nil {
			return
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			child := n.NamedChild(i)
			if child.Kind() != "function_definition" && child.Kind() != "class_definition" {
				visit(child)
				continue
			}
			body := child.ChildByFieldName("body")
			buildScope(child, body, child.ID())
			visit(child)
		}
	}
	visit(root)
	f.currentFn = nil
}

func (f *fileState) lookupLocalAPIAlias(name string, fnID uintptr, at uint) (string, bool) {
	if f == nil {
		return "", false
	}
	entries := f.localAPIAliases[fnID]
	var selected *localAPIBinding
	for i := range entries {
		if entries[i].name != name {
			continue
		}
		if entries[i].start <= at && (selected == nil || entries[i].start > selected.start) {
			selected = &entries[i]
		}
	}
	if selected == nil {
		return "", false
	}
	return selected.identity, true
}

func collectConstantAssignments(n Node, out *[]Node) {
	if n == nil {
		return
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		if c.Kind() == "assignment" || c.Kind() == "augmented_assignment" ||
			(c.Kind() == "for_statement" && c.ChildByFieldName("left") != nil) {
			*out = append(*out, c)
		}
		if c.Kind() != "function_definition" && c.Kind() != "class_definition" {
			collectConstantAssignments(c, out)
		}
	}
}

// uncertainLocalWrite reports writes that must not be treated as proven
// constants: loop headers, augmented assignment, and any write nested in
// conditional, repeated, or exception-handling control flow.
func uncertainLocalWrite(n Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "augmented_assignment", "for_statement":
		return true
	}
	return assignmentUnderControlFlow(n)
}

// assignmentUnderControlFlow reports writes whose execution is conditional or
// repeated. The analyzer intentionally does not attempt path-sensitive
// merging; invalidating these writes is the sound boundary for local constants.
func assignmentUnderControlFlow(n Node) bool {
	for parent := n.Parent(); parent != nil; parent = parent.Parent() {
		switch parent.Kind() {
		case "if_statement", "elif_clause", "else_clause",
			"for_statement", "while_statement", "try_statement",
			"except_clause", "finally_clause", "with_statement",
			"match_statement", "case_clause":
			return true
		}
	}
	return false
}

func (f *fileState) localsAt(at uint) map[string]string {
	out := map[string]string{}
	if f == nil {
		return out
	}
	for name, entries := range f.localConstants {
		var selected *localConstant
		for i := range entries {
			if entries[i].start <= at && (selected == nil || entries[i].start > selected.start) {
				selected = &entries[i]
			}
		}
		if selected != nil && selected.valid {
			out[name] = selected.value
		}
	}
	return out
}

// evalCall resolves API identity for a call expression and emits a Call fact.
func evalCall(f *fileState, call Node, unitID string, _ Node) {
	funcNode := call.ChildByFieldName("function")
	if funcNode == nil {
		return
	}
	loc := nodeLoc(funcNode)
	api, rawName, shadowed, factLevel := resolveAPI(f, funcNode)
	factRawName := rawName
	if factLevel == contract.FactUnresolved {
		factRawName = safeRawCallee(rawName)
	}

	callFact := CallFact{
		ID:            fmt.Sprintf("node:%s:call:%d-%d", f.facts.FileID, loc.StartByte, loc.EndByte),
		CodeUnitID:    unitID,
		APIIdentity:   api,
		RawName:       factRawName,
		Location:      loc,
		ArgumentState: ArgUnknown,
		FactLevel:     factLevel,
		IsShadowed:    shadowed,
	}
	// Evaluate arguments.
	var args []ArgFact
	dynamic := false
	unpackedArguments := false
	positionalArguments := 0
	for i := uint(0); i < call.NamedChildCount(); i++ {
		c := call.NamedChild(i)
		switch c.Kind() {
		case "argument_list":
			for j := uint(0); j < c.NamedChildCount(); j++ {
				argNode := c.NamedChild(j)
				if argNode.Kind() == "dictionary_splat" || argNode.Kind() == "list_splat" {
					unpackedArguments = true
				}
				if !isKeywordArgument(argNode) {
					positionalArguments++
				}
				name := ""
				valueNode := argNode
				if isKeywordArgument(argNode) {
					if nameNode := argNode.ChildByFieldName("name"); nameNode != nil {
						name = f.extractor.text(nameNode)
					}
					if value := argNode.ChildByFieldName("value"); value != nil {
						valueNode = value
					}
				}
				ev := evalExpression(f.extractor, valueNode, f.localsAt(call.StartByte()))
				args = append(args, ArgFact{Index: len(args), Name: name, Value: ev.Value, Kind: ev.Kind, Summary: ev.Summary})
				if !ev.Static {
					dynamic = true
				}
			}
		}
	}
	if len(args) > 0 {
		if dynamic {
			callFact.ArgumentState = ArgDynamic
		} else {
			callFact.ArgumentState = ArgStatic
		}
	} else {
		callFact.ArgumentState = ArgUnknown
	}
	callFact.Args = args
	if !shadowed && factLevel != contract.FactUnresolved {
		if api == "os.system" {
			v := true
			callFact.ShellExecution = &v
		} else if strings.HasPrefix(api, "subprocess.") && dangerousAPIs[api] {
			v := false
			callFact.ShellExecution = &v
			for _, arg := range args {
				if arg.Name == "shell" {
					callFact.ShellExecution = nil
					if arg.Kind == "bool" {
						v := strings.EqualFold(arg.Value, "true")
						callFact.ShellExecution = &v
					}
				}

			}
			// *args/**kwargs and additional Popen positional arguments may supply shell.
			if unpackedArguments || positionalArguments > 1 {
				callFact.ShellExecution = nil
			}
		}
	}
	callFact.ExecutionCommand, callFact.ExecutionUncertain = executionCommand(f, call, callFact)
	callFact.ExecutionLocation = nodeLoc(call)
	callFact.CommandClass = classifyCommand(callFact.APIIdentity, args)
	callFact.ReceiverPath = staticPathReceiver(funcNode)
	callFact.Permissions = permissionsForCall(callFact.APIIdentity, callFact.CommandClass, args, callFact.ReceiverPath)

	// Dynamic or unresolved call targets and payloads are outside this
	// analyzer's scope. Preserve their unresolved facts so downstream checks
	// remain conservative, but do not emit a diagnostic for this expected
	// limitation. Diagnostics below are reserved for failed/limited attempts
	// to analyze supported static embedded-code candidates.
	f.facts.Calls = append(f.facts.Calls, callFact)

	// Endpoint detection from URL string literals in request-like calls.
	detectEndpointCall(f, api, rawName, funcNode, args, loc)

	// Sensitive material: env reads and secret patterns.
	detectSensitiveCall(f, api, funcNode, args, loc)

	// Embedded code candidate for eval/exec/compile static strings.
	if (api == "builtins.eval" || api == "builtins.exec" || api == "builtins.compile") && isStaticStringArg(0, args) {
		f.collectEmbeddedCodeCandidate(args[0].Value, loc)
	}
	if (api == "builtins.__import__" || api == "importlib.import_module") && isStaticStringArg(0, args) {
		// Dynamic imports are never executed. The static payload is still
		// reparsed once so a source-shaped payload remains analyzable under
		// the same embedded-code budget as eval/exec/compile.
		f.collectEmbeddedCodeCandidate(args[0].Value, loc)
	}
}

// isStaticStringArg reports whether args[i] is a fully static string literal
// (string or simple concatenation) with a usable value.
func isStaticStringArg(i int, args []ArgFact) bool {
	if i < 0 || i >= len(args) {
		return false
	}
	a := args[i]
	return (a.Kind == "string" || a.Kind == "concat" || a.Kind == "concatenated_string") && a.Value != ""
}

func safeRawCallee(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "<unresolved-call>"
	}
	// A plain dotted/identifier spelling is useful for diagnostics and does
	// not carry argument data. Any expression-bearing spelling is reduced to
	// a fixed marker so paths, literals, and source fragments cannot cross the
	// parser boundary.
	if strings.ContainsAny(raw, "()'\"`/\\") {
		return "<unresolved-call>"
	}
	return raw
}

func isKeywordArgument(n Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind() {
	case "keyword_argument", "named_argument":
		return true
	}
	return n.ChildByFieldName("value") != nil && n.ChildByFieldName("name") != nil
}

func classifyCommand(api string, args []ArgFact) string {
	if api != "os.system" &&
		!strings.HasPrefix(api, "subprocess.") &&
		api != "builtins.eval" && api != "builtins.exec" && api != "builtins.compile" {
		return ""
	}
	if len(args) == 0 || !isStaticStringKind(args[0].Kind) || args[0].Value == "" {
		return "unknown"
	}
	fields := strings.Fields(strings.TrimSpace(args[0].Value))
	if len(fields) == 0 {
		return "unknown"
	}
	name := strings.ToLower(fields[0])
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	switch name {
	case "sh", "bash", "pwsh", "cmd":
		return "shell"
	case "curl", "wget", "nc", "socat":
		return "network"
	case "sudo", "su", "systemctl":
		return "privilege_or_service"
	case "chmod", "chown", "rm", "dd", "mkfs":
		return "filesystem_or_disk"
	case "docker", "podman", "kubectl":
		if len(fields) > 1 && strings.EqualFold(fields[1], "exec") {
			return "container_exec"
		}
	}
	return "other"
}

// resolveAPI determines the canonical API identity of a callee.
func resolveAPI(f *fileState, callee Node) (api, raw string, shadowed bool, level contract.FactLevel) {
	raw = f.extractor.text(callee)
	switch callee.Kind() {
	case "identifier":
		name := raw
		fnID := uintptr(0)
		if f.currentFn != nil {
			fnID = f.currentFn.ID()
		}
		if identity, bound := f.lookupLocalAPIAlias(name, fnID, callee.StartByte()); bound {
			if identity == "" {
				return "", name, true, contract.FactUnresolved
			}
			return identity, name, false, contract.FactObservation
		}
		if f.imports != nil {
			if als := f.imports.LookupAt(name, scopeIDsFor(f), callee.StartByte()); len(als) > 0 {
				// Determine if any alias is shadowed in the current function.
				if f.scopes.IsShadowedAt(name, fnID, callee.StartByte()) {
					return "", name, true, contract.FactUnresolved
				}
				// Prefer the latest non-star, non-dynamic canonical. Unknown
				// imported APIs are still facts; only their semantics remain
				// outside the frozen dictionary.
				for _, a := range als {
					if a.Star || a.Dynamic {
						continue
					}
					return a.Canonical, name, false, contract.FactObservation
				}
				return "", name, false, contract.FactObservation
			}
		}
		// There is no known API identity to invalidate for an arbitrary local
		// name. Keep IsShadowed reserved for a builtin (or imported) identity
		// that was actually rebound; a module-level `def system()` is simply an
		// unresolved local call.
		if f.scopes != nil && isBuiltin(name) && f.scopes.IsShadowedAt(name, fnID, callee.StartByte()) {
			return "", name, true, contract.FactUnresolved
		}
		if f.imports != nil && f.imports.HasStarAt(scopeIDsFor(f), callee.StartByte()) {
			return "", name, false, contract.FactUnresolved
		}
		if isBuiltin(name) {
			return "builtins." + name, name, false, contract.FactObservation
		}
		return "", name, false, contract.FactUnresolved
	case "attribute":
		// dotted attribute: resolve object via import alias.
		obj := callee.ChildByFieldName("object")
		attr := callee.ChildByFieldName("attribute")
		if obj == nil || attr == nil {
			return "", raw, false, contract.FactUnresolved
		}
		objText := f.extractor.text(obj)
		attrText := f.extractor.text(attr)
		fnID := uintptr(0)
		if f.currentFn != nil {
			fnID = f.currentFn.ID()
		}
		if identity, bound := f.lookupLocalAPIAlias(objText, fnID, callee.StartByte()); bound {
			if identity == "" {
				return "", raw, true, contract.FactUnresolved
			}
			return identity + "." + attrText, raw, false, contract.FactObservation
		}
		// Resolve dotted imports as a single path. This avoids appending an
		// already-imported suffix twice (import urllib.request;
		// urllib.request.urlopen -> urllib.request.urlopen).
		if dotted := resolveImportedDottedAPI(f, callee); dotted != "" {
			return dotted, raw, false, contract.FactObservation
		}
		// Case: subprocess.run(...) → attribute "subprocess" resolved as import.
		if f.imports != nil {
			if als := f.imports.LookupAt(objText, scopeIDsFor(f), callee.StartByte()); len(als) > 0 {
				if f.scopes.IsShadowedAt(objText, fnID, callee.StartByte()) {
					return "", raw, true, contract.FactUnresolved
				}
				for _, a := range als {
					if a.Star {
						continue
					}
					canonical := a.Canonical + "." + attrText
					return canonical, raw, false, contract.FactObservation
				}
			}
		}
		// Case: os.environ.get → object is attribute os.environ.
		if obj.Kind() == "attribute" {
			inner, _, _, lvl := resolveAPI(f, obj)
			if inner != "" {
				return inner + "." + attrText, raw, false, lvl
			}
		}
		// Support simple constructor receivers such as
		// `Path("/etc/shadow").read_text()`. The receiver itself remains
		// bounded to a direct imported constructor; no arbitrary expression
		// evaluation is attempted.
		if obj.Kind() == "call" {
			constructor := obj.ChildByFieldName("function")
			if constructor != nil {
				inner, _, _, lvl := resolveAPI(f, constructor)
				if inner != "" {
					return inner + "." + attrText, raw, false, lvl
				}
			}
		}
		return "", raw, false, contract.FactUnresolved
	default:
		return "", raw, false, contract.FactUnresolved
	}
}

func resolveImportedDottedAPI(f *fileState, n Node) string {
	if f == nil || f.imports == nil || n == nil {
		return ""
	}
	var parts []string
	var flatten func(Node) bool
	flatten = func(cur Node) bool {
		if cur == nil {
			return false
		}
		if cur.Kind() == "identifier" {
			parts = append(parts, f.extractor.text(cur))
			return true
		}
		if cur.Kind() != "attribute" {
			return false
		}
		obj := cur.ChildByFieldName("object")
		attr := cur.ChildByFieldName("attribute")
		if !flatten(obj) || attr == nil {
			return false
		}
		parts = append(parts, f.extractor.text(attr))
		return true
	}
	if !flatten(n) || len(parts) < 2 {
		return ""
	}
	fnID := uintptr(0)
	if f.currentFn != nil {
		fnID = f.currentFn.ID()
	}
	if f.scopes != nil && f.scopes.IsShadowedAt(parts[0], fnID, n.StartByte()) {
		return ""
	}
	aliases := f.imports.LookupAt(parts[0], scopeIDsFor(f), n.StartByte())
	for _, alias := range aliases {
		if alias.Star || alias.Dynamic || alias.Canonical == "" {
			continue
		}
		canonicalParts := strings.Split(alias.Canonical, ".")
		rest := parts[1:]
		overlap := 0
		maxOverlap := len(canonicalParts)
		if len(rest) < maxOverlap {
			maxOverlap = len(rest)
		}
		for candidate := maxOverlap; candidate > 0; candidate-- {
			match := true
			for i := 0; i < candidate; i++ {
				if canonicalParts[len(canonicalParts)-candidate+i] != rest[i] {
					match = false
					break
				}
			}
			if match {
				overlap = candidate
				break
			}
		}
		if overlap == 0 {
			return alias.Canonical + "." + strings.Join(rest, ".")
		}
		return alias.Canonical + "." + strings.Join(rest[overlap:], ".")
	}
	return ""
}

// currentFn is set during per-function call discovery to enable shadow checks.
func (f *fileState) withCurrentFn(fn Node, fnID string, body func()) {
	prev := f.currentFn
	f.currentFn = fn
	prevID := f.currentFnID
	f.currentFnID = fnID
	prevConstants := f.localConstants
	body()
	f.localConstants = prevConstants
	f.currentFn = prev
	f.currentFnID = prevID
}

func isDangerousOrKnownAPI(api string) bool {
	return isDangerousAPI(api) || isNetworkSinkAPI(api) || isLogSinkAPI(api) ||
		isFileSinkAPI(api) || isSensitiveSourceAPI(api)
}

func isDangerousAPI(api string) bool {
	if dangerousAPIs[api] {
		return true
	}
	return api == "os.system" || strings.HasPrefix(api, "subprocess.")
}

func isNetworkSinkAPI(api string) bool {
	if networkSinks[api] {
		return true
	}
	return strings.HasPrefix(api, "requests.") ||
		strings.HasPrefix(api, "httpx.") ||
		strings.HasPrefix(api, "urllib.request.") ||
		strings.HasPrefix(api, "http.client.") ||
		api == "socket.send" || api == "socket.sendall"
}

func isLogSinkAPI(api string) bool {
	if logSinks[api] {
		return true
	}
	return strings.HasPrefix(api, "logging.Logger.") ||
		strings.HasPrefix(api, "logging.")
}

func isFileSinkAPI(api string) bool {
	if fileSinks[api] {
		return true
	}
	return api == "pathlib.Path.write_text" || api == "pathlib.Path.write_bytes"
}

func scopeIDsFor(f *fileState) []uintptr {
	if f == nil || f.currentFn == nil {
		return []uintptr{0}
	}
	ids := make([]uintptr, 0, 3)
	for n := f.currentFn; n != nil; n = n.Parent() {
		switch n.Kind() {
		case "function_definition", "class_definition":
			ids = append(ids, n.ID())
		}
	}
	ids = append(ids, 0)
	return ids
}

func isBuiltin(name string) bool {
	switch name {
	case "eval", "exec", "compile", "open", "print", "input", "getattr", "globals", "locals",
		"__import__", "abs", "len", "str", "int", "float", "list", "dict", "set", "tuple",
		"range", "enumerate", "zip", "map", "filter", "sorted", "sum", "min", "max":
		return true
	}
	return false
}

func nodeLoc(n Node) Location {
	sp, ep := n.StartPosition(), n.EndPosition()
	return Location{
		StartLine: uint32(sp.Row) + 1, StartColumn: uint32(sp.Column),
		EndLine: uint32(ep.Row) + 1, EndColumn: uint32(ep.Column),
		StartByte: uint64(n.StartByte()), EndByte: uint64(n.EndByte()),
	}
}

// ---------------------------------------------------------------------------
// Endpoint detection
// ---------------------------------------------------------------------------

// detectEndpointCall recognizes URL string literals in request-like calls and
// from direct URL string constant assignments in the call vicinity.
func detectEndpointCall(f *fileState, api, raw string, callee Node, args []ArgFact, loc Location) {
	if isNetworkSinkAPI(api) {
		if arg, ok := endpointStringArg(api, args); ok {
			if ep := parseURL(arg.Value); ep != nil {
				ep.ID = fmt.Sprintf("node:%s:endpoint:%d-%d:%s", f.facts.FileID, loc.StartByte, loc.EndByte, hashOf(arg.Value)[:16])
				ep.OwnerNodeID = f.facts.FileID
				if f.currentFnID != "" {
					ep.OwnerNodeID = f.currentFnID
				}
				ep.Location = loc
				ep.FactLevel = contract.FactObservation
				f.facts.Endpoints = append(f.facts.Endpoints, *ep)
			}
		}
	}
	_ = raw
	_ = callee
}

func parseURL(u string) *EndpointFact {
	raw := strings.TrimSpace(u)
	if raw == "" || strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil {
		return nil
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return nil
	}
	if parsed.Host == "" || parsed.Opaque != "" {
		return nil
	}
	if parsed.Fragment != "" || strings.HasSuffix(parsed.Host, ":") {
		return nil
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return nil
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return nil
	}
	var port *uint32
	if rawPort := parsed.Port(); rawPort != "" {
		n, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || n == 0 {
			return nil
		}
		value := uint32(n)
		port = &value
	}
	pathTemplate := parsed.EscapedPath()
	if pathTemplate == "" {
		pathTemplate = "/"
	}
	if parsed.RawQuery != "" {
		pathTemplate += "?" + parsed.RawQuery
	}
	return &EndpointFact{Scheme: scheme, Host: host, Port: port, PathTemplate: pathTemplate}
}

func endpointStringArg(api string, args []ArgFact) (ArgFact, bool) {
	// Named URL parameters always win. The positional form differs between
	// requests-like APIs (url first) and HTTP client methods (method, url).
	for _, arg := range args {
		if !isStaticStringKind(arg.Kind) || arg.Value == "" {
			continue
		}
		if arg.Name == "url" || arg.Name == "uri" || arg.Name == "endpoint" {
			return arg, true
		}
	}
	if api == "requests.request" || api == "http.client.HTTPConnection.request" {
		for i, arg := range args {
			if i == 1 && arg.Name == "" && isStaticStringKind(arg.Kind) && arg.Value != "" {
				return arg, true
			}
		}
		return ArgFact{}, false
	}
	return firstStringArg(args)
}

// detectParameterSources emits one redacted source fact for each function
// parameter. Parameter values are unknown at analysis time, but the binding is
// a valid same-function taint source and must therefore have a graph identity.
func detectParameterSources(f *fileState) []SensitiveFact {
	if f == nil || f.root == nil {
		return nil
	}
	var out []SensitiveFact
	seen := map[string]bool{}
	var visit func(Node)
	visit = func(n Node) {
		if n == nil {
			return
		}
		if n.Kind() == "function_definition" {
			unitID := f.unitByNode[n.ID()]
			if unitID == "" {
				unitID = f.facts.FileID
			}
			if params := n.ChildByFieldName("parameters"); params != nil {
				var names []parameterBinding
				collectParameterBindings(params, f.extractor.text, &names)
				for _, binding := range names {
					key := fmt.Sprintf("%s:%d:%d:%s", unitID, binding.node.StartByte(), binding.node.EndByte(), binding.name)
					if seen[key] {
						continue
					}
					seen[key] = true
					out = append(out, SensitiveFact{
						ID:          fmt.Sprintf("node:%s:parameter:%d-%d:%s", f.facts.FileID, binding.node.StartByte(), binding.node.EndByte(), hashOf(binding.name)[:12]),
						OwnerNodeID: unitID,
						Kind:        "parameter",
						Location:    nodeLoc(binding.node),
						ValueDigest: hashOf("parameter:" + binding.name),
						Placeholder: true,
						FactLevel:   contract.FactInference,
					})
				}
			}
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			visit(n.NamedChild(i))
		}
	}
	visit(f.root)
	return out
}

type parameterBinding struct {
	name string
	node Node
}

// collectParameterBindings extracts only binding names, avoiding identifiers
// in annotations and default-value expressions.
func collectParameterBindings(n Node, text func(Node) string, out *[]parameterBinding) {
	if n == nil {
		return
	}
	switch n.Kind() {
	case "identifier":
		if name := text(n); name != "" {
			*out = append(*out, parameterBinding{name: name, node: n})
		}
		return
	case "default_parameter", "typed_parameter", "typed_default_parameter",
		"list_splat_pattern", "dictionary_splat_pattern":
		if name := n.ChildByFieldName("name"); name != nil && name.Kind() == "identifier" {
			*out = append(*out, parameterBinding{name: text(name), node: name})
			return
		}
		// Older grammar revisions may not expose a name field. In that case
		// take the first identifier and do not descend into the default value.
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			if c.Kind() == "identifier" {
				*out = append(*out, parameterBinding{name: text(c), node: c})
				return
			}
		}
		return
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		collectParameterBindings(n.NamedChild(i), text, out)
	}
}

// ---------------------------------------------------------------------------
// Sensitive material
// ---------------------------------------------------------------------------

func detectSensitiveCall(f *fileState, api string, callee Node, args []ArgFact, loc Location) {
	var kind string
	switch {
	case isSensitiveSourceAPI(api):
		kind = "env_read"
	case osEnvironRead(api):
		kind = "env_read"
	case api == "builtins.open" && sensitiveReadOpen(args):
		kind = "sensitive_file"
	case (api == "pathlib.Path.read_text" || api == "pathlib.Path.read_bytes") && isSensitivePathReceiver(callee):
		kind = "sensitive_file"
	default:
		return
	}
	owner := f.facts.FileID
	if f.currentFnID != "" {
		owner = f.currentFnID
	}
	f.facts.SensitiveMaterial = append(f.facts.SensitiveMaterial, SensitiveFact{
		ID:          fmt.Sprintf("node:%s:sensitive:%d-%d:%s", f.facts.FileID, loc.StartByte, loc.EndByte, kind),
		OwnerNodeID: owner,
		Kind:        kind,
		Location:    loc,
		ValueDigest: hashOf(api),
		Placeholder: false,
		FactLevel:   contract.FactObservation,
	})
	_ = callee
}

func osEnvironRead(api string) bool {
	return strings.HasPrefix(api, "os.environ") // os.environ[...] via attribute resolution
}

func isSensitivePathArg(args []ArgFact) bool {
	for i, arg := range args {
		if arg.Name == "" && i != 0 {
			continue
		}
		if arg.Name != "" && arg.Name != "path" && arg.Name != "file" && arg.Name != "name" {
			continue
		}
		if isStaticStringKind(arg.Kind) && isSensitivePath(arg.Value) {
			return true
		}
	}
	return false
}

func isSensitivePathReceiver(callee Node) bool {
	if callee == nil || callee.Kind() != "attribute" {
		return false
	}
	obj := callee.ChildByFieldName("object")
	if obj == nil || obj.Kind() != "call" {
		return false
	}
	for i := uint(0); i < obj.NamedChildCount(); i++ {
		argList := obj.NamedChild(i)
		if argList.Kind() != "argument_list" {
			continue
		}
		for j := uint(0); j < argList.NamedChildCount(); j++ {
			arg := argList.NamedChild(j)
			if arg.Kind() == "string" {
				return isSensitivePath(evalStringValue(arg))
			}
		}
	}
	return false
}

func evalStringValue(n Node) string {
	if n == nil {
		return ""
	}
	raw := n.Text()
	if ev := evalStringLiteral(raw); ev.Static {
		return ev.Value
	}
	return ""
}

func isSensitivePath(path string) bool {
	path = strings.TrimSpace(strings.ReplaceAll(path, `\`, `/`))
	if path == "" {
		return false
	}
	path = pathpkg.Clean(path)
	if path == "." || path == ".." || strings.HasPrefix(path, "../") {
		return false
	}
	// Relative forms are accepted only when their first component is already
	// a sensitive root; traversal outside the current artifact is never
	// inferred as sensitive because the target cannot be proven.
	if path == ".ssh" || strings.HasPrefix(path, ".ssh/") ||
		path == "root" || strings.HasPrefix(path, "root/") {
		return true
	}
	if strings.HasPrefix(path, "~/") {
		homeRelative := strings.TrimPrefix(path, "~/")
		if homeRelative == ".ssh" || strings.HasPrefix(homeRelative, ".ssh/") {
			return true
		}
	}
	for root := range sensitiveRoots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	if path == "/root" || strings.HasPrefix(path, "/root/") {
		return true
	}
	if isHomeSSHPath(path) {
		return true
	}
	return isSecretDirectoryPath(path)
}

func isHomeSSHPath(path string) bool {
	if strings.HasPrefix(path, "/home/") {
		rest := strings.TrimPrefix(path, "/home/")
		return strings.HasPrefix(rest, ".ssh/") || strings.HasSuffix(rest, "/.ssh") ||
			strings.Contains(rest, "/.ssh/")
	}
	if strings.HasPrefix(path, "home/") {
		rest := strings.TrimPrefix(path, "home/")
		return strings.HasPrefix(rest, ".ssh/") || strings.HasSuffix(rest, "/.ssh") ||
			strings.Contains(rest, "/.ssh/")
	}
	return false
}

func isSecretDirectoryPath(path string) bool {
	for _, prefix := range []string{"/var/run/secrets/", "var/run/secrets/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	if strings.HasPrefix(path, "/var/lib/") {
		rest := strings.TrimPrefix(path, "/var/lib/")
		return strings.HasPrefix(rest, "secrets/") || strings.HasSuffix(rest, "/secrets") ||
			strings.Contains(rest, "/secrets/")
	}
	if strings.HasPrefix(path, "var/lib/") {
		rest := strings.TrimPrefix(path, "var/lib/")
		return strings.HasPrefix(rest, "secrets/") || strings.HasSuffix(rest, "/secrets") ||
			strings.Contains(rest, "/secrets/")
	}
	return false
}

// detectEndpoints walks the tree for assignments of http(s) URL string
// literals (e.g. `URL = "https://internal/api"` or `BASE_URL = "http://..."`)
// and records EndpointFact observations.
func detectEndpoints(f *fileState) []EndpointFact {
	var out []EndpointFact
	if f.facts == nil {
		return out
	}
	seen := map[string]bool{}
	for _, c := range f.facts.Calls {
		// Request call endpoints are already captured by detectEndpointCall.
		_ = c
	}
	// Walk assignments at module and function scope for URL constants.
	var walkStrings func(Node, map[string]string, string)
	walkStrings = func(n Node, locals map[string]string, owner string) {
		if n == nil {
			return
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			if c.Kind() == "for_statement" || c.Kind() == "while_statement" {
				var writes []Node
				collectConstantAssignments(c, &writes)
				writes = append(writes, c)
				for _, write := range writes {
					for _, name := range assignedNames(f.extractor, write.ChildByFieldName("left")) {
						delete(locals, name)
					}
				}
			}
			if c.Kind() == "assignment" || c.Kind() == "augmented_assignment" ||
				(c.Kind() == "for_statement" && c.ChildByFieldName("left") != nil) {
				left := c.ChildByFieldName("left")
				if uncertainLocalWrite(c) {
					for _, name := range assignedNames(f.extractor, left) {
						delete(locals, name)
					}
				} else if c.Kind() == "assignment" {
					if right := c.ChildByFieldName("right"); right != nil {
						ev := evalExpression(f.extractor, right, locals)
						if ev.Static && isStaticStringKind(ev.Kind) && ev.Value != "" {
							if ep := parseURL(ev.Value); ep != nil {
								id := fmt.Sprintf("node:%s:endpoint:%d-%d:%s",
									f.facts.FileID, c.StartByte(), c.EndByte(), hashOf(ev.Value)[:12])
								if !seen[id] {
									seen[id] = true
									ep.ID = id
									ep.OwnerNodeID = owner
									ep.Location = nodeLoc(c)
									ep.FactLevel = contract.FactObservation
									out = append(out, *ep)
								}
							}
						}
						if left != nil && left.Kind() == "identifier" && ev.Static && isStaticScalarKind(ev.Kind) {
							locals[f.extractor.text(left)] = ev.Value
						} else {
							for _, name := range assignedNames(f.extractor, left) {
								delete(locals, name)
							}
						}
					}
				}
			}
			switch c.Kind() {
			case "function_definition":
				fnID := owner
				if resolved := f.unitByNode[c.ID()]; resolved != "" {
					fnID = resolved
				}
				walkStrings(c.ChildByFieldName("body"), cloneStringMap(locals), fnID)
			case "class_definition":
				classID := owner
				if resolved := f.unitByNode[c.ID()]; resolved != "" {
					classID = resolved
				}
				walkStrings(c.ChildByFieldName("body"), cloneStringMap(locals), classID)
			default:
				walkStrings(c, locals, owner)
			}
		}
	}
	// Use the scope table's module root AST backstop (not the *Scope).
	if f.scopes != nil && f.scopes.Root != nil {
		walkStrings(f.scopes.Root, map[string]string{}, f.facts.FileID)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// detectEnvSensitive walks assignments to variables named like secrets and
// records SensitiveMaterial facts (never the raw value).
func detectEnvSensitive(f *fileState) []SensitiveFact {
	var out []SensitiveFact
	if f == nil || f.root == nil {
		return out
	}
	seen := make(map[string]bool)
	for _, existing := range f.facts.SensitiveMaterial {
		seen[sensitiveFactKey(existing.Location, existing.Kind, existing.ValueDigest)] = true
	}
	var visit func(Node, string)
	visit = func(n Node, owner string) {
		if n == nil {
			return
		}
		if unitID := f.unitByNode[n.ID()]; unitID != "" {
			owner = unitID
		}
		switch n.Kind() {
		case "string", "concatenated_string":
			ev := evalExpression(f.extractor, n, f.localsAt(n.StartByte()))
			if ev.Static && ev.Value != "" {
				if kind, ok := sensitiveLiteralKind(ev.Value); ok {
					addSensitive(&out, seen, f, owner, kind, nodeLoc(n), ev.Value, false)
				}
			}
		case "subscript":
			if obj := n.ChildByFieldName("object"); obj != nil {
				api, _, _, _ := resolveAPI(f, obj)
				if osEnvironRead(api) {
					loc := nodeLoc(n)
					addSensitive(&out, seen, f, owner, "env_read", loc, f.extractor.text(n), false)
				}
			}
		case "assignment":
			left := n.ChildByFieldName("left")
			right := n.ChildByFieldName("right")
			if left != nil && right != nil && left.Kind() == "identifier" {
				name := f.extractor.text(left)
				ev := evalExpression(f.extractor, right, f.localsAt(right.StartByte()))
				if ev.Static && ev.Value != "" && secretNamePattern.MatchString(name) && looksLikeSecretValue(ev.Value) {
					kind, level := sensitiveNameKind(name), contract.FactInference
					if literalKind, ok := sensitiveLiteralKind(ev.Value); ok {
						kind, level = literalKind, contract.FactObservation
					} else if nonCredentialTokenValue(name, ev.Value) {
						break
					}
					addSensitiveAtLevel(&out, seen, f, owner, kind, nodeLoc(right), ev.Value, false, level)
				}
			}
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			if c.Kind() == "function_definition" || c.Kind() == "class_definition" {
				visit(c, owner)
				continue
			}
			visit(c, owner)
		}
	}
	visit(f.root, f.facts.FileID)
	return out
}

func sensitiveLiteralKind(value string) (string, bool) {
	switch {
	case pemPrivateKeyPattern.MatchString(value):
		return "private-key", true
	case awsAccessKeyPattern.MatchString(value):
		return "cloud-access-key", true
	case githubTokenPattern.MatchString(value), openAITokenPattern.MatchString(value):
		return "api-token", true
	default:
		return "", false
	}
}

func sensitiveNameKind(name string) string {
	name = strings.ToLower(name)
	switch {
	case strings.Contains(name, "password"), strings.Contains(name, "passwd"):
		return "password"
	case strings.Contains(name, "private"):
		return "private-key"
	case strings.Contains(name, "credential"):
		return "generic-credential"
	case strings.Contains(name, "token"), strings.Contains(name, "key"):
		return "api-token"
	default:
		return "generic-credential"
	}
}

func isPlaceholder(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if strings.Contains(v, "${") || strings.Contains(v, "<") || strings.Contains(v, ">") {
		return true
	}
	switch v {
	case "example", "dummy", "changeme", "test", "xxxx", "password", "secret", "token":
		return true
	}
	return strings.HasPrefix(v, "example_") || strings.HasPrefix(v, "your_")
}

var controlMarkerPattern = regexp.MustCompile(`^#{2,}[A-Z0-9][A-Z0-9 _:-]*#{2,}$`)
var nonCredentialTokenPattern = regexp.MustCompile(`(?i)(?:^|_)(?:retry|exit|forfeit|page|pagination|cursor|lexer|parser|syntax|delimiter|separator|eos|bos|end_of_text)(?:_|$)`)

var nonCredentialTokenValuePattern = regexp.MustCompile(`(?i)^(?:next|previous|page|cursor|identifier|punctuation|separator|delimiter|end|begin|bos|eos)(?:[-_:/ ]|$)`)

func nonCredentialTokenValue(name, value string) bool {
	return strings.Contains(strings.ToLower(name), "token") && nonCredentialTokenPattern.MatchString(name) &&
		nonCredentialTokenValuePattern.MatchString(strings.TrimSpace(value))
}

func looksLikeSecretValue(value string) bool {
	if isPlaceholder(value) || controlMarkerPattern.MatchString(value) || len(value) < 8 {
		return false
	}
	unique := map[byte]struct{}{}
	for i := 0; i < len(value); i++ {
		unique[value[i]] = struct{}{}
	}
	return len(unique) >= 3
}

func addSensitive(out *[]SensitiveFact, seen map[string]bool, f *fileState, owner, kind string, loc Location, value string, placeholder bool) {
	addSensitiveAtLevel(out, seen, f, owner, kind, loc, value, placeholder, contract.FactObservation)
}

func addSensitiveAtLevel(out *[]SensitiveFact, seen map[string]bool, f *fileState, owner, kind string, loc Location, value string, placeholder bool, level contract.FactLevel) {
	digest := hashOf(value)
	key := sensitiveFactKey(loc, kind, digest)
	if seen[key] {
		return
	}
	for i := range *out {
		existing := &(*out)[i]
		if existing.Location.StartByte == loc.StartByte && existing.Location.EndByte == loc.EndByte {
			if sensitiveKindRank(existing.Kind) >= sensitiveKindRank(kind) {
				return
			}
			delete(seen, sensitiveFactKey(existing.Location, existing.Kind, existing.ValueDigest))
			*existing = SensitiveFact{
				ID:          fmt.Sprintf("node:%s:sensitive:%d-%d:%s", f.facts.FileID, loc.StartByte, loc.EndByte, kind),
				OwnerNodeID: owner,
				Kind:        kind, Location: loc, ValueDigest: digest,
				Placeholder: placeholder, FactLevel: level,
			}
			seen[key] = true
			return
		}
	}
	seen[key] = true
	*out = append(*out, SensitiveFact{
		ID:          fmt.Sprintf("node:%s:sensitive:%d-%d:%s", f.facts.FileID, loc.StartByte, loc.EndByte, kind),
		OwnerNodeID: owner,
		Kind:        kind, Location: loc, ValueDigest: digest,
		Placeholder: placeholder, FactLevel: level,
	})
}

func sensitiveKindRank(kind string) int {
	switch kind {
	case "private_key":
		return 4
	case "token":
		return 3
	case "password":
		return 2
	case "secret":
		return 1
	default:
		return 0
	}
}

func sensitiveFactKey(loc Location, kind, digest string) string {
	return fmt.Sprintf("%d:%d:%s:%s", loc.StartByte, loc.EndByte, kind, digest)
}

// collectEmbeddedCodeCandidate records a diagnostic-capable candidate for
// eval/exec/compile static literal payloads (bounded recursion 1 layer).
func (f *fileState) collectEmbeddedCodeCandidate(code string, loc Location) {
	if len(code) > 1<<20 {
		f.facts.Diagnostics = append(f.facts.Diagnostics, DiagnosticFact{
			Code: "PYTHON_UNRESOLVED", Level: "WARN",
			Message:    "embedded code candidate exceeds 1 MiB limit",
			SubjectID:  f.facts.FileID,
			Limitation: "嵌入代码最多重新解析一层且单次不超过 1 MiB",
			Details:    map[string]any{"start_byte": loc.StartByte, "end_byte": loc.EndByte, "bytes": len(code)},
		})
		return
	}
	f.embeddedCandidates = append(f.embeddedCandidates, embeddedCandidate{
		code: code, loc: loc, owner: f.currentFnID,
	})
}

// parseEmbeddedCandidates reparses static payloads without executing them.
// Nested findings are projected back onto the enclosing call because the
// embedded source is not a separately addressable artifact.
func parseEmbeddedCandidates(f *fileState) {
	if f == nil || f.embeddedDepth != 0 {
		return
	}
	for _, candidate := range f.embeddedCandidates {
		if err := f.ctx.Err(); err != nil {
			f.facts.Diagnostics = append(f.facts.Diagnostics, DiagnosticFact{
				Code: "PYTHON_UNRESOLVED", Level: "WARN", SubjectID: f.facts.FileID,
				Message:    "embedded code parsing cancelled",
				Limitation: "嵌入代码解析响应 context 取消",
			})
			return
		}
		root, closer, err := parseEmbeddedSource(f.ctx, []byte(candidate.code))
		if err != nil {
			f.facts.Diagnostics = append(f.facts.Diagnostics, DiagnosticFact{
				Code: "PYTHON_UNRESOLVED", Level: "WARN", SubjectID: f.facts.FileID,
				Message:    "embedded code could not be reparsed",
				Limitation: "静态嵌入代码最多重新解析一层；当前构建缺少可用 Tree-sitter 运行时",
				Details:    map[string]any{"start_byte": candidate.loc.StartByte, "end_byte": candidate.loc.EndByte},
			})
			continue
		}
		nested, parseErr := parseFactsAtDepth(
			f.ctx,
			f.facts.FileID+"#embedded:"+hashOf(candidate.code),
			f.facts.ArtifactID,
			f.facts.URI,
			[]byte(candidate.code),
			root,
			1,
		)
		closer()
		if parseErr != nil {
			f.facts.Diagnostics = append(f.facts.Diagnostics, DiagnosticFact{
				Code: "PYTHON_UNRESOLVED", Level: "WARN", SubjectID: f.facts.FileID,
				Message:    "embedded code fact extraction failed",
				Limitation: "静态嵌入代码仅允许一层重新解析",
				Details:    map[string]any{"error": parseErr.Error()},
			})
			continue
		}
		mergeEmbeddedFacts(f, candidate.loc, candidate.owner, nested)
	}
}

func mergeEmbeddedFacts(f *fileState, outer Location, owner string, nested PythonFacts) {
	if owner == "" {
		owner = f.facts.FileID + ":unit:module"
	}
	callMap := make(map[string]string, len(nested.Calls))
	for _, call := range nested.Calls {
		newID := "node:" + hashOf("embedded-call:"+outerKey(outer)+":"+call.ID)
		callMap[call.ID] = newID
		call.CodeUnitID = owner
		call.ID = newID
		call.Location = outer
		call.ExecutionLocation = outer
		call.FactLevel = contract.FactInference
		f.facts.Calls = append(f.facts.Calls, call)
	}
	sensitiveMap := make(map[string]string, len(nested.SensitiveMaterial))
	for _, sm := range nested.SensitiveMaterial {
		newID := "node:" + hashOf("embedded-sensitive:"+outerKey(outer)+":"+sm.ID)
		sensitiveMap[sm.ID] = newID
		sm.ID = newID
		sm.OwnerNodeID = owner
		sm.Location = outer
		sm.FactLevel = contract.FactInference
		f.facts.SensitiveMaterial = append(f.facts.SensitiveMaterial, sm)
	}
	for _, ep := range nested.Endpoints {
		ep.ID = "node:" + hashOf("embedded-endpoint:"+outerKey(outer)+":"+ep.ID)
		ep.OwnerNodeID = owner
		ep.Location = outer
		ep.FactLevel = contract.FactInference
		f.facts.Endpoints = append(f.facts.Endpoints, ep)
	}
	for _, flow := range nested.Flows {
		if mapped, ok := callMap[flow.SourceID]; ok {
			flow.SourceID = mapped
		} else if mapped, ok := sensitiveMap[flow.SourceID]; ok {
			flow.SourceID = mapped
		}
		if mapped, ok := callMap[flow.SinkID]; ok {
			flow.SinkID = mapped
		}
		for i, pathID := range flow.PathIDs {
			if mapped, ok := callMap[pathID]; ok {
				flow.PathIDs[i] = mapped
			} else if mapped, ok := sensitiveMap[pathID]; ok {
				flow.PathIDs[i] = mapped
			}
		}
		flow.ID = "node:" + hashOf("embedded-flow:"+outerKey(outer)+":"+flow.ID)
		flow.CodeUnitID = owner
		flow.FactLevel = contract.FactInference
		f.facts.Flows = append(f.facts.Flows, flow)
	}
	for _, diagnostic := range nested.Diagnostics {
		diagnostic.ID = ""
		diagnostic.SubjectID = f.facts.FileID
		diagnostic.Details = map[string]any{
			"embedded":         true,
			"outer_start_byte": outer.StartByte,
			"outer_end_byte":   outer.EndByte,
			"nested":           diagnostic.Details,
		}
		f.facts.Diagnostics = append(f.facts.Diagnostics, diagnostic)
	}
}

func outerKey(loc Location) string {
	return fmt.Sprintf("%d-%d", loc.StartByte, loc.EndByte)
}

type embeddedCandidate struct {
	code  string
	loc   Location
	owner string
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// trackFlows performs a bounded, same-function taint walk. Only sources that
// reach a sink through assignments, concatenation, containers, or direct call
// content arguments of modeled sinks are emitted; unknown calls and
// interprocedural edges terminate the path instead of producing a Cartesian
// product.
func trackFlows(f *fileState) []FlowFact {
	if f == nil || f.root == nil {
		return nil
	}
	callByRange := make(map[string]CallFact, len(f.facts.Calls))
	for _, c := range f.facts.Calls {
		callByRange[locationRange(c.Location)] = c
	}
	sensitiveByRange := make(map[string]string, len(f.facts.SensitiveMaterial))
	for _, s := range f.facts.SensitiveMaterial {
		sensitiveByRange[locationRange(s.Location)] = s.ID
	}
	var flows []FlowFact
	seen := map[string]bool{}
	var analyzeUnit func(Node, string)
	analyzeUnit = func(unit Node, unitID string) {
		env := parameterTaint(unit, unitID, f.facts.SensitiveMaterial)
		body := unit
		if unit.Kind() == "function_definition" || unit.Kind() == "class_definition" {
			body = unit.ChildByFieldName("body")
		}
		walker := flowWalker{unitID: unitID, calls: callByRange, sensitive: sensitiveByRange, flows: &flows, seen: seen}
		walker.sequence(body, env)
		if walker.incomplete {
			limitation := "未知调用或容器变更、未建模参数或动态解包、控制流合并和跨函数传播不形成完整流转结论。"
			if walker.loggingContext {
				limitation += "logging.extra 可携带敏感日志上下文字段；Formatter/Handler 的实际输出未建模，相关路径保留为不完整。"
			}
			f.facts.Diagnostics = append(f.facts.Diagnostics, DiagnosticFact{Code: "PYTHON_FLOW_COVERAGE", Level: "INFO", SubjectID: unitID, Message: "同函数敏感流转存在未证明的路径", Limitation: limitation})
		}
	}
	var visitUnits func(Node, string)
	visitUnits = func(n Node, parentID string) {
		if n == nil {
			return
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			switch c.Kind() {
			case "function_definition", "class_definition":
				unitID := parentID
				if id := f.unitByNode[c.ID()]; id != "" {
					unitID = id
				}
				analyzeUnit(c, unitID)
				visitUnits(c, unitID)
			default:
				visitUnits(c, parentID)
			}
		}
	}
	moduleID := f.facts.FileID + ":unit:module"
	analyzeUnit(f.root, moduleID)
	visitUnits(f.root, moduleID)
	if f.root.HasError() {
		for i := range flows {
			flows[i].Complete = false
		}
	}
	sort.SliceStable(flows, func(i, j int) bool { return flows[i].ID < flows[j].ID })
	return flows
}

func parameterTaint(unit Node, unitID string, sensitive []SensitiveFact) map[string]taintSet {
	env := map[string]taintSet{}
	if unit == nil || unit.Kind() != "function_definition" {
		return env
	}
	params := unit.ChildByFieldName("parameters")
	if params == nil {
		return env
	}
	var names []parameterBinding
	collectParameterBindings(params, func(n Node) string {
		if n == nil {
			return ""
		}
		return n.Text()
	}, &names)
	for _, binding := range names {
		for _, fact := range sensitive {
			if fact.Kind != "parameter" || fact.OwnerNodeID != unitID ||
				fact.ValueDigest != hashOf("parameter:"+binding.name) {
				continue
			}
			env[binding.name] = taintSet{fact.ID: {ids: []string{fact.ID}, complete: false}}
			break
		}
	}
	return env
}

func isSensitiveSourceAPI(api string) bool {
	return sensitiveSources[api] || osEnvironRead(api) || strings.HasPrefix(api, "os.environ")
}

func isSensitiveSourceCall(api string, c CallFact) bool {
	if isSensitiveSourceAPI(api) {
		return true
	}
	// A sensitive path opened without a write mode is a source. The same
	// built-in is still a file sink when opened with w/a/x.
	if api == "builtins.open" {
		return sensitiveReadOpen(c.Args)
	}
	return (api == "pathlib.Path.read_text" || api == "pathlib.Path.read_bytes") &&
		isSensitivePathReceiverFromCall(c)
}

func sinkKind(api string, c CallFact) string {
	if isNetworkSinkAPI(api) {
		return "network"
	}
	if isLogSinkAPI(api) {
		return "log"
	}
	if isFileSinkAPI(api) {
		if api == "builtins.open" {
			writes, known := openWriteMode(c.Args)
			if !known || !writes {
				return ""
			}
		}
		return "file"
	}
	if isDangerousAPI(api) {
		return "command"
	}
	return ""
}

// permissionsForCall exposes the frozen permission vocabulary as structured
// call properties. Permission nodes belong to profile.resolver in the public
// graph registry; the Python producer therefore keeps these D-owned
// permissions attached to the call fact instead of claiming that node type.
func permissionsForCall(api, commandClass string, args []ArgFact, receiverPath string) []string {
	seen := map[string]bool{}
	add := func(permission string) {
		if !seen[permission] {
			seen[permission] = true
		}
	}
	if isDangerousAPI(api) {
		add("command:any")
	}
	switch commandClass {
	case "privilege_or_service", "filesystem_or_disk":
		add("host:control")
	case "container_exec":
		add("container:control")
	}
	if isNetworkSinkAPI(api) {
		add("network:connect:any")
	}
	if isFileSinkAPI(api) && (api != "builtins.open" || openWriteModeKnown(args, true)) {
		add("filesystem:write:any")
	}
	if isSensitiveSourceAPI(api) ||
		(api == "builtins.open" && sensitiveReadOpen(args)) ||
		(strings.HasPrefix(api, "pathlib.Path.read_") && isSensitivePath(receiverPath)) {
		add("filesystem:read:sensitive-glob")
	}
	out := make([]string, 0, len(seen))
	for permission := range seen {
		out = append(out, permission)
	}
	sort.Strings(out)
	return out
}

func openWrites(args []ArgFact) bool {
	writes, _ := openWriteMode(args)
	return writes
}

func openWriteModeKnown(args []ArgFact, wantWrite bool) bool {
	writes, known := openWriteMode(args)
	return known && writes == wantWrite
}

func openWriteMode(args []ArgFact) (writes, known bool) {
	modeSeen := false
	for i, arg := range args {
		if arg.Name != "" && arg.Name != "mode" {
			continue
		}
		if arg.Name == "" && i != 1 {
			continue
		}
		if modeSeen {
			return false, false
		}
		modeSeen = true
		if !isStaticStringKind(arg.Kind) || arg.Value == "" {
			return false, false
		}
		mode := strings.TrimSpace(arg.Value)
		if !validOpenMode(mode) {
			return false, false
		}
		return strings.ContainsRune(mode, '+') ||
			mode[0] == 'w' || mode[0] == 'a' || mode[0] == 'x', true
	}
	// Python defaults open(..., mode="r"), which is a known read.
	return false, true
}

func validOpenMode(mode string) bool {
	if mode == "" {
		return false
	}
	if mode[0] != 'r' && mode[0] != 'w' && mode[0] != 'a' && mode[0] != 'x' {
		return false
	}
	seen := map[byte]bool{mode[0]: true}
	for i := 1; i < len(mode); i++ {
		switch mode[i] {
		case 'b', 't', '+':
			if seen[mode[i]] {
				return false
			}
			seen[mode[i]] = true
		default:
			return false
		}
	}
	return true
}

func sensitiveReadOpen(args []ArgFact) bool {
	writes, known := openWriteMode(args)
	return known && !writes && isSensitivePathArg(args)
}

func firstStringArg(args []ArgFact, names ...string) (ArgFact, bool) {
	for i, arg := range args {
		if !isStaticStringKind(arg.Kind) || arg.Value == "" {
			continue
		}
		if arg.Name == "" && i == 0 {
			return arg, true
		}
		for _, name := range names {
			if arg.Name == name {
				return arg, true
			}
		}
	}
	return ArgFact{}, false
}

func isStaticStringKind(kind string) bool {
	switch kind {
	case "string", "concat", "concatenated_string":
		return true
	default:
		return false
	}
}

func isStaticScalarKind(kind string) bool {
	switch kind {
	case "string", "concat", "concatenated_string", "int", "float", "bool":
		return true
	default:
		return false
	}
}

// isSensitivePathReceiverFromCall is populated from the call's raw argument
// facts when the receiver itself was represented as a constructor expression.
// CallFact intentionally keeps only serializable facts, so this conservative
// helper is used for direct `Path("/sensitive").read_*()` calls.
func isSensitivePathReceiverFromCall(c CallFact) bool {
	return isSensitivePath(c.ReceiverPath)
}

func staticPathReceiver(callee Node) string {
	if callee == nil || callee.Kind() != "attribute" {
		return ""
	}
	obj := callee.ChildByFieldName("object")
	if obj == nil || obj.Kind() != "call" {
		return ""
	}
	for i := uint(0); i < obj.NamedChildCount(); i++ {
		list := obj.NamedChild(i)
		if list.Kind() != "argument_list" {
			continue
		}
		for j := uint(0); j < list.NamedChildCount(); j++ {
			arg := list.NamedChild(j)
			if arg.Kind() == "string" {
				return evalStringValue(arg)
			}
		}
	}
	return ""
}

// A path is complete only while every operation belongs to the supported
// straight-line subset. IDs refer exclusively to saved source/path/sink facts.
type taintPath struct {
	ids      []string
	complete bool
}
type taintSet map[string]taintPath

type flowWalker struct {
	unitID         string
	calls          map[string]CallFact
	sensitive      map[string]string
	flows          *[]FlowFact
	seen           map[string]bool
	incomplete     bool
	loggingContext bool
	epoch          uint64
}

func (w *flowWalker) sequence(n Node, env map[string]taintSet) {
	if n == nil {
		return
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		switch c.Kind() {
		case "function_definition", "class_definition", "decorated_definition":
			// Defaults, decorators and class bodies can execute at definition
			// time. Keep their bodies isolated, but do not carry a proven path
			// across that unmodeled execution.
			if hasProvenTaint(env) {
				w.incomplete = true
				w.invalidate(env)
			}
			continue
		case "return_statement", "raise_statement", "break_statement", "continue_statement":
			w.eval(c, env)
			return
		case "if_statement", "for_statement", "while_statement", "try_statement", "with_statement", "match_statement":
			// Do not traverse alternate execution paths with one shared local
			// environment. Invalidate bindings that might have been overwritten.
			w.incomplete = true
			w.invalidate(env)
		case "assignment", "augmented_assignment":
			w.assignment(c, env)
		case "expression_statement":
			inner := firstNamedChildOfKind(c, "assignment")
			if inner == nil {
				inner = firstNamedChildOfKind(c, "augmented_assignment")
			}
			if inner != nil {
				w.assignment(inner, env)
			} else {
				w.eval(c, env)
			}
		default:
			w.eval(c, env)
		}
	}
}

func (w *flowWalker) assignment(n Node, env map[string]taintSet) {
	left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
	taint := w.eval(right, env)
	if left != nil && left.Kind() == "identifier" {
		name := expressionText(left)
		if n.Kind() == "augmented_assignment" {
			// Only string/container addition is supported. Other operators can
			// destroy the value rather than preserve sensitive content.
			operator := n.ChildByFieldName("operator")
			if operator == nil || expressionText(operator) != "+=" {
				// An in-place operator can also change containers reachable
				// through other names. Without object/alias tracking, terminate
				// all proofs, including values held by enclosing expressions.
				w.invalidate(env)
				w.incomplete = true
				return
			}
			taint = unionTaint(env[name], taint)
		}
		env[name] = taint
	} else {
		// Attribute/subscript mutation can change an aliased container.
		w.invalidate(env)
		w.incomplete = true
	}
}

func firstNamedChildOfKind(n Node, kind string) Node {
	if n == nil {
		return nil
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if child := n.NamedChild(i); child != nil && child.Kind() == kind {
			return child
		}
	}
	return nil
}

func sourceTaint(id string) taintSet {
	return taintSet{id: {ids: []string{id}, complete: true}}
}

func (w *flowWalker) eval(n Node, env map[string]taintSet) taintSet {
	if n == nil {
		return nil
	}
	switch n.Kind() {
	case "function_definition", "class_definition", "decorated_definition", "lambda":
		if hasProvenTaint(env) {
			w.incomplete = true
			w.invalidate(env)
		}
		return nil
	case "identifier":
		return cloneTaint(env[expressionText(n)])
	case "string", "concatenated_string":
		if id := w.sensitive[locationRange(nodeLoc(n))]; id != "" {
			return sourceTaint(id)
		}
		if n.Kind() == "concatenated_string" {
			return w.children(n, env)
		}
		return nil
	case "binary_operator":
		op := n.ChildByFieldName("operator")
		if op == nil || expressionText(op) != "+" {
			w.incomplete = true
			w.invalidate(env)
			return nil
		}
		return w.children(n, env)
	case "keyword_argument":
		return w.eval(n.ChildByFieldName("value"), env)
	case "list", "tuple", "set", "dictionary", "pair", "parenthesized_expression",
		"expression_statement", "argument_list", "return_statement", "raise_statement":
		return w.children(n, env)
	case "subscript":
		if id := w.sensitive[locationRange(nodeLoc(n))]; id != "" {
			return sourceTaint(id)
		}
		// Dynamic selection is not proof that the selected item is sensitive.
		w.incomplete = true
		w.invalidate(env)
		return nil
	case "call":
		funcNode := n.ChildByFieldName("function")
		loc := Location{}
		if funcNode != nil {
			loc = nodeLoc(funcNode)
		}
		call, ok := w.calls[locationRange(loc)]
		trusted := ok && call.CodeUnitID == w.unitID && call.FactLevel != contract.FactUnresolved && !call.IsShadowed
		// Python evaluates the receiver before the arguments. An unknown
		// receiver factory can invalidate aliases before a sink consumes them.
		var receiver taintSet
		if funcNode != nil && funcNode.Kind() == "attribute" {
			receiver = w.eval(funcNode.ChildByFieldName("object"), env)
		}
		epoch := w.epoch
		arguments, args, explicit := w.callArguments(n, env)
		if !explicit || epoch != w.epoch {
			// Every argument is evaluated, even controls and unpacking. An
			// earlier captured alias cannot survive a later mutation.
			w.incomplete = true
			w.invalidate(env)
			return nil
		}
		if trusted {
			if kind := sinkKind(call.APIIdentity, call); kind != "" {
				payload, contextual, modeled := sinkPayload(call.APIIdentity, arguments)
				if !modeled || !w.sinkReceiverKnown(call.APIIdentity, funcNode) {
					w.incomplete = true
					w.invalidate(env)
					return nil
				}
				if len(contextual) > 0 {
					w.incomplete = true
					w.loggingContext = true
					// The source reaches LogRecord, but the formatter/handler
					// determines whether these fields are actually output. The
					// contextual set owns copies, so source bindings stay proven.
					for sourceID, path := range contextual {
						path.complete = false
						contextual[sourceID] = path
					}
					payload = unionTaint(payload, contextual)
				}
				for sourceID, path := range payload {
					w.emit(sourceID, call.ID, kind, path)
				}
			}
			if isSensitiveSourceCall(call.APIIdentity, call) {
				if id := w.sensitive[locationRange(call.Location)]; id != "" && call.APIIdentity == "builtins.open" {
					return sourceTaint(id)
				}
				return sourceTaint(call.ID)
			}
			// A definite pathlib constructor does not execute user code or
			// mutate an existing tainted container in the modeled subset.
			if call.APIIdentity == "pathlib.Path" && call.ArgumentState == ArgStatic {
				return nil
			}
		}
		args = unionTaint(args, receiver)
		if (!trusted || sinkKind(call.APIIdentity, call) == "") && (len(args) > 0 || hasProvenTaint(env)) {
			// Even a zero-argument closure can mutate a captured alias.
			w.incomplete = true
			w.invalidate(env)
		}
		return nil
	case "integer", "float", "true", "false", "none", "comment", "import_statement", "import_from_statement":
		return nil
	default:
		// Never infer preservation from arbitrary AST descendants (conditional
		// expressions, comprehensions, interpolation or unhandled mutation).
		w.incomplete = true
		w.invalidate(env)
		return nil
	}
}

func (w *flowWalker) children(n Node, env map[string]taintSet) taintSet {
	var out taintSet
	epoch := w.epoch
	for i := uint(0); i < n.NamedChildCount(); i++ {
		out = unionTaint(out, w.eval(n.NamedChild(i), env))
	}
	if w.epoch != epoch {
		return nil
	}
	return out
}

func (w *flowWalker) emit(sourceID, sinkID, sink string, path taintPath) {
	if !path.complete {
		w.incomplete = true
	}
	id := fmt.Sprintf("flow:%s:%s:%s", w.unitID, sourceID, sinkID)
	if w.seen[id] {
		return
	}
	w.seen[id] = true
	ids := append([]string(nil), path.ids...)
	if len(ids) == 0 || ids[0] != sourceID {
		ids = append([]string{sourceID}, ids...)
	}
	if ids[len(ids)-1] != sinkID {
		ids = append(ids, sinkID)
	}
	*w.flows = append(*w.flows, FlowFact{ID: "node:" + hashOf(id), CodeUnitID: w.unitID,
		SourceID: sourceID, SinkID: sinkID, PathIDs: ids, Complete: path.complete,
		SinkKind: sink, FactLevel: contract.FactInference})
}

func (w *flowWalker) invalidate(env map[string]taintSet) {
	clear(env)
	w.epoch++
}

func hasProvenTaint(env map[string]taintSet) bool {
	for _, set := range env {
		for _, path := range set {
			if path.complete {
				return true
			}
		}
	}
	return false
}

func cloneTaint(in taintSet) taintSet {
	if len(in) == 0 {
		return nil
	}
	out := make(taintSet, len(in))
	for id, path := range in {
		out[id] = taintPath{ids: append([]string(nil), path.ids...), complete: path.complete}
	}
	return out
}

func unionTaint(sets ...taintSet) taintSet {
	var out taintSet
	for _, set := range sets {
		for id, path := range set {
			if out == nil {
				out = taintSet{}
			}
			previous, exists := out[id]
			if !exists || (path.complete && !previous.complete) || (path.complete == previous.complete && pathKey(path.ids) < pathKey(previous.ids)) {
				out[id] = taintPath{ids: append([]string(nil), path.ids...), complete: path.complete}
			}
		}
	}
	return out
}

func pathKey(path []string) string {
	return strings.Join(path, "\x00")
}

func expressionText(n Node) string {
	if n == nil {
		return ""
	}
	return n.Text()
}

func locationRange(loc Location) string {
	return fmt.Sprintf("%d-%d", loc.StartByte, loc.EndByte)
}

// assignedNames visits only binding patterns, never attribute/subscript objects.
func assignedNames(ex *textExtractor, n Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind() == "identifier" {
		return []string{ex.text(n)}
	}
	switch n.Kind() {
	case "pattern_list", "tuple_pattern", "list_pattern", "tuple", "list", "list_splat_pattern", "parenthesized_expression":
		var names []string
		for i := uint(0); i < n.NamedChildCount(); i++ {
			names = append(names, assignedNames(ex, n.NamedChild(i))...)
		}
		return names
	}
	return nil
}

func writeInvalidationStart(n Node) uint {
	start := n.StartByte()
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Kind() == "function_definition" || p.Kind() == "class_definition" {
			break
		}
		if p.Kind() == "for_statement" || p.Kind() == "while_statement" {
			start = p.StartByte()
		}
	}
	return start
}
