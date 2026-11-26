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
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// MCPRegistration is a transient AST handoff. Description is never serialized.
// HandlerID uses the existing Python CodeUnit identity, not a second namespace.
type MCPRegistration struct {
	Name                string
	Description         string `json:"-"`
	Location            contract.Location
	DescriptionLocation contract.Location
	HandlerID           string
}
type MCPLimitation struct {
	Pointer, Reason string
	Incomplete      bool
}

// ExtractMCPRegistrations deliberately requires resolved import AND receiver
// provenance. Unlike the upstream fallback it never accepts a bare tool name
// or an unknown receiver just because a file contains MCP imports.
func ExtractMCPRegistrations(ctx context.Context, fileID string, src []byte) ([]MCPRegistration, []MCPLimitation, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if !utf8.Valid(src) {
		return nil, nil, fmt.Errorf("Python source is not UTF-8")
	}
	root, closeTree, err := ParseWithTreeSitter(ctx, src)
	if err != nil {
		return nil, nil, err
	}
	defer closeTree()
	e := newTextExtractor(src)
	scopes := BuildScopes(root).attachSrc(root, src)
	imports := BuildAliasTable(root).attachSrc(root, src)
	registrations := []MCPRegistration{}
	limitations := []MCPLimitation{}
	warn := func(n Node, reason string) {
		item := MCPLimitation{Reason: fmt.Sprintf("%s (source byte %d)", reason, n.StartByte()), Incomplete: reason == "MCP registration limit reached" || reason == "Python syntax errors limit MCP registration coverage"}
		if len(limitations) < 1000 {
			limitations = append(limitations, item)
		} else if item.Incomplete {
			limitations[len(limitations)-1] = item
		}
	}
	scopeAt := func(n Node) *Scope {
		for p := n.Parent(); p != nil; p = p.Parent() {
			if s := scopes.byNode[p.ID()]; s != nil {
				return s
			}
		}
		return scopes.Module
	}
	// The existing scope builder records shadowing independently from imports;
	// attach import provenance explicitly for lexical registration lookup.
	for name, aliases := range imports.byLocal {
		for _, alias := range aliases {
			if alias.Star || alias.Dynamic {
				continue
			}
			scope := scopes.Module
			if alias.ScopeID != 0 {
				scope = scopes.byNode[alias.ScopeID]
			}
			if scope == nil {
				continue
			}
			scope.addBinding(binding{Symbol: Symbol{Name: name, Kind: "import", Identity: alias.Canonical}, StartByte: alias.StartByte})
		}
	}
	unconditional := func(n Node) bool {
		for p := n.Parent(); p != nil; p = p.Parent() {
			switch p.Kind() {
			case "function_definition", "class_definition", "module":
				return true
			case "if_statement", "for_statement", "while_statement", "try_statement", "with_statement", "match_statement", "lambda":
				return false
			}
		}
		return true
	}
	bindingSources := map[uint]Node{}
	lookup := func(name string, n Node) *binding {
		inFunction := false
		for s := scopeAt(n); s != nil; s = s.Parent {
			if s.Kind == ScopeClass && inFunction {
				continue
			}
			if s.Kind == ScopeFunction {
				inFunction = true
			}
			bs := s.Bindings[name]
			var latest *binding
			for i := range bs {
				if bs[i].StartByte <= n.StartByte() && (latest == nil || latest.StartByte <= bs[i].StartByte) {
					b := bs[i]
					latest = &b
				}
			}
			if latest != nil {
				if source := bindingSources[latest.StartByte]; source != nil && !unconditional(source) {
					warn(source, "conditional or exception-dependent binding cannot establish a definite MCP association")
					unresolved := *latest
					unresolved.Kind = "unresolved"
					return &unresolved
				}
				return latest
			}
			// A local Python binding shadows its outer name even before assignment.
			if len(bs) > 0 && s.Kind == ScopeFunction {
				return &binding{Symbol: Symbol{Kind: "unresolved"}}
			}
		}
		return nil
	}
	var walk func(Node, func(Node))
	walk = func(n Node, fn func(Node)) {
		if n == nil || ctx.Err() != nil {
			return
		}
		fn(n)
		for i := uint(0); i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i), fn)
		}
	}
	instances := map[uint]string{}
	functions := map[uint]Node{}
	assignments := map[uint]Node{}
	var invalidate func(Node, Node)
	invalidate = func(target, site Node) {
		if target == nil {
			return
		}
		if target.Kind() == "identifier" {
			name := e.text(target)
			scopeAt(site).addBinding(binding{Symbol: Symbol{Name: name, Kind: "unresolved", Identity: name}, StartByte: site.StartByte()})
			return
		}
		for i := uint(0); i < target.NamedChildCount(); i++ {
			invalidate(target.NamedChild(i), site)
		}
	}
	walk(root, func(n Node) {
		switch n.Kind() {
		case "import_statement", "import_from_statement", "function_definition", "class_definition", "assignment", "augmented_assignment", "for_statement", "delete_statement", "named_expression", "as_pattern":
			bindingSources[n.StartByte()] = n
		}
		switch n.Kind() {
		case "delete_statement":
			for i := uint(0); i < n.NamedChildCount(); i++ {
				invalidate(n.NamedChild(i), n)
			}
		case "named_expression":
			invalidate(n.ChildByFieldName("name"), n)
		case "as_pattern":
			invalidate(n.ChildByFieldName("alias"), n)
		case "assignment", "for_statement":
			left := n.ChildByFieldName("left")
			if left != nil && left.Kind() != "identifier" && left.Kind() != "attribute" {
				invalidate(left, n)
			}
		}
	})
	walk(root, func(n Node) {
		if n.Kind() == "function_definition" {
			functions[n.StartByte()] = n
		}
		if n.Kind() != "assignment" {
			return
		}
		assignments[n.StartByte()] = n
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left == nil || right == nil || left.Kind() != "identifier" || right.Kind() != "call" || !unconditional(n) {
			return
		}
		callee := right.ChildByFieldName("function")
		if callee == nil {
			return
		}
		var parts []string
		var flatten func(Node) bool
		flatten = func(cur Node) bool {
			if cur == nil {
				return false
			}
			if cur.Kind() == "identifier" {
				parts = append(parts, e.text(cur))
				return true
			}
			if cur.Kind() != "attribute" || !flatten(cur.ChildByFieldName("object")) {
				return false
			}
			attr := cur.ChildByFieldName("attribute")
			if attr == nil {
				return false
			}
			parts = append(parts, e.text(attr))
			return true
		}
		if !flatten(callee) || len(parts) == 0 {
			return
		}
		binding := lookup(parts[0], callee)
		if binding == nil || binding.Kind != "import" {
			return
		}
		inFunction := false
		for scope := scopeAt(callee); scope != nil; scope = scope.Parent {
			if scope.Kind == ScopeClass && inFunction {
				continue
			}
			if scope.Kind == ScopeFunction {
				inFunction = true
			}
			for _, star := range imports.byLocal["*"] {
				if star.ScopeID == scope.NodeID && star.StartByte >= binding.StartByte && star.StartByte <= callee.StartByte() {
					return
				}
			}
		}
		api := ""
		for _, alias := range imports.byLocal[parts[0]] {
			if alias.StartByte != binding.StartByte || alias.Star || alias.Dynamic {
				continue
			}
			api = alias.Canonical
			if !alias.CapturingImportAlias && (api == parts[0] || strings.HasPrefix(api, parts[0]+".")) {
				api = strings.Join(parts, ".")
			} else if len(parts) > 1 {
				api += "." + strings.Join(parts[1:], ".")
			}
			break
		}
		if api == "mcp.server.fastmcp.FastMCP" || api == "fastmcp.FastMCP" {
			instances[n.StartByte()] = api
		}
	})
	var eval func(Node, int) EvalResult
	eval = func(n Node, depth int) EvalResult {
		if n == nil || depth > 8 {
			return EvalResult{}
		}
		if n.Kind() == "identifier" {
			b := lookup(e.text(n), n)
			if b != nil && b.Kind == "assignment" {
				if a := assignments[b.StartByte]; a != nil && unconditional(a) {
					return eval(a.ChildByFieldName("right"), depth+1)
				}
			}
			return EvalResult{}
		}
		if n.Kind() == "string" {
			raw := strings.ToLower(e.text(n))
			if strings.HasPrefix(raw, "b\"") || strings.HasPrefix(raw, "b'") || strings.HasPrefix(raw, "br") || strings.HasPrefix(raw, "rb") {
				return EvalResult{}
			}
		}
		return evalExpression(e, n, nil)
	}
	args := func(call Node) ([]Node, map[string]Node) {
		pos := []Node{}
		kw := map[string]Node{}
		a := call.ChildByFieldName("arguments")
		if a == nil {
			return pos, kw
		}
		for i := uint(0); i < a.NamedChildCount(); i++ {
			n := a.NamedChild(i)
			if n.Kind() == "keyword_argument" {
				key := e.text(n.ChildByFieldName("name"))
				if _, exists := kw[key]; exists {
					kw["__dynamic__"] = n
				}
				kw[key] = n.ChildByFieldName("value")
			} else {
				if n.Kind() == "dictionary_splat" || n.Kind() == "list_splat" {
					kw["__dynamic__"] = n
				}
				pos = append(pos, n)
			}
		}
		return pos, kw
	}
	receiverAPI := func(attr Node) string {
		if attr == nil || attr.Kind() != "attribute" {
			return ""
		}
		obj := attr.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" {
			return ""
		}
		b := lookup(e.text(obj), attr)
		if b == nil || b.Kind != "assignment" {
			return ""
		}
		return instances[b.StartByte]
	}
	supportedReceiver := func(attr Node) bool { return receiverAPI(attr) != "" }
	emit := func(site, call, handler Node) {
		if len(registrations) >= 1000 {
			warn(site, "MCP registration limit reached")
			return
		}
		if handler == nil || handler.HasError() || site.HasError() || !unconditional(site) || !unconditional(handler) {
			warn(site, "dynamic, conditional or unresolved MCP handler is not supported")
			return
		}
		// Unknown decorators can replace a handler. Do not invent a function link.
		if parent := handler.Parent(); parent != nil && parent.Kind() == "decorated_definition" {
			for i := uint(0); i < parent.NamedChildCount(); i++ {
				dec := parent.NamedChild(i)
				if dec.Kind() != "decorator" {
					continue
				}
				if dec.NamedChildCount() == 0 {
					continue
				}
				expr := dec.NamedChild(0)
				callee := expr
				if expr.Kind() == "call" {
					callee = expr.ChildByFieldName("function")
				}
				if !supportedReceiver(callee) || e.text(callee.ChildByFieldName("attribute")) != "tool" {
					warn(site, "custom handler decorators are not supported")
					return
				}
			}
		}
		pos, kw := args(call)
		callee := call.ChildByFieldName("function")
		method := e.text(callee.ChildByFieldName("attribute"))
		bound, reason := normalizeMCPArguments(receiverAPI(callee), method, pos, kw)
		if reason != "" {
			warn(site, reason)
			return
		}
		name := e.text(handler.ChildByFieldName("name"))
		if n := bound["name"]; n != nil {
			v := eval(n, 0)
			if !v.Static || v.Dynamic || (v.Kind != "none" && !isStaticStringKind(v.Kind)) {
				warn(n, "dynamic or invalid MCP tool name is not supported")
				return
			}
			if v.Kind != "none" && v.Value != "" {
				name = v.Value
			}
		}
		if name == "" {
			warn(site, "MCP tool name is empty")
			return
		}
		desc := ""
		var descLoc contract.Location
		useDocstring := true
		if n := bound["description"]; n != nil {
			v := eval(n, 0)
			if !v.Static || v.Dynamic || (v.Kind != "none" && !isStaticStringKind(v.Kind)) {
				useDocstring = false
				warn(n, "dynamic description is not analyzed and does not fall back to docstring")
			} else if v.Kind != "none" && v.Value != "" {
				useDocstring = false
				desc = v.Value
				descLoc = mcpLocation(n)
			}
		}
		if body := handler.ChildByFieldName("body"); useDocstring && body != nil && body.NamedChildCount() > 0 {
			first := body.NamedChild(0)
			for j := uint(0); j < body.NamedChildCount(); j++ {
				first = body.NamedChild(j)
				if first.Kind() != "comment" {
					break
				}
			}
			if first.Kind() == "expression_statement" && first.NamedChildCount() == 1 {
				n := first.NamedChild(0)
				if n.Kind() == "string" || n.Kind() == "concatenated_string" {
					v := eval(n, 0)
					if v.Static && !v.Dynamic && isStaticStringKind(v.Kind) {
						desc = v.Value
						descLoc = mcpLocation(n)
					}
				}
			}
		}
		id, _ := stableNodeID(codeUnitProjection{FileID: fileID, Kind: "function", StartByte: uint64(handler.StartByte()), EndByte: uint64(handler.EndByte()), ParserVersion: ParserVersion})
		registrations = append(registrations, MCPRegistration{Name: name, Description: desc, DescriptionLocation: descLoc, Location: mcpLocation(site), HandlerID: id})
	}
	walk(root, func(n Node) {
		if n.Kind() == "decorated_definition" {
			handler := n.ChildByFieldName("definition")
			if handler == nil || handler.Kind() != "function_definition" {
				return
			}
			for i := uint(0); i < n.NamedChildCount(); i++ {
				dec := n.NamedChild(i)
				if dec.Kind() != "decorator" || dec.NamedChildCount() == 0 {
					continue
				}
				expr := dec.NamedChild(0)
				if expr.Kind() != "call" {
					if strings.HasSuffix(e.text(expr), ".tool") {
						warn(dec, "bare tool decorator is not supported; use tool(...)")
					}
					continue
				}
				callee := expr.ChildByFieldName("function")
				if callee == nil || callee.Kind() != "attribute" {
					continue
				}
				method := e.text(callee.ChildByFieldName("attribute"))
				if method != "tool" && method != "call_tool" && method != "list_tools" {
					continue
				}
				if method == "tool" && supportedReceiver(callee) {
					emit(dec, expr, handler)
				} else {
					warn(dec, "MCP decorator receiver or SDK registration is outside the supported matrix")
				}
			}
		}
		if n.Kind() != "call" {
			return
		}
		// Decorator calls are handled above exactly once.
		for p := n.Parent(); p != nil; p = p.Parent() {
			if p.Kind() == "decorator" {
				return
			}
			if p.Kind() == "module" || p.Kind() == "function_definition" {
				break
			}
		}
		callee := n.ChildByFieldName("function")
		if callee == nil {
			return
		}
		registration := n
		var attr Node
		var handlerExpr Node
		if callee.Kind() == "attribute" {
			attr = callee
			method := e.text(attr.ChildByFieldName("attribute"))
			if method != "add_tool" {
				if method == "register_tool" || method == "list_tools" || method == "call_tool" || method == "prompt" || method == "resource" {
					warn(n, "SDK or custom registration API is outside the supported matrix")
				}
				if method == "tool" {
					p := n.Parent()
					if p == nil || p.Kind() != "call" {
						warn(n, "direct tool(handler) form is not supported; use an explicit decorator or add_tool")
					}
				}
				return
			}
			pos, kw := args(n)
			if len(pos) > 0 {
				handlerExpr = pos[0]
			} else {
				handlerExpr = kw["fn"]
			}
		} else if callee.Kind() == "call" {
			attr = callee.ChildByFieldName("function")
			if attr == nil || attr.Kind() != "attribute" || e.text(attr.ChildByFieldName("attribute")) != "tool" {
				return
			}
			registration = callee
			pos, kw := args(n)
			if len(kw) != 0 || len(pos) != 1 {
				warn(n, "tool decorator application requires exactly one static handler argument")
				return
			}
			if len(pos) == 1 {
				handlerExpr = pos[0]
			}
		} else {
			return
		}
		if !supportedReceiver(attr) {
			warn(n, "registration receiver has no supported unshadowed MCP provenance")
			return
		}
		if handlerExpr == nil || handlerExpr.Kind() != "identifier" {
			warn(n, "MCP handler must be a same-file static function")
			return
		}
		b := lookup(e.text(handlerExpr), n)
		var handler Node
		if b != nil && b.Kind == "function" {
			handler = functions[b.StartByte]
		}
		emit(n, registration, handler)
	})
	if root.HasError() {
		warn(root, "Python syntax errors limit MCP registration coverage")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return registrations, limitations, nil
}
func mcpLocation(n Node) contract.Location {
	start, end := uint64(n.StartByte()), uint64(n.EndByte())
	sl, el := n.StartPosition().Row+1, n.EndPosition().Row+1
	sc, ec := n.StartPosition().Column+1, n.EndPosition().Column+1
	return contract.Location{StartByte: &start, EndByte: &end, StartLine: &sl, EndLine: &el, StartColumn: &sc, EndColumn: &ec}
}
