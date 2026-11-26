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

import "strings"

// ScopeKind is the kind of a lexical scope.
type ScopeKind string

const (
	ScopeModule   ScopeKind = "module"
	ScopeFunction ScopeKind = "function"
	ScopeClass    ScopeKind = "class"
)

// Symbol is one binding in a scope.
type Symbol struct {
	Name     string
	Kind     string // parameter | assignment | function | class | import
	Identity string // canonical identity if known (import), else name
}

type binding struct {
	Symbol
	StartByte uint
}

// Scope is one lexical scope with a pointer to its parent.
type Scope struct {
	Kind     ScopeKind
	Name     string
	NodeID   uintptr
	Symbols  map[string]Symbol
	Bindings map[string][]binding
	Parent   *Scope
}

// ScopeTable maps tree-sitter node IDs to scopes. It is keyed by function
// definition nodes and the module root.
type ScopeTable struct {
	byNode map[uintptr]*Scope
	Module *Scope
	Root   Node // module AST root (source walk backstop)
	src    []byte
}

// BuildScopes builds the module and per-function symbol tables, applying
// shadowing: parameters, assignments, and function/class declarations
// invalidate any same-name API identity.
func BuildScopes(root Node) *ScopeTable {
	st := &ScopeTable{byNode: map[uintptr]*Scope{}, Root: root}
	module := newScope(ScopeModule, "<module>", 0, nil)
	st.Module = module
	st.build(root, module)
	return st
}

func (st *ScopeTable) attachSrc(root Node, src []byte) *ScopeTable {
	st.src = src
	// BuildScopes is intentionally source-independent at its public entry
	// point. Rebuild after attaching source so names and byte positions are
	// always populated, including modules containing only assignments.
	if st.src != nil && root != nil {
		st.byNode = map[uintptr]*Scope{}
		module := newScope(ScopeModule, "<module>", 0, nil)
		st.Module = module
		st.Root = root
		st.build(root, module)
	}
	return st
}

func (st *ScopeTable) text(n Node) string {
	if n == nil || st.src == nil {
		return ""
	}
	s, e := n.StartByte(), n.EndByte()
	if s > e || e > uint(len(st.src)) {
		return ""
	}
	return string(st.src[s:e])
}

// build walks the tree, opening function/class scopes and recording bindings.
func (st *ScopeTable) build(n Node, parent *Scope) {
	for i := uint(0); i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		switch c.Kind() {
		case "function_definition":
			name := st.functionName(c)
			if name != "" {
				parent.addBinding(binding{
					Symbol:    Symbol{Name: name, Kind: "function", Identity: name},
					StartByte: c.StartByte(),
				})
			}
			fn := newScope(ScopeFunction, name, c.ID(), parent)
			st.byNode[c.ID()] = fn
			st.collectParameters(c, fn)
			st.collectAssignmentsInBody(c, fn)
			st.build(c, fn)
		case "class_definition":
			name := st.className(c)
			if name != "" {
				parent.addBinding(binding{
					Symbol:    Symbol{Name: name, Kind: "class", Identity: name},
					StartByte: c.StartByte(),
				})
			}
			cls := newScope(ScopeClass, name, c.ID(), parent)
			st.byNode[c.ID()] = cls
			st.build(c, cls)
		default:
			// Module-level assignments shadow top-level API names.
			st.collectAssignments(c, parent)
			st.build(c, parent)
		}
	}
}

func (st *ScopeTable) functionName(n Node) string {
	if name := n.ChildByFieldName("name"); name != nil {
		return st.text(name)
	}
	return ""
}

func (st *ScopeTable) className(n Node) string {
	if name := n.ChildByFieldName("name"); name != nil {
		return st.text(name)
	}
	return ""
}

func (st *ScopeTable) collectParameters(fn Node, scope *Scope) {
	if params := fn.ChildByFieldName("parameters"); params != nil {
		st.collectParameterNames(params, scope)
	}
}

func (st *ScopeTable) collectParameterNames(n Node, scope *Scope) {
	if n == nil {
		return
	}
	if n.Kind() == "identifier" {
		name := st.text(n)
		if name != "" {
			scope.addBinding(binding{
				Symbol:    Symbol{Name: name, Kind: "parameter", Identity: name},
				StartByte: n.StartByte(),
			})
		}
		return
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		st.collectParameterNames(n.NamedChild(i), scope)
	}
}

// collectAssignmentsInBody records simple name assignments in the function
// body (recursively also nested lambdas at top of the body block).
func (st *ScopeTable) collectAssignmentsInBody(fn Node, scope *Scope) {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return
	}
	st.collectAssignments(body, scope)
}

// collectAssignments finds `x = ...` and `x.y = ...` (complex attribute target
// is marked dynamic) within this node's subtree.
func (st *ScopeTable) collectAssignments(n Node, scope *Scope) {
	for i := uint(0); i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		switch c.Kind() {
		case "import_statement", "import_from_statement":
			for _, name := range importLocalNames(c, st.text) {
				if name == "*" {
					continue
				}
				scope.addBinding(binding{
					Symbol:    Symbol{Name: name, Kind: "import", Identity: name},
					StartByte: c.StartByte(),
				})
			}
		case "assignment":
			if left := c.ChildByFieldName("left"); left != nil {
				if left.Kind() == "identifier" {
					name := st.text(left)
					scope.addBinding(binding{
						Symbol:    Symbol{Name: name, Kind: "assignment", Identity: name},
						StartByte: c.StartByte(),
					})
				} else if left.Kind() == "attribute" {
					if obj := left.ChildByFieldName("object"); obj != nil && obj.Kind() == "identifier" {
						name := st.text(obj)
						scope.addBinding(binding{
							Symbol:    Symbol{Name: name, Kind: "assignment", Identity: name},
							StartByte: c.StartByte(),
						})
					}
				}
			}
		case "augmented_assignment":
			if left := c.ChildByFieldName("left"); left != nil && left.Kind() == "identifier" {
				name := st.text(left)
				scope.addBinding(binding{
					Symbol:    Symbol{Name: name, Kind: "assignment", Identity: name},
					StartByte: c.StartByte(),
				})
			}
		case "for_statement":
			if left := c.ChildByFieldName("left"); left != nil && left.Kind() == "identifier" {
				name := st.text(left)
				scope.addBinding(binding{
					Symbol:    Symbol{Name: name, Kind: "assignment", Identity: name},
					StartByte: c.StartByte(),
				})
			}
		}
		// Do not descend into nested function/class (they have own scopes).
		if c.Kind() != "function_definition" && c.Kind() != "class_definition" {
			st.collectAssignments(c, scope)
		}
	}
}

// IsShadowed reports whether the local name is re-bound (shadowed) within the
// given function scope, invalidating any imported API identity.
func (st *ScopeTable) IsShadowed(name string, fnNode uintptr) bool {
	return st.IsShadowedAt(name, fnNode, ^uint(0))
}

// IsShadowedAt reports whether a non-import binding has become visible at the
// supplied byte offset. This preserves API identity before a later assignment
// while invalidating it immediately after the assignment.
func (st *ScopeTable) IsShadowedAt(name string, fnNode uintptr, at uint) bool {
	var scope *Scope
	if fnNode == 0 {
		scope = st.Module
	} else {
		var ok bool
		scope, ok = st.byNode[fnNode]
		if !ok {
			return false
		}
	}
	for s := scope; s != nil; s = s.Parent {
		if bindings := s.Bindings[name]; len(bindings) > 0 {
			var visible *binding
			for i := range bindings {
				if bindings[i].StartByte <= at {
					if visible == nil || bindings[i].StartByte >= visible.StartByte {
						visible = &bindings[i]
					}
				}
			}
			if visible != nil {
				return visible.Kind != "import"
			}
		}
	}
	return false
}

func newScope(kind ScopeKind, name string, nodeID uintptr, parent *Scope) *Scope {
	return &Scope{
		Kind:     kind,
		Name:     name,
		NodeID:   nodeID,
		Symbols:  map[string]Symbol{},
		Bindings: map[string][]binding{},
		Parent:   parent,
	}
}

func (s *Scope) addBinding(b binding) {
	if s == nil || b.Name == "" {
		return
	}
	for _, existing := range s.Bindings[b.Name] {
		if existing.StartByte == b.StartByte && existing.Kind == b.Kind {
			return
		}
	}
	s.Symbols[b.Name] = b.Symbol
	s.Bindings[b.Name] = append(s.Bindings[b.Name], b)
}

// importLocalNames returns the names introduced by one import statement. It
// intentionally handles only static import syntax; dynamic imports remain
// unresolved in the call resolver.
func importLocalNames(n Node, text func(Node) string) []string {
	if n == nil {
		return nil
	}
	var out []string
	switch n.Kind() {
	case "import_statement":
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			switch c.Kind() {
			case "dotted_name":
				name := text(c)
				if dot := strings.IndexByte(name, '.'); dot >= 0 {
					out = append(out, name[:dot])
				} else {
					out = append(out, name)
				}
			case "aliased_import":
				var original, alias string
				for j := uint(0); j < c.NamedChildCount(); j++ {
					part := c.NamedChild(j)
					switch part.Kind() {
					case "dotted_name":
						if original == "" {
							original = text(part)
						}
					case "identifier":
						if alias == "" {
							alias = text(part)
						}
					}
				}
				if alias == "" {
					alias = lastSegment(original)
				}
				if alias != "" {
					out = append(out, alias)
				}
			}
		}
	case "import_from_statement":
		moduleSeen := false
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			if c.Kind() == "dotted_name" && !moduleSeen {
				moduleSeen = true
				continue
			}
			if !moduleSeen {
				continue
			}
			switch c.Kind() {
			case "identifier":
				if name := text(c); name != "" {
					out = append(out, name)
				}
			case "*", "wildcard_import":
				out = append(out, "*")
			case "aliased_import":
				var alias string
				var identifiers []string
				for j := uint(0); j < c.NamedChildCount(); j++ {
					part := c.NamedChild(j)
					if part.Kind() == "identifier" {
						identifiers = append(identifiers, text(part))
					}
				}
				if len(identifiers) > 0 {
					alias = identifiers[len(identifiers)-1]
				}
				if alias != "" {
					out = append(out, alias)
				}
			}
		}
	}
	return out
}
