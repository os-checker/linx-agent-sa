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
	"strings"
)

// Alias is one resolved import binding.
type Alias struct {
	// Local is the name in the importing scope (e.g. "o" for `import os as o`).
	Local string
	// Canonical is the fully-qualified imported identity (e.g. "os" or
	// "os.path" from `from os import path`).
	Canonical string
	// CapturingImportAlias is true when Local != last canonical segment
	// (an `as` alias), used by call resolution.
	CapturingImportAlias bool
	// Star indicates `from x import *`: unresolved for API identity.
	Star bool
	// Dynamic indicates an import whose module or symbol is not a static
	// string literal (e.g. importlib.import_module(name)).
	Dynamic bool
	// StartByte is the first byte of the import statement. An alias is only
	// visible at or after this source position.
	StartByte uint
	// ScopeID identifies the lexical scope containing the import. Zero is the
	// module scope.
	ScopeID uintptr
}

// AliasTable maps a local name to the list of import aliases that defined it.
// Multiple aliases are possible if a later assignment re-binds.
type AliasTable struct {
	byLocal map[string][]Alias
	src     []byte
}

// BuildAliasTable returns an empty alias table. Callers populate it through
// attachSrc on a parsed root.
func BuildAliasTable(root Node) *AliasTable {
	t := &AliasTable{byLocal: map[string][]Alias{}}
	_ = root
	return t
}

// attachSrc binds source bytes and collects top-level imports.
func (t *AliasTable) attachSrc(root Node, src []byte) *AliasTable {
	t.src = src
	e := &textExtractor{src: src}
	walkImports(root, t, e, 0)
	return t
}

// Lookup returns the aliases registered for a local name.
func (t *AliasTable) Lookup(local string) []Alias {
	if t == nil {
		return nil
	}
	return t.byLocal[local]
}

// LookupAt resolves aliases visible at a source position. The scope list is
// ordered from the innermost scope outwards and must end with zero for module
// scope. A binding in the nearest scope wins, including a star/dynamic alias:
// callers must preserve the unresolved state instead of falling through to a
// less specific outer binding.
func (t *AliasTable) LookupAt(local string, scopeIDs []uintptr, at uint) []Alias {
	if t == nil {
		return nil
	}
	aliases := t.byLocal[local]
	for _, scopeID := range scopeIDs {
		var visible []Alias
		for _, alias := range aliases {
			if alias.ScopeID != scopeID || alias.StartByte > at {
				continue
			}
			visible = append(visible, alias)
		}
		if len(visible) == 0 {
			continue
		}
		// Keep all aliases at the latest source position. This is useful for
		// syntactically valid repeated imports while remaining deterministic.
		var latest uint
		for _, alias := range visible {
			if alias.StartByte > latest {
				latest = alias.StartByte
			}
		}
		out := visible[:0]
		for _, alias := range visible {
			if alias.StartByte == latest {
				out = append(out, alias)
			}
		}
		return out
	}
	return nil
}

// HasStarAt reports whether a wildcard import is visible in any requested
// lexical scope. An unresolved wildcard binding must not fall through to a
// builtin or an outer alias.
func (t *AliasTable) HasStarAt(scopeIDs []uintptr, at uint) bool {
	if t == nil {
		return false
	}
	for _, scopeID := range scopeIDs {
		for _, alias := range t.byLocal["*"] {
			if alias.ScopeID == scopeID && alias.StartByte <= at {
				return true
			}
		}
	}
	return false
}

func (t *AliasTable) add(a Alias) {
	t.byLocal[a.Local] = append(t.byLocal[a.Local], a)
}

type textExtractor struct{ src []byte }

func newTextExtractor(src []byte) *textExtractor { return &textExtractor{src: src} }

func (e *textExtractor) text(n Node) string {
	if n == nil {
		return ""
	}
	start, end := n.StartByte(), n.EndByte()
	if start > end || end > uint(len(e.src)) {
		return ""
	}
	return string(e.src[start:end])
}

// walkImports visits imports in every lexical module/function/class scope.
// Nested scopes are entered explicitly so a local import never leaks into the
// module scope or an unrelated function.
func walkImports(root Node, t *AliasTable, e *textExtractor, scopeID uintptr) {
	if root == nil {
		return
	}
	for i := uint(0); i < root.NamedChildCount(); i++ {
		c := root.NamedChild(i)
		switch c.Kind() {
		case "import_statement":
			t.addAliasesFromImport(c, e, scopeID)
		case "import_from_statement":
			t.addAliasesFromFromImport(c, e, scopeID)
		case "function_definition", "class_definition":
			walkImports(c, t, e, c.ID())
		case "decorated_definition":
			// A decorated definition contains the actual function/class
			// definition as a named child, which establishes the scope.
			walkImports(c, t, e, scopeID)
		default:
			walkImports(c, t, e, scopeID)
		}
	}
}

func (t *AliasTable) addAliasesFromImport(node Node, e *textExtractor, scopeID uintptr) {
	for i := uint(0); i < node.NamedChildCount(); i++ {
		c := node.NamedChild(i)
		switch c.Kind() {
		case "dotted_name":
			name := e.text(c)
			seg := name
			if dot := strings.IndexByte(name, '.'); dot >= 0 {
				// `import a.b` binds the top-level name `a`.
				seg = name[:dot]
			}
			t.add(Alias{Local: seg, Canonical: name, StartByte: node.StartByte(), ScopeID: scopeID})
		case "aliased_import":
			var nameNode, aliasNode Node
			for j := uint(0); j < c.NamedChildCount(); j++ {
				cc := c.NamedChild(j)
				switch cc.Kind() {
				case "dotted_name":
					if nameNode == nil {
						nameNode = cc
					}
				case "identifier":
					if aliasNode == nil {
						aliasNode = cc
					}
				}
			}
			if nameNode != nil {
				name := e.text(nameNode)
				alias := name
				if aliasNode != nil {
					alias = e.text(aliasNode)
				}
				t.add(Alias{
					Local: alias, Canonical: name,
					CapturingImportAlias: alias != lastSegment(name),
					StartByte:            node.StartByte(), ScopeID: scopeID,
				})
			}
		}
	}
}

func (t *AliasTable) addAliasesFromFromImport(node Node, e *textExtractor, scopeID uintptr) {
	moduleNode := node.ChildByFieldName("module_name")
	if moduleNode == nil {
		// Older grammar revisions expose the module as the first dotted_name.
		for i := uint(0); i < node.NamedChildCount(); i++ {
			c := node.NamedChild(i)
			if c.Kind() == "dotted_name" || c.Kind() == "relative_import" {
				moduleNode = c
				break
			}
		}
	}
	var names []struct{ original, alias string }
	var walk func(Node)
	walk = func(n Node) {
		if n == nil || (moduleNode != nil && n.ID() == moduleNode.ID()) {
			return
		}
		switch n.Kind() {
		case "aliased_import":
			var original, alias string
			for j := uint(0); j < n.NamedChildCount(); j++ {
				cc := n.NamedChild(j)
				if original == "" && (cc.Kind() == "identifier" || cc.Kind() == "dotted_name") {
					original = e.text(cc)
					continue
				}
				if alias == "" && cc.Kind() == "identifier" {
					alias = e.text(cc)
				}
			}
			if original != "" {
				if alias == "" {
					alias = lastSegment(original)
				}
				names = append(names, struct{ original, alias string }{original, alias})
			}
			return
		case "wildcard_import", "*":
			t.add(Alias{Local: "*", Star: true, StartByte: node.StartByte(), ScopeID: scopeID})
			return
		case "identifier", "dotted_name":
			names = append(names, struct{ original, alias string }{e.text(n), e.text(n)})
			return
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i))
		}
	}
	for i := uint(0); i < node.NamedChildCount(); i++ {
		walk(node.NamedChild(i))
	}
	if moduleNode == nil {
		return
	}
	module := e.text(moduleNode)
	for _, n := range names {
		canonical := n.original
		if module != "" && module != "builtins" {
			canonical = module + "." + n.original
		}
		t.add(Alias{
			Local: n.alias, Canonical: canonical,
			CapturingImportAlias: n.alias != n.original,
			StartByte:            node.StartByte(), ScopeID: scopeID,
		})
	}
}

// lastSegment returns the trailing segment of a dotted identity.
func lastSegment(name string) string {
	if i := strings.LastIndex(name, "."); i >= 0 {
		return name[i+1:]
	}
	return name
}
