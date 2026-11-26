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

// Node is the generic AST node interface used by the analysis passes. Its
// method set intentionally mirrors the tree-sitter Node API surface so the
// tree-sitter adapter is a thin wrapper. Tests may supply in-memory nodes.
type Node interface {
	// Kind returns the grammar node kind (e.g. "call", "identifier").
	Kind() string
	// ID returns a stable identifier for the node within the tree.
	ID() uintptr
	// StartByte / EndByte are zero-based byte offsets.
	StartByte() uint
	EndByte() uint
	// StartPosition / EndPosition return zero-based row/column points.
	StartPosition() Point
	EndPosition() Point
	// NamedChildCount / NamedChild access named children.
	NamedChildCount() uint
	NamedChild(i uint) Node
	// ChildByFieldName returns a named child by its field, or nil.
	ChildByFieldName(field string) Node
	// IsError reports whether the node is an ERROR node.
	IsError() bool
	// IsMissing reports a missing (placeholder) token.
	IsMissing() bool
	// HasError reports whether the subtree contains an error.
	HasError() bool
	// Parent returns the parent node, or nil.
	Parent() Node
	// Text returns the source text spanned by the node.
	Text() string
}

// Point is a zero-based row/column position.
type Point struct {
	Row    uint32
	Column uint32
}

// simulatedChildren supports iterating named children in tests/memory nodes.

// memoryNode is an in-memory Node for tests and for building simple fixture
// ASTs without a parser.
type memoryNode struct {
	kind     string
	id       uintptr
	startB   uint
	endB     uint
	startP   Point
	endP     Point
	text     string
	children []Node // named children
	fields   map[string]Node
	parent   Node
	err      bool
	missing  bool
	hasErr   bool
}

func (m *memoryNode) Kind() string          { return m.kind }
func (m *memoryNode) ID() uintptr           { return m.id }
func (m *memoryNode) StartByte() uint       { return m.startB }
func (m *memoryNode) EndByte() uint         { return m.endB }
func (m *memoryNode) StartPosition() Point  { return m.startP }
func (m *memoryNode) EndPosition() Point    { return m.endP }
func (m *memoryNode) NamedChildCount() uint { return uint(len(m.children)) }
func (m *memoryNode) NamedChild(i uint) Node {
	if int(i) >= len(m.children) {
		return nil
	}
	return m.children[i]
}
func (m *memoryNode) ChildByFieldName(f string) Node {
	if m.fields == nil {
		return nil
	}
	return m.fields[f]
}
func (m *memoryNode) IsError() bool   { return m.err }
func (m *memoryNode) IsMissing() bool { return m.missing }
func (m *memoryNode) HasError() bool  { return m.hasErr }
func (m *memoryNode) Parent() Node    { return m.parent }
func (m *memoryNode) Text() string    { return m.text }

// setParent wires parent pointers recursively (helper for fixtures).
func (m *memoryNode) setParent() {
	for _, c := range m.children {
		if cn, ok := c.(*memoryNode); ok {
			cn.parent = m
			cn.setParent()
		}
	}
}
