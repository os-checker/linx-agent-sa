//go:build cgo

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

	contract "example.com/linx-agent-sa/internal/contract/v1"
	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_python "github.com/tree-sitter/tree-sitter-python/bindings/go"
)

// tsNode adapts *tree_sitter.Node to the internal Node interface.
type tsNode struct {
	inner *tree_sitter.Node
	src   []byte
}

func (t tsNode) Kind() string    { return t.inner.Kind() }
func (t tsNode) ID() uintptr     { return t.inner.Id() }
func (t tsNode) StartByte() uint { return t.inner.StartByte() }
func (t tsNode) EndByte() uint   { return t.inner.EndByte() }
func (t tsNode) StartPosition() Point {
	p := t.inner.StartPosition()
	return Point{Row: uint32(p.Row), Column: uint32(p.Column)}
}
func (t tsNode) EndPosition() Point {
	p := t.inner.EndPosition()
	return Point{Row: uint32(p.Row), Column: uint32(p.Column)}
}
func (t tsNode) NamedChildCount() uint { return t.inner.NamedChildCount() }
func (t tsNode) NamedChild(i uint) Node {
	c := t.inner.NamedChild(i)
	if c == nil {
		return nil
	}
	return tsNode{inner: c, src: t.src}
}
func (t tsNode) ChildByFieldName(field string) Node {
	c := t.inner.ChildByFieldName(field)
	if c == nil {
		return nil
	}
	return tsNode{inner: c, src: t.src}
}
func (t tsNode) IsError() bool   { return t.inner.IsError() }
func (t tsNode) IsMissing() bool { return t.inner.IsMissing() }
func (t tsNode) HasError() bool  { return t.inner.HasError() }
func (t tsNode) Parent() Node {
	p := t.inner.Parent()
	if p == nil {
		return nil
	}
	return tsNode{inner: p, src: t.src}
}
func (t tsNode) Text() string {
	if t.inner == nil {
		return ""
	}
	return t.inner.Utf8Text(t.src)
}

// node tree ownership: tsRoot keeps the tree alive.
type tsRoot struct {
	node   tsNode
	tree   *tree_sitter.Tree
	parser *tree_sitter.Parser
}

func (r *tsRoot) Close() {
	if r.tree != nil {
		r.tree.Close()
	}
	if r.parser != nil {
		r.parser.Close()
	}
}

// ParseWithTreeSitter parses python source with the frozen tree-sitter
// grammar and returns the adapted root plus a closer for resource release.
// Callers must invoke the returned cleanup function to release parser resources.
func ParseWithTreeSitter(ctx context.Context, src []byte) (Node, func(), error) {
	if ctx == nil {
		return nil, nil, pythonError(contract.ErrorCLIInvalidArgument, "nil Tree-sitter context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	parser := tree_sitter.NewParser()
	lang := tree_sitter.NewLanguage(tree_sitter_python.Language())
	if err := parser.SetLanguage(lang); err != nil {
		parser.Close()
		return nil, nil, fmt.Errorf("python: set language: %w", err)
	}
	tree := parser.ParseWithOptions(func(offset int, _ tree_sitter.Point) []byte {
		if ctx.Err() != nil || offset >= len(src) {
			return nil
		}
		return src[offset:]
	}, nil, &tree_sitter.ParseOptions{ProgressCallback: func(tree_sitter.ParseState) bool { return ctx.Err() != nil }})
	if err := ctx.Err(); err != nil {
		if tree != nil {
			tree.Close()
		}
		parser.Close()
		return nil, nil, err
	}
	if tree == nil {
		parser.Close()
		return nil, nil, fmt.Errorf("python: parse failed")
	}
	root := tree.RootNode()
	r := &tsRoot{node: tsNode{inner: root, src: src}, tree: tree, parser: parser}
	return r.node, func() { r.Close() }, nil
}

// ParseFactsWithTreeSitter combines parsing and fact extraction.
func ParseFactsWithTreeSitter(ctx context.Context, fileID, artifactID, uri string, src []byte) (PythonFacts, error) {
	root, closer, err := ParseWithTreeSitter(ctx, src)
	if err != nil {
		return PythonFacts{}, err
	}
	defer closer()
	return ParseFacts(ctx, fileID, artifactID, uri, src, root)
}

func parseEmbeddedSource(ctx context.Context, src []byte) (Node, func(), error) {
	return ParseWithTreeSitter(ctx, src)
}
