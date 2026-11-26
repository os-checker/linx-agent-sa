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

package skill

import (
	"context"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/profile"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// AIDocument is an in-memory source handoff. Raw text never enters graph facts.
type AIDocument struct {
	FileID, URI string
	Body        []byte
	StartByte   uint64
	StartLine   uint32
}
type AIPackage struct {
	Name, Description string
	Root              AIDocument
	Documents         []AIDocument
}
type AICoverage struct{ URI, Reason string }

var explicitMarkdownRead = regexp.MustCompile(`(?i)(?:see|read|consult|refer to|check|参考|阅读|读取|查看)\s*$`)

var quotedMarkdownPath = regexp.MustCompile("`([^`\\r\\n]+\\.(?:md|markdown))`")

// CollectAIDocuments shares the accepted-file, Blob and quota boundary with
// deterministic extraction, but never conditions document selection on a rule.
func CollectAIDocuments(ctx context.Context, jobID, artifactID string, nodes []contract.Node, blobs contract.BlobReader) ([]AIPackage, []AICoverage, error) {
	files, err := filesFromNodes(nodes, jobID, artifactID)
	if err != nil {
		return nil, nil, err
	}
	s := newScanner(ctx, jobID, artifactID, blobs, files)
	packages := []AIPackage{}
	coverage := []AICoverage{}
	cache := map[string][]byte{}
	for _, root := range files {
		if !isSkillRoot(root.Path) {
			continue
		}
		pkg := AIPackage{}
		queue := []visit{{file: root, root: true}}
		seen := map[string]bool{}
		for len(queue) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			v := queue[0]
			queue = queue[1:]
			if seen[v.file.FileID] {
				continue
			}
			seen[v.file.FileID] = true
			data, ok := cache[v.file.FileID]
			if !ok {
				var readErr error
				data, ok, readErr = s.read(v.file)
				if readErr != nil {
					return nil, nil, readErr
				}
				if !ok {
					coverage = append(coverage, AICoverage{v.file.URI, "file read or encoding budget"})
					continue
				}
				cache[v.file.FileID] = data
			}
			start := 0
			if v.root {
				start, ok = s.bodyStart(v.file, data)
				if !ok {
					coverage = append(coverage, AICoverage{v.file.URI, "incomplete frontmatter boundary"})
					continue
				}
			}
			doc := AIDocument{FileID: v.file.FileID, URI: v.file.URI, Body: data[start:], StartByte: uint64(start), StartLine: uint32(strings.Count(string(data[:start]), "\n") + 1)}
			if v.root {
				pkg.Root = doc
				if manifest, err := profile.ParseSkillFrontmatter(data); err == nil {
					pkg.Name = manifest.Name
					pkg.Description = manifest.Description
				}
			}
			pkg.Documents = append(pkg.Documents, doc)
			refs := []string{}
			if err := s.parseWork.consume(len(doc.Body)); err != nil {
				return nil, nil, err
			}
			node := goldmark.DefaultParser().Parse(text.NewReader(doc.Body))
			walkErr := ast.Walk(node, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
				if err := s.parseWork.consume(1); err != nil {
					return ast.WalkStop, err
				}
				if len(refs) >= MaxReferenceEntries {
					return ast.WalkStop, errParseWorkBudget
				}
				if entering {
					if link, yes := n.(*ast.Link); yes {
						refs = append(refs, string(link.Destination))
					}
				}
				return ast.WalkContinue, nil
			})
			if walkErr != nil {
				if !errors.Is(walkErr, errParseWorkBudget) {
					return nil, nil, walkErr
				}
				coverage = append(coverage, AICoverage{v.file.URI, "Markdown reference parse budget"})
			}
			for _, match := range quotedMarkdownPath.FindAllSubmatchIndex(doc.Body, MaxReferenceEntries+1) {
				ref := string(doc.Body[match[2]:match[3]])
				target, state := normalizeReference(v.file.Path, ref)
				_, exists := s.byPath[target]
				prefix := string(doc.Body[max(0, match[0]-64):match[0]])
				// A generated example filename is not a dependency. Existing
				// package documents and explicit read/see directives are.
				if exists && state == referenceLocal || explicitMarkdownRead.MatchString(prefix) {
					refs = append(refs, ref)
				}
			}
			sort.Strings(refs)
			last := ""
			for _, ref := range refs {
				if ref == last {
					continue
				}
				last = ref
				target, state := normalizeReference(v.file.Path, ref)
				if state == referenceIgnore {
					continue
				}
				if state == referenceExternal && !isMarkdownPath(referenceURLPath(ref)) {
					continue
				}
				if state != referenceLocal {
					coverage = append(coverage, AICoverage{v.file.URI, "external or unsafe reference not followed"})
					continue
				}
				if !isMarkdownPath(target) {
					continue
				}
				s.references++
				if s.references > MaxReferenceEntries || v.depth >= MaxReferenceDepth {
					coverage = append(coverage, AICoverage{"artifact:///" + target, "reference budget"})
					continue
				}
				// Each entry owns its subtree; a reference cannot borrow another
				// package's documents merely because both were in the input archive.
				base := path.Dir(root.Path)
				if base != "." && !strings.HasPrefix(target, base+"/") {
					coverage = append(coverage, AICoverage{"artifact:///" + target, "outside Skill package"})
					continue
				}
				file, exists := s.byPath[target]
				if !exists {
					coverage = append(coverage, AICoverage{"artifact:///" + target, "referenced Markdown absent from accepted input"})
					continue
				}
				if !seen[file.FileID] {
					queue = append(queue, visit{file: file, depth: v.depth + 1})
				}
			}
		}
		if pkg.Root.FileID != "" {
			packages = append(packages, pkg)
		}
	}
	if len(packages) == 0 {
		coverage = append(coverage, AICoverage{"", "no readable SKILL.md body"})
	}
	return packages, coverage, nil
}
