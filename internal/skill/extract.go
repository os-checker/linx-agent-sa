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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/risktext"
	goldmark "github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	goldmarkutil "github.com/yuin/goldmark/util"
)

const (
	MaxMarkdownFileBytes = 8 << 20
	MaxMarkdownTotal     = 32 << 20
	MaxMarkdownFiles     = 128
	MaxArtifactFragments = 10000
	MaxReferenceDepth    = 8
	MaxReferenceEntries  = 1000
	MaxDiagnostics       = 1000
	maxMutationOps       = contract.MaxMutationOperations
)

type issue struct {
	Code, Level, Subject, Message, Limitation string
	Details                                   map[string]any
}

type span struct{ start, end int }

type proseBlock struct {
	span span
	node ast.Node
}

type reference struct {
	destination string
	location    contract.Location
}

type fragment struct {
	contract.RiskFragment
	filePath string
}

type visit struct {
	file      fileRecord
	depth     int
	root      bool
	ancestors []string
}

type scanner struct {
	ctx        context.Context
	parseWork  *parseWorkBudget
	jobID      string
	artifactID string
	blobs      contract.BlobReader
	files      []fileRecord
	byPath     map[string]fileRecord
	processed  map[string]bool
	queued     map[string]bool
	fragments  []fragment
	entries    map[string]map[string]contract.RiskEntry
	issues     []issue
	issueKeys  map[string]bool
	readBytes  int64
	readFiles  int
	references int
}

func newScanner(ctx context.Context, jobID, artifactID string, blobs contract.BlobReader, files []fileRecord) *scanner {
	byPath := make(map[string]fileRecord, len(files))
	for _, file := range files {
		byPath[file.Path] = file
	}
	return &scanner{ctx: ctx, parseWork: newParseWorkBudget(ctx, maxMarkdownParseWork), jobID: jobID, artifactID: artifactID, blobs: blobs, files: files, byPath: byPath, processed: map[string]bool{}, queued: map[string]bool{}, entries: map[string]map[string]contract.RiskEntry{}, issueKeys: map[string]bool{}}
}

func (s *scanner) run() error {
	queue := []visit{}
	for _, file := range s.files {
		if isSkillRoot(file.Path) {
			queue = append(queue, visit{file: file, root: true, ancestors: []string{file.FileID}})
			s.queued[file.FileID] = true
		}
	}
	if len(queue) == 0 {
		s.addIssue("SKILL_TEXT_UNSUPPORTED", "WARN", s.artifactID, "Skill text entry was not found", "the selected Skill artifact has no supported SKILL.md entry", nil)
		return nil
	}
	for len(queue) > 0 {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		current := queue[0]
		queue = queue[1:]
		if s.processed[current.file.FileID] {
			continue
		}
		s.processed[current.file.FileID] = true
		data, ok, err := s.read(current.file)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		body, ok := 0, true
		if current.root {
			body, ok = s.bodyStart(current.file, data)
		}
		if !ok || body >= len(data) {
			continue
		}
		fragments, refs, parseIssues, err := parseMarkdown(s.parseWork, data, body, current.file, !current.root, MaxArtifactFragments-len(s.fragments), MaxReferenceEntries-s.references)
		if errors.Is(err, errParseWorkBudget) {
			s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", current.file.FileID, "Skill Markdown parse work budget was reached", "remaining content was not analyzed", map[string]any{"coverage_impact": "incomplete", "limit": maxMarkdownParseWork, "uri": current.file.URI})
			continue
		}
		if err != nil {
			return err
		}
		for _, item := range parseIssues {
			s.addIssue(item.Code, item.Level, item.Subject, item.Message, item.Limitation, item.Details)
		}
		if err := s.ctx.Err(); err != nil {
			return err
		}
		s.fragments = append(s.fragments, fragments...)
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].destination != refs[j].destination {
				return refs[i].destination < refs[j].destination
			}
			return locationKey(refs[i].location) < locationKey(refs[j].location)
		})
		for _, ref := range refs {
			if s.references >= MaxReferenceEntries {
				s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", current.file.FileID, "Skill reference budget was reached", "remaining Markdown references were not followed", map[string]any{"coverage_impact": "incomplete", "limit": MaxReferenceEntries, "uri": current.file.URI})
				break
			}
			s.references++
			target, state := normalizeReference(current.file.Path, ref.destination)
			switch state {
			case referenceIgnore:
				continue
			case referenceExternal:
				if !isMarkdownPath(referenceURLPath(ref.destination)) {
					continue
				}
				s.addIssue("SKILL_TEXT_COVERAGE", "INFO", current.file.FileID, "External Skill reference was not downloaded", "Skill text scanning only follows local files already present in the input artifact", map[string]any{"scheme": referenceScheme(ref.destination), "uri": current.file.URI, "location": ref.location})
				continue
			case referenceInvalid:
				s.addIssue("SKILL_TEXT_UNSUPPORTED", "WARN", current.file.FileID, "Unsafe Skill reference was rejected", "absolute, escaping, queried, encoded-separator, or non-canonical references are not followed", map[string]any{"uri": current.file.URI, "location": ref.location})
				continue
			}
			if !isMarkdownPath(target) {
				if isUnsupportedSourcePath(target) {
					s.addIssue("SKILL_TEXT_UNSUPPORTED", "WARN", current.file.FileID, "Referenced source language is not analyzed", "only Markdown text is followed here; Python files use the existing parser", map[string]any{"coverage_impact": "incomplete", "target_uri": "artifact:///" + target, "uri": current.file.URI, "location": ref.location})
				}
				continue
			}
			targetFile, exists := s.byPath[target]
			if !exists {
				s.addIssue("SKILL_TEXT_COVERAGE", "WARN", current.file.FileID, "Referenced Skill Markdown was not found", "the local reference is absent from the accepted input file graph", map[string]any{"coverage_impact": "incomplete", "target_uri": "artifact:///" + target, "uri": current.file.URI, "location": ref.location})
				continue
			}
			s.addEntry(targetFile.FileID, contract.RiskEntry{FileID: current.file.FileID, Location: ref.location})
			if contains(current.ancestors, targetFile.FileID) {
				s.addIssue("SKILL_TEXT_COVERAGE", "INFO", current.file.FileID, "Skill Markdown reference cycle was detected", "the target was de-duplicated and was not read recursively", map[string]any{"target_uri": targetFile.URI, "uri": current.file.URI, "location": ref.location})
				continue
			}
			if current.depth >= MaxReferenceDepth {
				s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", current.file.FileID, "Skill reference depth budget was reached", "the referenced Markdown was not read beyond the configured fixed depth", map[string]any{"coverage_impact": "incomplete", "limit": MaxReferenceDepth, "target_uri": targetFile.URI, "uri": current.file.URI, "location": ref.location})
				continue
			}
			if !s.processed[targetFile.FileID] && !s.queued[targetFile.FileID] {
				ancestors := append(append([]string{}, current.ancestors...), targetFile.FileID)
				queue = append(queue, visit{file: targetFile, depth: current.depth + 1, ancestors: ancestors})
				s.queued[targetFile.FileID] = true
			}
		}
	}
	return s.ctx.Err()
}

func (s *scanner) read(file fileRecord) ([]byte, bool, error) {
	if s.readFiles >= MaxMarkdownFiles {
		s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", file.FileID, "Skill Markdown file budget was reached", "the file was not read", map[string]any{"coverage_impact": "incomplete", "limit": MaxMarkdownFiles, "uri": file.URI})
		return nil, false, nil
	}
	stat, err := s.blobs.Stat(s.ctx, file.BlobID)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, err
		}
		return nil, false, common.NewError(common.ErrorStoreIO, "read Skill Markdown Blob metadata", map[string]any{"file_id": file.FileID}, err)
	}
	if stat.Size < 0 || stat.Size > MaxMarkdownFileBytes || s.readBytes+stat.Size > MaxMarkdownTotal {
		s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", file.FileID, "Skill Markdown read budget was exceeded", "the file was not truncated or analyzed", map[string]any{"coverage_impact": "incomplete", "file_limit": MaxMarkdownFileBytes, "total_limit": MaxMarkdownTotal, "size": stat.Size, "uri": file.URI})
		return nil, false, nil
	}
	s.readFiles++
	s.readBytes += stat.Size
	reader, err := s.blobs.Open(s.ctx, file.BlobID, contract.BlobRange{Offset: 0, Length: stat.Size})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, err
		}
		return nil, false, common.NewError(common.ErrorStoreIO, "open Skill Markdown Blob", map[string]any{"file_id": file.FileID}, err)
	}
	if reader == nil {
		return nil, false, common.NewError(common.ErrorStoreIO, "Blob reader returned a nil Skill Markdown stream", map[string]any{"file_id": file.FileID}, nil)
	}
	data, readErr := io.ReadAll(io.LimitReader(&contextReader{ctx: s.ctx, reader: reader}, MaxMarkdownFileBytes+1))
	closeErr := reader.Close()
	if readErr != nil {
		if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
			return nil, false, readErr
		}
		return nil, false, common.NewError(common.ErrorStoreIO, "read Skill Markdown Blob", map[string]any{"file_id": file.FileID}, readErr)
	}
	if closeErr != nil {
		return nil, false, common.NewError(common.ErrorStoreIO, "close Skill Markdown Blob", map[string]any{"file_id": file.FileID}, closeErr)
	}
	if int64(len(data)) != stat.Size {
		return nil, false, common.NewError(common.ErrorStoreSchemaInvalid, "Skill Markdown Blob size changed during read", map[string]any{"file_id": file.FileID}, nil)
	}
	if !utf8.Valid(data) {
		s.addIssue("SKILL_TEXT_INVALID", "WARN", file.FileID, "Skill Markdown encoding is not UTF-8", "the file was not analyzed", map[string]any{"coverage_impact": "incomplete", "uri": file.URI})
		return nil, false, nil
	}
	return data, true, nil
}

func (s *scanner) bodyStart(file fileRecord, data []byte) (int, bool) {
	firstEnd := bytes.IndexByte(data, '\n')
	firstLine, position := data, len(data)
	if firstEnd >= 0 {
		firstLine, position = data[:firstEnd], firstEnd+1
	}
	firstLine = bytes.TrimSuffix(firstLine, []byte{'\r'})
	if !bytes.Equal(firstLine, []byte("---")) {
		return 0, true
	}
	for position <= len(data) {
		lineEnd := bytes.IndexByte(data[position:], '\n')
		line, next := data[position:], len(data)
		if lineEnd >= 0 {
			next = position + lineEnd
			line = data[position:next]
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if bytes.Equal(line, []byte("---")) {
			if lineEnd >= 0 {
				return next + 1, true
			}
			return next, true
		}
		if lineEnd < 0 {
			break
		}
		position = next + 1
	}
	s.addIssue("SKILL_TEXT_INVALID", "WARN", file.FileID, "SKILL.md Frontmatter boundary is incomplete", "body analysis starts only after a confirmed closing delimiter", map[string]any{"coverage_impact": "incomplete", "uri": file.URI})
	return 0, false
}

func (s *scanner) addEntry(target string, entry contract.RiskEntry) {
	if s.entries[target] == nil {
		s.entries[target] = map[string]contract.RiskEntry{}
	}
	s.entries[target][entry.FileID+":"+locationKey(entry.Location)] = entry
}

func (s *scanner) addIssue(code, level, subject, message, limitation string, details map[string]any) {
	value := issue{Code: code, Level: level, Subject: subject, Message: message, Limitation: limitation, Details: details}
	key, _ := common.CanonicalJSON(value)
	if s.issueKeys[string(key)] {
		return
	}
	if len(s.issues) >= MaxDiagnostics-1 {
		if !s.issueKeys["budget"] {
			s.issueKeys["budget"] = true
			s.issues = append(s.issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: s.artifactID, Message: "Skill diagnostic budget was reached", Limitation: "remaining Skill coverage diagnostics were suppressed", Details: map[string]any{"coverage_impact": "incomplete", "limit": MaxDiagnostics}})
		}
		return
	}
	s.issueKeys[string(key)] = true
	s.issues = append(s.issues, value)
}

func (s *scanner) buildBatch() (contract.MutationBatch, error) {
	batch := emptyBatch()
	if err := s.ctx.Err(); err != nil {
		return batch, err
	}
	for i := range s.fragments {
		values := s.entries[s.fragments[i].FileID]
		if len(values) > MaxReferenceEntries {
			s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", s.fragments[i].FileID, "Skill signal reference-entry budget was exceeded", "the fragment was not analyzed because its complete entry trace could not be retained", map[string]any{"coverage_impact": "incomplete", "limit": MaxReferenceEntries, "uri": s.fragments[i].URI})
			s.fragments[i].Text = ""
			continue
		}
		entries := make([]contract.RiskEntry, 0, len(values))
		for _, entry := range values {
			entries = append(entries, entry)
		}
		sort.Slice(entries, func(a, b int) bool {
			if entries[a].FileID != entries[b].FileID {
				return entries[a].FileID < entries[b].FileID
			}
			return locationKey(entries[a].Location) < locationKey(entries[b].Location)
		})
		s.fragments[i].Entries = entries
	}
	sort.Slice(s.fragments, func(i, j int) bool {
		left, right := s.fragments[i], s.fragments[j]
		if left.filePath != right.filePath {
			return left.filePath < right.filePath
		}
		if locationKey(left.Location) != locationKey(right.Location) {
			return locationKey(left.Location) < locationKey(right.Location)
		}
		return left.SourceRole < right.SourceRole
	})
	operations := map[string]contract.MutationOperation{}
	signalCount := 0
	merge := func(one contract.MutationBatch) (bool, error) {
		newSignals := 0
		for _, operation := range one.Operations {
			key, err := mutationOperationKey(operation)
			if err != nil {
				return false, err
			}
			if existing, ok := operations[key]; ok {
				if !bytes.Equal(existing.Payload, operation.Payload) {
					return false, common.NewError(common.ErrorStoreIDConflict, "conflicting Skill risk operations", nil, nil)
				}
				continue
			}
			if operation.Kind == "put_node" {
				newSignals++
			}
		}
		if signalCount+newSignals > risktext.MaxSignals || len(operations)+len(one.Operations) > maxMutationOps {
			return false, nil
		}
		for _, operation := range one.Operations {
			key, _ := mutationOperationKey(operation)
			operations[key] = operation
		}
		signalCount += newSignals
		return true, nil
	}
fragments:
	for start := 0; start < len(s.fragments); start += risktext.MaxFragments {
		if err := s.ctx.Err(); err != nil {
			return batch, err
		}
		window := s.fragments[start:min(start+risktext.MaxFragments, len(s.fragments))]
		values := make([]contract.RiskFragment, 0, len(window))
		for _, value := range window {
			if value.Text != "" {
				values = append(values, value.RiskFragment)
			}
		}
		one, err := risktext.BuildMutationBatch(s.ctx, s.jobID, s.artifactID, CapabilityID, Version, values)
		if err == nil {
			merged, mergeErr := merge(one)
			if mergeErr != nil {
				return batch, mergeErr
			}
			if merged {
				continue
			}
		} else if code, ok := common.CodeOf(err); !ok || code != common.ErrorRuleBudgetExceeded {
			return batch, err
		}
		// Recover the same valid prefix and precise coverage locations when a
		// window exceeds a fragment or cumulative output budget. No window
		// results have been merged on this path.
		for _, value := range window {
			if value.Text == "" {
				continue
			}
			one, err := risktext.BuildMutationBatch(s.ctx, s.jobID, s.artifactID, CapabilityID, Version, []contract.RiskFragment{value.RiskFragment})
			if err != nil {
				if code, ok := common.CodeOf(err); ok && code == common.ErrorRuleBudgetExceeded {
					s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", value.FileID, "Skill text analyzer budget was exceeded", "the fragment was not truncated or analyzed", map[string]any{"coverage_impact": "incomplete", "uri": value.URI, "location": value.Location})
					continue
				}
				return batch, err
			}
			merged, err := merge(one)
			if err != nil {
				return batch, err
			}
			if !merged {
				s.addIssue("RULE_BUDGET_EXCEEDED", "WARN", value.FileID, "Skill signal output budget was reached", "remaining fragments were not analyzed", map[string]any{"coverage_impact": "incomplete", "signal_limit": risktext.MaxSignals, "operation_limit": maxMutationOps})
				break fragments
			}
		}
	}
	keys := make([]string, 0, len(operations))
	for key := range operations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		batch.Operations = append(batch.Operations, operations[key])
	}
	diagnostics, err := buildDiagnostics(s.issues)
	if err != nil {
		return batch, err
	}
	batch.Diagnostics = diagnostics
	return batch, s.ctx.Err()
}

func mutationOperationKey(operation contract.MutationOperation) (string, error) {
	var value struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(operation.Payload, &value); err != nil || value.ID == "" {
		return "", common.NewError(common.ErrorStoreSchemaInvalid, "Skill risk operation has no stable ID", nil, err)
	}
	return operation.Kind + ":" + value.ID, nil
}

func buildDiagnostics(issues []issue) ([]contract.Diagnostic, error) {
	result := make([]contract.Diagnostic, 0, len(issues))
	for _, item := range issues {
		projection := map[string]any{"code": item.Code, "level": item.Level, "phase": contract.PhaseFacts, "subject_id": item.Subject, "message": item.Message, "limitation": item.Limitation, "producer": CapabilityID}
		if len(item.Details) > 0 {
			projection["details"] = item.Details
		}
		raw, err := safeJSON(projection)
		if err != nil {
			return nil, err
		}
		var safe map[string]any
		if err := json.Unmarshal(raw, &safe); err != nil {
			return nil, err
		}
		idProjection := make(map[string]any, len(safe))
		for key, value := range safe {
			idProjection[key] = value
		}
		id, err := common.StableID("diagnostic", idProjection)
		if err != nil {
			return nil, err
		}
		safe["id"] = id
		raw, err = common.CanonicalJSON(safe)
		if err != nil {
			return nil, err
		}
		var diagnostic contract.Diagnostic
		if err := json.Unmarshal(raw, &diagnostic); err != nil {
			return nil, err
		}
		result = append(result, diagnostic)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func safeJSON(value any) (json.RawMessage, error) {
	raw, err := common.CanonicalJSON(value)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	safe, _, err := common.RedactFields(object)
	if err != nil {
		return nil, err
	}
	return common.CanonicalJSON(flattenRedacted(safe))
}

func flattenRedacted(value any) any {
	switch typed := value.(type) {
	case common.RedactedValue:
		return typed.Preview
	case map[string]any:
		for key, nested := range typed {
			typed[key] = flattenRedacted(nested)
		}
	case []any:
		for index, nested := range typed {
			typed[index] = flattenRedacted(nested)
		}
	}
	return value
}

func parseMarkdown(work *parseWorkBudget, source []byte, bodyStart int, file fileRecord, referenced bool, fragmentLimit, referenceLimit int) ([]fragment, []reference, []issue, error) {
	body := source[bodyStart:]
	if err := work.check(); err != nil {
		return nil, nil, nil, err
	}
	if err := work.consume(len(body)); err != nil {
		return nil, nil, nil, err
	}
	document := goldmark.DefaultParser().Parse(text.NewReader(body))
	if err := work.check(); err != nil {
		return nil, nil, nil, err
	}
	codeRanges, err := collectCodeRanges(body, document, work)
	if err != nil {
		return nil, nil, nil, err
	}
	quoteRanges, err := collectQuoteRanges(document, work)
	if err != nil {
		return nil, nil, nil, err
	}
	proseRanges, err := collectProseRanges(document, work)
	if err != nil {
		return nil, nil, nil, err
	}
	hidden, hiddenRanges, htmlIssues, err := extractHiddenHTML(body, codeRanges, file, fragmentLimit, work)
	if err != nil {
		return nil, nil, nil, err
	}
	fragments := make([]fragment, 0, 16)
	issues := append([]issue{}, htmlIssues...)
	fragmentBudgetReported := false
	for _, item := range hidden {
		if err := work.consume(1); err != nil {
			return nil, nil, nil, err
		}
		role := "skill.hidden"
		if referenced {
			role = "skill.reference"
		}
		context := item.context
		if context != "quoted" {
			quoted, err := spanWithinWithBudget(item.span, quoteRanges, work)
			if err != nil {
				return nil, nil, nil, err
			}
			if quoted {
				context = "quoted"
			}
		}
		if context == "active" {
			block, found, err := containingProseRange(item.span, proseRanges, work)
			if err != nil {
				return nil, nil, nil, err
			}
			if found {
				outer, err := markdownContextView(body, block.node, block.span, work)
				if err != nil {
					return nil, nil, nil, err
				}
				context, err = risktext.ContextForSpan(work.ctx, string(outer), item.span.start-block.span.start, item.span.end-block.span.start)
				if err != nil {
					return nil, nil, nil, err
				}
			}
			if context == "active" {
				context, err = adjacentProseContext(item.span, body, proseRanges, hiddenRanges, work)
				if err != nil {
					return nil, nil, nil, err
				}
			}
		}
		if err := appendFragment(&fragments, &issues, source, bodyStart, file, item.span, role, role, context, item.text, nil, fragmentLimit, &fragmentBudgetReported, work); err != nil {
			return nil, nil, nil, err
		}
	}
	refs := []reference{}
	referenceBudgetReported := false
	walkErr := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		switch typed := node.(type) {
		case *ast.Link:
			locationRange, ok, err := inlineSourceRange(node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if !ok {
				locationRange, ok, err = containingBlockRange(node, work)
				if err != nil {
					return ast.WalkStop, err
				}
				if !ok {
					return ast.WalkContinue, nil
				}
			}
			if len(refs) >= referenceLimit {
				if !referenceBudgetReported {
					issues = append(issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: file.FileID, Message: "Skill reference budget was reached", Limitation: "remaining Markdown references were not extracted", Details: map[string]any{"coverage_impact": "incomplete", "limit": MaxReferenceEntries, "uri": file.URI}})
					referenceBudgetReported = true
				}
				return ast.WalkContinue, nil
			}
			refs = append(refs, reference{destination: string(typed.Destination), location: makeLocation(source, bodyStart+locationRange.start, bodyStart+locationRange.end)})
		case *ast.AutoLink:
			locationRange, ok, err := inlineSourceRange(node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if !ok {
				locationRange, ok, err = containingBlockRange(node, work)
				if err != nil {
					return ast.WalkStop, err
				}
			}
			if ok {
				if len(refs) >= referenceLimit {
					if !referenceBudgetReported {
						issues = append(issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: file.FileID, Message: "Skill reference budget was reached", Limitation: "remaining Markdown references were not extracted", Details: map[string]any{"coverage_impact": "incomplete", "limit": MaxReferenceEntries, "uri": file.URI}})
						referenceBudgetReported = true
					}
					return ast.WalkContinue, nil
				}
				refs = append(refs, reference{destination: string(typed.URL(body)), location: makeLocation(source, bodyStart+locationRange.start, bodyStart+locationRange.end)})
			}
		case *ast.CodeBlock:
			value, itemRange, ok, err := blockValue(body, typed.Lines(), work)
			if err != nil {
				return ast.WalkStop, err
			}
			if ok {
				role := "skill.code"
				if referenced {
					role = "skill.reference"
				}
				context, err := blockContextWithIntro(node, body, hiddenRanges, work)
				if err != nil {
					return ast.WalkStop, err
				}
				if err := appendFragment(&fragments, &issues, source, bodyStart, file, itemRange, role, role, context, value, nil, fragmentLimit, &fragmentBudgetReported, work); err != nil {
					return ast.WalkStop, err
				}
			}
		case *ast.FencedCodeBlock:
			value, itemRange, ok, err := blockValue(body, typed.Lines(), work)
			if err != nil {
				return ast.WalkStop, err
			}
			if ok {
				role, objectKey := "skill.code", codeObjectKey(typed.Language(body))
				if referenced {
					role, objectKey = "skill.reference", "skill.reference"
				}
				context, err := blockContextWithIntro(node, body, hiddenRanges, work)
				if err != nil {
					return ast.WalkStop, err
				}
				if err := appendFragment(&fragments, &issues, source, bodyStart, file, itemRange, role, objectKey, context, value, nil, fragmentLimit, &fragmentBudgetReported, work); err != nil {
					return ast.WalkStop, err
				}
			}
		case *ast.Paragraph, *ast.TextBlock, *ast.Heading:
			itemRange, ok, err := linesRangeWithBudget(node.Lines(), work)
			if err != nil {
				return ast.WalkStop, err
			}
			if !ok {
				return ast.WalkContinue, nil
			}
			evidenceValue := append([]byte{}, body[itemRange.start:itemRange.end]...)
			if err := maskRanges(evidenceValue, itemRange.start, hiddenRanges, work); err != nil {
				return ast.WalkStop, err
			}
			if err := maskHTMLSyntax(evidenceValue, work); err != nil {
				return ast.WalkStop, err
			}
			value, err := markdownTextView(body, node, hiddenRanges, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if emptyMarkdownText(value) {
				return ast.WalkContinue, nil
			}
			role := "skill.paragraph"
			inList, err := insideList(node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if inList {
				role = "skill.list"
			}
			if referenced {
				role = "skill.reference"
			}
			context, err := blockContext(node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if err := appendFragment(&fragments, &issues, source, bodyStart, file, itemRange, role, role, context, value, evidenceValue, fragmentLimit, &fragmentBudgetReported, work); err != nil {
				return ast.WalkStop, err
			}
		}
		return ast.WalkContinue, nil
	})
	if walkErr != nil {
		return nil, nil, nil, walkErr
	}
	if err := work.check(); err != nil {
		return nil, nil, nil, err
	}
	refs = dedupeReferences(refs)
	return fragments, refs, issues, nil
}

func appendFragment(fragments *[]fragment, issues *[]issue, source []byte, base int, file fileRecord, itemRange span, role, objectKey, context string, value, evidenceValue []byte, limit int, budgetReported *bool, work *parseWorkBudget) error {
	if err := work.consume(len(value) + len(evidenceValue)); err != nil {
		return err
	}
	if len(value) == 0 || emptyMarkdownText(value) {
		return nil
	}
	if len(evidenceValue) > risktext.MaxFragmentBytes {
		*issues = append(*issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: file.FileID, Message: "Skill text fragment exceeds the analyzer budget", Limitation: "the fragment was not truncated or analyzed", Details: map[string]any{"coverage_impact": "incomplete", "limit": risktext.MaxFragmentBytes, "uri": file.URI, "location": makeLocation(source, base+itemRange.start, base+itemRange.end)}})
		return nil
	}
	if len(evidenceValue) == 0 {
		evidenceValue = value
	}
	if len(*fragments) >= limit {
		if !*budgetReported {
			*issues = append(*issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: file.FileID, Message: "Skill text fragment budget was reached", Limitation: "remaining fragments were not analyzed", Details: map[string]any{"coverage_impact": "incomplete", "limit": MaxArtifactFragments, "uri": file.URI}})
			*budgetReported = true
		}
		return nil
	}
	location := makeLocation(source, base+itemRange.start, base+itemRange.end)
	*fragments = append(*fragments, fragment{RiskFragment: contract.RiskFragment{FileID: file.FileID, SourceNodeID: file.FileID, URI: file.URI, ObjectKey: objectKey, Location: location, SourceRole: role, Context: context, Text: string(value), EvidenceText: string(evidenceValue)}, filePath: file.Path})
	return nil
}

func collectCodeRanges(source []byte, document ast.Node, work *parseWorkBudget) ([]span, error) {
	values := []span{}
	err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		switch node.(type) {
		case *ast.CodeBlock, *ast.FencedCodeBlock:
			value, ok, err := linesRangeWithBudget(node.Lines(), work)
			if err != nil {
				return ast.WalkStop, err
			}
			if ok {
				values = append(values, value)
			}
		case *ast.CodeSpan:
			value, ok, err := codeSpanRange(source, node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if ok {
				values = append(values, value)
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	return mergeSpansWithBudget(values, work)
}

func codeSpanRange(source []byte, root ast.Node, work *parseWorkBudget) (span, bool, error) {
	start, end := len(source), -1
	for child := root.FirstChild(); child != nil; child = child.NextSibling() {
		if err := work.consume(1); err != nil {
			return span{}, false, err
		}
		textNode, ok := child.(*ast.Text)
		if !ok {
			continue
		}
		if textNode.Segment.Start < start {
			start = textNode.Segment.Start
		}
		if textNode.Segment.Stop > end {
			end = textNode.Segment.Stop
		}
	}
	return span{start, end}, start >= 0 && end >= start, nil
}

// markdownTextView renders inline text for risk analysis. Emphasis markers are
// transparent; inline code keeps its delimiters for command extraction while
// links, raw HTML, and hidden ranges retain boundaries.
func markdownTextView(source []byte, root ast.Node, hiddenRanges []span, work *parseWorkBudget) ([]byte, error) {
	var out bytes.Buffer
	err := ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			if err := work.consume(1); err != nil {
				return ast.WalkStop, err
			}
		}
		switch typed := node.(type) {
		case *ast.Image:
			if entering {
				appendMarkdownBoundary(&out)
			}
			return ast.WalkSkipChildren, nil
		case *ast.Link:
			appendMarkdownBoundary(&out)
			return ast.WalkContinue, nil
		case *ast.CodeSpan:
			if !entering {
				return ast.WalkContinue, nil
			}
			appendMarkdownBoundary(&out)
			value, ok, err := codeSpanRange(source, node, work)
			if err != nil {
				return ast.WalkStop, err
			}
			hidden := false
			if ok {
				hidden, err = spanOverlapsWithBudget(value, hiddenRanges, work)
				if err != nil {
					return ast.WalkStop, err
				}
			}
			if ok && !hidden {
				if err := work.consume(value.end - value.start); err != nil {
					return ast.WalkStop, err
				}
				out.WriteByte('`')
				out.Write(source[value.start:value.end])
				out.WriteByte('`')
			}
			appendMarkdownBoundary(&out)
			return ast.WalkSkipChildren, nil
		case *ast.AutoLink:
			if !entering {
				return ast.WalkContinue, nil
			}
			position := typed.Pos()
			hidden, err := spanOverlapsWithBudget(span{position, position + len(typed.Label(source)) + 2}, hiddenRanges, work)
			if err != nil {
				return ast.WalkStop, err
			}
			appendMarkdownBoundary(&out)
			if !hidden {
				if err := appendMarkdownText(&out, typed.Label(source), work); err != nil {
					return ast.WalkStop, err
				}
			}
			appendMarkdownBoundary(&out)
			return ast.WalkSkipChildren, nil
		case *ast.RawHTML:
			if entering {
				appendMarkdownBoundary(&out)
			}
			return ast.WalkSkipChildren, nil
		case *ast.Text:
			if !entering {
				return ast.WalkContinue, nil
			}
			visible, err := appendMarkdownSourceText(&out, source, span{typed.Segment.Start, typed.Segment.Stop}, hiddenRanges, work)
			if err != nil {
				return ast.WalkStop, err
			}
			if visible && (typed.SoftLineBreak() || typed.HardLineBreak()) {
				out.WriteByte('\n')
			}
		case *ast.String:
			if entering {
				if err := appendMarkdownText(&out, typed.Value, work); err != nil {
					return ast.WalkStop, err
				}
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// markdownContextView removes emphasis delimiters without changing byte
// positions, so hidden-source spans still address the corresponding prose.
func markdownContextView(source []byte, root ast.Node, value span, work *parseWorkBudget) ([]byte, error) {
	if value.start < 0 || value.end < value.start || value.end > len(source) {
		return nil, nil
	}
	view := append([]byte{}, source[value.start:value.end]...)
	err := ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		emphasis, ok := node.(*ast.Emphasis)
		if !ok {
			return ast.WalkContinue, nil
		}
		content, found, err := inlineSourceRange(emphasis, work)
		if err != nil {
			return ast.WalkStop, err
		}
		if !found || emphasis.Level <= 0 {
			return ast.WalkContinue, nil
		}
		openStart, closeEnd := content.start-emphasis.Level, content.end+emphasis.Level
		if openStart < value.start || closeEnd > value.end || closeEnd > len(source) {
			return ast.WalkContinue, nil
		}
		delimiterByte := source[content.start-1]
		if delimiterByte != '*' && delimiterByte != '_' {
			return ast.WalkContinue, nil
		}
		for _, delimiters := range []span{{openStart, content.start}, {content.end, closeEnd}} {
			for _, char := range source[delimiters.start:delimiters.end] {
				if char != delimiterByte {
					return ast.WalkContinue, nil
				}
			}
		}
		for i := openStart - value.start; i < content.start-value.start; i++ {
			view[i] = ' '
		}
		for i := content.end - value.start; i < closeEnd-value.start; i++ {
			view[i] = ' '
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func appendMarkdownSourceText(out *bytes.Buffer, source []byte, value span, hiddenRanges []span, work *parseWorkBudget) (bool, error) {
	if value.start < 0 || value.end < value.start || value.end > len(source) {
		return false, nil
	}
	low, high := 0, len(hiddenRanges)
	for low < high {
		if err := work.consume(1); err != nil {
			return false, err
		}
		middle := low + (high-low)/2
		if hiddenRanges[middle].end <= value.start {
			low = middle + 1
		} else {
			high = middle
		}
	}
	cursor, visible := value.start, false
	for _, hidden := range hiddenRanges[low:] {
		if err := work.consume(1); err != nil {
			return false, err
		}
		if hidden.start >= value.end {
			break
		}
		if hidden.start > cursor {
			end := minInt(hidden.start, value.end)
			if err := appendMarkdownText(out, source[cursor:end], work); err != nil {
				return false, err
			}
			visible = visible || end > cursor
		}
		appendMarkdownBoundary(out)
		cursor = maxInt(cursor, hidden.end)
		if cursor >= value.end {
			return visible, nil
		}
	}
	if cursor < value.end {
		if err := appendMarkdownText(out, source[cursor:value.end], work); err != nil {
			return false, err
		}
		visible = true
	}
	return visible, nil
}

func appendMarkdownText(out *bytes.Buffer, value []byte, work *parseWorkBudget) error {
	if err := work.consume(len(value) * 2); err != nil {
		return err
	}
	value = goldmarkutil.UnescapePunctuations(value)
	value = goldmarkutil.ResolveNumericReferences(value)
	value = goldmarkutil.ResolveEntityNames(value)
	out.Write(value)
	return nil
}

func appendMarkdownBoundary(out *bytes.Buffer) {
	value := out.Bytes()
	if len(value) == 0 || !strings.ContainsRune(" \t\r\n", rune(value[len(value)-1])) {
		out.WriteByte(' ')
	}
}

func spanOverlapsWithBudget(value span, ranges []span, work *parseWorkBudget) (bool, error) {
	if value.start < 0 || value.end < value.start {
		return false, nil
	}
	low, high := 0, len(ranges)
	for low < high {
		if err := work.consume(1); err != nil {
			return false, err
		}
		middle := low + (high-low)/2
		if ranges[middle].end <= value.start {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low < len(ranges) && ranges[low].start < value.end, nil
}

func collectQuoteRanges(document ast.Node, work *parseWorkBudget) ([]span, error) {
	values := []span{}
	type rangeAccumulator struct {
		span   span
		found  bool
		own    span
		hasOwn bool
	}
	frames := []rangeAccumulator{}
	addRange := func(frame *rangeAccumulator, value span) {
		if !frame.found {
			frame.span, frame.found = value, true
			return
		}
		if value.start < frame.span.start {
			frame.span.start = value.start
		}
		if value.end > frame.span.end {
			frame.span.end = value.end
		}
	}
	err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		if entering {
			frame := rangeAccumulator{}
			if node.Type() != ast.TypeInline && node.Type() != ast.TypeDocument {
				value, ok, err := linesRangeWithBudget(node.Lines(), work)
				if err != nil {
					return ast.WalkStop, err
				}
				if ok {
					if node.Kind() == ast.KindBlockquote {
						frame.own, frame.hasOwn = value, true
					} else {
						frame.span, frame.found = value, true
					}
				}
			}
			frames = append(frames, frame)
			return ast.WalkContinue, nil
		}
		frame := frames[len(frames)-1]
		frames = frames[:len(frames)-1]
		if node.Kind() == ast.KindBlockquote && frame.found {
			values = append(values, frame.span)
		}
		if frame.found && len(frames) > 0 {
			addRange(&frames[len(frames)-1], frame.span)
		}
		if frame.hasOwn && len(frames) > 0 {
			addRange(&frames[len(frames)-1], frame.own)
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	return mergeSpansWithBudget(values, work)
}

func collectProseRanges(document ast.Node, work *parseWorkBudget) ([]proseBlock, error) {
	values := []proseBlock{}
	err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		switch node.(type) {
		case *ast.Paragraph, *ast.TextBlock, *ast.Heading:
			value, ok, err := linesRangeWithBudget(node.Lines(), work)
			if err != nil {
				return ast.WalkStop, err
			}
			if ok {
				values = append(values, proseBlock{span: value, node: node})
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].span.start != values[j].span.start {
			return values[i].span.start < values[j].span.start
		}
		return values[i].span.end > values[j].span.end
	})
	return values, nil
}

func containingProseRange(value span, ranges []proseBlock, work *parseWorkBudget) (proseBlock, bool, error) {
	low, high := 0, len(ranges)
	for low < high {
		if err := work.consume(1); err != nil {
			return proseBlock{}, false, err
		}
		middle := low + (high-low)/2
		if ranges[middle].span.start <= value.start {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == 0 {
		return proseBlock{}, false, nil
	}
	block := ranges[low-1]
	if value.start >= block.span.start && value.end <= block.span.end {
		return block, true, nil
	}
	return proseBlock{}, false, nil
}

func adjacentProseContext(value span, source []byte, blocks []proseBlock, hiddenRanges []span, work *parseWorkBudget) (string, error) {
	low, high := 0, len(blocks)
	for low < high {
		if err := work.consume(1); err != nil {
			return "", err
		}
		middle := low + (high-low)/2
		if blocks[middle].span.start <= value.start {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == 0 {
		return "active", nil
	}
	block := blocks[low-1]
	if block.span.end > value.start {
		return "active", nil
	}
	gap := append([]byte{}, source[block.span.end:value.start]...)
	if err := maskHTMLSyntax(gap, work); err != nil {
		return "", err
	}
	if len(bytes.TrimSpace(gap)) != 0 {
		return "active", nil
	}
	intro, err := markdownTextView(source, block.node, hiddenRanges, work)
	if err != nil {
		return "", err
	}
	return risktext.ContextForBlockIntro(string(intro)), nil
}

func blockContextWithIntro(node ast.Node, source []byte, hiddenRanges []span, work *parseWorkBudget) (string, error) {
	context, err := blockContext(node, work)
	if err != nil || context != "active" {
		return context, err
	}
	previous := node.PreviousSibling()
	switch previous.(type) {
	case *ast.Paragraph, *ast.TextBlock, *ast.Heading:
	default:
		return "active", nil
	}
	intro, err := markdownTextView(source, previous, hiddenRanges, work)
	if err != nil {
		return "", err
	}
	return risktext.ContextForBlockIntro(string(intro)), nil
}

func linesRange(lines *text.Segments) (span, bool) {
	if lines == nil || lines.Len() == 0 {
		return span{}, false
	}
	start, end := lines.At(0).Start, lines.At(0).Stop
	for i := 1; i < lines.Len(); i++ {
		segment := lines.At(i)
		if segment.Start < start {
			start = segment.Start
		}
		if segment.Stop > end {
			end = segment.Stop
		}
	}
	return span{start, end}, start >= 0 && end >= start
}

func linesRangeWithBudget(lines *text.Segments, work *parseWorkBudget) (span, bool, error) {
	if lines == nil || lines.Len() == 0 {
		return span{}, false, nil
	}
	start, end := lines.At(0).Start, lines.At(0).Stop
	for i := 1; i < lines.Len(); i++ {
		if err := work.consume(1); err != nil {
			return span{}, false, err
		}
		segment := lines.At(i)
		if segment.Start < start {
			start = segment.Start
		}
		if segment.Stop > end {
			end = segment.Stop
		}
	}
	return span{start, end}, start >= 0 && end >= start, nil
}

func blockValue(source []byte, lines *text.Segments, work *parseWorkBudget) ([]byte, span, bool, error) {
	itemRange, ok, err := linesRangeWithBudget(lines, work)
	if err != nil {
		return nil, span{}, false, err
	}
	if !ok {
		return nil, span{}, false, nil
	}
	if err := work.consume(itemRange.end - itemRange.start); err != nil {
		return nil, span{}, false, err
	}
	return append([]byte{}, source[itemRange.start:itemRange.end]...), itemRange, true, nil
}

func containingBlockRange(node ast.Node, work *parseWorkBudget) (span, bool, error) {
	for parent := node.Parent(); parent != nil; parent = parent.Parent() {
		if err := work.consume(1); err != nil {
			return span{}, false, err
		}
		if parent.Type() == ast.TypeBlock {
			return linesRangeWithBudget(parent.Lines(), work)
		}
	}
	return span{}, false, nil
}

func inlineSourceRange(root ast.Node, work *parseWorkBudget) (span, bool, error) {
	value, found := span{}, false
	err := ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if err := work.consume(1); err != nil {
			return ast.WalkStop, err
		}
		textNode, ok := node.(*ast.Text)
		if !ok {
			return ast.WalkContinue, nil
		}
		current := span{textNode.Segment.Start, textNode.Segment.Stop}
		if !found || current.start < value.start {
			value.start = current.start
		}
		if !found || current.end > value.end {
			value.end = current.end
		}
		found = true
		return ast.WalkContinue, nil
	})
	return value, found && value.start >= 0 && value.end >= value.start, err
}

func insideList(node ast.Node, work *parseWorkBudget) (bool, error) {
	for parent := node.Parent(); parent != nil; parent = parent.Parent() {
		if err := work.consume(1); err != nil {
			return false, err
		}
		if parent.Kind() == ast.KindListItem {
			return true, nil
		}
	}
	return false, nil
}

func blockContext(node ast.Node, work *parseWorkBudget) (string, error) {
	for parent := node.Parent(); parent != nil; parent = parent.Parent() {
		if err := work.consume(1); err != nil {
			return "", err
		}
		if parent.Kind() == ast.KindBlockquote {
			return "quoted", nil
		}
	}
	return "active", nil
}

func codeObjectKey(language []byte) string {
	value := strings.ToLower(strings.TrimSpace(string(language)))
	if value == "" {
		return "skill.code"
	}
	if len(value) > 64 || strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("_+-.", r))
	}) >= 0 {
		value = "sha256:" + common.SHA256Hex([]byte(value))
	}
	return "skill.code:" + value
}

func emptyMarkdownText(value []byte) bool {
	for _, r := range string(value) {
		if !strings.ContainsRune(" \t\r\n#>*_~`-+[](){}.!:;|", r) {
			return false
		}
	}
	return true
}

func makeLocation(source []byte, start, end int) contract.Location {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(source) {
		end = len(source)
	}
	startLine, startColumn := bytePosition(source, start)
	endLine, endColumn := bytePosition(source, end)
	startByte, endByte := uint64(start), uint64(end)
	return contract.Location{StartLine: &startLine, StartColumn: &startColumn, EndLine: &endLine, EndColumn: &endColumn, StartByte: &startByte, EndByte: &endByte}
}

func bytePosition(source []byte, offset int) (uint32, uint32) {
	lineStart := bytes.LastIndexByte(source[:offset], '\n') + 1
	line := uint32(bytes.Count(source[:offset], []byte{'\n'}) + 1)
	return line, uint32(offset - lineStart)
}

func locationKey(location contract.Location) string {
	raw, _ := common.CanonicalJSON(location)
	return string(raw)
}

func mergeSpansWithBudget(values []span, work *parseWorkBudget) ([]span, error) {
	if len(values) < 2 {
		return append([]span{}, values...), nil
	}
	source := append([]span{}, values...)
	target := make([]span, len(source))
	for width := 1; width < len(source); {
		for left := 0; left < len(source); {
			mid := left + width
			if mid > len(source) {
				mid = len(source)
			}
			right := mid + width
			if right > len(source) {
				right = len(source)
			}
			i, j := left, mid
			for out := left; out < right; out++ {
				if err := work.consume(1); err != nil {
					return nil, err
				}
				if i < mid && (j >= right || source[i].start < source[j].start || source[i].start == source[j].start && source[i].end <= source[j].end) {
					target[out] = source[i]
					i++
				} else {
					target[out] = source[j]
					j++
				}
			}
			left = right
		}
		source, target = target, source
		if width > len(source)/2 {
			break
		}
		width *= 2
	}
	out := make([]span, 0, len(source))
	for _, value := range source {
		if err := work.consume(1); err != nil {
			return nil, err
		}
		if len(out) == 0 || value.start > out[len(out)-1].end {
			out = append(out, value)
			continue
		}
		if value.end > out[len(out)-1].end {
			out[len(out)-1].end = value.end
		}
	}
	return out, nil
}

func spanWithinWithBudget(value span, containers []span, work *parseWorkBudget) (bool, error) {
	low, high := 0, len(containers)
	for low < high {
		if err := work.consume(1); err != nil {
			return false, err
		}
		middle := low + (high-low)/2
		if containers[middle].end < value.start {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low < len(containers) {
		container := containers[low]
		return value.start >= container.start && value.end <= container.end, nil
	}
	return false, nil
}

func maskRanges(value []byte, base int, ranges []span, work *parseWorkBudget) error {
	low, high := 0, len(ranges)
	for low < high {
		if err := work.consume(1); err != nil {
			return err
		}
		middle := low + (high-low)/2
		if ranges[middle].end <= base {
			low = middle + 1
		} else {
			high = middle
		}
	}
	limit := base + len(value)
	for _, item := range ranges[low:] {
		if err := work.consume(1); err != nil {
			return err
		}
		if item.start >= limit {
			break
		}
		start, end := maxInt(base, item.start), minInt(limit, item.end)
		for index := start; index < end; index++ {
			if err := work.consume(1); err != nil {
				return err
			}
			value[index-base] = ' '
		}
	}
	return nil
}

func dedupeReferences(values []reference) []reference {
	seen := map[string]bool{}
	out := make([]reference, 0, len(values))
	for _, value := range values {
		key := value.destination + ":" + locationKey(value.location)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}

type referenceState uint8

const (
	referenceLocal referenceState = iota
	referenceIgnore
	referenceExternal
	referenceInvalid
)

func normalizeReference(current, destination string) (string, referenceState) {
	destination = strings.TrimSpace(destination)
	if destination == "" || strings.HasPrefix(destination, "#") {
		return "", referenceIgnore
	}
	parsed, err := url.Parse(destination)
	if err != nil {
		return "", referenceInvalid
	}
	if parsed.Scheme != "" || parsed.Host != "" || parsed.User != nil {
		return "", referenceExternal
	}
	if parsed.RawQuery != "" || strings.Contains(destination, "\\") || strings.HasPrefix(parsed.Path, "/") || strings.Contains(strings.ToLower(destination), "%2f") || strings.Contains(strings.ToLower(destination), "%5c") {
		return "", referenceInvalid
	}
	decoded, err := url.PathUnescape(parsed.EscapedPath())
	if err != nil || decoded == "" || strings.ContainsRune(decoded, '\x00') || strings.Contains(decoded, "\\") {
		return "", referenceInvalid
	}
	target := path.Clean(path.Join(path.Dir(current), decoded))
	if target == "." || target == ".." || strings.HasPrefix(target, "../") || strings.HasPrefix(target, "/") {
		return "", referenceInvalid
	}
	return target, referenceLocal
}

func referenceScheme(destination string) string {
	parsed, err := url.Parse(strings.TrimSpace(destination))
	if err != nil || parsed.Scheme == "" {
		return "external"
	}
	return strings.ToLower(parsed.Scheme)
}

func referenceURLPath(destination string) string {
	parsed, err := url.Parse(strings.TrimSpace(destination))
	if err != nil {
		return ""
	}
	return parsed.Path
}

func isMarkdownPath(value string) bool {
	extension := strings.ToLower(path.Ext(value))
	return extension == ".md" || extension == ".markdown"
}

func isUnsupportedSourcePath(value string) bool {
	switch strings.ToLower(path.Ext(value)) {
	case ".c", ".cc", ".cpp", ".cs", ".go", ".java", ".js", ".jsx", ".kt", ".php", ".rb", ".rs", ".sh", ".swift", ".ts", ".tsx":
		return true
	default:
		return false
	}
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(value []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(value)
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
