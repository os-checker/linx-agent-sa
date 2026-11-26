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

// Package mcp extracts explicitly sourced, offline MCP facts. It has no process
// or network client and never follows resource URIs or schema references.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/risktext"
)

const (
	MaxFileBytes = 64 << 20
	MaxObjects   = 1000
	MaxDepth     = 32
)

type objectRecord struct {
	Object    contract.MCPObject
	HandlerID string
}
type issue struct {
	Code, Pointer, Reason string
	Incomplete            bool
}
type extraction struct {
	Objects      []objectRecord
	Fragments    []contract.RiskFragment
	Issues       []issue
	file         FileTask
	ctx          context.Context
	coverageLost bool
}

func (x *extraction) warn(pointer, reason string) {
	x.diagnostic("MCP_STATIC_UNSUPPORTED", pointer, reason)
}
func (x *extraction) diagnostic(code, pointer, reason string) {
	v := issue{Code: code, Pointer: pointer, Reason: reason, Incomplete: code == "MCP_STATIC_INVALID" || code == "RULE_BUDGET_EXCEEDED"}
	if len(x.Issues) >= 1000 {
		// Keep a coverage-loss signal without doing linear work for every
		// subsequent warning after the diagnostic budget is exhausted.
		if v.Incomplete && !x.coverageLost {
			x.Issues[len(x.Issues)-1] = v
			x.coverageLost = true
		}
		return
	}
	for _, i := range x.Issues {
		if i == v {
			return
		}
	}
	x.coverageLost = x.coverageLost || v.Incomplete
	x.Issues = append(x.Issues, v)
}
func pointer(s string) string               { return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1") }
func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func location(p string) contract.Location { return contract.Location{JSONPointer: p} }
func (x *extraction) add(o contract.MCPObject, handler string) bool {
	if len(x.Objects) >= MaxObjects {
		x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP object limit reached; remaining objects were not checked")
		return false
	}
	x.Objects = append(x.Objects, objectRecord{o, handler})
	return true
}
func (x *extraction) field(o *contract.MCPObject, m map[string]any, k, p string, scan bool) {
	v, ok := m[k]
	if !ok {
		return
	}
	s, ok := v.(string)
	if !ok {
		x.diagnostic("MCP_STATIC_INVALID", p, "supported text field must be a string")
		return
	}
	if len(o.Metadata.Fields) >= 1000 {
		x.diagnostic("RULE_BUDGET_EXCEEDED", p, "field location limit reached")
		return
	}
	o.Metadata.Fields["field_"+common.SHA256Hex([]byte(p))] = location(p)
	if scan {
		x.fragment(*o, s, location(p), "mcp.field")
	}
}
func (x *extraction) fragment(o contract.MCPObject, text string, loc contract.Location, role string) {
	if text == "" {
		return
	}
	if len(text) > risktext.MaxFragmentBytes || len(x.Fragments) >= risktext.MaxFragments {
		x.diagnostic("RULE_BUDGET_EXCEEDED", loc.JSONPointer, "MCP text budget exceeded; field was not truncated or analyzed")
		return
	}
	id, _ := common.StableID("node", o.Identity())
	x.Fragments = append(x.Fragments, contract.RiskFragment{FileID: x.file.FileID, SourceNodeID: x.file.FileID, URI: x.file.URI, ObjectKey: id, Location: loc, SourceRole: role, Context: "active", Text: text})
}
func (x *extraction) object(kind, name, p string) contract.MCPObject {
	return contract.MCPObject{ArtifactID: x.file.ArtifactID, FileID: x.file.FileID, Kind: kind, Name: name, Location: location(p), Metadata: contract.MCPMetadata{Fields: map[string]contract.Location{}}}
}

// decodeJSON rejects duplicate keys and bounds ALL nesting, including ignored
// fields. It checks cancellation during token consumption, before allocating a
// potentially deep decoded object graph.
func decodeJSON(ctx context.Context, d *json.Decoder, depth int) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if depth > MaxDepth {
		return nil, fmt.Errorf("JSON depth exceeds budget")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return nil, e
			}
			s, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("invalid key")
			}
			if _, ok = m[s]; ok {
				return nil, fmt.Errorf("duplicate key")
			}
			v, e := decodeJSON(ctx, d, depth+1)
			if e != nil {
				return nil, e
			}
			m[s] = v
		}
		_, err = d.Token()
		return m, err
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, e := decodeJSON(ctx, d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		_, err = d.Token()
		return a, err
	}
	return t, nil
}
func extractJSON(ctx context.Context, file FileTask, src []byte) (extraction, error) {
	x := extraction{file: file, ctx: ctx}
	if !utf8.Valid(src) {
		x.diagnostic("MCP_STATIC_INVALID", "", "JSON encoding is not UTF-8")
		return x, nil
	}
	d := json.NewDecoder(bytes.NewReader(src))
	d.UseNumber()
	v, err := decodeJSON(ctx, d, 0)
	if ctx.Err() != nil {
		return x, ctx.Err()
	}
	if err == nil {
		_, err = d.Token()
		if err == io.EOF {
			err = nil
		} else if err == nil {
			err = fmt.Errorf("trailing JSON")
		}
	}
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		x.diagnostic("MCP_STATIC_INVALID", "", "invalid, ambiguous or over-depth MCP JSON")
		return x, nil
	}
	supported := false
	for _, kind := range []string{"tools", "prompts", "resources", "contents"} {
		value, present := m[kind]
		if !present {
			continue
		}
		supported = true
		arr, ok := value.([]any)
		if !ok {
			x.diagnostic("MCP_STATIC_INVALID", "/"+kind, "MCP collection must be an array")
			continue
		}
		for i, v := range arr {
			if err := ctx.Err(); err != nil {
				return x, err
			}
			if len(x.Objects) >= MaxObjects {
				x.diagnostic("RULE_BUDGET_EXCEEDED", "/"+kind, "MCP object limit reached")
				break
			}
			p := fmt.Sprintf("/%s/%d", kind, i)
			entry, ok := v.(map[string]any)
			if !ok {
				x.diagnostic("MCP_STATIC_INVALID", p, "MCP entry must be an object")
				continue
			}
			singular := map[string]string{"tools": "tool", "prompts": "prompt", "resources": "resource", "contents": "content"}[kind]
			name := strings.TrimSpace(str(entry, "name"))
			if kind == "contents" {
				name = str(entry, "uri")
			}
			if name == "" || (kind == "resources" && str(entry, "uri") == "") {
				x.diagnostic("MCP_STATIC_INVALID", p, "MCP entry lacks a static name or resource URI")
				continue
			}
			o := x.object(singular, name, p)
			x.field(&o, entry, "name", p+"/name", false)
			x.field(&o, entry, "description", p+"/description", true)
			switch kind {
			case "tools":
				if v, ok := entry["inputSchema"]; ok {
					if schema, ok := v.(map[string]any); ok {
						x.schema(&o, schema, p+"/inputSchema", 0)
					} else {
						x.diagnostic("MCP_STATIC_INVALID", p+"/inputSchema", "inputSchema must be an object")
					}
				}
			case "prompts":
				if v, ok := entry["arguments"]; ok {
					if args, ok := v.([]any); ok {
						for j, v := range args {
							ap := fmt.Sprintf("%s/arguments/%d", p, j)
							a, ok := v.(map[string]any)
							if !ok || str(a, "name") == "" {
								x.diagnostic("MCP_STATIC_INVALID", ap, "prompt argument must have a static name")
								continue
							}
							if len(o.Metadata.Parameters) >= 1000 {
								x.diagnostic("RULE_BUDGET_EXCEEDED", ap, "parameter limit reached")
								break
							}
							req, _ := a["required"].(bool)
							o.Metadata.Parameters = append(o.Metadata.Parameters, contract.MCPParameter{Name: str(a, "name"), Required: req, Location: location(ap)})
							x.field(&o, a, "description", ap+"/description", true)
						}
					} else {
						x.diagnostic("MCP_STATIC_INVALID", p+"/arguments", "arguments must be an array")
					}
				}
			case "resources", "contents":
				o.Metadata.ResourceURI = str(entry, "uri")
				o.Metadata.MIMEType = str(entry, "mimeType")
				x.field(&o, entry, "uri", p+"/uri", false)
				x.field(&o, entry, "mimeType", p+"/mimeType", false)
				mime := o.Metadata.MIMEType
				mimeValid := true
				if v, exists := entry["mimeType"]; exists {
					_, mimeValid = v.(string)
					if !mimeValid {
						x.diagnostic("MCP_STATIC_INVALID", p+"/mimeType", "MIME type must be a string")
					}
				}
				if mimeValid && (mime == "" || mime == "text/plain" || mime == "text/markdown") {
					for _, k := range []string{"text", "content"} {
						x.field(&o, entry, k, p+"/"+k, true)
					}
				} else {
					x.warn(p+"/mimeType", "resource MIME type is outside the text whitelist")
				}
				for _, k := range []string{"blob", "contents"} {
					if _, ok := entry[k]; ok {
						x.warn(p+"/"+k, "binary or nested resource content is not supported")
					}
				}
			}
			x.add(o, "")
		}
	}
	if cfg, ok := m["mcpServers"]; ok {
		supported = true
		x.servers(cfg, "/mcpServers")
	}
	if inner, ok := m["mcp"].(map[string]any); ok {
		if cfg, ok := inner["mcpServers"]; ok {
			supported = true
			x.servers(cfg, "/mcp/mcpServers")
		}
	}
	if _, ok := m["jsonrpc"]; ok {
		x.warn("/jsonrpc", "JSON-RPC wrapping is not supported")
	}
	if supported && len(x.Objects) > 0 {
		x.diagnostic("MCP_STATIC_COVERAGE", "", "only explicit MCP object fields and supported static descriptions were checked; runtime behavior and online enumeration were not checked")
	}
	if !supported {
		x.warn("", "JSON has no supported MCP collection or client configuration")
	}
	return x, nil
}
func (x *extraction) schema(o *contract.MCPObject, s map[string]any, p string, depth int) {
	if x.ctx.Err() != nil {
		return
	}
	if depth > MaxDepth {
		x.diagnostic("RULE_BUDGET_EXCEEDED", p, "parameter nesting exceeds budget")
		return
	}
	if _, ok := s["$ref"]; ok {
		x.warn(p+"/$ref", "schema references are not expanded")
	}
	required := map[string]bool{}
	if a, ok := s["required"].([]any); ok {
		for _, v := range a {
			if v, ok := v.(string); ok {
				required[v] = true
			}
		}
	}
	if v, ok := s["properties"]; ok {
		if props, ok := v.(map[string]any); ok {
			for _, name := range keys(props) {
				if len(o.Metadata.Parameters) >= 1000 {
					x.diagnostic("RULE_BUDGET_EXCEEDED", p, "parameter limit reached")
					return
				}
				pp := p + "/properties/" + pointer(name)
				param, ok := props[name].(map[string]any)
				if !ok {
					x.diagnostic("MCP_STATIC_INVALID", pp, "parameter schema must be an object")
					continue
				}
				o.Metadata.Parameters = append(o.Metadata.Parameters, contract.MCPParameter{Name: name, Type: str(param, "type"), Required: required[name], Location: location(pp)})
				x.field(o, param, "description", pp+"/description", true)
				x.schema(o, param, pp, depth+1)
			}
		} else {
			x.diagnostic("MCP_STATIC_INVALID", p+"/properties", "properties must be an object")
		}
	}
	if v, ok := s["items"]; ok {
		if item, ok := v.(map[string]any); ok {
			x.field(o, item, "description", p+"/items/description", true)
			x.schema(o, item, p+"/items", depth+1)
		} else {
			x.warn(p+"/items", "only object items schemas are supported")
		}
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf", "$defs", "definitions", "additionalProperties"} {
		if _, ok := s[k]; ok {
			x.warn(p+"/"+k, "schema branch is outside the supported properties/items traversal")
		}
	}
}
func (x *extraction) servers(v any, p string) {
	m, ok := v.(map[string]any)
	if !ok {
		x.diagnostic("MCP_STATIC_INVALID", p, "mcpServers must be an object")
		return
	}
	for _, name := range keys(m) {
		if x.ctx.Err() != nil {
			return
		}
		if len(x.Objects) >= MaxObjects {
			x.diagnostic("RULE_BUDGET_EXCEEDED", p, "MCP object limit reached")
			break
		}
		pp := p + "/" + pointer(name)
		entry, ok := m[name].(map[string]any)
		if !ok {
			x.diagnostic("MCP_STATIC_INVALID", pp, "server entry must be an object")
			continue
		}
		urlKey := ""
		for _, k := range keys(entry) {
			if strings.EqualFold(k, "url") || strings.EqualFold(k, "serverUrl") {
				if urlKey != "" {
					urlKey = "!ambiguous"
					break
				}
				urlKey = k
			}
		}
		if urlKey == "!ambiguous" {
			x.diagnostic("MCP_STATIC_INVALID", pp, "conflicting URL fields")
			continue
		}
		if str(entry, urlKey) == "" && str(entry, "command") == "" {
			x.diagnostic("MCP_STATIC_INVALID", pp, "server entry lacks URL or command")
			continue
		}
		o := x.object("server", name, pp)
		o.Metadata.URL = str(entry, urlKey)
		o.Metadata.Command = redactCommand(str(entry, "command"))
		for _, k := range []string{urlKey, "command"} {
			if k != "" {
				x.field(&o, entry, k, pp+"/"+pointer(k), false)
			}
		}
		if v, ok := entry["args"]; ok {
			a, ok := v.([]any)
			if !ok || len(a) > 1000 {
				x.diagnostic("MCP_STATIC_INVALID", pp+"/args", "args must be a string array within the 1000 item budget")
			} else {
				for j, v := range a {
					if len(o.Metadata.Fields) >= 1000 {
						x.diagnostic("RULE_BUDGET_EXCEEDED", pp+"/args", "server field budget reached")
						break
					}
					s, ok := v.(string)
					if !ok {
						x.diagnostic("MCP_STATIC_INVALID", pp+"/args", "non-string argument skipped")
						continue
					}
					o.Metadata.Args = append(o.Metadata.Args, s)
					o.Metadata.Fields[fmt.Sprintf("args/%d", j)] = location(fmt.Sprintf("%s/args/%d", pp, j))
				}
			}
		}
		o.Metadata.Args = redactArgs(o.Metadata.Args)
		x.add(o, "")
	}
	x.diagnostic("MCP_STATIC_COVERAGE", p, "client configuration objects only; commands, URLs, env and headers were not executed, connected or risk checked")
}
