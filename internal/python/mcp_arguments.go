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

import "sort"

// normalizeMCPArguments binds the frozen API signatures, rather than treating
// every FastMCP constructor as the same SDK. No argument expression is executed.
// References: python-sdk v1.26.0 and standalone FastMCP v2.13.0; see design D0.
func normalizeMCPArguments(api, method string, pos []Node, kw map[string]Node) (map[string]Node, string) {
	if kw["__dynamic__"] != nil {
		return nil, "dynamic or duplicate registration arguments are not supported"
	}
	var positional, keywords []string
	switch api {
	case "mcp.server.fastmcp.FastMCP":
		positional = []string{"name", "title", "description", "annotations", "icons", "meta", "structured_output"}
		if method == "add_tool" {
			positional = append([]string{"fn"}, positional...)
		} else if method != "tool" {
			return nil, "unsupported SDK registration method"
		}
		keywords = positional
	case "fastmcp.FastMCP":
		if method != "tool" {
			return nil, "standalone FastMCP.add_tool requires a Tool object; function registration is not supported; use tool(...)(handler)"
		}
		positional = []string{"name_or_fn"}
		keywords = []string{"name_or_fn", "name", "title", "description", "icons", "tags", "output_schema", "annotations", "exclude_args", "meta", "enabled"}
	default:
		return nil, "registration SDK provenance is not supported"
	}
	if len(pos) > len(positional) {
		return nil, "registration has extra positional arguments outside the supported SDK signature"
	}
	allowed := map[string]bool{}
	for _, name := range keywords {
		allowed[name] = true
	}
	bound := map[string]Node{}
	for i, n := range pos {
		bound[positional[i]] = n
	}
	names := make([]string, 0, len(kw))
	for name := range kw {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		n := kw[name]
		if !allowed[name] {
			return nil, "registration has an unknown keyword outside the supported SDK signature"
		}
		if _, exists := bound[name]; exists {
			return nil, "registration assigns the same parameter both positionally and by keyword"
		}
		bound[name] = n
	}
	if n := bound["name_or_fn"]; n != nil {
		if bound["name"] != nil {
			return nil, "standalone tool name_or_fn and name cannot be associated unambiguously"
		}
		bound["name"] = n
	}
	return bound, ""
}
