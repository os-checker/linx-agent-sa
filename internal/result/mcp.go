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

package result

import (
	"encoding/json"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func validateFrozenMCPObjects(nodes map[string]contract.Node, relations []contract.Relation, evidence []Evidence) error {
	objects := map[string]contract.MCPObject{}
	owned := map[string]bool{}
	handled := map[string]bool{}
	for id, n := range nodes {
		if n.Type != "MCPObject" {
			continue
		}
		registry, err := loadResultSchemas()
		if err != nil {
			return err
		}
		schema, err := resolveJSONPointer(registry.contract.root, "/$defs/mcp_object")
		if err != nil {
			return err
		}
		value, err := decodeStrictJSON(n.Properties)
		if err != nil {
			return invalidDTO("MCP object JSON", id)
		}
		if issues := registry.validate(registry.contract, schema, value, ""); len(issues) != 0 {
			return invalidDTO("MCP object schema", id)
		}
		o, err := contract.DecodeMCPObject(n.Properties)
		if err != nil || n.Producer != "mcp.static" {
			return invalidDTO("MCP object", id)
		}
		expected, _ := common.StableID("node", o.Identity())
		key, _ := common.CanonicalJSON(o.Identity())
		var file struct {
			ArtifactID string `json:"artifact_id"`
			URI        string `json:"uri"`
		}
		f := nodes[o.FileID]
		if id != expected || n.CanonicalKey != string(key) || f.Type != "File" || json.Unmarshal(f.Properties, &file) != nil || file.ArtifactID != o.ArtifactID || nodes[o.ArtifactID].Type != "Artifact" {
			return invalidDTO("MCP identity or ownership", id)
		}
		objects[id] = o
	}
	for _, r := range relations {
		if r.Type != "contains_mcp_object" && r.Type != "handles_mcp_object" {
			continue
		}
		if r.Producer != "mcp.static" || r.RelationKey != r.ToNode || string(r.Properties) != "{}" {
			return invalidDTO("MCP relation", r.ID)
		}
		if r.Type == "contains_mcp_object" {
			o, ok := objects[r.ToNode]
			n := nodes[r.ToNode]
			if !ok || o.FileID != r.FromNode || r.ProducerVersion != n.ProducerVersion {
				return invalidDTO("MCP ownership relation", r.ID)
			}
			owned[r.ToNode] = true
		} else {
			o, ok := objects[r.FromNode]
			unit := nodes[r.ToNode]
			var p struct {
				FileID string `json:"file_id"`
				Kind   string `json:"kind"`
			}
			if !ok || unit.Type != "CodeUnit" || unit.Producer != "python.parser" || json.Unmarshal(unit.Properties, &p) != nil || p.FileID != o.FileID || p.Kind != "function" || r.ProducerVersion != nodes[r.FromNode].ProducerVersion {
				return invalidDTO("MCP handler", r.ID)
			}
			handled[r.FromNode] = true
		}
		expected, _ := common.StableID("relation", map[string]any{"type": r.Type, "from": r.FromNode, "to": r.ToNode, "relation_key": r.RelationKey, "producer": r.Producer, "producer_version": r.ProducerVersion})
		if expected != r.ID {
			return invalidDTO("MCP relation identity", r.ID)
		}
	}
	for id, o := range objects {
		if o.Location.StartByte != nil && o.Kind == "tool" && !handled[id] {
			return invalidDTO("missing MCP handler", id)
		}
		if !owned[id] {
			return invalidDTO("missing MCP ownership", id)
		}
	}
	for _, ev := range evidence {
		o, ok := objects[ev.SourceNodeID]
		if !ok {
			continue
		}
		var f struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(nodes[o.FileID].Properties, &f)
		n := nodes[ev.SourceNodeID]
		loc, _ := common.CanonicalJSON(ev.Location)
		objectLoc, _ := common.CanonicalJSON(o.Location)
		expectedID, _ := common.StableID("evidence", map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview_digest": common.SHA256Hex([]byte(ev.Preview)), "fact_level": ev.FactLevel, "producer": ev.Producer, "producer_version": ev.ProducerVersion})
		digest, _ := common.CanonicalDigest(map[string]any{"source_node_id": ev.SourceNodeID, "location": o.Location, "preview": ev.Preview})
		if ev.ID != expectedID || ev.Digest != digest || string(loc) != string(objectLoc) || ev.FactLevel != common.FactObservation || ev.URI != f.URI || ev.ArtifactID != "artifact:"+strings.TrimPrefix(o.ArtifactID, "node:") || ev.Producer != n.Producer || ev.ProducerVersion != n.ProducerVersion {
			return invalidDTO("MCP evidence", ev.ID)
		}
	}
	return nil
}
