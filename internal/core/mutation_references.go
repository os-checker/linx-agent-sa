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

package core

import (
	"context"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

type mutationView struct {
	schema    *common.SchemaValidator
	ctx       context.Context
	tx        MutationTransaction
	job       string
	pending   map[string]*preparedMutation
	unique    map[string]string
	relations map[string][]map[string]any
}

func (v *mutationView) get(kind, id string) (map[string]any, error) {
	if err := v.ctx.Err(); err != nil {
		return nil, err
	}
	if p := v.pending[kind+":"+id]; p != nil {
		return p.object, nil
	}
	r, ok, err := v.tx.Lookup(v.ctx, kind, id)
	if err != nil {
		return nil, err
	}
	if !ok || r.JobID != v.job || r.Kind != kind || r.ID != id {
		return nil, referenceFailure("missing or cross Job reference")
	}
	m, err := decodeObject(r.Payload)
	if err != nil {
		return nil, err
	}
	if !v.schema.Validate(mutationSchemas[kind], m).Valid {
		return nil, schemaFailure("stored reference schema is invalid")
	}
	if kind == "put_node" {
		if err := normalizePayload(v.schema, kind, m); err != nil {
			return nil, err
		}
	}
	if stringField(m, "id") != id {
		return nil, referenceFailure("stored reference identity differs")
	}
	if kind == "put_node" || kind == "put_relation" {
		if stringField(m, "job_id") != v.job {
			return nil, referenceFailure("stored reference Job differs")
		}
	}
	return m, nil
}
func (v *mutationView) node(id, types string) (map[string]any, error) {
	m, err := v.get("put_node", id)
	if err != nil {
		return nil, err
	}
	typ := stringField(m, "type")
	if _, ok := nodeSpecs[typ]; !ok || types != "" && !member(typ, types) {
		return nil, referenceFailure("reference node type differs")
	}
	return m, nil
}
func (v *mutationView) artifactOf(id string, seen map[string]bool) (string, error) {
	if seen[id] {
		return "", referenceFailure("cyclic node ownership")
	}
	seen[id] = true
	n, err := v.node(id, "")
	if err != nil {
		return "", err
	}
	if n["type"] == "Artifact" {
		return id, nil
	}
	p := objectField(n, "properties")
	for _, key := range []string{"artifact_id", "file_id", "profile_id", "owner_node_id", "code_unit_id", "dependency_id"} {
		if owner := stringField(p, key); owner != "" {
			return v.artifactOf(owner, seen)
		}
	}
	return "", referenceFailure("node has no artifact ownership")
}
func (c *Committer) validateReferences(v *mutationView, p *preparedMutation) error {
	m := p.object
	switch p.Kind {
	case "put_node":
		props := objectField(m, "properties")
		typed := map[string]string{"artifact_id": "Artifact", "file_id": "File", "profile_id": "Agent SKILL", "code_unit_id": "CodeUnit", "dependency_id": "Dependency", "owner_node_id": "", "source_id": "", "sink_id": "", "source_node_id": "File Call"}
		for _, key := range []string{"artifact_id", "file_id", "profile_id", "code_unit_id", "dependency_id", "owner_node_id", "source_id", "sink_id", "source_node_id"} {
			if id := stringField(props, key); id != "" {
				if _, err := v.node(id, typed[key]); err != nil {
					return err
				}
			}
		}
		if m["type"] != "Source" && m["type"] != "Artifact" {
			if _, err := v.artifactOf(p.ID, map[string]bool{}); err != nil {
				return err
			}
		}
		if m["type"] == "MCPObject" {
			file, err := v.node(stringField(props, "file_id"), "File")
			if err != nil {
				return err
			}
			fp := objectField(file, "properties")
			if fp["artifact_id"] != props["artifact_id"] {
				return referenceFailure("MCP object crosses artifact")
			}
			if err := c.validateRiskLocation(v, fp, objectField(props, "location")); err != nil {
				return err
			}
			metadata := objectField(props, "metadata")
			for _, location := range objectField(metadata, "fields") {
				loc, _ := location.(map[string]any)
				if err := c.validateRiskLocation(v, fp, loc); err != nil {
					return err
				}
			}
			if params, ok := metadata["parameters"].([]any); ok {
				for _, p := range params {
					pm, _ := p.(map[string]any)
					if err := c.validateRiskLocation(v, fp, objectField(pm, "location")); err != nil {
						return err
					}
				}
			}
		}
		if m["type"] == "RiskSignal" {
			if err := c.validateRiskSignalSource(v, m); err != nil {
				return err
			}
		}
		if m["type"] == "LocalFlow" {
			code := stringField(props, "code_unit_id")
			ids := append([]any{}, props["path_ids"].([]any)...)
			ids = append(ids, props["source_id"], props["sink_id"])
			for _, id := range ids {
				n, err := v.node(id.(string), "")
				if err != nil {
					return err
				}
				np := objectField(n, "properties")
				owner := stringField(np, "code_unit_id")
				if n["type"] == "SensitiveMaterial" {
					owner = stringField(np, "owner_node_id")
				}
				if owner != code {
					return referenceFailure("flow path crosses CodeUnit")
				}
			}
		}
	case "put_relation":
		return c.validateRelation(v, m)
	case "put_evidence":
		// Logical artifact and physical Artifact node use the same frozen projection.
		physical := "node:" + strings.TrimPrefix(stringField(m, "artifact_id"), "artifact:")
		if _, err := v.node(physical, "Artifact"); err != nil {
			return err
		}
		owner, err := v.artifactOf(stringField(m, "source_node_id"), map[string]bool{})
		if err != nil {
			return err
		}
		if owner != physical {
			return referenceFailure("evidence artifact does not own source")
		}
		if err := validateRiskEvidence(v, m); err != nil {
			return err
		}
		p.ArtifactNodeID = physical
	case "put_finding", "put_preview", "put_ai_insight":
		if p.Kind == "put_finding" && stringField(m, "origin") == "ai" {
			if err := c.validateAIFindingReferences(v, m); err != nil {
				return err
			}
		}
		if _, err := v.node(stringField(m, "subject_id"), ""); err != nil {
			return err
		}
		for _, id := range m["evidence_ids"].([]any) {
			if _, err := v.get("put_evidence", id.(string)); err != nil {
				return err
			}
		}
	case "put_diagnostic":
		if id := stringField(m, "subject_id"); id != "" {
			if _, err := v.node(id, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

type relationSpec struct{ from, to string }

var relationSpecs = map[string]relationSpec{
	"contains_mcp_object": {"File", "MCPObject"}, "handles_mcp_object": {"MCPObject", "CodeUnit"},
	"has_risk_signal": {"File", "RiskSignal"}, "references_signal": {"File", "RiskSignal"},
	"contains": {"Artifact Directory", "Directory File"}, "profiles": {"Artifact", "Agent SKILL"},
	"declares": {"Artifact Agent SKILL", "Manifest Permission Tool Endpoint Dependency"}, "contains_code": {"File", "CodeUnit"},
	"invokes": {"CodeUnit", "Call"}, "targets": {"Call Tool", "Tool Endpoint"}, "defines_sensitive": {"File CodeUnit", "SensitiveMaterial"},
	"has_local_flow": {"CodeUnit", "LocalFlow"}, "matches_vulnerability": {"Dependency", "VulnerabilityMatch"}, "derived_from": {"", ""},
}

func compositeKey(values ...any) string { b, _ := common.CanonicalJSON(values); return string(b) }
func (c *Committer) validateRelation(v *mutationView, m map[string]any) error {
	typ := stringField(m, "type")
	spec, ok := relationSpecs[typ]
	if !ok {
		return schemaFailure("unknown relation type")
	}
	from, err := v.node(stringField(m, "from"), spec.from)
	if err != nil {
		return err
	}
	to, err := v.node(stringField(m, "to"), spec.to)
	if err != nil {
		return err
	}
	fp, tp := objectField(from, "properties"), objectField(to, "properties")
	fromID, toID := stringField(from, "id"), stringField(to, "id")
	props := objectField(m, "properties")
	if len(props) > 0 && typ != "derived_from" && typ != "references_signal" {
		return schemaFailure("unregistered relation properties")
	}
	key := ""
	switch typ {
	case "contains_mcp_object", "handles_mcp_object":
		if m["producer"] != "mcp.static" {
			return referenceFailure("MCP relation producer differs")
		}
		if typ == "contains_mcp_object" {
			if tp["file_id"] != fromID || to["producer"] != m["producer"] || to["producer_version"] != m["producer_version"] {
				return referenceFailure("MCP object belongs to another file or producer")
			}
		} else if fp["file_id"] != tp["file_id"] || tp["kind"] != "function" || to["producer"] != "python.parser" {
			return referenceFailure("MCP handler belongs to another file or is not a function")
		}
		key = toID
	case "has_risk_signal", "references_signal":
		a, err := v.artifactOf(fromID, map[string]bool{})
		if err != nil {
			return err
		}
		b, err := v.artifactOf(toID, map[string]bool{})
		if err != nil {
			return err
		}
		if a != b || m["producer"] != to["producer"] || m["producer_version"] != to["producer_version"] {
			return referenceFailure("risk reference crosses artifact or producer")
		}
		key = toID
		if typ == "has_risk_signal" && tp["file_id"] != fromID {
			return referenceFailure("risk signal belongs to another file")
		}
		if typ == "references_signal" {
			loc := objectField(props, "location")
			if len(props) != 1 || !v.schema.Validate(common.SchemaLocation, loc).Valid {
				return schemaFailure("invalid risk entry location")
			}
			if err := c.validateRiskLocation(v, fp, loc); err != nil {
				return err
			}
			raw, err := common.CanonicalJSON(loc)
			if err != nil {
				return err
			}
			key = string(raw)
		}
	case "contains":
		src, dst := stringField(fp, "uri"), stringField(tp, "uri")
		if src == dst || !strings.HasPrefix(dst, strings.TrimSuffix(src, "/")+"/") {
			return referenceFailure("contains escapes source URI")
		}
		a, err := v.artifactOf(fromID, map[string]bool{})
		if err != nil {
			return err
		}
		b, err := v.artifactOf(toID, map[string]bool{})
		if err != nil {
			return err
		}
		if a != b {
			return referenceFailure("contains crosses Artifact")
		}
		key = dst
	case "profiles":
		if stringField(tp, "artifact_id") != fromID {
			return referenceFailure("profile belongs to another Artifact")
		}
		key = compositeKey(to["type"], tp["entry_uri"])
	case "declares":
		if to["type"] == "Manifest" {
			a, e := v.artifactOf(fromID, map[string]bool{})
			if e != nil {
				return e
			}
			b, e := v.artifactOf(toID, map[string]bool{})
			if e != nil {
				return e
			}
			if a != b {
				return referenceFailure("manifest belongs to another Artifact")
			}
		} else {
			owner := stringField(tp, "owner_node_id")
			if owner == "" {
				owner = stringField(tp, "profile_id")
			}
			if to["type"] == "Endpoint" {
				owner = stringField(tp, "owner_node_id")
			}
			if owner != fromID {
				return referenceFailure("declaration owner differs")
			}
		}
		key = toID
	case "contains_code":
		if stringField(tp, "file_id") != fromID {
			return referenceFailure("CodeUnit belongs to another File")
		}
		if c.blobs == nil {
			return schemaFailure("contains_code requires BlobMetadata")
		}
		size, e := c.blobs.Size(v.ctx, stringField(fp, "blob_digest"))
		if e != nil {
			return e
		}
		end, ok := tp["end_byte"].(float64)
		if !ok || end > float64(size) {
			return referenceFailure("CodeUnit exceeds File blob")
		}
		key = compositeKey(tp["kind"], tp["start_byte"], tp["end_byte"])
	case "invokes":
		if stringField(tp, "code_unit_id") != fromID {
			return referenceFailure("Call belongs to another CodeUnit")
		}
		key = compositeKey(tp["location"], tp["api_identity"])
	case "targets":
		if from["type"] == "Call" && fp["argument_state"] != "static" {
			return referenceFailure("unresolved Call cannot target a node")
		}
		key = toID
	case "defines_sensitive":
		if stringField(tp, "owner_node_id") != fromID {
			return referenceFailure("sensitive material owner differs")
		}
		key = compositeKey(tp["location"], tp["kind"], tp["value_digest"])
	case "has_local_flow":
		if stringField(tp, "code_unit_id") != fromID {
			return referenceFailure("LocalFlow belongs to another CodeUnit")
		}
		digest, e := common.CanonicalDigest(tp["path_ids"])
		if e != nil {
			return e
		}
		key = compositeKey(tp["source_id"], tp["sink_id"], digest)
	case "matches_vulnerability":
		if stringField(tp, "dependency_id") != fromID || stringField(fp, "exact_version") == "" {
			return referenceFailure("vulnerability match requires owning exact dependency")
		}
		key = compositeKey(tp["dataset_id"], tp["osv_id"], tp["affected_range_id"])
	case "derived_from":
		if len(props) != 1 || stringField(props, "derivation_kind") == "" {
			return schemaFailure("derived_from requires derivation_kind")
		}
		// Dedicated endpoint pairs must use their registered relation.
		for name, s := range relationSpecs {
			if name != "derived_from" && member(stringField(from, "type"), s.from) && member(stringField(to, "type"), s.to) {
				return referenceFailure("derived_from replaces a dedicated relation")
			}
		}
		key = compositeKey(m["producer"], m["producer_version"], props["derivation_kind"])
	}
	if stringField(m, "relation_key") != key {
		return schemaFailure("relation key does not match frozen semantics")
	}
	if typ == "contains" || typ == "derived_from" {
		return v.checkCycle(typ, fromID, toID)
	}
	if typ == "profiles" {
		relations, e := v.allRelations(typ)
		if e != nil {
			return e
		}
		for _, r := range relations {
			if stringField(r, "id") != stringField(m, "id") && r["from"] == m["from"] && r["relation_key"] == m["relation_key"] {
				return referenceFailure("duplicate formal profile")
			}
		}
	}
	return nil
}
func (v *mutationView) allRelations(typ string) ([]map[string]any, error) {
	if v.relations == nil {
		v.relations = map[string][]map[string]any{}
	}
	if r, ok := v.relations[typ]; ok {
		return r, nil
	}
	stored, err := v.tx.ListRelations(v.ctx, typ)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, s := range stored {
		if s.JobID != v.job || s.Kind != "put_relation" {
			return nil, referenceFailure("relation snapshot crosses Job")
		}
		m, e := decodeObject(s.Payload)
		if e != nil {
			return nil, e
		}
		if !v.schema.Validate(common.SchemaRelation, m).Valid {
			return nil, schemaFailure("invalid stored relation schema")
		}
		if err := normalizePayload(v.schema, "put_relation", m); err != nil {
			return nil, err
		}
		if m["type"] != typ || m["job_id"] != v.job {
			return nil, referenceFailure("invalid relation snapshot")
		}
		out = append(out, m)
	}
	for _, p := range v.pending {
		if p.Kind == "put_relation" && p.object["type"] == typ {
			out = append(out, p.object)
		}
	}
	v.relations[typ] = out
	return out, nil
}
func (v *mutationView) checkCycle(typ, from, to string) error {
	relations, err := v.allRelations(typ)
	if err != nil {
		return err
	}
	adj := map[string][]string{}
	for _, r := range relations {
		a, b := stringField(r, "from"), stringField(r, "to")
		adj[a] = append(adj[a], b)
	}
	seen := map[string]bool{}
	queue := []string{to}
	for len(queue) > 0 {
		if err := v.ctx.Err(); err != nil {
			return err
		}
		n := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if n == from {
			return referenceFailure("relation introduces a cycle")
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		queue = append(queue, adj[n]...)
	}
	return nil
}
