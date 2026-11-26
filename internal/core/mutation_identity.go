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
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type nodeSpec struct{ producers, fields, identity string }

// Frozen identity baseline. Extensions require a separately versioned registry, not
// arbitrary extra properties accepted from a capability. The registry includes
// Dependency source URI in its identity to distinguish equal locations in
// different manifests.
var nodeSpecs = map[string]nodeSpec{
	"MCPObject":          {"mcp.static", "artifact_id:n file_id:n kind:s location:l name:s metadata:j", "file_id kind location"},
	"RiskSignal":         {"skill.text mcp.static python.parser", "file_id:n source_node_id:n object_key:s location:l source_role:s context:s signal_kind:s signal_version:s state:s fact_level:f", "file_id object_key location signal_kind signal_version"},
	"Source":             {"input.harvester", "uri:s input_kind:s digest:h", "uri input_kind digest"},
	"Artifact":           {"input.harvester", "uri:s kind:s root_input_digest:h", "root_input_digest uri kind"},
	"Directory":          {"input.harvester", "uri:s artifact_id:n", "artifact_id uri"},
	"File":               {"input.harvester", "uri:s artifact_id:n blob_digest:h file_type:s", "artifact_id uri blob_digest file_type"},
	"Agent":              {"profile.resolver", "name:s entry_uri:s artifact_id:n fact_level:f", "artifact_id type entry_uri name"},
	"SKILL":              {"profile.resolver", "name:s entry_uri:s artifact_id:n fact_level:f", "artifact_id type entry_uri name"},
	"Manifest":           {"profile.resolver dependency.parser", "file_id:n manifest_kind:s document_pointer:s", "file_id manifest_kind document_pointer"},
	"Permission":         {"profile.resolver", "profile_id:n policy_tag:s scope:s fact_level:f", "profile_id policy_tag scope fact_level"},
	"Tool":               {"profile.resolver", "profile_id:n tool_identity:s config_digest:h", "profile_id tool_identity config_digest"},
	"Endpoint":           {"profile.resolver python.parser", "owner_node_id:n scheme:s host:s port:p path_template:s", "owner_node_id scheme host port path_template"},
	"Dependency":         {"dependency.parser", "ecosystem:e normalized_name:s exact_version:s location:l", "ecosystem normalized_name exact_version location"},
	"CodeUnit":           {"python.parser", "file_id:n kind:s start_byte:i end_byte:i parser_version:s", "file_id kind start_byte end_byte parser_version"},
	"Call":               {"python.parser", "code_unit_id:n api_identity:s location:l argument_state:a fact_level:f", "code_unit_id api_identity location argument_state"},
	"SensitiveMaterial":  {"python.parser", "owner_node_id:n kind:s location:l value_digest:h placeholder:b", "owner_node_id kind location value_digest"},
	"LocalFlow":          {"python.parser", "code_unit_id:n source_id:n sink_id:n path_ids:v complete:b sink_kind:s fact_level:f", "code_unit_id source_id sink_id path_ids complete fact_level"},
	"VulnerabilityMatch": {"dependency.parser", "dependency_id:n dataset_id:s osv_id:s affected_range_id:s match_status:s effective_severity:s", "dependency_id dataset_id osv_id affected_range_id match_status"},
}

// nodeExtensions is the versioned, producer-owned extension registry.  The
// base identity fields above remain the only fields that may participate in stable
// identity; these fields carry provenance needed by feature modules.
var nodeExtensions = map[string]map[string]string{
	"CodeUnit": {
		"name": "s", "line": "i", "end_line": "i", "parent_unit": "n",
	},
	"Call": {
		"raw_name": "s", "is_shadowed": "b", "command_class": "s",
		"receiver_path": "s", "permissions": "v", "argument_count": "i", "shell_execution": "b",
	},
	"Endpoint":          {"location": "l"},
	"SensitiveMaterial": {"fact_level": "f"},
	"Manifest": {
		"uri": "s", "artifact_id": "n", "blob_id": "s", "profile_id": "n", "owner_node_id": "n",
	},
	"Dependency": {"purl": "s", "source": "j", "profile_id": "n", "owner_node_id": "n"},
	"VulnerabilityMatch": {
		"confidence": "s", "detail": "s", "matched_by": "s",
		"fixed_version": "s", "aliases": "v", "dataset_digest": "h",
		"adapter_id": "s", "adapter_version": "s", "severity_source_path": "s",
		"match_provenance": "j",
	},
}
var hexDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var nodeIDPattern = regexp.MustCompile(`^node:[a-f0-9]{64}$`)
var pypiNameSeparators = regexp.MustCompile(`[-_.]+`)

func member(value, list string) bool {
	for _, s := range strings.Fields(list) {
		if s == value {
			return true
		}
	}
	return false
}
func schemaFailure(message string) error {
	return evtError(common.ErrorStoreSchemaInvalid, message, -1, nil)
}
func referenceFailure(message string) error {
	return evtError(common.ErrorStoreReferenceInvalid, message, -1, nil)
}

// MutationIdentity returns the canonical identity and, for nodes, canonical_key.
// Producers can call it before assembling references. Payload must already be
// normalized/redacted; Committer independently repeats normalization and checks
// supplied IDs. Empty IDs/keys are assigned; nonempty mismatches are rejected.
func MutationIdentity(kind string, payload map[string]any) (id, key string, err error) {
	if kind == "put_finding" && stringField(payload, "origin") == "ai" {
		var f contract.Finding
		raw, err := common.CanonicalJSON(payload)
		if err != nil {
			return "", "", err
		}
		if err = json.Unmarshal(raw, &f); err != nil {
			return "", "", err
		}
		id, err = contract.AIFindingIdentity(f)
		return id, "", err
	}
	var projection map[string]any
	prefix := strings.TrimPrefix(kind, "put_")
	switch kind {
	case "put_node":
		typ := stringField(payload, "type")
		spec, ok := nodeSpecs[typ]
		if !ok {
			return "", "", schemaFailure("unknown node type")
		}
		props := objectField(payload, "properties")
		if props == nil {
			return "", "", schemaFailure("missing node properties")
		}
		projection = selectFields(props, strings.Fields(spec.identity)...)
		if typ == "Dependency" {
			if owner := stringField(props, "owner_node_id"); owner != "" {
				projection["owner_node_id"] = owner
			} else if profile := stringField(props, "profile_id"); profile != "" {
				projection["profile_id"] = profile
			} else {
				return "", "", schemaFailure("dependency owner is missing")
			}
			source := objectField(props, "source")
			uri := stringField(source, "uri")
			normalized, e := normalizeURI(uri, false)
			if e != nil || normalized != uri {
				return "", "", schemaFailure("dependency source URI is not canonical")
			}
			projection["source_uri"] = uri
		}
		if typ == "Agent" || typ == "SKILL" {
			projection["type"] = typ
		}
		b, e := common.CanonicalJSON(projection)
		if e != nil {
			return "", "", e
		}
		key = string(b)
	case "put_relation":
		projection = selectFields(payload, "type", "from", "to", "relation_key", "producer", "producer_version")
	case "put_evidence":
		projection = selectFields(payload, "source_node_id", "uri", "location", "fact_level", "producer", "producer_version")
		projection["preview_digest"] = common.SHA256Hex([]byte(stringField(payload, "preview")))
	case "put_finding", "put_preview":
		projection = selectFields(payload, "rule_pack_id", "rule_pack_version", "rule_pack_digest", "rule_id", "rule_version", "subject_id", "evidence_ids")
		projection["output_kind"] = prefix
	case "put_ai_insight":
		prefix = "ai-insight"
		projection = selectFields(payload, "provider", "model", "prompt_template_version", "subject_id", "evidence_ids", "response_digest")
	case "put_diagnostic":
		projection = map[string]any{}
		for k, v := range payload {
			if k != "id" {
				projection[k] = v
			}
		}
	default:
		return "", "", schemaFailure("unknown mutation kind")
	}
	id, err = common.StableID(prefix, projection)
	return
}
func normalizePayload(schema *common.SchemaValidator, kind string, m map[string]any) error {
	if ids, ok := m["evidence_ids"].([]any); ok {
		for _, id := range ids {
			if _, ok := id.(string); !ok {
				return schemaFailure("invalid evidence ID")
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i].(string) < ids[j].(string) })
	}
	if kind == "put_node" {
		typ := stringField(m, "type")
		spec, ok := nodeSpecs[typ]
		if !ok || !member(stringField(m, "producer"), spec.producers) {
			return schemaFailure("node type or producer is not registered")
		}
		props := objectField(m, "properties")
		if props == nil {
			return schemaFailure("invalid node properties")
		}
		fields := strings.Fields(spec.fields)
		if len(props) < len(fields) {
			return schemaFailure("node properties differ from frozen registry")
		}
		for _, field := range fields {
			kv := strings.Split(field, ":")
			v, ok := props[kv[0]]
			if !ok || !validProperty(schema, kv[1], v) {
				return schemaFailure("invalid required node property")
			}
		}
		for key, value := range props {
			if hasNodeField(spec.fields, key) {
				continue
			}
			kind, ok := nodeExtensions[typ][key]
			if !ok || !validExtensionProperty(schema, kind, value) {
				return schemaFailure("node properties differ from frozen registry")
			}
		}
		if typ == "MCPObject" {
			raw, _ := json.Marshal(props)
			if !schema.Validate(common.SchemaMCPObject, props).Valid {
				return schemaFailure("invalid MCP object schema")
			}
			if _, err := contract.DecodeMCPObject(raw); err != nil {
				return schemaFailure("invalid MCP object")
			}
		}
		if typ == "RiskSignal" {
			if !schema.Validate(common.SchemaRiskSignal, props).Valid {
				return schemaFailure("invalid risk signal schema")
			}
			raw, err := json.Marshal(props)
			if err != nil {
				return schemaFailure("invalid risk signal properties")
			}
			var signal contract.RiskSignal
			if json.Unmarshal(raw, &signal) != nil || signal.Validate() != nil || !contract.RiskProducerAllowsRole(stringField(m, "producer"), signal.SourceRole) {
				return schemaFailure("invalid risk signal semantics or producer")
			}
		}
		if typ == "Dependency" {
			_, owner := props["owner_node_id"]
			_, profile := props["profile_id"]
			if owner == profile {
				return schemaFailure("dependency requires exactly one owner")
			}
		}
		for _, key := range []string{"uri", "entry_uri"} {
			if value, ok := props[key].(string); ok {
				normalized, err := normalizeURI(value, typ == "Source")
				if err != nil {
					return err
				}
				props[key] = normalized
			}
		}
		for _, key := range []string{"name", "scope"} {
			if s, ok := props[key].(string); ok {
				props[key] = strings.TrimSpace(s)
			}
		}
		if typ == "Endpoint" {
			props["scheme"] = strings.ToLower(stringField(props, "scheme"))
			props["host"] = strings.ToLower(stringField(props, "host"))
		}
		if typ == "Dependency" {
			name := strings.ToLower(stringField(props, "normalized_name"))
			if props["ecosystem"] == "PyPI" {
				name = pypiNameSeparators.ReplaceAllString(name, "-")
			}
			props["normalized_name"] = name
		}
		if typ == "CodeUnit" && props["end_byte"].(float64) < props["start_byte"].(float64) {
			return schemaFailure("code range is reversed")
		}
	}
	if kind == "put_evidence" {
		uri, err := normalizeURI(stringField(m, "uri"), false)
		if err != nil {
			return err
		}
		m["uri"] = uri
	}
	id, key, err := MutationIdentity(kind, m)
	if err != nil {
		return err
	}
	if supplied := stringField(m, "id"); supplied != "" && supplied != id {
		return evtError(common.ErrorStoreIDConflict, "stable ID does not match canonical projection", -1, nil)
	}
	m["id"] = id
	if kind == "put_node" {
		if supplied := stringField(m, "canonical_key"); supplied != "" && supplied != key {
			return evtError(common.ErrorStoreIDConflict, "canonical key does not match projection", -1, nil)
		}
		m["canonical_key"] = key
	}
	return nil
}

func hasNodeField(fields, key string) bool {
	for _, field := range strings.Fields(fields) {
		if strings.SplitN(field, ":", 2)[0] == key {
			return true
		}
	}
	return false
}

func validExtensionProperty(schema *common.SchemaValidator, kind string, v any) bool {
	switch kind {
	case "s":
		_, ok := v.(string)
		return ok
	case "n":
		s, ok := v.(string)
		return ok && (s == "" || nodeIDPattern.MatchString(s))
	case "i":
		n, ok := v.(float64)
		return ok && n >= 0 && n <= 9007199254740991 && n == float64(uint64(n))
	case "b":
		_, ok := v.(bool)
		return ok
	case "f":
		s, ok := v.(string)
		return ok && member(s, "observation inference unresolved")
	case "h":
		s, ok := v.(string)
		return ok && hexDigest.MatchString(s)
	case "l":
		return schema.Validate(common.SchemaLocation, v).Valid
	case "v":
		_, ok := v.([]any)
		return ok
	case "j":
		return v != nil
	default:
		return false
	}
}
func validProperty(schema *common.SchemaValidator, kind string, v any) bool {
	s, isString := v.(string)
	n, isNumber := v.(float64)
	switch kind {
	case "j":
		_, ok := v.(map[string]any)
		return ok
	case "s":
		return isString
	case "n":
		return isString && nodeIDPattern.MatchString(s)
	case "h":
		return isString && hexDigest.MatchString(s)
	case "f":
		return isString && member(s, "observation inference unresolved")
	case "a":
		return isString && member(s, "static dynamic unknown")
	case "e":
		return isString && member(s, "PyPI npm")
	case "i":
		return isNumber && n >= 0 && n <= 9007199254740991 && n == float64(uint64(n))
	case "p":
		return v == nil || (isNumber && n >= 0 && n <= 65535 && n == float64(uint64(n)))
	case "b":
		_, ok := v.(bool)
		return ok
	case "l":
		// Validate the JSON object itself: decoding to Location would erase
		// explicit nulls and the presence of an empty root JSON pointer.
		// SchemaLocation applies both the frozen schema and location semantics.
		return schema.Validate(common.SchemaLocation, v).Valid
	case "v":
		a, ok := v.([]any)
		if !ok {
			return false
		}
		for _, x := range a {
			if !validProperty(schema, "n", x) {
				return false
			}
		}
		return true
	}
	return false
}
func normalizeURI(value string, source bool) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", schemaFailure("invalid canonical URI")
	}
	if !source && (u.Scheme != "artifact" || u.Host != "" || !strings.HasPrefix(u.Path, "/")) {
		return "", schemaFailure("expected artifact URI")
	}
	if strings.ContainsAny(u.Path, "\\\x00") || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") {
		return "", schemaFailure("invalid URI path")
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == ".." {
			return "", schemaFailure("URI escapes its root")
		}
	}
	clean := path.Clean(u.Path)
	if clean == "." {
		clean = "/"
	}
	if strings.HasSuffix(u.Path, "/") && clean != "/" {
		clean += "/"
	}
	if u.Host == "" {
		return fmt.Sprintf("%s://%s", strings.ToLower(u.Scheme), (&url.URL{Path: clean}).EscapedPath()), nil
	}
	u.Path = clean
	u.RawPath = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}
