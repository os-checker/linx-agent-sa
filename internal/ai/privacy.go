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

package ai

import (
	"encoding/json"
	"reflect"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var allowedNodeProperties = map[string][]string{
	"Artifact":           {"uri", "kind", "root_input_digest"},
	"Agent":              {"name", "entry_uri", "artifact_id", "fact_level"},
	"SKILL":              {"name", "entry_uri", "artifact_id", "fact_level"},
	"Manifest":           {"file_id", "owner_node_id", "profile_id", "manifest_kind", "document_pointer"},
	"Permission":         {"profile_id", "policy_tag", "scope", "fact_level"},
	"Tool":               {"profile_id", "tool_identity", "config_digest"},
	"Endpoint":           {"owner_node_id", "scheme", "host", "port", "path_template"},
	"Dependency":         {"owner_node_id", "profile_id", "ecosystem", "normalized_name", "exact_version", "location"},
	"CodeUnit":           {"file_id", "kind", "start_byte", "end_byte", "parser_version"},
	"Call":               {"code_unit_id", "api_identity", "location", "argument_state", "shell_execution", "fact_level"},
	"SensitiveMaterial":  {"owner_node_id", "kind", "location", "value_digest", "placeholder"},
	"RiskSignal":         {"file_id", "source_node_id", "location", "source_role", "context", "signal_kind", "signal_version", "state", "fact_level"},
	"LocalFlow":          {"code_unit_id", "source_id", "sink_id", "path_ids", "complete", "sink_kind", "fact_level"},
	"VulnerabilityMatch": {"dependency_id", "dataset_id", "osv_id", "affected_range_id", "match_status", "effective_severity"},
}

func projectProperties(node contract.Node) (json.RawMessage, error) {
	keys, allowed := allowedNodeProperties[node.Type]
	if !allowed {
		return nil, moduleError(common.ErrorAIInputRejected, "AI input contains an unsupported fact type", nil, map[string]any{"type": node.Type})
	}
	if _, err := common.CanonicalJSON(node.Properties); err != nil {
		return nil, moduleError(common.ErrorAIInputRejected, "AI fact properties are invalid", err, map[string]any{"type": node.Type})
	}
	var source map[string]any
	if err := json.Unmarshal(node.Properties, &source); err != nil {
		return nil, moduleError(common.ErrorAIInputRejected, "AI fact properties are not an object", err, map[string]any{"type": node.Type})
	}
	out := make(map[string]any, len(keys))
	for _, key := range keys {
		if value, exists := source[key]; exists {
			out[key] = value
		}
	}
	safe, report, err := common.RedactFields(out)
	if err != nil || report.RejectedFields != 0 {
		return nil, moduleError(common.ErrorAIInputRejected, "AI fact properties failed the privacy policy", err, map[string]any{"type": node.Type})
	}
	return common.CanonicalJSON(safe)
}

func sanitizeEvidence(evidence contract.Evidence, sendCode bool) (EvidenceProjection, error) {
	if !strings.HasPrefix(evidence.URI, "artifact:///") || strings.Contains(evidence.URI, "..") || !utf8.ValidString(evidence.URI) {
		return EvidenceProjection{}, moduleError(common.ErrorAIInputRejected, "AI evidence URI is not a safe artifact URI", nil, nil)
	}
	preview := evidence.Preview
	if !sendCode {
		preview = ""
	}
	projection := EvidenceProjection{
		ID: evidence.ID, ArtifactID: evidence.ArtifactID, SourceNodeID: evidence.SourceNodeID,
		URI: evidence.URI, Location: evidence.Location, Preview: preview, Digest: evidence.Digest,
		FactLevel: evidence.FactLevel, Confidence: evidence.Confidence,
	}
	if preview != "" {
		probe := map[string]any{"preview_text": preview}
		_, report, err := common.RedactFields(probe)
		if err != nil || report.RedactedFields != 0 || report.RejectedFields != 0 {
			return EvidenceProjection{}, moduleError(common.ErrorAIInputRejected, "AI evidence preview failed the privacy policy", err, nil)
		}
	}
	return projection, nil
}

func canonicalPrivacyGate(profile InputProfile) (json.RawMessage, error) {
	canonical, err := common.CanonicalJSON(profile)
	if err != nil {
		return nil, moduleError(common.ErrorAIInputRejected, "AI input cannot be serialized", err, nil)
	}
	var object map[string]any
	if err := json.Unmarshal(canonical, &object); err != nil {
		return nil, moduleError(common.ErrorAIInputRejected, "AI input is invalid", err, nil)
	}
	safe, report, err := common.RedactFields(object)
	if err != nil || report.RedactedFields != 0 || report.RejectedFields != 0 || !reflect.DeepEqual(safe, object) {
		return nil, moduleError(common.ErrorAIInputRejected, "AI input failed the final privacy gate", err, map[string]any{"redacted_fields": report.RedactedFields, "rejected_fields": report.RejectedFields})
	}
	return canonical, nil
}
