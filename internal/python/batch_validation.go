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
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/risktext"
)

var diagnosticCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)

// validatePythonMutationBatch is the producer-side semantic gate for a
// Python batch. The public JSON schema validates common envelopes; this gate
// validates the closed Python analysis type and relation registry before the batch
// reaches a committer.
func validatePythonMutationBatch(batch contract.MutationBatch, jobID, fileID, artifactID string) error {
	if batch.Producer != pythonBatchProducer || batch.ProducerVersion != ParserVersion ||
		batch.SchemaVersion != mutationSchemaVersion || len(batch.Operations) > contract.MaxMutationOperations || len(batch.Diagnostics) > contract.MaxMutationDiagnostics {
		return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python mutation batch envelope", nil, nil)
	}
	nodes := map[string]contract.Node{}
	relations := map[string]contract.Relation{}
	evidence := map[string]contract.Evidence{}
	diagnostics := map[string]contract.Diagnostic{}
	for i, op := range batch.Operations {
		if op.Kind == "" || len(op.Payload) == 0 || !json.Valid(op.Payload) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "invalid mutation operation envelope", map[string]any{"index": i}, nil)
		}
		switch op.Kind {
		case "put_node":
			var node contract.Node
			if err := json.Unmarshal(op.Payload, &node); err != nil {
				return pythonError(contract.ErrorStoreSchemaInvalid, "invalid node payload", map[string]any{"index": i}, err)
			}
			if err := validatePythonNode(node, jobID, fileID); err != nil {
				return err
			}
			if _, exists := nodes[node.ID]; exists {
				return pythonError(contract.ErrorStoreIDConflict, "duplicate node operation", map[string]any{"id": node.ID}, nil)
			}
			nodes[node.ID] = node
		case "put_relation":
			var relation contract.Relation
			if err := json.Unmarshal(op.Payload, &relation); err != nil {
				return pythonError(contract.ErrorStoreSchemaInvalid, "invalid relation payload", map[string]any{"index": i}, err)
			}
			if err := validatePythonRelationEnvelope(relation, jobID); err != nil {
				return err
			}
			if _, exists := relations[relation.ID]; exists {
				return pythonError(contract.ErrorStoreIDConflict, "duplicate relation operation", map[string]any{"id": relation.ID}, nil)
			}
			relations[relation.ID] = relation
		case "put_evidence":
			var item contract.Evidence
			if err := json.Unmarshal(op.Payload, &item); err != nil {
				return pythonError(contract.ErrorStoreSchemaInvalid, "invalid evidence payload", map[string]any{"index": i}, err)
			}
			if _, exists := evidence[item.ID]; exists {
				return pythonError(contract.ErrorStoreIDConflict, "duplicate evidence operation", map[string]any{"id": item.ID}, nil)
			}
			evidence[item.ID] = item
		default:
			return pythonError(contract.ErrorStoreSchemaInvalid, "unsupported mutation operation kind", map[string]any{"kind": op.Kind}, nil)
		}
	}
	for _, diagnostic := range batch.Diagnostics {
		if err := validatePythonDiagnostic(diagnostic); err != nil {
			return err
		}
		if _, exists := diagnostics[diagnostic.ID]; exists {
			return pythonError(contract.ErrorStoreIDConflict, "duplicate batch diagnostic", map[string]any{"id": diagnostic.ID}, nil)
		}
		diagnostics[diagnostic.ID] = diagnostic
	}
	for id, item := range evidence {
		sourceNode, ok := nodes[item.SourceNodeID]
		if !ok {
			return pythonError(contract.ErrorStoreReferenceInvalid, "evidence references a node outside this batch", map[string]any{"evidence_id": id, "source_node_id": item.SourceNodeID}, nil)
		}
		if sourceNode.Type == "RiskSignal" {
			s, err := risktext.DecodeSignal(sourceNode.Properties)
			if err != nil {
				return err
			}
			digest, _ := common.CanonicalDigest(map[string]any{"source_node_id": item.SourceNodeID, "uri": item.URI, "location": item.Location, "preview": item.Preview, "signal_version": s.SignalVersion})
			loc, _ := common.CanonicalJSON(item.Location)
			expectedLoc, _ := common.CanonicalJSON(s.Location)
			if item.ArtifactID != "artifact:"+strings.TrimPrefix(artifactID, "node:") || item.Digest != digest || string(loc) != string(expectedLoc) || item.ID != evidenceStableID(item.SourceNodeID, item.URI, item.Location, item.Preview, item.Producer, item.ProducerVersion, item.FactLevel) {
				return pythonError(contract.ErrorStoreSchemaInvalid, "invalid risk evidence", nil, nil)
			}
		} else if err := validatePythonEvidence(item, artifactID); err != nil {
			return err
		}
		if sourceNode.Producer != pythonBatchProducer || sourceNode.ProducerVersion != ParserVersion ||
			item.Producer != pythonBatchProducer || item.ProducerVersion != ParserVersion {
			return pythonError(contract.ErrorStoreSchemaInvalid, "Python evidence producer does not match source node", map[string]any{
				"evidence_id": id, "source_node_id": item.SourceNodeID,
			}, nil)
		}
	}
	for _, relation := range relations {
		if err := validatePythonRelationTypes(relation, nodes, fileID); err != nil {
			return err
		}
	}
	for _, node := range nodes {
		switch node.Type {
		case "Call":
			var props struct {
				CodeUnitID string `json:"code_unit_id"`
			}
			if json.Unmarshal(node.Properties, &props) != nil || props.CodeUnitID == "" {
				return pythonError(contract.ErrorStoreSchemaInvalid, "Call code_unit_id is invalid", map[string]any{"node_id": node.ID}, nil)
			}
			owner, ok := nodes[props.CodeUnitID]
			if !ok || owner.Type != "CodeUnit" {
				return pythonError(contract.ErrorStoreReferenceInvalid, "Call references a non-CodeUnit owner", map[string]any{"node_id": node.ID, "code_unit_id": props.CodeUnitID}, nil)
			}
		case "Endpoint", "SensitiveMaterial":
			var props struct {
				OwnerNodeID string `json:"owner_node_id"`
			}
			if json.Unmarshal(node.Properties, &props) != nil || props.OwnerNodeID == "" {
				return pythonError(contract.ErrorStoreSchemaInvalid, "Python owner_node_id is invalid", map[string]any{"node_id": node.ID}, nil)
			}
			if props.OwnerNodeID != fileID {
				owner, ok := nodes[props.OwnerNodeID]
				if !ok || owner.Type != "CodeUnit" {
					return pythonError(contract.ErrorStoreReferenceInvalid, "Python fact references a non-CodeUnit owner", map[string]any{"node_id": node.ID, "owner_node_id": props.OwnerNodeID}, nil)
				}
			}
		case "LocalFlow":
			var props struct {
				CodeUnitID string   `json:"code_unit_id"`
				SourceID   string   `json:"source_id"`
				SinkID     string   `json:"sink_id"`
				PathIDs    []string `json:"path_ids"`
			}
			if json.Unmarshal(node.Properties, &props) != nil || props.CodeUnitID == "" ||
				props.SourceID == "" || props.SinkID == "" || len(props.PathIDs) == 0 {
				return pythonError(contract.ErrorStoreSchemaInvalid, "LocalFlow properties are incomplete", map[string]any{"node_id": node.ID}, nil)
			}
			for _, id := range append(append([]string{props.SourceID, props.SinkID}, props.PathIDs...), props.CodeUnitID) {
				if id == props.CodeUnitID {
					continue
				}
				pathNode, ok := nodes[id]
				if !ok || (pathNode.Type != "Call" && pathNode.Type != "SensitiveMaterial") {
					return pythonError(contract.ErrorStoreReferenceInvalid, "LocalFlow references an invalid path node", map[string]any{"node_id": node.ID, "path_id": id}, nil)
				}
				var owner struct {
					CodeUnitID  string `json:"code_unit_id"`
					OwnerNodeID string `json:"owner_node_id"`
				}
				if json.Unmarshal(pathNode.Properties, &owner) != nil ||
					(owner.CodeUnitID != "" && owner.CodeUnitID != props.CodeUnitID) ||
					(owner.OwnerNodeID != "" && owner.OwnerNodeID != props.CodeUnitID) {
					return pythonError(contract.ErrorStoreReferenceInvalid, "LocalFlow path node belongs to a different CodeUnit", map[string]any{"node_id": node.ID, "path_id": id}, nil)
				}
			}
			if len(props.PathIDs) < 2 || props.PathIDs[0] != props.SourceID ||
				props.PathIDs[len(props.PathIDs)-1] != props.SinkID {
				return pythonError(contract.ErrorStoreReferenceInvalid, "LocalFlow path is not ordered source-to-sink", map[string]any{"node_id": node.ID}, nil)
			}
		}
	}
	for _, node := range nodes {
		if _, ok := evidenceForNode(node.ID, evidence); !ok {
			return pythonError(contract.ErrorStoreReferenceInvalid, "fact node has no evidence", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
		}
	}
	return nil
}

func validatePythonNode(node contract.Node, jobID, fileID string) error {
	if !hasDigestIDPrefix(node.ID, "node:") || node.JobID != jobID ||
		node.Type == "" || node.CanonicalKey == "" || node.Producer == "" ||
		node.ProducerVersion != ParserVersion || node.Producer != pythonBatchProducer ||
		len(node.Properties) == 0 || !json.Valid(node.Properties) {
		return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python node envelope", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
	}
	var props map[string]json.RawMessage
	if err := json.Unmarshal(node.Properties, &props); err != nil || props == nil {
		return pythonError(contract.ErrorStoreSchemaInvalid, "node properties must be an object", map[string]any{"node_id": node.ID}, err)
	}
	required := func(names ...string) error {
		for _, name := range names {
			raw, ok := props[name]
			if !ok || len(raw) == 0 || string(raw) == "null" {
				return pythonError(contract.ErrorStoreSchemaInvalid, "node properties are incomplete", map[string]any{"node_id": node.ID, "property": name}, nil)
			}
		}
		return nil
	}
	switch node.Type {
	case "RiskSignal":
		signal, err := risktext.DecodeSignal(node.Properties)
		if err != nil || signal.FileID != fileID || signal.SourceRole != "python.command" {
			return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python risk signal", nil, err)
		}
		return validatePythonStableNode(node, "risk", risktext.SignalIdentity(signal))
	case "CodeUnit":
		if node.Producer != pythonBatchProducer {
			return pythonError(contract.ErrorStoreSchemaInvalid, "CodeUnit has invalid producer", map[string]any{"node_id": node.ID}, nil)
		}
		if err := required("file_id", "kind", "start_byte", "end_byte", "parser_version"); err != nil {
			return err
		}
		var got, kind, parserVersion string
		var startByte, endByte uint64
		if json.Unmarshal(props["file_id"], &got) != nil || got != fileID ||
			json.Unmarshal(props["kind"], &kind) != nil ||
			json.Unmarshal(props["start_byte"], &startByte) != nil ||
			json.Unmarshal(props["end_byte"], &endByte) != nil ||
			json.Unmarshal(props["parser_version"], &parserVersion) != nil ||
			!jsonStringOneOf(props["kind"], "module", "function", "class") ||
			startByte > endByte || parserVersion != ParserVersion {
			return pythonError(contract.ErrorStoreSchemaInvalid, "CodeUnit properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if err := validatePythonStableNode(node, "codeunit", codeUnitProjection{
			FileID: fileID, Kind: kind, StartByte: startByte, EndByte: endByte,
			ParserVersion: parserVersion,
		}); err != nil {
			return err
		}
	case "Call":
		if err := required("code_unit_id", "api_identity", "location", "argument_state", "fact_level"); err != nil {
			return err
		}
		var codeUnitID, apiIdentity, argumentState string
		var location Location
		var factLevel contract.FactLevel
		if json.Unmarshal(props["code_unit_id"], &codeUnitID) != nil ||
			json.Unmarshal(props["api_identity"], &apiIdentity) != nil ||
			json.Unmarshal(props["location"], &location) != nil ||
			json.Unmarshal(props["argument_state"], &argumentState) != nil ||
			json.Unmarshal(props["fact_level"], &factLevel) != nil ||
			codeUnitID == "" || !validLocation(location) ||
			!jsonStringOneOf(props["argument_state"], string(ArgStatic), string(ArgDynamic), string(ArgUnknown)) ||
			!jsonStringOneOf(props["fact_level"], string(contract.FactObservation), string(contract.FactInference), string(contract.FactUnresolved)) ||
			!validJSONLocation(props["location"]) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "Call properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if err := validatePythonStableNode(node, "call", callProjection{
			CodeUnitID: codeUnitID, APIIdentity: apiIdentity, Location: location,
			ArgumentState: argumentState,
		}); err != nil {
			return err
		}
	case "Endpoint":
		if err := required("owner_node_id", "scheme", "host", "path_template", "location"); err != nil {
			return err
		}
		if _, ok := props["port"]; !ok {
			return pythonError(contract.ErrorStoreSchemaInvalid, "Endpoint port property is missing", map[string]any{"node_id": node.ID}, nil)
		}
		var ownerNodeID, scheme, host, pathTemplate string
		var port *uint32
		var location Location
		if json.Unmarshal(props["owner_node_id"], &ownerNodeID) != nil ||
			json.Unmarshal(props["scheme"], &scheme) != nil ||
			json.Unmarshal(props["host"], &host) != nil ||
			json.Unmarshal(props["path_template"], &pathTemplate) != nil ||
			json.Unmarshal(props["port"], &port) != nil ||
			json.Unmarshal(props["location"], &location) != nil ||
			ownerNodeID == "" || scheme == "" || host == "" || pathTemplate == "" ||
			!validLocation(location) || !validJSONLocation(props["location"]) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "Endpoint location is invalid", map[string]any{"node_id": node.ID}, nil)
		}
		rawScheme, rawHost := scheme, host
		scheme = strings.ToLower(strings.TrimSpace(scheme))
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if rawScheme != scheme || rawHost != host ||
			(scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss") ||
			host == "" || strings.ContainsAny(host, "/?#@") || (port != nil && *port == 0) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "Endpoint network identity is invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if err := validatePythonStableNode(node, "endpoint", endpointProjection{
			OwnerNodeID: ownerNodeID, Scheme: scheme, Host: strings.ToLower(host),
			Port: portValue(port), PathTemplate: sanitizePathTemplate(pathTemplate),
		}); err != nil {
			return err
		}
	case "SensitiveMaterial":
		if err := required("owner_node_id", "kind", "location", "value_digest", "placeholder", "fact_level"); err != nil {
			return err
		}
		var ownerNodeID, kind, digest string
		var location Location
		var placeholder bool
		var factLevel contract.FactLevel
		if json.Unmarshal(props["owner_node_id"], &ownerNodeID) != nil ||
			json.Unmarshal(props["kind"], &kind) != nil ||
			json.Unmarshal(props["value_digest"], &digest) != nil ||
			json.Unmarshal(props["location"], &location) != nil ||
			json.Unmarshal(props["placeholder"], &placeholder) != nil ||
			json.Unmarshal(props["fact_level"], &factLevel) != nil ||
			ownerNodeID == "" || kind == "" || !isSHA256Hex(digest) ||
			!validLocation(location) || !validJSONLocation(props["location"]) ||
			!jsonStringOneOf(props["fact_level"], string(contract.FactObservation), string(contract.FactInference), string(contract.FactUnresolved)) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "SensitiveMaterial properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if err := validatePythonStableNode(node, "sensitive", sensitiveProjection{
			OwnerNodeID: ownerNodeID, Kind: kind, Location: location, ValueDigest: digest,
		}); err != nil {
			return err
		}
		_ = placeholder
	case "LocalFlow":
		if err := required("code_unit_id", "source_id", "sink_id", "path_ids", "complete", "sink_kind", "fact_level"); err != nil {
			return err
		}
		var codeUnitID, sourceID, sinkID, sinkKind string
		var pathIDs []string
		var complete bool
		var factLevel contract.FactLevel
		if json.Unmarshal(props["code_unit_id"], &codeUnitID) != nil ||
			json.Unmarshal(props["source_id"], &sourceID) != nil ||
			json.Unmarshal(props["sink_id"], &sinkID) != nil ||
			json.Unmarshal(props["path_ids"], &pathIDs) != nil ||
			json.Unmarshal(props["complete"], &complete) != nil ||
			json.Unmarshal(props["sink_kind"], &sinkKind) != nil ||
			json.Unmarshal(props["fact_level"], &factLevel) != nil ||
			codeUnitID == "" || sourceID == "" || sinkID == "" || len(pathIDs) == 0 ||
			sinkKind == "" ||
			!jsonStringOneOf(props["fact_level"], string(contract.FactObservation), string(contract.FactInference), string(contract.FactUnresolved)) {
			return pythonError(contract.ErrorStoreSchemaInvalid, "LocalFlow fact_level is invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if complete && factLevel == contract.FactUnresolved {
			return pythonError(contract.ErrorStoreSchemaInvalid, "complete LocalFlow cannot be unresolved", map[string]any{"node_id": node.ID}, nil)
		}
		if err := validatePythonStableNode(node, "flow", flowProjection{
			CodeUnitID: codeUnitID, SourceID: sourceID, SinkID: sinkID, PathIDs: pathIDs,
			Complete: complete, SinkKind: sinkKind, FactLevel: factLevel,
		}); err != nil {
			return err
		}
	default:
		return pythonError(contract.ErrorStoreSchemaInvalid, "unsupported Python node type", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
	}
	return nil
}

func validatePythonStableNode(node contract.Node, kind string, projection any) error {
	expectedID, err := stableNodeID(projection)
	if err != nil {
		return pythonError(contract.ErrorStoreSchemaInvalid, "cannot compute Python stable node id", map[string]any{"node_id": node.ID}, err)
	}
	if node.ID != expectedID {
		return pythonError(contract.ErrorStoreIDConflict, "Python node id does not match canonical projection", map[string]any{"node_id": node.ID, "expected_id": expectedID}, nil)
	}
	expectedKey := canonicalKey(kind, projection)
	if node.CanonicalKey != expectedKey {
		return pythonError(contract.ErrorStoreIDConflict, "Python canonical_key does not match canonical projection", map[string]any{"node_id": node.ID, "expected_key": expectedKey}, nil)
	}
	return nil
}

func validatePythonRelationEnvelope(relation contract.Relation, jobID string) error {
	if !strings.HasPrefix(relation.ID, "relation:") || len(relation.ID) != len("relation:")+64 ||
		!isSHA256Hex(strings.TrimPrefix(relation.ID, "relation:")) ||
		relation.JobID != jobID || relation.Type == "" || !hasDigestIDPrefix(relation.FromNode, "node:") ||
		!hasDigestIDPrefix(relation.ToNode, "node:") || relation.RelationKey == "" || relation.Producer != pythonBatchProducer ||
		relation.ProducerVersion != ParserVersion || len(relation.Properties) == 0 || !json.Valid(relation.Properties) {
		return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python relation envelope", map[string]any{"relation_id": relation.ID}, nil)
	}
	expectedID, err := stableLocalID("relation", relationProjection{
		Type: relation.Type, From: relation.FromNode, To: relation.ToNode,
		RelationKey: relation.RelationKey, Producer: relation.Producer,
		ProducerVersion: relation.ProducerVersion,
	})
	if err != nil || relation.ID != expectedID {
		return pythonError(contract.ErrorStoreIDConflict, "Python relation id does not match canonical projection", map[string]any{"relation_id": relation.ID, "expected_id": expectedID}, err)
	}
	var props map[string]any
	if err := json.Unmarshal(relation.Properties, &props); err != nil || props == nil {
		return pythonError(contract.ErrorStoreSchemaInvalid, "relation properties must be an object", map[string]any{"relation_id": relation.ID}, err)
	}
	switch relation.Type {
	case "contains_code", "invokes", "targets", "defines_sensitive", "has_local_flow", "has_risk_signal":
	default:
		return pythonError(contract.ErrorStoreSchemaInvalid, "unsupported Python relation type", map[string]any{"type": relation.Type}, nil)
	}
	return nil
}

func validatePythonRelationTypes(relation contract.Relation, nodes map[string]contract.Node, fileID string) error {
	typeOf := func(id string) string {
		if id == fileID {
			return "File"
		}
		return nodes[id].Type
	}
	from, to := typeOf(relation.FromNode), typeOf(relation.ToNode)
	valid := false
	switch relation.Type {
	case "has_risk_signal":
		valid = from == "File" && to == "RiskSignal"
	case "contains_code":
		valid = from == "File" && to == "CodeUnit"
	case "invokes":
		valid = from == "CodeUnit" && to == "Call"
	case "targets":
		valid = from == "Call" && to == "Endpoint"
	case "defines_sensitive":
		valid = (from == "File" || from == "CodeUnit") && to == "SensitiveMaterial"
	case "has_local_flow":
		valid = from == "CodeUnit" && to == "LocalFlow"
	}
	if !valid {
		return pythonError(contract.ErrorStoreReferenceInvalid, "Python relation endpoint types are invalid", map[string]any{"relation_id": relation.ID, "type": relation.Type, "from": from, "to": to}, nil)
	}
	return nil
}

func validatePythonEvidence(item contract.Evidence, artifactID string) error {
	logicalArtifactID := "artifact:" + strings.TrimPrefix(artifactID, "node:")
	if !strings.HasPrefix(item.ID, "evidence:") || len(item.ID) != len("evidence:")+64 ||
		!isSHA256Hex(strings.TrimPrefix(item.ID, "evidence:")) ||
		item.ArtifactID != logicalArtifactID || !hasDigestIDPrefix(item.SourceNodeID, "node:") ||
		!validArtifactURI(item.URI) || !validJSONLocation(mustJSON(item.Location)) ||
		len(item.Preview) > 256 || !isSHA256Hex(item.Digest) ||
		item.Producer != pythonBatchProducer || item.ProducerVersion != ParserVersion ||
		!validFactLevel(item.FactLevel) || !validConfidence(item.Confidence) {
		return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python evidence", map[string]any{"evidence_id": item.ID}, nil)
	}
	loc := pythonLocationFromContract(item.Location)
	projection := evidenceProjection{
		ArtifactID:      item.ArtifactID,
		SourceNodeID:    item.SourceNodeID,
		URI:             item.URI,
		Location:        loc,
		Preview:         item.Preview,
		Digest:          digestString(item.ArtifactID, item.SourceNodeID, item.URI, loc, item.Preview, item.FactLevel),
		Producer:        item.Producer,
		ProducerVersion: item.ProducerVersion,
		FactLevel:       item.FactLevel,
		Confidence:      item.Confidence,
	}
	if item.Digest != projection.Digest {
		return pythonError(contract.ErrorStoreIDConflict, "Python evidence digest does not match canonical projection", map[string]any{"evidence_id": item.ID}, nil)
	}
	expectedID := evidenceStableID(item.SourceNodeID, item.URI, item.Location, item.Preview, item.Producer, item.ProducerVersion, item.FactLevel)
	if item.ID != expectedID {
		return pythonError(contract.ErrorStoreIDConflict, "Python evidence id does not match canonical projection", map[string]any{"evidence_id": item.ID, "expected_id": expectedID}, nil)
	}
	return nil
}

func validatePythonDiagnostic(item contract.Diagnostic) error {
	if !strings.HasPrefix(item.ID, "diagnostic:") || len(item.ID) != len("diagnostic:")+64 ||
		!isSHA256Hex(strings.TrimPrefix(item.ID, "diagnostic:")) ||
		!diagnosticCodePattern.MatchString(item.Code) ||
		(item.Level != "INFO" && item.Level != "WARN" && item.Level != "ERROR") ||
		item.Phase != contract.PhaseFacts || item.Message == "" || len(item.Message) > 1000 ||
		item.Producer != pythonBatchProducer {
		return pythonError(contract.ErrorStoreSchemaInvalid, "invalid Python diagnostic", map[string]any{"diagnostic_id": item.ID}, nil)
	}
	if len(item.Details) > 0 {
		var details map[string]any
		if err := json.Unmarshal(item.Details, &details); err != nil || details == nil {
			return pythonError(contract.ErrorStoreSchemaInvalid, "diagnostic details must be an object", map[string]any{"diagnostic_id": item.ID}, err)
		}
	}
	expectedID := diagnosticID(item)
	if expectedID == "" || item.ID != expectedID {
		return pythonError(contract.ErrorStoreIDConflict, "Python diagnostic id does not match canonical projection", map[string]any{"diagnostic_id": item.ID, "expected_id": expectedID}, nil)
	}
	return nil
}

func pythonLocationFromContract(loc contract.Location) Location {
	out := Location{}
	if loc.StartLine != nil {
		out.StartLine = *loc.StartLine
	}
	if loc.StartColumn != nil {
		out.StartColumn = *loc.StartColumn
	}
	if loc.EndLine != nil {
		out.EndLine = *loc.EndLine
	}
	if loc.EndColumn != nil {
		out.EndColumn = *loc.EndColumn
	}
	if loc.StartByte != nil {
		out.StartByte = *loc.StartByte
	}
	if loc.EndByte != nil {
		out.EndByte = *loc.EndByte
	}
	return out
}

func validJSONLocation(raw json.RawMessage) bool {
	var loc map[string]json.RawMessage
	if json.Unmarshal(raw, &loc) != nil || loc == nil {
		return false
	}
	for key := range loc {
		switch key {
		case "start_line", "start_column", "end_line", "end_column", "start_byte", "end_byte", "json_pointer":
		default:
			return false
		}
	}
	hasPointer := false
	if ptr, ok := loc["json_pointer"]; ok {
		var value string
		if json.Unmarshal(ptr, &value) != nil || value == "" {
			return false
		}
		hasPointer = true
	}
	hasLine := false
	if _, ok := loc["start_line"]; ok {
		hasLine = true
		var startLine, endLine uint32
		var startColumn, endColumn uint32
		return json.Unmarshal(loc["start_line"], &startLine) == nil && startLine >= 1 &&
			json.Unmarshal(loc["end_line"], &endLine) == nil && endLine >= startLine &&
			json.Unmarshal(loc["start_column"], &startColumn) == nil &&
			json.Unmarshal(loc["end_column"], &endColumn) == nil &&
			(endLine > startLine || endColumn >= startColumn)
	}
	hasByte := false
	if _, ok := loc["start_byte"]; ok {
		hasByte = true
		var startByte, endByte uint64
		if json.Unmarshal(loc["start_byte"], &startByte) != nil ||
			json.Unmarshal(loc["end_byte"], &endByte) != nil || endByte <= startByte {
			return false
		}
	}
	if hasPointer || hasLine || hasByte {
		return true
	}
	return false
}

func jsonStringOneOf(raw json.RawMessage, values ...string) bool {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	for _, candidate := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func validFactLevel(level contract.FactLevel) bool {
	return level == contract.FactObservation || level == contract.FactInference || level == contract.FactUnresolved
}

func validConfidence(value contract.Confidence) bool {
	return value == contract.ConfidenceHigh || value == contract.ConfidenceMedium || value == contract.ConfidenceLow
}

func evidenceForNode(nodeID string, evidence map[string]contract.Evidence) (contract.Evidence, bool) {
	for _, item := range evidence {
		if item.SourceNodeID == nodeID {
			return item, true
		}
	}
	return contract.Evidence{}, false
}

func samePythonDiagnostic(a, b contract.Diagnostic) bool {
	return a.ID == b.ID &&
		a.Code == b.Code &&
		a.Level == b.Level &&
		a.Phase == b.Phase &&
		a.SubjectID == b.SubjectID &&
		a.Message == b.Message &&
		a.Limitation == b.Limitation &&
		a.Producer == b.Producer &&
		bytes.Equal(a.Details, b.Details)
}
