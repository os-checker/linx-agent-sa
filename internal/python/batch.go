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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/risktext"
)

const (
	mutationSchemaVersion = "mutation/v1"
	pythonBatchProducer   = "python.parser"
)

// BuildMutationBatch converts PythonFacts into the contract mutation batch
// envelope used by downstream GraphStore committers.
func BuildMutationBatch(jobID string, facts PythonFacts) (contract.MutationBatch, error) {
	return BuildMutationBatchContext(context.Background(), jobID, facts)
}

// BuildMutationBatchContext preserves cancellation across signal classification.
func BuildMutationBatchContext(ctx context.Context, jobID string, facts PythonFacts) (batch contract.MutationBatch, err error) {
	if err := ctx.Err(); err != nil {
		return batch, err
	}
	defer func() {
		err = ensurePythonError(err, contract.ErrorStoreSchemaInvalid, "Python mutation batch construction failed")
	}()
	if jobID == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "empty job_id", nil, nil)
	}
	if facts.FileID == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "empty file_id", nil, nil)
	}
	if facts.ArtifactID == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "empty artifact_id", nil, nil)
	}
	if facts.URI == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "empty uri", nil, nil)
	}
	if !hasDigestIDPrefix(facts.FileID, "node:") {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "file_id must be node:<sha256>", map[string]any{"file_id": facts.FileID}, nil)
	}
	if !hasDigestIDPrefix(facts.ArtifactID, "node:") {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "artifact_id must be node:<sha256>", map[string]any{"artifact_id": facts.ArtifactID}, nil)
	}
	if !validArtifactURI(facts.URI) {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "uri must be a normalized artifact:/// URI", map[string]any{"uri": facts.URI}, nil)
	}

	rawToNode := map[string]string{
		facts.FileID: facts.FileID,
	}
	nodes := map[string]contract.Node{}
	relations := map[string]contract.Relation{}
	evidence := map[string]contract.Evidence{}
	diagnostics := make([]contract.Diagnostic, 0, len(facts.Diagnostics))

	endpointsByLocation := map[string][]string{}
	codeUnitIDs := make(map[string]string, len(facts.CodeUnits))
	codeUnitProjections := make(map[string]codeUnitProjection, len(facts.CodeUnits))
	seenCodeUnitFacts := map[string]bool{}
	moduleCount := 0
	for _, cu := range facts.CodeUnits {
		if cu.ID == "" || seenCodeUnitFacts[cu.ID] {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "duplicate or empty code unit id", map[string]any{"code_unit_id": cu.ID}, nil)
		}
		seenCodeUnitFacts[cu.ID] = true
		if cu.Kind != "module" && cu.Kind != "function" && cu.Kind != "class" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "unsupported code unit kind", map[string]any{"code_unit_id": cu.ID, "kind": cu.Kind}, nil)
		}
		if cu.Kind == "module" {
			moduleCount++
		}
		if cu.StartByte > cu.EndByte || cu.EndByte > uint64(^uint(0)) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "invalid code unit location", map[string]any{"code_unit_id": cu.ID}, nil)
		}
		if !validCodeUnitLocation(cu) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "code unit location is incomplete", map[string]any{"code_unit_id": cu.ID}, nil)
		}
		if cu.Kind == "module" && cu.ParentUnit != "" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "module code unit cannot have a parent", map[string]any{"code_unit_id": cu.ID}, nil)
		}
		projection := codeUnitProjection{
			FileID:        facts.FileID,
			Kind:          cu.Kind,
			StartByte:     cu.StartByte,
			EndByte:       cu.EndByte,
			ParserVersion: ParserVersion,
		}
		nodeID, err := stableNodeID(projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[nodeID]; exists {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "duplicate CodeUnit stable identity", map[string]any{"node_id": nodeID}, nil)
		}
		codeUnitIDs[cu.ID] = nodeID
		codeUnitProjections[cu.ID] = projection
	}
	if moduleCount != 1 {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "exactly one module code unit is required", map[string]any{"count": moduleCount}, nil)
	}
	parentOf := make(map[string]string, len(facts.CodeUnits))
	for _, cu := range facts.CodeUnits {
		if cu.Kind != "module" {
			parentOf[cu.ID] = cu.ParentUnit
		}
	}
	for _, cu := range facts.CodeUnits {
		seen := map[string]bool{}
		for current := cu.ID; current != ""; {
			if seen[current] {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "code unit parent cycle detected", map[string]any{"code_unit_id": cu.ID}, nil)
			}
			seen[current] = true
			current = parentOf[current]
		}
	}
	for _, cu := range facts.CodeUnits {
		if cu.Kind != "module" {
			parentID, ok := codeUnitIDs[cu.ParentUnit]
			if !ok || parentID == "" {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "code unit references unknown parent", map[string]any{"code_unit_id": cu.ID, "parent_unit": cu.ParentUnit}, nil)
			}
			parentProjection := codeUnitProjections[cu.ParentUnit]
			if cu.StartByte < parentProjection.StartByte || cu.EndByte > parentProjection.EndByte {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "code unit range exceeds parent unit", map[string]any{"code_unit_id": cu.ID, "parent_unit": cu.ParentUnit}, nil)
			}
		}
	}

	// Code units.
	for _, cu := range facts.CodeUnits {
		projection := codeUnitProjections[cu.ID]
		nodeID := codeUnitIDs[cu.ID]
		rawToNode[cu.ID] = nodeID
		nodes[nodeID] = contract.Node{
			ID:              nodeID,
			JobID:           jobID,
			Type:            "CodeUnit",
			CanonicalKey:    canonicalKey("codeunit", projection),
			Properties:      mustJSON(map[string]any{"file_id": facts.FileID, "kind": cu.Kind, "name": cu.Name, "start_byte": cu.StartByte, "end_byte": cu.EndByte, "line": cu.Line, "end_line": cu.EndLine, "parent_unit": codeUnitIDs[cu.ParentUnit], "parser_version": ParserVersion}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}
		if err := putRelation(relations, contract.Relation{
			JobID:           jobID,
			Type:            "contains_code",
			FromNode:        facts.FileID,
			ToNode:          nodeID,
			RelationKey:     compositeRelationKey(cu.Kind, cu.StartByte, cu.EndByte),
			Properties:      mustJSON(map[string]any{"kind": cu.Kind, "start_byte": cu.StartByte, "end_byte": cu.EndByte}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		addEvidence(&evidence, facts.ArtifactID, nodeID, facts.URI, cuLocation(cu), cu.Kind+":"+cu.Name, contract.FactObservation, contract.ConfidenceHigh)
	}

	if len(facts.CodeUnits) == 0 {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "missing module code unit", nil, nil)
	}

	// Calls.
	seenCallFacts := map[string]bool{}
	for _, call := range facts.Calls {
		if call.ID == "" || seenCallFacts[call.ID] {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "duplicate or empty call id", map[string]any{"call_id": call.ID}, nil)
		}
		seenCallFacts[call.ID] = true
		codeUnitID := rawToNode[call.CodeUnitID]
		if codeUnitID == "" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "call references unknown code unit", map[string]any{"call_id": call.ID, "code_unit_id": call.CodeUnitID}, nil)
		}
		if !validLocation(call.Location) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "call location is incomplete", map[string]any{"call_id": call.ID}, nil)
		}
		projection := callProjection{
			CodeUnitID:    codeUnitID,
			APIIdentity:   call.APIIdentity,
			Location:      call.Location,
			ArgumentState: string(call.ArgumentState),
		}
		nodeID, err := stableNodeID(projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[nodeID]; exists {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "duplicate Call stable identity", map[string]any{"node_id": nodeID}, nil)
		}
		rawToNode[call.ID] = nodeID
		callLevel := call.FactLevel
		if !validFactLevel(callLevel) {
			callLevel = contract.FactObservation
		}
		nodes[nodeID] = contract.Node{
			ID:           nodeID,
			JobID:        jobID,
			Type:         "Call",
			CanonicalKey: canonicalKey("call", projection),
			Properties: mustJSON(map[string]any{
				"code_unit_id": codeUnitID, "api_identity": call.APIIdentity,
				"raw_name": safeCallName(call), "location": call.Location,
				"argument_state": string(call.ArgumentState),
				"fact_level":     string(callLevel), "is_shadowed": call.IsShadowed,
				"command_class": call.CommandClass, "receiver_path": redactOutputString(call.ReceiverPath),
				"permissions":    call.Permissions,
				"argument_count": len(call.Args),
			}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}
		if call.ShellExecution != nil {
			n := nodes[nodeID]
			var props map[string]any
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				return contract.MutationBatch{}, err
			}
			props["shell_execution"] = *call.ShellExecution
			n.Properties = mustJSON(props)
			nodes[nodeID] = n
		}
		if err := putRelation(relations, contract.Relation{
			JobID:           jobID,
			Type:            "invokes",
			FromNode:        codeUnitID,
			ToNode:          nodeID,
			RelationKey:     compositeRelationKey(call.Location, call.APIIdentity),
			Properties:      mustJSON(map[string]any{"location": call.Location, "api_identity": call.APIIdentity}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		addEvidence(&evidence, facts.ArtifactID, nodeID, facts.URI, call.Location, safeCallName(call), callLevel, confidenceFor(callLevel))
	}

	// Endpoints.
	seenEndpointFacts := map[string]bool{}
	for _, ep := range facts.Endpoints {
		if ep.ID == "" || seenEndpointFacts[ep.ID] {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "duplicate or empty endpoint id", map[string]any{"endpoint_id": ep.ID}, nil)
		}
		seenEndpointFacts[ep.ID] = true
		ownerID := rawToNode[ep.OwnerNodeID]
		if ownerID == "" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "endpoint references unknown owner", map[string]any{"endpoint_id": ep.ID, "owner_node_id": ep.OwnerNodeID}, nil)
		}
		if !isFileOrCodeUnitNode(nodes, ownerID, facts.FileID) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "endpoint owner is not the source File or a CodeUnit", map[string]any{"endpoint_id": ep.ID, "owner_node_id": ep.OwnerNodeID}, nil)
		}
		if !validLocation(ep.Location) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "endpoint location is incomplete", map[string]any{"endpoint_id": ep.ID}, nil)
		}
		pathTemplate := sanitizePathTemplate(ep.PathTemplate)
		projection := endpointProjection{
			OwnerNodeID:  ownerID,
			Scheme:       ep.Scheme,
			Host:         strings.ToLower(ep.Host),
			Port:         portValue(ep.Port),
			PathTemplate: pathTemplate,
		}
		nodeID, err := stableNodeID(projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if existing, exists := nodes[nodeID]; exists {
			// Endpoint identity is semantic (owner/network/path), while
			// observations are location-specific evidence. Reuse the node and
			// retain each observation through its own Evidence record.
			var existingProps map[string]any
			_ = json.Unmarshal(existing.Properties, &existingProps)
			if existingProps["owner_node_id"] != ownerID || existingProps["scheme"] != ep.Scheme ||
				existingProps["host"] != projection.Host || !samePort(existingProps["port"], projection.Port) ||
				existingProps["path_template"] != projection.PathTemplate {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "Endpoint stable identity collides with different content", map[string]any{"node_id": nodeID}, nil)
			}
		} else {
			rawToNode[ep.ID] = nodeID
		}
		if _, ok := rawToNode[ep.ID]; !ok {
			rawToNode[ep.ID] = nodeID
		}
		endpointLevel := ep.FactLevel
		if !validFactLevel(endpointLevel) {
			endpointLevel = contract.FactObservation
		}
		nodes[nodeID] = contract.Node{
			ID:              nodeID,
			JobID:           jobID,
			Type:            "Endpoint",
			CanonicalKey:    canonicalKey("endpoint", projection),
			Properties:      mustJSON(map[string]any{"owner_node_id": ownerID, "scheme": ep.Scheme, "host": ep.Host, "port": portValue(ep.Port), "path_template": pathTemplate, "location": ep.Location}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}
		endpointsByLocation[locationRange(ep.Location)] = append(endpointsByLocation[locationRange(ep.Location)], nodeID)
		addEvidence(&evidence, facts.ArtifactID, nodeID, facts.URI, ep.Location, ep.Scheme+"://"+ep.Host+pathTemplate, endpointLevel, confidenceFor(endpointLevel))
	}

	// Only fully static calls satisfy the frozen targets relation contract.
	for _, call := range facts.Calls {
		callNodeID := rawToNode[call.ID]
		if callNodeID == "" || call.ArgumentState != ArgStatic || call.FactLevel == contract.FactUnresolved {
			continue
		}
		for _, endpointNodeID := range endpointsByLocation[locationRange(call.Location)] {
			if err := putRelation(relations, contract.Relation{
				JobID:           jobID,
				Type:            "targets",
				FromNode:        callNodeID,
				ToNode:          endpointNodeID,
				RelationKey:     endpointNodeID,
				Properties:      mustJSON(map[string]any{"api_identity": call.APIIdentity}),
				Producer:        pythonBatchProducer,
				ProducerVersion: ParserVersion,
			}); err != nil {
				return contract.MutationBatch{}, err
			}
		}
	}

	// Sensitive material.
	seenSensitiveFacts := map[string]bool{}
	for _, sm := range facts.SensitiveMaterial {
		if sm.ID == "" || seenSensitiveFacts[sm.ID] {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "duplicate or empty sensitive material id", map[string]any{"sensitive_id": sm.ID}, nil)
		}
		seenSensitiveFacts[sm.ID] = true
		ownerID := rawToNode[sm.OwnerNodeID]
		if ownerID == "" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "sensitive material references unknown owner", map[string]any{"sensitive_id": sm.ID, "owner_node_id": sm.OwnerNodeID}, nil)
		}
		if !isFileOrCodeUnitNode(nodes, ownerID, facts.FileID) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "sensitive material owner is not the source File or a CodeUnit", map[string]any{"sensitive_id": sm.ID, "owner_node_id": sm.OwnerNodeID}, nil)
		}
		if !validLocation(sm.Location) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "sensitive material location is incomplete", map[string]any{"sensitive_id": sm.ID}, nil)
		}
		if !isSHA256Hex(sm.ValueDigest) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "sensitive material value_digest must be sha256", map[string]any{"sensitive_id": sm.ID}, nil)
		}
		projection := sensitiveProjection{
			OwnerNodeID: ownerID,
			Kind:        sm.Kind,
			Location:    sm.Location,
			ValueDigest: sm.ValueDigest,
		}
		nodeID, err := stableNodeID(projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		sensitiveLevel := sm.FactLevel
		if !validFactLevel(sensitiveLevel) {
			sensitiveLevel = contract.FactObservation
		}
		properties := mustJSON(map[string]any{"owner_node_id": ownerID, "kind": sm.Kind, "location": sm.Location, "value_digest": sm.ValueDigest, "placeholder": sm.Placeholder, "fact_level": string(sensitiveLevel)})
		if existing, exists := nodes[nodeID]; exists {
			// Embedded sources can project distinct transient facts onto the
			// same outer observation. Keep every alias for flow references,
			// but only coalesce observations with identical stored content.
			if existing.Type != "SensitiveMaterial" || !bytes.Equal(existing.Properties, properties) {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "SensitiveMaterial stable identity collides with different content", map[string]any{"node_id": nodeID}, nil)
			}
			rawToNode[sm.ID] = nodeID
			continue
		}
		rawToNode[sm.ID] = nodeID
		nodes[nodeID] = contract.Node{
			ID:              nodeID,
			JobID:           jobID,
			Type:            "SensitiveMaterial",
			CanonicalKey:    canonicalKey("sensitive", projection),
			Properties:      properties,
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}
		if err := putRelation(relations, contract.Relation{
			JobID:           jobID,
			Type:            "defines_sensitive",
			FromNode:        ownerID,
			ToNode:          nodeID,
			RelationKey:     compositeRelationKey(sm.Location, sm.Kind, sm.ValueDigest),
			Properties:      mustJSON(map[string]any{"location": sm.Location, "kind": sm.Kind, "placeholder": sm.Placeholder}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		preview := sm.Kind
		if sensitiveLevel == contract.FactInference && !sm.Placeholder {
			preview += "（仅凭命名与值特征推断，未确认凭据用途）"
		}
		addEvidence(&evidence, facts.ArtifactID, nodeID, facts.URI, sm.Location, preview, sensitiveLevel, confidenceFor(sensitiveLevel))
	}

	// Local flows.
	seenFlowFacts := map[string]bool{}
	for _, fl := range facts.Flows {
		if fl.ID == "" || seenFlowFacts[fl.ID] {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "duplicate or empty flow id", map[string]any{"flow_id": fl.ID}, nil)
		}
		seenFlowFacts[fl.ID] = true
		codeUnitID := rawToNode[fl.CodeUnitID]
		sourceID := rawToNode[fl.SourceID]
		sinkID := rawToNode[fl.SinkID]
		if codeUnitID == "" || sourceID == "" || sinkID == "" {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow references unknown facts", map[string]any{"flow_id": fl.ID}, nil)
		}
		if !nodeBelongsToCodeUnit(nodes, sourceID, codeUnitID) || !nodeBelongsToCodeUnit(nodes, sinkID, codeUnitID) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow source/sink does not belong to code unit", map[string]any{"flow_id": fl.ID}, nil)
		}
		if !isFlowNode(nodes[sourceID]) || !isFlowNode(nodes[sinkID]) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow source/sink must be Call or SensitiveMaterial", map[string]any{"flow_id": fl.ID}, nil)
		}
		if !validLocation(flowLocation(facts, fl)) {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "flow evidence location is incomplete", map[string]any{"flow_id": fl.ID}, nil)
		}
		pathIDs := make([]string, 0, len(fl.PathIDs))
		for _, pathID := range fl.PathIDs {
			mapped := rawToNode[pathID]
			if mapped == "" {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow references unknown path fact", map[string]any{"flow_id": fl.ID, "path_id": pathID}, nil)
			}
			if !nodeBelongsToCodeUnit(nodes, mapped, codeUnitID) {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow path fact does not belong to code unit", map[string]any{"flow_id": fl.ID, "path_id": pathID}, nil)
			}
			if !isFlowNode(nodes[mapped]) {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow path fact must be Call or SensitiveMaterial", map[string]any{"flow_id": fl.ID, "path_id": pathID}, nil)
			}
			pathIDs = append(pathIDs, mapped)
		}
		if len(pathIDs) < 2 || pathIDs[0] != sourceID || pathIDs[len(pathIDs)-1] != sinkID {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "flow path must be ordered source-to-sink", map[string]any{"flow_id": fl.ID}, nil)
		}
		flowLevel := fl.FactLevel
		if !validFactLevel(flowLevel) {
			flowLevel = contract.FactInference
		}
		projection := flowProjection{
			CodeUnitID: codeUnitID,
			SourceID:   sourceID,
			SinkID:     sinkID,
			PathIDs:    pathIDs,
			Complete:   fl.Complete,
			SinkKind:   fl.SinkKind,
			FactLevel:  flowLevel,
		}
		nodeID, err := stableNodeID(projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[nodeID]; exists {
			return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "duplicate LocalFlow stable identity", map[string]any{"node_id": nodeID}, nil)
		}
		rawToNode[fl.ID] = nodeID
		nodes[nodeID] = contract.Node{
			ID:              nodeID,
			JobID:           jobID,
			Type:            "LocalFlow",
			CanonicalKey:    canonicalKey("flow", projection),
			Properties:      mustJSON(map[string]any{"code_unit_id": codeUnitID, "source_id": sourceID, "sink_id": sinkID, "path_ids": pathIDs, "complete": fl.Complete, "sink_kind": fl.SinkKind, "fact_level": string(flowLevel)}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}
		if err := putRelation(relations, contract.Relation{
			JobID:           jobID,
			Type:            "has_local_flow",
			FromNode:        codeUnitID,
			ToNode:          nodeID,
			RelationKey:     compositeRelationKey(sourceID, sinkID, digestProjection(pathIDs)),
			Properties:      mustJSON(map[string]any{"path_ids": pathIDs, "complete": fl.Complete, "sink_kind": fl.SinkKind}),
			Producer:        pythonBatchProducer,
			ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		addEvidence(&evidence, facts.ArtifactID, nodeID, facts.URI, flowLocation(facts, fl), strings.Join(pathIDs, " -> "), flowLevel, confidenceFor(flowLevel))
	}

	// Diagnostics.
	callLocations := make(map[string]Location, len(facts.Calls))
	for _, call := range facts.Calls {
		callLocations[call.ID] = call.Location
	}
	seenDiagnostics := make(map[string][]byte, len(facts.Diagnostics))
	for _, d := range facts.Diagnostics {
		subjectID := rawToNode[d.SubjectID]
		if subjectID == "" {
			subjectID = d.SubjectID
		}
		details := map[string]any{"uri": facts.URI}
		if d.Code == "PYTHON_SYNTAX_ERROR" || d.Code == "PYTHON_UNRESOLVED" {
			details["coverage_impact"] = "incomplete"
		}
		if location, ok := callLocations[d.SubjectID]; ok {
			details["location"] = location
		}
		if d.Limitation != "" {
			details["limitation"] = redactOutputString(d.Limitation)
		}
		if d.Details != nil {
			details["details"] = redactOutputValue(d.Details)
		}
		message := redactOutputString(d.Message)
		diag := contract.Diagnostic{
			Code:       d.Code,
			Level:      d.Level,
			Phase:      contract.PhaseFacts,
			SubjectID:  subjectID,
			Message:    message,
			Limitation: redactOutputString(d.Limitation),
			Producer:   pythonBatchProducer,
			Details:    mustJSON(details),
		}
		// Diagnostic identity is the canonical projection of the complete
		// redacted DTO (excluding only id).  Compute it after all output fields
		// have been finalized so the Core committer sees the same identity.
		diag.ID = diagnosticID(diag)
		encoded := mustJSON(diag)
		if previous, duplicate := seenDiagnostics[diag.ID]; duplicate {
			if !bytes.Equal(previous, encoded) {
				return contract.MutationBatch{}, pythonError(contract.ErrorStoreIDConflict, "distinct diagnostics share an identity", nil, nil)
			}
			continue
		}
		seenDiagnostics[diag.ID] = encoded
		diagnostics = append(diagnostics, diag)
	}
	sort.SliceStable(diagnostics, func(i, j int) bool { return diagnostics[i].ID < diagnostics[j].ID })

	ops := make([]contract.MutationOperation, 0, len(nodes)+len(relations)+len(evidence))
	for _, node := range sortedNodeValues(nodes) {
		ops = append(ops, contract.MutationOperation{Kind: "put_node", Payload: mustJSON(node)})
	}
	for _, relation := range sortedRelationValues(relations) {
		ops = append(ops, contract.MutationOperation{Kind: "put_relation", Payload: mustJSON(relation)})
	}
	for _, item := range sortedEvidenceValues(evidence) {
		ops = append(ops, contract.MutationOperation{Kind: "put_evidence", Payload: mustJSON(item)})
	}
	batch = contract.MutationBatch{
		Producer:        pythonBatchProducer,
		ProducerVersion: ParserVersion,
		SchemaVersion:   mutationSchemaVersion,
		Operations:      ops,
		Diagnostics:     diagnostics,
	}
	fragments := []contract.RiskFragment{}
	for _, call := range facts.Calls {
		if call.ExecutionCommand == "" {
			continue
		}
		context := "active"
		if call.ExecutionUncertain {
			context = "uncertain"
		}
		fragments = append(fragments, contract.RiskFragment{FileID: facts.FileID, SourceNodeID: rawToNode[call.ID], URI: facts.URI, Location: contractLocation(call.ExecutionLocation), SourceRole: "python.command", Context: context, Text: call.ExecutionCommand})
	}
	signals, signalErr := risktext.BuildMutationBatch(ctx, jobID, facts.ArtifactID, pythonBatchProducer, ParserVersion, fragments)
	if signalErr != nil {
		return contract.MutationBatch{}, signalErr
	}
	batch.Operations = append(batch.Operations, signals.Operations...)
	if err := validatePythonMutationBatch(batch, jobID, facts.FileID, facts.ArtifactID); err != nil {
		return contract.MutationBatch{}, err
	}
	return batch, nil
}

type codeUnitProjection struct {
	FileID        string `json:"file_id"`
	Kind          string `json:"kind"`
	StartByte     uint64 `json:"start_byte"`
	EndByte       uint64 `json:"end_byte"`
	ParserVersion string `json:"parser_version"`
}

type callProjection struct {
	CodeUnitID    string   `json:"code_unit_id"`
	APIIdentity   string   `json:"api_identity"`
	Location      Location `json:"location"`
	ArgumentState string   `json:"argument_state"`
}

type endpointProjection struct {
	OwnerNodeID  string `json:"owner_node_id"`
	Scheme       string `json:"scheme"`
	Host         string `json:"host"`
	Port         any    `json:"port"`
	PathTemplate string `json:"path_template"`
}

type sensitiveProjection struct {
	OwnerNodeID string   `json:"owner_node_id"`
	Kind        string   `json:"kind"`
	Location    Location `json:"location"`
	ValueDigest string   `json:"value_digest"`
}

type flowProjection struct {
	CodeUnitID string   `json:"code_unit_id"`
	SourceID   string   `json:"source_id"`
	SinkID     string   `json:"sink_id"`
	PathIDs    []string `json:"path_ids"`
	Complete   bool     `json:"complete"`
	// SinkKind is descriptive provenance and is deliberately excluded from
	// stable identity (the Core registry identity projection excludes it).
	SinkKind  string             `json:"-"`
	FactLevel contract.FactLevel `json:"fact_level"`
}

func stableNodeID(projection any) (string, error) {
	return stableLocalID("node", projection)
}

func canonicalKey(kind string, projection any) string {
	_ = kind
	b, err := common.CanonicalJSON(projection)
	if err != nil {
		return ""
	}
	return string(b)
}

func digestProjection(v any) string {
	digest, err := common.CanonicalDigest(v)
	if err != nil {
		return ""
	}
	return digest
}

func putRelation(relations map[string]contract.Relation, relation contract.Relation) error {
	// Relation properties are closed by the Core registry in v1.  All
	// semantic context is already represented by relation type/key and the
	// referenced nodes; unregistered ad-hoc fields cannot cross the commit
	// boundary.
	relation.Properties = mustJSON(map[string]any{})
	id, _ := stableLocalID("relation", relationProjection{
		Type:            relation.Type,
		From:            relation.FromNode,
		To:              relation.ToNode,
		RelationKey:     relation.RelationKey,
		Producer:        relation.Producer,
		ProducerVersion: relation.ProducerVersion,
	})
	relation.ID = id
	if existing, ok := relations[id]; ok {
		if string(mustJSON(existing)) != string(mustJSON(relation)) {
			return pythonError(contract.ErrorStoreIDConflict, "relation stable identity collides with different content", map[string]any{"relation_id": id}, nil)
		}
		return nil
	}
	relations[id] = relation
	return nil
}

type relationProjection struct {
	Type            string `json:"type"`
	From            string `json:"from"`
	To              string `json:"to"`
	RelationKey     string `json:"relation_key"`
	Producer        string `json:"producer"`
	ProducerVersion string `json:"producer_version"`
}

func diagnosticID(d contract.Diagnostic) string {
	payload := map[string]any{}
	raw := mustJSON(d)
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	delete(payload, "id")
	id, _ := stableLocalID("diagnostic", payload)
	return id
}

func addEvidence(
	evidence *map[string]contract.Evidence,
	artifactID, sourceNodeID, uri string,
	loc Location,
	preview string,
	factLevel contract.FactLevel,
	confidence contract.Confidence,
) {
	preview = previewPreview(preview)
	logicalArtifactID := "artifact:" + strings.TrimPrefix(artifactID, "node:")
	projection := evidenceProjection{
		ArtifactID:      logicalArtifactID,
		SourceNodeID:    sourceNodeID,
		URI:             uri,
		Location:        loc,
		Preview:         preview,
		Digest:          digestString(logicalArtifactID, sourceNodeID, uri, loc, preview, factLevel),
		Producer:        pythonBatchProducer,
		ProducerVersion: ParserVersion,
		FactLevel:       factLevel,
		Confidence:      confidence,
	}
	id := evidenceStableID(projection.SourceNodeID, projection.URI, contractLocation(loc), projection.Preview, projection.Producer, projection.ProducerVersion, projection.FactLevel)
	(*evidence)[id] = contract.Evidence{
		ID:              id,
		ArtifactID:      logicalArtifactID,
		SourceNodeID:    sourceNodeID,
		URI:             uri,
		Location:        contractLocation(loc),
		Preview:         preview,
		Digest:          projection.Digest,
		Producer:        pythonBatchProducer,
		ProducerVersion: ParserVersion,
		FactLevel:       factLevel,
		Confidence:      confidence,
	}
}

type evidenceProjection struct {
	ArtifactID      string              `json:"artifact_id"`
	SourceNodeID    string              `json:"source_node_id"`
	URI             string              `json:"uri"`
	Location        Location            `json:"location"`
	Preview         string              `json:"preview"`
	Digest          string              `json:"digest"`
	Producer        string              `json:"producer"`
	ProducerVersion string              `json:"producer_version"`
	FactLevel       contract.FactLevel  `json:"fact_level"`
	Confidence      contract.Confidence `json:"confidence"`
}

func evidenceStableID(sourceNodeID, uri string, location contract.Location, preview, producer, producerVersion string, factLevel contract.FactLevel) string {
	previewDigest := common.SHA256Hex([]byte(preview))
	id, _ := common.StableID("evidence", map[string]any{
		"source_node_id":   sourceNodeID,
		"uri":              uri,
		"location":         location,
		"fact_level":       factLevel,
		"producer":         producer,
		"producer_version": producerVersion,
		"preview_digest":   previewDigest,
	})
	return id
}

func digestString(parts ...any) string {
	h := sha256.New()
	for _, part := range parts {
		b, err := canonicalJSON(part)
		if err != nil {
			b = mustJSON(part)
		}
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func previewPreview(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 256 {
		return s
	}
	return s[:256]
}

func safeCallName(call CallFact) string {
	if call.APIIdentity != "" {
		return call.APIIdentity
	}
	return "<unresolved-call>"
}

func redactOutputString(value string) string {
	if value == "" {
		return ""
	}
	if isSensitivePath(value) {
		return "<redacted-sensitive-path>"
	}
	if pemPrivateKeyPattern.MatchString(value) || awsAccessKeyPattern.MatchString(value) ||
		githubTokenPattern.MatchString(value) || openAITokenPattern.MatchString(value) {
		return "<redacted-secret>"
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		authority := parsed.Host
		if parsed.User != nil {
			authority = "<redacted-credentials>@" + authority
		}
		return strings.ToLower(parsed.Scheme) + "://" + authority + sanitizePathTemplate(parsed.EscapedPath())
	}
	return value
}

func redactOutputValue(value any) any {
	switch typed := value.(type) {
	case string:
		return redactOutputString(typed)
	case []string:
		out := make([]string, len(typed))
		for i := range typed {
			out[i] = redactOutputString(typed[i])
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i := range typed {
			out[i] = redactOutputValue(typed[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = redactOutputValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for key, item := range typed {
			out[key] = redactOutputString(item)
		}
		return out
	default:
		return value
	}
}

func sanitizePathTemplate(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/"
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
		raw = parsed.EscapedPath()
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return raw
}

func samePort(a, b any) bool {
	switch av := a.(type) {
	case nil:
		return b == nil
	case float64:
		bv, ok := b.(uint32)
		return ok && av == float64(bv)
	case uint32:
		switch bv := b.(type) {
		case uint32:
			return av == bv
		case float64:
			return float64(av) == bv
		}
	}
	return a == b
}

func flowLocation(facts PythonFacts, fl FlowFact) Location {
	for _, call := range facts.Calls {
		if call.ID == fl.SourceID || call.ID == fl.SinkID {
			return call.Location
		}
	}
	for _, sm := range facts.SensitiveMaterial {
		if sm.ID == fl.SourceID || sm.ID == fl.SinkID {
			return sm.Location
		}
	}
	return Location{}
}

func cuLocation(cu CodeUnitFact) Location {
	return Location{
		StartLine:   cu.Line,
		StartColumn: 0,
		EndLine:     cu.EndLine,
		EndColumn:   0,
		StartByte:   cu.StartByte,
		EndByte:     cu.EndByte,
	}
}

func confidenceFor(level contract.FactLevel) contract.Confidence {
	switch level {
	case contract.FactInference:
		return contract.ConfidenceMedium
	case contract.FactUnresolved:
		return contract.ConfidenceLow
	default:
		return contract.ConfidenceHigh
	}
}

func portValue(p *uint32) any {
	if p == nil {
		return nil
	}
	return *p
}

func hasDigestIDPrefix(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) || len(id) != len(prefix)+64 {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func compositeRelationKey(values ...any) string {
	raw, err := common.CanonicalJSON(values)
	if err != nil {
		return ""
	}
	return string(raw)
}

func sortedNodeValues(m map[string]contract.Node) []contract.Node {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]contract.Node, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func sortedRelationValues(m map[string]contract.Relation) []contract.Relation {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]contract.Relation, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func sortedEvidenceValues(m map[string]contract.Evidence) []contract.Evidence {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]contract.Evidence, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func nodeBelongsToCodeUnit(nodes map[string]contract.Node, nodeID, codeUnitID string) bool {
	node, ok := nodes[nodeID]
	if !ok {
		return false
	}
	switch node.Type {
	case "Call":
		var p struct {
			CodeUnitID string `json:"code_unit_id"`
		}
		return json.Unmarshal(node.Properties, &p) == nil && p.CodeUnitID == codeUnitID
	case "SensitiveMaterial":
		var p struct {
			OwnerNodeID string `json:"owner_node_id"`
		}
		return json.Unmarshal(node.Properties, &p) == nil && p.OwnerNodeID == codeUnitID
	default:
		return nodeID == codeUnitID
	}
}

func isFlowNode(node contract.Node) bool {
	return node.Type == "Call" || node.Type == "SensitiveMaterial"
}

func isFileOrCodeUnitNode(nodes map[string]contract.Node, nodeID, fileID string) bool {
	if nodeID == fileID {
		return true
	}
	node, ok := nodes[nodeID]
	if !ok {
		return false
	}
	return node.Type == "CodeUnit"
}

func contractLocation(loc Location) contract.Location {
	out := contract.Location{}
	if loc.StartLine > 0 && loc.EndLine >= loc.StartLine &&
		(loc.EndLine > loc.StartLine || loc.EndColumn >= loc.StartColumn) {
		startLine, startColumn := loc.StartLine, loc.StartColumn
		endLine, endColumn := loc.EndLine, loc.EndColumn
		out.StartLine = &startLine
		out.StartColumn = &startColumn
		out.EndLine = &endLine
		out.EndColumn = &endColumn
	}
	if loc.EndByte > loc.StartByte {
		startByte, endByte := loc.StartByte, loc.EndByte
		out.StartByte = &startByte
		out.EndByte = &endByte
	}
	return out
}

func validLocation(loc Location) bool {
	return (loc.StartLine > 0 && loc.EndLine >= loc.StartLine &&
		(loc.EndLine > loc.StartLine || loc.EndColumn >= loc.StartColumn)) ||
		loc.EndByte > loc.StartByte
}

func validCodeUnitLocation(cu CodeUnitFact) bool {
	return (cu.Line > 0 && cu.EndLine >= cu.Line) || cu.EndByte > cu.StartByte
}

func stableLocalID(objectType string, projection any) (string, error) {
	return common.StableID(objectType, projection)
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
