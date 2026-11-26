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

package dependency

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var dependencyDiagnosticCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)

// validateDependencyMutationBatch is the producer-side semantic gate for
// dependency facts. It validates the closed node/relation registry and the
// evidence/diagnostic envelopes before a batch crosses the committer boundary.
func validateDependencyMutationBatch(batch contract.MutationBatch, jobID string, input DependencyBatchInput) error {
	if input.DocumentPointer == "" {
		input.DocumentPointer = "/"
	}
	if input.ManifestID != "" && !validNodeID(input.ManifestID) {
		return dependencyError(contract.ErrorStoreReferenceInvalid, "ManifestID must be node:<sha256>", map[string]any{
			"manifest_id": input.ManifestID,
		}, nil)
	}
	if batch.Producer != dependencyProducer || batch.ProducerVersion != ParserVersion ||
		batch.SchemaVersion != mutationSchemaVersion || len(batch.Operations) > contract.MaxMutationOperations || len(batch.Diagnostics) > contract.MaxMutationDiagnostics {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid dependency mutation batch envelope", nil, nil)
	}
	nodes := map[string]contract.Node{}
	relations := map[string]contract.Relation{}
	evidence := map[string]contract.Evidence{}
	diagnostics := map[string]contract.Diagnostic{}
	for i, op := range batch.Operations {
		if op.Kind == "" || len(op.Payload) == 0 || !json.Valid(op.Payload) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid mutation operation envelope", map[string]any{"index": i}, nil)
		}
		switch op.Kind {
		case "put_node":
			var node contract.Node
			if err := json.Unmarshal(op.Payload, &node); err != nil {
				return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid node payload", map[string]any{"index": i}, err)
			}
			if input.ManifestID != "" && node.Type == "Manifest" {
				return dependencyError(contract.ErrorStoreIDConflict, "existing Manifest must not be republished", map[string]any{"node_id": node.ID}, nil)
			}
			if err := validateDependencyNode(node, jobID, input); err != nil {
				return err
			}
			if _, exists := nodes[node.ID]; exists {
				return dependencyError(contract.ErrorStoreIDConflict, "duplicate node operation", map[string]any{"id": node.ID}, nil)
			}
			nodes[node.ID] = node
		case "put_relation":
			var relation contract.Relation
			if err := json.Unmarshal(op.Payload, &relation); err != nil {
				return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid relation payload", map[string]any{"index": i}, err)
			}
			if err := validateDependencyRelationEnvelope(relation, jobID); err != nil {
				return err
			}
			if input.ManifestID != "" && relation.Type == "declares" && relation.ToNode == input.ManifestID {
				return dependencyError(contract.ErrorStoreIDConflict, "existing Manifest declares relation must not be republished", map[string]any{"manifest_id": input.ManifestID}, nil)
			}
			if _, exists := relations[relation.ID]; exists {
				return dependencyError(contract.ErrorStoreIDConflict, "duplicate relation operation", map[string]any{"id": relation.ID}, nil)
			}
			relations[relation.ID] = relation
		case "put_evidence":
			var item contract.Evidence
			if err := json.Unmarshal(op.Payload, &item); err != nil {
				return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid evidence payload", map[string]any{"index": i}, err)
			}
			if err := validateDependencyEvidence(item, input.ArtifactID); err != nil {
				return err
			}
			if _, exists := evidence[item.ID]; exists {
				return dependencyError(contract.ErrorStoreIDConflict, "duplicate evidence operation", map[string]any{"id": item.ID}, nil)
			}
			evidence[item.ID] = item
		default:
			return dependencyError(contract.ErrorStoreSchemaInvalid, "unsupported mutation operation kind", map[string]any{"kind": op.Kind}, nil)
		}
	}
	for _, diagnostic := range batch.Diagnostics {
		if err := validateDependencyDiagnostic(diagnostic); err != nil {
			return err
		}
		if _, exists := diagnostics[diagnostic.ID]; exists {
			return dependencyError(contract.ErrorStoreIDConflict, "duplicate batch diagnostic", map[string]any{"id": diagnostic.ID}, nil)
		}
		diagnostics[diagnostic.ID] = diagnostic
	}
	for id, item := range evidence {
		if _, ok := nodes[item.SourceNodeID]; !ok {
			return dependencyError(contract.ErrorStoreReferenceInvalid, "evidence references a node outside this batch", map[string]any{"evidence_id": id, "source_node_id": item.SourceNodeID}, nil)
		}
		expectedProducer, expectedVersion := dependencyProducer, ParserVersion
		if item.Producer != expectedProducer || item.ProducerVersion != expectedVersion {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency evidence producer does not match source node", map[string]any{
				"evidence_id": id, "source_node_id": item.SourceNodeID,
				"expected_producer": expectedProducer, "expected_version": expectedVersion,
			}, nil)
		}
	}
	for _, relation := range relations {
		ownerID := input.ProfileID
		if ownerID == "" {
			ownerID = input.ArtifactID
		}
		if err := validateDependencyRelationTypes(relation, nodes, ownerID); err != nil {
			return err
		}
	}
	for _, node := range nodes {
		if node.Type != "VulnerabilityMatch" {
			continue
		}
		var props struct {
			DependencyID string `json:"dependency_id"`
			MatchStatus  string `json:"match_status"`
			Severity     string `json:"effective_severity"`
		}
		if err := json.Unmarshal(node.Properties, &props); err != nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch properties cannot be decoded", map[string]any{"node_id": node.ID}, err)
		}
		dependencyNode, ok := nodes[props.DependencyID]
		if !ok || dependencyNode.Type != "Dependency" {
			return dependencyError(contract.ErrorStoreReferenceInvalid, "VulnerabilityMatch references a non-dependency node", map[string]any{"node_id": node.ID, "dependency_id": props.DependencyID}, nil)
		}
		if props.MatchStatus != string(StatusAffected) && props.MatchStatus != string(StatusNotAffected) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch has invalid match_status", map[string]any{"node_id": node.ID}, nil)
		}
		if props.Severity != string(SevCritical) && props.Severity != string(SevHigh) &&
			props.Severity != string(SevMedium) && props.Severity != string(SevLow) &&
			props.Severity != string(SevUnknown) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch has invalid effective_severity", map[string]any{"node_id": node.ID}, nil)
		}
	}
	for _, node := range nodes {
		if _, ok := dependencyEvidenceForNode(node.ID, evidence); !ok {
			return dependencyError(contract.ErrorStoreReferenceInvalid, "fact node has no evidence", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
		}
	}
	return nil
}

func validateDependencyNode(node contract.Node, jobID string, input DependencyBatchInput) error {
	if !validNodeID(node.ID) || node.JobID != jobID || node.Type == "" ||
		node.CanonicalKey == "" || node.Producer == "" ||
		len(node.Properties) == 0 || !json.Valid(node.Properties) {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid dependency node envelope", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
	}
	var props map[string]json.RawMessage
	if err := json.Unmarshal(node.Properties, &props); err != nil || props == nil {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "node properties must be an object", map[string]any{"node_id": node.ID}, err)
	}
	required := func(names ...string) error {
		for _, name := range names {
			raw, ok := props[name]
			if !ok || len(raw) == 0 || string(raw) == "null" {
				return dependencyError(contract.ErrorStoreSchemaInvalid, "node properties are incomplete", map[string]any{"node_id": node.ID, "property": name}, nil)
			}
		}
		return nil
	}
	switch node.Type {
	case "Manifest":
		if node.Producer != dependencyProducer || node.ProducerVersion != ParserVersion {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Manifest has invalid producer", map[string]any{"node_id": node.ID}, nil)
		}
		if err := required("file_id", "manifest_kind", "document_pointer", "uri", "artifact_id", "blob_id"); err != nil {
			return err
		}
		var fileID, artifactID, uri, kind, documentPointer, blobID string
		if json.Unmarshal(props["file_id"], &fileID) != nil || fileID != input.FileID ||
			json.Unmarshal(props["artifact_id"], &artifactID) != nil || artifactID != input.ArtifactID ||
			json.Unmarshal(props["blob_id"], &blobID) != nil || blobID != input.BlobID ||
			json.Unmarshal(props["uri"], &uri) != nil || uri != input.URI ||
			json.Unmarshal(props["manifest_kind"], &kind) != nil || kind != input.ManifestKind ||
			json.Unmarshal(props["document_pointer"], &documentPointer) != nil ||
			documentPointer != input.DocumentPointer || !validArtifactURI(uri) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Manifest properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		ownerField := "profile_id"
		ownerID := input.ProfileID
		if ownerID == "" {
			ownerField, ownerID = "owner_node_id", input.ArtifactID
		}
		var actualOwner string
		if json.Unmarshal(props[ownerField], &actualOwner) != nil || actualOwner != ownerID {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Manifest owner is invalid", map[string]any{"node_id": node.ID}, nil)
		}
		expectedID, err := stableDependencyID("node", manifestProjection{
			FileID: input.FileID, Kind: input.ManifestKind,
			DocumentPointer: input.DocumentPointer,
		})
		if err != nil || node.ID != expectedID ||
			node.CanonicalKey != dependencyCanonicalKey(manifestProjection{
				FileID: input.FileID, Kind: input.ManifestKind,
				DocumentPointer: input.DocumentPointer,
			}) {
			return dependencyError(contract.ErrorStoreIDConflict, "Manifest id or canonical_key does not match canonical projection", map[string]any{"node_id": node.ID, "expected_id": expectedID}, err)
		}
	case "Dependency":
		if node.Producer != dependencyProducer || node.ProducerVersion != ParserVersion {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency has invalid producer", map[string]any{"node_id": node.ID}, nil)
		}
		if err := required("ecosystem", "normalized_name", "exact_version", "purl", "location"); err != nil {
			return err
		}
		ownerField := "profile_id"
		ownerID := input.ProfileID
		if ownerID == "" {
			ownerField, ownerID = "owner_node_id", input.ArtifactID
		}
		var actualOwner, ecosystem, name, version, purl string
		var source DepSource
		if json.Unmarshal(props[ownerField], &actualOwner) != nil || actualOwner != ownerID ||
			json.Unmarshal(props["ecosystem"], &ecosystem) != nil ||
			json.Unmarshal(props["normalized_name"], &name) != nil ||
			json.Unmarshal(props["exact_version"], &version) != nil ||
			json.Unmarshal(props["purl"], &purl) != nil ||
			json.Unmarshal(props["source"], &source) != nil ||
			(ecosystem != EcosystemPyPI && ecosystem != EcosystemNPM) ||
			normalizePackageName(ecosystem, name) != name || version == "" ||
			ValidatePackagePURL(ecosystem, name, purl) != nil ||
			!validDependencyLocation(props["location"]) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		adapter := adapterFor(ecosystem)
		if adapter == nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency ecosystem has no adapter", map[string]any{"node_id": node.ID}, nil)
		}
		normalizedVersion, err := adapter.NormalizeExact(version)
		if err != nil || normalizedVersion != version ||
			source.URI == "" || !validArtifactURI(source.URI) ||
			source.Manifest != input.ManifestKind || source.ParserVer != ParserVersion ||
			source.Pointer == "" && source.Line == nil ||
			source.Line != nil && *source.Line < 1 ||
			(source.Pointer != "" && strings.IndexFunc(source.Pointer, func(r rune) bool {
				return r < 0x20 || r == 0
			}) >= 0) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency source or exact version is invalid", map[string]any{"node_id": node.ID}, err)
		}
		expectedProjection := dependencyProjection{
			ProfileID: input.ProfileID, Ecosystem: ecosystem, Name: name,
			Version: version, SourceURI: source.URI, Location: locationFromSource(source),
		}
		if input.ProfileID == "" {
			expectedProjection.OwnerNodeID = input.ArtifactID
		}
		expectedID, err := stableDependencyID("node", expectedProjection)
		if err != nil || node.ID != expectedID ||
			node.CanonicalKey != dependencyCanonicalKey(expectedProjection) {
			return dependencyError(contract.ErrorStoreIDConflict, "Dependency id or canonical_key does not match canonical projection", map[string]any{"node_id": node.ID, "expected_id": expectedID}, err)
		}
		var locationDTO contract.Location
		if json.Unmarshal(props["location"], &locationDTO) != nil ||
			!validDependencyLocationJSON(props["location"]) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency location does not match source", map[string]any{"node_id": node.ID}, nil)
		}
		location := dependencyLocationFromContract(locationDTO)
		if location.JSONPointer != source.Pointer || !sameOptionalInt(location.Line, source.Line) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "Dependency location does not match source", map[string]any{"node_id": node.ID}, nil)
		}
	case "VulnerabilityMatch":
		if node.Producer != dependencyProducer || node.ProducerVersion != ParserVersion {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch has invalid producer", map[string]any{"node_id": node.ID}, nil)
		}
		if err := required("dependency_id", "dataset_id", "osv_id", "affected_range_id", "match_status", "effective_severity"); err != nil {
			return err
		}
		var dependencyID, datasetID, osvID, affectedRangeID, status string
		var severity SeverityLevel
		var confidence string
		if json.Unmarshal(props["dataset_id"], &datasetID) != nil || datasetID != input.DatasetID ||
			json.Unmarshal(props["dependency_id"], &dependencyID) != nil ||
			json.Unmarshal(props["osv_id"], &osvID) != nil || strings.TrimSpace(osvID) == "" ||
			json.Unmarshal(props["affected_range_id"], &affectedRangeID) != nil || strings.TrimSpace(affectedRangeID) == "" ||
			json.Unmarshal(props["match_status"], &status) != nil || (status != string(StatusAffected) && status != string(StatusNotAffected)) ||
			json.Unmarshal(props["effective_severity"], &severity) != nil ||
			json.Unmarshal(props["confidence"], &confidence) != nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch properties are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if !validDatasetID(datasetID) || !validDependencySeverity(severity) ||
			(confidence != "HIGH" && confidence != "MEDIUM" && confidence != "LOW") {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch provenance is invalid", map[string]any{"node_id": node.ID}, nil)
		}
		var datasetDigest, adapterID, adapterVersion, matchedBy, fixedVersion, severitySourcePath, detail string
		if json.Unmarshal(props["dataset_digest"], &datasetDigest) != nil ||
			json.Unmarshal(props["adapter_id"], &adapterID) != nil ||
			json.Unmarshal(props["adapter_version"], &adapterVersion) != nil ||
			json.Unmarshal(props["matched_by"], &matchedBy) != nil ||
			json.Unmarshal(props["fixed_version"], &fixedVersion) != nil ||
			json.Unmarshal(props["severity_source_path"], &severitySourcePath) != nil ||
			json.Unmarshal(props["detail"], &detail) != nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch provenance fields are invalid", map[string]any{"node_id": node.ID}, nil)
		}
		if !validSHA256(datasetDigest) || adapterID == "" || adapterVersion == "" || matchedBy == "" {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch provenance is incomplete", map[string]any{"node_id": node.ID}, nil)
		}
		var aliases []string
		if json.Unmarshal(props["aliases"], &aliases) != nil || aliases == nil ||
			!sameStringSlice(aliases, sortedUniqueStrings(aliases)) {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch aliases are not canonical", map[string]any{"node_id": node.ID}, nil)
		}
		var provenance map[string]json.RawMessage
		if json.Unmarshal(props["match_provenance"], &provenance) != nil || provenance == nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch match_provenance must be an object", map[string]any{"node_id": node.ID}, nil)
		}
		for key := range map[string]bool{
			"matched_by": true, "fixed_version": true, "aliases": true,
			"dataset_id": true, "dataset_digest": true, "adapter_id": true,
			"adapter_version": true, "severity_source_path": true,
		} {
			if _, ok := provenance[key]; !ok {
				return dependencyError(contract.ErrorStoreSchemaInvalid, "VulnerabilityMatch match_provenance is incomplete", map[string]any{"node_id": node.ID, "field": key}, nil)
			}
		}
		var provenanceValues struct {
			MatchedBy          string   `json:"matched_by"`
			FixedVersion       string   `json:"fixed_version"`
			Aliases            []string `json:"aliases"`
			DatasetID          string   `json:"dataset_id"`
			DatasetDigest      string   `json:"dataset_digest"`
			AdapterID          string   `json:"adapter_id"`
			AdapterVersion     string   `json:"adapter_version"`
			SeveritySourcePath string   `json:"severity_source_path"`
		}
		if err := json.Unmarshal(mustDependencyJSON(provenance), &provenanceValues); err != nil ||
			provenanceValues.MatchedBy != matchedBy ||
			provenanceValues.FixedVersion != fixedVersion ||
			!sameStringSlice(provenanceValues.Aliases, aliases) ||
			provenanceValues.DatasetID != datasetID ||
			provenanceValues.DatasetDigest != datasetDigest ||
			provenanceValues.AdapterID != adapterID ||
			provenanceValues.AdapterVersion != adapterVersion ||
			provenanceValues.SeveritySourcePath != severitySourcePath {
			return dependencyError(contract.ErrorStoreIDConflict, "VulnerabilityMatch match_provenance does not match properties", map[string]any{"node_id": node.ID}, nil)
		}
		expectedProjection := vulnerabilityMatchProjection{
			DependencyID: dependencyID, DatasetID: datasetID, OSVID: osvID,
			AffectedRangeID: affectedRangeID, Status: MatchStatus(status),
		}
		expectedID, err := stableDependencyID("node", expectedProjection)
		if err != nil || node.ID != expectedID ||
			node.CanonicalKey != dependencyCanonicalKey(expectedProjection) {
			return dependencyError(contract.ErrorStoreIDConflict, "VulnerabilityMatch id or canonical_key does not match canonical projection", map[string]any{"node_id": node.ID, "expected_id": expectedID}, err)
		}
	default:
		return dependencyError(contract.ErrorStoreSchemaInvalid, "unsupported dependency node type", map[string]any{"node_id": node.ID, "type": node.Type}, nil)
	}
	return nil
}

func dependencyLocationFromContract(location contract.Location) dependencyLocation {
	out := dependencyLocation{JSONPointer: location.JSONPointer}
	if location.StartLine != nil {
		line := int(*location.StartLine)
		out.Line = &line
	}
	return out
}

func validateDependencyRelationEnvelope(relation contract.Relation, jobID string) error {
	if !strings.HasPrefix(relation.ID, "relation:") || len(relation.ID) != len("relation:")+64 ||
		!validSHA256(strings.TrimPrefix(relation.ID, "relation:")) || relation.JobID != jobID ||
		relation.Type == "" || !validNodeID(relation.FromNode) || !validNodeID(relation.ToNode) ||
		relation.RelationKey == "" || relation.Producer == "" ||
		len(relation.Properties) == 0 || !json.Valid(relation.Properties) {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid dependency relation envelope", map[string]any{"relation_id": relation.ID}, nil)
	}
	var props map[string]any
	if err := json.Unmarshal(relation.Properties, &props); err != nil || props == nil {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "relation properties must be an object", map[string]any{"relation_id": relation.ID}, err)
	}
	if relation.Producer != dependencyProducer {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency relation has invalid producer", map[string]any{"relation_id": relation.ID}, nil)
	}
	if relation.ProducerVersion != ParserVersion {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency relation has invalid parser version", map[string]any{"relation_id": relation.ID}, nil)
	}
	expectedID, err := stableDependencyID("relation", struct {
		Type            string `json:"type"`
		From            string `json:"from"`
		To              string `json:"to"`
		RelationKey     string `json:"relation_key"`
		Producer        string `json:"producer"`
		ProducerVersion string `json:"producer_version"`
	}{relation.Type, relation.FromNode, relation.ToNode, relation.RelationKey, relation.Producer, relation.ProducerVersion})
	if err != nil || relation.ID != expectedID {
		return dependencyError(contract.ErrorStoreIDConflict, "dependency relation id does not match canonical projection", map[string]any{"relation_id": relation.ID, "expected_id": expectedID}, err)
	}
	switch relation.Type {
	case "declares", "matches_vulnerability":
	default:
		return dependencyError(contract.ErrorStoreSchemaInvalid, "unsupported dependency relation type", map[string]any{"type": relation.Type}, nil)
	}
	return nil
}

func validateDependencyRelationTypes(relation contract.Relation, nodes map[string]contract.Node, ownerID string) error {
	typeOf := func(id string) string {
		if node, ok := nodes[id]; ok {
			return node.Type
		}
		return ""
	}
	from, to := typeOf(relation.FromNode), typeOf(relation.ToNode)
	valid := false
	switch relation.Type {
	case "declares":
		// The owner is published before this batch and referenced by ID.
		ownerOK := relation.FromNode == ownerID
		valid = ownerOK && (to == "Manifest" || to == "Dependency")
	case "matches_vulnerability":
		valid = from == "Dependency" && to == "VulnerabilityMatch"
	}
	if !valid {
		return dependencyError(contract.ErrorStoreReferenceInvalid, "dependency relation endpoint types are invalid", map[string]any{"relation_id": relation.ID, "type": relation.Type, "from": from, "to": to}, nil)
	}
	return nil
}

func validateDependencyEvidence(item contract.Evidence, artifactID string) error {
	logicalArtifactID := artifactID
	if strings.HasPrefix(artifactID, "node:") {
		logicalArtifactID = "artifact:" + strings.TrimPrefix(artifactID, "node:")
	}
	if !strings.HasPrefix(item.ID, "evidence:") || len(item.ID) != len("evidence:")+64 ||
		!validSHA256(strings.TrimPrefix(item.ID, "evidence:")) ||
		item.ArtifactID != logicalArtifactID || !validNodeID(item.SourceNodeID) ||
		!validArtifactURI(item.URI) || !validDependencyLocationJSON(mustDependencyJSON(item.Location)) ||
		len(item.Preview) > 256 || !validSHA256(item.Digest) || item.Producer == "" ||
		!validFactLevel(item.FactLevel) || !validConfidence(item.Confidence) {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid dependency evidence", map[string]any{"evidence_id": item.ID}, nil)
	}
	if item.Producer != dependencyProducer {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency evidence has invalid producer", map[string]any{"evidence_id": item.ID}, nil)
	}
	if item.ProducerVersion != ParserVersion {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency evidence has invalid producer version", map[string]any{"evidence_id": item.ID}, nil)
	}
	if item.Location.StartByte != nil || item.Location.EndByte != nil ||
		(item.Location.JSONPointer == "" && item.Location.StartLine == nil) ||
		(item.Location.StartLine != nil && (item.Location.EndLine == nil ||
			item.Location.StartColumn == nil || item.Location.EndColumn == nil ||
			*item.Location.StartColumn != 0 || *item.Location.EndColumn != 0)) {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency evidence location is not canonical", map[string]any{"evidence_id": item.ID}, nil)
	}
	var location dependencyLocation
	if item.Location.JSONPointer != "" {
		location.JSONPointer = item.Location.JSONPointer
	}
	if item.Location.StartLine != nil {
		line := int(*item.Location.StartLine)
		location.Line = &line
		if item.Location.EndLine == nil || *item.Location.EndLine != *item.Location.StartLine {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "dependency evidence line location is not canonical", map[string]any{"evidence_id": item.ID}, nil)
		}
	}
	digest := dependencyDigest(dependencyEvidenceProjection{
		ArtifactID: item.ArtifactID, SourceNodeID: item.SourceNodeID,
		URI: item.URI, Location: location, Preview: item.Preview,
		Producer: item.Producer, ProducerVersion: item.ProducerVersion,
		FactLevel: item.FactLevel, Confidence: item.Confidence,
	})
	if item.Digest != digest {
		return dependencyError(contract.ErrorStoreIDConflict, "dependency evidence digest does not match canonical projection", map[string]any{"evidence_id": item.ID}, nil)
	}
	expectedID, err := common.StableID("evidence", map[string]any{
		"source_node_id":   item.SourceNodeID,
		"uri":              item.URI,
		"location":         item.Location,
		"fact_level":       item.FactLevel,
		"producer":         item.Producer,
		"producer_version": item.ProducerVersion,
		"preview_digest":   common.SHA256Hex([]byte(item.Preview)),
	})
	if err != nil || item.ID != expectedID {
		return dependencyError(contract.ErrorStoreIDConflict, "dependency evidence id does not match canonical projection", map[string]any{"evidence_id": item.ID, "expected_id": expectedID}, err)
	}
	return nil
}

func validateDependencyDiagnostic(item contract.Diagnostic) error {
	if !strings.HasPrefix(item.ID, "diagnostic:") || len(item.ID) != len("diagnostic:")+64 ||
		!validSHA256(strings.TrimPrefix(item.ID, "diagnostic:")) ||
		!dependencyDiagnosticCodePattern.MatchString(item.Code) ||
		(item.Level != "INFO" && item.Level != "WARN" && item.Level != "ERROR") ||
		item.Phase != contract.PhaseFacts || item.Message == "" || len(item.Message) > 1000 ||
		item.Producer != dependencyProducer {
		return dependencyError(contract.ErrorStoreSchemaInvalid, "invalid dependency diagnostic", map[string]any{"diagnostic_id": item.ID}, nil)
	}
	if len(item.Details) > 0 {
		var details map[string]any
		if err := json.Unmarshal(item.Details, &details); err != nil || details == nil {
			return dependencyError(contract.ErrorStoreSchemaInvalid, "diagnostic details must be an object", map[string]any{"diagnostic_id": item.ID}, err)
		}
	}
	expectedID := dependencyDiagnosticID(item)
	if item.ID != expectedID {
		return dependencyError(contract.ErrorStoreIDConflict, "dependency diagnostic id does not match canonical projection", map[string]any{"diagnostic_id": item.ID, "expected_id": expectedID}, nil)
	}
	return nil
}

func validDependencySeverity(level SeverityLevel) bool {
	switch level {
	case SevCritical, SevHigh, SevMedium, SevLow, SevUnknown:
		return true
	default:
		return false
	}
}

func sameOptionalInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validDependencyLocation(raw json.RawMessage) bool {
	return validDependencyLocationJSON(raw)
}

func validDependencyLocationJSON(raw json.RawMessage) bool {
	var loc map[string]json.RawMessage
	if json.Unmarshal(raw, &loc) != nil || loc == nil {
		return false
	}
	for key := range loc {
		switch key {
		case "json_pointer", "start_line", "start_column", "end_line", "end_column":
		default:
			return false
		}
	}
	if ptr, ok := loc["json_pointer"]; ok {
		var value string
		if json.Unmarshal(ptr, &value) != nil || value == "" {
			return false
		}
	}
	if _, ok := loc["start_line"]; ok {
		var startLine, endLine, startColumn, endColumn uint32
		return json.Unmarshal(loc["start_line"], &startLine) == nil && startLine >= 1 &&
			json.Unmarshal(loc["end_line"], &endLine) == nil && endLine == startLine &&
			json.Unmarshal(loc["start_column"], &startColumn) == nil && startColumn == 0 &&
			json.Unmarshal(loc["end_column"], &endColumn) == nil && endColumn == 0
	}
	_, hasPointer := loc["json_pointer"]
	return hasPointer
}

func validFactLevel(level contract.FactLevel) bool {
	return level == contract.FactObservation || level == contract.FactInference || level == contract.FactUnresolved
}

func validConfidence(value contract.Confidence) bool {
	return value == contract.ConfidenceHigh || value == contract.ConfidenceMedium || value == contract.ConfidenceLow
}

func dependencyEvidenceForNode(nodeID string, evidence map[string]contract.Evidence) (contract.Evidence, bool) {
	for _, item := range evidence {
		if item.SourceNodeID == nodeID {
			return item, true
		}
	}
	return contract.Evidence{}, false
}

func sameDependencyDiagnostic(a, b contract.Diagnostic) bool {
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
