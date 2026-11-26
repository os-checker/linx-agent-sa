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

package input

import (
	"encoding/json"
	"net/url"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	NodeTypeSource    = "Source"
	NodeTypeArtifact  = "Artifact"
	NodeTypeDirectory = "Directory"
	NodeTypeFile      = "File"

	RelationTypeContains = "contains"
)

type SourceProperties struct {
	URI       string `json:"uri"`
	InputKind string `json:"input_kind"`
	Digest    string `json:"digest"`
}

type ArtifactProperties struct {
	URI             string `json:"uri"`
	Kind            string `json:"kind"`
	RootInputDigest string `json:"root_input_digest"`
}

type DirectoryProperties struct {
	URI        string `json:"uri"`
	ArtifactID string `json:"artifact_id"`
}

type FileProperties struct {
	URI        string `json:"uri"`
	ArtifactID string `json:"artifact_id"`
	BlobDigest string `json:"blob_digest"`
	FileType   string `json:"file_type"`
}

func BuildSourceNode(jobID string, source Source) (contract.Node, error) {
	if source.InputKind == "" {
		source.InputKind = string(source.Kind)
	}
	canonicalURI, err := canonicalInputURI(source.URI)
	if err != nil {
		return contract.Node{}, err
	}
	props := SourceProperties{
		URI:       canonicalURI,
		InputKind: source.InputKind,
		Digest:    source.Digest,
	}
	return buildNode(jobID, NodeTypeSource, props, props)
}

func BuildArtifactNode(jobID, uri, kind, rootInputDigest string) (contract.Node, error) {
	canonicalURI, err := normalizeArtifactURI(uri, true)
	if err != nil {
		return contract.Node{}, err
	}
	props := ArtifactProperties{
		URI:             canonicalURI,
		Kind:            kind,
		RootInputDigest: rootInputDigest,
	}
	return buildNode(jobID, NodeTypeArtifact, props, props)
}

func BuildDirectoryNode(jobID, artifactID, uri string) (contract.Node, error) {
	canonicalURI, err := normalizeArtifactURI(uri, true)
	if err != nil {
		return contract.Node{}, err
	}
	props := DirectoryProperties{
		URI:        canonicalURI,
		ArtifactID: artifactID,
	}
	return buildNode(jobID, NodeTypeDirectory, props, props)
}

func BuildFileNode(jobID, artifactID, uri, blobDigest, fileType string) (contract.Node, error) {
	canonicalURI, err := normalizeArtifactURI(uri, false)
	if err != nil {
		return contract.Node{}, err
	}
	props := FileProperties{
		URI:        canonicalURI,
		ArtifactID: artifactID,
		BlobDigest: blobDigest,
		FileType:   fileType,
	}
	return buildNode(jobID, NodeTypeFile, props, props)
}

func BuildContainsRelation(jobID, fromNodeID, toNodeID, childURI string) (contract.Relation, error) {
	relationKey, err := normalizeArtifactURI(childURI, false)
	if err != nil {
		return contract.Relation{}, err
	}
	relationID, err := common.StableID("relation", map[string]string{
		"type":             RelationTypeContains,
		"from":             fromNodeID,
		"to":               toNodeID,
		"relation_key":     relationKey,
		"producer":         CapabilityID,
		"producer_version": CapabilityVersion,
	})
	if err != nil {
		return contract.Relation{}, err
	}
	payload, err := json.Marshal(map[string]any{})
	if err != nil {
		return contract.Relation{}, err
	}
	return contract.Relation{
		ID:              relationID,
		JobID:           jobID,
		Type:            RelationTypeContains,
		FromNode:        fromNodeID,
		ToNode:          toNodeID,
		RelationKey:     relationKey,
		Properties:      payload,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
	}, nil
}

func BuildEvidence(jobID, sourceNodeID, artifactID, uri string, location contract.Location, preview, digest string, factLevel contract.FactLevel, confidence contract.Confidence) (contract.Evidence, error) {
	canonicalURI, err := normalizeArtifactURI(uri, false)
	if err != nil {
		return contract.Evidence{}, err
	}
	preview = boundedPreview(preview)
	previewDigest := common.SHA256Hex([]byte(preview))
	evidenceID, err := common.StableID("evidence", map[string]any{
		"location":         location,
		"preview_digest":   previewDigest,
		"source_node_id":   sourceNodeID,
		"uri":              canonicalURI,
		"producer":         CapabilityID,
		"producer_version": CapabilityVersion,
		"fact_level":       factLevel,
	})
	if err != nil {
		return contract.Evidence{}, err
	}
	return contract.Evidence{
		ID:              evidenceID,
		ArtifactID:      artifactID,
		SourceNodeID:    sourceNodeID,
		URI:             canonicalURI,
		Location:        location,
		Preview:         preview,
		Digest:          digest,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
		FactLevel:       factLevel,
		Confidence:      confidence,
	}, nil
}

func BuildDiagnostic(jobID, code, level string, phase contract.Phase, subjectID, message, limitation string, details map[string]any) (contract.Diagnostic, error) {
	_ = jobID
	var rawDetails json.RawMessage
	if len(details) != 0 {
		safeDetails, _, err := common.RedactFields(details)
		if err != nil {
			return contract.Diagnostic{}, err
		}
		rawDetails, err = common.CanonicalJSON(flattenRedactedValues(safeDetails))
		if err != nil {
			return contract.Diagnostic{}, err
		}
	}
	diagnostic := contract.Diagnostic{
		Code:       code,
		Level:      level,
		Phase:      phase,
		SubjectID:  subjectID,
		Message:    message,
		Limitation: limitation,
		Producer:   CapabilityID,
		Details:    rawDetails,
	}
	diagnostic, projection, err := normalizeDiagnostic(diagnostic)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	diagnostic.ID, err = common.StableID("diagnostic", projection)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	return diagnostic, nil
}

func boundedPreview(value string) string {
	runes := []rune(value)
	if len(runes) <= 256 {
		return value
	}
	return string(runes[:256])
}

func buildMutatedEvidence(jobID, sourceNodeID, artifactID string, path ArchivePath, blob StagedBlob, fileType string) (contract.Evidence, error) {
	_ = fileType
	location := contract.Location{
		JSONPointer: "/files/" + jsonPointerEscape(path.Normalized),
	}
	preview := path.URI
	return BuildEvidence(jobID, sourceNodeID, artifactID, path.URI, location, preview, blob.Digest, contract.FactObservation, contract.ConfidenceHigh)
}

func normalizeArtifactURI(uri string, allowRoot bool) (string, error) {
	raw := uri
	if strings.HasPrefix(raw, "artifact://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "artifact" || parsed.Host != "" || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", archivePathError("artifact URI must use the artifact root")
		}
		raw = strings.TrimPrefix(parsed.Path, "/")
	}
	if allowRoot && (raw == "" || raw == "." || raw == "/") {
		return "artifact:///", nil
	}
	normalized, err := NormalizeArchivePath(raw)
	if err != nil {
		return "", err
	}
	return normalized.URI, nil
}

func normalizeDiagnostic(diagnostic contract.Diagnostic) (contract.Diagnostic, map[string]any, error) {
	payload, err := common.CanonicalJSON(diagnostic)
	if err != nil {
		return contract.Diagnostic{}, nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(payload, &object); err != nil {
		return contract.Diagnostic{}, nil, err
	}
	safeObject, _, err := common.RedactFields(object)
	if err != nil {
		return contract.Diagnostic{}, nil, err
	}
	safeObject = flattenRedactedValues(safeObject).(map[string]any)
	safePayload, err := common.CanonicalJSON(safeObject)
	if err != nil {
		return contract.Diagnostic{}, nil, err
	}
	if err := json.Unmarshal(safePayload, &diagnostic); err != nil {
		return contract.Diagnostic{}, nil, err
	}
	delete(safeObject, "id")
	return diagnostic, safeObject, nil
}

func flattenRedactedValues(value any) any {
	switch typed := value.(type) {
	case common.RedactedValue:
		return typed.Preview
	case map[string]any:
		for key, nested := range typed {
			typed[key] = flattenRedactedValues(nested)
		}
	case []any:
		for index, nested := range typed {
			typed[index] = flattenRedactedValues(nested)
		}
	}
	return value
}

func buildNode(jobID, nodeType string, canonicalProjection any, properties any) (contract.Node, error) {
	canonicalKey, err := common.CanonicalJSON(canonicalProjection)
	if err != nil {
		return contract.Node{}, err
	}
	nodeID, err := common.StableID("node", canonicalProjection)
	if err != nil {
		return contract.Node{}, err
	}
	payload, err := json.Marshal(properties)
	if err != nil {
		return contract.Node{}, err
	}
	return contract.Node{
		ID:              nodeID,
		JobID:           jobID,
		Type:            nodeType,
		CanonicalKey:    string(canonicalKey),
		Properties:      payload,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
	}, nil
}

func canonicalInputURI(uri string) (string, error) {
	raw := uri
	if raw == "" {
		return "input:///", nil
	}
	if strings.HasPrefix(raw, "input://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "input" || parsed.Host != "" || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", archivePathError("input URI must use the input root")
		}
		raw = strings.TrimPrefix(parsed.Path, "/")
	}
	if raw == "" || raw == "." || raw == "/" {
		return "input:///", nil
	}
	normalized, err := NormalizeArchivePath(strings.TrimPrefix(raw, "/"))
	if err != nil {
		return "", err
	}
	return (&url.URL{Scheme: "input", Path: "/" + normalized.Normalized}).String(), nil
}

func canonicalArtifactURI(uri string) string {
	if uri == "" || uri == "." || uri == "/" {
		return "artifact:///"
	}
	return (&url.URL{Scheme: "artifact", Path: "/" + strings.TrimPrefix(uri, "/")}).String()
}

func jsonPointerEscape(segment string) string {
	segment = strings.ReplaceAll(segment, "~", "~0")
	segment = strings.ReplaceAll(segment, "/", "~1")
	return segment
}
