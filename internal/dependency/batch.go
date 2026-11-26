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
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	mutationSchemaVersion = "mutation/v1"
	dependencyProducer    = "dependency.parser"
	// Retained as descriptive constants for matcher provenance tests; matcher
	// facts are committed under the dependency capability envelope.
	matcherProducer = dependencyProducer
	matcherVersion  = ParserVersion
)

// DependencyFact is the internal-to-batch representation of one parsed
// exact-version dependency.
type DependencyFact struct {
	ID         string
	Dependency Dependency
}

// DependencyMatchFact associates one matcher result with its dependency.
type DependencyMatchFact struct {
	DependencyID string
	Source       DepSource
	Result       MatchResult
}

// DependencyBatchInput is the complete output of one manifest task.
type DependencyBatchInput struct {
	// ManifestID identifies a Manifest that was already published by an
	// upstream producer (for example profile.resolver). When present, the
	// dependency capability consumes that node and must not republish it.
	ManifestID      string
	ProfileID       string
	FileID          string
	ArtifactID      string
	ManifestKind    string
	DocumentPointer string
	URI             string
	BlobID          string
	DatasetID       string
	Dependencies    []DependencyFact
	Matches         []DependencyMatchFact
	Issues          []ManifestIssue
}

// BuildMutationBatch emits Dependency and VulnerabilityMatch facts together
// with source evidence and UNKNOWN/UNSUPPORTED diagnostics. When ManifestID is
// empty it also emits the dependency-owned Manifest seed used by standalone
// callers; a non-empty ManifestID is validated and consumed by reference.
func BuildMutationBatch(jobID string, input DependencyBatchInput) (batch contract.MutationBatch, err error) {
	defer func() {
		err = ensureDependencyError(err, contract.ErrorStoreSchemaInvalid, "dependency mutation batch construction failed")
	}()
	if jobID == "" {
		return contract.MutationBatch{}, fmt.Errorf("dependency: empty job_id")
	}
	if !validNodeID(input.FileID) {
		return contract.MutationBatch{}, fmt.Errorf("dependency: file_id must be node:<sha256>")
	}
	if !validNodeID(input.ArtifactID) {
		return contract.MutationBatch{}, fmt.Errorf("dependency: artifact_id must be node:<sha256>")
	}
	if input.ProfileID != "" && !validNodeID(input.ProfileID) {
		return contract.MutationBatch{}, fmt.Errorf("dependency: profile_id must be node:<sha256> when provided")
	}
	ownerID := input.ProfileID
	if ownerID == "" {
		ownerID = input.ArtifactID
	}
	if input.ManifestKind == "" || input.URI == "" {
		return contract.MutationBatch{}, fmt.Errorf("dependency: manifest kind and uri are required")
	}
	if !validArtifactURI(input.URI) {
		return contract.MutationBatch{}, fmt.Errorf("dependency: uri must be a normalized artifact:/// URI")
	}
	if input.BlobID == "" || !validDatasetID(input.DatasetID) {
		return contract.MutationBatch{}, fmt.Errorf("dependency: blob_id and frozen dataset_id are required")
	}
	if input.DocumentPointer == "" {
		input.DocumentPointer = "/"
	}

	nodes := map[string]contract.Node{}
	relations := map[string]contract.Relation{}
	evidence := map[string]contract.Evidence{}
	rawToNode := map[string]string{}

	if input.ManifestID != "" {
		if !validNodeID(input.ManifestID) {
			return contract.MutationBatch{}, dependencyError(contract.ErrorStoreReferenceInvalid, "ManifestID must be node:<sha256>", map[string]any{
				"manifest_id": input.ManifestID,
			}, nil)
		}
		rawToNode["manifest"] = input.ManifestID
	} else {
		manifestProjection := manifestProjection{
			FileID:          input.FileID,
			Kind:            input.ManifestKind,
			DocumentPointer: input.DocumentPointer,
		}
		manifestID, err := stableDependencyID("node", manifestProjection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[manifestID]; exists {
			return contract.MutationBatch{}, dependencyError(contract.ErrorStoreIDConflict, "duplicate Manifest stable identity", map[string]any{"node_id": manifestID}, nil)
		}
		rawToNode["manifest"] = manifestID
		manifestProps := map[string]any{
			"file_id": input.FileID, "manifest_kind": input.ManifestKind,
			"document_pointer": input.DocumentPointer, "uri": input.URI,
			"artifact_id": input.ArtifactID, "blob_id": input.BlobID,
		}
		if input.ProfileID != "" {
			manifestProps["profile_id"] = input.ProfileID
		} else {
			manifestProps["owner_node_id"] = ownerID
		}
		nodes[manifestID] = contract.Node{
			ID:              manifestID,
			JobID:           jobID,
			Type:            "Manifest",
			CanonicalKey:    dependencyCanonicalKey(manifestProjection),
			Properties:      mustDependencyJSON(manifestProps),
			Producer:        dependencyProducer,
			ProducerVersion: ParserVersion,
		}
		manifestSource := DepSource{
			URI: input.URI, Pointer: input.DocumentPointer,
			Manifest: input.ManifestKind, ParserVer: ParserVersion,
		}
		if manifestSource.Pointer == "" {
			manifestSource.Pointer = "/"
		}
		addDependencyEvidence(&evidence, input.ArtifactID, manifestID, input.URI, manifestSource,
			input.ManifestKind, contract.FactObservation, contract.ConfidenceHigh)
		if err := putDependencyRelation(relations, contract.Relation{
			JobID: jobID, Type: "declares", FromNode: ownerID, ToNode: manifestID,
			RelationKey: manifestID,
			Properties:  mustDependencyJSON(map[string]any{"manifest_kind": input.ManifestKind}),
			Producer:    dependencyProducer, ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
	}

	orderedDeps := append([]DependencyFact(nil), input.Dependencies...)
	sort.SliceStable(orderedDeps, func(i, j int) bool {
		return dependencyFactSortKey(orderedDeps[i]) < dependencyFactSortKey(orderedDeps[j])
	})
	for i := range orderedDeps {
		fact := &orderedDeps[i]
		dep := fact.Dependency
		if dep.Ecosystem != EcosystemPyPI && dep.Ecosystem != EcosystemNPM {
			return contract.MutationBatch{}, fmt.Errorf("dependency: unsupported ecosystem %q", dep.Ecosystem)
		}
		if dep.NormalizedName == "" || dep.ExactVersion == "" || dep.PURL == "" {
			return contract.MutationBatch{}, fmt.Errorf("dependency: incomplete dependency fact")
		}
		if dep.Source.URI == "" {
			dep.Source.URI = input.URI
		}
		if dep.Source.Manifest == "" {
			dep.Source.Manifest = input.ManifestKind
		}
		if dep.Source.ParserVer == "" {
			dep.Source.ParserVer = ParserVersion
		}
		if !validArtifactURI(dep.Source.URI) {
			return contract.MutationBatch{}, fmt.Errorf("dependency: source uri must be a normalized artifact:/// URI")
		}
		if dep.Source.Pointer == "" && dep.Source.Line == nil {
			return contract.MutationBatch{}, fmt.Errorf("dependency: source location is required")
		}
		if dep.Source.Line != nil && *dep.Source.Line < 1 {
			return contract.MutationBatch{}, fmt.Errorf("dependency: source line must be positive")
		}
		if dep.Source.Pointer != "" && strings.IndexFunc(dep.Source.Pointer, func(r rune) bool {
			return r < 0x20 || r == 0
		}) >= 0 {
			return contract.MutationBatch{}, fmt.Errorf("dependency: source pointer contains control characters")
		}
		normalizedName := normalizePackageName(dep.Ecosystem, dep.NormalizedName)
		if normalizedName == "" || normalizedName != dep.NormalizedName {
			return contract.MutationBatch{}, fmt.Errorf("dependency: normalized package name is invalid")
		}
		adapter := adapterFor(dep.Ecosystem)
		if adapter == nil {
			return contract.MutationBatch{}, fmt.Errorf("dependency: unsupported ecosystem %q", dep.Ecosystem)
		}
		normalizedVersion, versionErr := adapter.NormalizeExact(dep.ExactVersion)
		if versionErr != nil || normalizedVersion != dep.ExactVersion {
			return contract.MutationBatch{}, fmt.Errorf("dependency: exact version is not normalized")
		}
		if err := ValidatePackagePURL(dep.Ecosystem, dep.NormalizedName, dep.PURL); err != nil {
			return contract.MutationBatch{}, fmt.Errorf("dependency: invalid package purl: %w", err)
		}
		expectedPURL := pypiPURL(dep.NormalizedName, dep.ExactVersion)
		if dep.Ecosystem == EcosystemNPM {
			expectedPURL = npmPURL(dep.NormalizedName, dep.ExactVersion)
		}
		if dep.PURL != expectedPURL {
			return contract.MutationBatch{}, fmt.Errorf("dependency: package purl does not encode the exact version")
		}
		projection := dependencyProjection{
			ProfileID: input.ProfileID,
			Ecosystem: dep.Ecosystem,
			Name:      dep.NormalizedName,
			Version:   dep.ExactVersion,
			SourceURI: dep.Source.URI,
			Location:  locationFromSource(dep.Source),
		}
		if input.ProfileID == "" {
			projection.OwnerNodeID = ownerID
		}
		nodeID, err := stableDependencyID("node", projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[nodeID]; exists {
			return contract.MutationBatch{}, dependencyError(contract.ErrorStoreIDConflict, "duplicate Dependency stable identity", map[string]any{"node_id": nodeID}, nil)
		}
		if fact.ID == "" {
			fact.ID = "dependency:" + dependencyDigest(projection)
		}
		if previous, exists := rawToNode[fact.ID]; exists && previous != nodeID {
			return contract.MutationBatch{}, fmt.Errorf("dependency: duplicate fact id %q", fact.ID)
		}
		rawToNode[fact.ID] = nodeID
		depProps := map[string]any{
			"ecosystem": dep.Ecosystem, "normalized_name": dep.NormalizedName,
			"exact_version": dep.ExactVersion, "purl": dep.PURL,
			"source": dep.Source, "location": locationFromSource(dep.Source),
		}
		if input.ProfileID != "" {
			depProps["profile_id"] = input.ProfileID
		} else {
			depProps["owner_node_id"] = ownerID
		}
		nodes[nodeID] = contract.Node{
			ID: nodeID, JobID: jobID, Type: "Dependency",
			CanonicalKey: dependencyCanonicalKey(projection),
			Properties:   mustDependencyJSON(depProps),
			Producer:     dependencyProducer, ProducerVersion: ParserVersion,
		}
		if err := putDependencyRelation(relations, contract.Relation{
			JobID: jobID, Type: "declares", FromNode: ownerID, ToNode: nodeID,
			RelationKey: nodeID,
			Properties:  mustDependencyJSON(map[string]any{"direct": dep.Source.Direct}),
			Producer:    dependencyProducer, ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		addDependencyEvidence(&evidence, input.ArtifactID, nodeID, dep.Source.URI, dep.Source,
			dep.NormalizedName+"@"+dep.ExactVersion, contract.FactObservation, contract.ConfidenceHigh)
	}

	orderedMatches := append([]DependencyMatchFact(nil), input.Matches...)
	sort.SliceStable(orderedMatches, func(i, j int) bool {
		return matchFactSortKey(orderedMatches[i]) < matchFactSortKey(orderedMatches[j])
	})
	for _, fact := range orderedMatches {
		dependencyNodeID := rawToNode[fact.DependencyID]
		if dependencyNodeID == "" {
			return contract.MutationBatch{}, fmt.Errorf("dependency: match references unknown dependency %q", fact.DependencyID)
		}
		result := fact.Result
		if !validMatchStatus(result.Status) {
			return contract.MutationBatch{}, fmt.Errorf("dependency: invalid match status %q", result.Status)
		}
		if result.Status == StatusUnknown || result.Status == StatusUnsupported {
			// These states are diagnostic-only. They must never create a
			// VulnerabilityMatch node or matches_vulnerability relation.
			continue
		}
		if result.DatasetID == "" || result.DatasetID != input.DatasetID {
			return contract.MutationBatch{}, fmt.Errorf("dependency: match dataset_id does not equal frozen dataset_id")
		}
		if result.OSVID == "" || result.AffectedID == "" || result.AffectedRangeID == "" {
			return contract.MutationBatch{}, fmt.Errorf("dependency: formal match missing osv_id, affected_id, or affected_range_id")
		}
		if result.DatasetDigest != "" && !validSHA256(result.DatasetDigest) {
			return contract.MutationBatch{}, fmt.Errorf("dependency: formal match has invalid dataset_digest")
		}
		result.Aliases = sortedUniqueStrings(result.Aliases)
		projection := vulnerabilityMatchProjection{
			DependencyID:    dependencyNodeID,
			DatasetID:       result.DatasetID,
			OSVID:           result.OSVID,
			AffectedRangeID: result.AffectedRangeID,
			Status:          result.Status,
		}
		nodeID, err := stableDependencyID("node", projection)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if _, exists := nodes[nodeID]; exists {
			return contract.MutationBatch{}, dependencyError(contract.ErrorStoreIDConflict, "duplicate VulnerabilityMatch stable identity", map[string]any{"node_id": nodeID}, nil)
		}
		nodes[nodeID] = contract.Node{
			ID: nodeID, JobID: jobID, Type: "VulnerabilityMatch",
			CanonicalKey: dependencyCanonicalKey(projection),
			Properties: mustDependencyJSON(map[string]any{
				"dependency_id":        dependencyNodeID,
				"dataset_id":           result.DatasetID,
				"osv_id":               result.OSVID,
				"affected_range_id":    result.AffectedRangeID,
				"match_status":         result.Status,
				"effective_severity":   result.EffectiveSeverity,
				"confidence":           result.Confidence,
				"detail":               result.Detail,
				"matched_by":           result.MatchedBy,
				"fixed_version":        result.FixedVersion,
				"aliases":              result.Aliases,
				"dataset_digest":       result.DatasetDigest,
				"adapter_id":           result.AdapterID,
				"adapter_version":      result.AdapterVersion,
				"severity_source_path": result.SeveritySourcePath,
				"match_provenance": map[string]any{
					"matched_by":           result.MatchedBy,
					"fixed_version":        result.FixedVersion,
					"aliases":              result.Aliases,
					"dataset_id":           result.DatasetID,
					"dataset_digest":       result.DatasetDigest,
					"adapter_id":           result.AdapterID,
					"adapter_version":      result.AdapterVersion,
					"severity_source_path": result.SeveritySourcePath,
				},
			}),
			Producer: dependencyProducer, ProducerVersion: ParserVersion,
		}
		if err := putDependencyRelation(relations, contract.Relation{
			JobID: jobID, Type: "matches_vulnerability", FromNode: dependencyNodeID, ToNode: nodeID,
			RelationKey: dependencyCompositeKey(result.DatasetID, result.OSVID, result.AffectedRangeID),
			Properties: mustDependencyJSON(map[string]any{
				"dataset_id": result.DatasetID, "match_status": result.Status,
			}),
			Producer: dependencyProducer, ProducerVersion: ParserVersion,
		}); err != nil {
			return contract.MutationBatch{}, err
		}
		source := fact.Source
		if source.URI == "" {
			source.URI = input.URI
		}
		if source.Pointer == "" && source.Line == nil {
			for _, dependencyFact := range orderedDeps {
				if dependencyFact.ID == fact.DependencyID {
					source = dependencyFact.Dependency.Source
					break
				}
			}
		}
		if source.URI == "" {
			source.URI = input.URI
		}
		if source.Pointer == "" && source.Line == nil {
			return contract.MutationBatch{}, fmt.Errorf("dependency: match source location is required")
		}
		addDependencyEvidenceWithProducer(&evidence, input.ArtifactID, nodeID, source.URI, source,
			matchEvidencePreview(result), factLevelForMatch(result.Status), confidenceForMatch(result),
			dependencyProducer, ParserVersion)
	}

	diagnostics := make([]contract.Diagnostic, 0, len(input.Issues)+len(orderedMatches))
	for _, issue := range input.Issues {
		diagnostics = append(diagnostics, dependencyDiagnostic(
			issue.Code, issue.Message, issue.Limitation, issue.Pointer, input.FileID, input.URI,
		))
	}
	for _, fact := range orderedMatches {
		if fact.Result.Status != StatusUnknown && fact.Result.Status != StatusUnsupported {
			continue
		}
		code := "OSV_UNKNOWN"
		if fact.Result.Status == StatusUnsupported {
			code = "OSV_UNSUPPORTED"
		}
		message := fact.Result.Detail
		if strings.TrimSpace(message) == "" {
			message = "vulnerability match could not be interpreted"
		}
		uri := fact.Source.URI
		if uri == "" {
			uri = input.URI
		}
		diagnostics = append(diagnostics, dependencyDiagnostic(
			code, message, "该匹配状态不能进入正式漏洞 Finding", fact.Source.Pointer,
			fact.Result.OSVID, uri,
		))
	}
	sort.SliceStable(diagnostics, func(i, j int) bool { return diagnostics[i].ID < diagnostics[j].ID })
	uniqueDiagnostics := diagnostics[:0]
	for _, diagnostic := range diagnostics {
		if len(uniqueDiagnostics) == 0 || uniqueDiagnostics[len(uniqueDiagnostics)-1].ID != diagnostic.ID {
			uniqueDiagnostics = append(uniqueDiagnostics, diagnostic)
		}
	}
	diagnostics = uniqueDiagnostics

	ops := make([]contract.MutationOperation, 0, len(nodes)+len(relations)+len(evidence))
	for _, node := range sortedDependencyNodes(nodes) {
		ops = append(ops, contract.MutationOperation{Kind: "put_node", Payload: mustDependencyJSON(node)})
	}
	for _, relation := range sortedDependencyRelations(relations) {
		ops = append(ops, contract.MutationOperation{Kind: "put_relation", Payload: mustDependencyJSON(relation)})
	}
	for _, item := range sortedDependencyEvidence(evidence) {
		ops = append(ops, contract.MutationOperation{Kind: "put_evidence", Payload: mustDependencyJSON(item)})
	}
	batch = contract.MutationBatch{
		Producer: dependencyProducer, ProducerVersion: ParserVersion,
		SchemaVersion: mutationSchemaVersion, Operations: ops, Diagnostics: diagnostics,
	}
	if err := validateDependencyMutationBatch(batch, jobID, input); err != nil {
		return contract.MutationBatch{}, err
	}
	return batch, nil
}

type manifestProjection struct {
	FileID          string `json:"file_id"`
	Kind            string `json:"manifest_kind"`
	DocumentPointer string `json:"document_pointer"`
}

type dependencyProjection struct {
	ProfileID   string            `json:"profile_id,omitempty"`
	OwnerNodeID string            `json:"owner_node_id,omitempty"`
	Ecosystem   string            `json:"ecosystem"`
	Name        string            `json:"normalized_name"`
	Version     string            `json:"exact_version"`
	SourceURI   string            `json:"source_uri"`
	Location    contract.Location `json:"location"`
}

type vulnerabilityMatchProjection struct {
	DependencyID    string      `json:"dependency_id"`
	DatasetID       string      `json:"dataset_id"`
	OSVID           string      `json:"osv_id"`
	AffectedRangeID string      `json:"affected_range_id"`
	Status          MatchStatus `json:"match_status"`
}

type dependencyLocation struct {
	JSONPointer string `json:"json_pointer,omitempty"`
	Line        *int   `json:"line,omitempty"`
}

type dependencyEvidenceProjection struct {
	ArtifactID      string              `json:"artifact_id"`
	SourceNodeID    string              `json:"source_node_id"`
	URI             string              `json:"uri"`
	Location        dependencyLocation  `json:"location"`
	Preview         string              `json:"preview"`
	Digest          string              `json:"digest"`
	Producer        string              `json:"producer"`
	ProducerVersion string              `json:"producer_version"`
	FactLevel       contract.FactLevel  `json:"fact_level"`
	Confidence      contract.Confidence `json:"confidence"`
}

func dependencyCanonicalKey(projection any) string {
	b, err := common.CanonicalJSON(projection)
	if err != nil {
		return ""
	}
	return string(b)
}

func dependencyCompositeKey(values ...any) string {
	raw, err := common.CanonicalJSON(values)
	if err != nil {
		return ""
	}
	return string(raw)
}

func addDependencyEvidence(
	evidence *map[string]contract.Evidence,
	artifactID, sourceNodeID, uri string,
	source DepSource,
	preview string,
	factLevel contract.FactLevel,
	confidence contract.Confidence,
) {
	addDependencyEvidenceWithProducer(
		evidence, artifactID, sourceNodeID, uri, source, preview, factLevel,
		confidence, dependencyProducer, ParserVersion,
	)
}

func addDependencyEvidenceWithProducer(
	evidence *map[string]contract.Evidence,
	artifactID, sourceNodeID, uri string,
	source DepSource,
	preview string,
	factLevel contract.FactLevel,
	confidence contract.Confidence,
	producer, producerVersion string,
) {
	if len(preview) > 256 {
		preview = preview[:256]
	}
	logicalArtifactID := artifactID
	if strings.HasPrefix(artifactID, "node:") {
		logicalArtifactID = "artifact:" + strings.TrimPrefix(artifactID, "node:")
	}
	location := dependencyLocation{JSONPointer: source.Pointer, Line: source.Line}
	digest := dependencyDigest(dependencyEvidenceProjection{
		ArtifactID: logicalArtifactID, SourceNodeID: sourceNodeID, URI: uri,
		Location: location, Preview: preview, Producer: producer,
		ProducerVersion: producerVersion, FactLevel: factLevel, Confidence: confidence,
	})
	locationDTO := contract.Location{JSONPointer: source.Pointer}
	if source.Line != nil && *source.Line > 0 {
		line := uint32(*source.Line)
		column := uint32(0)
		locationDTO.StartLine = &line
		locationDTO.EndLine = &line
		locationDTO.StartColumn = &column
		locationDTO.EndColumn = &column
	}
	id, _ := common.StableID("evidence", map[string]any{
		"source_node_id":   sourceNodeID,
		"uri":              uri,
		"location":         locationDTO,
		"fact_level":       factLevel,
		"producer":         producer,
		"producer_version": producerVersion,
		"preview_digest":   common.SHA256Hex([]byte(preview)),
	})
	(*evidence)[id] = contract.Evidence{
		ID: id, ArtifactID: logicalArtifactID, SourceNodeID: sourceNodeID, URI: uri,
		Location: locationDTO,
		Preview:  preview, Digest: digest, Producer: producer,
		ProducerVersion: producerVersion, FactLevel: factLevel, Confidence: confidence,
	}
}

func locationFromSource(source DepSource) contract.Location {
	location := contract.Location{JSONPointer: source.Pointer}
	if source.Line != nil && *source.Line > 0 {
		line := uint32(*source.Line)
		column := uint32(0)
		location.StartLine = &line
		location.EndLine = &line
		location.StartColumn = &column
		location.EndColumn = &column
	}
	return location
}

func dependencyDiagnostic(code, message, limitation, pointer, subject, uri string) contract.Diagnostic {
	details := map[string]any{}
	if limitation != "" {
		details["limitation"] = limitation
	}
	if pointer != "" {
		details["location"] = dependencyLocation{JSONPointer: pointer}
	}
	if subject != "" {
		details["subject"] = subject
	}
	if uri != "" {
		details["uri"] = uri
	}
	d := contract.Diagnostic{
		Code: code, Level: "WARN", Phase: contract.PhaseFacts, SubjectID: subject,
		Message: message, Limitation: limitation, Producer: dependencyProducer,
		Details: mustDependencyJSON(details),
	}
	d.ID = dependencyDiagnosticID(d)
	return d
}

func factLevelForMatch(status MatchStatus) contract.FactLevel {
	if status == StatusUnknown || status == StatusUnsupported {
		return contract.FactUnresolved
	}
	return contract.FactObservation
}

func confidenceForMatch(result MatchResult) contract.Confidence {
	switch result.Confidence {
	case "HIGH":
		return contract.ConfidenceHigh
	case "MEDIUM":
		return contract.ConfidenceMedium
	default:
		return contract.ConfidenceLow
	}
}

func validMatchStatus(status MatchStatus) bool {
	switch status {
	case StatusAffected, StatusNotAffected, StatusUnknown, StatusUnsupported:
		return true
	default:
		return false
	}
}

func matchEvidencePreview(result MatchResult) string {
	parts := []string{
		result.OSVID,
		string(result.Status),
		"matched_by=" + result.MatchedBy,
	}
	if result.FixedVersion != "" {
		parts = append(parts, "fixed="+result.FixedVersion)
	}
	if len(result.Aliases) > 0 {
		parts = append(parts, "aliases="+strings.Join(result.Aliases, ","))
	}
	if result.DatasetID != "" {
		parts = append(parts, "dataset_id="+result.DatasetID)
	}
	if result.DatasetDigest != "" {
		parts = append(parts, "dataset_digest="+result.DatasetDigest)
	}
	if result.AdapterID != "" || result.AdapterVersion != "" {
		parts = append(parts, "adapter="+result.AdapterID+"@"+result.AdapterVersion)
	}
	if result.SeveritySourcePath != "" {
		parts = append(parts, "severity_source_path="+result.SeveritySourcePath)
	}
	return strings.Join(parts, " ")
}

func dependencyFactSortKey(f DependencyFact) string {
	return f.Dependency.Ecosystem + "\x00" + f.Dependency.NormalizedName + "\x00" +
		f.Dependency.ExactVersion + "\x00" + f.Dependency.Source.URI + "\x00" + f.Dependency.Source.Pointer
}

func matchFactSortKey(f DependencyMatchFact) string {
	return f.DependencyID + "\x00" + f.Result.DatasetID + "\x00" + f.Result.OSVID + "\x00" +
		f.Result.AffectedRangeID + "\x00" + string(f.Result.Status)
}

func validNodeID(id string) bool { return validDigestID(id, "node:") }

func validDatasetID(id string) bool {
	if !strings.HasPrefix(id, "dataset:") {
		return false
	}
	if len(id) != len("dataset:")+64 {
		return false
	}
	for _, c := range id[len("dataset:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validDigestID(id, prefix string) bool {
	if len(id) != len(prefix)+64 || !strings.HasPrefix(id, prefix) {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func dependencyDigest(v any) string {
	digest, err := common.CanonicalDigest(v)
	if err != nil {
		return ""
	}
	return digest
}

func dependencyDiagnosticID(d contract.Diagnostic) string {
	payload := map[string]any{}
	if err := json.Unmarshal(mustDependencyJSON(d), &payload); err != nil {
		return ""
	}
	delete(payload, "id")
	id, _ := common.StableID("diagnostic", payload)
	return id
}

func stableDependencyID(prefix string, v any) (string, error) {
	return common.StableID(prefix, v)
}

func mustDependencyJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

func putDependencyRelation(relations map[string]contract.Relation, relation contract.Relation) error {
	relation.Properties = mustDependencyJSON(map[string]any{})
	id, _ := stableDependencyID("relation", struct {
		Type            string `json:"type"`
		From            string `json:"from"`
		To              string `json:"to"`
		RelationKey     string `json:"relation_key"`
		Producer        string `json:"producer"`
		ProducerVersion string `json:"producer_version"`
	}{relation.Type, relation.FromNode, relation.ToNode, relation.RelationKey, relation.Producer, relation.ProducerVersion})
	relation.ID = id
	if existing, ok := relations[id]; ok {
		if string(mustDependencyJSON(existing)) != string(mustDependencyJSON(relation)) {
			return dependencyError(contract.ErrorStoreIDConflict, "relation stable identity collides with different content", map[string]any{"relation_id": id}, nil)
		}
		return nil
	}
	relations[id] = relation
	return nil
}

func sortedDependencyNodes(m map[string]contract.Node) []contract.Node {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]contract.Node, 0, len(keys))
	for _, key := range keys {
		out = append(out, m[key])
	}
	return out
}

func sortedDependencyRelations(m map[string]contract.Relation) []contract.Relation {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]contract.Relation, 0, len(keys))
	for _, key := range keys {
		out = append(out, m[key])
	}
	return out
}

func sortedDependencyEvidence(m map[string]contract.Evidence) []contract.Evidence {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]contract.Evidence, 0, len(keys))
	for _, key := range keys {
		out = append(out, m[key])
	}
	return out
}
