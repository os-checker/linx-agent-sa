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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"time"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var (
	findingIDPattern    = regexp.MustCompile(`^finding:[a-f0-9]{64}$`)
	previewIDPattern    = regexp.MustCompile(`^preview:[a-f0-9]{64}$`)
	insightIDPattern    = regexp.MustCompile(`^ai-insight:[a-f0-9]{64}$`)
	diagnosticIDPattern = regexp.MustCompile(`^diagnostic:[a-f0-9]{64}$`)
	nodeIDPattern       = regexp.MustCompile(`^node:[a-f0-9]{64}$`)
	relationIDPattern   = regexp.MustCompile(`^relation:[a-f0-9]{64}$`)
	ruleIDPattern       = regexp.MustCompile(`^rule\.[a-z0-9][a-z0-9._-]{1,126}$`)
	rulePathPattern     = regexp.MustCompile(`^rules/[A-Za-z0-9._-]+\.yaml$`)
	errorCodePattern    = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
)

func ValidateSnapshotResults(results SnapshotResults) error {
	results = results.normalized()
	for i := range results.Findings {
		if err := validateFinding(results.Findings[i]); err != nil {
			return err
		}
	}
	for i := range results.Previews {
		if err := validatePreview(results.Previews[i]); err != nil {
			return err
		}
	}
	for i := range results.AIInsights {
		if err := validateAIInsight(results.AIInsights[i]); err != nil {
			return err
		}
	}
	for i := range results.Diagnostics {
		if err := validateDiagnostic(results.Diagnostics[i]); err != nil {
			return err
		}
	}
	for i := range results.Evidence {
		if err := validateEvidence(results.Evidence[i]); err != nil {
			return err
		}
	}
	for i := range results.ArtifactProfiles {
		if err := validateArtifactProfile(results.ArtifactProfiles[i]); err != nil {
			return err
		}
	}
	for i := range results.Nodes {
		if err := validateNode(results.Nodes[i]); err != nil {
			return err
		}
	}
	for i := range results.Relations {
		if err := validateRelation(results.Relations[i]); err != nil {
			return err
		}
	}
	return nil
}

func validateFinding(f Finding) error {
	if !findingIDPattern.MatchString(f.ID) || !validText(f.RuleID, 0, 0) ||
		!validText(f.RuleVersion, 0, 0) || !validText(f.RulePackID, 0, 0) ||
		!validText(f.RulePackVersion, 0, 0) ||
		!validText(f.Title, 1, 200) || !validText(f.Category, 1, 80) ||
		!validSeverity(f.Severity) || !validConfidence(f.Confidence) ||
		!validText(f.SubjectID, 1, 0) || len(f.EvidenceIDs) == 0 ||
		!validText(f.Remediation, 1, 2000) || (f.Origin != "rule" && f.Origin != "ai") || f.Status != "formal" {
		return invalidDTO("finding", f.ID)
	}
	if f.Origin == "rule" {
		if f.RuleID == "" || f.RuleVersion == "" || f.RulePackID == "" || f.RulePackVersion == "" || !validDigest(f.RulePackDigest) {
			return invalidDTO("finding rule source", f.ID)
		}
	} else {
		if _, err := contract.AIFindingSource(f); err != nil {
			return invalidDTOWithCause("AI finding source", f.ID, err)
		}
		expected, err := contract.AIFindingIdentity(f)
		if err != nil || expected != f.ID {
			return invalidDTO("AI finding identity", f.ID)
		}
	}
	if err := validateStringSet(f.EvidenceIDs, true); err != nil {
		return invalidDTO("finding evidence_ids", f.ID)
	}
	if err := validateOptionalRawObject(f.Details); err != nil {
		return invalidDTOWithCause("finding details", f.ID, err)
	}
	return nil
}

func validatePreview(p Preview) error {
	if !previewIDPattern.MatchString(p.ID) || !validText(p.RuleID, 1, 0) ||
		!validText(p.RuleVersion, 1, 0) || !validText(p.RulePackID, 1, 0) ||
		!validText(p.RulePackVersion, 1, 0) || !validDigest(p.RulePackDigest) ||
		!validText(p.Title, 1, 200) || !validText(p.Category, 1, 80) ||
		!validConfidence(p.Confidence) || !validText(p.SubjectID, 1, 0) ||
		!validText(p.Description, 0, 4000) || p.Origin != "rule" {
		return invalidDTO("preview", p.ID)
	}
	if err := validateStringSet(p.EvidenceIDs, false); err != nil {
		return invalidDTO("preview evidence_ids", p.ID)
	}
	return nil
}

func validateAIInsight(a AIInsight) error {
	if !insightIDPattern.MatchString(a.ID) || !validText(a.Title, 1, 200) ||
		!validText(a.Category, 1, 80) || !validSeverity(a.SuggestedSeverity) ||
		!validConfidence(a.Confidence) || !validText(a.SubjectID, 1, 0) ||
		len(a.EvidenceIDs) == 0 || !validText(a.Analysis, 1, 4000) ||
		!validText(a.Remediation, 0, 2000) || !validText(a.Provider, 1, 100) ||
		!validText(a.Model, 1, 200) || !validText(a.PromptTemplateVersion, 1, 64) ||
		!validDigest(a.ResponseDigest) {
		return invalidDTO("ai insight", a.ID)
	}
	if err := validateStringSet(a.EvidenceIDs, true); err != nil {
		return invalidDTO("ai insight evidence_ids", a.ID)
	}
	return nil
}

func validateDiagnostic(d Diagnostic) error {
	if !diagnosticIDPattern.MatchString(d.ID) || !errorCodePattern.MatchString(d.Code) ||
		(d.Level != "INFO" && d.Level != "WARN" && d.Level != "ERROR") ||
		!validPhase(d.Phase) || !validText(d.Message, 0, 1000) ||
		!validText(d.Limitation, 0, 2000) || !validText(d.Producer, 1, 0) ||
		(d.SubjectID != "" && !utf8.ValidString(d.SubjectID)) {
		return invalidDTO("diagnostic", d.ID)
	}
	if err := validateOptionalRawObject(d.Details); err != nil {
		return invalidDTOWithCause("diagnostic details", d.ID, err)
	}
	return nil
}

func validateEvidence(e Evidence) error {
	issues := common.ValidateEvidence(e)
	for _, issue := range issues {
		// Sensitive-looking preview content is an output-policy concern handled
		// by the shared redactor before rendering. Structural/schema violations
		// remain fatal at the frozen snapshot boundary.
		if issue.Keyword == "redacted" {
			continue
		}
		return resultError(common.ErrorReportSchemaInvalid, "evidence does not satisfy contract", map[string]any{
			"evidence_id": e.ID,
			"issue":       issue.Keyword,
		})
	}
	return nil
}

func validateArtifactProfile(p ArtifactProfile) error {
	if !validText(p.ArtifactID, 1, 0) || (p.Kind != "Agent" && p.Kind != "SKILL") ||
		!validConfidence(p.Confidence) || len(p.EvidenceIDs) == 0 {
		return invalidDTO("artifact profile", p.ArtifactID)
	}
	for _, set := range [][]string{p.Entries, p.Languages, p.Permissions, p.Tools, p.Endpoints, p.Dependencies, p.EvidenceIDs} {
		if err := validateStringSet(set, false); err != nil {
			return invalidDTO("artifact profile collection", p.ArtifactID)
		}
	}
	return nil
}

func validateNode(n contract.Node) error {
	if !nodeIDPattern.MatchString(n.ID) || !validText(n.JobID, 1, 0) ||
		!validText(n.Type, 1, 80) || !validText(n.CanonicalKey, 1, 2048) ||
		!validText(n.Producer, 1, 0) || !validText(n.ProducerVersion, 1, 0) {
		return invalidDTO("node", n.ID)
	}
	if err := validateRequiredRawObject(n.Properties); err != nil {
		return invalidDTOWithCause("node properties", n.ID, err)
	}
	return nil
}

func validateRelation(r contract.Relation) error {
	if !relationIDPattern.MatchString(r.ID) || !validText(r.JobID, 1, 0) ||
		!validText(r.Type, 1, 80) || !nodeIDPattern.MatchString(r.FromNode) ||
		!nodeIDPattern.MatchString(r.ToNode) || !validText(r.RelationKey, 1, 2048) ||
		!validText(r.Producer, 1, 0) || !validText(r.ProducerVersion, 1, 0) {
		return invalidDTO("relation", r.ID)
	}
	if err := validateRequiredRawObject(r.Properties); err != nil {
		return invalidDTOWithCause("relation properties", r.ID, err)
	}
	return nil
}

func validateProvenance(p Provenance) error {
	if p.Tool != nil && !validText(p.Tool.Version, 1, 128) {
		return invalidDTO("tool provenance", "")
	}
	p = p.normalized()
	if !validDigest(p.SemanticConfigDigest) || !validDigest(p.Ruleset.Digest) ||
		len(p.Ruleset.Packs) == 0 || !validText(p.Parser.Language, 1, 0) ||
		!validText(p.Parser.Implementation, 1, 0) || !validText(p.Parser.Version, 1, 0) ||
		!validDigest(p.Parser.GrammarDigest) || (!p.Dataset.Unavailable && (!validText(p.Dataset.DatasetID, 1, 0) || !validText(p.Dataset.SchemaVersion, 1, 0) || !validDigest(p.Dataset.Digest))) || (p.Dataset.Unavailable && (p.Dataset.DatasetID != "" || p.Dataset.Digest != "" || p.Dataset.SchemaVersion != "" || len(p.Dataset.Ecosystems) != 0)) {
		return invalidDTO("provenance", "")
	}
	seenCapabilityIDs := map[string]struct{}{}
	for _, c := range p.Capabilities {
		if !validText(c.ID, 1, 0) || !validText(c.Version, 1, 0) ||
			!validText(c.APIVersion, 1, 0) || !validDigest(c.ConfigSchemaDigest) {
			return invalidDTO("capability provenance", c.ID)
		}
		if _, exists := seenCapabilityIDs[c.ID]; exists {
			return resultError(common.ErrorReportSchemaInvalid, "capability provenance id is not unique", map[string]any{"capability_id": c.ID})
		}
		seenCapabilityIDs[c.ID] = struct{}{}
	}
	for _, pack := range p.Ruleset.Packs {
		if !validText(pack.PackID, 1, 0) || !validText(pack.Version, 1, 64) ||
			(pack.SourceKind != "default" && pack.SourceKind != "config" && pack.SourceKind != "cli") ||
			pack.SchemaVersion != "rule-pack/v1" || !validText(pack.EngineRange, 1, 128) ||
			!validDigest(pack.Digest) || len(pack.Rules) == 0 {
			return invalidDTO("rule pack provenance", pack.PackID)
		}
		seenRules := map[string]struct{}{}
		for _, rule := range pack.Rules {
			for i, kind := range rule.CaseOutputKinds {
				if (kind != "finding" && kind != "preview") || kind == rule.OutputKind {
					return invalidDTO("case output kinds", rule.RuleID)
				}
				for _, earlier := range rule.CaseOutputKinds[:i] {
					if earlier == kind {
						return invalidDTO("duplicate case output kind", rule.RuleID)
					}
				}
			}
			key := rule.RuleID + "\x00" + rule.Version
			if !ruleIDPattern.MatchString(rule.RuleID) || !validText(rule.Version, 1, 64) ||
				!rulePathPattern.MatchString(rule.SourcePath) || !validDigest(rule.Digest) ||
				(rule.OutputKind != "finding" && rule.OutputKind != "preview") {
				return invalidDTO("rule provenance", rule.RuleID)
			}
			if _, exists := seenRules[key]; exists {
				return resultError(common.ErrorReportSchemaInvalid, "rule provenance identity is not unique", map[string]any{"rule_id": rule.RuleID})
			}
			seenRules[key] = struct{}{}
		}
	}
	if err := validateStringSet(p.Dataset.Ecosystems, false); err != nil {
		return invalidDTO("dataset ecosystems", p.Dataset.DatasetID)
	}
	for _, ecosystem := range p.Dataset.Ecosystems {
		if ecosystem != "PyPI" && ecosystem != "npm" {
			return invalidDTO("dataset ecosystem", ecosystem)
		}
	}
	if p.AI != nil {
		if p.AI.CapabilityIDs != nil {
			if err := validateStringSet(p.AI.CapabilityIDs, false); err != nil {
				return invalidDTO("ai provenance capability ids", "")
			}
			for _, capabilityID := range p.AI.CapabilityIDs {
				if _, ok := seenCapabilityIDs[capabilityID]; !ok {
					return invalidDTO("ai provenance capability ids", capabilityID)
				}
			}
		}
		if p.AI.Enabled {
			if !validText(p.AI.Provider, 1, 100) || !validText(p.AI.Model, 1, 200) ||
				!validText(p.AI.PromptTemplateVersion, 1, 64) {
				return invalidDTO("ai provenance", "")
			}
		}
	}
	return nil
}

func validateJobReport(job JobReport) error {
	if !validText(job.ID, 1, 0) ||
		(job.Status != contract.JobSucceeded && job.Status != contract.JobPartial) ||
		!validScanObject(job.ScanObject) || !validDigest(job.InputDigest) || !validText(job.Platform, 1, 0) {
		return invalidDTO("report job", job.ID)
	}
	if job.ArtifactType != "" && !job.ArtifactType.Valid() {
		return invalidDTO("report artifact type", job.ID)
	}
	for _, value := range []string{job.StartedAt, job.CompletedAt} {
		if value == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, value); err != nil {
			return invalidDTOWithCause("report timestamp", job.ID, err)
		}
	}
	return nil
}

func validateStringSet(values []string, requireNonEmpty bool) error {
	if values == nil {
		return fmt.Errorf("collection is nil")
	}
	if requireNonEmpty && len(values) == 0 {
		return fmt.Errorf("collection is empty")
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !validText(value, 1, 0) {
			return fmt.Errorf("collection contains invalid string")
		}
		if _, ok := seen[value]; ok {
			return fmt.Errorf("collection contains duplicate")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validText(value string, min, max int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	length := utf8.RuneCountInString(value)
	return length >= min && (max == 0 || length <= max)
}

func validSeverity(value contract.Severity) bool {
	switch value {
	case contract.SeverityCritical, contract.SeverityHigh, contract.SeverityMedium, contract.SeverityLow, contract.SeverityUnknown:
		return true
	default:
		return false
	}
}

func validConfidence(value contract.Confidence) bool {
	switch value {
	case contract.ConfidenceHigh, contract.ConfidenceMedium, contract.ConfidenceLow:
		return true
	default:
		return false
	}
}

func validPhase(value contract.Phase) bool {
	switch value {
	case contract.PhaseInput, contract.PhaseProfile, contract.PhaseFacts, contract.PhaseRisk,
		contract.PhaseAI, contract.PhaseAggregate, contract.PhaseReport:
		return true
	default:
		return false
	}
}

func validateOptionalRawObject(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	return validateRequiredRawObject(raw)
}

func validateRequiredRawObject(raw json.RawMessage) error {
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return err
	}
	if _, ok := value.(map[string]any); !ok {
		return fmt.Errorf("json value is not an object")
	}
	return nil
}

func decodeStrictJSON(data []byte) (any, error) {
	if len(data) == 0 || !utf8.Valid(data) {
		return nil, fmt.Errorf("json is empty or invalid utf-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := readStrictJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if token, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("json has trailing token %v", token)
		}
		return nil, err
	}
	return value, nil
}

func readStrictJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("object key is not a string")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate object key %q", key)
			}
			value, err := readStrictJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return nil, fmt.Errorf("object is not closed")
		}
		return object, nil
	case '[':
		array := []any{}
		for decoder.More() {
			value, err := readStrictJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return nil, fmt.Errorf("array is not closed")
		}
		return array, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func invalidDTO(kind, id string) error {
	details := map[string]any{"kind": kind}
	if id != "" {
		details["id"] = id
	}
	return resultError(common.ErrorReportSchemaInvalid, kind+" does not satisfy contract", details)
}

func invalidDTOWithCause(kind, id string, cause error) error {
	details := map[string]any{"kind": kind}
	if id != "" {
		details["id"] = id
	}
	return common.NewError(common.ErrorReportSchemaInvalid, kind+" does not satisfy contract", details, cause)
}
