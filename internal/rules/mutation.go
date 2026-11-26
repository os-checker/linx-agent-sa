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

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrMutationAssembly = errors.New("rules: mutation batch assembly failed")

const (
	MutationOperationFinding    = "put_finding"
	MutationOperationPreview    = "put_preview"
	MutationOperationDiagnostic = "put_diagnostic"
)

type RuleMutationInput struct {
	JobID       string
	RuleSet     FrozenRuleSet
	Findings    []contract.Finding
	Previews    []Preview
	Diagnostics []contract.Diagnostic
}

type mutationEntry struct {
	kind    string
	id      string
	payload []byte
}

func BuildRuleResultMutationBatch(input RuleMutationInput) (contract.MutationBatch, error) {
	if strings.TrimSpace(input.JobID) == "" {
		return contract.MutationBatch{}, fmt.Errorf("%w: job_id is empty", ErrMutationAssembly)
	}
	if err := input.RuleSet.Validate(); err != nil {
		return contract.MutationBatch{}, fmt.Errorf("%w: %v", ErrMutationAssembly, err)
	}

	entries := make(map[string]mutationEntry, len(input.Findings)+len(input.Previews)+len(input.Diagnostics))
	for _, finding := range input.Findings {
		if err := validateFindingPayload(finding); err != nil {
			return contract.MutationBatch{}, fmt.Errorf("%w: finding: %v", ErrMutationAssembly, err)
		}
		if err := addMutationEntry(entries, MutationOperationFinding, finding.ID, finding); err != nil {
			return contract.MutationBatch{}, err
		}
	}
	for _, preview := range input.Previews {
		if err := validatePreviewPayload(preview); err != nil {
			return contract.MutationBatch{}, fmt.Errorf("%w: preview: %v", ErrMutationAssembly, err)
		}
		if err := addMutationEntry(entries, MutationOperationPreview, preview.ID, preview); err != nil {
			return contract.MutationBatch{}, err
		}
	}

	diagnosticsByID := make(map[string]contract.Diagnostic, len(input.Diagnostics))
	for _, diagnostic := range input.Diagnostics {
		normalized, err := normalizeDiagnosticPayload(diagnostic)
		if err != nil {
			return contract.MutationBatch{}, fmt.Errorf("%w: diagnostic: %v", ErrMutationAssembly, err)
		}
		if previous, exists := diagnosticsByID[normalized.ID]; exists {
			if !sameDiagnosticPayload(previous, normalized) {
				return contract.MutationBatch{}, fmt.Errorf("%w: conflicting %s %s", ErrMutationAssembly, MutationOperationDiagnostic, normalized.ID)
			}
			continue
		}
		diagnosticsByID[normalized.ID] = normalized
		if err := addMutationEntry(entries, MutationOperationDiagnostic, normalized.ID, normalized); err != nil {
			return contract.MutationBatch{}, err
		}
	}
	diagnostics := make([]contract.Diagnostic, 0, len(diagnosticsByID))
	for _, diagnostic := range diagnosticsByID {
		diagnostics = append(diagnostics, diagnostic)
	}
	sort.Slice(diagnostics, func(i, j int) bool { return diagnostics[i].ID < diagnostics[j].ID })

	ordered := make([]mutationEntry, 0, len(entries))
	for _, entry := range entries {
		ordered = append(ordered, entry)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].kind != ordered[j].kind {
			return ordered[i].kind < ordered[j].kind
		}
		return ordered[i].id < ordered[j].id
	})

	operations := make([]contract.MutationOperation, 0, len(ordered))
	for _, entry := range ordered {
		operations = append(operations, contract.MutationOperation{Kind: entry.kind, Payload: entry.payload})
	}
	if operations == nil {
		operations = []contract.MutationOperation{}
	}
	if diagnostics == nil {
		diagnostics = []contract.Diagnostic{}
	}
	return contract.MutationBatch{
		Producer:        EngineProducer,
		ProducerVersion: "v1",
		SchemaVersion:   contract.MutationSchemaVersion,
		Operations:      operations,
		Diagnostics:     diagnostics,
	}, nil
}

func BuildMutationBatch(jobID string, ruleSet FrozenRuleSet, findings []contract.Finding, previews []Preview, diagnostics []contract.Diagnostic) (contract.MutationBatch, error) {
	return BuildRuleResultMutationBatch(RuleMutationInput{
		JobID: jobID, RuleSet: ruleSet, Findings: findings, Previews: previews, Diagnostics: diagnostics,
	})
}

func addMutationEntry(entries map[string]mutationEntry, kind, id string, payload any) error {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: encode %s %s: %v", ErrMutationAssembly, kind, id, err)
	}
	key := kind + "\x00" + id
	previous, exists := entries[key]
	if !exists {
		entries[key] = mutationEntry{kind: kind, id: id, payload: encoded}
		return nil
	}
	if string(previous.payload) != string(encoded) {
		return fmt.Errorf("%w: conflicting %s %s", ErrMutationAssembly, kind, id)
	}
	return nil
}

func sameDiagnosticPayload(left, right contract.Diagnostic) bool {
	return left.ID == right.ID &&
		left.Code == right.Code &&
		left.Level == right.Level &&
		left.Phase == right.Phase &&
		left.SubjectID == right.SubjectID &&
		left.Message == right.Message &&
		left.Producer == right.Producer &&
		string(left.Details) == string(right.Details)
}

func validateFindingPayload(finding contract.Finding) error {
	if !validStableID(finding.ID, "finding:") || strings.TrimSpace(finding.RuleID) == "" ||
		strings.TrimSpace(finding.RuleVersion) == "" || strings.TrimSpace(finding.RulePackID) == "" ||
		strings.TrimSpace(finding.RulePackVersion) == "" || strings.TrimSpace(finding.SubjectID) == "" {
		return fmt.Errorf("invalid identity")
	}
	if len(finding.RulePackDigest) != 64 || !isHex(finding.RulePackDigest) {
		return fmt.Errorf("invalid rule pack digest")
	}
	if strings.TrimSpace(finding.Title) == "" || strings.TrimSpace(finding.Category) == "" || strings.TrimSpace(finding.Remediation) == "" {
		return fmt.Errorf("required text is empty")
	}
	if _, err := validateSeverity(finding.Severity); err != nil {
		return err
	}
	if _, err := validateConfidence(finding.Confidence); err != nil {
		return err
	}
	if finding.Origin != "rule" || finding.Status != RuleStatusFormal {
		return fmt.Errorf("invalid finding provenance")
	}
	if err := validateEvidenceIDs(finding.EvidenceIDs); err != nil {
		return err
	}
	return nil
}

func validatePreviewPayload(preview Preview) error {
	if !validStableID(preview.ID, "preview:") || strings.TrimSpace(preview.RuleID) == "" ||
		strings.TrimSpace(preview.RuleVersion) == "" || strings.TrimSpace(preview.RulePackID) == "" ||
		strings.TrimSpace(preview.RulePackVersion) == "" || !validStableID(preview.RulePackDigest, "") ||
		strings.TrimSpace(preview.SubjectID) == "" {
		return fmt.Errorf("invalid identity")
	}
	if len(preview.RulePackDigest) != 64 || !isHex(preview.RulePackDigest) {
		return fmt.Errorf("invalid rule pack digest")
	}
	if err := validatePreviewText("title", preview.Title, 200, true); err != nil {
		return err
	}
	if err := validatePreviewText("category", preview.Category, 80, true); err != nil {
		return err
	}
	if err := validatePreviewText("description", preview.Description, 4000, false); err != nil {
		return err
	}
	if _, err := validateConfidence(preview.Confidence); err != nil {
		return err
	}
	if preview.Origin != "rule" {
		return fmt.Errorf("invalid preview provenance")
	}
	return validateEvidenceIDs(preview.EvidenceIDs)
}

func validateEvidenceIDs(ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("evidence is empty")
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !validStableID(id, "evidence:") {
			return fmt.Errorf("invalid evidence id %q", id)
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("duplicate evidence id %q", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func normalizeDiagnosticPayload(diagnostic contract.Diagnostic) (contract.Diagnostic, error) {
	request := DiagnosticRequest{
		Code: diagnostic.Code, Level: diagnostic.Level, Phase: diagnostic.Phase,
		SubjectID: diagnostic.SubjectID, Message: diagnostic.Message, Details: diagnostic.Details,
	}
	expected, err := BuildDiagnostic(request)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	if diagnostic.ID != expected.ID || diagnostic.Producer != EngineProducer {
		return contract.Diagnostic{}, fmt.Errorf("unstable diagnostic identity")
	}
	return expected, nil
}
