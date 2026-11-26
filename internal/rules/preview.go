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
	"fmt"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrPreviewGeneration = fmt.Errorf("rules: preview generation failed")

type Preview struct {
	ID              string              `json:"id"`
	RuleID          string              `json:"rule_id"`
	RuleVersion     string              `json:"rule_version"`
	RulePackID      string              `json:"rule_pack_id"`
	RulePackVersion string              `json:"rule_pack_version"`
	RulePackDigest  string              `json:"rule_pack_digest"`
	Title           string              `json:"title"`
	Category        string              `json:"category"`
	Confidence      contract.Confidence `json:"confidence"`
	SubjectID       string              `json:"subject_id"`
	EvidenceIDs     []string            `json:"evidence_ids"`
	Description     string              `json:"description"`
	Origin          string              `json:"origin"`
}

func GeneratePreview(rule Rule, ruleSet FrozenRuleSet, candidate Candidate, evidence []ResultEvidence, confidence contract.Confidence, description string) (Preview, error) {
	if rule.OutputKind != OutputKindPreview || rule.Status != RuleStatusFormal {
		return Preview{}, fmt.Errorf("%w: rule is not a preview rule", ErrPreviewGeneration)
	}
	if err := rule.Validate(); err != nil {
		return Preview{}, fmt.Errorf("%w: invalid rule: %v", ErrPreviewGeneration, err)
	}
	if err := candidate.Validate(); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	if _, err := validateConfidence(confidence); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	if err := validatePreviewText("title", rule.Title, 200, true); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	if err := validatePreviewText("category", rule.Category, 80, true); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	if err := validatePreviewText("description", description, 4000, false); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	evidenceIDs, err := findingEvidenceIDs(evidence)
	if err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}
	if err := ruleSet.Validate(); err != nil {
		return Preview{}, fmt.Errorf("%w: %v", ErrPreviewGeneration, err)
	}

	identity := struct {
		PackID      string         `json:"rule_pack_id"`
		PackVersion string         `json:"rule_pack_version"`
		PackDigest  string         `json:"rule_pack_digest"`
		RuleID      string         `json:"rule_id"`
		RuleVersion string         `json:"rule_version"`
		SubjectID   string         `json:"subject_id"`
		EvidenceIDs []string       `json:"evidence_ids"`
		OutputKind  RuleOutputKind `json:"output_kind"`
	}{ruleSet.PackID, ruleSet.Version, ruleSet.Digest, rule.ID, rule.Version, candidate.SubjectID, evidenceIDs, rule.OutputKind}
	previewID, err := common.StableID("preview", identity)
	if err != nil {
		return Preview{}, fmt.Errorf("%w: stable id: %v", ErrPreviewGeneration, err)
	}

	return Preview{
		ID: previewID, RuleID: rule.ID, RuleVersion: rule.Version,
		RulePackID: ruleSet.PackID, RulePackVersion: ruleSet.Version, RulePackDigest: ruleSet.Digest,
		Title: rule.Title, Category: rule.Category, Confidence: confidence,
		SubjectID: candidate.SubjectID, EvidenceIDs: evidenceIDs,
		Description: description, Origin: "rule",
	}, nil
}

func BuildPreview(rule Rule, ruleSet FrozenRuleSet, candidate Candidate, evidence []ResultEvidence, confidence contract.Confidence, description string) (Preview, error) {
	return GeneratePreview(rule, ruleSet, candidate, evidence, confidence, description)
}

func validatePreviewText(label, value string, max int, required bool) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", label)
	}
	if required && strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is empty", label)
	}
	if utf8.RuneCountInString(value) > max {
		return fmt.Errorf("%s exceeds %d characters", label, max)
	}
	return nil
}

func DeduplicatePreviewResults(results []RuleResult) ([]RuleResult, error) {
	for _, result := range results {
		if result.OutputKind != OutputKindPreview {
			return nil, fmt.Errorf("%w: non-preview result supplied", ErrPreviewGeneration)
		}
	}
	return DeduplicateRuleResults(results)
}
