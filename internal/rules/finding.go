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
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrFindingGeneration = fmt.Errorf("rules: finding generation failed")

func GenerateFinding(rule Rule, ruleSet FrozenRuleSet, candidate Candidate, evidence []ResultEvidence, severity contract.Severity, confidence contract.Confidence) (contract.Finding, error) {
	if rule.OutputKind != OutputKindFinding || rule.Status != RuleStatusFormal {
		return contract.Finding{}, fmt.Errorf("%w: rule is not a formal finding rule", ErrFindingGeneration)
	}
	if err := rule.Validate(); err != nil {
		return contract.Finding{}, fmt.Errorf("%w: invalid rule: %v", ErrFindingGeneration, err)
	}
	if err := candidate.Validate(); err != nil {
		return contract.Finding{}, fmt.Errorf("%w: %v", ErrFindingGeneration, err)
	}
	if _, err := validateSeverity(severity); err != nil {
		return contract.Finding{}, fmt.Errorf("%w: %v", ErrFindingGeneration, err)
	}
	if _, err := validateConfidence(confidence); err != nil {
		return contract.Finding{}, fmt.Errorf("%w: %v", ErrFindingGeneration, err)
	}
	evidenceIDs, err := findingEvidenceIDs(evidence)
	if err != nil {
		return contract.Finding{}, fmt.Errorf("%w: %v", ErrFindingGeneration, err)
	}
	if err := ruleSet.Validate(); err != nil {
		return contract.Finding{}, fmt.Errorf("%w: %v", ErrFindingGeneration, err)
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
	findingID, err := common.StableID("finding", identity)
	if err != nil {
		return contract.Finding{}, fmt.Errorf("%w: stable id: %v", ErrFindingGeneration, err)
	}

	return contract.Finding{
		ID: findingID, RuleID: rule.ID, RuleVersion: rule.Version,
		RulePackID: ruleSet.PackID, RulePackVersion: ruleSet.Version, RulePackDigest: ruleSet.Digest,
		Title: rule.Title, Category: rule.Category, Severity: severity, Confidence: confidence,
		SubjectID: candidate.SubjectID, EvidenceIDs: evidenceIDs, Remediation: rule.Remediation,
		Origin: "rule", Status: RuleStatusFormal,
	}, nil
}

func BuildFinding(rule Rule, ruleSet FrozenRuleSet, candidate Candidate, evidence []ResultEvidence, severity contract.Severity, confidence contract.Confidence) (contract.Finding, error) {
	return GenerateFinding(rule, ruleSet, candidate, evidence, severity, confidence)
}

func findingEvidenceIDs(evidence []ResultEvidence) ([]string, error) {
	if len(evidence) == 0 {
		return nil, fmt.Errorf("evidence is empty")
	}
	ids := make([]string, 0, len(evidence))
	seen := make(map[string]struct{}, len(evidence))
	for _, item := range evidence {
		if strings.TrimSpace(item.ID) == "" {
			return nil, fmt.Errorf("evidence id is empty")
		}
		if strings.TrimSpace(item.Role) == "" {
			return nil, fmt.Errorf("evidence %q role is empty", item.ID)
		}
		if _, exists := seen[item.ID]; exists {
			return nil, fmt.Errorf("duplicate evidence %q", item.ID)
		}
		seen[item.ID] = struct{}{}
		ids = append(ids, item.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

func DeduplicateRuleResults(results []RuleResult) ([]RuleResult, error) {
	ordered := StableResults(results)
	unique := make([]RuleResult, 0, len(ordered))
	byKey := make(map[string]RuleResult, len(ordered))
	for _, result := range ordered {
		if err := result.Validate(); err != nil {
			return nil, err
		}
		key := result.RuleID + "\x00" + result.RuleVersion + "\x00" + result.CandidateID
		previous, exists := byKey[key]
		if !exists {
			byKey[key] = result
			unique = append(unique, result)
			continue
		}
		if !sameRuleResult(previous, result) {
			return nil, fmt.Errorf("%w: conflicting result %s", ErrFindingGeneration, key)
		}
	}
	return unique, nil
}

func sameRuleResult(left, right RuleResult) bool {
	if left.RuleID != right.RuleID || left.RuleVersion != right.RuleVersion || left.CandidateID != right.CandidateID || left.SubjectID != right.SubjectID || left.CaseID != right.CaseID || left.OutputKind != right.OutputKind || left.Severity != right.Severity || left.Confidence != right.Confidence || left.Matched != right.Matched || len(left.Evidence) != len(right.Evidence) {
		return false
	}
	for i := range left.Evidence {
		if left.Evidence[i] != right.Evidence[i] {
			return false
		}
	}
	return true
}
