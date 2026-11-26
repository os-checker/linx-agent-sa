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
	"bytes"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func BuildRequest(unit RequestUnit, cfg Config) (contract.AIRequest, error) {
	if unit.Skill != nil {
		return buildSkillRequest(unit, cfg)
	}
	if !cfg.Enabled || unit.ID == "" || unit.Profile.RequestID != unit.ID || unit.SubjectID == "" ||
		unit.Profile.Subject.ID != unit.SubjectID || unit.Profile.ArtifactID != unit.ArtifactID ||
		unit.Profile.Provider != cfg.Provider || unit.Profile.Model != cfg.Model {
		return contract.AIRequest{}, moduleError(common.ErrorAIInputRejected, "AI request unit is invalid", nil, nil)
	}
	if err := validateInputProfile(unit.Profile); err != nil {
		return contract.AIRequest{}, err
	}
	canonical, err := canonicalPrivacyGate(unit.Profile)
	if err != nil {
		return contract.AIRequest{}, err
	}
	if len(unit.InputJSON) != 0 && !bytes.Equal(unit.InputJSON, canonical) {
		return contract.AIRequest{}, moduleError(common.ErrorAIInputRejected, "AI request task input differs from its frozen profile", nil, nil)
	}
	if utf8.RuneCount(canonical) > cfg.Budget.MaxInputChars {
		return contract.AIRequest{}, moduleError(common.ErrorAIBudgetExceeded, "AI request exceeds max_input_chars", nil, map[string]any{"max_input_chars": cfg.Budget.MaxInputChars})
	}
	request := contract.AIRequest{SchemaVersion: RequestSchemaVersion, Model: cfg.Model, System: SystemPrompt, Input: canonical}
	return request, nil
}
func validateInputProfile(profile InputProfile) error {
	if profile.ProfileVersion != InputProfileVersion || profile.RequestID == "" || profile.ArtifactID == "" || profile.Subject.ID == "" || profile.Subject.Type == "" || profile.Facts == nil || profile.Findings == nil || profile.Evidence == nil {
		return moduleError(common.ErrorAIInputRejected, "AI input profile is incomplete", nil, nil)
	}
	if _, err := projectProperties(contract.Node{Type: profile.Subject.Type, Properties: profile.Subject.Properties}); err != nil {
		return err
	}
	evidenceIDs := make([]string, 0, len(profile.Evidence))
	evidenceSet := make(map[string]struct{}, len(profile.Evidence))
	last := ""
	for _, item := range profile.Evidence {
		if item.ID == "" || item.ID <= last || item.ArtifactID != profile.ArtifactID || item.SourceNodeID == "" {
			return moduleError(common.ErrorAIInputRejected, "AI input evidence order or ownership is invalid", nil, nil)
		}
		last = item.ID
		evidenceSet[item.ID] = struct{}{}
		evidenceIDs = append(evidenceIDs, item.ID)
	}
	findingIDs := make([]string, 0, len(profile.Findings))
	last = ""
	for _, finding := range profile.Findings {
		if finding.ID == "" || finding.ID <= last || finding.SubjectID != profile.Subject.ID || len(finding.EvidenceIDs) == 0 || !equalStrings(finding.EvidenceIDs, stableUnique(finding.EvidenceIDs)) {
			return moduleError(common.ErrorAIInputRejected, "AI input finding order or closure is invalid", nil, nil)
		}
		for _, evidenceID := range finding.EvidenceIDs {
			if _, exists := evidenceSet[evidenceID]; !exists {
				return moduleError(common.ErrorAIInputRejected, "AI input finding has a dangling evidence reference", nil, nil)
			}
		}
		last = finding.ID
		findingIDs = append(findingIDs, finding.ID)
	}
	last = ""
	for _, fact := range profile.Facts {
		if fact.ID == "" || fact.ID <= last || fact.Type == "" {
			return moduleError(common.ErrorAIInputRejected, "AI input fact order is invalid", nil, nil)
		}
		if _, err := projectProperties(contract.Node{Type: fact.Type, Properties: fact.Properties}); err != nil {
			return err
		}
		last = fact.ID
	}
	expected, err := common.StableID("ai-request", map[string]any{
		"profile_version": InputProfileVersion, "artifact_id": profile.ArtifactID,
		"subject_id": profile.Subject.ID, "finding_ids": findingIDs, "evidence_ids": evidenceIDs,
	})
	if err != nil {
		return err
	}
	if expected != profile.RequestID {
		return moduleError(common.ErrorAIInputRejected, "AI input request identity is invalid", nil, nil)
	}
	return nil
}
