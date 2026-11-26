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
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func NormalizeResponse(schema *common.SchemaValidator, response contract.AIResponse, cfg Config, unit RequestUnit) (contract.AIResponse, error) {
	if unit.Skill != nil {
		return normalizeSkillResponse(schema, response, cfg, unit)
	}
	if response.Insights == nil {
		response.Insights = []contract.AIResponseInsight{}
	}
	if response.SchemaVersion != ResponseSchemaVersion || response.Provider != cfg.Provider || response.Model != cfg.Model {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response identity differs from the request", nil, nil)
	}
	allowedEvidence := make(map[string]struct{}, len(unit.Profile.Evidence))
	for _, evidence := range unit.Profile.Evidence {
		allowedEvidence[evidence.ID] = struct{}{}
	}
	seen := map[string]struct{}{}
	category := ""
	evidenceIDs := []string{}
	for _, finding := range unit.Profile.Findings {
		if category == "" {
			category = finding.Category
		} else if finding.Category != category {
			return contract.AIResponse{}, moduleError(common.ErrorAIInputRejected, "AI request unit contains multiple finding categories", nil, nil)
		}
		evidenceIDs = append(evidenceIDs, finding.EvidenceIDs...)
	}
	evidenceIDs = stableUnique(evidenceIDs)
	if len(response.Insights) != 1 || category == "" || len(evidenceIDs) == 0 {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response must contain one suggestion for a categorized request", nil, nil)
	}
	for i := range response.Insights {
		insight := &response.Insights[i]
		// Category and references are request metadata, not model-authored fields.
		insight.Category = category
		insight.SubjectID = unit.SubjectID
		insight.EvidenceIDs = append([]string{}, evidenceIDs...)
		var err error
		if insight.Title, err = sanitizeModelText("title", insight.Title, false); err != nil {
			return contract.AIResponse{}, err
		}
		if insight.Category, err = sanitizeModelText("category", insight.Category, false); err != nil {
			return contract.AIResponse{}, err
		}
		if insight.Analysis, err = sanitizeModelText("analysis", insight.Analysis, false); err != nil {
			return contract.AIResponse{}, err
		}
		if insight.Remediation, err = sanitizeModelText("remediation", insight.Remediation, true); err != nil {
			return contract.AIResponse{}, err
		}
		ids := stableUnique(insight.EvidenceIDs)
		if len(ids) != len(insight.EvidenceIDs) || len(ids) == 0 {
			return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response evidence references are empty or duplicated", nil, nil)
		}
		for _, id := range ids {
			if _, exists := allowedEvidence[id]; !exists {
				return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response references evidence outside the request", nil, nil)
			}
		}
		insight.EvidenceIDs = ids
		keyBytes, err := common.CanonicalJSON([]any{insight.SubjectID, insight.EvidenceIDs})
		if err != nil {
			return contract.AIResponse{}, err
		}
		key := string(keyBytes)
		if _, exists := seen[key]; exists {
			return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response contains duplicate insight identities", nil, nil)
		}
		seen[key] = struct{}{}
	}
	sort.Slice(response.Insights, func(i, j int) bool {
		a, _ := common.CanonicalJSON(response.Insights[i])
		b, _ := common.CanonicalJSON(response.Insights[j])
		return string(a) < string(b)
	})
	if err := validateResponseSchema(schema, response); err != nil {
		return contract.AIResponse{}, err
	}
	return response, nil
}

func sanitizeModelText(field, value string, allowEmpty bool) (string, error) {
	value = strings.TrimSpace(value)
	if (!allowEmpty && value == "") || !utf8.ValidString(value) {
		return "", moduleError(common.ErrorAIOutputRejected, "AI response contains invalid text", nil, map[string]any{"field": field})
	}
	safe, report, err := common.RedactFields(map[string]any{field: value})
	if err != nil || report.RejectedFields != 0 {
		return "", moduleError(common.ErrorAIOutputRejected, "AI response text cannot be safely redacted", err, map[string]any{"field": field})
	}
	switch redacted := safe[field].(type) {
	case string:
		return redacted, nil
	case common.RedactedValue:
		if redacted.Preview != "" {
			return redacted.Preview, nil
		}
	case map[string]any:
		preview, ok := redacted["preview"].(string)
		if ok && preview != "" {
			return preview, nil
		}
	}
	return "", moduleError(common.ErrorAIOutputRejected, "AI response text redaction has an invalid shape", nil, map[string]any{"field": field})
}
