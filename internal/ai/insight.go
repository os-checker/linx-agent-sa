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

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func MaterializeInsights(schema *common.SchemaValidator, response contract.AIResponse) ([]contract.AIInsight, string, error) {
	responseDigest, err := common.CanonicalDigest(response)
	if err != nil {
		return nil, "", err
	}
	out := make([]contract.AIInsight, 0, len(response.Insights))
	byID := map[string]contract.AIInsight{}
	for _, source := range response.Insights {
		id, err := common.StableID("ai-insight", map[string]any{
			"provider": response.Provider, "model": response.Model,
			"prompt_template_version": PromptTemplateVersion,
			"subject_id":              source.SubjectID, "evidence_ids": source.EvidenceIDs,
			"response_digest": responseDigest,
		})
		if err != nil {
			return nil, "", err
		}
		insight := contract.AIInsight{
			ID: id, Title: source.Title, Category: source.Category,
			SuggestedSeverity: source.SuggestedSeverity, Confidence: source.Confidence,
			SubjectID: source.SubjectID, EvidenceIDs: append([]string{}, source.EvidenceIDs...),
			Analysis: source.Analysis, Remediation: source.Remediation,
			Provider: response.Provider, Model: response.Model,
			PromptTemplateVersion: PromptTemplateVersion, ResponseDigest: responseDigest,
		}
		if result := schema.Validate(common.SchemaAIInsight, insight); !result.Valid {
			return nil, "", moduleError(common.ErrorAISchemaInvalid, "AI insight failed schema validation", nil, map[string]any{"issue_count": len(result.Issues)})
		}
		if existing, exists := byID[id]; exists {
			a, _ := common.CanonicalJSON(existing)
			b, _ := common.CanonicalJSON(insight)
			if string(a) != string(b) {
				return nil, "", moduleError(common.ErrorStoreIDConflict, "AI insight stable ID content differs", nil, nil)
			}
			continue
		}
		byID[id] = insight
		out = append(out, insight)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, responseDigest, nil
}
