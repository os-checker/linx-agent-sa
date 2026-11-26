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

package v1

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

// AIFindingSource validates the source-specific formal result contract. Rule
// identities are deliberately absent: a model is not a deterministic rule pack.
func AIFindingSource(f Finding) (AIFindingMetadata, error) {
	var envelope struct {
		AI AIFindingMetadata `json:"ai"`
	}
	if err := json.Unmarshal(f.Details, &envelope); err != nil {
		return envelope.AI, err
	}
	a := envelope.AI
	if f.Origin != "ai" || f.Status != "formal" || f.RuleID != "" || f.RuleVersion != "" || f.RulePackID != "" || f.RulePackVersion != "" || f.RulePackDigest != "" ||
		a.Producer != "ai.auditor" || a.ProducerVersion == "" || a.Provider != "openai-compatible" || a.Model == "" || a.PromptTemplateVersion != "m-ai.skill/v1" ||
		(a.Verdict != "TRUE_POSITIVE" && a.Verdict != "CONTEXTUAL_RISK") || a.Analysis == "" || len(a.Analysis) > 16000 || !AIHexDigest(a.RequestDigest) || !AIHexDigest(a.ResponseDigest) || !SkillAICategory(f.Category) || f.Severity == SeverityUnknown {
		return a, fmt.Errorf("invalid AI finding source")
	}
	return a, nil
}

func AIHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func SkillAICategory(s string) bool {
	switch s {
	case "prompt.injection", "tool.dangerous-call", "network.abnormal-egress", "sensitive.egress.local", "secret.embedded", "permission.overbroad":
		return true
	}
	return false
}

// AIFindingIdentity is shared by the producer, committer, store and frozen reader.
func AIFindingIdentity(f Finding) (string, error) {
	if _, err := AIFindingSource(f); err != nil {
		return "", err
	}
	f.ID = ""
	f.EvidenceIDs = append([]string{}, f.EvidenceIDs...)
	sort.Strings(f.EvidenceIDs)
	return common.StableID("finding", f)
}
