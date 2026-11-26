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

package core

import (
	"context"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func persistAIPhaseState(ctx context.Context, store JobStore, jobID string, plan ExecutionPlan, phases PhaseResult) error {
	if phases.AIProvenance == nil && len(phases.AIMetadata) == 0 {
		return nil
	}
	if phases.AIProvenance == nil {
		return coreError(common.ErrorStoreSchemaInvalid, "AI metadata has no provenance", nil)
	}
	provenance := *phases.AIProvenance
	provenance.CapabilityIDs = append([]string{}, provenance.CapabilityIDs...)
	sort.Strings(provenance.CapabilityIDs)
	expected := make([]string, 0)
	for _, descriptor := range plan.Capabilities {
		if descriptor.Phase == contract.PhaseAI {
			expected = append(expected, descriptor.ID)
		}
	}
	sort.Strings(expected)
	if !equalStringSlices(expected, provenance.CapabilityIDs) {
		return coreError(common.ErrorStoreSchemaInvalid, "AI provenance capability IDs differ from the frozen plan", nil)
	}
	if provenance.Enabled {
		if len(expected) == 0 || strings.TrimSpace(provenance.Provider) == "" || strings.TrimSpace(provenance.Model) == "" || strings.TrimSpace(provenance.PromptTemplateVersion) == "" {
			return coreError(common.ErrorStoreSchemaInvalid, "enabled AI provenance is incomplete", nil)
		}
	} else if provenance.Provider != "" || provenance.Model != "" || provenance.PromptTemplateVersion != "" || provenance.SkillPromptTemplateVersion != "" || provenance.ResponseCount != 0 {
		return coreError(common.ErrorStoreSchemaInvalid, "disabled AI provenance contains active fields", nil)
	}
	metadata := make([]RuntimeMetadata, len(phases.AIMetadata))
	seen := map[string]struct{}{}
	for i, item := range phases.AIMetadata {
		if strings.TrimSpace(item.Key) == "" || !item.Classification.Valid() || len(item.Value) == 0 {
			return coreError(common.ErrorStoreSchemaInvalid, "AI runtime metadata is invalid", nil)
		}
		if _, exists := seen[item.Key]; exists {
			return coreError(common.ErrorStoreSchemaInvalid, "AI runtime metadata contains duplicate keys", nil)
		}
		seen[item.Key] = struct{}{}
		canonical, err := common.CanonicalJSON(item.Value)
		if err != nil || string(canonical) != string(item.Value) || item.ValueDigest != common.SHA256Hex(canonical) {
			return coreError(common.ErrorStoreSchemaInvalid, "AI runtime metadata digest is invalid", err)
		}
		metadata[i] = item
		metadata[i].Value = append([]byte{}, item.Value...)
	}
	sort.Slice(metadata, func(i, j int) bool { return metadata[i].Key < metadata[j].Key })
	writer, ok := store.(AIStateStore)
	if !ok {
		return coreError(common.ErrorStoreSchemaInvalid, "JobStore cannot persist AI provenance", nil)
	}
	if err := writer.SaveAIState(ctx, jobID, provenance, metadata); err != nil {
		return normalizeError(err, common.ErrorStoreIO, "cannot persist AI provenance")
	}
	return nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
