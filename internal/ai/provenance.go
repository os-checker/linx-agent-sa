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
	"example.com/linx-agent-sa/internal/core"
)

func NewProvenance(cfg Config, descriptors []contract.CapabilityDescriptor) Provenance {
	ids := make([]string, 0)
	for _, descriptor := range descriptors {
		if descriptor.Phase == contract.PhaseAI {
			ids = append(ids, descriptor.ID)
		}
	}
	ids = stableUnique(ids)
	provenance := Provenance{Enabled: cfg.Enabled, ResponseCount: 0, CapabilityIDs: ids}
	if cfg.Enabled {
		provenance.Provider = cfg.Provider
		provenance.Model = cfg.Model
		provenance.PromptTemplateVersion = PromptTemplateVersion
	}
	return provenance
}

func (p Provenance) WithAcceptedResponse() Provenance {
	p.CapabilityIDs = append([]string{}, p.CapabilityIDs...)
	sort.Strings(p.CapabilityIDs)
	p.ResponseCount++
	return p
}

func TLSMetadata(verifyTLS bool) (core.RuntimeMetadata, error) {
	value, err := common.CanonicalJSON(map[string]any{"verification": map[bool]string{true: "enabled", false: "disabled"}[verifyTLS]})
	if err != nil {
		return core.RuntimeMetadata{}, err
	}
	return core.RuntimeMetadata{
		Key: "ai.tls_verification", Value: value,
		Classification: common.MetadataRuntime, ValueDigest: common.SHA256Hex(value),
	}, nil
}
