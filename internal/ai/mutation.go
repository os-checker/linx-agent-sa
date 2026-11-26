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

func BuildMutationBatch(descriptor contract.CapabilityDescriptor, insights []contract.AIInsight, diagnostics []contract.Diagnostic) (contract.MutationBatch, error) {
	if descriptor.ID == "" || descriptor.Version == "" || descriptor.Phase != contract.PhaseAI {
		return contract.MutationBatch{}, moduleError(common.ErrorStoreSchemaInvalid, "AI capability descriptor is invalid", nil, nil)
	}
	insights = append([]contract.AIInsight{}, insights...)
	diagnostics = append([]contract.Diagnostic{}, diagnostics...)
	sort.Slice(insights, func(i, j int) bool { return insights[i].ID < insights[j].ID })
	sort.Slice(diagnostics, func(i, j int) bool { return diagnostics[i].ID < diagnostics[j].ID })
	if len(insights) > contract.MaxMutationOperations || len(diagnostics) > contract.MaxMutationDiagnostics {
		return contract.MutationBatch{}, moduleError(common.ErrorStoreSchemaInvalid, "AI mutation batch exceeds its item limit", nil, nil)
	}
	operations := make([]contract.MutationOperation, 0, len(insights))
	lastID := ""
	for _, insight := range insights {
		if insight.ID == lastID {
			continue
		}
		payload, err := common.CanonicalJSON(insight)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		operations = append(operations, contract.MutationOperation{Kind: "put_ai_insight", Payload: payload})
		lastID = insight.ID
	}
	filteredDiagnostics := make([]contract.Diagnostic, 0, len(diagnostics))
	lastID = ""
	for _, diagnostic := range diagnostics {
		if diagnostic.ID == lastID {
			continue
		}
		filteredDiagnostics = append(filteredDiagnostics, diagnostic)
		lastID = diagnostic.ID
	}
	return contract.MutationBatch{
		Producer: descriptor.ID, ProducerVersion: descriptor.Version,
		SchemaVersion: contract.MutationSchemaVersion,
		Operations:    operations, Diagnostics: filteredDiagnostics,
	}, nil
}
