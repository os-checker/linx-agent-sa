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
	"encoding/json"

	"example.com/linx-agent-sa/internal/common"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// TaskExecutionResult separates a commit-ready batch from an AI capability
// failure. The outer error of DetailedCapability is reserved for context or
// consistency failures, so callers never infer commit behavior from error.
type TaskExecutionResult struct {
	Batch            contract.MutationBatch
	Failure          *CapabilityFailure
	ResponseAccepted bool
}

type DetailedCapability interface {
	ExecuteDetailed(context.Context, contract.ExecutionContext, contract.Task) (TaskExecutionResult, error)
}

type PhaseMaterialization struct {
	Executor       DetailedCapability
	Tasks          []contract.Task
	InitialBatches []contract.MutationBatch
	// Each failure belongs to the placeholder passed to MaterializePhase.
	// Its DiagnosticID must identify a Diagnostic in InitialBatches.
	Failures     []CapabilityFailure
	AIProvenance *AIPhaseProvenance
	AIMetadata   []RuntimeMetadata
}

type PhaseTaskMaterializer interface {
	MaterializePhase(context.Context, contract.ExecutionContext, contract.Task) (PhaseMaterialization, error)
}

type AIPhaseProvenance struct {
	Enabled                    bool
	Provider                   string
	Model                      string
	PromptTemplateVersion      string
	SkillPromptTemplateVersion string
	ResponseCount              uint64
	CapabilityIDs              []string
}

type RuntimeMetadata struct {
	Key            string
	Value          json.RawMessage
	Classification common.MetadataClassification
	ValueDigest    string
}
