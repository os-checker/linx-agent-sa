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
	"context"
	"errors"
	"fmt"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
)

const (
	CapabilityID       = "ai.auditor"
	CapabilityVersion  = "1.1.0"
	ConfigSchemaDigest = "5fe4f7defe59240a6527e5c75182cf2a93497bd5d29780d0aadc54013290afd6"
)

type CapabilityOptions struct {
	Auditor     *Auditor
	Schema      *common.SchemaValidator
	Credentials CredentialResolver
	Provider    ProviderFactory
}

type Capability struct {
	descriptor contract.CapabilityDescriptor
	auditor    *Auditor
}

func NewCapability(options CapabilityOptions) (*Capability, error) {
	auditor := options.Auditor
	var err error
	if auditor == nil {
		auditor, err = NewAuditor(AuditorOptions{Schema: options.Schema, Credentials: options.Credentials, Provider: options.Provider})
		if err != nil {
			return nil, err
		}
	}
	return &Capability{descriptor: contract.CapabilityDescriptor{
		ID: CapabilityID, Version: CapabilityVersion, APIVersion: contract.APIVersion,
		Kind: "builtin", Phase: contract.PhaseAI, Core: false,
		Requires: []string{}, Optional: []string{},
		Consumes: []string{"Node", "Relation", "Finding", "Evidence"},
		Emits:    []string{"AIInsight", "Diagnostic", "Finding", "Evidence"}, Conflicts: []string{},
		ConfigSchemaDigest: ConfigSchemaDigest,
	}, auditor: auditor}, nil
}

func (c *Capability) Descriptor() contract.CapabilityDescriptor {
	if c == nil {
		return contract.CapabilityDescriptor{}
	}
	d := c.descriptor
	d.Requires = append([]string{}, d.Requires...)
	d.Optional = append([]string{}, d.Optional...)
	d.Consumes = append([]string{}, d.Consumes...)
	d.Emits = append([]string{}, d.Emits...)
	d.Conflicts = append([]string{}, d.Conflicts...)
	return d
}

func (c *Capability) Validate(ctx context.Context, effective contract.EffectiveConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := ParseConfig(effective)
	return err
}

func (c *Capability) Plan(ctx context.Context, planning contract.PlanningContext) ([]contract.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(planning.Config)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return []contract.Task{}, nil
	}
	task, err := PlaceholderTask(planning.JobID, c.descriptor.ID)
	if err != nil {
		return nil, err
	}
	task.Payload, err = common.CanonicalJSON(AITask{ProfileVersion: TaskProfileVersion, ArtifactType: planning.ArtifactType})
	if err != nil {
		return nil, err
	}
	return []contract.Task{task}, nil
}

func (c *Capability) MaterializePhase(ctx context.Context, execution contract.ExecutionContext, placeholder contract.Task) (core.PhaseMaterialization, error) {
	if c == nil || c.auditor == nil || execution.Capability.ID != c.descriptor.ID || execution.Phase != contract.PhaseAI || placeholder.Producer != c.descriptor.ID {
		return core.PhaseMaterialization{}, moduleError(common.ErrorStoreSchemaInvalid, "AI phase materialization context is invalid", nil, nil)
	}
	cfg, err := ParseConfig(execution.Config)
	if err != nil {
		return core.PhaseMaterialization{}, err
	}
	provenance := NewProvenance(cfg, []contract.CapabilityDescriptor{execution.Capability})
	coreProvenance := &core.AIPhaseProvenance{
		Enabled: provenance.Enabled, Provider: provenance.Provider, Model: provenance.Model,
		PromptTemplateVersion: provenance.PromptTemplateVersion, ResponseCount: 0,
		CapabilityIDs: append([]string{}, provenance.CapabilityIDs...),
	}
	materialized := core.PhaseMaterialization{Tasks: []contract.Task{}, InitialBatches: []contract.MutationBatch{}, Failures: []core.CapabilityFailure{}, AIProvenance: coreProvenance}
	if !cfg.Enabled {
		return materialized, nil
	}
	if err := c.appendTLSRisk(execution.JobID, cfg, &materialized); err != nil {
		return core.PhaseMaterialization{}, err
	}
	input, err := FreezeInput(ctx, execution.JobID, execution.Graph, execution.Results)
	if err != nil {
		return c.materializationFailure(ctx, execution, placeholder, cfg, materialized, err)
	}
	placeholderPayload, decodeErr := decodeAITask(placeholder.Payload)
	if decodeErr != nil {
		return core.PhaseMaterialization{}, decodeErr
	}
	input.ArtifactType = placeholderPayload.ArtifactType
	if input.ArtifactType == contract.ArtifactSkill {
		coreProvenance.SkillPromptTemplateVersion = SkillPromptVersion
	}
	plan, err := materializeRequestUnitsDetailed(ctx, input, cfg, execution.Blobs)
	if err != nil {
		return c.materializationFailure(ctx, execution, placeholder, cfg, materialized, err)
	}
	for _, rejected := range plan.Failures {
		failed, err := c.auditor.failureResult(execution.Capability, placeholder, rejected.Unit, cfg, rejected.Err)
		if err != nil {
			return core.PhaseMaterialization{}, err
		}
		materialized.InitialBatches = append(materialized.InitialBatches, failed.Batch)
		materialized.Failures = append(materialized.Failures, *failed.Failure)
	}
	units := plan.Units
	filtered := make([]RequestUnit, 0, len(units))
	for _, unit := range units {
		if unit.Skill != nil && len(unit.Skill.Coverage) > 0 {
			cause := moduleError(common.ErrorAIBudgetExceeded, "Skill AI review has incomplete coverage", nil, map[string]any{"coverage": unit.Skill.Coverage})
			failed, e := c.auditor.failureResult(execution.Capability, placeholder, unit, cfg, cause)
			if e != nil {
				return core.PhaseMaterialization{}, e
			}
			materialized.InitialBatches = append(materialized.InitialBatches, failed.Batch)
			materialized.Failures = append(materialized.Failures, *failed.Failure)
			continue
		}
		filtered = append(filtered, unit)
	}
	units = filtered
	if len(units) > cfg.MaxRequests {
		coverage := []SkillCoverage{}
		for _, skipped := range units[cfg.MaxRequests:] {
			if skipped.Skill != nil {
				for _, d := range skipped.Skill.Documents {
					coverage = append(coverage, SkillCoverage{URI: d.URI, Reason: fmt.Sprintf("Job request limit; bytes %d-%d were not submitted", d.StartByte, d.StartByte+uint64(len(d.Text)))})
				}
			}
		}
		cause := moduleError(common.ErrorAIBudgetExceeded, "AI Job request budget was exhausted", nil, map[string]any{"coverage": coverage})
		budgetFailure, failureErr := c.auditor.failureResult(execution.Capability, placeholder, units[cfg.MaxRequests], cfg, cause)
		if failureErr != nil {
			return core.PhaseMaterialization{}, failureErr
		}
		materialized.InitialBatches = append(materialized.InitialBatches, budgetFailure.Batch)
		materialized.Failures = append(materialized.Failures, *budgetFailure.Failure)
		units = units[:cfg.MaxRequests]
	}
	materialized.Tasks, err = MaterializeTasks(placeholder, units)
	if err != nil {
		return core.PhaseMaterialization{}, err
	}
	budget, err := NewJobBudget(JobBudgetLimits{
		MaxRequests: cfg.MaxJobAttempts, MaxConcurrency: cfg.MaxConcurrency,
		MaxInputChars: cfg.MaxJobInputChars, MaxOutputTokens: cfg.MaxJobOutputTokens,
	})
	if err != nil {
		return core.PhaseMaterialization{}, err
	}
	materialized.Executor = &materializedExecutor{capability: c, budget: budget}
	return materialized, nil
}

func (c *Capability) ExecuteDetailed(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (core.TaskExecutionResult, error) {
	if c == nil || c.auditor == nil {
		return core.TaskExecutionResult{}, moduleError(common.ErrorStoreSchemaInvalid, "AI capability is not initialized", nil, nil)
	}
	return c.auditor.ExecuteDetailed(ctx, execution, task, nil)
}

// Execute preserves capability.api/v1. Schedulers must use ExecuteDetailed for
// AI so a failure Diagnostic and CapabilityFailure remain two explicit channels.
func (c *Capability) Execute(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	result, err := c.ExecuteDetailed(ctx, execution, task)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	if result.Failure != nil {
		return contract.MutationBatch{}, result.Failure.Err
	}
	return result.Batch, nil
}

var _ contract.Capability = (*Capability)(nil)
var _ core.DetailedCapability = (*Capability)(nil)
var _ core.PhaseTaskMaterializer = (*Capability)(nil)

func (c *Capability) appendTLSRisk(jobID string, cfg Config, materialized *core.PhaseMaterialization) error {
	if cfg.VerifyTLS {
		return nil
	}
	diagnostic, err := TLSDiagnostic(c.descriptor.ID, jobID)
	if err != nil {
		return err
	}
	batch, err := BuildMutationBatch(c.descriptor, nil, []contract.Diagnostic{diagnostic})
	if err != nil {
		return err
	}
	metadata, err := TLSMetadata(false)
	if err != nil {
		return err
	}
	materialized.InitialBatches = append(materialized.InitialBatches, batch)
	materialized.AIMetadata = append(materialized.AIMetadata, metadata)
	return nil
}
func (c *Capability) materializationFailure(ctx context.Context, execution contract.ExecutionContext, placeholder contract.Task, cfg Config, materialized core.PhaseMaterialization, cause error) (core.PhaseMaterialization, error) {
	if isStoreFailure(cause) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) || ctx.Err() != nil {
		return core.PhaseMaterialization{}, cause
	}
	diagnostic, err := NewDiagnostic(c.descriptor.ID, "job:"+execution.JobID, "", cause)
	if err != nil {
		return core.PhaseMaterialization{}, err
	}
	batch, err := BuildMutationBatch(c.descriptor, nil, []contract.Diagnostic{diagnostic})
	if err != nil {
		return core.PhaseMaterialization{}, err
	}
	materialized.InitialBatches = append(materialized.InitialBatches, batch)
	materialized.Failures = append(materialized.Failures, core.CapabilityFailure{
		CapabilityID: c.descriptor.ID, TaskID: placeholder.ID, DiagnosticID: diagnostic.ID,
		ErrorCode: errorCode(cause), AI: true, AffectsCompleteness: cfg.PartialOnFailure, Err: cause,
	})
	return materialized, nil
}
