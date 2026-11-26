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
	"sort"
	"sync"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
)

type PhaseExecution struct {
	Failures      []core.CapabilityFailure
	Provenance    core.AIPhaseProvenance
	Metadata      []core.RuntimeMetadata
	CommitResults []contract.CommitResult
}

type indexedExecution struct {
	index  int
	result core.TaskExecutionResult
	err    error
}

type materializedExecutor struct {
	capability *Capability
	budget     *JobBudget
}

func (e *materializedExecutor) ExecuteDetailed(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (core.TaskExecutionResult, error) {
	if e == nil || e.capability == nil || e.capability.auditor == nil || e.budget == nil {
		return core.TaskExecutionResult{}, moduleError(common.ErrorStoreSchemaInvalid, "AI materialized executor is not initialized", nil, nil)
	}
	return e.capability.auditor.ExecuteDetailed(ctx, execution, task, e.budget)
}

// ExecuteMaterialized is the reference Scheduler-side protocol for PhaseAI.
// Provider calls may run concurrently, but commits and failure collection use
// stable task order. A commit failure cancels all in-flight requests.
func ExecuteMaterialized(ctx context.Context, capability *Capability, execution contract.ExecutionContext, materialized core.PhaseMaterialization, committer contract.MutationCommitter) (PhaseExecution, error) {
	if capability == nil || committer == nil || materialized.AIProvenance == nil {
		return PhaseExecution{}, moduleError(common.ErrorStoreSchemaInvalid, "AI phase execution dependencies are missing", nil, nil)
	}
	cfg, err := ParseConfig(execution.Config)
	if err != nil {
		return PhaseExecution{}, err
	}
	result := PhaseExecution{
		Failures: append([]core.CapabilityFailure{}, materialized.Failures...), Provenance: cloneCoreProvenance(*materialized.AIProvenance),
		Metadata: cloneMetadata(materialized.AIMetadata), CommitResults: []contract.CommitResult{},
	}
	for _, batch := range materialized.InitialBatches {
		commit, err := committer.Commit(ctx, batch)
		if err != nil {
			return PhaseExecution{}, err
		}
		result.CommitResults = append(result.CommitResults, commit)
	}
	tasks := append([]contract.Task{}, materialized.Tasks...)
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].Sequence != tasks[j].Sequence {
			return tasks[i].Sequence < tasks[j].Sequence
		}
		return tasks[i].ID < tasks[j].ID
	})
	limits := JobBudgetLimits{MaxRequests: cfg.MaxJobAttempts, MaxConcurrency: cfg.MaxConcurrency, MaxInputChars: cfg.MaxJobInputChars, MaxOutputTokens: cfg.MaxJobOutputTokens}
	admission, err := NewJobBudget(limits)
	if err != nil {
		return PhaseExecution{}, err
	}
	reserved := make([]contract.Task, 0, len(tasks))
	var budgetFailure *core.TaskExecutionResult
	firstSequence := uint64(0)
	if len(tasks) > 0 {
		firstSequence = tasks[0].Sequence
	}
	for i, task := range tasks {
		if task.Sequence != firstSequence+uint64(i) || task.Phase != contract.PhaseAI || task.Producer != execution.Capability.ID {
			return PhaseExecution{}, moduleError(common.ErrorStoreSchemaInvalid, "AI materialized task order is invalid", nil, nil)
		}
		payload, err := decodeAITask(task.Payload)
		if err != nil || payload.Unit == nil {
			return PhaseExecution{}, moduleError(common.ErrorStoreSchemaInvalid, "AI materialized task payload is invalid", err, nil)
		}
		reservation, reserveErr := admission.Reserve(utf8.RuneCount(payload.Unit.InputJSON), cfg.Budget.MaxOutputTokens)
		if reserveErr != nil {
			failed, failureErr := capability.auditor.failureResult(execution.Capability, task, *payload.Unit, cfg, reserveErr)
			if failureErr != nil {
				return PhaseExecution{}, failureErr
			}
			budgetFailure = &failed
			break
		}
		admission.Finish(reservation)
		reserved = append(reserved, task)
	}
	// Admission is only a deterministic preflight. Runtime reservations must
	// start from zero so each provider call is counted exactly once.
	budget, err := NewJobBudget(limits)
	if err != nil {
		return PhaseExecution{}, err
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	completed := make(chan indexedExecution, len(reserved))
	var wait sync.WaitGroup
	nextLaunch, nextCommit, inFlight := 0, 0, 0
	pending := make(map[int]indexedExecution)
	launch := func(index int) {
		inFlight++
		wait.Add(1)
		go func() {
			defer wait.Done()
			executed, executeErr := capability.auditor.ExecuteDetailed(workCtx, execution, reserved[index], budget)
			completed <- indexedExecution{index: index, result: executed, err: executeErr}
		}()
	}
	abort := func(cause error) (PhaseExecution, error) {
		cancel()
		wait.Wait()
		return PhaseExecution{}, cause
	}
	for nextCommit < len(reserved) {
		for nextLaunch < len(reserved) && inFlight < cfg.MaxConcurrency {
			launch(nextLaunch)
			nextLaunch++
		}
		finished := <-completed
		inFlight--
		pending[finished.index] = finished
		for {
			item, ready := pending[nextCommit]
			if !ready {
				break
			}
			delete(pending, nextCommit)
			if item.err != nil {
				return abort(item.err)
			}
			commit, err := committer.Commit(ctx, item.result.Batch)
			if err != nil {
				return abort(err)
			}
			result.CommitResults = append(result.CommitResults, commit)
			if item.result.ResponseAccepted {
				result.Provenance.ResponseCount++
			}
			if item.result.Failure != nil {
				result.Failures = append(result.Failures, *item.result.Failure)
			}
			nextCommit++
		}
	}
	wait.Wait()
	if budgetFailure != nil {
		commit, err := committer.Commit(ctx, budgetFailure.Batch)
		if err != nil {
			return PhaseExecution{}, err
		}
		result.CommitResults = append(result.CommitResults, commit)
		result.Failures = append(result.Failures, *budgetFailure.Failure)
	}
	return result, nil
}

func cloneCoreProvenance(value core.AIPhaseProvenance) core.AIPhaseProvenance {
	value.CapabilityIDs = append([]string{}, value.CapabilityIDs...)
	return value
}

func cloneMetadata(values []core.RuntimeMetadata) []core.RuntimeMetadata {
	out := make([]core.RuntimeMetadata, len(values))
	for i, value := range values {
		out[i] = value
		out[i].Value = cloneRaw(value.Value)
	}
	return out
}
func (p PhaseExecution) Merge(summary core.AuditSummary) core.PhaseResult {
	provenance := cloneCoreProvenance(p.Provenance)
	return core.PhaseResult{
		Summary: summary, Failures: append([]core.CapabilityFailure{}, p.Failures...),
		AIProvenance: &provenance, AIMetadata: cloneMetadata(p.Metadata),
	}
}
