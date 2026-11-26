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
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const SchedulerProducer = "core.scheduler"

// SchedulerDiagnosticDescriptor grants only diagnostic writes. The composition
// root supplies it to a dedicated event Committer, never to the selected builtins.
func SchedulerDiagnosticDescriptor() contract.CapabilityDescriptor {
	digest, _ := common.CanonicalDigest(json.RawMessage(`{}`))
	return contract.CapabilityDescriptor{ID: SchedulerProducer, Version: "1", APIVersion: contract.APIVersion, Kind: "builtin", Phase: contract.PhaseAggregate, Core: true, Requires: []string{}, Optional: []string{}, Consumes: []string{}, Emits: []string{"Diagnostic"}, Conflicts: []string{}, ConfigSchemaDigest: digest}
}

// CapabilityRun maps directly to capability_runs. SaveRun upserts by RunID,
// enforces (JobID, CapabilityID, TaskID) uniqueness, and honors context. It must
// not retain mutable arguments. DurationMS is populated only for terminal runs.
type CapabilityRun struct {
	RunID, JobID, CapabilityID, CapabilityVersion string
	Phase                                         contract.Phase
	TaskID, Status                                string
	DurationMS                                    *int64
	ErrorCode                                     common.ErrorCode
}
type CapabilityRunStore interface {
	SaveRun(context.Context, CapabilityRun) error
}

// SchedulerJob is job-scoped. All readers must support concurrent access and
// honor method contexts. Close releases owned resources after workers drain.
// Summary reads actual aggregate results; it must not synthesize task counts.
// Diagnostics is a Committer authorized only for SchedulerDiagnosticDescriptor.
type SchedulerJob struct {
	Graph       contract.GraphReader
	Results     contract.ResultReader
	Blobs       contract.BlobReader
	BlobStager  contract.BlobStager
	Logger      contract.Logger
	Committer   contract.MutationCommitter
	Diagnostics contract.MutationCommitter
	Runs        CapabilityRunStore
	Summary     func(context.Context) (AuditSummary, error)
	Close       func() error
}

type scheduledTask struct {
	task       contract.Task
	descriptor contract.CapabilityDescriptor
	run        CapabilityRun
	executor   DetailedCapability
}
type taskOutcome struct {
	batch            contract.MutationBatch
	batches          []contract.MutationBatch
	failure          *CapabilityFailure
	responseAccepted bool
	err              error
	duration         int64
}

// localTaskFailure distinguishes isolated callback faults from a structured
// STORE_IO_ERROR raised by a storage reader inside a builtin.
type localTaskFailure struct{ error }

// callbackFailure sanitizes display text without adding a synthetic code above
// a joined error tree. Core must still distinguish every original branch.
type callbackFailure struct{ cause error }

func (e *callbackFailure) Error() string { return "capability callback failed" }
func (e *callbackFailure) Unwrap() error { return e.cause }

func (e *localTaskFailure) Unwrap() error { return e.error }
func capabilityError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*localTaskFailure); ok {
		return err
	}
	if code, ok := common.CodeOf(err); ok {
		if !common.IsKnownErrorCode(code) {
			return common.NewError(common.ErrorStoreSchemaInvalid, "unknown capability error code", nil, err)
		}
		return &callbackFailure{cause: err}
	}
	return &localTaskFailure{common.NewError(common.ErrorStoreIO, "capability callback failed", nil, err)}
}
func capSafeError(err error, fallback common.ErrorCode, message string) error {
	if err == nil {
		return nil
	}
	if code, ok := common.CodeOf(err); ok {
		if !common.IsKnownErrorCode(code) {
			code = common.ErrorStoreSchemaInvalid
		}
		return common.NewError(code, message, nil, err)
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return common.NewError(fallback, message, nil, err)
}
func fatalCapability(d contract.CapabilityDescriptor, classification capabilityErrorClass) bool {
	return d.Core || classification.Fatal
}
func cloneTask(t contract.Task) contract.Task {
	t.SubjectIDs = append([]string{}, t.SubjectIDs...)
	t.Payload = append(json.RawMessage{}, t.Payload...)
	return t
}

func schedulerExecutionContext(job SchedulerJob, config contract.EffectiveConfig, task scheduledTask) contract.ExecutionContext {
	return contract.ExecutionContext{
		JobID: task.run.JobID, Phase: task.descriptor.Phase,
		Capability: cloneDescriptors([]contract.CapabilityDescriptor{task.descriptor})[0],
		Config:     cloneConfig(config), Graph: job.Graph, Results: job.Results,
		Blobs: job.Blobs, BlobStager: job.BlobStager, Logger: job.Logger,
	}
}

func cloneMutationBatch(batch contract.MutationBatch) (contract.MutationBatch, error) {
	raw, err := common.CanonicalJSON(batch)
	if err != nil {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "invalid task mutation JSON", nil, nil)
	}
	var cloned contract.MutationBatch
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "invalid task mutation JSON", nil, nil)
	}
	return cloned, nil
}

func failureDiagnosticMatches(failure CapabilityFailure, batches []contract.MutationBatch) bool {
	if failure.DiagnosticID == "" {
		return !failure.AI
	}
	for _, batch := range batches {
		for _, diagnostic := range batch.Diagnostics {
			if diagnostic.ID != failure.DiagnosticID || diagnostic.Producer != failure.CapabilityID {
				continue
			}
			if failure.ErrorCode != "" && diagnostic.Code != string(failure.ErrorCode) {
				continue
			}
			if failure.AI && diagnostic.Phase != contract.PhaseAI {
				continue
			}
			return true
		}
	}
	return false
}

func mergeAIPhaseMaterialization(result *PhaseResult, descriptor contract.CapabilityDescriptor, materialized PhaseMaterialization) error {
	if descriptor.Phase != contract.PhaseAI {
		if materialized.AIProvenance != nil || len(materialized.AIMetadata) != 0 {
			return common.NewError(common.ErrorStoreSchemaInvalid, "non-AI materialization returned AI state", nil, nil)
		}
		return nil
	}
	if materialized.AIProvenance == nil || materialized.AIProvenance.ResponseCount != 0 {
		return common.NewError(common.ErrorStoreSchemaInvalid, "AI materialization provenance is invalid", nil, nil)
	}
	source := *materialized.AIProvenance
	if len(source.CapabilityIDs) != 1 || source.CapabilityIDs[0] != descriptor.ID {
		return common.NewError(common.ErrorStoreSchemaInvalid, "AI materialization provenance identity differs from capability", nil, nil)
	}
	if result.AIProvenance == nil {
		result.AIProvenance = &AIPhaseProvenance{
			Enabled: source.Enabled, Provider: source.Provider, Model: source.Model,
			PromptTemplateVersion: source.PromptTemplateVersion, SkillPromptTemplateVersion: source.SkillPromptTemplateVersion, CapabilityIDs: []string{},
		}
	} else if result.AIProvenance.Enabled != source.Enabled || result.AIProvenance.Provider != source.Provider || result.AIProvenance.Model != source.Model || result.AIProvenance.PromptTemplateVersion != source.PromptTemplateVersion || result.AIProvenance.SkillPromptTemplateVersion != source.SkillPromptTemplateVersion {
		return common.NewError(common.ErrorStoreSchemaInvalid, "AI materialization provenance is inconsistent", nil, nil)
	}
	if !containsCapabilityID(result.AIProvenance.CapabilityIDs, descriptor.ID) {
		result.AIProvenance.CapabilityIDs = append(result.AIProvenance.CapabilityIDs, descriptor.ID)
		sort.Strings(result.AIProvenance.CapabilityIDs)
	}
	for _, metadata := range materialized.AIMetadata {
		metadata.Value = append(json.RawMessage{}, metadata.Value...)
		result.AIMetadata = append(result.AIMetadata, metadata)
	}
	return nil
}

func containsCapabilityID(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func (s *BuiltinScheduler) materializeCapability(ctx context.Context, jobID string, job SchedulerJob, config contract.EffectiveConfig, descriptor contract.CapabilityDescriptor, placeholders []contract.Task, timeout time.Duration, result *PhaseResult, seenTasks map[string]bool) ([]contract.Task, DetailedCapability, bool, error) {
	materializer, ok := s.instances[descriptor.ID].(PhaseTaskMaterializer)
	if !ok {
		return placeholders, nil, false, nil
	}
	temporarySeen := map[string]bool{}
	temporarySequence := uint64(0)
	frozen, err := s.freezeTasks(placeholders, descriptor, temporarySeen, &temporarySequence)
	if err != nil {
		return nil, nil, false, err
	}
	// Placeholder IDs are part of the frozen task identity even though they are
	// not executed. Reserve them so a materializer cannot silently reuse an ID
	// for a concrete request task or for another capability.
	for _, placeholder := range frozen {
		if seenTasks[placeholder.ID] {
			return nil, nil, false, common.NewError(common.ErrorStoreSchemaInvalid, "duplicate placeholder task", nil, nil)
		}
		seenTasks[placeholder.ID] = true
	}
	tasks := []contract.Task{}
	var executor DetailedCapability
	hadFailure := false
	for _, placeholder := range frozen {
		child, cancel := context.WithTimeout(ctx, timeout)
		var materialized PhaseMaterialization
		err = capGuard(func() error {
			var callbackErr error
			materialized, callbackErr = materializer.MaterializePhase(child, schedulerExecutionContext(job, config, makeScheduledTask(jobID, descriptor, placeholder)), cloneTask(placeholder))
			return callbackErr
		})
		if child.Err() != nil {
			err = errors.Join(err, child.Err())
		}
		cancel()
		if err != nil {
			return nil, nil, hadFailure, capabilityError(err)
		}
		if err = mergeAIPhaseMaterialization(result, descriptor, materialized); err != nil {
			return nil, nil, hadFailure, err
		}
		if materialized.Executor != nil {
			if executor != nil {
				return nil, nil, hadFailure, common.NewError(common.ErrorStoreSchemaInvalid, "materialization returned multiple phase executors", nil, nil)
			}
			executor = materialized.Executor
		}
		if err = validateCapabilityFailures(ExecutionPlan{Capabilities: []contract.CapabilityDescriptor{descriptor}}, materialized.Failures); err != nil {
			return nil, nil, hadFailure, err
		}
		if len(materialized.Failures) > 1 {
			return nil, nil, hadFailure, common.NewError(common.ErrorStoreSchemaInvalid, "materialization returned multiple failures for one placeholder", nil, nil)
		}
		for _, failure := range materialized.Failures {
			if failure.TaskID == "" || failure.TaskID != placeholder.ID {
				return nil, nil, hadFailure, common.NewError(common.ErrorStoreSchemaInvalid, "materialization failure task differs from its placeholder", nil, failure.Err)
			}
		}
		initialBatches := make([]contract.MutationBatch, 0, len(materialized.InitialBatches))
		for _, batch := range materialized.InitialBatches {
			cloned, cloneErr := cloneMutationBatch(batch)
			if cloneErr != nil {
				return nil, nil, hadFailure, cloneErr
			}
			if cloned.Producer != descriptor.ID || cloned.ProducerVersion != descriptor.Version {
				return nil, nil, hadFailure, common.NewError(common.ErrorStoreSchemaInvalid, "materialization mutation producer differs from frozen capability", nil, nil)
			}
			initialBatches = append(initialBatches, cloned)
		}
		for _, failure := range materialized.Failures {
			if !failureDiagnosticMatches(failure, initialBatches) {
				return nil, nil, hadFailure, common.NewError(common.ErrorStoreSchemaInvalid, "materialization failure diagnostic is absent from its batch", nil, nil)
			}
		}
		for _, batch := range initialBatches {
			if _, commitErr := job.Committer.Commit(ctx, batch); commitErr != nil {
				return nil, nil, hadFailure, capSafeError(commitErr, common.ErrorStoreIO, "materialization mutation commit failed")
			}
		}
		for _, failure := range materialized.Failures {
			result.Failures = append(result.Failures, failure)
			hadFailure = true
		}
		for _, task := range materialized.Tasks {
			tasks = append(tasks, cloneTask(task))
		}
	}
	return tasks, executor, hadFailure, nil
}

func (s *BuiltinScheduler) ExecutePhases(ctx context.Context, jobID string, plan ExecutionPlan) (result PhaseResult, err error) {
	result.Failures = []CapabilityFailure{}
	if err = s.enter(ctx); err != nil {
		return result, err
	}
	defer s.leave()
	plan = clonePlan(plan)
	hard, e := s.validateExecutionPlan(ctx, plan)
	if e != nil {
		return result, e
	}
	if strings.TrimSpace(jobID) == "" {
		return result, capConfig("missing job identity")
	}
	cfg, e := readSchedulerConfig(plan.Config)
	if e != nil {
		return result, e
	}
	job, e := s.options.OpenJob(ctx, jobID, clonePlan(plan))
	if e != nil {
		return result, capSafeError(e, common.ErrorStoreIO, "cannot open scheduler job")
	}
	if job.Close != nil {
		defer func() {
			if closeErr := job.Close(); closeErr != nil {
				err = errors.Join(err, capSafeError(closeErr, common.ErrorStoreIO, "cannot close scheduler job"))
			}
		}()
	}
	needsResults := false
	for _, descriptor := range plan.Capabilities {
		if _, ok := s.instances[descriptor.ID].(PhaseTaskMaterializer); ok {
			needsResults = true
			break
		}
	}
	if job.Committer == nil || job.Diagnostics == nil || job.Runs == nil || job.Summary == nil || job.Logger == nil || job.Graph == nil || job.Blobs == nil || needsResults && job.Results == nil {
		return result, capConfig("missing job runtime dependency")
	}
	byID := map[string]contract.CapabilityDescriptor{}
	for _, d := range plan.Capabilities {
		byID[d.ID] = d
	}
	failed := map[string]bool{}
	seenTasks := map[string]bool{}
	sequence := uint64(0)
	planned := []scheduledTask{}
	terminal := map[string]bool{}
	save := func(c context.Context, t scheduledTask, status string, duration *int64, cause error) error {
		r := t.run
		r.Status = status
		r.DurationMS = duration
		r.ErrorCode, _ = common.CodeOf(cause)
		if classification := classifyCapabilityError(cause); classification.Fatal {
			r.ErrorCode = classification.Code
		}
		if e := job.Runs.SaveRun(c, r); e != nil {
			return capSafeError(e, common.ErrorStoreIO, "cannot persist capability run")
		}
		if status != "PLANNED" && status != "RUNNING" {
			terminal[r.RunID] = true
		}
		job.Logger.Log(c, "capability.run", map[string]any{"job_id": jobID, "capability_id": r.CapabilityID, "builtin": true, "phase": r.Phase, "task_id": r.TaskID, "task_sequence": t.task.Sequence, "status": status, "duration_ms": duration, "error_code": r.ErrorCode})
		return nil
	}
	// Metadata cleanup may run after cancellation, but never commits mutations.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, t := range planned {
			if !terminal[t.run.RunID] {
				zero := int64(0)
				if e := save(cleanup, t, "CANCELLED", &zero, nil); e != nil {
					err = errors.Join(err, e)
				}
			}
		}
	}()
	publish := func(phase contract.Phase, kind string) error {
		delivery, e := s.options.Events.Publish(ctx, contract.Event{SchemaVersion: "event/v1", Type: kind, JobID: jobID, Phase: phase, Producer: SchedulerProducer, SubjectIDs: []string{}, Summary: json.RawMessage(`{}`)})
		if e != nil {
			return capSafeError(e, common.ErrorStoreIO, "cannot publish phase event")
		}
		if len(delivery.Diagnostics) > 0 {
			if kind == "phase.failed" {
				// Once the phase is fatal, observers cannot cause new graph writes.
				for _, d := range delivery.Diagnostics {
					job.Logger.Log(ctx, "phase.delivery_failed", map[string]any{"job_id": jobID, "phase": phase, "diagnostic_id": d.ID})
				}
				return nil
			}
			ds := make([]contract.Diagnostic, 0, len(delivery.Diagnostics))
			for _, d := range delivery.Diagnostics {
				d.Producer = SchedulerProducer
				d.ID = ""
				ds = append(ds, d)
			}
			if e = commitSchedulerDiagnostics(ctx, job, ds); e != nil {
				return e
			}
		}
		return nil
	}
	fail := func(phase contract.Phase, cause error) (PhaseResult, error) {
		result.FatalError = cause
		if ctx.Err() == nil {
			if e := publish(phase, "phase.failed"); e != nil {
				return result, errors.Join(cause, e)
			}
		}
		return result, nil
	}
	reportFailure := func(d contract.CapabilityDescriptor, cause error, subject string, classification capabilityErrorClass) error {
		failed[d.ID] = true
		result.Failures = append(result.Failures, CapabilityFailure{CapabilityID: d.ID, Core: d.Core, AI: d.Phase == contract.PhaseAI, AffectsCompleteness: d.Phase != contract.PhaseAI, Err: cause})
		code := classification.Code
		if classification.Fatal {
			job.Logger.Log(ctx, "capability.failure", map[string]any{"job_id": jobID, "capability_id": d.ID, "phase": d.Phase, "task_id": subject, "error_code": code})
			return nil
		}
		details, _ := common.CanonicalJSON(map[string]any{"capability_id": d.ID, "task_id": subject})
		return commitSchedulerDiagnostics(ctx, job, []contract.Diagnostic{{Code: string(code), Level: "WARN", Phase: d.Phase, Producer: SchedulerProducer, Message: "capability execution is incomplete", Limitation: "capability_failure", Details: details}})
	}
	current := contract.Phase("")
	for _, id := range plan.Order {
		if e = ctx.Err(); e != nil {
			return fail(current, e)
		}
		d := byID[id]
		if d.Phase != current {
			if current != "" {
				if e = publish(current, "phase.completed"); e != nil {
					return fail(current, e)
				}
			}
			current = d.Phase
			if e = publish(current, "phase.started"); e != nil {
				return fail(current, e)
			}
		}
		blocked := false
		for _, dep := range hard[id] {
			if failed[dep] {
				blocked = true
				break
			}
		}
		if blocked {
			cause := &localTaskFailure{common.NewError(common.ErrorStoreIO, "required predecessor failed", nil, nil)}
			taskID, _ := common.StableID("task", map[string]any{"producer": id, "version": d.Version, "type": "scheduler.blocked", "semantic_config_digest": plan.Config.SemanticDigest})
			t := makeScheduledTask(jobID, d, contract.Task{ID: taskID})
			zero := int64(0)
			if e = save(ctx, t, "SKIPPED", &zero, cause); e != nil {
				return fail(current, e)
			}
			if e = reportFailure(d, cause, taskID, classifyCapabilityError(cause)); e != nil {
				return fail(current, e)
			}
			if d.Core {
				return fail(current, cause)
			}
			continue
		}
		var tasks []contract.Task
		planningCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
		e = capGuard(func() error {
			var x error
			tasks, x = s.instances[id].Plan(planningCtx, contract.PlanningContext{JobID: jobID, ArtifactType: plan.ArtifactType, Config: cloneConfig(plan.Config), Graph: job.Graph})
			return x
		})
		if planningCtx.Err() != nil {
			e = errors.Join(e, planningCtx.Err())
		}
		cancel()
		if ctx.Err() != nil {
			return fail(current, ctx.Err())
		}
		if e != nil {
			e = capabilityError(e)
			classification := classifyCapabilityError(e)
			if diagErr := reportFailure(d, e, "", classification); diagErr != nil {
				return fail(current, diagErr)
			}
			if fatalCapability(d, classification) {
				return fail(current, e)
			}
			continue
		}
		failureStart := len(result.Failures)
		materializedTasks, materializedExecutor, materializationFailed, materializeErr := s.materializeCapability(ctx, jobID, job, plan.Config, d, tasks, cfg.timeout, &result, seenTasks)
		if materializeErr != nil {
			classification := classifyCapabilityError(materializeErr)
			if diagErr := reportFailure(d, materializeErr, "", classification); diagErr != nil {
				return fail(current, diagErr)
			}
			if fatalCapability(d, classification) {
				return fail(current, materializeErr)
			}
			continue
		}
		if materializationFailed {
			failed[d.ID] = true
			for _, failure := range result.Failures[failureStart:] {
				if sequence == ^uint64(0) {
					return fail(current, common.NewError(common.ErrorStoreIDConflict, "task sequence exhausted", nil, nil))
				}
				sequence++
				t := makeScheduledTask(jobID, d, contract.Task{ID: failure.TaskID, Type: "materialization", Phase: d.Phase, Producer: d.ID, SubjectIDs: []string{}, Sequence: sequence, Payload: json.RawMessage(`{}`)})
				zero := int64(0)
				if e = save(ctx, t, "PLANNED", nil, nil); e != nil {
					return fail(current, e)
				}
				if e = save(ctx, t, "RUNNING", nil, nil); e != nil {
					return fail(current, e)
				}
				if e = save(ctx, t, "FAILED", &zero, failure.Err); e != nil {
					return fail(current, e)
				}
			}
		}
		tasks, e = s.freezeTasks(materializedTasks, d, seenTasks, &sequence)
		if e != nil {
			return fail(current, e)
		}
		group := make([]scheduledTask, 0, len(tasks))
		for _, task := range tasks {
			t := makeScheduledTask(jobID, d, task)
			t.executor = materializedExecutor
			if e = save(ctx, t, "PLANNED", nil, nil); e != nil {
				return fail(current, e)
			}
			group = append(group, t)
			planned = append(planned, t)
		}
		// A bounded window caps retained batches as well as workers. Every window is
		// fully joined before the next one starts; only this coordinator commits.
		for start := 0; start < len(group); {
			end := start + min(cfg.concurrency, len(group)-start)
			window := group[start:end]
			for _, t := range window {
				if e = save(ctx, t, "RUNNING", nil, nil); e != nil {
					return fail(current, e)
				}
			}
			outcomes := s.executeWindow(ctx, job, plan.Config, window, cfg.timeout)
			if ctx.Err() != nil {
				return fail(current, ctx.Err())
			}
			for i, out := range outcomes {
				t := window[i]
				if out.err != nil {
					classification := classifyCapabilityError(out.err)
					if e = save(ctx, t, "FAILED", &out.duration, out.err); e != nil {
						return fail(current, e)
					}
					if e = reportFailure(d, out.err, t.task.ID, classification); e != nil {
						return fail(current, e)
					}
					if fatalCapability(d, classification) {
						return fail(current, out.err)
					}
					continue
				}
				var consistencyErr error
				if out.failure != nil && out.responseAccepted {
					consistencyErr = common.NewError(common.ErrorStoreSchemaInvalid, "detailed task returned both failure and accepted response", nil, nil)
				} else if out.responseAccepted && d.Phase != contract.PhaseAI {
					consistencyErr = common.NewError(common.ErrorStoreSchemaInvalid, "non-AI task returned an accepted AI response", nil, nil)
				} else if out.responseAccepted && result.AIProvenance == nil {
					consistencyErr = common.NewError(common.ErrorStoreSchemaInvalid, "accepted AI response has no provenance", nil, nil)
				}
				if out.failure != nil {
					if failureErr := validateCapabilityFailures(ExecutionPlan{Capabilities: []contract.CapabilityDescriptor{d}}, []CapabilityFailure{*out.failure}); failureErr != nil {
						consistencyErr = failureErr
					} else if out.failure.TaskID == "" || out.failure.TaskID != t.task.ID {
						consistencyErr = common.NewError(common.ErrorStoreSchemaInvalid, "detailed failure task differs from the executed task", nil, out.failure.Err)
					} else if !failureDiagnosticMatches(*out.failure, []contract.MutationBatch{out.batch}) {
						consistencyErr = common.NewError(common.ErrorStoreSchemaInvalid, "detailed failure diagnostic is absent from its batch", nil, nil)
					}
				}
				if consistencyErr != nil {
					if saveErr := save(ctx, t, "FAILED", &out.duration, consistencyErr); saveErr != nil {
						consistencyErr = errors.Join(consistencyErr, saveErr)
					}
					return fail(current, consistencyErr)
				}
				if e = ctx.Err(); e != nil {
					return fail(current, e)
				}
				if out.batch.Producer != d.ID || out.batch.ProducerVersion != d.Version {
					e = common.NewError(common.ErrorStoreSchemaInvalid, "task mutation producer differs from frozen capability", nil, nil)
				} else if len(out.batches) > 1 {
					e = commitTaskBatches(ctx, job.Committer, d, out.batches)
				} else {
					_, e = job.Committer.Commit(ctx, out.batch)
					e = capSafeError(e, common.ErrorStoreIO, "task mutation commit failed")
				}
				if e != nil {
					if saveErr := save(ctx, t, "FAILED", &out.duration, e); saveErr != nil {
						e = errors.Join(e, saveErr)
					}
					return fail(current, e)
				}
				if out.failure != nil {
					failed[d.ID] = true
					result.Failures = append(result.Failures, *out.failure)
					if e = save(ctx, t, "FAILED", &out.duration, out.failure.Err); e != nil {
						return fail(current, e)
					}
				} else {
					if e = save(ctx, t, "SUCCEEDED", &out.duration, nil); e != nil {
						return fail(current, e)
					}
				}
				if out.responseAccepted {
					result.AIProvenance.ResponseCount++
				}
			}
			start = end
		}
	}
	if current != "" {
		if e = publish(current, "phase.completed"); e != nil {
			return fail(current, e)
		}
	}
	result.Summary, e = job.Summary(ctx)
	if e != nil {
		return fail(current, capSafeError(e, common.ErrorStoreIO, "cannot read audit summary"))
	}
	result.Summary = cloneSummary(result.Summary)
	if ctx.Err() != nil {
		return fail(current, ctx.Err())
	}
	return result, nil
}

func makeScheduledTask(job string, d contract.CapabilityDescriptor, t contract.Task) scheduledTask {
	id, _ := common.StableID("run", map[string]any{"job_id": job, "capability_id": d.ID, "task_id": t.ID})
	return scheduledTask{task: t, descriptor: d, run: CapabilityRun{RunID: id, JobID: job, CapabilityID: d.ID, CapabilityVersion: d.Version, Phase: d.Phase, TaskID: t.ID, Status: "PLANNED"}}
}
func (s *BuiltinScheduler) freezeTasks(input []contract.Task, d contract.CapabilityDescriptor, seen map[string]bool, sequence *uint64) ([]contract.Task, error) {
	tasks := make([]contract.Task, 0, len(input))
	for _, t := range input {
		t = cloneTask(t)
		sort.Strings(t.SubjectIDs)
		if !s.options.Schema.Validate(common.SchemaTask, t).Valid || t.Producer != d.ID || t.Phase != d.Phase || seen[t.ID] {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "invalid or duplicate planned task", nil, nil)
		}
		seen[t.ID] = true
		tasks = append(tasks, t)
	}
	sort.Slice(tasks, func(i, j int) bool {
		a, b := tasks[i].SubjectIDs, tasks[j].SubjectIDs
		for k := 0; k < min(len(a), len(b)); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		if len(a) != len(b) {
			return len(a) < len(b)
		}
		return tasks[i].ID < tasks[j].ID
	})
	for i := range tasks {
		if *sequence == ^uint64(0) {
			return nil, common.NewError(common.ErrorStoreIDConflict, "task sequence exhausted", nil, nil)
		}
		*sequence += 1
		tasks[i].Sequence = *sequence
	}
	return tasks, nil
}
func (s *BuiltinScheduler) executeWindow(ctx context.Context, job SchedulerJob, config contract.EffectiveConfig, tasks []scheduledTask, timeout time.Duration) []taskOutcome {
	results := make([]taskOutcome, len(tasks))
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		go func(i int, t scheduledTask) {
			defer wg.Done()
			started := s.options.Now()
			child, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			var batch contract.MutationBatch
			var batches []contract.MutationBatch
			var detailed TaskExecutionResult
			var hasDetailed bool
			err := capGuard(func() error {
				if e := child.Err(); e != nil {
					return e
				}
				execution := schedulerExecutionContext(job, config, t)
				capability := t.executor
				if capability == nil {
					capability, _ = s.instances[t.descriptor.ID].(DetailedCapability)
				}
				if capability != nil {
					hasDetailed = true
					var e error
					detailed, e = capability.ExecuteDetailed(child, execution, cloneTask(t.task))
					batch = detailed.Batch
					return e
				}
				if capability, ok := s.instances[t.descriptor.ID].(contract.BatchedCapability); ok {
					var e error
					batches, e = capability.ExecuteBatches(child, execution, cloneTask(t.task))
					if e == nil && len(batches) == 0 {
						return schemaFailure("task returned an empty batch sequence")
					}
					return e
				}
				var e error
				batch, e = s.instances[t.descriptor.ID].Execute(child, execution, cloneTask(t.task))
				return e
			})
			if child.Err() != nil {
				err = errors.Join(err, child.Err())
			}
			if err == nil {
				if len(batches) > 0 {
					batches = append([]contract.MutationBatch{}, batches...)
					for i := range batches {
						cloned, cloneErr := cloneMutationBatch(batches[i])
						if cloneErr != nil {
							err = cloneErr
							break
						}
						batches[i] = cloned
					}
					batch = batches[0]
				}
				cloned, cloneErr := cloneMutationBatch(batch)
				if cloneErr != nil {
					err = cloneErr
				} else {
					batch = cloned
				}
			}
			duration := max(int64(0), s.options.Now().Sub(started).Milliseconds())
			outcome := taskOutcome{batch: batch, batches: batches, err: capabilityError(err), duration: duration}
			if hasDetailed && outcome.err == nil {
				outcome.failure = detailed.Failure
				outcome.responseAccepted = detailed.ResponseAccepted
			}
			results[i] = outcome
		}(i, t)
	}
	wg.Wait()
	return results
}

func commitTaskBatches(ctx context.Context, committer contract.MutationCommitter, descriptor contract.CapabilityDescriptor, batches []contract.MutationBatch) error {
	for _, batch := range batches {
		if batch.Producer != descriptor.ID || batch.ProducerVersion != descriptor.Version {
			return schemaFailure("task mutation producer differs from frozen capability")
		}
	}
	atomic, ok := committer.(contract.BatchMutationCommitter)
	if !ok {
		return schemaFailure("task requires an atomic batch committer")
	}
	_, err := atomic.CommitBatches(ctx, batches)
	return capSafeError(err, common.ErrorStoreIO, "task mutation commit failed")
}

func commitSchedulerDiagnostics(ctx context.Context, job SchedulerJob, ds []contract.Diagnostic) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := job.Diagnostics.Commit(ctx, contract.MutationBatch{Producer: SchedulerProducer, ProducerVersion: "1", SchemaVersion: contract.MutationSchemaVersion, Operations: []contract.MutationOperation{}, Diagnostics: ds})
	return capSafeError(err, common.ErrorStoreIO, "cannot commit scheduler diagnostic")
}
