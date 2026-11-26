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
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io/fs"
	"reflect"
	"regexp"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Core is the sole lifecycle writer. Calls on one Core are serialized because
// its scheduler/store may own a single job session. Different Cores may run
// independent jobs concurrently if their adapters support it.
type Core struct {
	deps Dependencies
	gate chan struct{}
}

func New(deps Dependencies) (*Core, error) {
	for _, dependency := range []any{deps.Preflight, deps.Scheduler, deps.Store, deps.Freezer, deps.Events, deps.Harvester} {
		if isNil(dependency) {
			return nil, coreError(common.ErrorCFGSchemaInvalid, "required Core dependency is missing", nil)
		}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.NewID == nil {
		deps.NewID = func() (string, error) {
			var b [16]byte
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			return "job-" + hex.EncodeToString(b[:]), nil
		}
	}
	return &Core{deps: deps, gate: make(chan struct{}, 1)}, nil
}

func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflect.ValueOf(v).IsNil()
	}
	return false
}

var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func (c *Core) acquire(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Core) now() string { return c.deps.Now().UTC().Format(time.RFC3339Nano) }

// RunScan never resumes an existing Job. All returned mutable data is detached
// from adapter-owned values. The error preserves errors.Is/As and ExitCode
// provides the CLI policy independently of error formatting.
func (c *Core) RunScan(ctx context.Context, request ScanRequest) (result JobResult, err error) {
	if err = ctx.Err(); err != nil {
		result.ExitCode = 3
		return
	}
	if !request.ArtifactType.Valid() {
		return JobResult{ExitCode: 2}, coreError(common.ErrorCLIInvalidArgument, "scan requires exactly one artifact type: --agent, --skill or --mcp", nil)
	}
	if err = c.acquire(ctx); err != nil {
		result.ExitCode = 3
		return
	}
	defer func() { <-c.gate }()
	if err = ctx.Err(); err != nil {
		result.ExitCode = 3
		return
	}
	request = cloneRequest(request)
	id, err := c.deps.NewID()
	if err != nil || !jobIDPattern.MatchString(id) {
		return JobResult{ExitCode: 3}, coreError(common.ErrorStoreIO, "cannot allocate job identity", err)
	}
	job := newJob(id)
	job.ArtifactType = request.ArtifactType
	job.StartedAt = c.now()
	initialized := false
	// Every exit, including a failed failure-record write, returns a value copy.
	defer func() {
		result.Job = job
		result.Plan = clonePlan(result.Plan)
		result.Summary = cloneSummary(result.Summary)
		result.Manifest = cloneManifest(result.Manifest)
	}()
	fail := func(cause error, code int, reporting bool) (JobResult, error) {
		previous := job.Status
		cause = normalizeError(cause, common.ErrorStoreIO, "scan failed")
		if reporting {
			if value, ok := common.CodeOf(cause); ok {
				job.ReportErrorCode = value
			}
		}
		job.Status = contract.JobFailed
		job.CompletedAt = c.now()
		result.ExitCode = code
		if initialized {
			// Cancellation must stop business work, but failure bookkeeping needs a
			// short independent deadline so the abandoned job is not left RUNNING.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if e := c.deps.Store.RecordError(cleanup, id, errorRecord(cause)); e != nil {
				cause = errors.Join(cause, normalizeError(e, common.ErrorStoreIO, "cannot record job error"))
				result.ExitCode = 3
			}
			if e := c.deps.Store.SaveJob(cleanup, job); e != nil {
				cause = errors.Join(cause, normalizeError(e, common.ErrorStoreIO, "cannot persist failed job"))
				result.ExitCode = 3
			} else {
				c.deps.Events.Publish(cleanup, StateEvent{Job: job, Previous: previous})
			}
		}
		return result, cause
	}
	step := func(next contract.JobStatus) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		previous := job.Status
		candidate := job
		if err := candidate.transition(next); err != nil {
			return err
		}
		if isTerminal(next) {
			candidate.CompletedAt = c.now()
		}
		if err := c.deps.Store.SaveJob(ctx, candidate); err != nil {
			return normalizeError(err, common.ErrorStoreIO, "cannot persist job state")
		}
		job = candidate
		result.Job = job
		c.deps.Events.Publish(ctx, StateEvent{Job: job, Previous: previous})
		return nil
	}
	if err = c.deps.Store.Initialize(ctx, job, request.JobRoot); err != nil {
		return fail(err, 3, false)
	}
	initialized = true
	result.Job = job
	c.deps.Events.Publish(ctx, StateEvent{Job: job})
	if err = step(contract.JobValidating); err != nil {
		return fail(err, 3, false)
	}
	if err = validateRequest(&request); err != nil {
		return fail(err, 2, false)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	validated, err := c.deps.Preflight.Validate(ctx, cloneRequest(request))
	if err != nil {
		return fail(err, preflightExit(err), false)
	}
	if !validDigest(validated.InputDigest) || !validDigest(validated.ConfigDigest) {
		return fail(coreError(common.ErrorStoreSchemaInvalid, "preflight returned invalid digests", nil), 3, false)
	}
	job.InputDigest = validated.InputDigest
	job.ConfigDigest = validated.ConfigDigest
	job.SemanticConfigDigest = request.Config.SemanticDigest
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	if err = c.deps.Scheduler.RegisterBuiltins(ctx, cloneDescriptors(request.Resources.Builtins)); err != nil {
		return fail(err, preflightExit(err), false)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	plan, err := c.deps.Scheduler.BuildPlan(ctx, cloneConfig(request.Config))
	if err != nil {
		return fail(err, preflightExit(err), false)
	}
	plan = clonePlan(plan)
	plan.Config = cloneConfig(request.Config)
	plan.ArtifactType = request.ArtifactType
	plan.RuleSet = append([]ResourceVersion{}, validated.RuleSet...)
	plan.Dataset = validated.Dataset
	if err = freezePlan(&plan, request.Resources.Builtins); err != nil {
		return fail(err, 2, false)
	}
	result.Plan = clonePlan(plan)
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	if err = c.deps.Store.SavePlan(ctx, job, clonePlan(plan)); err != nil {
		return fail(err, 3, false)
	}
	if err = step(contract.JobReady); err != nil {
		return fail(err, 3, false)
	}
	if err = step(contract.JobRunning); err != nil {
		return fail(err, 3, false)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	phases, err := c.deps.Scheduler.ExecutePhases(ctx, id, clonePlan(plan))
	if err != nil {
		return fail(err, 3, false)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	if phases.FatalError != nil {
		return fail(phases.FatalError, 3, false)
	}
	if err = validateCapabilityFailures(plan, phases.Failures); err != nil {
		return fail(err, 3, false)
	}
	if err = persistAIPhaseState(ctx, c.deps.Store, id, plan, phases); err != nil {
		return fail(err, 3, false)
	}
	for _, failure := range phases.Failures {
		if err = ctx.Err(); err != nil {
			return fail(err, 3, false)
		}
		if failure.Core || (isConsistencyFailure(failure.Err) && !(failure.AI && failure.ErrorCode == common.ErrorAISchemaInvalid && isIsolatedAISchemaFailure(failure.Err))) || errors.Is(failure.Err, context.Canceled) {
			return fail(failure.Err, 3, false)
		}
		if err = c.deps.Store.RecordError(ctx, id, errorRecord(failure.Err)); err != nil {
			return fail(err, 3, false)
		}
	}
	result.Summary, err = decideSummary(phases, request.Policy)
	if err != nil {
		return fail(err, 3, false)
	}
	job.PlannedTerminalStatus = result.Summary.JobStatus
	// Persist the planned terminal before asking the storage adapter to close
	// graph writers. REPORTING and the final state use the lifecycle sidecar.
	if err = ctx.Err(); err != nil {
		return fail(err, 3, false)
	}
	if err = c.deps.Store.SaveJob(ctx, job); err != nil {
		return fail(err, 3, false)
	}
	frozen, err := c.deps.Freezer.Freeze(ctx, job, cloneSummary(result.Summary))
	if err != nil {
		return fail(err, 3, false)
	}
	if frozen.JobID != id || frozen.Status != job.PlannedTerminalStatus || frozen.ArtifactType != job.ArtifactType || !validDigest(frozen.SnapshotDigest) || !validDigest(frozen.CanonicalDigest) {
		return fail(coreError(common.ErrorStoreSchemaInvalid, "invalid frozen job", nil), 3, false)
	}
	job.SnapshotDigest = frozen.SnapshotDigest
	if err = step(contract.JobReporting); err != nil {
		return fail(err, 3, false)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, true)
	}
	manifest, err := c.deps.Harvester.Harvest(ctx, frozen, request.Output)
	if err != nil {
		exit := reportFailureExit(err)
		return fail(normalizeError(err, common.ErrorReportAtomicWriteFailed, "report generation failed"), exit, true)
	}
	if err = validateManifest(manifest); err != nil {
		return fail(err, 3, true)
	}
	if subtle.ConstantTimeCompare([]byte(manifest.CanonicalDigest), []byte(frozen.CanonicalDigest)) != 1 {
		return fail(coreError(common.ErrorReportSchemaInvalid, "output manifest does not match frozen canonical digest", nil), 3, true)
	}
	if err = ctx.Err(); err != nil {
		return fail(err, 3, true)
	}
	if err = c.deps.Store.SaveManifest(ctx, id, cloneManifest(manifest)); err != nil {
		return fail(err, 3, false)
	}
	if err = step(job.PlannedTerminalStatus); err != nil {
		return fail(err, 3, false)
	}
	result.Manifest = cloneManifest(manifest)
	result.ExitCode = decideExit(result.Summary, request.Policy)
	return result, nil
}

func coreError(code common.ErrorCode, message string, cause error) error {
	return common.NewError(code, message, nil, cause)
}
func normalizeError(err error, code common.ErrorCode, message string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if _, ok := common.CodeOf(err); ok {
		return err
	}
	return coreError(code, message, err)
}
func errorRecord(err error) ErrorRecord {
	err = normalizeError(err, common.ErrorStoreIO, "module failed")
	code, ok := common.CodeOf(err)
	if classification := classifyCapabilityError(err); classification.Fatal {
		code, ok = classification.Code, true
	}
	if !ok {
		// Context errors are explicit exceptions to StructuredError. Do not
		// mislabel a non-core timeout or user cancellation as storage corruption.
		if errors.Is(err, context.Canceled) {
			return ErrorRecord{Message: "operation canceled", Details: map[string]any{"context": "canceled"}}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return ErrorRecord{Message: "operation deadline exceeded", Details: map[string]any{"context": "deadline_exceeded"}}
		}
		code = common.ErrorStoreIO
	}
	if !common.IsKnownErrorCode(code) {
		code = common.ErrorStoreSchemaInvalid
	}
	var structured common.StructuredError
	var details map[string]any
	if errors.As(err, &structured) {
		details = structured.Details()
	}
	safe := common.NewError(code, "job operation failed", details, nil)
	errors.As(safe, &structured)
	return ErrorRecord{Code: code, Message: structured.Error(), Details: structured.Details()}
}
func preflightExit(err error) int {
	code, _ := common.CodeOf(err)
	switch code {
	case common.ErrorCLIInvalidArgument, common.ErrorCLIOutputExists, common.ErrorCFGSchemaInvalid, common.ErrorCFGForbiddenKey, common.ErrorInputNotFound, common.ErrorInputUnsupported, common.ErrorRuleSchemaInvalid, common.ErrorRuleDigestMismatch:
		return 2
	default:
		return 3
	}
}

// A conflict is a usage error only when no joined publication/rollback failure
// takes precedence. Inspect every branch, not just the first structured code.
func reportFailureExit(err error) int {
	conflict, other := false, false
	var visit func(error)
	visit = func(current error) {
		if current == nil {
			return
		}
		structured, ok := current.(common.StructuredError)
		if ok {
			if structured.Code() == common.ErrorCLIOutputExists {
				conflict = true
			} else {
				other = true
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			child := wrapped.Unwrap()
			if child != nil {
				visit(child)
			} else if !ok {
				other = true
			}
		default:
			if !ok && !errors.Is(current, fs.ErrExist) {
				other = true
			}
		}
	}
	visit(err)
	if conflict && !other {
		return 2
	}
	return 3
}

func isConsistencyFailure(err error) bool {
	return classifyCapabilityError(err).Fatal
}

// A validated AI failure envelope may carry a malformed model response. Keep
// contract and storage errors fatal, including any joined or wrapped error.
func isIsolatedAISchemaFailure(err error) bool {
	seenAI := false
	var visit func(error) bool
	visit = func(current error) bool {
		if current == nil {
			return true
		}
		if structured, ok := current.(common.StructuredError); ok {
			if structured.Code() == common.ErrorAISchemaInvalid {
				seenAI = true
			} else if classifyCapabilityError(current).Fatal {
				return false
			}
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				if !visit(child) {
					return false
				}
			}
		case interface{ Unwrap() error }:
			return visit(wrapped.Unwrap())
		}
		return true
	}
	return visit(err) && seenAI
}
func isTerminal(s contract.JobStatus) bool {
	return s == contract.JobSucceeded || s == contract.JobPartial || s == contract.JobFailed
}
