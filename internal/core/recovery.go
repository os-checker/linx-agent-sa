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

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Recover examines a prior job, never executes it. An interrupted job is a
// read-only observation; valid committed outputs permit only a terminal repair.
func (c *Core) Recover(ctx context.Context, id string) (RecoveryResult, error) {
	result := RecoveryResult{}
	if !jobIDPattern.MatchString(id) {
		return result, coreError(common.ErrorCLIInvalidArgument, "invalid job identity", nil)
	}
	if err := c.acquire(ctx); err != nil {
		return result, err
	}
	defer func() { <-c.gate }()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	job, err := c.deps.Store.Load(ctx, id)
	if err != nil {
		return result, normalizeError(err, common.ErrorStoreIO, "cannot load job")
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	result.Job = job
	if job.ID != id {
		return result, coreError(common.ErrorStoreSchemaInvalid, "loaded job identity mismatch", nil)
	}
	if isTerminal(job.Status) {
		return result, nil
	}
	if !allowed(job.Status, contract.JobFailed) {
		return result, coreError(common.ErrorStoreSchemaInvalid, "loaded job status is invalid", nil)
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	proof, err := c.deps.Store.VerifyOutput(ctx, job)
	if err != nil {
		return result, normalizeError(err, common.ErrorStoreIO, "cannot verify committed output")
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Load may observe RUNNING if the REPORTING sidecar update was lost, but
	// a durable frozen graph must prove the exact same planned terminal/digest.
	if !proof.OutputCommitted || !proof.FileDigestsValid || !validDigest(job.SnapshotDigest) || proof.FrozenDigest != job.SnapshotDigest || proof.PlannedTerminalStatus != job.PlannedTerminalStatus || (job.PlannedTerminalStatus != contract.JobSucceeded && job.PlannedTerminalStatus != contract.JobPartial) {
		result.Interrupted = true
		result.Diagnostic = "RECOVERY_INTERRUPTED"
		return result, nil
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	previous := job.Status
	job.Status = job.PlannedTerminalStatus
	if job.CompletedAt == "" {
		job.CompletedAt = c.now()
	}
	if err = c.deps.Store.SaveJob(ctx, job); err != nil {
		return result, normalizeError(err, common.ErrorStoreIO, "cannot repair terminal status")
	}
	result.Job = job
	result.Repaired = true
	c.deps.Events.Publish(ctx, StateEvent{Job: job, Previous: previous})
	return result, nil
}
