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

package result

import (
	"context"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type SnapshotOpener func(context.Context, contract.FrozenJob) (ReadOnlySnapshot, error)

func RegenerateReport(ctx context.Context, job contract.FrozenJob, options contract.OutputOptions, open SnapshotOpener) (contract.OutputManifest, error) {
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	if job.Status != contract.JobSucceeded && job.Status != contract.JobPartial {
		return contract.OutputManifest{}, resultError(common.ErrorReportNotAvailable, "job has no regeneratable formal report", map[string]any{
			"job_id": job.JobID,
			"status": job.Status,
		})
	}
	if open == nil {
		return contract.OutputManifest{}, resultError(common.ErrorReportNotAvailable, "frozen snapshot opener is unavailable", nil)
	}
	snapshot, err := open(ctx, job)
	if err != nil {
		return contract.OutputManifest{}, normalizeResultError(err, common.ErrorReportNotAvailable, "frozen snapshot open failed")
	}
	if err := validateOpenedSnapshot(job, snapshot); err != nil {
		return contract.OutputManifest{}, err
	}
	return PublishOutput(ctx, snapshot, options)
}

func (harvester *ReportHarvester) RegenerateReport(ctx context.Context, job contract.FrozenJob, options contract.OutputOptions) (contract.OutputManifest, error) {
	if harvester == nil {
		return contract.OutputManifest{}, resultError(common.ErrorReportNotAvailable, "report harvester is unavailable", nil)
	}
	return RegenerateReport(ctx, job, options, harvester.OpenSnapshot)
}

func validateOpenedSnapshot(expected contract.FrozenJob, snapshot ReadOnlySnapshot) error {
	actual, err := ValidateReportSnapshot(snapshot)
	if err != nil {
		return err
	}
	if actual.JobID != expected.JobID || actual.Status != expected.Status || actual.ArtifactType != expected.ArtifactType || actual.SnapshotDigest != expected.SnapshotDigest || actual.CanonicalDigest != expected.CanonicalDigest {
		return resultError(common.ErrorReportNotAvailable, "opened snapshot does not match requested frozen job", map[string]any{
			"job_id": expected.JobID,
		})
	}
	return nil
}
