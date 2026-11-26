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
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// ReadOnlySnapshot is the narrow result-reading boundary.
//
// Implementations must return a frozen job view and must never expose
// mutation methods to the result layer.
type ReadOnlySnapshot interface {
	FrozenJob() contract.FrozenJob
	ReadOnly() bool
}

// ValidateReadOnlySnapshot validates the immutable envelope used by harvesters
// and result readers. REPORTING and all terminal statuses are allowed. The
// report-specific boundary below applies the narrower SUCCEEDED/PARTIAL rule.
func ValidateReadOnlySnapshot(snapshot ReadOnlySnapshot) (contract.FrozenJob, error) {
	job, err := validateSnapshotEnvelope(snapshot)
	if err != nil {
		return contract.FrozenJob{}, err
	}
	if !isReadOnlySnapshotStatus(job.Status) {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot job status is invalid", snapshotDetails(job))
	}
	return job, nil
}

// ValidateReportSnapshot validates a snapshot that will be used for formal
// report generation. Only SUCCEEDED and PARTIAL snapshots are reportable.
func ValidateReportSnapshot(snapshot ReadOnlySnapshot) (contract.FrozenJob, error) {
	if snapshot == nil {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot is missing", nil)
	}

	job := snapshot.FrozenJob()
	if !isReportSnapshotStatus(job.Status) {
		message := "report snapshot is not available"
		if job.Status == contract.JobFailed {
			message = "failed job has no formal report"
		}
		return job, snapshotError(common.ErrorReportNotAvailable, message, snapshotDetails(job))
	}
	if !snapshot.ReadOnly() {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot is not read-only", snapshotDetails(job))
	}
	if strings.TrimSpace(job.JobID) == "" {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot job identity is invalid", snapshotDetails(job))
	}
	if !validDigest(job.SnapshotDigest) {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot digest is invalid", snapshotDetails(job))
	}
	if job.CanonicalDigest != "" && !validDigest(job.CanonicalDigest) {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot canonical digest is invalid", snapshotDetails(job))
	}
	return job, nil
}

func validateSnapshotEnvelope(snapshot ReadOnlySnapshot) (contract.FrozenJob, error) {
	if snapshot == nil {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot is missing", nil)
	}

	job := snapshot.FrozenJob()
	if !snapshot.ReadOnly() {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot is not read-only", snapshotDetails(job))
	}
	if strings.TrimSpace(job.JobID) == "" {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot job identity is invalid", snapshotDetails(job))
	}
	if !validDigest(job.SnapshotDigest) {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot digest is invalid", snapshotDetails(job))
	}
	if job.CanonicalDigest != "" && !validDigest(job.CanonicalDigest) {
		return contract.FrozenJob{}, snapshotError(common.ErrorStoreSchemaInvalid, "snapshot canonical digest is invalid", snapshotDetails(job))
	}
	return job, nil
}

func isReadOnlySnapshotStatus(status contract.JobStatus) bool {
	switch status {
	case contract.JobReporting, contract.JobSucceeded, contract.JobPartial, contract.JobFailed:
		return true
	default:
		return false
	}
}

func isReportSnapshotStatus(status contract.JobStatus) bool {
	switch status {
	case contract.JobSucceeded, contract.JobPartial:
		return true
	default:
		return false
	}
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func snapshotError(code common.ErrorCode, message string, details map[string]any) error {
	return common.NewError(code, message, details, nil)
}

func snapshotDetails(job contract.FrozenJob) map[string]any {
	return map[string]any{
		"job_id":          job.JobID,
		"status":          string(job.Status),
		"snapshot_digest": job.SnapshotDigest,
	}
}
