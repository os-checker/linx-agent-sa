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
	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type Job struct {
	ID                    string
	ArtifactType          contract.ArtifactType
	Status                contract.JobStatus
	PlannedTerminalStatus contract.JobStatus
	InputDigest           string
	ConfigDigest          string
	SemanticConfigDigest  string
	SnapshotDigest        string
	StartedAt             string
	CompletedAt           string
	ReportErrorCode       common.ErrorCode
}

func newJob(id string) Job { return Job{ID: id, Status: contract.JobCreated} }

func (j *Job) transition(next contract.JobStatus) error {
	if !allowed(j.Status, next) {
		return common.NewError(common.ErrorStoreSchemaInvalid, "invalid job transition", map[string]any{"from": string(j.Status), "to": string(next)}, nil)
	}
	j.Status = next
	return nil
}

func allowed(from, to contract.JobStatus) bool {
	switch from {
	case contract.JobCreated:
		return to == contract.JobValidating || to == contract.JobFailed
	case contract.JobValidating:
		return to == contract.JobReady || to == contract.JobFailed
	case contract.JobReady:
		return to == contract.JobRunning || to == contract.JobFailed
	case contract.JobRunning:
		return to == contract.JobReporting || to == contract.JobFailed
	case contract.JobReporting:
		return to == contract.JobSucceeded || to == contract.JobPartial || to == contract.JobFailed
	default:
		return false
	}
}
