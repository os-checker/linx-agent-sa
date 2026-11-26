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

package input

import (
	"context"
	"encoding/json"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type ScanCapability struct {
	Capability
	SourcePath   string
	ArtifactType contract.ArtifactType
	// OnFileRead observes successfully read and verified file paths. It does
	// not affect expansion or imply that the input graph has been committed.
	OnFileRead func(string)
}

func (c ScanCapability) Plan(ctx context.Context, p contract.PlanningContext) ([]contract.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	task := NewInputTask(c.SourcePath)
	task.ArtifactType = c.ArtifactType
	if p.ArtifactType != "" && p.ArtifactType != task.ArtifactType {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "input entry differs from frozen plan", nil, nil)
	}
	var cfg struct {
		Scan struct {
			Archive ExpansionLimits `json:"archive"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(p.Config.Redacted, &cfg); err != nil {
		return nil, err
	}
	task.Limits = cfg.Scan.Archive
	payload, err := json.Marshal(task)
	if err != nil {
		return nil, err
	}
	return []contract.Task{{ID: "task:" + common.SHA256Hex(payload), Producer: CapabilityID, Phase: contract.PhaseInput, Type: TaskTypeExpand, SubjectIDs: []string{}, Payload: payload}}, nil
}

func (c ScanCapability) Execute(ctx context.Context, e contract.ExecutionContext, t contract.Task) (contract.MutationBatch, error) {
	batches, err := c.ExecuteBatches(ctx, e, t)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	if len(batches) != 1 {
		return contract.MutationBatch{}, common.NewError(common.ErrorInputUnsupported, "input graph requires batched execution", nil, nil)
	}
	return batches[0], nil
}

func (c ScanCapability) ExecuteBatches(ctx context.Context, e contract.ExecutionContext, t contract.Task) ([]contract.MutationBatch, error) {
	capability := NewCapabilityWithBlobStager(e.BlobStager)
	capability.onFileRead = c.OnFileRead
	batches, err := capability.ExecuteBatches(ctx, e, t)
	if err != nil {
		return nil, err
	}
	// A diagnostic-only expansion means no immutable input graph exists.
	// The production INPUT capability is core: stop downstream analysis and
	// let the scheduler persist its failure diagnostic and FAILED run.
	if len(batches) == 1 && len(batches[0].Operations) == 0 {
		batch := batches[0]
		for _, d := range batch.Diagnostics {
			var details map[string]any
			if len(d.Details) > 0 {
				if err := json.Unmarshal(d.Details, &details); err != nil {
					return nil, err
				}
			}
			return nil, common.NewError(common.ErrorCode(d.Code), "input expansion was not completed; no immutable file graph was published", details, nil)
		}
	}
	return batches, nil
}

var _ contract.BatchedCapability = ScanCapability{}
