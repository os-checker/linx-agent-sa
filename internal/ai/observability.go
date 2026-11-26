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
	"time"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var observableAIFields = map[string]struct{}{
	"budget_exhausted":       {},
	"commit_count":           {},
	"diagnostic_count":       {},
	"duration_ms":            {},
	"error_code":             {},
	"failure_count":          {},
	"input_chars":            {},
	"insight_count":          {},
	"max_concurrency":        {},
	"queue_depth":            {},
	"request_count":          {},
	"reserved_output_tokens": {},
	"response_count":         {},
}

func logAI(logger contract.Logger, ctx context.Context, execution contract.ExecutionContext, task contract.Task, event, status string, fields map[string]any) {
	if logger == nil {
		return
	}
	safe := map[string]any{
		"job_id":             execution.JobID,
		"capability_id":      execution.Capability.ID,
		"capability_version": execution.Capability.Version,
		"builtin":            execution.Capability.Kind == "builtin",
		"phase":              contract.PhaseAI,
		"task_id":            task.ID,
		"event_name":         event,
		"status":             status,
	}
	for key, value := range fields {
		if _, allowed := observableAIFields[key]; allowed {
			safe[key] = value
		}
	}
	// Request deadlines and Job cancellation must not poison mandatory log
	// accounting. Only this bounded write is detached; provider work is not.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	logger.Log(cleanup, "ai."+event, safe)
}
