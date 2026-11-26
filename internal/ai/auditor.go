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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
)

type ProviderFactory func(Config) (contract.AIProvider, io.Closer, error)

type AuditorOptions struct {
	Schema      *common.SchemaValidator
	Credentials CredentialResolver
	Provider    ProviderFactory
}

type Auditor struct {
	schema      *common.SchemaValidator
	credentials CredentialResolver
	provider    ProviderFactory
}

func NewAuditor(options AuditorOptions) (*Auditor, error) {
	if options.Schema == nil {
		return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI schema validator is missing", nil, nil)
	}
	credentials := options.Credentials
	if credentials == nil {
		credentials = DefaultCredentialResolver{}
	}
	factory := options.Provider
	if factory == nil {
		factory = func(cfg Config) (contract.AIProvider, io.Closer, error) {
			provider, err := NewOpenAIProvider(OpenAIProviderOptions{ResponseFormat: cfg.ResponseFormat,
				Schema:   options.Schema,
				Endpoint: cfg.Endpoint, CredentialRef: cfg.CredentialRef,
				AllowedHosts: cfg.AllowedHosts, VerifyTLS: cfg.VerifyTLS,
				Credentials: credentials,
			})
			return provider, provider, err
		}
	}
	return &Auditor{schema: options.Schema, credentials: credentials, provider: factory}, nil
}

func (a *Auditor) ExecuteDetailed(ctx context.Context, execution contract.ExecutionContext, task contract.Task, budget *JobBudget) (core.TaskExecutionResult, error) {
	if err := ctx.Err(); err != nil {
		return core.TaskExecutionResult{}, err
	}
	cfg, err := ParseConfig(execution.Config)
	if err != nil {
		return core.TaskExecutionResult{}, err
	}
	payload, err := decodeAITask(task.Payload)
	if err != nil || payload.ProfileVersion != TaskProfileVersion || payload.Unit == nil || payload.RequestID != payload.Unit.ID {
		return core.TaskExecutionResult{}, moduleError(common.ErrorStoreSchemaInvalid, "AI request task payload is invalid", err, nil)
	}
	unit := *payload.Unit
	request, err := BuildRequest(unit, cfg)
	if err != nil {
		return a.failureResult(execution.Capability, task, unit, cfg, err)
	}
	if err := validateRequestSchema(a.schema, request); err != nil {
		return a.failureResult(execution.Capability, task, unit, cfg, err)
	}
	inputChars := utf8.RuneCount(request.Input)
	requestCtx, cancel := context.WithTimeout(ctx, cfg.Budget.Timeout)
	defer cancel()
	started := time.Now()
	logAI(execution.Logger, requestCtx, execution, task, "request_started", "running", map[string]any{"input_chars": inputChars, "reserved_output_tokens": cfg.Budget.MaxOutputTokens})
	provider, closer, err := a.provider(cfg.clone())
	if err != nil {
		return a.failureResult(execution.Capability, task, unit, cfg, err)
	}
	if closer != nil {
		defer closer.Close()
	}
	var normalized contract.AIResponse
	for attempt := 0; attempt <= cfg.SchemaRetries; attempt++ {
		reservation := BudgetReservation{}
		if budget != nil {
			var reserveErr error
			reservation, reserveErr = budget.Reserve(inputChars, cfg.Budget.MaxOutputTokens)
			if reserveErr != nil {
				return a.failureResult(execution.Capability, task, unit, cfg, reserveErr)
			}
		}
		attemptRequest := request
		if attempt > 0 {
			if unit.Skill != nil {
				attemptRequest.System += "\nReturn only the JSON findings object matching the supplied schema; use exact document IDs and verbatim quotes."
			} else {
				attemptRequest.System += "\nYour previous response did not match the required JSON format. Return one JSON object with exactly these keys: title, suggested_severity, confidence, analysis, remediation. Do not include any other keys or wrapper."
			}
		}
		response, callErr := provider.Complete(requestCtx, attemptRequest, cfg.Budget, cfg.NetworkPolicy())
		if callErr == nil {
			if requestCtx.Err() != nil {
				callErr = normalizeRequestTimeout(ctx, requestCtx, requestCtx.Err())
			} else {
				normalized, callErr = NormalizeResponse(a.schema, response, cfg, unit)
			}
		}
		if callErr == nil {
			if budget != nil {
				budget.Finish(reservation)
			}
			break
		}
		err = normalizeRequestTimeout(ctx, requestCtx, callErr)
		if budget != nil {
			budget.Finish(reservation)
		}
		if ctx.Err() != nil {
			return core.TaskExecutionResult{}, ctx.Err()
		}
		if errorCode(err) == common.ErrorAISchemaInvalid && attempt < cfg.SchemaRetries && requestCtx.Err() == nil {
			logAI(execution.Logger, requestCtx, execution, task, "response_retry", "retrying", map[string]any{"attempt": attempt + 1, "retry_limit": cfg.SchemaRetries, "error_code": errorCode(err)})
			continue
		}
		logAI(execution.Logger, requestCtx, execution, task, "request_finished", "failed", map[string]any{"duration_ms": time.Since(started).Milliseconds(), "error_code": errorCode(err), "attempts": attempt + 1})
		return a.failureResult(execution.Capability, task, unit, cfg, err)
	}
	if err := ctx.Err(); err != nil {
		return core.TaskExecutionResult{}, err
	}
	if err := requestCtx.Err(); err != nil {
		return a.failureResult(execution.Capability, task, unit, cfg, normalizeRequestTimeout(ctx, requestCtx, err))
	}
	if unit.Skill != nil {
		batch, err := materializeSkillFindings(execution.Capability, normalized, unit)
		if err != nil {
			return a.failureResult(execution.Capability, task, unit, cfg, err)
		}
		return core.TaskExecutionResult{Batch: batch, ResponseAccepted: true}, nil
	}
	insights, _, err := MaterializeInsights(a.schema, normalized)
	if err != nil {
		return a.failureResult(execution.Capability, task, unit, cfg, err)
	}
	batch, err := BuildMutationBatch(execution.Capability, insights, nil)
	if err != nil {
		return core.TaskExecutionResult{}, err
	}
	logAI(execution.Logger, requestCtx, execution, task, "request_finished", "succeeded", map[string]any{"duration_ms": time.Since(started).Milliseconds(), "insight_count": len(insights), "response_count": 1})
	return core.TaskExecutionResult{Batch: batch, ResponseAccepted: true}, nil
}

func (a *Auditor) failureResult(descriptor contract.CapabilityDescriptor, task contract.Task, unit RequestUnit, cfg Config, cause error) (core.TaskExecutionResult, error) {
	if isStoreFailure(cause) {
		return core.TaskExecutionResult{}, cause
	}
	diagnostic, err := NewDiagnostic(descriptor.ID, unit.ID, unit.SubjectID, cause)
	if err != nil {
		return core.TaskExecutionResult{}, err
	}
	batch, err := BuildMutationBatch(descriptor, nil, []contract.Diagnostic{diagnostic})
	if err != nil {
		return core.TaskExecutionResult{}, err
	}
	code := errorCode(cause)
	failure := &core.CapabilityFailure{
		CapabilityID: descriptor.ID, TaskID: task.ID, DiagnosticID: diagnostic.ID,
		ErrorCode: code, Core: false, AI: true, AffectsCompleteness: cfg.PartialOnFailure, Err: cause,
	}
	return core.TaskExecutionResult{Batch: batch, Failure: failure}, nil
}
func decodeAITask(raw json.RawMessage) (AITask, error) {
	if _, err := common.CanonicalJSON(raw); err != nil {
		return AITask{}, moduleError(common.ErrorStoreSchemaInvalid, "AI task payload is invalid", err, nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var payload AITask
	if err := decoder.Decode(&payload); err != nil {
		return AITask{}, moduleError(common.ErrorStoreSchemaInvalid, "AI task payload is invalid", err, nil)
	}
	return payload, nil
}
func normalizeRequestTimeout(parent, local context.Context, err error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(local.Err(), context.DeadlineExceeded) {
		return common.NewError(common.ErrorAITimeout, "AI request timed out", nil, context.DeadlineExceeded)
	}
	return err
}
