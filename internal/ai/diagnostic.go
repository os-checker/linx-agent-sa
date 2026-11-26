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
	"encoding/json"
	"errors"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type diagnosticTemplate struct {
	Level      string
	Message    string
	Limitation string
}

var diagnosticTemplates = map[common.ErrorCode]diagnosticTemplate{
	common.ErrorAICredentialInvalid:       {"ERROR", "AI credential could not be resolved safely", "AI enhancement was not performed for this request"},
	common.ErrorAIInputRejected:           {"ERROR", "AI input failed the privacy or ownership policy", "AI enhancement was not performed for this request"},
	common.ErrorAITLSVerificationDisabled: {"ERROR", "AI TLS certificate verification is disabled", "The AI connection is vulnerable to interception"},
	common.ErrorAIAuthFailed:              {"ERROR", "AI provider authentication failed", "AI enhancement was not performed for this request"},
	common.ErrorAITimeout:                 {"WARN", "AI provider request timed out", "AI enhancement was not performed for this request"},
	common.ErrorAIRateLimited:             {"WARN", "AI provider rate limit was reached", "AI enhancement was not performed for this request"},
	common.ErrorAINetwork:                 {"WARN", "AI provider network request failed", "AI enhancement was not performed for this request"},
	common.ErrorAIProviderInvalid:         {"ERROR", "AI provider returned an invalid protocol response", "AI enhancement was not performed for this request"},
	common.ErrorAIProviderRefused:         {"WARN", "AI provider refused the request", "AI enhancement was not performed for this request"},
	common.ErrorAIBudgetExceeded:          {"WARN", "AI request budget was exhausted", "Remaining AI requests were not started"},
	common.ErrorAIOutputTruncated:         {"WARN", "AI provider output was truncated", "The incomplete AI response was discarded"},
	common.ErrorAIOutputRejected:          {"ERROR", "AI output failed the privacy policy", "The AI response was discarded"},
	common.ErrorAISchemaInvalid:           {"ERROR", "AI response failed schema or reference validation", "The AI response was discarded"},
}

func NewDiagnostic(producer, requestID, subjectID string, err error) (contract.Diagnostic, error) {
	if err == nil {
		return contract.Diagnostic{}, moduleError(common.ErrorStoreSchemaInvalid, "AI diagnostic requires an error", nil, nil)
	}
	if errors.Is(err, context.Canceled) {
		return contract.Diagnostic{}, context.Canceled
	}
	code := errorCode(err)
	template, ok := diagnosticTemplates[code]
	if !ok {
		code = common.ErrorAIProviderInvalid
		template = diagnosticTemplates[code]
	}
	detailObject := map[string]any{"error_code": code, "request_id": requestID}
	var structured common.StructuredError
	if errors.As(err, &structured) {
		if coverage, ok := structured.Details()["coverage"]; ok {
			detailObject["coverage"] = coverage
		}
	}
	details, err := common.CanonicalJSON(detailObject)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	diagnostic := contract.Diagnostic{
		Code: string(code), Level: template.Level, Phase: contract.PhaseAI,
		SubjectID: subjectID, Message: template.Message, Limitation: template.Limitation,
		Producer: producer, Details: details,
	}
	if _, ok := detailObject["coverage"]; ok {
		diagnostic.Message = "Skill AI review has incomplete coverage"
		diagnostic.Limitation = "See details.coverage for unreviewed files and byte ranges"
	}
	// MutationCommitter derives Diagnostic identity from the final wire DTO with
	// only the id field omitted. Use the same projection so a stable AI failure
	// cannot be rejected as an ID conflict at the shared commit boundary.
	raw, err := common.CanonicalJSON(diagnostic)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	var projection map[string]any
	if err := json.Unmarshal(raw, &projection); err != nil {
		return contract.Diagnostic{}, err
	}
	delete(projection, "id")
	diagnostic.ID, err = common.StableID("diagnostic", projection)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	return diagnostic, nil
}

func TLSDiagnostic(producer, jobID string) (contract.Diagnostic, error) {
	return NewDiagnostic(producer, "job:"+jobID, "", common.NewError(common.ErrorAITLSVerificationDisabled, "TLS verification disabled", nil, nil))
}
