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

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrDiagnosticGeneration = errors.New("rules: diagnostic generation failed")

const (
	DiagnosticCodeBudgetExceeded  = "RULE_BUDGET_EXCEEDED"
	DiagnosticCodeFactUnresolved  = "RULE_FACT_UNRESOLVED"
	DiagnosticCodeInvalidEvidence = "RULE_INVALID_EVIDENCE"
	DiagnosticCodeInvalidRule     = "RULE_INVALID_RULE"
	DiagnosticLevelInfo           = "INFO"
	DiagnosticLevelWarn           = "WARN"
	DiagnosticLevelError          = "ERROR"
)

type DiagnosticRequest struct {
	Code      string
	Level     string
	Phase     contract.Phase
	SubjectID string
	Message   string
	Details   json.RawMessage
}

func BuildDiagnostic(request DiagnosticRequest) (contract.Diagnostic, error) {
	if err := validateDiagnosticRequest(request); err != nil {
		return contract.Diagnostic{}, fmt.Errorf("%w: %v", ErrDiagnosticGeneration, err)
	}
	details, err := normalizeDiagnosticDetails(request.Details)
	if err != nil {
		return contract.Diagnostic{}, fmt.Errorf("%w: %v", ErrDiagnosticGeneration, err)
	}

	identity := map[string]any{
		"Code": request.Code, "Level": request.Level, "Phase": request.Phase,
		"SubjectID": request.SubjectID, "Message": request.Message,
	}
	if len(details) > 0 {
		identity["Details"] = json.RawMessage(details)
	}
	id, err := common.StableID("diagnostic", identity)
	if err != nil {
		return contract.Diagnostic{}, fmt.Errorf("%w: stable id: %v", ErrDiagnosticGeneration, err)
	}

	return contract.Diagnostic{
		ID: id, Code: request.Code, Level: request.Level, Phase: request.Phase,
		SubjectID: request.SubjectID, Message: request.Message,
		Producer: EngineProducer, Details: details,
	}, nil
}

func BudgetExceededDiagnostic(ruleID, subjectID string, limit uint32) (contract.Diagnostic, error) {
	return BuildDiagnostic(DiagnosticRequest{
		Code: DiagnosticCodeBudgetExceeded, Level: DiagnosticLevelWarn, Phase: contract.PhaseRisk,
		SubjectID: subjectID, Message: fmt.Sprintf("rule evaluation budget exceeded for %s", ruleID),
		Details: mustDiagnosticDetails(map[string]any{"rule_id": ruleID, "limit": limit}),
	})
}

func RuleTimeoutDiagnostic(ruleID, subjectID string, timeoutMS uint32) (contract.Diagnostic, error) {
	return BuildDiagnostic(DiagnosticRequest{
		Code: DiagnosticCodeBudgetExceeded, Level: DiagnosticLevelWarn, Phase: contract.PhaseRisk,
		SubjectID: subjectID, Message: fmt.Sprintf("rule evaluation time budget exceeded for %s", ruleID),
		Details: mustDiagnosticDetails(map[string]any{"rule_id": ruleID, "budget": "rule_timeout", "timeout_ms": timeoutMS}),
	})
}

func UnresolvedFactDiagnostic(subjectID string, fact RuleFact) (contract.Diagnostic, error) {
	return BuildDiagnostic(DiagnosticRequest{
		Code: DiagnosticCodeFactUnresolved, Level: DiagnosticLevelWarn, Phase: contract.PhaseRisk,
		SubjectID: subjectID, Message: fmt.Sprintf("fact %s.%s could not be resolved", fact.Type, fact.Field),
		Details: mustDiagnosticDetails(map[string]any{"fact_type": fact.Type, "fact_field": fact.Field}),
	})
}

func InvalidEvidenceDiagnostic(subjectID string, evidenceErr error) (contract.Diagnostic, error) {
	if evidenceErr == nil {
		evidenceErr = ErrInvalidEvidence
	}
	return BuildDiagnostic(DiagnosticRequest{
		Code: DiagnosticCodeInvalidEvidence, Level: DiagnosticLevelWarn, Phase: contract.PhaseRisk,
		SubjectID: subjectID, Message: "evidence could not be validated",
		Details: mustDiagnosticDetails(map[string]any{"error": evidenceErr.Error()}),
	})
}

func InvalidRuleDiagnostic(rule Rule, ruleErr error) (contract.Diagnostic, error) {
	if ruleErr == nil {
		ruleErr = fmt.Errorf("rule validation failed")
	}
	return BuildDiagnostic(DiagnosticRequest{
		Code: DiagnosticCodeInvalidRule, Level: DiagnosticLevelError, Phase: contract.PhaseRisk,
		SubjectID: "", Message: "rule construction is invalid",
		Details: mustDiagnosticDetails(map[string]any{"error": ruleErr.Error(), "rule_id": rule.ID, "rule_version": rule.Version}),
	})
}

func validateDiagnosticRequest(request DiagnosticRequest) error {
	if !validDiagnosticCode(request.Code) {
		return fmt.Errorf("invalid code %q", request.Code)
	}
	switch request.Level {
	case DiagnosticLevelInfo, DiagnosticLevelWarn, DiagnosticLevelError:
	default:
		return fmt.Errorf("invalid level %q", request.Level)
	}
	if !validDiagnosticPhase(request.Phase) {
		return fmt.Errorf("invalid phase %q", request.Phase)
	}
	if !utf8.ValidString(request.SubjectID) || !utf8.ValidString(request.Message) {
		return fmt.Errorf("diagnostic text is not valid UTF-8")
	}
	if !utf8.ValidString(request.Code) || strings.TrimSpace(request.Message) == "" {
		return fmt.Errorf("diagnostic code or message is empty")
	}
	if utf8.RuneCountInString(request.Message) > 1000 {
		return fmt.Errorf("diagnostic message exceeds 1000 characters")
	}
	return nil
}

func normalizeDiagnosticDetails(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, fmt.Errorf("details are not valid JSON: %w", err)
	}
	if value == nil {
		return nil, fmt.Errorf("details must be an object")
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, fmt.Errorf("details must be an object")
	}
	normalized, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("normalize details: %w", err)
	}
	return normalized, nil
}

func mustDiagnosticDetails(value map[string]any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

func validDiagnosticCode(value string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	if len(value) < 2 {
		return false
	}
	for index, char := range value {
		if (char >= 'A' && char <= 'Z') || (index > 0 && char >= '0' && char <= '9') || (index > 0 && char == '_') {
			continue
		}
		return false
	}
	return true
}

func validDiagnosticPhase(value contract.Phase) bool {
	switch value {
	case contract.PhaseInput, contract.PhaseProfile, contract.PhaseFacts, contract.PhaseRisk,
		contract.PhaseAI, contract.PhaseAggregate, contract.PhaseReport:
		return true
	default:
		return false
	}
}
