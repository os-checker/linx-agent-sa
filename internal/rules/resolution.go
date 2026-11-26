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
	"fmt"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func ResolveSeverityAndConfidence(rule Rule, candidate Candidate, selectedCase *RuleCase) (contract.Severity, contract.Confidence, error) {
	factLevel, err := candidateFactLevel(candidate)
	if err != nil {
		return "", "", err
	}
	argumentState, err := candidateArgumentState(candidate)
	if err != nil {
		return "", "", err
	}

	severity, err := resolveSeverity(rule, candidate, selectedCase, factLevel, argumentState)
	if err != nil {
		return "", "", err
	}
	confidence, err := resolveConfidence(rule, selectedCase, factLevel, argumentState)
	if err != nil {
		return "", "", err
	}
	return severity, confidence, nil
}

func resolveSeverity(rule Rule, candidate Candidate, selectedCase *RuleCase, factLevel, argumentState string) (contract.Severity, error) {
	if selectedCase != nil {
		if value, ok := selectedCase.SeverityByArgumentState[argumentState]; ok && value != "" {
			return validateSeverity(value)
		}
		if value, ok := selectedCase.SeverityByFactLevel[factLevel]; ok && value != "" {
			return validateSeverity(value)
		}
		if selectedCase.Severity != "" {
			return validateSeverity(selectedCase.Severity)
		}
	}
	if rule.SeverityFrom != "" {
		value, exists, err := ResolveFactValue(candidate, RuleFact{Type: candidate.Node.Type, Field: rule.SeverityFrom})
		if err != nil {
			return "", err
		}
		if exists {
			severity, ok := value.(string)
			if !ok || strings.TrimSpace(severity) == "" {
				return "", fmt.Errorf("rules: severity_from must resolve to a string")
			}
			return validateSeverity(contract.Severity(severity))
		}
	}
	if value, ok := rule.SeverityByFactLevel[factLevel]; ok && value != "" {
		return validateSeverity(value)
	}
	return validateSeverity(rule.Severity)
}

func resolveConfidence(rule Rule, selectedCase *RuleCase, factLevel, argumentState string) (contract.Confidence, error) {
	if selectedCase != nil {
		if value, ok := selectedCase.ConfidenceByArgumentState[argumentState]; ok && value != "" {
			return validateConfidence(value)
		}
		if value, ok := selectedCase.ConfidenceByFactLevel[factLevel]; ok && value != "" {
			return validateConfidence(value)
		}
		if selectedCase.Confidence != "" {
			return validateConfidence(selectedCase.Confidence)
		}
	}
	if value, ok := rule.ConfidenceByFactLevel[factLevel]; ok && value != "" {
		return validateConfidence(value)
	}
	return validateConfidence(rule.Confidence)
}

func candidateFactLevel(candidate Candidate) (string, error) {
	if candidate.FactLevel != "" {
		return string(candidate.FactLevel), nil
	}
	value, exists, err := ResolveFactValue(candidate, RuleFact{Type: candidate.Node.Type, Field: "properties.fact_level"})
	if err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("rules: fact_level must be a string")
	}
	return text, nil
}

func candidateArgumentState(candidate Candidate) (string, error) {
	if candidate.ArgumentState != "" {
		return candidate.ArgumentState, nil
	}
	value, exists, err := ResolveFactValue(candidate, RuleFact{Type: candidate.Node.Type, Field: "properties.argument_state"})
	if err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("rules: argument_state must be a string")
	}
	return text, nil
}

func validateSeverity(value contract.Severity) (contract.Severity, error) {
	switch value {
	case contract.SeverityCritical, contract.SeverityHigh, contract.SeverityMedium, contract.SeverityLow, contract.SeverityUnknown:
		return value, nil
	default:
		return "", fmt.Errorf("rules: invalid severity %q", value)
	}
}

func validateConfidence(value contract.Confidence) (contract.Confidence, error) {
	switch value {
	case contract.ConfidenceHigh, contract.ConfidenceMedium, contract.ConfidenceLow:
		return value, nil
	default:
		return "", fmt.Errorf("rules: invalid confidence %q", value)
	}
}
