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

package schemas

import (
	"errors"

	"example.com/linx-agent-sa/internal/common"
)

var (
	ErrRuleSchemaInvalid         = errors.New("schemas: rule schema invalid")
	ErrRuleDigestMismatch        = errors.New("schemas: rule digest mismatch")
	ErrRuleBudgetExceeded        = errors.New("schemas: rule budget exceeded")
	errRuleFileByteLimitExceeded = errors.New("schemas: rule file byte limit exceeded")
)

func schemaError(message string, details map[string]any, cause error) error {
	if cause == nil {
		cause = ErrRuleSchemaInvalid
	} else if !errors.Is(cause, ErrRuleSchemaInvalid) {
		cause = errors.Join(ErrRuleSchemaInvalid, cause)
	}
	return common.NewError(common.ErrorRuleSchemaInvalid, message, details, cause)
}

func digestError(message string, details map[string]any, cause error) error {
	if cause == nil {
		cause = ErrRuleDigestMismatch
	} else if !errors.Is(cause, ErrRuleDigestMismatch) {
		cause = errors.Join(ErrRuleDigestMismatch, cause)
	}
	return common.NewError(common.ErrorRuleDigestMismatch, message, details, cause)
}

func budgetError(message string, details map[string]any, cause error) error {
	if cause == nil {
		cause = ErrRuleBudgetExceeded
	} else if !errors.Is(cause, ErrRuleBudgetExceeded) {
		cause = errors.Join(ErrRuleBudgetExceeded, cause)
	}
	return common.NewError(common.ErrorRuleBudgetExceeded, message, details, cause)
}

func sourceDetails(source RulePackSource) map[string]any {
	return map[string]any{"source_kind": string(source.Kind)}
}

func pathDetails(source RulePackSource, relativePath string) map[string]any {
	details := sourceDetails(source)
	details["relative_path"] = relativePath
	return details
}

func addDetails(base map[string]any, key string, value any) map[string]any {
	if base == nil {
		base = make(map[string]any)
	}
	base[key] = value
	return base
}
