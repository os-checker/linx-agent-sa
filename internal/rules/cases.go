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
	"context"
	"fmt"
)

func SelectCase(ctx context.Context, rule Rule, candidate Candidate, registry OperatorRegistry) (*RuleCase, error) {
	return selectCaseWithBudget(ctx, rule, candidate, registry, DefaultMaxExpressionNodes, nil)
}

func selectCaseWithBudget(ctx context.Context, rule Rule, candidate Candidate, registry OperatorRegistry, maxNodes uint32, used *uint32) (*RuleCase, error) {
	for index := range rule.Cases {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		matched, err := evaluateBoundedASTWithCounter(ctx, rule.Cases[index].When, candidate, maxNodes, registry.Evaluate, used)
		if err != nil {
			return nil, fmt.Errorf("rules: case[%d] %q: %w", index, rule.Cases[index].ID, err)
		}
		if matched {
			selected := rule.Cases[index]
			return &selected, nil
		}
	}
	return nil, nil
}

func FirstMatchingCase(ctx context.Context, rule Rule, candidate Candidate, registry OperatorRegistry) (*RuleCase, error) {
	return SelectCase(ctx, rule, candidate, registry)
}
