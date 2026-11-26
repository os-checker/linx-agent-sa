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
	"errors"
	"fmt"
)

const DefaultMaxExpressionNodes uint32 = 512

var (
	ErrInvalidExpression        = errors.New("rules: invalid expression")
	ErrRecursiveExpression      = errors.New("rules: recursive expression")
	ErrExpressionBudgetExceeded = errors.New("rules: expression node budget exceeded")
)

type LeafEvaluator func(context.Context, RuleExpression, Candidate) (bool, error)

func EvaluateExpression(ctx context.Context, expr RuleExpression, candidate Candidate, leaf LeafEvaluator) (bool, error) {
	return EvaluateBoundedAST(ctx, expr, candidate, DefaultMaxExpressionNodes, leaf)
}

func EvaluateBoundedAST(ctx context.Context, expr RuleExpression, candidate Candidate, maxNodes uint32, leaf LeafEvaluator) (bool, error) {
	return evaluateBoundedASTWithCounter(ctx, expr, candidate, maxNodes, leaf, nil)
}

// evaluateBoundedASTWithCounter evaluates one expression while optionally
// sharing the node counter with sibling expressions (for example a rule's
// when expression and all of its cases). A shared counter makes the caller's
// configured expression budget apply to the complete rule evaluation.
func evaluateBoundedASTWithCounter(ctx context.Context, expr RuleExpression, candidate Candidate, maxNodes uint32, leaf LeafEvaluator, used *uint32) (bool, error) {
	if leaf == nil {
		return false, fmt.Errorf("%w: leaf evaluator is nil", ErrInvalidExpression)
	}
	if maxNodes == 0 {
		maxNodes = DefaultMaxExpressionNodes
	}
	state := expressionState{
		maxNodes: maxNodes,
		stack:    make(map[*RuleExpression]struct{}),
	}
	if used != nil {
		state.visited = *used
	}
	matched, err := state.evaluate(ctx, &expr, candidate, leaf)
	if used != nil {
		*used = state.visited
	}
	return matched, err
}

type expressionState struct {
	visited  uint32
	maxNodes uint32
	stack    map[*RuleExpression]struct{}
}

func (state *expressionState) evaluate(ctx context.Context, expr *RuleExpression, candidate Candidate, leaf LeafEvaluator) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if expr == nil {
		return false, fmt.Errorf("%w: nil node", ErrInvalidExpression)
	}
	if _, recursive := state.stack[expr]; recursive {
		return false, ErrRecursiveExpression
	}
	state.visited++
	if state.visited > state.maxNodes {
		return false, fmt.Errorf("%w: limit=%d", ErrExpressionBudgetExceeded, state.maxNodes)
	}
	state.stack[expr] = struct{}{}
	defer delete(state.stack, expr)

	kind, err := expressionKind(*expr)
	if err != nil {
		return false, err
	}
	switch kind {
	case expressionLeaf:
		return leaf(ctx, *expr, candidate)
	case expressionAll:
		for i := range expr.All {
			matched, err := state.evaluate(ctx, &expr.All[i], candidate, leaf)
			if err != nil {
				return false, fmt.Errorf("rules: all[%d]: %w", i, err)
			}
			if !matched {
				return false, nil
			}
		}
		return true, nil
	case expressionAny:
		for i := range expr.Any {
			matched, err := state.evaluate(ctx, &expr.Any[i], candidate, leaf)
			if err != nil {
				return false, fmt.Errorf("rules: any[%d]: %w", i, err)
			}
			if matched {
				return true, nil
			}
		}
		return false, nil
	case expressionNot:
		matched, err := state.evaluate(ctx, expr.Not, candidate, leaf)
		if err != nil {
			return false, fmt.Errorf("rules: not: %w", err)
		}
		return !matched, nil
	default:
		return false, fmt.Errorf("%w: unknown node kind", ErrInvalidExpression)
	}
}

type expressionNodeKind uint8

const (
	expressionLeaf expressionNodeKind = iota + 1
	expressionAll
	expressionAny
	expressionNot
)

func expressionKind(expr RuleExpression) (expressionNodeKind, error) {
	branches := 0
	kind := expressionNodeKind(0)
	if expr.Fact != nil {
		branches++
		kind = expressionLeaf
	}
	if len(expr.All) > 0 {
		branches++
		kind = expressionAll
	}
	if len(expr.Any) > 0 {
		branches++
		kind = expressionAny
	}
	if expr.Not != nil {
		branches++
		kind = expressionNot
	}
	if branches != 1 {
		return 0, fmt.Errorf("%w: expected exactly one branch", ErrInvalidExpression)
	}
	if kind == expressionLeaf {
		if expr.Op == "" || expr.Fact.Type == "" || expr.Fact.Field == "" {
			return 0, fmt.Errorf("%w: incomplete leaf", ErrInvalidExpression)
		}
		if expr.Op != OperatorExists && !expr.HasValue {
			return 0, fmt.Errorf("%w: operator %q requires value", ErrInvalidExpression, expr.Op)
		}
	}
	return kind, nil
}
