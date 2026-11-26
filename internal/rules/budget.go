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
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	DefaultMaxRules             uint32 = 1000
	DefaultMaxCandidatesPerRule uint32 = 100000
	DefaultMaxResultsPerRule    uint32 = 1000
	DefaultRuleTimeout                 = 60 * time.Second
	DefaultEvaluationTimeout           = 240 * time.Second
)

var (
	ErrEvaluationBudgetExceeded = errors.New("rules: evaluation budget exceeded")
	ErrRuleCountBudgetExceeded  = errors.New("rules: rule count budget exceeded")
	ErrCandidateBudgetExceeded  = errors.New("rules: candidate budget exceeded")
	ErrResultBudgetExceeded     = errors.New("rules: result budget exceeded")
)

type CandidateSelector func(context.Context, EvaluationContext, Rule) ([]Candidate, error)

func (budget EvaluationBudget) WithDefaults() EvaluationBudget {
	if budget.MaxRules == 0 {
		budget.MaxRules = DefaultMaxRules
	}
	if budget.MaxCandidatesPerRule == 0 {
		budget.MaxCandidatesPerRule = DefaultMaxCandidatesPerRule
	}
	if budget.MaxResultsPerRule == 0 {
		budget.MaxResultsPerRule = DefaultMaxResultsPerRule
	}
	if budget.MaxExpressionNodes == 0 {
		budget.MaxExpressionNodes = DefaultMaxExpressionNodes
	}
	if budget.RuleTimeout == 0 {
		budget.RuleTimeout = DefaultRuleTimeout
	}
	if budget.EvaluationTimeout == 0 {
		budget.EvaluationTimeout = DefaultEvaluationTimeout
	}
	return budget
}

func (budget EvaluationBudget) Validate() error {
	normalized := budget.WithDefaults()
	if normalized.MaxRules == 0 || normalized.MaxCandidatesPerRule == 0 ||
		normalized.MaxResultsPerRule == 0 || normalized.MaxExpressionNodes == 0 {
		return ruleBudgetError(fmt.Errorf("%w: zero limit", ErrEvaluationBudgetExceeded), nil)
	}
	if normalized.RuleTimeout < 0 || normalized.EvaluationTimeout < 0 {
		return ruleBudgetError(fmt.Errorf("%w: negative timeout", ErrEvaluationBudgetExceeded), nil)
	}
	return nil
}

func ruleBudgetError(cause error, details map[string]any) error {
	if cause == nil {
		cause = ErrEvaluationBudgetExceeded
	}
	return common.NewError(common.ErrorRuleBudgetExceeded, "rule evaluation budget exceeded", details, cause)
}

func wrapRuleBudgetError(err error, details map[string]any) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, ErrEvaluationBudgetExceeded) || errors.Is(err, ErrRuleCountBudgetExceeded) ||
		errors.Is(err, ErrCandidateBudgetExceeded) || errors.Is(err, ErrResultBudgetExceeded) ||
		errors.Is(err, ErrExpressionBudgetExceeded) {
		return ruleBudgetError(err, details)
	}
	return err
}

func normalizeRuleExecutionError(parent, roundCtx, ruleCtx context.Context, err error, rule Rule, budget EvaluationBudget, details map[string]any) error {
	if err == nil {
		return nil
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	if roundCtx.Err() != nil {
		return roundCtx.Err()
	}
	if ruleCtx.Err() != nil {
		if errors.Is(ruleCtx.Err(), context.DeadlineExceeded) {
			details = cloneBudgetDetails(details)
			details["rule_id"] = rule.ID
			details["budget"] = "rule_timeout"
			details["timeout_ms"] = budget.RuleTimeout.Milliseconds()
			return ruleBudgetError(fmt.Errorf("%w: rule=%s timeout=%s: %w", ErrEvaluationBudgetExceeded, rule.ID, budget.RuleTimeout, context.DeadlineExceeded), details)
		}
		return ruleCtx.Err()
	}
	return wrapRuleBudgetError(err, details)
}

func cloneBudgetDetails(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func isPreviewBudgetFailure(err error) bool {
	if err == nil {
		return false
	}
	if code, ok := common.CodeOf(err); ok {
		return code == common.ErrorRuleBudgetExceeded
	}
	return errors.Is(err, ErrEvaluationBudgetExceeded) || errors.Is(err, ErrRuleCountBudgetExceeded) ||
		errors.Is(err, ErrCandidateBudgetExceeded) || errors.Is(err, ErrResultBudgetExceeded) ||
		errors.Is(err, ErrExpressionBudgetExceeded)
}

func isPreviewEvidenceFailure(err error) bool {
	return errors.Is(err, ErrInvalidEvidence) || errors.Is(err, ErrInsufficientEvidence) || errors.Is(err, ErrEvidenceConflict)
}

func budgetDiagnosticForRule(rule Rule, err error, subjectID string) (contract.Diagnostic, error) {
	var structured common.StructuredError
	if !errors.As(err, &structured) {
		return contract.Diagnostic{}, err
	}
	details := structured.Details()
	if details["budget"] == "rule_timeout" {
		timeoutMS := diagnosticLimit(details["timeout_ms"])
		return RuleTimeoutDiagnostic(rule.ID, subjectID, timeoutMS)
	}
	return BudgetExceededDiagnostic(rule.ID, subjectID, diagnosticLimit(details["limit"]))
}

func EvaluateRuleSet(ctx context.Context, evaluation EvaluationContext, registry OperatorRegistry) ([]RuleResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results, _, err := evaluateRuleSetWithBatches(ctx, evaluation, registry, selectCandidateBatches, false)
	return results, publicRuleError(err)
}

func EvaluateRuleSetWithSelector(ctx context.Context, evaluation EvaluationContext, registry OperatorRegistry, selector CandidateSelector) ([]RuleResult, error) {
	results, _, err := evaluateRuleSetWithSelector(ctx, evaluation, registry, selector, false)
	return results, publicRuleError(err)
}

// evaluateRuleSetWithSelector evaluates rules one at a time. When
// continuePreview is enabled, a preview-only budget failure is isolated to
// that rule: its local results are discarded, a diagnostic is retained, and
// later rules still run. Formal-rule failures and whole-round failures remain
// atomic errors.
func evaluateRuleSetWithSelector(ctx context.Context, evaluation EvaluationContext, registry OperatorRegistry, selector CandidateSelector, continuePreview bool) ([]RuleResult, []contract.Diagnostic, error) {
	return evaluateRuleSetWithBatches(ctx, evaluation, registry, adaptCandidateSelector(selector), continuePreview)
}

func evaluateRuleSetWithBatches(ctx context.Context, evaluation EvaluationContext, registry OperatorRegistry, selector candidateBatchSelector, continuePreview bool) ([]RuleResult, []contract.Diagnostic, error) {
	if selector == nil {
		return nil, nil, ruleBudgetError(fmt.Errorf("%w: candidate selector is nil", ErrEvaluationBudgetExceeded), nil)
	}
	if err := evaluation.RuleSet.Validate(); err != nil {
		return nil, nil, err
	}
	budget := evaluation.Budget.WithDefaults()
	if err := budget.Validate(); err != nil {
		return nil, nil, err
	}
	if len(evaluation.RuleSet.Rules) > int(budget.MaxRules) {
		return nil, nil, ruleBudgetError(fmt.Errorf("%w: got=%d limit=%d", ErrRuleCountBudgetExceeded, len(evaluation.RuleSet.Rules), budget.MaxRules), map[string]any{"limit": budget.MaxRules, "got": len(evaluation.RuleSet.Rules)})
	}
	roundCtx, roundCancel := context.WithTimeout(ctx, budget.EvaluationTimeout)
	defer roundCancel()
	if registry.operators == nil {
		registry = NewOperatorRegistry()
	}

	results := make([]RuleResult, 0)
	diagnostics := make([]contract.Diagnostic, 0)
	resultCounts := make(map[string]uint32)
	for _, rule := range evaluation.RuleSet.StableRules() {
		if err := roundCtx.Err(); err != nil {
			return nil, nil, err
		}
		if err := rule.Validate(); err != nil {
			if continuePreview && rule.OutputKind == OutputKindPreview {
				diagnostic, diagnosticErr := InvalidRuleDiagnostic(rule, err)
				if diagnosticErr != nil {
					return nil, nil, diagnosticErr
				}
				diagnostics = append(diagnostics, diagnostic)
				continue
			}
			return nil, nil, err
		}
		ruleCtx, ruleCancel := context.WithTimeout(roundCtx, budget.RuleTimeout)
		localStart := len(results)
		ruleEvaluation := evaluation
		ruleEvaluation.Budget = budget
		next, err := selector(ruleCtx, ruleEvaluation, rule)
		err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID, "limit": budget.MaxCandidatesPerRule})
		if err != nil {
			if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
				diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, "")
				ruleCancel()
				if diagnosticErr != nil {
					return nil, nil, diagnosticErr
				}
				diagnostics = append(diagnostics, diagnostic)
				continue
			}
			ruleCancel()
			return nil, nil, err
		}
		previewFailed := false
		var candidates []Candidate
		for {
			if len(candidates) == 0 {
				candidates, err = next()
				if err == nil && len(candidates) > int(budget.MaxCandidatesPerRule) {
					err = fmt.Errorf("%w: rule=%s limit=%d", ErrCandidateBudgetExceeded, rule.ID, budget.MaxCandidatesPerRule)
				}
				err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID, "limit": budget.MaxCandidatesPerRule})
				if err != nil {
					if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
						results = results[:localStart]
						diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, "")
						ruleCancel()
						if diagnosticErr != nil {
							return nil, nil, diagnosticErr
						}
						diagnostics = append(diagnostics, diagnostic)
						previewFailed = true
						break
					}
					ruleCancel()
					return nil, nil, err
				}
				if len(candidates) == 0 {
					break
				}
			}
			candidate := candidates[0]
			candidates[0] = Candidate{} // Release evidence from the consumed window.
			candidates = candidates[1:]
			if err := ruleCtx.Err(); err != nil {
				err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID})
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, candidate.SubjectID)
					if diagnosticErr != nil {
						ruleCancel()
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					previewFailed = true
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			nodesUsed := uint32(0)
			matched, err := evaluateBoundedASTWithCounter(ruleCtx, rule.When, candidate, budget.MaxExpressionNodes, registry.Evaluate, &nodesUsed)
			err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID, "limit": budget.MaxExpressionNodes})
			if err != nil {
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, candidate.SubjectID)
					ruleCancel()
					if diagnosticErr != nil {
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			if !matched {
				continue
			}
			selectedCase, err := selectCaseWithBudget(ruleCtx, rule, candidate, registry, budget.MaxExpressionNodes, &nodesUsed)
			err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID, "limit": budget.MaxExpressionNodes})
			if err != nil {
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, candidate.SubjectID)
					ruleCancel()
					if diagnosticErr != nil {
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			outputKind := rule.OutputKind
			if selectedCase != nil && selectedCase.OutputKind != "" {
				outputKind = selectedCase.OutputKind
			}
			severity, confidence, err := ResolveSeverityAndConfidence(rule, candidate, selectedCase)
			if err != nil {
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewEvidenceFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := InvalidEvidenceDiagnostic(candidate.SubjectID, err)
					if diagnosticErr != nil {
						ruleCancel()
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					previewFailed = true
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			evidence, err := ResolveAndValidateEvidence(ruleCtx, rule.Evidence, candidate)
			if err != nil {
				err = normalizeRuleExecutionError(ctx, roundCtx, ruleCtx, err, rule, budget, map[string]any{"rule_id": rule.ID})
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewBudgetFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, candidate.SubjectID)
					if diagnosticErr != nil {
						ruleCancel()
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					previewFailed = true
					break
				}
				if continuePreview && rule.OutputKind == OutputKindPreview && isPreviewEvidenceFailure(err) {
					results = results[:localStart]
					diagnostic, diagnosticErr := InvalidEvidenceDiagnostic(candidate.SubjectID, err)
					if diagnosticErr != nil {
						ruleCancel()
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					previewFailed = true
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			ruleKey := rule.ID + "\x00" + rule.Version
			if resultCounts[ruleKey] >= budget.MaxResultsPerRule {
				err = ruleBudgetError(fmt.Errorf("%w: rule=%s limit=%d", ErrResultBudgetExceeded, rule.ID, budget.MaxResultsPerRule), map[string]any{"rule_id": rule.ID, "limit": budget.MaxResultsPerRule})
				if continuePreview && rule.OutputKind == OutputKindPreview {
					results = results[:localStart]
					diagnostic, diagnosticErr := budgetDiagnosticForRule(rule, err, candidate.SubjectID)
					ruleCancel()
					if diagnosticErr != nil {
						return nil, nil, diagnosticErr
					}
					diagnostics = append(diagnostics, diagnostic)
					break
				}
				ruleCancel()
				return nil, nil, err
			}
			caseID := ""
			if selectedCase != nil {
				caseID = selectedCase.ID
			}
			results = append(results, RuleResult{
				RuleID: rule.ID, RuleVersion: rule.Version, CandidateID: candidate.ID,
				SubjectID: candidate.SubjectID, CaseID: caseID, OutputKind: outputKind,
				Severity: severity, Confidence: confidence, Evidence: evidence, Matched: true,
			})
			resultCounts[ruleKey]++
		}
		ruleCancel()
		if previewFailed {
			continue
		}
	}
	return StableResults(results), diagnostics, nil
}

func CheckRuleBudget(ruleCount uint32, budget EvaluationBudget) error {
	limit := budget.WithDefaults().MaxRules
	if ruleCount > limit {
		return ruleBudgetError(fmt.Errorf("%w: got=%d limit=%d", ErrRuleCountBudgetExceeded, ruleCount, limit), map[string]any{"got": ruleCount, "limit": limit})
	}
	return nil
}

func CheckCandidateBudget(candidateCount uint32, budget EvaluationBudget) error {
	limit := budget.WithDefaults().MaxCandidatesPerRule
	if candidateCount > limit {
		return ruleBudgetError(fmt.Errorf("%w: got=%d limit=%d", ErrCandidateBudgetExceeded, candidateCount, limit), map[string]any{"got": candidateCount, "limit": limit})
	}
	return nil
}

func CheckResultBudget(resultCount uint32, budget EvaluationBudget) error {
	limit := budget.WithDefaults().MaxResultsPerRule
	if resultCount > limit {
		return ruleBudgetError(fmt.Errorf("%w: got=%d limit=%d", ErrResultBudgetExceeded, resultCount, limit), map[string]any{"got": resultCount, "limit": limit})
	}
	return nil
}

func CheckExpressionBudget(ctx context.Context, expr RuleExpression, candidate Candidate, budget EvaluationBudget, registry OperatorRegistry) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	limit := budget.WithDefaults().MaxExpressionNodes
	if registry.operators == nil {
		registry = NewOperatorRegistry()
	}
	matched, err := EvaluateBoundedAST(ctx, expr, candidate, limit, registry.Evaluate)
	return matched, wrapRuleBudgetError(err, map[string]any{"limit": limit})
}
