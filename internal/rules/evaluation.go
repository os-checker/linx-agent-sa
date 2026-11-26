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
	"reflect"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrRuleOutputMaterialization = errors.New("rules: output materialization failed")

type RuleOutputs struct {
	Results     []RuleResult
	Findings    []contract.Finding
	Previews    []Preview
	Diagnostics []contract.Diagnostic
}

func EvaluateAndBuildMutationBatch(ctx context.Context, task RuleTask, registry OperatorRegistry, selector CandidateSelector) (contract.MutationBatch, error) {
	return evaluateAndBuildMutationBatch(ctx, task, registry, adaptCandidateSelector(selector))
}

func evaluateAndBuildMutationBatch(ctx context.Context, task RuleTask, registry OperatorRegistry, selector candidateBatchSelector) (contract.MutationBatch, error) {
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	if err := task.Validate(); err != nil {
		return contract.MutationBatch{}, publicRuleError(err)
	}
	results, diagnostics, err := evaluateRuleSetWithBatches(ctx, task.EvaluationContext(), registry, selector, true)
	if err != nil {
		return contract.MutationBatch{}, publicRuleError(err)
	}
	outputs, err := MaterializeRuleOutputs(task.RuleSet, results)
	if err != nil {
		return contract.MutationBatch{}, publicRuleError(err)
	}
	outputs.Diagnostics = append(outputs.Diagnostics, diagnostics...)
	batch, err := BuildRuleResultMutationBatch(RuleMutationInput{
		JobID: task.JobID, RuleSet: task.RuleSet,
		Findings: outputs.Findings, Previews: outputs.Previews, Diagnostics: outputs.Diagnostics,
	})
	return batch, publicRuleError(err)
}

func publicRuleError(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if _, ok := common.CodeOf(err); ok {
		return err
	}
	return common.NewError(common.ErrorRuleSchemaInvalid, "rule execution failed", nil, err)
}

func diagnosticLimit(value any) uint32 {
	rv := reflect.ValueOf(value)
	if !rv.IsValid() {
		return 0
	}
	switch rv.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return uint32(rv.Uint())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if rv.Int() > 0 {
			return uint32(rv.Int())
		}
	}
	return 0
}

func ExecuteWithSelector(ctx context.Context, task RuleTask, selector CandidateSelector) (contract.MutationBatch, error) {
	return EvaluateAndBuildMutationBatch(ctx, task, NewOperatorRegistry(), selector)
}

func MaterializeRuleOutputs(ruleSet FrozenRuleSet, results []RuleResult) (RuleOutputs, error) {
	if err := ruleSet.Validate(); err != nil {
		return RuleOutputs{}, err
	}
	rulesByIdentity := make(map[string]Rule, len(ruleSet.Rules))
	for _, rule := range ruleSet.Rules {
		key := rule.ID + "\x00" + rule.Version
		if _, exists := rulesByIdentity[key]; exists {
			return RuleOutputs{}, fmt.Errorf("%w: duplicate rule %s@%s", ErrRuleOutputMaterialization, rule.ID, rule.Version)
		}
		rulesByIdentity[key] = rule
	}

	unique, err := DeduplicateRuleResults(results)
	if err != nil {
		return RuleOutputs{}, err
	}
	outputs := RuleOutputs{
		Results: unique, Findings: []contract.Finding{},
		Previews: []Preview{}, Diagnostics: []contract.Diagnostic{},
	}
	for _, result := range unique {
		rule, exists := rulesByIdentity[result.RuleID+"\x00"+result.RuleVersion]
		if !exists {
			return RuleOutputs{}, fmt.Errorf("%w: result references unknown rule %s@%s", ErrRuleOutputMaterialization, result.RuleID, result.RuleVersion)
		}
		candidate := Candidate{
			ID: result.CandidateID, SubjectID: result.SubjectID,
			Node: contract.Node{ID: result.CandidateID},
		}
		expectedKind := rule.OutputKind
		if result.CaseID != "" {
			found := false
			for _, c := range rule.Cases {
				if c.ID == result.CaseID {
					found = true
					if c.OutputKind != "" {
						expectedKind = c.OutputKind
					}
					break
				}
			}
			if !found {
				return RuleOutputs{}, fmt.Errorf("%w: unknown result case", ErrRuleOutputMaterialization)
			}
		}
		if expectedKind != result.OutputKind {
			return RuleOutputs{}, fmt.Errorf("%w: result output kind differs from selected case", ErrRuleOutputMaterialization)
		}
		// The evaluated case may override the rule's default output kind.
		effectiveRule := rule
		effectiveRule.OutputKind = result.OutputKind
		switch result.OutputKind {
		case OutputKindFinding:
			finding, err := GenerateFinding(effectiveRule, ruleSet, candidate, result.Evidence, result.Severity, result.Confidence)
			if err != nil {
				return RuleOutputs{}, err
			}
			outputs.Findings = append(outputs.Findings, finding)
		case OutputKindPreview:
			preview, err := GeneratePreview(effectiveRule, ruleSet, candidate, result.Evidence, result.Confidence, rule.Remediation)
			if err != nil {
				return RuleOutputs{}, err
			}
			outputs.Previews = append(outputs.Previews, preview)
		default:
			return RuleOutputs{}, fmt.Errorf("%w: unsupported output kind %q", ErrRuleOutputMaterialization, result.OutputKind)
		}
	}
	return outputs, nil
}
