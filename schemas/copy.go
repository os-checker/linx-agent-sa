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

import "encoding/json"

func clonePack(pack FrozenPack) FrozenPack {
	pack.ManifestJSON = cloneBytes(pack.ManifestJSON)
	return pack
}

func clonePacks(in []FrozenPack) []FrozenPack {
	if in == nil {
		return nil
	}
	out := make([]FrozenPack, len(in))
	for i := range in {
		out[i] = clonePack(in[i])
	}
	return out
}

func cloneRules(in []Rule) []Rule {
	if in == nil {
		return nil
	}
	out := make([]Rule, len(in))
	for i := range in {
		out[i] = cloneRule(in[i])
	}
	return out
}

func cloneRule(rule Rule) Rule {
	rule.AppliesTo = cloneStringSlice(rule.AppliesTo)
	rule.Operators = cloneOperatorSlice(rule.Operators)
	rule.When = cloneExpression(rule.When)
	rule.Cases = cloneCases(rule.Cases)
	rule.SeverityByFactLevel = cloneStringMap(rule.SeverityByFactLevel)
	rule.ConfidenceByFactLevel = cloneStringMap(rule.ConfidenceByFactLevel)
	rule.Evidence.Roles = cloneStringSlice(rule.Evidence.Roles)
	return rule
}

func cloneCases(in []RuleCase) []RuleCase {
	if in == nil {
		return nil
	}
	out := make([]RuleCase, len(in))
	for i := range in {
		out[i] = RuleCase{
			ID:                        in[i].ID,
			OutputKind:                in[i].OutputKind,
			When:                      cloneExpression(in[i].When),
			Severity:                  in[i].Severity,
			Confidence:                in[i].Confidence,
			SeverityByFactLevel:       cloneStringMap(in[i].SeverityByFactLevel),
			ConfidenceByFactLevel:     cloneStringMap(in[i].ConfidenceByFactLevel),
			SeverityByArgumentState:   cloneStringMap(in[i].SeverityByArgumentState),
			ConfidenceByArgumentState: cloneStringMap(in[i].ConfidenceByArgumentState),
		}
	}
	return out
}

func cloneExpression(expr RuleExpression) RuleExpression {
	out := RuleExpression{Op: expr.Op, HasValue: expr.HasValue}
	if expr.Fact != nil {
		fact := *expr.Fact
		out.Fact = &fact
	}
	if expr.HasValue {
		out.Value = cloneJSONValue(expr.Value)
	}
	out.All = cloneExpressions(expr.All)
	out.Any = cloneExpressions(expr.Any)
	if expr.Not != nil {
		cloned := cloneExpression(*expr.Not)
		out.Not = &cloned
	}
	return out
}

func cloneExpressions(in []RuleExpression) []RuleExpression {
	if in == nil {
		return nil
	}
	out := make([]RuleExpression, len(in))
	for i := range in {
		out[i] = cloneExpression(in[i])
	}
	return out
}

func cloneOperatorSlice(in []RuleOperator) []RuleOperator {
	if in == nil {
		return nil
	}
	out := make([]RuleOperator, len(in))
	copy(out, in)
	return out
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneRawMessage(in json.RawMessage) json.RawMessage {
	return json.RawMessage(cloneBytes(in))
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneJSONValue(value any) any {
	switch v := value.(type) {
	case nil, bool, string, json.Number:
		return v
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = cloneJSONValue(v[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = cloneJSONValue(item)
		}
		return out
	case []string:
		return cloneStringSlice(v)
	default:
		return v
	}
}
