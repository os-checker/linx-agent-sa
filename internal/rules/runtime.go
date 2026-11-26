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
	"encoding/json"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/schemas"
)

// FromValidated adapts public loader DTOs without changing rule semantics.
func FromValidated(r schemas.Rule) Rule {
	out := Rule{SchemaVersion: r.SchemaVersion, ID: r.ID, Version: r.Version, Status: r.Status, Title: r.Title, Category: r.Category, AppliesTo: r.AppliesTo, Severity: contract.Severity(r.Severity), Confidence: contract.Confidence(r.Confidence), OutputKind: RuleOutputKind(r.OutputKind), When: fromExpression(r.When), SeverityFrom: r.SeverityFrom, Evidence: EvidencePolicy{MinCount: int(r.Evidence.MinCount), Roles: r.Evidence.Roles, RequireLocatable: r.Evidence.RequireLocatable}, Remediation: r.Remediation}
	for _, op := range r.Operators {
		out.Operators = append(out.Operators, RuleOperator(op))
	}
	out.SeverityByFactLevel = map[string]contract.Severity{}
	for k, v := range r.SeverityByFactLevel {
		out.SeverityByFactLevel[k] = contract.Severity(v)
	}
	out.ConfidenceByFactLevel = map[string]contract.Confidence{}
	for k, v := range r.ConfidenceByFactLevel {
		out.ConfidenceByFactLevel[k] = contract.Confidence(v)
	}
	for _, c := range r.Cases {
		out.Cases = append(out.Cases, RuleCase{ID: c.ID, OutputKind: RuleOutputKind(c.OutputKind), When: fromExpression(c.When), Severity: contract.Severity(c.Severity), Confidence: contract.Confidence(c.Confidence), SeverityByFactLevel: severityMap(c.SeverityByFactLevel), ConfidenceByFactLevel: confidenceMap(c.ConfidenceByFactLevel), SeverityByArgumentState: severityMap(c.SeverityByArgumentState), ConfidenceByArgumentState: confidenceMap(c.ConfidenceByArgumentState)})
	}
	return out
}
func fromExpression(e schemas.RuleExpression) RuleExpression {
	out := RuleExpression{Op: RuleOperator(e.Op), Value: e.Value, HasValue: e.HasValue}
	if e.Fact != nil {
		out.Fact = &RuleFact{Type: e.Fact.Type, Field: e.Fact.Field}
	}
	for _, v := range e.All {
		out.All = append(out.All, fromExpression(v))
	}
	for _, v := range e.Any {
		out.Any = append(out.Any, fromExpression(v))
	}
	if e.Not != nil {
		x := fromExpression(*e.Not)
		out.Not = &x
	}
	return out
}

type Capability struct{ Set schemas.ValidatedRuleSet }

func (c *Capability) Descriptor() contract.CapabilityDescriptor {
	digest, _ := common.CanonicalDigest(json.RawMessage(`{"type":"object"}`))
	return contract.CapabilityDescriptor{ID: EngineProducer, Version: "v1", APIVersion: contract.APIVersion, Kind: "builtin", Phase: contract.PhaseRisk, Core: true, Requires: []string{"python.parser", "profile.resolver", "dependency.parser"}, Optional: []string{"skill.text", "mcp.static"}, Consumes: []string{"RiskSignal", "Call", "SensitiveMaterial", "LocalFlow", "Permission", "VulnerabilityMatch"}, Emits: []string{"Finding", "Preview", "Diagnostic"}, Conflicts: []string{}, ConfigSchemaDigest: digest}
}
func (c *Capability) Validate(ctx context.Context, config contract.EffectiveConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := runtimeBudget(config)
	return err
}
func (c *Capability) Plan(ctx context.Context, p contract.PlanningContext) ([]contract.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tasks := []contract.Task{}
	for _, pack := range c.Set.Packs() {
		raw, _ := json.Marshal(map[string]string{"pack_id": pack.PackID})
		tasks = append(tasks, contract.Task{ID: "task:" + common.SHA256Hex(raw), Producer: EngineProducer, Phase: contract.PhaseRisk, Type: "rules.evaluate", SubjectIDs: []string{}, Payload: raw})
	}
	return tasks, nil
}
func (c *Capability) Execute(ctx context.Context, e contract.ExecutionContext, t contract.Task) (contract.MutationBatch, error) {
	var payload struct {
		PackID string `json:"pack_id"`
	}
	if err := json.Unmarshal(t.Payload, &payload); err != nil {
		return contract.MutationBatch{}, err
	}
	packID := payload.PackID
	set := FrozenRuleSet{}
	for _, p := range c.Set.Packs() {
		if p.PackID == packID {
			set.PackID = p.PackID
			set.Version = p.Version
			set.Digest = p.Digest
		}
	}
	for _, r := range c.Set.Rules() {
		if r.Pack.PackID == packID {
			set.Rules = append(set.Rules, FromValidated(r))
		}
	}
	budget, err := runtimeBudget(e.Config)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	return Execute(ctx, RuleTask{JobID: e.JobID, RuleSet: set, Snapshot: e.Graph, Budget: budget})
}

func runtimeBudget(config contract.EffectiveConfig) (EvaluationBudget, error) {
	var cfg struct {
		Rules struct {
			Matches           uint32 `json:"max_matches_per_rule"`
			Outputs           uint32 `json:"max_outputs_per_rule"`
			Expressions       uint32 `json:"max_expression_nodes"`
			RuleTimeout       string `json:"rule_timeout"`
			EvaluationTimeout string `json:"evaluation_timeout"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(config.Redacted, &cfg); err != nil {
		return EvaluationBudget{}, err
	}
	budget := EvaluationBudget{MaxCandidatesPerRule: cfg.Rules.Matches, MaxResultsPerRule: cfg.Rules.Outputs, MaxExpressionNodes: cfg.Rules.Expressions}
	for _, limit := range []struct {
		raw    string
		target *time.Duration
	}{
		{cfg.Rules.RuleTimeout, &budget.RuleTimeout},
		{cfg.Rules.EvaluationTimeout, &budget.EvaluationTimeout},
	} {
		if limit.raw == "" {
			continue
		}
		duration, err := time.ParseDuration(limit.raw)
		if err != nil || duration <= 0 {
			return EvaluationBudget{}, common.NewError(common.ErrorCFGSchemaInvalid, "rule timeout must be a positive duration", nil, err)
		}
		*limit.target = duration
	}
	return budget, nil
}

func severityMap(in map[string]string) map[string]contract.Severity {
	out := map[string]contract.Severity{}
	for k, v := range in {
		out[k] = contract.Severity(v)
	}
	return out
}
func confidenceMap(in map[string]string) map[string]contract.Confidence {
	out := map[string]contract.Confidence{}
	for k, v := range in {
		out[k] = contract.Confidence(v)
	}
	return out
}
