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
	"errors"
	"fmt"
	"strings"
	"time"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var ErrInvalidRule = errors.New("rules: invalid rule")

type RuleOutputKind string

const (
	RuleSchemaVersion = "rule/v1"
	RuleStatusFormal  = "formal"

	OutputKindFinding RuleOutputKind = "finding"
	OutputKindPreview RuleOutputKind = "preview"
)

type RuleOperator string

const (
	OperatorEqual          RuleOperator = "eq"
	OperatorNotEqual       RuleOperator = "ne"
	OperatorIn             RuleOperator = "in"
	OperatorNotIn          RuleOperator = "not_in"
	OperatorExists         RuleOperator = "exists"
	OperatorContains       RuleOperator = "contains"
	OperatorStartsWith     RuleOperator = "starts_with"
	OperatorEndsWith       RuleOperator = "ends_with"
	OperatorMatchesRE2     RuleOperator = "matches_re2"
	OperatorGreaterThan    RuleOperator = "gt"
	OperatorGreaterOrEqual RuleOperator = "ge"
	OperatorLessThan       RuleOperator = "lt"
	OperatorLessOrEqual    RuleOperator = "le"
	OperatorSetIntersects  RuleOperator = "set_intersects"
	OperatorPathUnder      RuleOperator = "path_under"
	OperatorAll            RuleOperator = "all"
	OperatorAny            RuleOperator = "any"
	OperatorNot            RuleOperator = "not"
)

type RuleFact struct {
	Type  string
	Field string
}

type RuleExpression struct {
	Fact     *RuleFact
	Op       RuleOperator
	Value    any
	All      []RuleExpression
	Any      []RuleExpression
	Not      *RuleExpression
	HasValue bool
}

type EvidencePolicy struct {
	MinCount         int
	Roles            []string
	RequireLocatable bool
}

type RuleCase struct {
	OutputKind                RuleOutputKind
	ID                        string
	When                      RuleExpression
	Severity                  contract.Severity
	Confidence                contract.Confidence
	SeverityByFactLevel       map[string]contract.Severity
	ConfidenceByFactLevel     map[string]contract.Confidence
	SeverityByArgumentState   map[string]contract.Severity
	ConfidenceByArgumentState map[string]contract.Confidence
}

type Rule struct {
	SchemaVersion         string
	ID                    string
	Version               string
	Status                string
	Title                 string
	Category              string
	AppliesTo             []string
	Severity              contract.Severity
	Confidence            contract.Confidence
	OutputKind            RuleOutputKind
	Operators             []RuleOperator
	When                  RuleExpression
	Cases                 []RuleCase
	SeverityFrom          string
	SeverityByFactLevel   map[string]contract.Severity
	ConfidenceByFactLevel map[string]contract.Confidence
	Evidence              EvidencePolicy
	Remediation           string
}

type Candidate struct {
	ID                string
	SubjectID         string
	Node              contract.Node
	Evidence          []contract.Evidence
	EvidenceRoles     map[string]string
	EvidenceLocatable map[string]bool
	FactLevel         contract.FactLevel
	ArgumentState     string
}

type ResultEvidence struct {
	ID   string
	Role string
}

type RuleResult struct {
	RuleID      string
	RuleVersion string
	CandidateID string
	SubjectID   string
	CaseID      string
	OutputKind  RuleOutputKind
	Severity    contract.Severity
	Confidence  contract.Confidence
	Evidence    []ResultEvidence
	Matched     bool
}

type EvaluationBudget struct {
	MaxRules             uint32
	MaxCandidatesPerRule uint32
	MaxResultsPerRule    uint32
	MaxExpressionNodes   uint32
	RuleTimeout          time.Duration
	EvaluationTimeout    time.Duration
}

type RuleBudget = EvaluationBudget

type EvaluationContext struct {
	index    *selectionIndex
	JobID    string
	RuleSet  FrozenRuleSet
	Snapshot RuleSnapshot
	Budget   EvaluationBudget
}

func (expr RuleExpression) Validate() error {
	branches := 0
	if expr.Fact != nil {
		branches++
	}
	if len(expr.All) > 0 {
		branches++
	}
	if len(expr.Any) > 0 {
		branches++
	}
	if expr.Not != nil {
		branches++
	}
	if branches != 1 {
		return fmt.Errorf("rules: expression must contain exactly one node")
	}
	if expr.Fact != nil {
		if strings.TrimSpace(expr.Fact.Type) == "" || strings.TrimSpace(expr.Fact.Field) == "" {
			return fmt.Errorf("rules: fact type and field are required")
		}
		if expr.Op == "" {
			return fmt.Errorf("rules: fact operator is empty")
		}
		if expr.Op != OperatorExists && !expr.HasValue {
			return fmt.Errorf("rules: operator %q requires a value", expr.Op)
		}
		return nil
	}
	if len(expr.All) > 0 {
		for i := range expr.All {
			if err := expr.All[i].Validate(); err != nil {
				return fmt.Errorf("rules: all[%d]: %w", i, err)
			}
		}
		return nil
	}
	if len(expr.Any) > 0 {
		for i := range expr.Any {
			if err := expr.Any[i].Validate(); err != nil {
				return fmt.Errorf("rules: any[%d]: %w", i, err)
			}
		}
		return nil
	}
	return expr.Not.Validate()
}

func (policy EvidencePolicy) Validate() error {
	if policy.MinCount < 1 || len(policy.Roles) == 0 || !policy.RequireLocatable {
		return fmt.Errorf("rules: invalid evidence policy")
	}
	return nil
}

func (rule Rule) Validate() error {
	if rule.SchemaVersion != RuleSchemaVersion || strings.TrimSpace(rule.ID) == "" || strings.TrimSpace(rule.Version) == "" {
		return fmt.Errorf("%w: invalid rule identity", ErrInvalidRule)
	}
	if rule.Status != RuleStatusFormal || len(rule.AppliesTo) == 0 {
		return fmt.Errorf("%w: invalid rule metadata", ErrInvalidRule)
	}
	if rule.OutputKind != OutputKindFinding && rule.OutputKind != OutputKindPreview {
		return fmt.Errorf("%w: unsupported output kind %q", ErrInvalidRule, rule.OutputKind)
	}
	for _, c := range rule.Cases {
		if c.OutputKind != "" && c.OutputKind != OutputKindFinding && c.OutputKind != OutputKindPreview {
			return fmt.Errorf("%w: invalid case output kind", ErrInvalidRule)
		}
	}
	if err := rule.When.Validate(); err != nil {
		return fmt.Errorf("%w: when: %w", ErrInvalidRule, err)
	}
	if err := rule.Evidence.Validate(); err != nil {
		return fmt.Errorf("%w: evidence: %w", ErrInvalidRule, err)
	}
	return nil
}

func (candidate Candidate) Validate() error {
	if strings.TrimSpace(candidate.ID) == "" || strings.TrimSpace(candidate.SubjectID) == "" || strings.TrimSpace(candidate.Node.ID) == "" {
		return fmt.Errorf("rules: invalid candidate identity")
	}
	return nil
}

func (result RuleResult) Validate() error {
	if strings.TrimSpace(result.RuleID) == "" || strings.TrimSpace(result.RuleVersion) == "" ||
		strings.TrimSpace(result.CandidateID) == "" || strings.TrimSpace(result.SubjectID) == "" {
		return fmt.Errorf("rules: invalid result identity")
	}
	if !result.Matched {
		return fmt.Errorf("rules: unmatched result cannot be emitted")
	}
	return nil
}
