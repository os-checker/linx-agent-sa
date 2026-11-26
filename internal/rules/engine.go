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
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const EngineProducer = "rule.engine"

var (
	ErrInvalidFrozenRuleSet = errors.New("rules: invalid frozen rule set")
	ErrInvalidRuleTask      = errors.New("rules: invalid rule task")
)

// FrozenRuleSet is the immutable identity and validated rule collection used
// by one rule execution. Rules are populated by the rule-pack boundary.
type FrozenRuleSet struct {
	PackID  string
	Version string
	Digest  string
	Rules   []Rule
}

func (set FrozenRuleSet) Validate() error {
	switch {
	case strings.TrimSpace(set.PackID) == "":
		return fmt.Errorf("%w: pack_id is empty", ErrInvalidFrozenRuleSet)
	case strings.TrimSpace(set.Version) == "":
		return fmt.Errorf("%w: version is empty", ErrInvalidFrozenRuleSet)
	case strings.TrimSpace(set.Digest) == "":
		return fmt.Errorf("%w: digest is empty", ErrInvalidFrozenRuleSet)
	default:
		return nil
	}
}

// RuleSnapshot exposes the read-only graph view consumed by rule execution.
type RuleSnapshot interface {
	QueryNodes(context.Context, contract.NodeQuery, contract.PageRequest) (contract.Page[contract.Node], error)
	QueryRelations(context.Context, contract.RelationQuery, contract.PageRequest) (contract.Page[contract.Relation], error)
}

// RuleTask binds a frozen rule set to a read-only snapshot and the owning job.
type RuleTask struct {
	JobID    string
	RuleSet  FrozenRuleSet
	Snapshot RuleSnapshot
	Budget   EvaluationBudget
}

func (task RuleTask) Validate() error {
	if strings.TrimSpace(task.JobID) == "" {
		return fmt.Errorf("%w: job_id is empty", ErrInvalidRuleTask)
	}
	if task.Snapshot == nil {
		return fmt.Errorf("%w: snapshot is nil", ErrInvalidRuleTask)
	}
	if err := task.RuleSet.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRuleTask, err)
	}
	return nil
}

// Execute evaluates the frozen rule set and assembles one deterministic result batch.
func Execute(ctx context.Context, task RuleTask) (contract.MutationBatch, error) {
	return evaluateAndBuildMutationBatch(ctx, task, NewOperatorRegistry(), selectCandidateBatches)
}

func (task RuleTask) EvaluationContext() EvaluationContext {
	return EvaluationContext{
		index:    &selectionIndex{},
		JobID:    task.JobID,
		RuleSet:  task.RuleSet,
		Snapshot: task.Snapshot,
		Budget:   task.Budget,
	}
}
