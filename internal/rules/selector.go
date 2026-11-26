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
	"fmt"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const selectorPageSize uint32 = 1000

// SelectCandidates is the bounded, materializing compatibility API. Production
// evaluation uses selectCandidateBatches and evaluates every batch instead.
func SelectCandidates(ctx context.Context, evaluation EvaluationContext, rule Rule) ([]Candidate, error) {
	next, err := selectCandidateBatches(ctx, evaluation, rule)
	if err != nil {
		return nil, err
	}
	limit := int(evaluation.Budget.WithDefaults().MaxCandidatesPerRule)
	var candidates []Candidate
	for {
		batch, err := next()
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return StableCandidates(candidates), nil
		}
		if len(candidates)+len(batch) > limit {
			return nil, fmt.Errorf("%w: rule=%s limit=%d", ErrCandidateBudgetExceeded, rule.ID, limit)
		}
		candidates = append(candidates, batch...)
	}
}

// candidateBatchSelector opens a deterministic stream. An empty batch means EOF;
// the same rule context, output counter and rollback scope cover the full stream.
type candidateBatchSelector func(context.Context, EvaluationContext, Rule) (func() ([]Candidate, error), error)

func selectCandidateBatches(ctx context.Context, evaluation EvaluationContext, rule Rule) (func() ([]Candidate, error), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if evaluation.Snapshot == nil {
		return nil, fmt.Errorf("rules: candidate selection snapshot is nil")
	}
	if len(rule.AppliesTo) == 0 {
		return nil, fmt.Errorf("rules: candidate selection applies_to is empty")
	}
	factTypes := make(map[string]struct{})
	collectFactTypes(rule.When, factTypes)
	for _, item := range rule.Cases {
		collectFactTypes(item.When, factTypes)
	}
	if len(factTypes) == 0 {
		return nil, fmt.Errorf("rules: candidate selection has no fact type")
	}
	idx := evaluation.index
	if idx == nil {
		idx = &selectionIndex{}
	}
	if err := idx.load(ctx, evaluation); err != nil {
		return nil, err
	}
	subjectTypes := make(map[string]struct{}, len(rule.AppliesTo))
	for _, typ := range rule.AppliesTo {
		subjectTypes[typ] = struct{}{}
	}
	// Use a small working window even if the configured ceiling is large.
	size := min(int(selectorPageSize), int(evaluation.Budget.WithDefaults().MaxCandidatesPerRule))
	nodeIndex, subjectIndex := 0, 0
	var subjects []string
	var fact contract.Node
	return func() ([]Candidate, error) {
		batch := make([]Candidate, 0, size)
		for len(batch) < size {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if subjectIndex >= len(subjects) {
				if nodeIndex >= len(idx.nodes) {
					break
				}
				fact = idx.nodes[nodeIndex]
				nodeIndex++
				if _, wanted := factTypes[fact.Type]; !wanted {
					continue
				}
				var err error
				subjects, err = idx.subjects(ctx, fact.ID, subjectTypes)
				if err != nil {
					return nil, err
				}
				subjectIndex = 0
				if len(subjects) == 0 {
					continue
				}
			}
			candidate := Candidate{ID: fact.ID, SubjectID: subjects[subjectIndex], Node: fact}
			subjectIndex++
			populateCandidateMetadata(&candidate)
			if err := idx.attachEvidence(ctx, evaluation.JobID, &candidate); err != nil {
				return nil, err
			}
			// The index rejects duplicate node IDs; subjects() is sorted and unique.
			// Walking sorted nodes and subjects preserves global candidate order even
			// when one node has enough subjects to cross a batch boundary.
			batch = append(batch, candidate)
		}
		return batch, nil
	}, nil
}

// adaptCandidateSelector preserves the total materialization cap for injected
// slice selectors. They cannot prove a bounded streaming implementation.
func adaptCandidateSelector(selector CandidateSelector) candidateBatchSelector {
	if selector == nil {
		return nil
	}
	return func(ctx context.Context, e EvaluationContext, rule Rule) (func() ([]Candidate, error), error) {
		candidates, err := selector(ctx, e, rule)
		if err != nil {
			return nil, err
		}
		if len(candidates) > int(e.Budget.WithDefaults().MaxCandidatesPerRule) {
			return nil, fmt.Errorf("%w: rule=%s limit=%d", ErrCandidateBudgetExceeded, rule.ID, e.Budget.WithDefaults().MaxCandidatesPerRule)
		}
		candidates = StableCandidates(candidates)
		return func() ([]Candidate, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			batch := candidates
			candidates = nil
			return batch, nil
		}, nil
	}
}

func SelectFacts(ctx context.Context, evaluation EvaluationContext, rule Rule) ([]Candidate, error) {
	return SelectCandidates(ctx, evaluation, rule)
}

func collectFactTypes(expr RuleExpression, types map[string]struct{}) {
	if expr.Fact != nil {
		if expr.Fact.Type != "" {
			types[expr.Fact.Type] = struct{}{}
		}
		return
	}
	for _, child := range expr.All {
		collectFactTypes(child, types)
	}
	for _, child := range expr.Any {
		collectFactTypes(child, types)
	}
	if expr.Not != nil {
		collectFactTypes(*expr.Not, types)
	}
}

func findSubjects(ctx context.Context, factID string, nodes map[string]contract.Node, subjectTypes map[string]struct{}, incoming map[string][]contract.Relation, outgoing map[string][]contract.Relation) ([]string, error) {
	queue := []string{factID}
	visited := map[string]struct{}{factID: {}}
	subjects := make(map[string]struct{})

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current := queue[0]
		queue = queue[1:]
		if node, ok := nodes[current]; ok {
			if _, isSubject := subjectTypes[node.Type]; isSubject {
				subjects[current] = struct{}{}
			}
		}
		for _, relation := range incoming[current] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if _, exists := nodes[relation.FromNode]; !exists {
				continue
			}
			if _, seen := visited[relation.FromNode]; seen {
				continue
			}
			visited[relation.FromNode] = struct{}{}
			queue = append(queue, relation.FromNode)
		}
		// profiles points from Artifact to Agent/SKILL, so follow it forward
		// after the reverse walk reaches an artifact.
		for _, relation := range outgoing[current] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if relation.Type != "profiles" {
				continue
			}
			if _, exists := nodes[relation.ToNode]; !exists {
				continue
			}
			if _, seen := visited[relation.ToNode]; seen {
				continue
			}
			visited[relation.ToNode] = struct{}{}
			queue = append(queue, relation.ToNode)
		}
	}

	result := make([]string, 0, len(subjects))
	for subjectID := range subjects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		result = append(result, subjectID)
	}
	return result, nil
}

func populateCandidateMetadata(candidate *Candidate) {
	if len(candidate.Node.Properties) == 0 {
		return
	}
	var properties map[string]any
	if err := json.Unmarshal(candidate.Node.Properties, &properties); err != nil {
		return
	}
	if value, ok := properties["fact_level"].(string); ok {
		candidate.FactLevel = contract.FactLevel(value)
	}
	if value, ok := properties["argument_state"].(string); ok {
		candidate.ArgumentState = value
	}
}

func queryAllNodes(ctx context.Context, snapshot RuleSnapshot) ([]contract.Node, error) {
	nodes := make([]contract.Node, 0)
	var afterID string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := snapshot.QueryNodes(ctx, contract.NodeQuery{}, contract.PageRequest{Limit: selectorPageSize, AfterID: afterID})
		if err != nil {
			return nil, fmt.Errorf("rules: query nodes: %w", err)
		}
		nodes = append(nodes, page.Items...)
		if len(nodes) > 1_000_000 {
			return nil, ruleBudgetError(ErrEvaluationBudgetExceeded, nil)
		}
		if page.NextAfterID == "" {
			return nodes, nil
		}
		if page.NextAfterID <= afterID {
			return nil, fmt.Errorf("rules: query nodes returned a repeated cursor %q", afterID)
		}
		afterID = page.NextAfterID
	}
}

func queryAllRelations(ctx context.Context, snapshot RuleSnapshot) ([]contract.Relation, error) {
	relations := make([]contract.Relation, 0)
	var afterID string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := snapshot.QueryRelations(ctx, contract.RelationQuery{}, contract.PageRequest{Limit: selectorPageSize, AfterID: afterID})
		if err != nil {
			return nil, fmt.Errorf("rules: query relations: %w", err)
		}
		relations = append(relations, page.Items...)
		if len(relations) > 1_000_000 {
			return nil, ruleBudgetError(ErrEvaluationBudgetExceeded, nil)
		}
		if page.NextAfterID == "" {
			return relations, nil
		}
		if page.NextAfterID <= afterID {
			return nil, fmt.Errorf("rules: query relations returned a repeated cursor %q", afterID)
		}
		afterID = page.NextAfterID
	}
}
