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

package core

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type schedulerConfig struct {
	concurrency int
	timeout     time.Duration
	ai          bool
}

func readSchedulerConfig(c contract.EffectiveConfig) (schedulerConfig, error) {
	out := schedulerConfig{concurrency: 8, timeout: 300 * time.Second}
	var config struct {
		Runtime *struct {
			Concurrency *int    `json:"max_concurrency"`
			Timeout     *string `json:"task_timeout"`
		} `json:"runtime"`
		AI *struct {
			Enabled bool `json:"enabled"`
		} `json:"ai"`
	}
	if err := json.Unmarshal(c.Redacted, &config); err != nil {
		return out, capConfig("invalid scheduler configuration")
	}
	if config.Runtime != nil {
		if config.Runtime.Concurrency != nil {
			out.concurrency = *config.Runtime.Concurrency
		}
		if config.Runtime.Timeout != nil {
			d, err := time.ParseDuration(*config.Runtime.Timeout)
			if err != nil {
				return out, capConfig("invalid task timeout")
			}
			out.timeout = d
		}
	}
	if config.AI != nil {
		out.ai = config.AI.Enabled
	}
	if out.concurrency < 1 || out.concurrency > 8 || out.timeout <= 0 {
		return out, capConfig("scheduler concurrency must be 1..8 and timeout positive")
	}
	return out, nil
}
func phaseRank(p contract.Phase) int {
	switch p {
	case contract.PhaseInput:
		return 0
	case contract.PhaseProfile:
		return 1
	case contract.PhaseFacts:
		return 2
	case contract.PhaseRisk:
		return 3
	case contract.PhaseAI:
		return 4
	case contract.PhaseAggregate:
		return 5
	}
	return -1
}

// resolveCapabilities returns all ordering edges and the subset that propagate
// failure. Optional dependencies order execution but never propagate failure.
func resolveCapabilities(ds []contract.CapabilityDescriptor) ([]string, map[string][]string, error) {
	byID := map[string]contract.CapabilityDescriptor{}
	for _, d := range ds {
		if _, ok := byID[d.ID]; ok || phaseRank(d.Phase) < 0 {
			return nil, nil, capConfig("duplicate capability or unsupported execution phase")
		}
		byID[d.ID] = d
	}
	nodes := make([]CapabilityNode, 0, len(ds))
	hard := map[string][]string{}
	for _, d := range ds {
		edges := map[string]bool{}
		required := map[string]bool{}
		for _, id := range d.Requires {
			if _, ok := byID[id]; !ok {
				return nil, nil, capConfig("missing required capability")
			}
			edges[id] = true
			required[id] = true
		}
		for _, id := range d.Optional {
			if _, ok := byID[id]; ok {
				edges[id] = true
			}
		}
		for _, id := range d.Conflicts {
			if _, ok := byID[id]; ok {
				return nil, nil, capConfig("conflicting capabilities")
			}
		}
		for _, producer := range ds {
			if producer.ID == d.ID {
				continue
			}
			for _, consumes := range d.Consumes {
				for _, emits := range producer.Emits {
					if consumes == emits {
						edges[producer.ID] = true
						required[producer.ID] = true
					}
				}
			}
		}
		deps := []string{}
		hard[d.ID] = []string{}
		for id := range edges {
			if phaseRank(byID[id].Phase) > phaseRank(d.Phase) {
				return nil, nil, capConfig("dependency crosses a phase backwards")
			}
			deps = append(deps, id)
		}
		for id := range required {
			hard[d.ID] = append(hard[d.ID], id)
		}
		sort.Strings(deps)
		sort.Strings(hard[d.ID])
		nodes = append(nodes, CapabilityNode{ID: d.ID, Version: d.Version, Phase: string(d.Phase), Requires: deps})
	}
	order, err := StableOrder(nodes)
	return order, hard, err
}
func (s *BuiltinScheduler) BuildPlan(ctx context.Context, c contract.EffectiveConfig) (ExecutionPlan, error) {
	if err := s.enter(ctx); err != nil {
		return ExecutionPlan{}, err
	}
	defer s.leave()
	return s.buildPlan(ctx, c, true)
}
func (s *BuiltinScheduler) buildPlan(ctx context.Context, c contract.EffectiveConfig, validate bool) (ExecutionPlan, error) {
	p := ExecutionPlan{Capabilities: []contract.CapabilityDescriptor{}, Order: []string{}, Config: cloneConfig(c), RuleSet: []ResourceVersion{}}
	if !s.options.Schema.Validate(common.SchemaEffectiveConfig, c).Valid {
		return p, capConfig("invalid effective configuration")
	}
	cfg, err := readSchedulerConfig(c)
	if err != nil {
		return p, err
	}
	for _, d := range s.snapshot() {
		if d.Phase == contract.PhaseAI && !cfg.ai {
			continue
		}
		p.Capabilities = append(p.Capabilities, d)
	}
	if len(p.Capabilities) == 0 {
		return p, capConfig("no selected capabilities")
	}
	p.Order, _, err = resolveCapabilities(p.Capabilities)
	if err != nil {
		return p, err
	}
	if validate {
		for _, id := range p.Order {
			if err = ctx.Err(); err != nil {
				return p, err
			}
			err = capGuard(func() error { return s.instances[id].Validate(ctx, cloneConfig(c)) })
			if err != nil {
				return p, capSafeError(err, common.ErrorCFGSchemaInvalid, "capability configuration validation failed")
			}
		}
	}
	p.Digest, err = common.CanonicalDigest(struct {
		Capabilities         []contract.CapabilityDescriptor
		Order                []string
		SemanticConfigDigest string
	}{p.Capabilities, p.Order, c.SemanticDigest})
	if err != nil {
		return p, capConfig("cannot freeze scheduler plan")
	}
	p.schedulerSeal, err = common.CanonicalDigest(struct {
		Capabilities []contract.CapabilityDescriptor
		Order        []string
		Config       contract.EffectiveConfig
	}{p.Capabilities, p.Order, p.Config})
	if err != nil {
		return p, capConfig("cannot seal scheduler plan")
	}
	return p, ctx.Err()
}
func (s *BuiltinScheduler) validateExecutionPlan(ctx context.Context, p ExecutionPlan) (map[string][]string, error) {
	expected, err := s.buildPlan(ctx, p.Config, false)
	if err != nil {
		return nil, err
	}
	if p.schedulerSeal == "" || p.schedulerSeal != expected.schedulerSeal || !reflect.DeepEqual(p.Order, expected.Order) || len(p.Capabilities) != len(expected.Capabilities) {
		return nil, capConfig("execution plan differs from registered capabilities")
	}
	actual := map[string]contract.CapabilityDescriptor{}
	for _, d := range p.Capabilities {
		if _, ok := actual[d.ID]; ok {
			return nil, capConfig("duplicate execution capability")
		}
		actual[d.ID] = d
	}
	for _, d := range expected.Capabilities {
		if !descriptorsEqual(actual[d.ID], d) {
			return nil, capConfig("execution descriptor changed after registration")
		}
	}
	_, hard, err := resolveCapabilities(p.Capabilities)
	return hard, err
}
