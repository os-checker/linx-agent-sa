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
	"sort"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type CapabilityNode struct {
	ID       string
	Version  string
	Phase    string
	Requires []string
}

// StableOrder returns a deterministic topological order. It deliberately
// sorts every ready set so worker scheduling cannot change the plan.
func StableOrder(nodes []CapabilityNode) ([]string, error) {
	byID := make(map[string]CapabilityNode, len(nodes))
	indegree := make(map[string]int, len(nodes))
	dependents := make(map[string][]string, len(nodes))
	for _, node := range nodes {
		if _, exists := byID[node.ID]; exists {
			return nil, common.NewError(common.ErrorCFGSchemaInvalid, "duplicate capability", map[string]any{"capability_id": node.ID}, nil)
		}
		byID[node.ID] = node
		indegree[node.ID] = 0
	}
	for _, node := range nodes {
		for _, req := range node.Requires {
			if _, exists := byID[req]; !exists {
				return nil, common.NewError(common.ErrorCFGSchemaInvalid, "missing capability dependency", map[string]any{"capability_id": req}, nil)
			}
			indegree[node.ID]++
			dependents[req] = append(dependents[req], node.ID)
		}
	}
	ready := make([]string, 0)
	for id, degree := range indegree {
		if degree == 0 {
			ready = append(ready, id)
		}
	}
	order := make([]string, 0, len(nodes))
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool {
			a, b := byID[ready[i]], byID[ready[j]]
			ar, br := phaseRank(contract.Phase(a.Phase)), phaseRank(contract.Phase(b.Phase))
			if ar != br {
				return ar < br
			}
			if a.ID != b.ID {
				return a.ID < b.ID
			}
			return a.Version < b.Version
		})
		id := ready[0]
		ready = ready[1:]
		order = append(order, id)
		for _, child := range dependents[id] {
			indegree[child]--
			if indegree[child] == 0 {
				ready = append(ready, child)
			}
		}
	}
	if len(order) != len(nodes) {
		return nil, coreError(common.ErrorCFGSchemaInvalid, "capability dependency cycle", nil)
	}
	return order, nil
}
