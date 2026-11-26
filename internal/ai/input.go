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

package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const inputPageSize uint32 = 500
const maxFrozenItems = 250000

func FreezeInput(ctx context.Context, jobID string, graph contract.GraphReader, results contract.ResultReader) (FrozenInput, error) {
	if err := ctx.Err(); err != nil {
		return FrozenInput{}, err
	}
	if strings.TrimSpace(jobID) == "" || graph == nil || results == nil {
		return FrozenInput{}, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input dependencies are missing", nil, nil)
	}
	nodes, err := readStablePages(ctx, "nodes", func(page contract.PageRequest) (contract.Page[contract.Node], error) {
		return graph.QueryNodes(ctx, contract.NodeQuery{}, page)
	}, func(node contract.Node) string { return node.ID })
	if err != nil {
		return FrozenInput{}, err
	}
	relations, err := readStablePages(ctx, "relations", func(page contract.PageRequest) (contract.Page[contract.Relation], error) {
		return graph.QueryRelations(ctx, contract.RelationQuery{}, page)
	}, func(relation contract.Relation) string { return relation.ID })
	if err != nil {
		return FrozenInput{}, err
	}
	evidence, err := readStablePages(ctx, "evidence", func(page contract.PageRequest) (contract.Page[contract.Evidence], error) {
		return graph.QueryEvidence(ctx, contract.EvidenceQuery{}, page)
	}, func(item contract.Evidence) string { return item.ID })
	if err != nil {
		return FrozenInput{}, err
	}
	findings, err := readStablePages(ctx, "findings", func(page contract.PageRequest) (contract.Page[contract.Finding], error) {
		return results.QueryFindings(ctx, page)
	}, func(item contract.Finding) string { return item.ID })
	if err != nil {
		return FrozenInput{}, err
	}

	nodeByID := make(map[string]contract.Node, len(nodes))
	for i := range nodes {
		node := cloneNode(nodes[i])
		if node.JobID != jobID || node.ID == "" {
			return FrozenInput{}, moduleError(common.ErrorStoreReferenceInvalid, "AI input contains a cross-Job or anonymous node", nil, nil)
		}
		if _, exists := nodeByID[node.ID]; exists {
			return FrozenInput{}, moduleError(common.ErrorStoreSchemaInvalid, "AI input contains a duplicate node", nil, nil)
		}
		nodeByID[node.ID] = node
		nodes[i] = node
	}
	for i := range relations {
		relation := cloneRelation(relations[i])
		if relation.JobID != jobID || nodeByID[relation.FromNode].ID == "" || nodeByID[relation.ToNode].ID == "" {
			return FrozenInput{}, moduleError(common.ErrorStoreReferenceInvalid, "AI input contains an invalid relation", nil, nil)
		}
		relations[i] = relation
	}
	evidenceByID := make(map[string]contract.Evidence, len(evidence))
	for i := range evidence {
		item := evidence[i]
		if item.ID == "" || nodeByID[item.SourceNodeID].ID == "" || nodeByID[physicalArtifactID(item.ArtifactID)].ID == "" {
			return FrozenInput{}, moduleError(common.ErrorStoreReferenceInvalid, "AI input contains evidence outside the current Job", nil, nil)
		}
		if _, exists := evidenceByID[item.ID]; exists {
			return FrozenInput{}, moduleError(common.ErrorStoreSchemaInvalid, "AI input contains duplicate evidence", nil, nil)
		}
		evidenceByID[item.ID] = item
	}
	formal := make([]contract.Finding, 0, len(findings))
	usedEvidence := map[string]struct{}{}
	for _, finding := range findings {
		if finding.Origin != "rule" || finding.Status != "formal" {
			continue
		}
		if nodeByID[finding.SubjectID].ID == "" {
			return FrozenInput{}, moduleError(common.ErrorStoreReferenceInvalid, "AI finding subject is outside the current Job", nil, nil)
		}
		finding.EvidenceIDs = stableUnique(finding.EvidenceIDs)
		for _, evidenceID := range finding.EvidenceIDs {
			if _, exists := evidenceByID[evidenceID]; !exists {
				return FrozenInput{}, moduleError(common.ErrorStoreReferenceInvalid, "AI finding references unavailable evidence", nil, nil)
			}
			usedEvidence[evidenceID] = struct{}{}
		}
		finding.Details = cloneRaw(finding.Details)
		formal = append(formal, finding)
	}
	filteredEvidence := make([]contract.Evidence, 0, len(usedEvidence))
	for _, item := range evidence {
		if _, used := usedEvidence[item.ID]; used {
			filteredEvidence = append(filteredEvidence, item)
		}
	}
	sort.Slice(formal, func(i, j int) bool { return formal[i].ID < formal[j].ID })
	sort.Slice(filteredEvidence, func(i, j int) bool { return filteredEvidence[i].ID < filteredEvidence[j].ID })
	return FrozenInput{JobID: jobID, Nodes: nodes, Relations: relations, Findings: formal, Evidence: filteredEvidence}, nil
}

func readStablePages[T any](ctx context.Context, kind string, query func(contract.PageRequest) (contract.Page[T], error), identity func(T) string) ([]T, error) {
	items := []T{}
	after := ""
	seen := map[string]struct{}{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := query(contract.PageRequest{Limit: inputPageSize, AfterID: after})
		if err != nil {
			return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input page read failed", err, map[string]any{"kind": kind})
		}
		if len(page.Items) > int(inputPageSize) || len(items)+len(page.Items) > maxFrozenItems {
			return nil, moduleError(common.ErrorAIBudgetExceeded, "AI frozen input exceeds its item budget", nil, map[string]any{"kind": kind})
		}
		last := after
		for _, item := range page.Items {
			id := identity(item)
			if id == "" || last != "" && id <= last {
				return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input page order is invalid", nil, map[string]any{"kind": kind})
			}
			if _, exists := seen[id]; exists {
				return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input page contains a duplicate", nil, map[string]any{"kind": kind})
			}
			seen[id] = struct{}{}
			items = append(items, item)
			last = id
		}
		if page.NextAfterID == "" {
			return items, nil
		}
		if len(page.Items) == 0 || page.NextAfterID != last || page.NextAfterID == after {
			return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input cursor is invalid", nil, map[string]any{"kind": kind})
		}
		after = page.NextAfterID
	}
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	return append(json.RawMessage{}, raw...)
}

func cloneNode(node contract.Node) contract.Node {
	node.Properties = cloneRaw(node.Properties)
	return node
}

func cloneRelation(relation contract.Relation) contract.Relation {
	relation.Properties = cloneRaw(relation.Properties)
	return relation
}

func stableUnique(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	write := 0
	for _, value := range out {
		if value == "" || write > 0 && out[write-1] == value {
			continue
		}
		out[write] = value
		write++
	}
	return out[:write]
}

func validateFrozenInput(input FrozenInput) error {
	if input.JobID == "" {
		return fmt.Errorf("frozen input job id is empty")
	}
	return nil
}

func physicalArtifactID(id string) string {
	if strings.HasPrefix(id, "artifact:") {
		return "node:" + strings.TrimPrefix(id, "artifact:")
	}
	return id
}
