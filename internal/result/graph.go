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

package result

import (
	"context"
	"encoding/json"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const GraphExportSchemaVersion = "graph.export/v1"

func BuildGraphExport(snapshot ReadOnlySnapshot) (GraphExport, error) {
	job, err := ValidateReadOnlySnapshot(snapshot)
	if err != nil {
		return GraphExport{}, err
	}
	provider, ok := snapshot.(FrozenReportStateProvider)
	if !ok {
		return GraphExport{}, resultError(common.ErrorStoreSchemaInvalid, "complete frozen graph state is unavailable", map[string]any{"job_id": job.JobID})
	}
	state := provider.FrozenReportState()
	if state.Job != job {
		return GraphExport{}, resultError(common.ErrorStoreSchemaInvalid, "frozen graph state identity does not match snapshot", map[string]any{"job_id": job.JobID})
	}
	data := normalizeSnapshotSemanticCollections(state.Results)
	classifyFrozenDiagnostics(data.Diagnostics, state.AICapabilityIDs)
	if err := ValidateFrozenClosure(job.JobID, data, state.Provenance); err != nil {
		return GraphExport{}, err
	}
	for i := range data.Nodes {
		if data.Nodes[i].JobID != job.JobID {
			return GraphExport{}, resultError(common.ErrorStoreReferenceInvalid, "node job does not match snapshot", map[string]any{"node_id": data.Nodes[i].ID})
		}
		if err := validateNode(data.Nodes[i]); err != nil {
			return GraphExport{}, err
		}
		data.Nodes[i], err = redactNode(data.Nodes[i])
		if err != nil {
			return GraphExport{}, err
		}
	}
	for i := range data.Relations {
		if data.Relations[i].JobID != job.JobID {
			return GraphExport{}, resultError(common.ErrorStoreReferenceInvalid, "relation job does not match snapshot", map[string]any{"relation_id": data.Relations[i].ID})
		}
		if err := validateRelation(data.Relations[i]); err != nil {
			return GraphExport{}, err
		}
		data.Relations[i], err = redactRelation(data.Relations[i])
		if err != nil {
			return GraphExport{}, err
		}
	}
	for i := range data.Evidence {
		data.Evidence[i], err = redactEvidence(data.Evidence[i])
		if err != nil {
			return GraphExport{}, err
		}
		if err := validateEvidence(data.Evidence[i]); err != nil {
			return GraphExport{}, err
		}
	}

	provenance := state.Provenance
	graph := GraphExport{
		SchemaVersion: GraphExportSchemaVersion,
		JobID:         job.JobID,
		Nodes:         data.Nodes,
		Relations:     data.Relations,
		Evidence:      data.Evidence,
		Provenance: GraphProvenance{
			SemanticConfigDigest: provenance.SemanticConfigDigest,
			RulesetDigest:        provenance.Ruleset.Digest,
			Capabilities:         append([]CapabilityProvenance(nil), provenance.Capabilities...),
			Parser:               provenance.Parser,
			Datasets:             provenance.Dataset,
		},
	}
	if err := NormalizeGraphCollections(&graph); err != nil {
		return GraphExport{}, err
	}
	if err := ValidateGraphExport(graph); err != nil {
		return GraphExport{}, err
	}
	return graph, nil
}

func GraphExportJSON(ctx context.Context, snapshot ReadOnlySnapshot) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	graph, err := BuildGraphExport(snapshot)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(graph)
	if err != nil {
		return nil, common.NewError(common.ErrorReportSchemaInvalid, "graph export serialization failed", nil, err)
	}
	value, err := decodeStrictJSON(data)
	if err != nil {
		return nil, common.NewError(common.ErrorReportSchemaInvalid, "graph export json is invalid", nil, err)
	}
	if err := validateAuthoritativeGraph(value); err != nil {
		return nil, err
	}
	return data, nil
}

func ValidateGraphExport(graph GraphExport) error {
	if graph.SchemaVersion != GraphExportSchemaVersion || !validText(graph.JobID, 1, 0) ||
		graph.Nodes == nil || graph.Relations == nil || graph.Evidence == nil ||
		!validDigest(graph.Provenance.SemanticConfigDigest) || !validDigest(graph.Provenance.RulesetDigest) {
		return invalidDTO("graph export", graph.JobID)
	}
	nodeIDs := make(map[string]struct{}, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if err := validateNode(node); err != nil {
			return err
		}
		nodeIDs[node.ID] = struct{}{}
	}
	for _, relation := range graph.Relations {
		if err := validateRelation(relation); err != nil {
			return err
		}
		if _, ok := nodeIDs[relation.FromNode]; !ok {
			return resultError(common.ErrorStoreReferenceInvalid, "graph relation source node is missing", map[string]any{"relation_id": relation.ID})
		}
		if _, ok := nodeIDs[relation.ToNode]; !ok {
			return resultError(common.ErrorStoreReferenceInvalid, "graph relation target node is missing", map[string]any{"relation_id": relation.ID})
		}
	}
	for _, evidence := range graph.Evidence {
		if err := validateEvidence(evidence); err != nil {
			return err
		}
		if _, ok := nodeIDs[evidence.SourceNodeID]; !ok {
			return resultError(common.ErrorStoreReferenceInvalid, "graph evidence source node is missing", map[string]any{"evidence_id": evidence.ID})
		}
	}
	seenCapabilities := map[string]struct{}{}
	for _, capability := range graph.Provenance.Capabilities {
		if !validText(capability.ID, 1, 0) || !validText(capability.Version, 1, 0) ||
			!validText(capability.APIVersion, 1, 0) || !validDigest(capability.ConfigSchemaDigest) {
			return invalidDTO("graph capability provenance", capability.ID)
		}
		if _, exists := seenCapabilities[capability.ID]; exists {
			return invalidDTO("graph capability provenance", capability.ID)
		}
		seenCapabilities[capability.ID] = struct{}{}
	}
	if !validText(graph.Provenance.Parser.Language, 1, 0) ||
		!validText(graph.Provenance.Parser.Implementation, 1, 0) ||
		!validText(graph.Provenance.Parser.Version, 1, 0) ||
		!validDigest(graph.Provenance.Parser.GrammarDigest) ||
		(!graph.Provenance.Datasets.Unavailable && (!validText(graph.Provenance.Datasets.DatasetID, 1, 0) || !validText(graph.Provenance.Datasets.SchemaVersion, 1, 0) || !validDigest(graph.Provenance.Datasets.Digest))) || (graph.Provenance.Datasets.Unavailable && (graph.Provenance.Datasets.DatasetID != "" || graph.Provenance.Datasets.SchemaVersion != "" || graph.Provenance.Datasets.Digest != "" || len(graph.Provenance.Datasets.Ecosystems) != 0)) {
		return invalidDTO("graph provenance", graph.JobID)
	}
	for _, ecosystem := range graph.Provenance.Datasets.Ecosystems {
		if ecosystem != "PyPI" && ecosystem != "npm" {
			return invalidDTO("graph dataset ecosystem", ecosystem)
		}
	}
	return nil
}

func redactNode(node contract.Node) (contract.Node, error) {
	var err error
	node.CanonicalKey, err = redactOutputText(node.CanonicalKey)
	if err != nil {
		return contract.Node{}, redactionError(err)
	}
	if node.Type == "MCPObject" {
		node.Properties, err = redactMCPObjectProperties(node.Properties)
	} else {
		node.Properties, err = redactGraphProperties(node.Properties)
	}
	if err != nil {
		return contract.Node{}, redactionError(err)
	}
	return node, nil
}

func redactRelation(relation contract.Relation) (contract.Relation, error) {
	var err error
	relation.RelationKey, err = redactOutputText(relation.RelationKey)
	if err != nil {
		return contract.Relation{}, redactionError(err)
	}
	relation.Properties, err = redactGraphProperties(relation.Properties)
	if err != nil {
		return contract.Relation{}, redactionError(err)
	}
	return relation, nil
}

func redactEvidence(evidence Evidence) (Evidence, error) {
	preview, err := redactOutputText(evidence.Preview)
	if err != nil {
		return Evidence{}, redactionError(err)
	}
	evidence.Preview = preview
	return evidence, nil
}
