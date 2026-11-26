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
	"encoding/json"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// ValidateFrozenClosure validates cross-object ownership, references and
// provenance before any report or graph bytes can be produced.
func ValidateFrozenClosure(jobID string, results SnapshotResults, provenance Provenance) error {
	results = results.normalized()
	if err := ValidateSnapshotResults(results); err != nil {
		return err
	}
	if err := validateProvenance(provenance); err != nil {
		return err
	}
	if err := ValidateEvidenceAssociationsForJob(jobID, results); err != nil {
		return err
	}

	nodes := make(map[string]contract.Node, len(results.Nodes))
	artifacts := make(map[string]contract.Node)
	for _, node := range results.Nodes {
		if node.JobID != jobID {
			return referenceError("node belongs to another job", "node_id", node.ID)
		}
		if !registeredNodeType(node.Type) {
			return resultError(common.ErrorStoreSchemaInvalid, "node type is absent from the frozen semantic registry", map[string]any{"node_id": node.ID, "type": node.Type})
		}
		if previous, exists := nodes[node.ID]; exists {
			equal, err := canonicalEqual(previous, node)
			if err != nil || !equal {
				return conflictError("node", node.ID, err)
			}
			return referenceError("duplicate node id", "node_id", node.ID)
		}
		nodes[node.ID] = node
		if artifactID := artifactIdentity(node); artifactID != "" {
			if _, exists := artifacts[artifactID]; exists {
				return referenceError("artifact identity is not unique", "artifact_id", artifactID)
			}
			artifacts[artifactID] = node
		}
	}

	capabilities := make(map[string]CapabilityProvenance, len(provenance.Capabilities))
	for _, capability := range provenance.Capabilities {
		capabilities[capability.ID] = capability
	}
	for _, node := range results.Nodes {
		if err := validateProducer(capabilities, node.Producer, node.ProducerVersion, "node", node.ID); err != nil {
			return err
		}
	}

	seenRelations := make(map[string]contract.Relation, len(results.Relations))
	for _, relation := range results.Relations {
		if relation.JobID != jobID {
			return referenceError("relation belongs to another job", "relation_id", relation.ID)
		}
		if _, ok := nodes[relation.FromNode]; !ok {
			return referenceError("relation source node is missing", "relation_id", relation.ID)
		}
		if _, ok := nodes[relation.ToNode]; !ok {
			return referenceError("relation target node is missing", "relation_id", relation.ID)
		}
		if !registeredRelationEndpoints(relation.Type, nodes[relation.FromNode].Type, nodes[relation.ToNode].Type) {
			return resultError(common.ErrorStoreReferenceInvalid, "relation endpoints do not match the frozen semantic registry", map[string]any{"relation_id": relation.ID, "type": relation.Type})
		}
		if previous, exists := seenRelations[relation.ID]; exists {
			equal, err := canonicalEqual(previous, relation)
			if err != nil || !equal {
				return conflictError("relation", relation.ID, err)
			}
			return referenceError("duplicate relation id", "relation_id", relation.ID)
		}
		seenRelations[relation.ID] = relation
		if err := validateProducer(capabilities, relation.Producer, relation.ProducerVersion, "relation", relation.ID); err != nil {
			return err
		}
	}

	evidence := make(map[string]Evidence, len(results.Evidence))
	for _, item := range results.Evidence {
		if previous, exists := evidence[item.ID]; exists {
			equal, err := canonicalEqual(previous, item)
			if err != nil || !equal {
				return conflictError("evidence", item.ID, err)
			}
			return referenceError("duplicate evidence id", "evidence_id", item.ID)
		}
		evidence[item.ID] = item
		if _, ok := nodes[item.SourceNodeID]; !ok {
			return referenceError("evidence source node is missing", "evidence_id", item.ID)
		}
		if _, ok := artifacts[item.ArtifactID]; !ok {
			return referenceError("evidence artifact is missing", "evidence_id", item.ID)
		}
		if err := validateProducer(capabilities, item.Producer, item.ProducerVersion, "evidence", item.ID); err != nil {
			return err
		}
	}

	if err := validateFrozenMCPObjects(nodes, results.Relations, results.Evidence); err != nil {
		return err
	}
	if err := validateFrozenRiskSignals(nodes, results.Relations, results.Evidence); err != nil {
		return err
	}
	for _, profile := range results.ArtifactProfiles {
		artifact, ok := artifacts[profile.ArtifactID]
		if !ok {
			return referenceError("artifact profile artifact is missing", "artifact_id", profile.ArtifactID)
		}
		kindMatches := artifactKind(artifact) == profile.Kind
		for _, relation := range results.Relations {
			if relation.Type == "profiles" && relation.FromNode == artifact.ID {
				if target, exists := nodes[relation.ToNode]; exists && target.Type == profile.Kind {
					kindMatches = true
				}
			}
		}
		if artifact.Type != "Artifact" || !kindMatches {
			return resultError(common.ErrorStoreReferenceInvalid, "artifact profile kind does not match artifact node", map[string]any{"artifact_id": profile.ArtifactID})
		}
		for _, evidenceID := range profile.EvidenceIDs {
			item, ok := evidence[evidenceID]
			if !ok || item.ArtifactID != profile.ArtifactID {
				return resultError(common.ErrorStoreReferenceInvalid, "artifact profile evidence belongs to another artifact", map[string]any{"artifact_id": profile.ArtifactID, "evidence_id": evidenceID})
			}
		}
	}

	for _, finding := range results.Findings {
		if _, ok := nodes[finding.SubjectID]; !ok {
			return referenceError("finding subject is missing", "finding_id", finding.ID)
		}
		if finding.Origin == "ai" {
			if err := validateFrozenAIFinding(finding, nodes, evidence); err != nil {
				return err
			}
			a, err := contract.AIFindingSource(finding)
			if err != nil {
				return resultError(common.ErrorStoreSchemaInvalid, "invalid frozen AI finding", nil)
			}
			if err := validateProducer(capabilities, a.Producer, a.ProducerVersion, "finding", finding.ID); err != nil {
				return err
			}
			if provenance.AI == nil || !provenance.AI.Enabled || provenance.AI.Provider != a.Provider || provenance.AI.Model != a.Model || provenance.AI.SkillPromptTemplateVersion != a.PromptTemplateVersion || provenance.AI.ResponseCount == 0 {
				return resultError(common.ErrorStoreReferenceInvalid, "AI finding differs from frozen AI provenance", nil)
			}
			continue
		}
		if err := validateRuleClosure(finding.RulePackID, finding.RulePackVersion, finding.RulePackDigest, finding.RuleID, finding.RuleVersion, "finding", provenance.Ruleset); err != nil {
			return err
		}
	}
	for _, preview := range results.Previews {
		if _, ok := nodes[preview.SubjectID]; !ok {
			return referenceError("preview subject is missing", "preview_id", preview.ID)
		}
		if err := validateRuleClosure(preview.RulePackID, preview.RulePackVersion, preview.RulePackDigest, preview.RuleID, preview.RuleVersion, "preview", provenance.Ruleset); err != nil {
			return err
		}
	}
	for _, insight := range results.AIInsights {
		if _, ok := nodes[insight.SubjectID]; !ok {
			return referenceError("ai insight subject is missing", "insight_id", insight.ID)
		}
		ai := provenance.AI
		if ai == nil || !ai.Enabled || ai.Provider != insight.Provider || ai.Model != insight.Model || ai.PromptTemplateVersion != insight.PromptTemplateVersion || ai.ResponseCount == 0 {
			return resultError(common.ErrorStoreReferenceInvalid, "ai insight does not match frozen ai provenance", map[string]any{"insight_id": insight.ID})
		}
	}
	if (provenance.AI == nil || !provenance.AI.Enabled) && len(results.AIInsights) != 0 {
		return resultError(common.ErrorStoreReferenceInvalid, "ai insights exist while ai provenance is disabled", nil)
	}
	for _, diagnostic := range results.Diagnostics {
		if diagnostic.SubjectID != "" {
			if _, ok := nodes[diagnostic.SubjectID]; !ok {
				return referenceError("diagnostic subject is missing", "diagnostic_id", diagnostic.ID)
			}
		}
		if _, ok := capabilities[diagnostic.Producer]; !ok && diagnostic.Producer != "core" && diagnostic.Producer != "result" {
			return resultError(common.ErrorStoreReferenceInvalid, "diagnostic producer is absent from frozen capability provenance", map[string]any{"diagnostic_id": diagnostic.ID, "producer": diagnostic.Producer})
		}
	}
	return nil
}

func artifactIdentity(node contract.Node) string {
	if node.Type != "Artifact" {
		return ""
	}
	// The graph stores Artifact nodes with their physical node identity while
	// Evidence and ArtifactProfile use the corresponding logical artifact
	// identity. This mirrors the Core committer projection from artifact:<hash>
	// to node:<hash> at the storage boundary.
	if hash, ok := strings.CutPrefix(node.ID, "node:"); ok && hash != "" {
		return "artifact:" + hash
	}
	return ""
}

func artifactKind(node contract.Node) string {
	var properties map[string]any
	if json.Unmarshal(node.Properties, &properties) == nil {
		kind, _ := properties["kind"].(string)
		return kind
	}
	return ""
}

func registeredNodeType(value string) bool {
	switch value {
	case "MCPObject", "RiskSignal", "Source", "Artifact", "Directory", "File", "Agent", "SKILL", "Manifest", "Permission", "Tool", "Endpoint", "Dependency", "CodeUnit", "Call", "SensitiveMaterial", "LocalFlow", "VulnerabilityMatch":
		return true
	default:
		return false
	}
}

func registeredRelationEndpoints(relationType, from, to string) bool {
	switch relationType {
	case "contains_mcp_object":
		return from == "File" && to == "MCPObject"
	case "handles_mcp_object":
		return from == "MCPObject" && to == "CodeUnit"
	case "has_risk_signal", "references_signal":
		return from == "File" && to == "RiskSignal"
	case "contains":
		return (from == "Artifact" || from == "Directory") && (to == "Directory" || to == "File")
	case "profiles":
		return from == "Artifact" && (to == "Agent" || to == "SKILL")
	case "declares":
		return (from == "Artifact" || from == "Agent" || from == "SKILL") && (to == "Manifest" || to == "Permission" || to == "Tool" || to == "Endpoint" || to == "Dependency")
	case "contains_code":
		return from == "File" && to == "CodeUnit"
	case "invokes":
		return from == "CodeUnit" && to == "Call"
	case "targets":
		return (from == "Call" || from == "Tool") && (to == "Tool" || to == "Endpoint")
	case "defines_sensitive":
		return (from == "File" || from == "CodeUnit") && to == "SensitiveMaterial"
	case "has_local_flow":
		return from == "CodeUnit" && to == "LocalFlow"
	case "matches_vulnerability":
		return from == "Dependency" && to == "VulnerabilityMatch"
	case "derived_from":
		return registeredNodeType(from) && registeredNodeType(to)
	default:
		return false
	}
}

func validateProducer(capabilities map[string]CapabilityProvenance, producer, version, kind, id string) error {
	capability, ok := capabilities[producer]
	if !ok {
		return resultError(common.ErrorStoreReferenceInvalid, kind+" producer is absent from frozen capability provenance", map[string]any{"id": id, "producer": producer})
	}
	if capability.Version != version {
		return resultError(common.ErrorStoreReferenceInvalid, kind+" producer version does not match frozen capability provenance", map[string]any{"id": id, "producer": producer})
	}
	return nil
}

func validateRuleClosure(packID, packVersion, packDigest, ruleID, ruleVersion, outputKind string, ruleset RuleSetProvenance) error {
	matches := 0
	for _, pack := range ruleset.Packs {
		if pack.PackID != packID || pack.Version != packVersion || pack.Digest != packDigest {
			continue
		}
		for _, rule := range pack.Rules {
			allowed := rule.OutputKind == outputKind
			for _, kind := range rule.CaseOutputKinds {
				allowed = allowed || kind == outputKind
			}
			if rule.RuleID == ruleID && rule.Version == ruleVersion && allowed {
				matches++
			}
		}
	}
	if matches != 1 {
		return resultError(common.ErrorStoreReferenceInvalid, "rule result does not uniquely match frozen ruleset provenance", map[string]any{"pack_id": packID, "rule_id": ruleID, "output_kind": outputKind, "matches": matches})
	}
	return nil
}

func referenceError(message, key, id string) error {
	return resultError(common.ErrorStoreReferenceInvalid, message, map[string]any{key: id})
}

func conflictError(kind, id string, cause error) error {
	return common.NewError(common.ErrorStoreIDConflict, kind+" identity conflicts", map[string]any{"id": id}, cause)
}
