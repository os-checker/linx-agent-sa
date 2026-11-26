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
	"sort"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func stableStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	unique := out[:0]
	for _, value := range out {
		if len(unique) == 0 || unique[len(unique)-1] != value {
			unique = append(unique, value)
		}
	}
	return unique
}

func normalizeSnapshotSemanticCollections(results SnapshotResults) SnapshotResults {
	results = cloneSnapshotResults(results)
	for i := range results.Findings {
		results.Findings[i].EvidenceIDs = stableStrings(results.Findings[i].EvidenceIDs)
	}
	for i := range results.Previews {
		results.Previews[i].EvidenceIDs = stableStrings(results.Previews[i].EvidenceIDs)
	}
	for i := range results.AIInsights {
		results.AIInsights[i].EvidenceIDs = stableStrings(results.AIInsights[i].EvidenceIDs)
	}
	for i := range results.ArtifactProfiles {
		profile := &results.ArtifactProfiles[i]
		profile.Entries = stableStrings(profile.Entries)
		profile.Languages = stableStrings(profile.Languages)
		profile.Permissions = stableStrings(profile.Permissions)
		profile.Tools = stableStrings(profile.Tools)
		profile.Endpoints = stableStrings(profile.Endpoints)
		profile.Dependencies = stableStrings(profile.Dependencies)
		profile.EvidenceIDs = stableStrings(profile.EvidenceIDs)
	}
	return results
}

func NormalizeReportCollections(report *Report) error {
	if report == nil {
		return resultError(common.ErrorReportSchemaInvalid, "report is nil", nil)
	}
	var err error
	if report.ArtifactProfiles, err = normalizeSemanticSet(report.ArtifactProfiles, func(v ArtifactProfile) string { return v.ArtifactID }, "artifact_profile"); err != nil {
		return err
	}
	if report.Findings, err = normalizeSemanticSet(report.Findings, func(v Finding) string { return v.ID }, "finding"); err != nil {
		return err
	}
	if report.Previews, err = normalizeSemanticSet(report.Previews, func(v Preview) string { return v.ID }, "preview"); err != nil {
		return err
	}
	if report.AIInsights, err = normalizeSemanticSet(report.AIInsights, func(v AIInsight) string { return v.ID }, "ai_insight"); err != nil {
		return err
	}
	if report.Diagnostics, err = normalizeSemanticSet(report.Diagnostics, func(v Diagnostic) string { return v.ID }, "diagnostic"); err != nil {
		return err
	}
	report.Provenance = report.Provenance.normalized()
	if report.Provenance.Capabilities, err = normalizeSemanticSet(report.Provenance.Capabilities, func(v CapabilityProvenance) string { return v.ID }, "capability"); err != nil {
		return err
	}
	if report.Provenance.Ruleset.Packs, err = normalizeSemanticSet(report.Provenance.Ruleset.Packs, func(v RuleProvenance) string {
		return v.PackID + "\x00" + v.Version + "\x00" + v.Digest
	}, "rule_pack"); err != nil {
		return err
	}
	for i := range report.Provenance.Ruleset.Packs {
		pack := &report.Provenance.Ruleset.Packs[i]
		if pack.Rules, err = normalizeSemanticSet(pack.Rules, func(v RuleIdentity) string {
			return v.RuleID + "\x00" + v.Version
		}, "rule"); err != nil {
			return err
		}
	}
	StableSortReport(report)
	return nil
}

func normalizeSemanticSet[T any](values []T, key func(T) string, kind string) ([]T, error) {
	if values == nil {
		return []T{}, nil
	}
	out := make([]T, 0, len(values))
	seen := make(map[string]T, len(values))
	for _, value := range values {
		identity := key(value)
		if identity == "" {
			return nil, resultError(common.ErrorReportSchemaInvalid, "semantic collection identity is empty", map[string]any{"kind": kind})
		}
		previous, exists := seen[identity]
		if !exists {
			seen[identity] = value
			out = append(out, value)
			continue
		}
		equal, err := canonicalEqual(previous, value)
		if err != nil {
			return nil, common.NewError(common.ErrorReportSchemaInvalid, "semantic collection comparison failed", map[string]any{"kind": kind}, err)
		}
		if !equal {
			return nil, resultError(common.ErrorStoreIDConflict, "semantic collection identity conflicts", map[string]any{"kind": kind, "identity": identity})
		}
	}
	return out, nil
}

func StableSortCorrelated(correlated *CorrelatedResults) {
	if correlated == nil {
		return
	}
	*correlated = correlated.normalized()
	for i := range correlated.Findings {
		correlated.Findings[i].EvidenceIDs = stableStrings(correlated.Findings[i].EvidenceIDs)
	}
	for i := range correlated.Previews {
		correlated.Previews[i].EvidenceIDs = stableStrings(correlated.Previews[i].EvidenceIDs)
	}
	for i := range correlated.AIInsights {
		correlated.AIInsights[i].EvidenceIDs = stableStrings(correlated.AIInsights[i].EvidenceIDs)
	}
	sort.SliceStable(correlated.Findings, func(i, j int) bool { return correlated.Findings[i].ID < correlated.Findings[j].ID })
	sort.SliceStable(correlated.Previews, func(i, j int) bool { return correlated.Previews[i].ID < correlated.Previews[j].ID })
	sort.SliceStable(correlated.AIInsights, func(i, j int) bool { return correlated.AIInsights[i].ID < correlated.AIInsights[j].ID })
	sort.SliceStable(correlated.Diagnostics, func(i, j int) bool { return correlated.Diagnostics[i].ID < correlated.Diagnostics[j].ID })
	sort.SliceStable(correlated.Evidence, func(i, j int) bool { return correlated.Evidence[i].ID < correlated.Evidence[j].ID })
}

func StableSortReport(report *Report) {
	if report == nil {
		return
	}
	if report.ArtifactProfiles == nil {
		report.ArtifactProfiles = []ArtifactProfile{}
	}
	correlated := CorrelatedResults{
		Findings:    report.Findings,
		Previews:    report.Previews,
		AIInsights:  report.AIInsights,
		Diagnostics: report.Diagnostics,
	}
	StableSortCorrelated(&correlated)
	report.Findings = correlated.Findings
	report.Previews = correlated.Previews
	report.AIInsights = correlated.AIInsights
	report.Diagnostics = correlated.Diagnostics
	for i := range report.ArtifactProfiles {
		profile := &report.ArtifactProfiles[i]
		profile.Entries = stableStrings(profile.Entries)
		profile.Languages = stableStrings(profile.Languages)
		profile.Permissions = stableStrings(profile.Permissions)
		profile.Tools = stableStrings(profile.Tools)
		profile.Endpoints = stableStrings(profile.Endpoints)
		profile.Dependencies = stableStrings(profile.Dependencies)
		profile.EvidenceIDs = stableStrings(profile.EvidenceIDs)
	}
	sort.SliceStable(report.ArtifactProfiles, func(i, j int) bool {
		return report.ArtifactProfiles[i].ArtifactID < report.ArtifactProfiles[j].ArtifactID
	})
	report.Summary.PartialReasons = stableStrings(report.Summary.PartialReasons)
	report.Summary.AIOnlyPartialReasons = stableStrings(report.Summary.AIOnlyPartialReasons)
	StableSortProvenance(&report.Provenance)
}

func StableSortProvenance(provenance *Provenance) {
	if provenance == nil {
		return
	}
	*provenance = provenance.normalized()
	sort.SliceStable(provenance.Capabilities, func(i, j int) bool {
		if provenance.Capabilities[i].ID != provenance.Capabilities[j].ID {
			return provenance.Capabilities[i].ID < provenance.Capabilities[j].ID
		}
		return provenance.Capabilities[i].Version < provenance.Capabilities[j].Version
	})
	for i := range provenance.Ruleset.Packs {
		pack := &provenance.Ruleset.Packs[i]
		sort.SliceStable(pack.Rules, func(a, b int) bool {
			left, right := pack.Rules[a], pack.Rules[b]
			if left.RuleID != right.RuleID {
				return left.RuleID < right.RuleID
			}
			if left.Version != right.Version {
				return left.Version < right.Version
			}
			return left.SourcePath < right.SourcePath
		})
	}
	sort.SliceStable(provenance.Ruleset.Packs, func(i, j int) bool {
		left, right := provenance.Ruleset.Packs[i], provenance.Ruleset.Packs[j]
		if left.PackID != right.PackID {
			return left.PackID < right.PackID
		}
		if left.Version != right.Version {
			return left.Version < right.Version
		}
		return left.Digest < right.Digest
	})
	provenance.Dataset.Ecosystems = stableStrings(provenance.Dataset.Ecosystems)
}

func NormalizeGraphCollections(graph *GraphExport) error {
	if graph == nil {
		return resultError(common.ErrorReportSchemaInvalid, "graph export is nil", nil)
	}
	var err error
	if graph.Nodes, err = normalizeSemanticSet(graph.Nodes, func(v contract.Node) string { return v.ID }, "node"); err != nil {
		return err
	}
	if graph.Relations, err = normalizeSemanticSet(graph.Relations, func(v contract.Relation) string { return v.ID }, "relation"); err != nil {
		return err
	}
	if graph.Evidence, err = normalizeSemanticSet(graph.Evidence, func(v Evidence) string { return v.ID }, "evidence"); err != nil {
		return err
	}
	if graph.Provenance.Capabilities, err = normalizeSemanticSet(graph.Provenance.Capabilities, func(v CapabilityProvenance) string { return v.ID }, "capability"); err != nil {
		return err
	}
	StableSortGraph(graph)
	return nil
}

func StableSortGraph(graph *GraphExport) {
	if graph == nil {
		return
	}
	if graph.Nodes == nil {
		graph.Nodes = []contract.Node{}
	}
	if graph.Relations == nil {
		graph.Relations = []contract.Relation{}
	}
	if graph.Evidence == nil {
		graph.Evidence = []Evidence{}
	}
	sort.SliceStable(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].ID < graph.Nodes[j].ID })
	sort.SliceStable(graph.Relations, func(i, j int) bool { return graph.Relations[i].ID < graph.Relations[j].ID })
	sort.SliceStable(graph.Evidence, func(i, j int) bool { return graph.Evidence[i].ID < graph.Evidence[j].ID })
	sort.SliceStable(graph.Provenance.Capabilities, func(i, j int) bool {
		if graph.Provenance.Capabilities[i].ID != graph.Provenance.Capabilities[j].ID {
			return graph.Provenance.Capabilities[i].ID < graph.Provenance.Capabilities[j].ID
		}
		return graph.Provenance.Capabilities[i].Version < graph.Provenance.Capabilities[j].Version
	})
	graph.Provenance.Datasets.Ecosystems = stableStrings(graph.Provenance.Datasets.Ecosystems)
}

func StableSortEvidence(evidence []Evidence) {
	sort.SliceStable(evidence, func(i, j int) bool { return evidence[i].ID < evidence[j].ID })
}
