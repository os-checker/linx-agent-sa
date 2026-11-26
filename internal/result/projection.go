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
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type baseJobProjection struct {
	Status       contract.JobStatus    `json:"status"`
	InputDigest  string                `json:"input_digest"`
	ArtifactType contract.ArtifactType `json:"artifact_type,omitempty"`
}

type baseDiagnosticProjection struct {
	Code       string         `json:"code"`
	Level      string         `json:"level"`
	Phase      contract.Phase `json:"phase"`
	SubjectID  string         `json:"subject_id,omitempty"`
	Message    string         `json:"message"`
	Limitation string         `json:"limitation,omitempty"`
	Producer   string         `json:"producer"`
	Details    any            `json:"details,omitempty"`
}

type baseReportProjection struct {
	SchemaVersion       string                     `json:"schema_version"`
	Job                 baseJobProjection          `json:"job"`
	ArtifactProfiles    []ArtifactProfile          `json:"artifact_profiles"`
	PermissionInventory *PermissionInventory       `json:"permission_inventory,omitempty"`
	DependencyInventory *DependencyInventory       `json:"dependency_inventory,omitempty"`
	Findings            []Finding                  `json:"findings"`
	Previews            []Preview                  `json:"previews"`
	Summary             AuditSummary               `json:"summary"`
	Diagnostics         []baseDiagnosticProjection `json:"diagnostics"`
	Provenance          Provenance                 `json:"provenance"`
}

// ProjectBase returns the formal-result projection used for canonical_digest.
// Formal AI Findings are authenticated alongside rule Findings. Advisory AIInsight
// data, AI-only completeness effects, runtime metadata and the digest are absent.
func ProjectBase(report Report) (any, error) {
	report = cloneReport(report)
	if err := NormalizeReportCollections(&report); err != nil {
		return nil, err
	}

	type projectedDiagnostic struct {
		value baseDiagnosticProjection
		key   string
	}
	projectedDiagnostics := make([]projectedDiagnostic, 0, len(report.Diagnostics))
	for _, diagnostic := range report.Diagnostics {
		if diagnosticIsAIOnly(diagnostic, report.Provenance) {
			continue
		}
		normalized, err := projectBaseDiagnostic(diagnostic)
		if err != nil {
			return nil, err
		}
		canonical, err := common.CanonicalJSON(normalized)
		if err != nil {
			return nil, common.NewError(common.ErrorReportSchemaInvalid, "base diagnostic is not canonicalizable", nil, err)
		}
		projectedDiagnostics = append(projectedDiagnostics, projectedDiagnostic{value: normalized, key: string(canonical)})
	}
	sort.SliceStable(projectedDiagnostics, func(i, j int) bool {
		return projectedDiagnostics[i].key < projectedDiagnostics[j].key
	})
	baseDiagnostics := make([]baseDiagnosticProjection, 0, len(projectedDiagnostics))
	for _, diagnostic := range projectedDiagnostics {
		baseDiagnostics = append(baseDiagnostics, diagnostic.value)
	}
	aiOnlyReasons := stableStrings(report.Summary.AIOnlyPartialReasons)
	baseReasons := differenceStrings(report.Summary.PartialReasons, aiOnlyReasons)
	baseStatus := report.Job.Status
	if baseStatus == contract.JobPartial && len(baseReasons) == 0 {
		baseStatus = contract.JobSucceeded
	}

	summary := report.Summary
	summary.JobStatus = baseStatus
	summary.Counts.AIInsights = 0
	summary.Counts.Diagnostics = uint64(len(baseDiagnostics))
	summary.PartialReasons = baseReasons
	summary.AIOnlyPartialReasons = nil

	provenance := cloneProvenance(report.Provenance)
	// Build identity is frozen runtime provenance, not base audit semantics.
	provenance.Tool = nil
	if provenance.AI != nil {
		excluded := make(map[string]bool, len(provenance.AI.CapabilityIDs))
		for _, id := range provenance.AI.CapabilityIDs {
			excluded[id] = true
		}
		kept := make([]CapabilityProvenance, 0, len(provenance.Capabilities))
		for _, capability := range provenance.Capabilities {
			if !excluded[capability.ID] {
				kept = append(kept, capability)
			}
		}
		provenance.Capabilities = kept
	}
	provenance.AI = nil
	StableSortProvenance(&provenance)

	projection := baseReportProjection{
		SchemaVersion: report.SchemaVersion,
		Job: baseJobProjection{
			Status:       baseStatus,
			InputDigest:  report.Job.InputDigest,
			ArtifactType: report.Job.ArtifactType,
		},
		ArtifactProfiles:    report.ArtifactProfiles,
		PermissionInventory: report.PermissionInventory,
		DependencyInventory: report.DependencyInventory,
		Findings:            report.Findings,
		Previews:            report.Previews,
		Summary:             summary,
		Diagnostics:         baseDiagnostics,
		Provenance:          provenance,
	}
	if _, err := common.CanonicalJSON(projection); err != nil {
		return nil, common.NewError(common.ErrorReportSchemaInvalid, "base projection is not canonicalizable", nil, err)
	}
	return projection, nil
}

func diagnosticIsAIOnly(diagnostic Diagnostic, provenance Provenance) bool {
	// AIOnly is authoritative in-memory classification; capability_ids is its
	// serialized counterpart used after report.json round trips. Phase alone is
	// intentionally insufficient because the freeze plan may classify an AI
	// producer's diagnostic in another phase.
	if diagnostic.AIOnly {
		return true
	}
	if provenance.AI == nil {
		return false
	}
	for _, capabilityID := range provenance.AI.CapabilityIDs {
		if capabilityID == diagnostic.Producer {
			return true
		}
	}
	return false
}

func projectBaseDiagnostic(diagnostic Diagnostic) (baseDiagnosticProjection, error) {
	var details any
	if len(diagnostic.Details) != 0 {
		value, err := decodeStrictJSON(diagnostic.Details)
		if err != nil {
			return baseDiagnosticProjection{}, invalidDTOWithCause("diagnostic details", diagnostic.ID, err)
		}
		details = normalizeRuntimeValue(value)
		if object, ok := details.(map[string]any); ok && len(object) == 0 {
			details = nil
		}
	}
	return baseDiagnosticProjection{
		Code:       diagnostic.Code,
		Level:      diagnostic.Level,
		Phase:      diagnostic.Phase,
		SubjectID:  diagnostic.SubjectID,
		Message:    normalizeRuntimeText(diagnostic.Message),
		Limitation: normalizeRuntimeText(diagnostic.Limitation),
		Producer:   diagnostic.Producer,
		Details:    details,
	}, nil
}

func normalizeRuntimeValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			if runtimeDetailKey(key) {
				continue
			}
			out[key] = normalizeRuntimeValue(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i := range typed {
			out[i] = normalizeRuntimeValue(typed[i])
		}
		return out
	case string:
		return normalizeRuntimeText(typed)
	case json.Number:
		return typed
	default:
		return value
	}
}

func runtimeDetailKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, marker := range []string{"path", "dir", "host", "hostname", "session", "request_id", "trace_id", "timestamp", "started_at", "completed_at", "duration", "output"} {
		if key == marker || strings.HasSuffix(key, "_"+marker) {
			return true
		}
	}
	return false
}

func normalizeRuntimeText(value string) string {
	if unsafeRuntimeText(value) || strings.Contains(value, "[redacted:runtime]") {
		return "[redacted:runtime]"
	}
	return value
}

// BaseProjection is retained as a convenience for callers that already hold a
// validated report. Invalid input returns an empty object; digest generation
// uses ProjectBase and preserves the error.
func BaseProjection(report Report) map[string]any {
	projection, err := ProjectBase(report)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{
		"schema_version":    projection.(baseReportProjection).SchemaVersion,
		"job":               projection.(baseReportProjection).Job,
		"artifact_profiles": projection.(baseReportProjection).ArtifactProfiles,
		"findings":          projection.(baseReportProjection).Findings,
		"previews":          projection.(baseReportProjection).Previews,
		"summary":           projection.(baseReportProjection).Summary,
		"diagnostics":       projection.(baseReportProjection).Diagnostics,
		"provenance":        projection.(baseReportProjection).Provenance,
	}
	if inventory := projection.(baseReportProjection).PermissionInventory; inventory != nil {
		out["permission_inventory"] = inventory
	}
	if inventory := projection.(baseReportProjection).DependencyInventory; inventory != nil {
		out["dependency_inventory"] = inventory
	}
	return out
}

func differenceStrings(all, excluded []string) []string {
	blocked := make(map[string]struct{}, len(excluded))
	for _, value := range excluded {
		blocked[value] = struct{}{}
	}
	out := make([]string, 0, len(all))
	for _, value := range all {
		if _, found := blocked[value]; !found {
			out = append(out, value)
		}
	}
	return stableStrings(out)
}

func cloneReport(in Report) Report {
	out := in
	out.PermissionInventory = clonePermissionInventory(in.PermissionInventory)
	out.DependencyInventory = cloneDependencyInventory(in.DependencyInventory)
	if in.Vulnerabilities != nil {
		copy := *in.Vulnerabilities
		copy.UnmappedFindingIDs = append([]string{}, in.Vulnerabilities.UnmappedFindingIDs...)
		copy.Groups = append([]VulnerabilityGroup{}, in.Vulnerabilities.Groups...)
		for i := range copy.Groups {
			copy.Groups[i].Advisories = append([]VulnerabilityAdvisory{}, in.Vulnerabilities.Groups[i].Advisories...)
			copy.Groups[i].Aliases = append([]string{}, in.Vulnerabilities.Groups[i].Aliases...)
		}
		out.Vulnerabilities = &copy
	}
	out.ArtifactProfiles = append([]ArtifactProfile(nil), in.ArtifactProfiles...)
	for i := range out.ArtifactProfiles {
		cloneArtifactProfileSlices(&out.ArtifactProfiles[i])
	}
	out.Findings = append([]Finding(nil), in.Findings...)
	for i := range out.Findings {
		out.Findings[i].EvidenceIDs = append([]string(nil), in.Findings[i].EvidenceIDs...)
		out.Findings[i].Details = cloneRaw(in.Findings[i].Details)
	}
	out.Previews = append([]Preview(nil), in.Previews...)
	for i := range out.Previews {
		out.Previews[i].EvidenceIDs = append([]string(nil), in.Previews[i].EvidenceIDs...)
	}
	out.AIInsights = append([]AIInsight(nil), in.AIInsights...)
	for i := range out.AIInsights {
		out.AIInsights[i].EvidenceIDs = append([]string(nil), in.AIInsights[i].EvidenceIDs...)
	}
	out.Diagnostics = append([]Diagnostic(nil), in.Diagnostics...)
	for i := range out.Diagnostics {
		out.Diagnostics[i].Details = cloneRaw(in.Diagnostics[i].Details)
	}
	out.Summary.PartialReasons = append([]string(nil), in.Summary.PartialReasons...)
	out.Summary.AIOnlyPartialReasons = append([]string(nil), in.Summary.AIOnlyPartialReasons...)
	out.Summary.Counts.BySeverity = cloneSeverityCounts(in.Summary.Counts.BySeverity)
	out.Summary.Counts.ByCategory = cloneNamedCounts(in.Summary.Counts.ByCategory)
	out.Summary.Counts.ByArtifact = cloneNamedCounts(in.Summary.Counts.ByArtifact)
	out.Provenance = cloneProvenance(in.Provenance)
	return out
}

func cloneSeverityCounts(in map[contract.Severity]uint64) map[contract.Severity]uint64 {
	out := make(map[contract.Severity]uint64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func cloneNamedCounts(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
