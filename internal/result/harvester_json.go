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
	"path/filepath"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	ReportSchemaVersionV1 = "report.json/v1"
	ReportSchemaVersionV2 = "report.json/v2"
	ReportSchemaVersion   = ReportSchemaVersionV1
)

// BuildReport assembles the complete report.json/v1 object from a frozen
// read-only snapshot. It never executes rules or mutates snapshot state.
func BuildReport(snapshot ReadOnlySnapshot, supplied ...AggregateOptions) (Report, error) {
	if err := validateFrozenOverrides(snapshot, supplied); err != nil {
		return Report{}, err
	}
	bundle, err := BuildRenderBundle(snapshot)
	if err != nil {
		return Report{}, err
	}
	return cloneReport(bundle.Report), nil
}

// ValidateReportObject enforces the report-v1.json shape plus its semantic
// invariants. Required collections must remain non-nil so they encode as [].
func ValidateReportObject(report Report) error {
	if report.SchemaVersion != ReportSchemaVersionV1 && report.SchemaVersion != ReportSchemaVersionV2 {
		return resultError(common.ErrorReportSchemaInvalid, "report schema version is invalid", nil)
	}
	if report.SchemaVersion == ReportSchemaVersionV2 && !report.Job.ArtifactType.Valid() || report.SchemaVersion == ReportSchemaVersionV1 && report.Job.ArtifactType != "" {
		return resultError(common.ErrorReportSchemaInvalid, "report schema version and artifact type disagree", nil)
	}
	if report.SchemaVersion == ReportSchemaVersionV1 && (report.PermissionInventory != nil || report.DependencyInventory != nil) {
		return resultError(common.ErrorReportSchemaInvalid, "legacy report cannot contain inventories", nil)
	}
	if err := validatePermissionInventory(report.PermissionInventory); err != nil {
		return err
	}
	if err := validateDependencyInventory(report.DependencyInventory); err != nil {
		return err
	}
	if err := validateJobReport(report.Job); err != nil {
		return err
	}
	if report.ArtifactProfiles == nil || report.Findings == nil || report.Previews == nil ||
		report.AIInsights == nil || report.Diagnostics == nil {
		return resultError(common.ErrorReportSchemaInvalid, "report collections must encode as arrays", nil)
	}
	for _, profile := range report.ArtifactProfiles {
		if err := validateArtifactProfile(profile); err != nil {
			return err
		}
	}
	for _, finding := range report.Findings {
		if err := validateFinding(finding); err != nil {
			return err
		}
	}
	for _, preview := range report.Previews {
		if err := validatePreview(preview); err != nil {
			return err
		}
	}
	for _, insight := range report.AIInsights {
		if err := validateAIInsight(insight); err != nil {
			return err
		}
	}
	for _, diagnostic := range report.Diagnostics {
		if err := validateDiagnostic(diagnostic); err != nil {
			return err
		}
		if diagnostic.AIOnly && !diagnosticIsAIOnly(diagnostic, report.Provenance) {
			return invalidDTO("diagnostic ai provenance", diagnostic.ID)
		}
	}
	if err := validateSummary(report); err != nil {
		return err
	}
	if err := validateVulnerabilityAggregation(report); err != nil {
		return err
	}
	if err := validateProvenance(report.Provenance); err != nil {
		return err
	}
	if !validDigest(report.CanonicalDigest) {
		return resultError(common.ErrorReportSchemaInvalid, "report canonical digest is invalid", nil)
	}
	return nil
}

func validateSummary(report Report) error {
	summary := report.Summary
	if summary.JobStatus != report.Job.Status ||
		summary.Counts.Findings != uint64(len(report.Findings)) ||
		summary.Counts.Previews != uint64(len(report.Previews)) ||
		summary.Counts.AIInsights != uint64(len(report.AIInsights)) ||
		summary.Counts.Diagnostics != uint64(len(report.Diagnostics)) ||
		summary.PartialReasons == nil || summary.Counts.BySeverity == nil ||
		summary.Counts.ByCategory == nil || summary.Counts.ByArtifact == nil {
		return invalidDTO("audit summary", report.Job.ID)
	}
	if report.Job.Status == contract.JobPartial && len(summary.PartialReasons) == 0 {
		return invalidDTO("audit summary partial reasons", report.Job.ID)
	}
	if report.Job.Status == contract.JobSucceeded && len(summary.PartialReasons) != 0 {
		return invalidDTO("audit summary partial reasons", report.Job.ID)
	}
	if err := validateStringSet(summary.PartialReasons, false); err != nil {
		return invalidDTO("audit summary partial reasons", report.Job.ID)
	}
	aiOnlyReasons := summary.AIOnlyPartialReasons
	if aiOnlyReasons == nil {
		aiOnlyReasons = []string{}
	}
	if err := validateStringSet(aiOnlyReasons, false); err != nil {
		return invalidDTO("audit summary ai-only partial reasons", report.Job.ID)
	}
	partialSet := make(map[string]struct{}, len(summary.PartialReasons))
	for _, reason := range summary.PartialReasons {
		partialSet[reason] = struct{}{}
	}
	for _, reason := range aiOnlyReasons {
		if _, ok := partialSet[reason]; !ok {
			return invalidDTO("audit summary ai-only partial reasons", report.Job.ID)
		}
	}
	expectedSeverity := severityCounts()
	expectedCategory := map[string]uint64{}
	highest := contract.SeverityUnknown
	for _, finding := range report.Findings {
		expectedSeverity[finding.Severity]++
		expectedCategory[finding.Category]++
		if severityRank(finding.Severity) > severityRank(highest) {
			highest = finding.Severity
		}
	}
	if summary.HighestSeverity != highest || !equalSeverityCounts(summary.Counts.BySeverity, expectedSeverity) ||
		!equalNamedCounts(summary.Counts.ByCategory, expectedCategory) {
		return invalidDTO("audit summary risk statistics", report.Job.ID)
	}
	for key := range summary.Counts.ByArtifact {
		if !validText(key, 1, 2048) {
			return invalidDTO("audit summary artifact counts", report.Job.ID)
		}
	}
	return nil
}

func equalSeverityCounts(left, right map[contract.Severity]uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range right {
		if left[key] != value {
			return false
		}
	}
	return true
}

func equalNamedCounts(left, right map[string]uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range right {
		if left[key] != value {
			return false
		}
	}
	return true
}

func MarshalReport(report Report) ([]byte, error) {
	report = cloneReport(report)
	if err := RedactReport(&report); err != nil {
		return nil, err
	}
	if err := NormalizeReportCollections(&report); err != nil {
		return nil, err
	}
	if err := ValidateReportObject(report); err != nil {
		return nil, err
	}
	if err := VerifyCanonicalDigest(report); err != nil {
		return nil, err
	}
	data, err := json.Marshal(report)
	if err != nil {
		return nil, common.NewError(common.ErrorReportSchemaInvalid, "report serialization failed", nil, err)
	}
	if _, err := ValidateReportJSON(data); err != nil {
		return nil, err
	}
	return data, nil
}

// ValidateReportJSON rejects duplicate keys, invalid UTF-8, unsupported JSON
// numbers, and any value that violates report.json/v1.
func ValidateReportJSON(data []byte) (Report, error) {
	value, err := decodeStrictJSON(data)
	if err != nil {
		return Report{}, common.NewError(common.ErrorReportSchemaInvalid, "report json is invalid", nil, err)
	}
	if err := validateAuthoritativeReport(value); err != nil {
		return Report{}, err
	}
	if err := validateReportJSONShape(value); err != nil {
		return Report{}, err
	}
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return Report{}, common.NewError(common.ErrorReportSchemaInvalid, "report json cannot be decoded", nil, err)
	}
	if err := ValidateReportObject(report); err != nil {
		return Report{}, err
	}
	if err := VerifyCanonicalDigest(report); err != nil {
		return Report{}, err
	}
	return report, nil
}

// HarvestJSON writes one canonical report file atomically and revalidates the
// staged bytes before publication.
func HarvestJSON(ctx context.Context, snapshot ReadOnlySnapshot, path string, supplied ...AggregateOptions) (contract.OutputManifest, error) {
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	if err := validateFrozenOverrides(snapshot, supplied); err != nil {
		return contract.OutputManifest{}, err
	}
	bundle, err := BuildRenderBundle(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	data, err := MarshalReport(bundle.Report)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	target, err := validateOutputTarget(path)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	if err := commitOutputFile(ctx, target, data, false, bundle.Report.Job.ID, "json"); err != nil {
		return contract.OutputManifest{}, err
	}
	return contract.OutputManifest{Files: []string{filepath.Base(target)}, CanonicalDigest: bundle.Report.CanonicalDigest}, nil
}
