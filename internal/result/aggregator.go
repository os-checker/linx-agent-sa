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
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Aggregate builds the complete AuditSummary. Only formal Findings contribute
// to severity, category, artifact, highest-severity, and fail-on fields.
func Aggregate(input any, supplied ...AggregateOptions) (AuditSummary, error) {
	options := AggregateOptions{
		JobStatus:        contract.JobSucceeded,
		FailOn:           "none",
		PartialReasons:   []string{},
		AIPartialReasons: []string{},
	}
	if len(supplied) > 0 {
		options = supplied[0]
		if options.JobStatus == "" {
			options.JobStatus = contract.JobSucceeded
		}
	}

	var correlated CorrelatedResults
	switch value := input.(type) {
	case CorrelatedResults:
		correlated = value.normalized()
	case SnapshotResults:
		var err error
		correlated, err = Correlate(value)
		if err != nil {
			return AuditSummary{}, err
		}
	case ReadOnlySnapshot:
		job, err := ValidateReadOnlySnapshot(value)
		if err != nil {
			return AuditSummary{}, err
		}
		provider, ok := value.(FrozenReportStateProvider)
		if !ok {
			return AuditSummary{}, resultError(common.ErrorStoreSchemaInvalid, "complete frozen report state is unavailable", map[string]any{"job_id": job.JobID})
		}
		state := provider.FrozenReportState()
		if state.Job != job {
			return AuditSummary{}, resultError(common.ErrorStoreSchemaInvalid, "frozen state identity does not match snapshot", map[string]any{"job_id": job.JobID})
		}
		if len(supplied) == 0 {
			options = AggregateOptions{JobStatus: job.Status, FailOn: state.FailOn, PartialReasons: state.BasePartialReasons, AIPartialReasons: state.AIPartialReasons}
		} else if supplied[0].JobStatus == "" {
			options.JobStatus = job.Status
		}
		data := state.Results
		correlated, err = Correlate(data)
		if err != nil {
			return AuditSummary{}, err
		}
		data.Findings = correlated.Findings
		data.Previews = correlated.Previews
		data.AIInsights = correlated.AIInsights
		data.Diagnostics = correlated.Diagnostics
		data.Evidence = correlated.Evidence
		if err := ValidateEvidenceAssociationsForJob(job.JobID, data); err != nil {
			return AuditSummary{}, err
		}
	default:
		return AuditSummary{}, resultError(common.ErrorReportSchemaInvalid, "unsupported aggregate input", nil)
	}

	if options.JobStatus != contract.JobSucceeded && options.JobStatus != contract.JobPartial {
		return AuditSummary{}, resultError(common.ErrorReportSchemaInvalid, "summary job status is invalid", map[string]any{"status": options.JobStatus})
	}
	counts := AuditCounts{
		Findings:    uint64(len(correlated.Findings)),
		Previews:    uint64(len(correlated.Previews)),
		AIInsights:  uint64(len(correlated.AIInsights)),
		Diagnostics: uint64(len(correlated.Diagnostics)),
		BySeverity:  severityCounts(),
		ByCategory:  map[string]uint64{},
		ByArtifact:  map[string]uint64{},
	}
	highest := contract.SeverityUnknown
	evidenceByID := make(map[string]Evidence, len(correlated.Evidence))
	for _, item := range correlated.Evidence {
		evidenceByID[item.ID] = item
	}
	for _, finding := range correlated.Findings {
		if _, ok := counts.BySeverity[finding.Severity]; !ok {
			return AuditSummary{}, invalidDTO("finding severity", finding.ID)
		}
		counts.BySeverity[finding.Severity]++
		counts.ByCategory[finding.Category]++

		artifacts := map[string]struct{}{}
		for _, evidenceID := range finding.EvidenceIDs {
			evidence, ok := evidenceByID[evidenceID]
			if !ok {
				return AuditSummary{}, resultError(common.ErrorStoreReferenceInvalid, "finding evidence is missing", map[string]any{
					"finding_id":  finding.ID,
					"evidence_id": evidenceID,
				})
			}
			artifacts[evidence.ArtifactID] = struct{}{}
		}
		for artifactID := range artifacts {
			if strings.TrimSpace(artifactID) == "" {
				return AuditSummary{}, resultError(common.ErrorStoreReferenceInvalid, "evidence artifact is missing", map[string]any{"finding_id": finding.ID})
			}
			counts.ByArtifact[artifactID]++
		}
		if severityRank(finding.Severity) > severityRank(highest) {
			highest = finding.Severity
		}
	}

	baseReasons := stableStrings(options.PartialReasons)
	aiReasons := stableStrings(options.AIPartialReasons)
	baseSet := make(map[string]struct{}, len(baseReasons))
	for _, reason := range baseReasons {
		baseSet[reason] = struct{}{}
	}
	for _, reason := range aiReasons {
		if _, overlaps := baseSet[reason]; overlaps {
			return AuditSummary{}, resultError(common.ErrorReportSchemaInvalid, "partial reason cannot be both base and ai-only", map[string]any{"reason": reason})
		}
	}
	allReasons := stableStrings(append(append([]string{}, baseReasons...), aiReasons...))
	if options.JobStatus == contract.JobPartial && len(allReasons) == 0 {
		return AuditSummary{}, resultError(common.ErrorReportSchemaInvalid, "partial summary requires a reason", nil)
	}
	if options.JobStatus == contract.JobSucceeded && len(allReasons) != 0 {
		return AuditSummary{}, resultError(common.ErrorReportSchemaInvalid, "succeeded summary cannot contain partial reasons", nil)
	}
	fail, err := failOnTriggered(correlated.Findings, options.FailOn)
	if err != nil {
		return AuditSummary{}, err
	}
	return AuditSummary{
		JobStatus:            options.JobStatus,
		Counts:               counts,
		HighestSeverity:      highest,
		FailOnTriggered:      fail,
		PartialReasons:       allReasons,
		AIOnlyPartialReasons: aiReasons,
	}, nil
}

func severityCounts() map[contract.Severity]uint64 {
	return map[contract.Severity]uint64{
		contract.SeverityCritical: 0,
		contract.SeverityHigh:     0,
		contract.SeverityMedium:   0,
		contract.SeverityLow:      0,
		contract.SeverityUnknown:  0,
	}
}

func severityRank(severity contract.Severity) int {
	switch severity {
	case contract.SeverityCritical:
		return 5
	case contract.SeverityHigh:
		return 4
	case contract.SeverityMedium:
		return 3
	case contract.SeverityLow:
		return 2
	case contract.SeverityUnknown:
		return 1
	default:
		return 0
	}
}

func failOnTriggered(findings []Finding, policy string) (bool, error) {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "" || policy == "none" {
		return false, nil
	}
	thresholds := map[string]int{"low": 2, "medium": 3, "high": 4, "critical": 5}
	threshold, ok := thresholds[policy]
	if !ok {
		return false, resultError(common.ErrorReportSchemaInvalid, "fail-on policy is invalid", map[string]any{"fail_on": policy})
	}
	for _, finding := range findings {
		if severityRank(finding.Severity) >= threshold {
			return true, nil
		}
	}
	return false, nil
}
