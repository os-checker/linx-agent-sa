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
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var severityOrder = []contract.Severity{contract.SeverityUnknown, contract.SeverityLow, contract.SeverityMedium, contract.SeverityHigh, contract.SeverityCritical}

func severityRank(s contract.Severity) int {
	for i, v := range severityOrder {
		if s == v {
			return i
		}
	}
	return -1
}

func decideSummary(phases PhaseResult, policy ResultPolicy) (AuditSummary, error) {
	summary := cloneSummary(phases.Summary)
	summary.JobStatus = contract.JobSucceeded
	summary.HighestSeverity = contract.SeverityUnknown
	aiReasons := map[string]bool{}
	for _, r := range summary.AIPartialReasons {
		if r != "" {
			aiReasons[r] = true
		}
	}
	summary.FailOnTriggered = false
	reasons := map[string]bool{}
	for _, r := range summary.PartialReasons {
		if r != "" {
			reasons[r] = true
		}
	}
	for _, f := range phases.Failures {
		if f.AI {
			if policy.AIPartialOnFailure {
				reason, err := aiFailureReason(f)
				if err != nil {
					return AuditSummary{}, err
				}
				aiReasons[reason] = true
			}
		} else if f.AffectsCompleteness {
			reasons[f.CapabilityID] = true
		}
	}
	summary.PartialReasons = []string{}
	for r := range reasons {
		if r == "" {
			return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "missing partial reason", nil)
		}
		summary.PartialReasons = append(summary.PartialReasons, r)
	}
	sort.Strings(summary.PartialReasons)
	summary.AIPartialReasons = []string{}
	for r := range aiReasons {
		if r == "" {
			return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "missing AI partial reason", nil)
		}
		summary.AIPartialReasons = append(summary.AIPartialReasons, r)
	}
	sort.Strings(summary.AIPartialReasons)
	if len(summary.PartialReasons) > 0 || len(summary.AIPartialReasons) > 0 {
		summary.JobStatus = contract.JobPartial
	}
	var total uint64
	for severity, count := range summary.Counts.BySeverity {
		rank := severityRank(severity)
		if rank < 0 || count > summary.Counts.Findings-total {
			return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "invalid formal severity counts", nil)
		}
		total += count
		if count > 0 && rank > severityRank(summary.HighestSeverity) {
			summary.HighestSeverity = severity
		}
	}
	if total != summary.Counts.Findings {
		return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "formal finding count mismatch", nil)
	}
	for _, s := range severityOrder {
		if _, ok := summary.Counts.BySeverity[s]; !ok {
			summary.Counts.BySeverity[s] = 0
		}
	}
	// These maps are supplied by AGGREGATE and contain formal findings only.
	for _, counts := range []map[string]uint64{summary.Counts.ByCategory, summary.Counts.ByArtifact} {
		total = 0
		for key, n := range counts {
			if key == "" || !utf8.ValidString(key) || utf8.RuneCountInString(key) > 256 || n > summary.Counts.Findings-total {
				return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "invalid formal grouping counts", nil)
			}
			total += n
		}
		if total != summary.Counts.Findings {
			return AuditSummary{}, coreError(common.ErrorStoreSchemaInvalid, "formal grouping count mismatch", nil)
		}
	}
	if policy.FailOn != "none" && policy.FailOn != "" {
		threshold := severityRank(contract.Severity(strings.ToUpper(policy.FailOn)))
		summary.FailOnTriggered = threshold > 0 && summary.Counts.Findings > 0 && severityRank(summary.HighestSeverity) >= threshold
	}
	return summary, nil
}

func decideExit(summary AuditSummary, policy ResultPolicy) int {
	if summary.JobStatus == contract.JobFailed {
		return 3
	}
	if summary.JobStatus == contract.JobPartial && policy.PartialAsFailure {
		return 4
	}
	if summary.FailOnTriggered {
		return 1
	}
	return 0
}
