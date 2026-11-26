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
	"crypto/subtle"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

// Correlate validates result DTOs, deduplicates only within each declared
// partition, verifies Evidence associations, and returns stable ordering.
func Correlate(results SnapshotResults) (CorrelatedResults, error) {
	results = normalizeSnapshotSemanticCollections(results)
	if err := ValidateSnapshotResults(results); err != nil {
		return CorrelatedResults{}, err
	}

	findings, err := deduplicateByID(results.Findings, func(v Finding) string { return v.ID }, ResultFinding)
	if err != nil {
		return CorrelatedResults{}, err
	}
	previews, err := deduplicateByID(results.Previews, func(v Preview) string { return v.ID }, ResultPreview)
	if err != nil {
		return CorrelatedResults{}, err
	}
	insights, err := deduplicateByID(results.AIInsights, func(v AIInsight) string { return v.ID }, ResultAIInsight)
	if err != nil {
		return CorrelatedResults{}, err
	}
	diagnostics, err := deduplicateByID(results.Diagnostics, func(v Diagnostic) string { return v.ID }, ResultDiagnostic)
	if err != nil {
		return CorrelatedResults{}, err
	}
	evidence, err := deduplicateByID(results.Evidence, func(v Evidence) string { return v.ID }, "evidence")
	if err != nil {
		return CorrelatedResults{}, err
	}

	validated := results
	validated.Findings = findings
	validated.Previews = previews
	validated.AIInsights = insights
	validated.Diagnostics = diagnostics
	validated.Evidence = evidence
	if err := ValidateEvidenceAssociations(validated); err != nil {
		return CorrelatedResults{}, err
	}

	out := CorrelatedResults{
		Findings:    findings,
		Previews:    previews,
		AIInsights:  insights,
		Diagnostics: diagnostics,
		Evidence:    evidence,
	}
	StableSortCorrelated(&out)
	return out.normalized(), nil
}

func CorrelateResults(results SnapshotResults) (CorrelatedResults, error) {
	return Correlate(results)
}

func deduplicateByID[T any](values []T, id func(T) string, kind ResultType) ([]T, error) {
	out := make([]T, 0, len(values))
	seen := make(map[string]T, len(values))
	for _, value := range values {
		key := id(value)
		if strings.TrimSpace(key) == "" {
			return nil, resultError(common.ErrorReportSchemaInvalid, "result identity is empty", map[string]any{"result_type": kind})
		}
		previous, exists := seen[key]
		if !exists {
			seen[key] = value
			out = append(out, value)
			continue
		}
		equal, err := canonicalEqual(previous, value)
		if err != nil {
			return nil, common.NewError(common.ErrorReportSchemaInvalid, "result comparison failed", map[string]any{
				"result_type": kind,
				"result_id":   key,
			}, err)
		}
		if !equal {
			return nil, resultError(common.ErrorStoreIDConflict, "conflicting duplicate result", map[string]any{
				"result_type": kind,
				"result_id":   key,
			})
		}
	}
	if out == nil {
		out = []T{}
	}
	return out, nil
}

func canonicalEqual(left, right any) (bool, error) {
	l, err := common.CanonicalJSON(left)
	if err != nil {
		return false, err
	}
	r, err := common.CanonicalJSON(right)
	if err != nil {
		return false, err
	}
	if len(l) != len(r) {
		return false, nil
	}
	return subtle.ConstantTimeCompare(l, r) == 1, nil
}
