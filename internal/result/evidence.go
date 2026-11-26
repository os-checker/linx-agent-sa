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
)

func ValidateEvidenceAssociations(results SnapshotResults) error {
	return ValidateEvidenceAssociationsForJob("", results)
}

// ValidateEvidenceAssociationsForJob validates the frozen result_evidence join
// bidirectionally: every link targets an existing result and Evidence, and
// every result evidence_ids entry has exactly one matching link.
func ValidateEvidenceAssociationsForJob(jobID string, results SnapshotResults) error {
	r := results.normalized()
	if err := ValidateSnapshotResults(r); err != nil {
		return err
	}

	evidenceByID := make(map[string]Evidence, len(r.Evidence))
	for _, item := range r.Evidence {
		if _, exists := evidenceByID[item.ID]; exists {
			return resultError(common.ErrorStoreReferenceInvalid, "duplicate evidence id", map[string]any{"evidence_id": item.ID})
		}
		evidenceByID[item.ID] = item
	}

	resultEvidenceIDs := map[ResultType]map[string]map[string]struct{}{
		ResultFinding:   {},
		ResultPreview:   {},
		ResultAIInsight: {},
	}
	register := func(kind ResultType, id string, ids []string) error {
		if _, exists := resultEvidenceIDs[kind][id]; exists {
			return resultError(common.ErrorStoreReferenceInvalid, "duplicate result id in partition", map[string]any{"result_type": kind, "result_id": id})
		}
		set := make(map[string]struct{}, len(ids))
		for _, evidenceID := range ids {
			set[evidenceID] = struct{}{}
		}
		resultEvidenceIDs[kind][id] = set
		return nil
	}
	for _, item := range r.Findings {
		if err := register(ResultFinding, item.ID, item.EvidenceIDs); err != nil {
			return err
		}
	}
	for _, item := range r.Previews {
		if err := register(ResultPreview, item.ID, item.EvidenceIDs); err != nil {
			return err
		}
	}
	for _, item := range r.AIInsights {
		if err := register(ResultAIInsight, item.ID, item.EvidenceIDs); err != nil {
			return err
		}
	}

	seenLinks := make(map[string]struct{}, len(r.ResultEvidence))
	linked := map[ResultType]map[string]map[string]struct{}{
		ResultFinding:   {},
		ResultPreview:   {},
		ResultAIInsight: {},
	}
	observedJobID := ""
	for _, link := range r.ResultEvidence {
		if !validText(link.JobID, 1, 0) || strings.TrimSpace(link.JobID) == "" || !validText(link.ResultID, 1, 0) || !validText(link.EvidenceID, 1, 0) ||
			!validText(link.Role, 1, 0) || strings.TrimSpace(link.Role) == "" {
			return resultError(common.ErrorStoreReferenceInvalid, "result evidence link is incomplete", nil)
		}
		if link.ResultType != ResultFinding && link.ResultType != ResultPreview && link.ResultType != ResultAIInsight {
			return resultError(common.ErrorStoreReferenceInvalid, "result evidence type is invalid", map[string]any{"result_type": link.ResultType})
		}
		if strings.TrimSpace(jobID) != "" {
			if link.JobID == "" || link.JobID != jobID {
				return resultError(common.ErrorStoreReferenceInvalid, "result evidence job does not match snapshot", map[string]any{"result_id": link.ResultID})
			}
		} else if link.JobID != "" {
			if observedJobID == "" {
				observedJobID = link.JobID
			} else if observedJobID != link.JobID {
				return resultError(common.ErrorStoreReferenceInvalid, "result evidence rows span multiple jobs", nil)
			}
		}
		expected, resultExists := resultEvidenceIDs[link.ResultType][link.ResultID]
		if !resultExists {
			return resultError(common.ErrorStoreReferenceInvalid, "result evidence references missing result", map[string]any{"result_type": link.ResultType, "result_id": link.ResultID})
		}
		if _, ok := evidenceByID[link.EvidenceID]; !ok {
			return resultError(common.ErrorStoreReferenceInvalid, "result evidence references missing evidence", map[string]any{"evidence_id": link.EvidenceID})
		}
		if _, declared := expected[link.EvidenceID]; !declared {
			return resultError(common.ErrorStoreReferenceInvalid, "result evidence link is not declared by result", map[string]any{"result_id": link.ResultID, "evidence_id": link.EvidenceID})
		}
		key := string(link.ResultType) + "\x00" + link.ResultID + "\x00" + link.EvidenceID
		if _, exists := seenLinks[key]; exists {
			return resultError(common.ErrorStoreReferenceInvalid, "duplicate result evidence link", map[string]any{"result_id": link.ResultID, "evidence_id": link.EvidenceID})
		}
		seenLinks[key] = struct{}{}
		if linked[link.ResultType][link.ResultID] == nil {
			linked[link.ResultType][link.ResultID] = map[string]struct{}{}
		}
		linked[link.ResultType][link.ResultID][link.EvidenceID] = struct{}{}
	}

	for kind, resultsByID := range resultEvidenceIDs {
		for resultID, declared := range resultsByID {
			for evidenceID := range declared {
				if _, ok := linked[kind][resultID][evidenceID]; !ok {
					return resultError(common.ErrorStoreReferenceInvalid, "result evidence association is missing", map[string]any{
						"result_type": kind,
						"result_id":   resultID,
						"evidence_id": evidenceID,
					})
				}
			}
		}
	}
	for _, profile := range r.ArtifactProfiles {
		for _, evidenceID := range profile.EvidenceIDs {
			if _, ok := evidenceByID[evidenceID]; !ok {
				return resultError(common.ErrorStoreReferenceInvalid, "artifact profile references missing evidence", map[string]any{
					"artifact_id": profile.ArtifactID,
					"evidence_id": evidenceID,
				})
			}
		}
	}
	return nil
}

func ValidateEvidenceLinks(results SnapshotResults) error {
	return ValidateEvidenceAssociations(results)
}

func resultError(code common.ErrorCode, message string, details map[string]any) error {
	return common.NewError(code, message, details, nil)
}
