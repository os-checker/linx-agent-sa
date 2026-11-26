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

package profile

import (
	"errors"
	"sort"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// resolveFormalProfiles applies the frozen profile precedence. Only complete
// candidates created by a validated parser participate; all other candidates
// remain available for diagnostics and later inference stages.
func resolveFormalProfiles(result *ProfileResult) {
	if result == nil {
		return
	}
	formalByProfileID := make(map[string]ProfileFacts, len(result.FormalProfiles))
	for _, facts := range result.FormalProfiles {
		formalByProfileID[facts.ProfileNode.ID] = facts
	}
	complete := make([]Candidate, 0)
	for _, candidate := range result.Candidates {
		if candidate.Complete && candidate.ProfileNodeID != "" && len(candidate.Evidence) > 0 {
			complete = append(complete, candidate)
		}
	}
	if len(complete) == 0 {
		result.FormalProfiles = []ProfileFacts{}
		diagnostic, err := profileUncoveredDiagnostic(result.ArtifactID)
		if err == nil {
			result.Diagnostics = append(result.Diagnostics, diagnostic)
		}
		return
	}
	// Independent explicit scopes cannot be represented by the v1 single-profile
	// Artifact contract. Do not silently assign nested SKILL code to an Agent.
	explicit := []Candidate{}
	for _, candidate := range complete {
		if candidate.Strength >= StrengthSkill {
			explicit = append(explicit, candidate)
		}
	}
	if len(explicit) > 1 {
		result.FormalProfiles = []ProfileFacts{}
		diagnostic, err := profileAmbiguousDiagnostic(result.ArtifactID, explicit)
		if err == nil {
			result.Diagnostics = append(result.Diagnostics, diagnostic)
		}
		return
	}
	sortCandidates(complete)
	maxStrength := complete[0].Strength
	top := make([]Candidate, 0, len(complete))
	for _, candidate := range complete {
		if candidate.Strength != maxStrength {
			break
		}
		top = append(top, candidate)
	}
	if len(top) > 1 {
		result.FormalProfiles = []ProfileFacts{}
		diagnostic, err := profileAmbiguousDiagnostic(result.ArtifactID, top)
		if err == nil {
			result.Diagnostics = append(result.Diagnostics, diagnostic)
		}
		return
	}
	selected, ok := formalByProfileID[top[0].ProfileNodeID]
	if !ok {
		result.FormalProfiles = []ProfileFacts{}
		return
	}
	result.FormalProfiles = []ProfileFacts{selected}
}

func profileMarkerDiagnostic(subjectID, marker string, cause error) (contract.Diagnostic, error) {
	code := DiagnosticCodeProfileMarkerInvalid
	message := "profile marker could not be parsed"
	limitation := "the marker remains a candidate and does not form a formal profile"
	reason := "invalid"
	if errors.Is(cause, errProfileOutputQuota) {
		code = "PROFILE_OUTPUT_QUOTA_EXCEEDED"
		message = "profile candidate exceeds the mutation operation budget"
		limitation = "the candidate remains incomplete and no partial formal profile is emitted"
		reason = "operation_limit"
	} else if errors.Is(cause, errProfileIdentityInvalid) {
		message = "profile marker cannot be represented by the output identity contract"
		limitation = "the marker remains a candidate and does not form a formal profile"
		reason = "identity_constraint"
	} else if errors.Is(cause, errProfileReadLimit) {
		code = "PROFILE_MARKER_TOO_LARGE"
		message = "profile marker exceeds the read limit"
		reason = "read_limit"
	} else if marker == SignalSkillManifest && errors.Is(cause, ErrSkillFrontmatterMissing) {
		code = "PROFILE_SKILL_FRONTMATTER_MISSING"
		message = "SKILL.md does not contain a leading YAML frontmatter block"
		reason = "missing"
	} else if marker == SignalSkillManifest {
		code = "PROFILE_SKILL_FRONTMATTER_INVALID"
		message = "SKILL.md frontmatter is invalid or incomplete"
	}
	projection := map[string]any{
		"code":       code,
		"level":      "WARN",
		"phase":      contract.PhaseProfile,
		"subject_id": subjectID,
		"message":    message,
		"limitation": limitation,
		"producer":   CapabilityID,
		"details":    map[string]any{"marker": marker, "reason": reason},
	}
	id, err := common.StableID("diagnostic", projection)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	details, err := common.CanonicalJSON(projection["details"])
	if err != nil {
		return contract.Diagnostic{}, err
	}
	return contract.Diagnostic{ID: id, Code: code, Level: "WARN", Phase: contract.PhaseProfile, SubjectID: subjectID, Message: message, Limitation: limitation, Producer: CapabilityID, Details: details}, nil
}

func profileOutputQuotaDiagnostic(artifactID string, attemptedOperations, attemptedDiagnostics, retainedEvidence int) (contract.Diagnostic, error) {
	detailsValue := map[string]any{
		"attempted_operations":  attemptedOperations,
		"attempted_diagnostics": attemptedDiagnostics,
		"operation_limit":       maxProfileMutationOperations,
		"diagnostic_limit":      maxProfileDiagnostics,
		"retained_evidence":     retainedEvidence,
	}
	projection := map[string]any{
		"code":       "PROFILE_OUTPUT_QUOTA_EXCEEDED",
		"level":      "WARN",
		"phase":      contract.PhaseProfile,
		"subject_id": artifactID,
		"message":    "profile output exceeds the mutation batch budget",
		"limitation": "formal profile facts are omitted when necessary; only bounded evidence and diagnostics are emitted",
		"producer":   CapabilityID,
		"details":    detailsValue,
	}
	id, err := common.StableID("diagnostic", projection)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	details, err := common.CanonicalJSON(detailsValue)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	return contract.Diagnostic{
		ID: id, Code: "PROFILE_OUTPUT_QUOTA_EXCEEDED", Level: "WARN", Phase: contract.PhaseProfile,
		SubjectID: artifactID, Message: projection["message"].(string), Limitation: projection["limitation"].(string),
		Producer: CapabilityID, Details: details,
	}, nil
}

func profileAmbiguousDiagnostic(artifactID string, candidates []Candidate) (contract.Diagnostic, error) {
	items := make([]map[string]any, 0, len(candidates))
	for _, candidate := range candidates {
		items = append(items, map[string]any{
			"kind":           string(candidate.Kind),
			"strength":       candidate.Strength,
			"source_node_id": candidate.SourceNodeID,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		left, right := items[i], items[j]
		return commonString(left["source_node_id"]) < commonString(right["source_node_id"])
	})
	projection := map[string]any{
		"code":       "PROFILE_AMBIGUOUS",
		"level":      "WARN",
		"phase":      contract.PhaseProfile,
		"subject_id": artifactID,
		"message":    "multiple equal-strength formal profile candidates were found",
		"limitation": "no formal profile was selected",
		"producer":   CapabilityID,
		"details":    map[string]any{"candidates": items},
	}
	id, err := common.StableID("diagnostic", projection)
	if err != nil {
		return contract.Diagnostic{}, err
	}
	details, err := common.CanonicalJSON(projection["details"])
	if err != nil {
		return contract.Diagnostic{}, err
	}
	return contract.Diagnostic{ID: id, Code: "PROFILE_AMBIGUOUS", Level: "WARN", Phase: contract.PhaseProfile, SubjectID: artifactID, Message: projection["message"].(string), Limitation: projection["limitation"].(string), Producer: CapabilityID, Details: details}, nil
}

func commonString(value any) string {
	text, _ := value.(string)
	return text
}

func profileUncoveredDiagnostic(artifactID string) (contract.Diagnostic, error) {
	d := contract.Diagnostic{Code: "PROFILE_NOT_IDENTIFIED", Level: "INFO", Phase: contract.PhaseProfile, SubjectID: artifactID, Producer: CapabilityID,
		Message:    "未提供可选的 Agent 或 SKILL 声明；已识别的源码和依赖仍会接受通用规则检查。",
		Limitation: "未从制品声明取得权限、工具等声明事实；不据此推断不存在这些能力。"}
	id, err := common.StableID("diagnostic", map[string]any{"code": d.Code, "level": d.Level, "phase": d.Phase, "subject_id": d.SubjectID, "message": d.Message, "limitation": d.Limitation, "producer": d.Producer})
	d.ID = id
	return d, err
}
