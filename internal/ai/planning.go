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

package ai

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	maxFindingsPerRequest = 25
	maxEvidencePerRequest = 100
	maxFactsPerRequest    = 100
)

func PlaceholderTask(jobID, producer string) (contract.Task, error) {
	payload, err := common.CanonicalJSON(AITask{ProfileVersion: TaskProfileVersion})
	if err != nil {
		return contract.Task{}, err
	}
	id, err := common.StableID("task", map[string]any{"job_id": jobID, "producer": producer, "profile_version": TaskProfileVersion})
	if err != nil {
		return contract.Task{}, err
	}
	return contract.Task{ID: id, Type: "ai.job", Phase: contract.PhaseAI, SubjectIDs: []string{}, Producer: producer, Sequence: 0, Payload: payload}, nil
}

// requestPlan keeps optional planning failures separate from valid requests.
// Store integrity and cancellation errors still invalidate the whole plan.
type requestPlan struct {
	Units    []RequestUnit
	Failures []requestPlanFailure
}
type requestPlanFailure struct {
	Unit RequestUnit
	Err  error
}

// MaterializeRequestUnits preserves the original all-or-error planning API.
// Production consumes the detailed result so isolated failures cannot discard
// independent semantic review or other valid finding groups.
func MaterializeRequestUnits(ctx context.Context, input FrozenInput, cfg Config, blobs contract.BlobReader) ([]RequestUnit, error) {
	plan, err := materializeRequestUnitsDetailed(ctx, input, cfg, blobs)
	if err != nil {
		return nil, err
	}
	if len(plan.Failures) != 0 {
		return nil, plan.Failures[0].Err
	}
	return plan.Units, nil
}

func materializeRequestUnitsDetailed(ctx context.Context, input FrozenInput, cfg Config, blobs contract.BlobReader) (requestPlan, error) {
	plan := requestPlan{Units: []RequestUnit{}, Failures: []requestPlanFailure{}}
	if err := ctx.Err(); err != nil {
		return requestPlan{}, err
	}
	if err := validateFrozenInput(input); err != nil {
		return requestPlan{}, moduleError(common.ErrorStoreSchemaInvalid, "AI frozen input is invalid", err, nil)
	}
	if !cfg.Enabled {
		return plan, nil
	}
	reject := func(artifact, subject string, findings []contract.Finding, cause error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isStoreFailure(cause) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
			return cause
		}
		ids := make([]string, 0, len(findings))
		for _, finding := range findings {
			ids = append(ids, finding.ID)
		}
		sort.Strings(ids)
		id, err := common.StableID("ai-planning-failure", map[string]any{"artifact_id": artifact, "subject_id": subject, "finding_ids": ids})
		if err != nil {
			return err
		}
		plan.Failures = append(plan.Failures, requestPlanFailure{Unit: RequestUnit{ID: id, ArtifactID: artifact, SubjectID: subject}, Err: cause})
		return nil
	}
	nodes := make(map[string]contract.Node, len(input.Nodes))
	for _, node := range input.Nodes {
		nodes[node.ID] = node
	}
	evidence := make(map[string]contract.Evidence, len(input.Evidence))
	for _, item := range input.Evidence {
		evidence[item.ID] = item
	}
	type group struct {
		artifact, subject string
		findings          []contract.Finding
	}
	groups := map[string]*group{}
	for _, finding := range input.Findings {
		if err := ctx.Err(); err != nil {
			return requestPlan{}, err
		}
		// Deterministic OSV matches never enter optional AI review.
		if finding.Category == "dependency.vulnerability" {
			continue
		}
		artifact := ""
		crossArtifact := false
		for _, evidenceID := range finding.EvidenceIDs {
			item, exists := evidence[evidenceID]
			if !exists {
				return requestPlan{}, moduleError(common.ErrorStoreReferenceInvalid, "AI request finding evidence is unavailable", nil, nil)
			}
			if artifact == "" {
				artifact = item.ArtifactID
			} else if artifact != item.ArtifactID {
				crossArtifact = true
			}
		}
		if crossArtifact {
			cause := moduleError(common.ErrorAIInputRejected, "AI request cannot cross artifact boundaries", nil, nil)
			if err := reject(artifact, finding.SubjectID, []contract.Finding{finding}, cause); err != nil {
				return requestPlan{}, err
			}
			continue
		}
		if artifact == "" {
			continue
		}
		key := artifact + "\x00" + finding.SubjectID + "\x00" + finding.Category
		if groups[key] == nil {
			groups[key] = &group{artifact: artifact, subject: finding.SubjectID}
		}
		groups[key].findings = append(groups[key].findings, finding)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	units, err := materializeSkillUnits(ctx, input, cfg, blobs)
	if err != nil {
		if err := reject("", "", nil, err); err != nil {
			return requestPlan{}, err
		}
	} else {
		plan.Units = append(plan.Units, units...)
	}
	for _, key := range keys {
		g := groups[key]
		sort.Slice(g.findings, func(i, j int) bool { return g.findings[i].ID < g.findings[j].ID })
		for start := 0; start < len(g.findings); {
			if err := ctx.Err(); err != nil {
				return requestPlan{}, err
			}
			end := start
			evidenceSet := map[string]struct{}{}
			for end < len(g.findings) && end-start < maxFindingsPerRequest {
				candidateSet := make(map[string]struct{}, len(evidenceSet))
				for id := range evidenceSet {
					candidateSet[id] = struct{}{}
				}
				for _, id := range g.findings[end].EvidenceIDs {
					candidateSet[id] = struct{}{}
				}
				if len(candidateSet) > maxEvidencePerRequest {
					break
				}
				evidenceSet = candidateSet
				end++
			}
			if end == start {
				cause := moduleError(common.ErrorAIBudgetExceeded, "one AI finding exceeds the evidence budget", nil, nil)
				if err := reject(g.artifact, g.subject, g.findings[start:start+1], cause); err != nil {
					return requestPlan{}, err
				}
				start++
				continue
			}
			unit, err := buildRequestUnit(ctx, input, cfg, blobs, g.artifact, g.subject, g.findings[start:end], nodes, evidence)
			if err != nil {
				if err := reject(g.artifact, g.subject, g.findings[start:end], err); err != nil {
					return requestPlan{}, err
				}
			} else {
				plan.Units = append(plan.Units, unit)
			}
			start = end
		}
	}
	if err := ctx.Err(); err != nil {
		return requestPlan{}, err
	}
	sort.Slice(plan.Units, func(i, j int) bool { return plan.Units[i].ID < plan.Units[j].ID })
	sort.Slice(plan.Failures, func(i, j int) bool { return plan.Failures[i].Unit.ID < plan.Failures[j].Unit.ID })
	return plan, nil
}

func buildRequestUnit(ctx context.Context, input FrozenInput, cfg Config, blobs contract.BlobReader, artifactID, subjectID string, findings []contract.Finding, nodes map[string]contract.Node, evidence map[string]contract.Evidence) (RequestUnit, error) {
	subject, exists := nodes[subjectID]
	if !exists {
		return RequestUnit{}, moduleError(common.ErrorStoreReferenceInvalid, "AI request subject is unavailable", nil, nil)
	}
	subjectProperties, err := projectProperties(subject)
	if err != nil {
		return RequestUnit{}, err
	}
	profile := InputProfile{
		ProfileVersion: InputProfileVersion,
		ArtifactID:     artifactID,
		Provider:       cfg.Provider,
		Model:          cfg.Model,
		Subject:        SubjectProjection{ID: subject.ID, Type: subject.Type, Properties: subjectProperties},
		Facts:          []FactProjection{}, Findings: []FindingProjection{}, Evidence: []EvidenceProjection{},
	}
	evidenceSet := map[string]struct{}{}
	sensitiveEvidence := map[string]bool{}
	factSet := map[string]struct{}{subjectID: {}}
	for _, finding := range findings {
		ids := stableUnique(finding.EvidenceIDs)
		profile.Findings = append(profile.Findings, FindingProjection{
			ID: finding.ID, RuleID: finding.RuleID, Title: finding.Title, Category: finding.Category,
			Severity: finding.Severity, Confidence: finding.Confidence, SubjectID: finding.SubjectID,
			EvidenceIDs: ids, Remediation: finding.Remediation,
		})
		for _, id := range ids {
			evidenceSet[id] = struct{}{}
			if finding.Category == "secret.embedded" {
				sensitiveEvidence[id] = true
			}
			factSet[evidence[id].SourceNodeID] = struct{}{}
		}
	}
	evidenceIDs := make([]string, 0, len(evidenceSet))
	for id := range evidenceSet {
		evidenceIDs = append(evidenceIDs, id)
	}
	sort.Strings(evidenceIDs)
	for _, id := range evidenceIDs {
		source, ok := nodes[evidence[id].SourceNodeID]
		if !ok {
			return RequestUnit{}, moduleError(common.ErrorStoreReferenceInvalid, "AI evidence source is unavailable", nil, nil)
		}
		includeCode := cfg.SendCode && !sensitiveEvidence[id] && source.Type != "SensitiveMaterial"
		projected, err := sanitizeEvidence(evidence[id], includeCode)
		if err != nil {
			return RequestUnit{}, err
		}
		if includeCode {
			if err := attachCodeSnippet(ctx, &projected, input, blobs); err != nil {
				return RequestUnit{}, err
			}
		}
		profile.Evidence = append(profile.Evidence, projected)
	}
	factIDs := make([]string, 0, len(factSet))
	for id := range factSet {
		if id != subjectID {
			factIDs = append(factIDs, id)
		}
	}
	sort.Strings(factIDs)
	if len(factIDs) > maxFactsPerRequest {
		factIDs = factIDs[:maxFactsPerRequest]
		profile.Truncated = true
	}
	for _, id := range factIDs {
		node := nodes[id]
		properties, err := projectProperties(node)
		if err != nil {
			return RequestUnit{}, err
		}
		profile.Facts = append(profile.Facts, FactProjection{ID: node.ID, Type: node.Type, Properties: properties, Producer: node.Producer})
	}
	requestID, err := common.StableID("ai-request", map[string]any{
		"profile_version": InputProfileVersion, "artifact_id": artifactID, "subject_id": subjectID,
		"finding_ids": findingIDs(profile.Findings), "evidence_ids": evidenceIDs,
	})
	if err != nil {
		return RequestUnit{}, err
	}
	profile.RequestID = requestID
	profile, inputJSON, err := fitAndGateProfile(profile, cfg.Budget.MaxInputChars)
	if err != nil {
		return RequestUnit{}, err
	}
	return RequestUnit{ID: requestID, ArtifactID: artifactID, SubjectID: subjectID, Profile: profile, InputJSON: inputJSON}, nil
}

func fitAndGateProfile(profile InputProfile, maxChars int) (InputProfile, json.RawMessage, error) {
	try := func() (json.RawMessage, bool, error) {
		data, err := canonicalPrivacyGate(profile)
		if err != nil {
			return nil, false, err
		}
		return data, utf8.RuneCount(data) <= maxChars, nil
	}
	if data, ok, err := try(); err != nil || ok {
		return profile, data, err
	}
	for i := range profile.Evidence {
		profile.Evidence[i].Code = ""
	}
	profile.Truncated = true
	if data, ok, err := try(); err != nil || ok {
		return profile, data, err
	}
	for i := range profile.Evidence {
		profile.Evidence[i].Preview = ""
	}
	if data, ok, err := try(); err != nil || ok {
		return profile, data, err
	}
	profile.Facts = []FactProjection{}
	if data, ok, err := try(); err != nil || ok {
		return profile, data, err
	}
	return InputProfile{}, nil, moduleError(common.ErrorAIBudgetExceeded, "AI request unit exceeds max_input_chars", nil, map[string]any{"max_input_chars": maxChars})
}

func findingIDs(findings []FindingProjection) []string {
	out := make([]string, len(findings))
	for i := range findings {
		out[i] = findings[i].ID
	}
	return out
}

func MaterializeTasks(placeholder contract.Task, units []RequestUnit) ([]contract.Task, error) {
	if placeholder.Type != "ai.job" || placeholder.Phase != contract.PhaseAI {
		return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI placeholder task is invalid", nil, nil)
	}
	tasks := make([]contract.Task, 0, len(units))
	for i, unit := range units {
		payload, err := common.CanonicalJSON(AITask{ProfileVersion: TaskProfileVersion, RequestID: unit.ID, Unit: &unit})
		if err != nil {
			return nil, err
		}
		id, err := common.StableID("task", map[string]any{"placeholder_id": placeholder.ID, "request_id": unit.ID})
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, contract.Task{ID: id, Type: "ai.request", Phase: contract.PhaseAI, SubjectIDs: []string{unit.SubjectID}, Producer: placeholder.Producer, Sequence: uint64(i), Payload: payload})
	}
	return tasks, nil
}
