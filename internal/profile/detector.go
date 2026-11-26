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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	CapabilityID                 = "profile.resolver"
	CapabilityVersion            = "v0.1.0"
	TaskTypeResolve              = "profile.resolve"
	MutationSchemaVersion        = contract.MutationSchemaVersion
	maxProfileMutationOperations = contract.MaxMutationOperations
	maxProfileDiagnostics        = contract.MaxMutationDiagnostics

	// Marker parsing is performed in the PROFILE stage. The separate parsers
	// enforce the Agent manifest and SKILL frontmatter boundaries independently.
	ConfigSchemaDigestSHA256 = "a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"
)

type Task = contract.Task
type ExecutionContext = contract.ExecutionContext
type MutationBatch = contract.MutationBatch
type Node = contract.Node
type Relation = contract.Relation
type Evidence = contract.Evidence
type Diagnostic = contract.Diagnostic
type BlobReader = contract.BlobReader

// ArtifactProfile is the report-facing profile shape. The resolver emits graph
// facts in a MutationBatch; result reporting later correlates those facts into this DTO.
type ArtifactProfile struct {
	ArtifactID   string              `json:"artifact_id"`
	Kind         string              `json:"kind"`
	Confidence   contract.Confidence `json:"confidence"`
	Entries      []string            `json:"entries"`
	Languages    []string            `json:"languages"`
	Permissions  []string            `json:"permissions"`
	Tools        []string            `json:"tools"`
	Endpoints    []string            `json:"endpoints"`
	Dependencies []string            `json:"dependencies"`
	EvidenceIDs  []string            `json:"evidence_ids"`
}

// ProfileTask is the closed internal task payload for one Artifact. The ID is
// the physical Artifact node ID; SubjectIDs carries the same ID for scheduler
// ordering and is not part of the payload.
type ProfileTask struct {
	ArtifactID string `json:"artifact_id"`
}

type CandidateKind string

const (
	CandidateAgent CandidateKind = "Agent"
	CandidateSkill CandidateKind = "SKILL"
)

type SignalStrength uint8

const (
	StrengthWeak     SignalStrength = 30
	StrengthInferred SignalStrength = 70
	StrengthSkill    SignalStrength = 90
	StrengthAgent    SignalStrength = 100
)

const (
	SignalAgentManifest = "agent.yaml"
	SignalSkillManifest = "SKILL.md"
	SignalPythonConfig  = "python.configuration"
	SignalPythonEntry   = "python.entry"

	DiagnosticCodeProfileMarkerInvalid = "PROFILE_MARKER_INVALID"
)

// Candidate records discovery output before the resolver promotes it to a
// formal profile. Complete is true only when matching ProfileFacts exist.
type Candidate struct {
	ArtifactID    string
	Kind          CandidateKind
	Strength      SignalStrength
	Name          string
	Version       string
	Language      string
	Description   string
	Resources     []string
	ProfileNodeID string
	EntryURI      string
	SourceNodeID  string
	SourceURI     string
	Signal        string
	Complete      bool
	Evidence      []contract.Evidence
}

type ProfileResult struct {
	ArtifactID     string
	Candidates     []Candidate
	FormalProfiles []ProfileFacts
	Evidence       []contract.Evidence
	Diagnostics    []contract.Diagnostic
}

type artifactGraph struct {
	Artifact  contract.Node
	Files     []contract.Node
	Relations []contract.Relation
}

type Capability struct {
	version string
}

func NewCapability() Capability {
	return Capability{version: CapabilityVersion}
}

func Descriptor() contract.CapabilityDescriptor {
	return NewCapability().Descriptor()
}

func (c Capability) Descriptor() contract.CapabilityDescriptor {
	version := c.version
	if version == "" {
		version = CapabilityVersion
	}
	return contract.CapabilityDescriptor{
		ID:                 CapabilityID,
		Version:            version,
		APIVersion:         contract.APIVersion,
		Kind:               "builtin",
		Phase:              contract.PhaseProfile,
		Core:               true,
		Requires:           []string{"input.harvester"},
		Optional:           []string{},
		Consumes:           []string{"Artifact", "Directory", "File", "contains"},
		Emits:              []string{"Agent", "SKILL", "Manifest", "Permission", "Tool", "Endpoint", "profiles", "declares", "Evidence", "Diagnostic"},
		Conflicts:          []string{},
		ConfigSchemaDigest: ConfigSchemaDigestSHA256,
	}
}

func (c Capability) Validate(ctx context.Context, cfg contract.EffectiveConfig) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if cfg.SchemaVersion != "" && cfg.SchemaVersion != "config/v1" {
		return common.NewError(common.ErrorCFGSchemaInvalid, "profile capability requires config/v1", nil, nil)
	}
	return nil
}

// Plan creates one stable task for each Artifact in the committed input graph.
// It never opens a blob or reads a host path.
func (c Capability) Plan(ctx context.Context, planning contract.PlanningContext) ([]contract.Task, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if planning.Graph == nil {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile planning graph is nil", nil, nil)
	}
	if strings.TrimSpace(planning.JobID) == "" {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile planning job_id is empty", nil, nil)
	}

	artifacts, err := queryAllNodes(ctx, planning.Graph, "Artifact")
	if err != nil {
		return nil, err
	}
	tasks := make([]contract.Task, 0, len(artifacts))
	for _, artifact := range artifacts {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		if artifact.JobID != planning.JobID || artifact.ID == "" {
			return nil, common.NewError(common.ErrorStoreReferenceInvalid, "profile planning found an Artifact outside the Job", map[string]any{"artifact_id": artifact.ID}, nil)
		}
		payload, err := json.Marshal(ProfileTask{ArtifactID: artifact.ID})
		if err != nil {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile task encoding failed", nil, err)
		}
		taskID, err := common.StableID("task", map[string]any{
			"producer":    CapabilityID,
			"type":        TaskTypeResolve,
			"phase":       contract.PhaseProfile,
			"subject_ids": []string{artifact.ID},
		})
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, contract.Task{
			ID:         taskID,
			Type:       TaskTypeResolve,
			Phase:      contract.PhaseProfile,
			SubjectIDs: []string{artifact.ID},
			Producer:   CapabilityID,
			Payload:    payload,
		})
	}
	return tasks, nil
}

// Execute performs discovery, marker parsing, and deterministic profile
// selection. All reads remain behind the injected graph/blob interfaces.
func (c Capability) Execute(ctx context.Context, exec contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	if err := checkContext(ctx); err != nil {
		return contract.MutationBatch{}, err
	}
	if task.Phase != "" && task.Phase != contract.PhaseProfile {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile task phase is invalid", map[string]any{"phase": task.Phase}, nil)
	}
	if task.Type != "" && task.Type != TaskTypeResolve {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile task type is invalid", map[string]any{"type": task.Type}, nil)
	}
	if exec.Graph == nil || exec.Blobs == nil {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile execution readers are required", nil, nil)
	}
	profileTask, err := decodeProfileTask(task)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	if profileTask.ArtifactID == "" && len(task.SubjectIDs) == 1 {
		profileTask.ArtifactID = task.SubjectIDs[0]
	}
	if profileTask.ArtifactID == "" {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile task artifact_id is required", nil, nil)
	}
	if len(task.SubjectIDs) > 1 || len(task.SubjectIDs) == 1 && task.SubjectIDs[0] != profileTask.ArtifactID {
		return contract.MutationBatch{}, common.NewError(common.ErrorStoreReferenceInvalid, "profile task subject does not match artifact_id", nil, nil)
	}

	result, err := ResolveProfile(ctx, exec, profileTask.ArtifactID)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	return BuildProfileMutationBatch(result)
}

// ResolveProfile reads the committed file graph and probes only candidate
// files through BlobReader. No host path is present in this API.
func ResolveProfile(ctx context.Context, exec contract.ExecutionContext, artifactID string) (ProfileResult, error) {
	if err := checkContext(ctx); err != nil {
		return ProfileResult{}, err
	}
	if exec.Graph == nil || exec.Blobs == nil {
		return ProfileResult{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile readers are required", nil, nil)
	}
	graph, err := loadArtifactGraph(ctx, exec.Graph, exec.JobID, artifactID)
	if err != nil {
		return ProfileResult{}, err
	}
	result := ProfileResult{
		ArtifactID:     artifactID,
		Candidates:     []Candidate{},
		FormalProfiles: []ProfileFacts{},
		Evidence:       []contract.Evidence{},
		Diagnostics:    []contract.Diagnostic{},
	}
	blobsByDigest := map[string][]byte{}

	for _, file := range graph.Files {
		if err := checkContext(ctx); err != nil {
			return ProfileResult{}, err
		}
		props, err := propertiesOf(file)
		if err != nil {
			return ProfileResult{}, err
		}
		uri, _ := props["uri"].(string)
		blobDigest, _ := props["blob_digest"].(string)
		fileType, _ := props["file_type"].(string)
		signal, kind, strength, ok := discoverSignal(uri, fileType)
		if !ok {
			continue
		}
		if blobDigest == "" {
			return ProfileResult{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile candidate file has no blob digest", map[string]any{"file_id": file.ID}, nil)
		}

		var manifest AgentManifest
		var skill SkillFrontmatter
		var formal *ProfileFacts
		var formalEntryURI string
		var markerErr error
		var content []byte
		if signal != SignalPythonEntry {
			content, err = readBlobForAgentManifest(ctx, exec.Blobs, blobDigest)
			if errors.Is(err, errProfileReadLimit) {
				markerErr = err
			} else if err != nil {
				return ProfileResult{}, err
			} else {
				blobsByDigest[blobDigest] = content
			}
		} else if err := probeBlob(ctx, exec.Blobs, blobDigest); err != nil {
			return ProfileResult{}, err
		}
		if markerErr == nil && signal == SignalAgentManifest {
			manifest, err = ParseAgentManifest(content)
			if err == nil {
				entryURI, entryErr := normalizeAgentEntry(manifest.Entry)
				if entryErr == nil {
					if _, found := findFileByURI(graph.Files, entryURI); found {
						facts, factsErr := buildAgentProfileFacts(exec.JobID, artifactID, file, manifest, entryURI)
						if isProfileTargetError(factsErr) {
							markerErr = factsErr
						} else if factsErr != nil {
							return ProfileResult{}, factsErr
						} else {
							formal = &facts
							formalEntryURI = entryURI
						}
					}
				}
			} else {
				markerErr = err
			}
		} else if markerErr == nil && signal == SignalSkillManifest {
			skill, err = ParseSkillFrontmatter(content)
			if err == nil {
				facts, factsErr := buildSkillProfileFacts(exec.JobID, artifactID, file, skill)
				if isProfileTargetError(factsErr) {
					markerErr = factsErr
				} else if factsErr != nil {
					return ProfileResult{}, factsErr
				} else {
					formal = &facts
					formalEntryURI = uri
				}
			} else {
				markerErr = err
			}
		}
		if markerErr != nil {
			diagnostic, diagErr := profileMarkerDiagnostic(file.ID, signal, markerErr)
			if diagErr != nil {
				return ProfileResult{}, diagErr
			}
			result.Diagnostics = append(result.Diagnostics, diagnostic)
		}
		evidence, err := markerEvidence(artifactID, file.ID, uri, blobDigest, signal)
		if err != nil {
			return ProfileResult{}, err
		}
		candidate := Candidate{
			ArtifactID:   artifactID,
			Kind:         kind,
			Strength:     strength,
			Name:         manifest.Name,
			Version:      manifest.Version,
			Language:     manifest.Language,
			Description:  skill.Description,
			Resources:    append([]string{}, skill.Resources...),
			EntryURI:     uri,
			SourceNodeID: file.ID,
			SourceURI:    uri,
			Signal:       signal,
			Complete:     false,
			Evidence:     []contract.Evidence{evidence},
		}
		if formal != nil {
			candidate.Complete = true
			candidate.EntryURI = formalEntryURI
			candidate.ProfileNodeID = formal.ProfileNode.ID
		}
		result.Candidates = append(result.Candidates, candidate)
		result.Evidence = append(result.Evidence, evidence)
		if formal != nil {
			result.FormalProfiles = append(result.FormalProfiles, *formal)
		}
	}
	resolveFormalProfiles(&result)
	for _, facts := range result.FormalProfiles {
		var props struct {
			FileID string `json:"file_id"`
		}
		if err := json.Unmarshal(facts.ManifestNode.Properties, &props); err != nil {
			return ProfileResult{}, err
		}
		for _, file := range graph.Files {
			if file.ID != props.FileID {
				continue
			}
			var fp struct {
				URI    string `json:"uri"`
				Digest string `json:"blob_digest"`
			}
			if err := json.Unmarshal(file.Properties, &fp); err != nil {
				return ProfileResult{}, err
			}
			evidence, err := permissionDeclarationEvidence(artifactID, facts, fp.URI, fp.Digest, blobsByDigest[fp.Digest])
			if err != nil {
				return ProfileResult{}, err
			}
			result.Evidence = append(result.Evidence, evidence...)
		}
	}
	if err := enforceProfileOutputBudget(&result); err != nil {
		return ProfileResult{}, err
	}
	sortCandidates(result.Candidates)
	sortEvidence(result.Evidence)
	sortDiagnostics(result.Diagnostics)
	return result, nil
}

func isProfileTargetError(err error) bool {
	return errors.Is(err, errProfileIdentityInvalid) || errors.Is(err, errProfileOutputQuota)
}

func profileFormalOperationCount(values []ProfileFacts) int {
	total := 0
	for _, facts := range values {
		nodes := len(facts.Nodes)
		if nodes == 0 {
			nodes = 2
		}
		total += nodes + len(facts.Relations)
	}
	return total
}

func uniqueProfileEvidence(values []contract.Evidence) ([]contract.Evidence, error) {
	values = append([]contract.Evidence{}, values...)
	sortEvidence(values)
	seen := map[string][]byte{}
	unique := make([]contract.Evidence, 0, len(values))
	for _, evidence := range values {
		if evidence.ID == "" {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile evidence has no stable ID", nil, nil)
		}
		payload, err := common.CanonicalJSON(evidence)
		if err != nil {
			return nil, err
		}
		if previous, exists := seen[evidence.ID]; exists {
			if string(previous) != string(payload) {
				return nil, common.NewError(common.ErrorStoreIDConflict, "profile evidence has conflicting duplicate IDs", map[string]any{"evidence_id": evidence.ID}, nil)
			}
			continue
		}
		seen[evidence.ID] = append([]byte{}, payload...)
		unique = append(unique, evidence)
	}
	return unique, nil
}

// enforceProfileOutputBudget guarantees that Execute always returns a batch
// accepted by the public MutationBatch and Committer size contracts. Formal
// facts are atomic: if they do not fit, none are emitted. Evidence is retained
// in stable-ID order up to the operation limit and the limitation is diagnosed.
func enforceProfileOutputBudget(result *ProfileResult) error {
	if result == nil {
		return common.NewError(common.ErrorStoreSchemaInvalid, "profile result is nil", nil, nil)
	}
	uniqueEvidence, err := uniqueProfileEvidence(result.Evidence)
	if err != nil {
		return err
	}
	result.Evidence = uniqueEvidence
	attemptedOperations := profileFormalOperationCount(result.FormalProfiles) + len(uniqueEvidence)
	attemptedDiagnostics := len(result.Diagnostics)
	overOperations := attemptedOperations > maxProfileMutationOperations
	overDiagnostics := attemptedDiagnostics > maxProfileDiagnostics
	if !overOperations && !overDiagnostics {
		return nil
	}
	if overOperations {
		removed := make(map[string]bool, len(result.FormalProfiles))
		for _, facts := range result.FormalProfiles {
			removed[facts.ProfileNode.ID] = true
			for _, node := range facts.Nodes {
				removed[node.ID] = true
			}
		}
		kept := result.Evidence[:0]
		for _, ev := range result.Evidence {
			if !removed[ev.SourceNodeID] {
				kept = append(kept, ev)
			}
		}
		result.Evidence = kept
		result.FormalProfiles = []ProfileFacts{}
		for index := range result.Candidates {
			if removed[result.Candidates[index].ProfileNodeID] {
				result.Candidates[index].Complete = false
				result.Candidates[index].ProfileNodeID = ""
			}
		}
		if len(result.Evidence) > maxProfileMutationOperations {
			result.Evidence = append([]contract.Evidence{}, result.Evidence[:maxProfileMutationOperations]...)
		}
	}
	quotaDiagnostic, err := profileOutputQuotaDiagnostic(result.ArtifactID, attemptedOperations, attemptedDiagnostics, len(result.Evidence))
	if err != nil {
		return err
	}
	sortDiagnostics(result.Diagnostics)
	if len(result.Diagnostics) >= maxProfileDiagnostics {
		result.Diagnostics = append([]contract.Diagnostic{}, result.Diagnostics[:maxProfileDiagnostics-1]...)
	}
	result.Diagnostics = append(result.Diagnostics, quotaDiagnostic)
	sortDiagnostics(result.Diagnostics)
	return nil
}

// BuildDiscoveryMutationBatch emits validated Agent/SKILL facts and evidence
// in stable order. Results with no selected formal profile emit evidence only.
func BuildDiscoveryMutationBatch(result ProfileResult) (contract.MutationBatch, error) {
	result.Candidates = append([]Candidate{}, result.Candidates...)
	result.FormalProfiles = append([]ProfileFacts{}, result.FormalProfiles...)
	result.Evidence = append([]contract.Evidence{}, result.Evidence...)
	result.Diagnostics = append([]contract.Diagnostic{}, result.Diagnostics...)
	if err := enforceProfileOutputBudget(&result); err != nil {
		return contract.MutationBatch{}, err
	}
	formalValues := append([]ProfileFacts{}, result.FormalProfiles...)
	sort.Slice(formalValues, func(i, j int) bool { return formalValues[i].ProfileNode.ID < formalValues[j].ProfileNode.ID })
	evidenceValues := append([]contract.Evidence{}, result.Evidence...)
	sortEvidence(evidenceValues)
	diagnosticValues := append([]contract.Diagnostic{}, result.Diagnostics...)
	sortDiagnostics(diagnosticValues)
	batch := contract.MutationBatch{
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
		SchemaVersion:   MutationSchemaVersion,
		Operations:      []contract.MutationOperation{},
		Diagnostics:     diagnosticValues,
	}
	appendOperation := func(kind string, value any) error {
		payload, err := common.CanonicalJSON(value)
		if err != nil {
			return err
		}
		batch.Operations = append(batch.Operations, contract.MutationOperation{Kind: kind, Payload: payload})
		return nil
	}
	for _, facts := range formalValues {
		nodes := append([]contract.Node{}, facts.Nodes...)
		if len(nodes) == 0 {
			nodes = []contract.Node{facts.ProfileNode, facts.ManifestNode}
		}
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		for _, node := range nodes {
			if err := appendOperation("put_node", node); err != nil {
				return contract.MutationBatch{}, err
			}
		}
		relations := append([]contract.Relation{}, facts.Relations...)
		sort.Slice(relations, func(i, j int) bool { return relations[i].ID < relations[j].ID })
		for _, relation := range relations {
			if err := appendOperation("put_relation", relation); err != nil {
				return contract.MutationBatch{}, err
			}
		}
	}
	seen := map[string][]byte{}
	for _, evidence := range evidenceValues {
		if evidence.ID == "" {
			return contract.MutationBatch{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile evidence has no stable ID", nil, nil)
		}
		payload, err := common.CanonicalJSON(evidence)
		if err != nil {
			return contract.MutationBatch{}, err
		}
		if previous, exists := seen[evidence.ID]; exists {
			if string(previous) != string(payload) {
				return contract.MutationBatch{}, common.NewError(common.ErrorStoreIDConflict, "profile evidence has conflicting duplicate IDs", map[string]any{"evidence_id": evidence.ID}, nil)
			}
			continue
		}
		seen[evidence.ID] = append([]byte{}, payload...)
		batch.Operations = append(batch.Operations, contract.MutationOperation{Kind: "put_evidence", Payload: payload})
	}
	if batch.Operations == nil {
		batch.Operations = []contract.MutationOperation{}
	}
	return batch, nil
}

// BuildProfileMutationBatch is the module-level name used by the profile
// execution contract. The discovery name remains as a compatibility alias.
func BuildProfileMutationBatch(result ProfileResult) (contract.MutationBatch, error) {
	return BuildDiscoveryMutationBatch(result)
}

func decodeProfileTask(task contract.Task) (ProfileTask, error) {
	if len(task.Payload) == 0 {
		return ProfileTask{}, nil
	}
	decoder := json.NewDecoder(strings.NewReader(string(task.Payload)))
	decoder.DisallowUnknownFields()
	var payload ProfileTask
	if err := decoder.Decode(&payload); err != nil {
		return ProfileTask{}, common.NewError(common.ErrorStoreSchemaInvalid, "decode profile task payload failed", nil, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return ProfileTask{}, common.NewError(common.ErrorStoreSchemaInvalid, "profile task payload contains trailing data", nil, nil)
	}
	return payload, nil
}

func loadArtifactGraph(ctx context.Context, graph contract.GraphReader, jobID, artifactID string) (artifactGraph, error) {
	artifact, err := graph.GetNode(ctx, artifactID)
	if err != nil {
		return artifactGraph{}, err
	}
	if artifact.Type != "Artifact" || (jobID != "" && artifact.JobID != jobID) {
		return artifactGraph{}, common.NewError(common.ErrorStoreReferenceInvalid, "profile task Artifact is invalid or outside the Job", map[string]any{"artifact_id": artifactID}, nil)
	}
	files, err := queryAllNodes(ctx, graph, "File")
	if err != nil {
		return artifactGraph{}, err
	}
	relations, err := queryAllRelations(ctx, graph, "contains")
	if err != nil {
		return artifactGraph{}, err
	}
	for _, relation := range relations {
		if jobID != "" && relation.JobID != jobID {
			return artifactGraph{}, common.NewError(common.ErrorStoreReferenceInvalid, "profile graph relation is outside the Job", map[string]any{"relation_id": relation.ID}, nil)
		}
	}
	reachable := map[string]bool{artifactID: true}
	for changed := true; changed; {
		changed = false
		for _, relation := range relations {
			if reachable[relation.FromNode] && !reachable[relation.ToNode] {
				reachable[relation.ToNode] = true
				changed = true
			}
		}
	}
	owned := make([]contract.Node, 0, len(files))
	for _, file := range files {
		if jobID != "" && file.JobID != jobID {
			return artifactGraph{}, common.NewError(common.ErrorStoreReferenceInvalid, "profile graph file is outside the Job", map[string]any{"file_id": file.ID}, nil)
		}
		props, err := propertiesOf(file)
		if err != nil {
			return artifactGraph{}, err
		}
		if props["artifact_id"] == artifactID && reachable[file.ID] {
			owned = append(owned, file)
		}
	}
	sort.Slice(owned, func(i, j int) bool { return owned[i].ID < owned[j].ID })
	return artifactGraph{Artifact: artifact, Files: owned, Relations: relations}, nil
}

func queryAllNodes(ctx context.Context, graph contract.GraphReader, typ string) ([]contract.Node, error) {
	items := []contract.Node{}
	var after string
	for {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		page, err := graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{typ}}, contract.PageRequest{Limit: 256, AfterID: after})
		if err != nil {
			return nil, err
		}
		for _, node := range page.Items {
			if node.Type == typ {
				items = append(items, node)
			}
		}
		if page.NextAfterID == "" {
			break
		}
		if page.NextAfterID <= after {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile node pagination cursor did not advance", nil, nil)
		}
		after = page.NextAfterID
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

func queryAllRelations(ctx context.Context, graph contract.GraphReader, typ string) ([]contract.Relation, error) {
	items := []contract.Relation{}
	var after string
	for {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		page, err := graph.QueryRelations(ctx, contract.RelationQuery{Types: []string{typ}}, contract.PageRequest{Limit: 256, AfterID: after})
		if err != nil {
			return nil, err
		}
		for _, relation := range page.Items {
			if relation.Type == typ {
				items = append(items, relation)
			}
		}
		if page.NextAfterID == "" {
			break
		}
		if page.NextAfterID <= after {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile relation pagination cursor did not advance", nil, nil)
		}
		after = page.NextAfterID
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

func propertiesOf(node contract.Node) (map[string]any, error) {
	var properties map[string]any
	if len(node.Properties) == 0 || json.Unmarshal(node.Properties, &properties) != nil || properties == nil {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile graph node properties are invalid", map[string]any{"node_id": node.ID}, nil)
	}
	return properties, nil
}

func discoverSignal(uri, fileType string) (string, CandidateKind, SignalStrength, bool) {
	if isSkillResourceURI(uri) {
		return "", "", 0, false
	}
	name := uri
	if index := strings.LastIndexByte(name, '/'); index >= 0 {
		name = name[index+1:]
	}
	switch name {
	case SignalAgentManifest:
		return SignalAgentManifest, CandidateAgent, StrengthAgent, true
	case SignalSkillManifest:
		return SignalSkillManifest, CandidateSkill, StrengthSkill, true
	case "pyproject.toml", "setup.py", "setup.cfg":
		return SignalPythonConfig, CandidateAgent, StrengthWeak, true
	}
	if fileType == "python" {
		switch strings.ToLower(name) {
		case "main.py", "app.py", "agent.py", "run.py":
			return SignalPythonEntry, CandidateAgent, StrengthWeak, true
		}
	}
	return "", "", 0, false
}

func isSkillResourceURI(uri string) bool {
	parsed, err := url.Parse(uri)
	if err == nil && parsed.Scheme == "artifact" {
		uri = parsed.Path
	}
	parts := strings.Split(strings.Trim(uri, "/"), "/")
	for _, part := range parts[:maxInt(0, len(parts)-1)] {
		if part == "scripts" || part == "references" || part == "assets" {
			return true
		}
	}
	return false
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func probeBlob(ctx context.Context, blobs contract.BlobReader, digest string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	stat, err := blobs.Stat(ctx, digest)
	if err != nil {
		return profileReadError(err)
	}
	if stat.Size < 0 {
		return common.NewError(common.ErrorStoreSchemaInvalid, "profile blob size is invalid", nil, nil)
	}
	reader, err := blobs.Open(ctx, digest, contract.BlobRange{Length: min(stat.Size, 1)})
	if err != nil {
		return profileReadError(err)
	}
	defer reader.Close()
	var one [1]byte
	n, readErr := reader.Read(one[:])
	if readErr != nil && readErr != io.EOF {
		return profileReadError(readErr)
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	if int64(n) != min(stat.Size, 1) {
		return common.NewError(common.ErrorStoreSchemaInvalid, "profile blob size changed while probing", nil, nil)
	}
	return nil
}

func markerEvidence(artifactID, sourceNodeID, uri, digest, signal string) (contract.Evidence, error) {
	location := contract.Location{StartByte: uint64Pointer(0), EndByte: uint64Pointer(0)}
	previewDigest := common.SHA256Hex([]byte(signal))
	id, err := common.StableID("evidence", map[string]any{
		"source_node_id":   sourceNodeID,
		"uri":              uri,
		"location":         location,
		"fact_level":       contract.FactObservation,
		"producer":         CapabilityID,
		"producer_version": CapabilityVersion,
		"preview_digest":   previewDigest,
	})
	if err != nil {
		return contract.Evidence{}, err
	}
	return contract.Evidence{
		ID:              id,
		ArtifactID:      logicalArtifactID(artifactID),
		SourceNodeID:    sourceNodeID,
		URI:             uri,
		Location:        location,
		Preview:         signal,
		Digest:          digest,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
		FactLevel:       contract.FactObservation,
		Confidence:      contract.ConfidenceHigh,
	}, nil
}

func logicalArtifactID(nodeID string) string {
	return "artifact:" + strings.TrimPrefix(nodeID, "node:")
}

func uint64Pointer(value uint64) *uint64 { return &value }

func sortCandidates(values []Candidate) {
	sort.SliceStable(values, func(i, j int) bool {
		if values[i].ArtifactID != values[j].ArtifactID {
			return values[i].ArtifactID < values[j].ArtifactID
		}
		if values[i].Strength != values[j].Strength {
			return values[i].Strength > values[j].Strength
		}
		if values[i].Kind != values[j].Kind {
			return values[i].Kind < values[j].Kind
		}
		if values[i].EntryURI != values[j].EntryURI {
			return values[i].EntryURI < values[j].EntryURI
		}
		return values[i].SourceNodeID < values[j].SourceNodeID
	})
}

func sortEvidence(values []contract.Evidence) {
	sort.SliceStable(values, func(i, j int) bool { return values[i].ID < values[j].ID })
}

func sortDiagnostics(values []contract.Diagnostic) {
	sort.SliceStable(values, func(i, j int) bool { return values[i].ID < values[j].ID })
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return common.NewError(common.ErrorStoreSchemaInvalid, "profile context is nil", nil, nil)
	}
	return ctx.Err()
}

func readBlobForSkill(ctx context.Context, blobs contract.BlobReader, digest string) ([]byte, error) {
	return readBlobForAgentManifest(ctx, blobs, digest)
}

var _ contract.Capability = Capability{}
