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

// Package skill extracts bounded, explicitly sourced Skill Markdown text.
// It never executes code blocks, opens host paths, or follows external links.
package skill

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	CapabilityID = "skill.text"
	Version      = "skill.text/v1"
	TaskType     = "skill.extract_artifact"

	configSchemaDigest = "a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"
)

var nodeIDPattern = regexp.MustCompile(`^node:[a-f0-9]{64}$`)

type ArtifactTask struct {
	ArtifactID string `json:"artifact_id"`
}

type fileRecord struct {
	FileID     string
	ArtifactID string
	URI        string
	Path       string
	BlobID     string
	FileType   string
}

type Capability struct{}

func NewCapability() *Capability { return &Capability{} }

func (*Capability) Descriptor() contract.CapabilityDescriptor {
	return contract.CapabilityDescriptor{
		ID:                 CapabilityID,
		Version:            Version,
		APIVersion:         contract.APIVersion,
		Kind:               "builtin",
		Phase:              contract.PhaseFacts,
		Core:               false,
		Requires:           []string{"input.harvester"},
		Optional:           []string{"profile.resolver"},
		Consumes:           []string{"File"},
		Emits:              []string{"RiskSignal", "has_risk_signal", "references_signal", "Evidence", "Diagnostic"},
		Conflicts:          []string{},
		ConfigSchemaDigest: configSchemaDigest,
	}
}

func (*Capability) Validate(ctx context.Context, _ contract.EffectiveConfig) error {
	if ctx == nil {
		return common.NewError(common.ErrorCLIInvalidArgument, "nil Skill validation context", nil, nil)
	}
	return ctx.Err()
}

func (*Capability) Plan(ctx context.Context, planning contract.PlanningContext) ([]contract.Task, error) {
	if ctx == nil {
		return nil, common.NewError(common.ErrorCLIInvalidArgument, "nil Skill planning context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if planning.ArtifactType != contract.ArtifactSkill {
		return []contract.Task{}, nil
	}
	if planning.JobID == "" || planning.Graph == nil {
		return nil, common.NewError(common.ErrorStoreReferenceInvalid, "Skill planning requires a Job graph", nil, nil)
	}
	artifacts, err := queryNodes(ctx, planning.Graph, "Artifact")
	if err != nil {
		return nil, err
	}
	tasks := make([]contract.Task, 0, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.JobID != planning.JobID || !nodeIDPattern.MatchString(artifact.ID) {
			return nil, common.NewError(common.ErrorStoreReferenceInvalid, "Skill planning found an invalid Artifact", map[string]any{"artifact_id": artifact.ID}, nil)
		}
		payload, err := common.CanonicalJSON(ArtifactTask{ArtifactID: artifact.ID})
		if err != nil {
			return nil, err
		}
		id, err := common.StableID("task", map[string]any{"job_id": planning.JobID, "type": TaskType, "artifact_id": artifact.ID})
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, contract.Task{ID: id, Type: TaskType, Phase: contract.PhaseFacts, SubjectIDs: []string{artifact.ID}, Producer: CapabilityID, Payload: payload})
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })
	for i := range tasks {
		tasks[i].Sequence = uint64(i)
	}
	return tasks, nil
}

func (*Capability) Execute(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	empty := emptyBatch()
	if ctx == nil {
		return empty, common.NewError(common.ErrorCLIInvalidArgument, "nil Skill execution context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if execution.JobID == "" || execution.Graph == nil || execution.Blobs == nil {
		return empty, common.NewError(common.ErrorStoreReferenceInvalid, "Skill execution requires graph and Blob readers", nil, nil)
	}
	if task.Type != TaskType || task.Phase != contract.PhaseFacts || task.Producer != CapabilityID {
		return empty, common.NewError(common.ErrorStoreReferenceInvalid, "invalid Skill execution task", nil, nil)
	}
	var payload ArtifactTask
	decoder := json.NewDecoder(strings.NewReader(string(task.Payload)))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&payload)
	var trailing any
	trailingErr := decoder.Decode(&trailing)
	if decodeErr != nil || trailingErr != io.EOF || !nodeIDPattern.MatchString(payload.ArtifactID) || len(task.SubjectIDs) != 1 || task.SubjectIDs[0] != payload.ArtifactID {
		return empty, common.NewError(common.ErrorStoreReferenceInvalid, "invalid Skill task payload", nil, decodeErr)
	}
	artifact, err := execution.Graph.GetNode(ctx, payload.ArtifactID)
	if err != nil {
		return empty, err
	}
	if artifact.Type != "Artifact" || artifact.JobID != execution.JobID {
		return empty, common.NewError(common.ErrorStoreReferenceInvalid, "Skill task Artifact is outside the Job", nil, nil)
	}
	files, err := loadFiles(ctx, execution.Graph, execution.JobID, payload.ArtifactID)
	if err != nil {
		return empty, err
	}
	scan := newScanner(ctx, execution.JobID, payload.ArtifactID, execution.Blobs, files)
	if err := scan.run(); err != nil {
		return empty, err
	}
	return scan.buildBatch()
}

func emptyBatch() contract.MutationBatch {
	return contract.MutationBatch{SchemaVersion: contract.MutationSchemaVersion, Producer: CapabilityID, ProducerVersion: Version, Operations: []contract.MutationOperation{}, Diagnostics: []contract.Diagnostic{}}
}

func queryNodes(ctx context.Context, graph contract.GraphReader, typ string) ([]contract.Node, error) {
	items := []contract.Node{}
	after := ""
	for {
		page, err := graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{typ}}, contract.PageRequest{Limit: 1000, AfterID: after})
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
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "Skill graph pagination did not advance", nil, nil)
		}
		after = page.NextAfterID
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

func loadFiles(ctx context.Context, graph contract.GraphReader, jobID, artifactID string) ([]fileRecord, error) {
	nodes, err := queryNodes(ctx, graph, "File")
	if err != nil {
		return nil, err
	}
	return filesFromNodes(nodes, jobID, artifactID)
}

func filesFromNodes(nodes []contract.Node, jobID, artifactID string) ([]fileRecord, error) {
	files := []fileRecord{}
	for _, node := range nodes {
		if node.Type != "File" {
			continue
		}
		if node.JobID != jobID || !nodeIDPattern.MatchString(node.ID) {
			return nil, common.NewError(common.ErrorStoreReferenceInvalid, "Skill graph contains an invalid File", map[string]any{"file_id": node.ID}, nil)
		}
		var properties struct {
			ArtifactID string `json:"artifact_id"`
			URI        string `json:"uri"`
			BlobID     string `json:"blob_id"`
			BlobDigest string `json:"blob_digest"`
			FileType   string `json:"file_type"`
		}
		if err := json.Unmarshal(node.Properties, &properties); err != nil {
			return nil, common.NewError(common.ErrorStoreSchemaInvalid, "invalid Skill File properties", map[string]any{"file_id": node.ID}, err)
		}
		if properties.ArtifactID != artifactID {
			continue
		}
		if properties.BlobID == "" {
			properties.BlobID = properties.BlobDigest
		}
		rel, ok := artifactPath(properties.URI)
		if !ok || properties.BlobID == "" || !nodeIDPattern.MatchString(properties.ArtifactID) {
			return nil, common.NewError(common.ErrorStoreReferenceInvalid, "Skill File lacks a canonical URI or Blob", map[string]any{"file_id": node.ID}, nil)
		}
		files = append(files, fileRecord{FileID: node.ID, ArtifactID: properties.ArtifactID, URI: properties.URI, Path: rel, BlobID: properties.BlobID, FileType: properties.FileType})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].URI != files[j].URI {
			return files[i].URI < files[j].URI
		}
		return files[i].FileID < files[j].FileID
	})
	return files, nil
}

func artifactPath(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "artifact" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" || !strings.HasPrefix(raw, "artifact:///") || strings.Contains(parsed.Path, "\\") || path.Clean(parsed.Path) != parsed.Path {
		return "", false
	}
	rel := strings.TrimPrefix(parsed.Path, "/")
	return rel, rel != "" && rel != "."
}

func isSkillRoot(p string) bool {
	if path.Base(p) != "SKILL.md" {
		return false
	}
	parts := strings.Split(path.Dir(p), "/")
	for _, part := range parts {
		if part == "scripts" || part == "references" || part == "assets" {
			return false
		}
	}
	return true
}

var _ contract.Capability = (*Capability)(nil)
