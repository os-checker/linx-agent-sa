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

package dependency

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	pathpkg "path"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	capabilityID     = "dependency.parser"
	maxManifestBytes = 64 << 20
)

// DependencyManifestTask is the scheduler payload for one manifest node.
type DependencyManifestTask struct {
	ManifestID      string `json:"manifest_id"`
	FileID          string `json:"file_id"`
	ProfileID       string `json:"profile_id,omitempty"`
	ArtifactID      string `json:"artifact_id"`
	Manifest        string `json:"manifest_kind"`
	DocumentPointer string `json:"document_pointer,omitempty"`
	URI             string `json:"uri"`
	BlobID          string `json:"blob_id"`
	DatasetID       string `json:"dataset_id"`
}

// CandidateLookup is the read-only frozen VulnerabilityStore boundary. The
// implementation must bind every lookup to the dataset ID supplied by the
// task, so a running job cannot observe a newly activated dataset.
type CandidateLookup func(context.Context, string, string, string) ([]VulnerabilityCandidate, error)

// DependencyCapability implements capability.api/v1 for dependency analysis.
type DependencyCapability struct {
	Lookup             CandidateLookup
	DatasetID          string
	DatasetUnavailable bool
}

var _ contract.Capability = (*DependencyCapability)(nil)

func NewCapability() *DependencyCapability { return &DependencyCapability{} }

func (c *DependencyCapability) Descriptor() contract.CapabilityDescriptor {
	return contract.CapabilityDescriptor{
		ID:                 capabilityID,
		Version:            ParserVersion,
		APIVersion:         contract.APIVersion,
		Kind:               "builtin",
		Phase:              contract.PhaseFacts,
		Core:               true,
		Requires:           []string{"input.harvester"},
		Optional:           []string{"profile.resolver"},
		Consumes:           []string{"Manifest", "frozen vulnerability dataset"},
		Emits:              []string{"Manifest", "Dependency", "VulnerabilityMatch", "declares", "matches_vulnerability", "Evidence", "Diagnostic"},
		Conflicts:          []string{},
		ConfigSchemaDigest: configSchemaDigest,
	}
}

func (c *DependencyCapability) Validate(ctx context.Context, cfg contract.EffectiveConfig) error {
	if ctx == nil {
		return dependencyError(contract.ErrorCLIInvalidArgument, "nil validation context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg.SemanticDigest != "" && !validHexDigest(cfg.SemanticDigest) {
		return dependencyError(contract.ErrorCFGSchemaInvalid, "invalid effective config semantic digest", nil, nil)
	}
	if len(cfg.Redacted) > 0 {
		var value map[string]any
		if err := json.Unmarshal(cfg.Redacted, &value); err != nil {
			return dependencyError(contract.ErrorCFGSchemaInvalid, "invalid redacted effective config", nil, err)
		}
		if value == nil {
			return dependencyError(contract.ErrorCFGSchemaInvalid, "redacted effective config must be an object", nil, nil)
		}
	}
	return nil
}

func (c *DependencyCapability) Plan(ctx context.Context, planning contract.PlanningContext) ([]contract.Task, error) {
	if ctx == nil {
		return nil, dependencyError(contract.ErrorCLIInvalidArgument, "nil planning context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if planning.JobID == "" {
		return nil, dependencyError(contract.ErrorCLIInvalidArgument, "empty planning job_id", nil, nil)
	}
	if planning.Graph == nil {
		return nil, dependencyError(contract.ErrorStoreReferenceInvalid, "nil graph reader", nil, nil)
	}
	if c.DatasetUnavailable {
		return []contract.Task{}, nil
	}
	datasetID := c.DatasetID
	if datasetID == "" {
		datasetID = configuredDatasetID(planning.Config.Redacted)
	}
	profileByManifest, err := queryManifestProfiles(ctx, planning.Graph)
	if err != nil {
		return nil, err
	}
	var tasks []contract.Task
	var after string
	for {
		page, err := planning.Graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{"Manifest"}}, contract.PageRequest{Limit: 1000, AfterID: after})
		if err != nil {
			return nil, dependencyError(contract.ErrorStoreIO, "query manifest nodes", nil, err)
		}
		for _, node := range page.Items {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if node.Type != "Manifest" {
				continue
			}
			var props struct {
				FileID          string `json:"file_id"`
				ProfileID       string `json:"profile_id"`
				ArtifactID      string `json:"artifact_id"`
				ManifestKind    string `json:"manifest_kind"`
				DocumentPointer string `json:"document_pointer"`
				URI             string `json:"uri"`
				BlobID          string `json:"blob_id"`
				DatasetID       string `json:"dataset_id"`
			}
			if err := json.Unmarshal(node.Properties, &props); err != nil {
				return nil, dependencyError(contract.ErrorStoreSchemaInvalid, "invalid Manifest properties", map[string]any{"node_id": node.ID}, err)
			}
			fileID, artifactID, uri, blobID := props.FileID, props.ArtifactID, props.URI, props.BlobID
			if fileID != "" && (artifactID == "" || uri == "" || blobID == "") {
				fileNode, err := planning.Graph.GetNode(ctx, fileID)
				if err != nil {
					return nil, dependencyError(contract.ErrorStoreIO, "get manifest file", map[string]any{"file_id": fileID}, err)
				}
				var fileProps struct {
					ArtifactID string `json:"artifact_id"`
					URI        string `json:"uri"`
					BlobID     string `json:"blob_id"`
					BlobDigest string `json:"blob_digest"`
				}
				if err := json.Unmarshal(fileNode.Properties, &fileProps); err != nil {
					return nil, dependencyError(contract.ErrorStoreSchemaInvalid, "invalid File properties", map[string]any{"file_id": fileID}, err)
				}
				if artifactID == "" {
					artifactID = fileProps.ArtifactID
				}
				if uri == "" {
					uri = fileProps.URI
				}
				if blobID == "" {
					blobID = fileProps.BlobID
					if blobID == "" {
						blobID = fileProps.BlobDigest
					}
				}
			}
			if props.ProfileID == "" {
				props.ProfileID = profileByManifest[node.ID]
			}
			if props.DatasetID == "" {
				props.DatasetID = datasetID
			}
			if !supportedManifest(props.ManifestKind) {
				continue
			}
			if !validNodeID(node.ID) || !validNodeID(fileID) || !validNodeID(artifactID) ||
				(props.ProfileID != "" && !validNodeID(props.ProfileID)) || !validArtifactURI(uri) || blobID == "" || !validDatasetID(props.DatasetID) {
				return nil, dependencyError(contract.ErrorStoreReferenceInvalid, "Manifest lacks valid profile, file, artifact, uri, blob, or dataset reference", map[string]any{"manifest_id": node.ID}, nil)
			}
			payload := DependencyManifestTask{
				ManifestID: node.ID, FileID: fileID,
				ArtifactID: artifactID, Manifest: props.ManifestKind, DocumentPointer: props.DocumentPointer,
				URI: uri, BlobID: blobID, DatasetID: props.DatasetID,
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			tasks = append(tasks, contract.Task{
				ID: stableDependencyTaskID(planning.JobID, payload), Type: "dependency.parse_manifest",
				Phase: contract.PhaseFacts, SubjectIDs: []string{node.ID}, Producer: capabilityID,
				Sequence: uint64(len(tasks)), Payload: raw,
			})
		}
		if page.NextAfterID == "" || page.NextAfterID == after {
			break
		}
		after = page.NextAfterID
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if c.DatasetID != "" {
		extra, err := c.discoverManifestTasks(ctx, planning, tasks)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, extra...)
	}
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })
	for i := range tasks {
		tasks[i].Sequence = uint64(i)
	}
	return tasks, nil
}

func configuredDatasetID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var cfg struct {
		DatasetID              string `json:"dataset_id"`
		OSVDatasetID           string `json:"osv_dataset_id"`
		VulnerabilityDatasetID string `json:"vulnerability_dataset_id"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return ""
	}
	if cfg.DatasetID != "" {
		return cfg.DatasetID
	}
	if cfg.OSVDatasetID != "" {
		return cfg.OSVDatasetID
	}
	return cfg.VulnerabilityDatasetID
}

func queryManifestProfiles(ctx context.Context, graph contract.GraphReader) (map[string]string, error) {
	profiles := map[string]string{}
	var after string
	for {
		page, err := graph.QueryRelations(ctx, contract.RelationQuery{Types: []string{"declares"}}, contract.PageRequest{Limit: 1000, AfterID: after})
		if err != nil {
			return nil, dependencyError(contract.ErrorStoreIO, "query manifest relations", nil, err)
		}
		for _, relation := range page.Items {
			if relation.Type == "declares" {
				profiles[relation.ToNode] = relation.FromNode
			}
		}
		if page.NextAfterID == "" || page.NextAfterID == after {
			return profiles, nil
		}
		after = page.NextAfterID
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

func (c *DependencyCapability) Execute(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	if ctx == nil {
		return contract.MutationBatch{}, dependencyError(contract.ErrorCLIInvalidArgument, "nil execution context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	if execution.JobID == "" {
		return contract.MutationBatch{}, dependencyError(contract.ErrorCLIInvalidArgument, "empty execution job_id", nil, nil)
	}
	if execution.Phase != "" && execution.Phase != contract.PhaseFacts {
		return contract.MutationBatch{}, dependencyError(contract.ErrorCLIInvalidArgument, "invalid execution phase", map[string]any{"phase": execution.Phase}, nil)
	}
	if task.Phase != "" && task.Phase != contract.PhaseFacts {
		return contract.MutationBatch{}, dependencyError(contract.ErrorCLIInvalidArgument, "invalid task phase", map[string]any{"phase": task.Phase}, nil)
	}
	if task.Type != "dependency.parse_manifest" {
		return contract.MutationBatch{}, dependencyError(contract.ErrorCLIInvalidArgument, "unsupported task type", map[string]any{"task_type": task.Type}, nil)
	}
	var payload DependencyManifestTask
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return contract.MutationBatch{}, dependencyError(contract.ErrorStoreSchemaInvalid, "invalid task payload", nil, err)
	}
	if !validNodeID(payload.FileID) || !validNodeID(payload.ArtifactID) || payload.Manifest == "" ||
		!validArtifactURI(payload.URI) || payload.BlobID == "" || !validDatasetID(payload.DatasetID) ||
		(payload.ProfileID != "" && !validNodeID(payload.ProfileID)) {
		return contract.MutationBatch{}, dependencyError(contract.ErrorStoreReferenceInvalid, "incomplete manifest task payload", nil, nil)
	}
	if !supportedManifest(payload.Manifest) {
		return contract.MutationBatch{}, dependencyError(contract.ErrorInputUnsupported, "unsupported manifest kind", map[string]any{"manifest": payload.Manifest}, nil)
	}
	if execution.Blobs == nil {
		return contract.MutationBatch{}, dependencyError(contract.ErrorStoreReferenceInvalid, "nil blob reader", nil, nil)
	}
	data, err := readManifestBlob(ctx, execution.Blobs, payload.BlobID)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	deps, issues, err := ParseManifest(payload.Manifest, payload.URI, data)
	if err != nil {
		return contract.MutationBatch{}, dependencyError(contract.ErrorStoreSchemaInvalid, "manifest parse failed", map[string]any{"manifest": payload.Manifest, "uri": payload.URI}, err)
	}
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	if c.Lookup == nil && len(deps) > 0 {
		return contract.MutationBatch{}, dependencyError(contract.ErrorStoreReferenceInvalid, "nil frozen vulnerability lookup", nil, nil)
	}
	facts := make([]DependencyFact, 0, len(deps))
	matches := make([]DependencyMatchFact, 0)
	for _, dep := range deps {
		factID := dependencyFactID(dep)
		facts = append(facts, DependencyFact{ID: factID, Dependency: dep})
		if c.Lookup == nil {
			continue
		}
		candidates, err := c.Lookup(ctx, payload.DatasetID, dep.Ecosystem, dep.NormalizedName)
		if err != nil {
			if code, ok := common.CodeOf(err); ok && code == common.ErrorOSVUnsupported {
				issues = append(issues, ManifestIssue{Code: "OSV_UNSUPPORTED",
					Message:    "selected vulnerability dataset does not cover this dependency ecosystem",
					Limitation: "依赖事实已保留；当前数据集未覆盖该生态，不能据此判定未受漏洞影响。",
					Pointer:    dep.Source.Pointer})
				continue
			}
			return contract.MutationBatch{}, dependencyError(contract.ErrorStoreIO, "vulnerability lookup failed", map[string]any{"ecosystem": dep.Ecosystem, "normalized_name": dep.NormalizedName}, err)
		}
		if err := ctx.Err(); err != nil {
			return contract.MutationBatch{}, err
		}
		for i := range candidates {
			if candidates[i].DatasetID != payload.DatasetID {
				return contract.MutationBatch{}, dependencyError(contract.ErrorStoreReferenceInvalid, "lookup returned candidate from a different dataset", map[string]any{"candidate_dataset_id": candidates[i].DatasetID, "dataset_id": payload.DatasetID}, nil)
			}
		}
		results, needsDiagnostic := MatchDependency(dep, candidates)
		if needsDiagnostic && len(results) == 0 {
			code := "DEPENDENCY_VERSION_AMBIGUOUS"
			message := "dependency exact version cannot be interpreted by the ecosystem adapter"
			if adapterFor(dep.Ecosystem) == nil {
				code = "OSV_UNSUPPORTED"
				message = "dependency ecosystem has no supported OSV adapter"
			}
			issues = append(issues, ManifestIssue{
				Code: code, Message: message,
				Limitation: "只有适配器可解释的准确版本进入漏洞匹配",
				Pointer:    dep.Source.Pointer,
			})
		}
		for _, result := range results {
			switch result.Status {
			case StatusAffected, StatusNotAffected:
				matches = append(matches, DependencyMatchFact{DependencyID: factID, Source: dep.Source, Result: result})
			case StatusUnknown, StatusUnsupported:
				code := "OSV_UNKNOWN"
				if result.Status == StatusUnsupported {
					code = "OSV_UNSUPPORTED"
				}
				issues = append(issues, ManifestIssue{
					Code:       code,
					Message:    result.Detail,
					Limitation: "UNKNOWN/UNSUPPORTED 仅产生 Diagnostic，不生成 VulnerabilityMatch",
					Pointer:    dep.Source.Pointer,
				})
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	return BuildMutationBatch(execution.JobID, DependencyBatchInput{
		ManifestID: payload.ManifestID,
		ProfileID:  payload.ProfileID, FileID: payload.FileID, ArtifactID: payload.ArtifactID,
		ManifestKind: payload.Manifest, DocumentPointer: payload.DocumentPointer,
		URI: payload.URI, BlobID: payload.BlobID, DatasetID: payload.DatasetID,
		Dependencies: facts, Matches: matches, Issues: issues,
	})
}

func supportedManifest(kind string) bool {
	switch kind {
	case "requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock",
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
		return true
	default:
		return false
	}
}

func readManifestBlob(ctx context.Context, blobs contract.BlobReader, blobID string) ([]byte, error) {
	if ctx == nil {
		return nil, dependencyError(contract.ErrorCLIInvalidArgument, "nil blob read context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stat, err := blobs.Stat(ctx, blobID)
	if err != nil {
		return nil, dependencyError(contract.ErrorStoreIO, "stat blob failed", map[string]any{"blob_id": blobID}, err)
	}
	if stat.Size < 0 {
		return nil, dependencyError(contract.ErrorStoreSchemaInvalid, "blob size is negative", map[string]any{"blob_id": blobID}, nil)
	}
	reader, err := blobs.Open(ctx, blobID, contract.BlobRange{Offset: 0, Length: stat.Size})
	if err != nil {
		return nil, dependencyError(contract.ErrorStoreIO, "open blob failed", map[string]any{"blob_id": blobID}, err)
	}
	if reader == nil {
		return nil, dependencyError(contract.ErrorStoreIO, "nil reader returned by blob reader", map[string]any{"blob_id": blobID}, nil)
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, maxManifestBytes+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, dependencyError(contract.ErrorStoreIO, "read blob failed", map[string]any{"blob_id": blobID}, readErr)
	}
	if closeErr != nil {
		return nil, dependencyError(contract.ErrorStoreIO, "close blob failed", map[string]any{"blob_id": blobID}, closeErr)
	}
	if len(data) > maxManifestBytes {
		return nil, dependencyError(contract.ErrorStoreSchemaInvalid, "manifest blob exceeds size limit", map[string]any{"limit": maxManifestBytes}, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// validArtifactURI enforces the normalized artifact URI shape expected by
// scheduler-facing dependency tasks. Query strings, fragments, userinfo and
// path traversal are not part of the artifact namespace.
func validArtifactURI(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "artifact:///") {
		return false
	}
	if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "artifact" || parsed.Host != "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" {
		return false
	}
	if parsed.Path == "" || strings.Contains(parsed.Path, "\\") {
		return false
	}
	clean := pathpkg.Clean(parsed.Path)
	if clean != parsed.Path || strings.Contains(parsed.Path, "//") &&
		parsed.Path != "/" {
		return false
	}
	canonical := (&url.URL{Scheme: "artifact", Path: parsed.Path}).String()
	return raw == canonical &&
		!strings.Contains(parsed.Path, "/../") &&
		!strings.HasPrefix(parsed.Path, "/../") && parsed.Path != "/.."
}

func dependencyFactID(dep Dependency) string {
	data, err := canonicalDependencyJSON(struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		URI       string `json:"uri"`
		Pointer   string `json:"pointer"`
	}{dep.Ecosystem, dep.NormalizedName, dep.ExactVersion, dep.Source.URI, dep.Source.Pointer})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return "dependency:" + hex.EncodeToString(sum[:])
}

func stableDependencyTaskID(jobID string, payload DependencyManifestTask) string {
	data, err := canonicalDependencyJSON(struct {
		JobID   string                 `json:"job_id"`
		Payload DependencyManifestTask `json:"payload"`
	}{jobID, payload})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return "task:" + hex.EncodeToString(sum[:])
}

func validHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
