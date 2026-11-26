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

package python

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

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	pythonCapabilityID = "python.parser"
	pythonMaxBlobBytes = 64 << 20
)

// PythonFileTask is the scheduler payload for one Python File node.
// BlobID is an opaque BlobReader identifier; no host filesystem path is
// accepted at the capability boundary.
type PythonFileTask struct {
	FileID     string `json:"file_id"`
	ArtifactID string `json:"artifact_id"`
	URI        string `json:"uri"`
	BlobID     string `json:"blob_id"`
}

// PythonParseFunc is injectable for contract tests. The production default is
// ParseWithTreeSitter.
type PythonParseFunc func(context.Context, []byte) (Node, func(), error)

// PythonCapability implements the capability.api/v1 lifecycle for Python analysis.
type PythonCapability struct {
	Parse PythonParseFunc
}

var _ contract.Capability = (*PythonCapability)(nil)

// NewCapability returns the production Python capability.
func NewCapability() *PythonCapability {
	return &PythonCapability{Parse: ParseWithTreeSitter}
}

func (c *PythonCapability) Descriptor() contract.CapabilityDescriptor {
	return contract.CapabilityDescriptor{
		ID:         pythonCapabilityID,
		Version:    ParserVersion,
		APIVersion: contract.APIVersion,
		Kind:       "builtin",
		Phase:      contract.PhaseFacts,
		Core:       true,
		Requires:   []string{"input.harvester"},
		Optional:   []string{"profile.resolver"},
		Consumes:   []string{"File"},
		Emits: []string{
			"CodeUnit", "Call", "Endpoint", "SensitiveMaterial", "LocalFlow", "RiskSignal", "has_risk_signal",
			"contains_code", "invokes", "targets", "defines_sensitive", "has_local_flow",
			"Evidence", "Diagnostic",
		},
		Conflicts:          []string{},
		ConfigSchemaDigest: configSchemaDigest,
	}
}

func (c *PythonCapability) Validate(ctx context.Context, cfg contract.EffectiveConfig) error {
	if ctx == nil {
		return pythonError(contract.ErrorCLIInvalidArgument, "nil validation context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg.SemanticDigest != "" && !isHexDigest(cfg.SemanticDigest) {
		return pythonError(contract.ErrorCFGSchemaInvalid, "invalid effective config semantic digest", nil, nil)
	}
	if len(cfg.Redacted) != 0 {
		var value map[string]any
		if err := json.Unmarshal(cfg.Redacted, &value); err != nil {
			return pythonError(contract.ErrorCFGSchemaInvalid, "invalid redacted effective config", nil, err)
		}
		if value == nil {
			return pythonError(contract.ErrorCFGSchemaInvalid, "redacted effective config must be an object", nil, nil)
		}
	}
	return nil
}

func (c *PythonCapability) Plan(ctx context.Context, planning contract.PlanningContext) ([]contract.Task, error) {
	if ctx == nil {
		return nil, pythonError(contract.ErrorCLIInvalidArgument, "nil planning context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if planning.JobID == "" {
		return nil, pythonError(contract.ErrorCLIInvalidArgument, "empty planning job_id", nil, nil)
	}
	if planning.Graph == nil {
		return nil, pythonError(contract.ErrorStoreReferenceInvalid, "nil graph reader", nil, nil)
	}

	var tasks []contract.Task
	var after string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := planning.Graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{"File"}}, contract.PageRequest{Limit: 1000, AfterID: after})
		if err != nil {
			return nil, pythonError(contract.ErrorStoreIO, "query file nodes", nil, err)
		}
		for _, node := range page.Items {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if node.Type != "File" {
				continue
			}
			var props struct {
				ArtifactID string `json:"artifact_id"`
				URI        string `json:"uri"`
				BlobID     string `json:"blob_id"`
				BlobDigest string `json:"blob_digest"`
				FileType   string `json:"file_type"`
			}
			if err := json.Unmarshal(node.Properties, &props); err != nil {
				return nil, pythonError(contract.ErrorStoreSchemaInvalid, "invalid File properties", map[string]any{"node_id": node.ID}, err)
			}
			if !isPythonFile(props.FileType, props.URI) {
				continue
			}
			if !hasDigestIDPrefix(node.ID, "node:") {
				return nil, pythonError(contract.ErrorStoreReferenceInvalid, "File node has invalid id", map[string]any{"node_id": node.ID}, nil)
			}
			if props.BlobID == "" {
				props.BlobID = props.BlobDigest
			}
			payload := PythonFileTask{
				FileID: node.ID, ArtifactID: props.ArtifactID,
				URI: props.URI, BlobID: props.BlobID,
			}
			if !hasDigestIDPrefix(payload.ArtifactID, "node:") || !validArtifactURI(payload.URI) || payload.BlobID == "" {
				return nil, pythonError(contract.ErrorStoreReferenceInvalid, "File lacks artifact_id, uri, or blob_id", map[string]any{"node_id": node.ID}, nil)
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			tasks = append(tasks, contract.Task{
				ID:         stableTaskID("python.file", planning.JobID, payload),
				Type:       "python.parse_file",
				Phase:      contract.PhaseFacts,
				SubjectIDs: []string{node.ID},
				Producer:   pythonCapabilityID,
				Sequence:   uint64(len(tasks)),
				Payload:    raw,
			})
		}
		if page.NextAfterID == "" || page.NextAfterID == after {
			break
		}
		after = page.NextAfterID
	}
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })
	for i := range tasks {
		tasks[i].Sequence = uint64(i)
	}
	return tasks, nil
}

func (c *PythonCapability) Execute(ctx context.Context, execution contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	if ctx == nil {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "nil execution context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	if execution.JobID == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "empty execution job_id", nil, nil)
	}
	if execution.Phase != "" && execution.Phase != contract.PhaseFacts {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "invalid execution phase", map[string]any{"phase": execution.Phase}, nil)
	}
	if task.Phase != "" && task.Phase != contract.PhaseFacts {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "invalid task phase", map[string]any{"phase": task.Phase}, nil)
	}
	if task.Type != "python.parse_file" {
		return contract.MutationBatch{}, pythonError(contract.ErrorCLIInvalidArgument, "unsupported task type", map[string]any{"task_type": task.Type}, nil)
	}
	var payload PythonFileTask
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreSchemaInvalid, "invalid task payload", nil, err)
	}
	if !hasDigestIDPrefix(payload.FileID, "node:") || !hasDigestIDPrefix(payload.ArtifactID, "node:") ||
		!validArtifactURI(payload.URI) || payload.BlobID == "" {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "incomplete file task payload", nil, nil)
	}
	if execution.Blobs == nil {
		return contract.MutationBatch{}, pythonError(contract.ErrorStoreReferenceInvalid, "nil blob reader", nil, nil)
	}
	source, err := readPythonBlob(ctx, execution.Blobs, payload.BlobID)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	parse := c.Parse
	if parse == nil {
		parse = ParseWithTreeSitter
	}
	root, closeTree, err := parse(ctx, source)
	if err != nil {
		return contract.MutationBatch{}, pythonError(contract.ErrorPythonSyntax, "parse Python source failed", map[string]any{"uri": payload.URI}, err)
	}
	if closeTree == nil {
		closeTree = func() {}
	}
	defer closeTree()
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	facts, err := ParseFacts(ctx, payload.FileID, payload.ArtifactID, payload.URI, source, root)
	if err != nil {
		return contract.MutationBatch{}, pythonError(contract.ErrorPythonSyntax, "Python fact extraction failed", map[string]any{"uri": payload.URI}, err)
	}
	if err := ctx.Err(); err != nil {
		return contract.MutationBatch{}, err
	}
	return BuildMutationBatchContext(ctx, execution.JobID, facts)
}

func readPythonBlob(ctx context.Context, blobs contract.BlobReader, blobID string) ([]byte, error) {
	if ctx == nil {
		return nil, pythonError(contract.ErrorCLIInvalidArgument, "nil blob read context", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stat, err := blobs.Stat(ctx, blobID)
	if err != nil {
		return nil, pythonError(contract.ErrorStoreIO, "stat blob failed", map[string]any{"blob_id": blobID}, err)
	}
	if stat.Size < 0 {
		return nil, pythonError(contract.ErrorStoreSchemaInvalid, "blob size is negative", map[string]any{"blob_id": blobID}, nil)
	}
	reader, err := blobs.Open(ctx, blobID, contract.BlobRange{Offset: 0, Length: stat.Size})
	if err != nil {
		return nil, pythonError(contract.ErrorStoreIO, "open blob failed", map[string]any{"blob_id": blobID}, err)
	}
	if reader == nil {
		return nil, pythonError(contract.ErrorStoreIO, "nil reader returned by blob reader", map[string]any{"blob_id": blobID}, nil)
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, pythonMaxBlobBytes+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, pythonError(contract.ErrorStoreIO, "read blob failed", map[string]any{"blob_id": blobID}, readErr)
	}
	if closeErr != nil {
		return nil, pythonError(contract.ErrorStoreIO, "close blob failed", map[string]any{"blob_id": blobID}, closeErr)
	}
	if len(data) > pythonMaxBlobBytes {
		return nil, pythonError(contract.ErrorStoreSchemaInvalid, "blob exceeds Python parser size limit", map[string]any{"blob_id": blobID, "limit": pythonMaxBlobBytes}, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func isPythonFile(fileType, uri string) bool {
	switch strings.ToLower(strings.TrimSpace(fileType)) {
	case "python", "py", "text/x-python", "application/x-python":
		return true
	}
	uri = strings.ToLower(strings.TrimSpace(uri))
	return strings.HasSuffix(uri, ".py") || strings.HasSuffix(uri, ".pyw")
}

// validArtifactURI enforces the public input URI shape at capability
// boundaries. The parser itself accepts fixture URIs used by unit tests, but
// scheduler-facing tasks may only carry normalized artifact:/// URIs.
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
	if clean != parsed.Path || (strings.Contains(parsed.Path, "//") && parsed.Path != "/") {
		return false
	}
	canonical := (&url.URL{Scheme: "artifact", Path: parsed.Path}).String()
	return raw == canonical &&
		!strings.Contains(parsed.Path, "/../") &&
		!strings.HasPrefix(parsed.Path, "/../") && parsed.Path != "/.."
}

func stableTaskID(kind, jobID string, payload any) string {
	raw, _ := json.Marshal(struct {
		Kind    string `json:"kind"`
		JobID   string `json:"job_id"`
		Payload any    `json:"payload"`
	}{kind, jobID, payload})
	sum := sha256.Sum256(raw)
	return "task:" + hex.EncodeToString(sum[:])
}

func isHexDigest(s string) bool {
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
