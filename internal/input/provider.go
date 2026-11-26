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

package input

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
)

const (
	CapabilityID             = "input.harvester"
	CapabilityVersion        = "v0.1.0"
	TaskTypeExpand           = "input.expand"
	MutationSchemaVersion    = "mutation/v1"
	ConfigSchemaVersion      = "config/v1"
	ConfigSchemaDigestSHA256 = "a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"
	maxMutationOperations    = contract.MaxMutationOperations
)

type Task = contract.Task
type ExecutionContext = contract.ExecutionContext
type MutationBatch = contract.MutationBatch
type Node = contract.Node
type Relation = contract.Relation
type Evidence = contract.Evidence
type Diagnostic = contract.Diagnostic
type BlobReader = contract.BlobReader
type Budget = contract.Budget

type Capability struct {
	version            string
	configSchemaDigest string
	blobStager         contract.BlobStager
	onFileRead         func(string)
}

type Source struct {
	URI        string
	Kind       SourceKind
	Digest     string
	InputKind  string
	Normalized string
}

type InputRef struct {
	Path string
	Kind SourceKind
}

func NewCapability() Capability {
	return Capability{
		version:            CapabilityVersion,
		configSchemaDigest: ConfigSchemaDigestSHA256,
	}
}

func NewCapabilityWithBlobStager(stager contract.BlobStager) Capability {
	capability := NewCapability()
	capability.blobStager = stager
	return capability
}

func Descriptor() contract.CapabilityDescriptor {
	return NewCapability().Descriptor()
}

func (c Capability) Descriptor() contract.CapabilityDescriptor {
	version := c.version
	if version == "" {
		version = CapabilityVersion
	}
	digest := c.configSchemaDigest
	if digest == "" {
		digest = ConfigSchemaDigestSHA256
	}
	return contract.CapabilityDescriptor{
		ID:                 CapabilityID,
		Version:            version,
		APIVersion:         contract.APIVersion,
		Kind:               "builtin",
		Phase:              contract.PhaseInput,
		Core:               true,
		Requires:           []string{},
		Optional:           []string{},
		Consumes:           []string{},
		Emits:              []string{"Source", "Artifact", "Directory", "File", "contains", "Evidence", "Diagnostic"},
		Conflicts:          []string{},
		ConfigSchemaDigest: digest,
	}
}

func (c Capability) Validate(ctx context.Context, cfg contract.EffectiveConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg.SchemaVersion != "" && cfg.SchemaVersion != ConfigSchemaVersion {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("input capability requires %s config", ConfigSchemaVersion),
			nil,
		)
	}
	return nil
}

func (c Capability) Plan(ctx context.Context, _ contract.PlanningContext) ([]contract.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []contract.Task{}, nil
}

// Execute retains the single-batch contract for existing direct callers.
// Production scheduling uses ExecuteBatches to publish large inputs atomically.
func (c Capability) Execute(ctx context.Context, exec contract.ExecutionContext, task contract.Task) (contract.MutationBatch, error) {
	batches, err := c.ExecuteBatches(ctx, exec, task)
	if err != nil {
		return contract.MutationBatch{}, err
	}
	if len(batches) != 1 {
		return expansionErrorBatch(exec.JobID, governanceerrors.New(governanceerrors.CodeInputUnsupported, "input graph requires batched execution", nil))
	}
	return batches[0], nil
}

func (c Capability) ExecuteBatches(ctx context.Context, exec contract.ExecutionContext, task contract.Task) ([]contract.MutationBatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if task.Phase != "" && task.Phase != contract.PhaseInput {
		return expansionErrorBatches(exec.JobID, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("input task phase must be %s", contract.PhaseInput),
			nil,
		))
	}
	if task.Type != "" && task.Type != TaskTypeExpand {
		return expansionErrorBatches(exec.JobID, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("input task type must be %q", TaskTypeExpand),
			nil,
		))
	}
	if len(task.Payload) == 0 {
		return []contract.MutationBatch{NewEmptyBatch(exec.JobID)}, nil
	}
	sourcePath, sourceKind, artifactType, limits, err := decodeInputTask(task)
	if err != nil {
		return expansionErrorBatches(exec.JobID, err)
	}
	if artifactType != "" && !artifactType.Valid() {
		return expansionErrorBatches(exec.JobID, governanceerrors.New(governanceerrors.CodeInputUnsupported, "input task artifact_type is invalid", nil))
	}
	ref, err := ResolveInputRef(sourcePath)
	if err != nil {
		return expansionErrorBatches(exec.JobID, err)
	}
	explicitKind := sourceKind != ""
	if explicitKind {
		if err := validateSourceKind(sourceKind); err != nil {
			return expansionErrorBatches(exec.JobID, err)
		}
		ref.Kind = sourceKind
	}
	opened, err := openResolvedInputReadOnly(ref, explicitKind)
	if err != nil {
		return expansionErrorBatches(exec.JobID, err)
	}
	defer opened.Close()

	expanded, err := expandInputArtifact(ctx, exec, c.blobStager, opened, limits, c.onFileRead)
	if err != nil {
		return expansionErrorBatches(exec.JobID, err)
	}
	batch, err := buildFileGraphMutationBatches(ctx, exec.JobID, expanded)
	if err != nil {
		return expansionErrorBatches(exec.JobID, err)
	}
	return batch, nil
}

func expansionErrorBatches(jobID string, cause error) ([]contract.MutationBatch, error) {
	batch, err := expansionErrorBatch(jobID, cause)
	if err != nil {
		return nil, err
	}
	return []contract.MutationBatch{batch}, nil
}

func expansionErrorBatch(jobID string, err error) (contract.MutationBatch, error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return contract.MutationBatch{}, err
	}
	code, ok := common.CodeOf(err)
	if !ok {
		return contract.MutationBatch{}, common.NewError(
			common.ErrorStoreIO,
			"input expansion failed",
			nil,
			err,
		)
	}
	switch code {
	case governanceerrors.CodeInputNotFound,
		governanceerrors.CodeInputUnsupported,
		governanceerrors.CodeArchivePathEscape,
		governanceerrors.CodeArchiveUnsafeLink,
		governanceerrors.CodeArchiveQuotaExceeded:
	default:
		return contract.MutationBatch{}, err
	}

	level := "ERROR"
	if code == governanceerrors.CodeArchiveQuotaExceeded {
		level = "WARN"
	}
	details := map[string]any{"error_code": string(code)}
	var structured common.StructuredError
	if errors.As(err, &structured) {
		for key, value := range structured.Details() {
			details[key] = value
		}
	}
	diagnostic, diagnosticErr := BuildDiagnostic(
		jobID,
		string(code),
		level,
		contract.PhaseInput,
		"",
		"input expansion was not completed",
		"no immutable file graph was published",
		details,
	)
	if diagnosticErr != nil {
		return contract.MutationBatch{}, diagnosticErr
	}
	batch := NewEmptyBatch(jobID)
	batch.Diagnostics = append(batch.Diagnostics, diagnostic)
	return batch, nil
}

func ResolveInputRef(rawPath string) (InputRef, error) {
	path := rawPath
	if path == "" {
		return InputRef{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input path is required",
			nil,
		)
	}
	if strings.Contains(path, "\x00") {
		return InputRef{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input path contains NUL byte",
			nil,
		)
	}
	if looksRemote(path) {
		return InputRef{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("input path must be local: %q", path),
			nil,
		)
	}
	return InputRef{
		Path: path,
		Kind: inferSourceKind(path),
	}, nil
}

func NewEmptyBatch(jobID string) contract.MutationBatch {
	_ = jobID
	return contract.MutationBatch{
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
		SchemaVersion:   MutationSchemaVersion,
		Operations:      []contract.MutationOperation{},
		Diagnostics:     []contract.Diagnostic{},
	}
}

func inferSourceKind(path string) SourceKind {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".zip"), strings.HasSuffix(lower, ".tar"), strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.xz"), strings.HasSuffix(lower, ".txz"), strings.HasSuffix(lower, ".deb"), strings.HasSuffix(lower, ".rpm"):
		return SourceKindArchive
	default:
		return SourceKindFile
	}
}

func looksRemote(path string) bool {
	if strings.HasPrefix(path, "git@") {
		return true
	}
	if idx := strings.Index(path, "://"); idx > 0 {
		scheme := path[:idx]
		for _, r := range scheme {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '+' && r != '-' && r != '.' {
				return false
			}
		}
		return true
	}
	return false
}

type decodedInputTask struct {
	SourcePath string
	SourceKind SourceKind
	Limits     ExpansionLimits
}

func decodeInputTask(task contract.Task) (string, SourceKind, contract.ArtifactType, ExpansionLimits, error) {
	if len(task.Payload) == 0 {
		return "", "", "", ExpansionLimits{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input task payload is required",
			nil,
		)
	}
	var payload struct {
		SourcePath   string                `json:"source_path"`
		SourceKind   SourceKind            `json:"source_kind"`
		ArtifactType contract.ArtifactType `json:"artifact_type"`
		Limits       ExpansionLimits       `json:"limits"`
	}
	decoder := json.NewDecoder(bytes.NewReader(task.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return "", "", "", ExpansionLimits{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("decode input task payload: %v", err),
			nil,
		)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return "", "", "", ExpansionLimits{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input task payload must contain exactly one JSON object",
			nil,
		)
	}
	if payload.SourcePath == "" {
		return "", "", "", ExpansionLimits{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input task source_path is required",
			nil,
		)
	}
	if payload.Limits == (ExpansionLimits{}) {
		payload.Limits = DefaultExpansionLimits()
	}
	return payload.SourcePath, payload.SourceKind, payload.ArtifactType, payload.Limits, nil
}

func validateSourceKind(kind SourceKind) error {
	switch kind {
	case SourceKindFile, SourceKindDirectory, SourceKindArchive:
		return nil
	default:
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"input task source_kind is unsupported",
			nil,
		)
	}
}

func expandInputArtifact(ctx context.Context, exec contract.ExecutionContext, stager contract.BlobStager, opened OpenedInput, limits ExpansionLimits, observe func(string)) (ExpandedArtifact, error) {
	policy, err := NewExpansionPolicy(limits)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	if opened.Ref.Kind == SourceKindDirectory {
		return expandDirectoryInput(ctx, exec, stager, opened, policy, observe)
	}
	if opened.Ref.Kind == SourceKindArchive {
		return expandArchiveInput(ctx, exec, stager, opened, policy, observe)
	}
	return expandFileInput(ctx, exec, stager, opened, policy, observe)
}

// Observation must not turn a successfully read file into an expansion error.
func observeFileRead(observe func(string), path string) {
	if observe != nil {
		defer func() { _ = recover() }()
		observe(path)
	}
}

type stagedInputFile struct {
	path     ArchivePath
	blob     StagedBlob
	fileType string
	location contract.Location
}

// fileGraphBudget bounds input metadata independently of the per-batch wire
// limit. File/byte/depth quotas are enforced by ExpansionPolicy; directories
// and rejected-entry diagnostics must also remain bounded for directory/TAR inputs.
type fileGraphBudget struct {
	directories map[string]ArchivePath
	files       int
	diagnostics int
}

func newFileGraphBudget() *fileGraphBudget {
	return &fileGraphBudget{
		directories: make(map[string]ArchivePath),
	}
}

func (b *fileGraphBudget) ReserveDirectory(path ArchivePath) error {
	if b == nil {
		return invalidPolicyError()
	}
	addDirectoryAndParents(b.directories, path)
	return b.check()
}

func (b *fileGraphBudget) ReserveFile(path ArchivePath) error {
	if b == nil {
		return invalidPolicyError()
	}
	addParentDirectories(b.directories, path)
	b.files++
	return b.check()
}

func (b *fileGraphBudget) ReserveDiagnostic() error {
	if b == nil {
		return invalidPolicyError()
	}
	b.diagnostics++
	return b.check()
}

func (b *fileGraphBudget) check() error {
	if len(b.directories) > maxExpansionFiles || b.diagnostics > maxExpansionFiles {
		return quotaError("input metadata exceeds maximum directory or diagnostic count")
	}
	return nil
}

func expandFileInput(ctx context.Context, exec contract.ExecutionContext, stager contract.BlobStager, opened OpenedInput, policy *ExpansionPolicy, observe func(string)) (artifact ExpandedArtifact, err error) {
	if err := requireBlobServices(exec, stager); err != nil {
		return ExpandedArtifact{}, err
	}
	sourceDigest, err := digestFile(ctx, opened.File)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	sourceNode, err := BuildSourceNode(exec.JobID, Source{
		URI:       filepath.Base(opened.Ref.Path),
		Kind:      SourceKindFile,
		Digest:    sourceDigest,
		InputKind: string(SourceKindFile),
	})
	if err != nil {
		return ExpandedArtifact{}, err
	}
	artifactNode, err := BuildArtifactNode(exec.JobID, "artifact:///", string(SourceKindFile), sourceDigest)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	filePath, err := NormalizeArchivePath(filepath.Base(opened.Ref.Path))
	if err != nil {
		return ExpandedArtifact{}, err
	}
	if _, err := policy.AcceptFile(filePath.Normalized, opened.Info.Size(), opened.Info.Size()); err != nil {
		return ExpandedArtifact{}, err
	}
	graphBudget := newFileGraphBudget()
	if err := graphBudget.ReserveFile(filePath); err != nil {
		return ExpandedArtifact{}, err
	}
	staging, err := CreateJobStagingContext(ctx, os.TempDir(), exec.JobID)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	defer func() {
		if cleanup.FromContext(ctx) != nil {
			cleanup.Dispose(ctx, staging.Root())
			return
		}
		if cleanupErr := staging.Cleanup(); cleanupErr != nil && err == nil {
			artifact = ExpandedArtifact{}
			err = cleanupErr
		}
	}()
	staged, blob, err := stageReader(ctx, staging, exec, stager, filePath, opened.File, opened.Info.Size(), policy.limits.MaxFileBytes)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	_ = staged
	files := []stagedInputFile{{
		path:     filePath,
		blob:     blob,
		fileType: detectFileType(opened.Ref.Path),
		location: contract.Location{JSONPointer: "/files/0"},
	}}
	observeFileRead(observe, filePath.Normalized)
	return buildExpandedArtifact(exec.JobID, sourceNode, artifactNode, nil, files)
}

func expandDirectoryInput(ctx context.Context, exec contract.ExecutionContext, stager contract.BlobStager, opened OpenedInput, policy *ExpansionPolicy, observe func(string)) (artifact ExpandedArtifact, err error) {
	if err := requireBlobServices(exec, stager); err != nil {
		return ExpandedArtifact{}, err
	}
	staging, err := CreateJobStagingContext(ctx, os.TempDir(), exec.JobID)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	defer func() {
		if cleanup.FromContext(ctx) != nil {
			cleanup.Dispose(ctx, staging.Root())
			return
		}
		if cleanupErr := staging.Cleanup(); cleanupErr != nil && err == nil {
			artifact = ExpandedArtifact{}
			err = cleanupErr
		}
	}()

	var files []stagedInputFile
	var directories []ArchivePath
	var rejectedLinks []ArchivePath
	graphBudget := newFileGraphBudget()
	digestEntries := make([]map[string]any, 0)
	err = walkDirectoryNoFollow(ctx, opened.File, func(relative string, info os.FileInfo, file *os.File) error {
		path, err := NormalizeArchivePath(filepath.ToSlash(relative))
		if err != nil {
			return err
		}
		mode := info.Mode()
		if info.IsDir() {
			if _, err := policy.AcceptDirectory(path.Normalized); err != nil {
				return err
			}
			if err := graphBudget.ReserveDirectory(path); err != nil {
				return err
			}
			directories = append(directories, path)
			digestEntries = append(digestEntries, map[string]any{"kind": "directory", "path": path.Normalized})
			return nil
		}
		if !mode.IsRegular() {
			return governanceerrors.New(governanceerrors.CodeInputUnsupported, "directory special entries are not supported", nil)
		}
		if _, err := policy.AcceptFile(path.Normalized, info.Size(), info.Size()); err != nil {
			return err
		}
		if err := graphBudget.ReserveFile(path); err != nil {
			return err
		}
		staged, blob, err := stageReader(ctx, staging, exec, stager, path, file, info.Size(), policy.limits.MaxFileBytes)
		if err != nil {
			return err
		}
		_ = staged
		files = append(files, stagedInputFile{
			path:     path,
			blob:     blob,
			fileType: detectFileType(path.Normalized),
			location: contract.Location{JSONPointer: "/files/" + jsonPointerEscape(path.Normalized)},
		})
		observeFileRead(observe, path.Normalized)
		digestEntries = append(digestEntries, map[string]any{
			"kind":   "file",
			"path":   path.Normalized,
			"digest": blob.Digest,
			"size":   blob.Size,
		})
		return nil
	}, func(relative string) error {
		path, err := NormalizeArchivePath(filepath.ToSlash(relative))
		if err != nil {
			return err
		}
		if err := policy.ReserveRejectedEntry(0, 0); err != nil {
			return err
		}
		if err := graphBudget.ReserveDiagnostic(); err != nil {
			return err
		}
		rejectedLinks = append(rejectedLinks, path)
		digestEntries = append(digestEntries, map[string]any{"kind": "rejected_symlink", "path": path.Normalized})
		return nil
	})
	if err != nil {
		return ExpandedArtifact{}, err
	}
	sourceDigest, err := common.CanonicalDigest(digestEntries)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	sourceNode, err := BuildSourceNode(exec.JobID, Source{
		URI:       filepath.Base(opened.Ref.Path),
		Kind:      SourceKindDirectory,
		Digest:    sourceDigest,
		InputKind: string(SourceKindDirectory),
	})
	if err != nil {
		return ExpandedArtifact{}, err
	}
	artifactNode, err := BuildArtifactNode(exec.JobID, "artifact:///", string(SourceKindDirectory), sourceDigest)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	expanded, err := buildExpandedArtifact(exec.JobID, sourceNode, artifactNode, directories, files)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	for _, path := range rejectedLinks {
		diag, err := BuildDiagnostic(exec.JobID, string(governanceerrors.CodeArchiveUnsafeLink), "WARN", contract.PhaseInput, sourceNode.ID,
			"目录成员为符号链接，已跳过", "未跟随该链接；其余普通文件继续检查", map[string]any{"relative_path": path.Normalized})
		if err != nil {
			return ExpandedArtifact{}, err
		}
		expanded.Diagnostics = append(expanded.Diagnostics, diag)
	}
	return expanded, nil
}

func expandArchiveInput(ctx context.Context, exec contract.ExecutionContext, stager contract.BlobStager, opened OpenedInput, policy *ExpansionPolicy, observe func(string)) (artifact ExpandedArtifact, err error) {
	if err := requireBlobServices(exec, stager); err != nil {
		return ExpandedArtifact{}, err
	}
	sourceDigest, err := digestFile(ctx, opened.File)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	sourceNode, err := BuildSourceNode(exec.JobID, Source{
		URI:       filepath.Base(opened.Ref.Path),
		Kind:      SourceKindArchive,
		Digest:    sourceDigest,
		InputKind: string(SourceKindArchive),
	})
	if err != nil {
		return ExpandedArtifact{}, err
	}
	artifactNode, err := BuildArtifactNode(exec.JobID, "artifact:///", string(SourceKindArchive), sourceDigest)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	decoder, err := NewArchiveDecoder(inferArchiveFormat(opened.Ref.Path))
	if err != nil {
		return ExpandedArtifact{}, err
	}
	stat, err := opened.File.Stat()
	if err != nil {
		return ExpandedArtifact{}, err
	}
	archiveCtx := withArchiveAccounting(ctx, policy.Limits(), stat.Size())
	cursor, err := decoder.Open(archiveCtx, opened.File, stat.Size())
	if err != nil {
		return ExpandedArtifact{}, err
	}
	defer cursor.Close()

	staging, err := CreateJobStagingContext(ctx, os.TempDir(), exec.JobID)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	defer func() {
		if cleanup.FromContext(ctx) != nil {
			cleanup.Dispose(ctx, staging.Root())
			return
		}
		if cleanupErr := staging.Cleanup(); cleanupErr != nil && err == nil {
			artifact = ExpandedArtifact{}
			err = cleanupErr
		}
	}()

	var files []stagedInputFile
	var directories []ArchivePath
	var diagnostics []contract.Diagnostic
	graphBudget := newFileGraphBudget()
	stagedByPath := make(map[string]StagedFile)
	archiveFormat := inferArchiveFormat(opened.Ref.Path)
	compressedArchive := archiveFormat == ArchiveTARGZ ||
		archiveFormat == ArchiveTARXZ ||
		archiveFormat == ArchiveDEB ||
		archiveFormat == ArchiveRPM
	compressedArchiveSize := stat.Size()
	if sized, ok := cursor.(archiveCompressedSizer); ok && sized.compressedSize() > 0 {
		compressedArchiveSize = sized.compressedSize()
	}
	compressedQuotaReserved := false
	entryIndex := 0
	for {
		entry, err := cursor.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return ExpandedArtifact{}, err
		}
		currentEntryIndex := entryIndex
		entryIndex++
		if entry.Rejected {
			compressedSize := entry.CompressedSize
			if compressedArchive {
				if compressedQuotaReserved {
					compressedSize = 0
				} else {
					compressedSize = compressedArchiveSize
				}
			}
			if err := policy.ReserveRejectedEntry(entry.Size, compressedSize); err != nil {
				return ExpandedArtifact{}, err
			}
			compressedQuotaReserved = compressedQuotaReserved || compressedArchive
			if err := graphBudget.ReserveDiagnostic(); err != nil {
				return ExpandedArtifact{}, err
			}
			code := entry.RejectCode
			if code == "" {
				code = string(governanceerrors.CodeInputUnsupported)
			}
			diag, derr := BuildDiagnostic(
				exec.JobID,
				code,
				"WARN",
				contract.PhaseInput,
				sourceNode.ID,
				"unsupported archive entry",
				"entry was rejected and omitted from the immutable file graph",
				map[string]any{
					"entry_kind":  entry.Kind,
					"entry_index": currentEntryIndex,
				},
			)
			if derr != nil {
				return ExpandedArtifact{}, derr
			}
			diagnostics = append(diagnostics, diag)
			continue
		}
		switch entry.Kind {
		case ArchiveEntryDirectory:
			path, err := policy.AcceptDirectory(entry.Name)
			if err != nil {
				return ExpandedArtifact{}, err
			}
			if err := graphBudget.ReserveDirectory(path); err != nil {
				return ExpandedArtifact{}, err
			}
			directories = append(directories, path)
		case ArchiveEntryRegular:
			compressedSize := entry.CompressedSize
			if compressedArchive {
				if compressedQuotaReserved {
					compressedSize = 0
				} else {
					compressedSize = compressedArchiveSize
				}
			}
			path, err := policy.AcceptFile(entry.Name, entry.Size, compressedSize)
			if err != nil {
				return ExpandedArtifact{}, err
			}
			if err := graphBudget.ReserveFile(path); err != nil {
				return ExpandedArtifact{}, err
			}
			compressedQuotaReserved = compressedQuotaReserved || compressedArchive
			if entry.Open == nil {
				return ExpandedArtifact{}, governanceerrors.New(governanceerrors.CodeInputUnsupported, "archive entry payload is unavailable", nil)
			}
			reader, err := entry.Open(ctx)
			if err != nil {
				return ExpandedArtifact{}, err
			}
			staged, blob, stageErr := stageReader(ctx, staging, exec, stager, path, reader, entry.Size, policy.limits.MaxFileBytes)
			closeErr := reader.Close()
			if stageErr == nil && closeErr != nil {
				stageErr = closeErr
			}
			if stageErr != nil {
				return ExpandedArtifact{}, stageErr
			}
			stagedByPath[path.Normalized] = staged
			files = append(files, stagedInputFile{
				path:     path,
				blob:     blob,
				fileType: detectFileType(path.Normalized),
				location: contract.Location{JSONPointer: fmt.Sprintf("/entries/%d", currentEntryIndex)},
			})
			observeFileRead(observe, path.Normalized)
		case ArchiveEntryHardlink:
			target, ok := stagedByPath[entry.LinkName]
			if !ok {
				return ExpandedArtifact{}, governanceerrors.New(governanceerrors.CodeArchiveUnsafeLink, "archive hardlink target was not staged", nil)
			}
			compressedSize := target.Size
			if compressedArchive {
				compressedSize = 0
			}
			path, err := policy.AcceptFile(entry.Name, target.Size, compressedSize)
			if err != nil {
				return ExpandedArtifact{}, err
			}
			if err := graphBudget.ReserveFile(path); err != nil {
				return ExpandedArtifact{}, err
			}
			staged, blob, err := cloneAndStage(ctx, staging, exec, stager, path, target, policy.limits.MaxFileBytes)
			if err != nil {
				return ExpandedArtifact{}, err
			}
			stagedByPath[path.Normalized] = staged
			files = append(files, stagedInputFile{
				path:     path,
				blob:     blob,
				fileType: detectFileType(path.Normalized),
				location: contract.Location{JSONPointer: fmt.Sprintf("/entries/%d", currentEntryIndex)},
			})
			observeFileRead(observe, path.Normalized)
		default:
			if err := graphBudget.ReserveDiagnostic(); err != nil {
				return ExpandedArtifact{}, err
			}
			diag, derr := BuildDiagnostic(exec.JobID, string(governanceerrors.CodeInputUnsupported), "WARN", contract.PhaseInput, sourceNode.ID, "unsupported archive entry", "entry was rejected", map[string]any{"entry_kind": entry.Kind, "entry_name": entry.Name})
			if derr != nil {
				return ExpandedArtifact{}, derr
			}
			diagnostics = append(diagnostics, diag)
		}
	}

	artifact, err = buildExpandedArtifact(exec.JobID, sourceNode, artifactNode, directories, files)
	if err != nil {
		return ExpandedArtifact{}, err
	}
	artifact.Diagnostics = append(artifact.Diagnostics, diagnostics...)
	return artifact, nil
}

func requireBlobServices(exec contract.ExecutionContext, stager contract.BlobStager) error {
	if stager == nil || exec.Blobs == nil {
		return governanceerrors.New(governanceerrors.CodeInputUnsupported, "job blob services are required", nil)
	}
	return nil
}

func stageReader(ctx context.Context, staging *JobStaging, exec contract.ExecutionContext, stager contract.BlobStager, path ArchivePath, reader io.Reader, size, maxFileBytes int64) (StagedFile, StagedBlob, error) {
	staged, err := staging.WriteFile(ctx, path, reader, size, maxFileBytes)
	if err != nil {
		return StagedFile{}, StagedBlob{}, err
	}
	blob, err := staging.StageBlob(ctx, stager, exec.Blobs, staged)
	if err != nil {
		return StagedFile{}, StagedBlob{}, err
	}
	return staged, blob, nil
}

func cloneAndStage(ctx context.Context, staging *JobStaging, exec contract.ExecutionContext, stager contract.BlobStager, path ArchivePath, source StagedFile, maxFileBytes int64) (StagedFile, StagedBlob, error) {
	file, err := staging.openStagedFile(source)
	if err != nil {
		return StagedFile{}, StagedBlob{}, err
	}
	defer file.Close()
	return stageReader(ctx, staging, exec, stager, path, file, source.Size, maxFileBytes)
}

func digestFile(ctx context.Context, file *os.File) (string, error) {
	if file == nil {
		return "", governanceerrors.New(governanceerrors.CodeInputUnsupported, "input file is required", nil)
	}
	position, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return "", fmt.Errorf("seek input: %w", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("rewind input: %w", err)
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, &contextReader{ctx: ctx, reader: file}); err != nil {
		_, _ = file.Seek(position, io.SeekStart)
		return "", fmt.Errorf("digest input: %w", err)
	}
	if _, err := file.Seek(position, io.SeekStart); err != nil {
		return "", fmt.Errorf("restore input position: %w", err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func buildExpandedArtifact(jobID string, sourceNode, artifactNode contract.Node, directories []ArchivePath, files []stagedInputFile) (ExpandedArtifact, error) {
	artifact := NewExpandedArtifact()
	artifact.SourceNode = sourceNode
	artifact.ArtifactNode = artifactNode

	directoryPaths := make(map[string]ArchivePath)
	for _, directory := range directories {
		addDirectoryAndParents(directoryPaths, directory)
	}
	for _, file := range files {
		addParentDirectories(directoryPaths, file.path)
	}
	sortedDirectories := make([]ArchivePath, 0, len(directoryPaths))
	for _, directory := range directoryPaths {
		sortedDirectories = append(sortedDirectories, directory)
	}
	sort.Slice(sortedDirectories, func(i, j int) bool {
		if sortedDirectories[i].Depth != sortedDirectories[j].Depth {
			return sortedDirectories[i].Depth < sortedDirectories[j].Depth
		}
		return sortedDirectories[i].Normalized < sortedDirectories[j].Normalized
	})

	directoryNodes := make(map[string]contract.Node, len(sortedDirectories))
	for _, directory := range sortedDirectories {
		node, err := BuildDirectoryNode(jobID, artifactNode.ID, directory.URI)
		if err != nil {
			return ExpandedArtifact{}, err
		}
		directoryNodes[directory.Normalized] = node
		artifact.DirectoryNodes = append(artifact.DirectoryNodes, node)
	}
	for _, directory := range sortedDirectories {
		parentID := artifactNode.ID
		if parent := parentPath(directory.Normalized); parent != "" {
			parentID = directoryNodes[parent].ID
		}
		relation, err := BuildContainsRelation(jobID, parentID, directoryNodes[directory.Normalized].ID, directory.URI)
		if err != nil {
			return ExpandedArtifact{}, err
		}
		artifact.Relations = append(artifact.Relations, relation)
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].path.Normalized < files[j].path.Normalized
	})
	unsupportedLanguages := map[string]struct {
		count int
		uri   string
	}{}
	for _, file := range files {
		node, err := BuildFileNode(jobID, artifactNode.ID, file.path.URI, file.blob.Digest, file.fileType)
		if err != nil {
			return ExpandedArtifact{}, err
		}
		artifact.FileNodes = append(artifact.FileNodes, node)
		if language := unsupportedCodeLanguage(file.path.Normalized); language != "" {
			item := unsupportedLanguages[language]
			item.count++
			if item.uri == "" {
				item.uri = file.path.URI
			}
			unsupportedLanguages[language] = item
		}
		// An archive inside a source tree is an opaque file. Recursion is
		// outside the scan contract, so its presence is not an input failure.
		artifact.FileFacts = append(artifact.FileFacts, FileFact{
			URI:        file.path.URI,
			BlobID:     file.blob.ID,
			BlobDigest: file.blob.Digest,
			FileType:   file.fileType,
			Size:       file.blob.Size,
		})
		parentID := artifactNode.ID
		if parent := parentPath(file.path.Normalized); parent != "" {
			parentID = directoryNodes[parent].ID
		}
		relation, err := BuildContainsRelation(jobID, parentID, node.ID, file.path.URI)
		if err != nil {
			return ExpandedArtifact{}, err
		}
		artifact.Relations = append(artifact.Relations, relation)
		logicalArtifactID := "artifact:" + strings.TrimPrefix(artifactNode.ID, "node:")
		evidence, err := BuildEvidence(jobID, node.ID, logicalArtifactID, file.path.URI, file.location, file.path.URI, file.blob.Digest, contract.FactObservation, contract.ConfidenceHigh)
		if err != nil {
			return ExpandedArtifact{}, err
		}
		artifact.Evidence = append(artifact.Evidence, evidence)
	}
	languages := make([]string, 0, len(unsupportedLanguages))
	for language := range unsupportedLanguages {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	for _, language := range languages {
		item := unsupportedLanguages[language]
		diagnostic, err := BuildDiagnostic(jobID, "LANGUAGE_UNSUPPORTED", "WARN", contract.PhaseInput, artifactNode.ID,
			"已识别源代码语言，但当前没有对应的代码事实分析器", "相关源码没有进入 Python 代码事实检查", map[string]any{"language": language, "file_count": item.count, "uri": item.uri})
		if err != nil {
			return ExpandedArtifact{}, err
		}
		artifact.Diagnostics = append(artifact.Diagnostics, diagnostic)
	}
	return artifact, nil
}

func unsupportedCodeLanguage(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	case ".ts", ".tsx":
		return "TypeScript"
	case ".go":
		return "Go"
	case ".rs":
		return "Rust"
	case ".java":
		return "Java"
	case ".rb":
		return "Ruby"
	case ".php":
		return "PHP"
	case ".sh", ".bash", ".zsh":
		return "Shell"
	case ".c", ".h", ".cc", ".cpp", ".cxx":
		return "C/C++"
	case ".cs":
		return "C#"
	case ".kt", ".kts":
		return "Kotlin"
	case ".swift":
		return "Swift"
	case ".scala":
		return "Scala"
	case ".lua":
		return "Lua"
	default:
		return ""
	}
}

func addDirectoryAndParents(paths map[string]ArchivePath, path ArchivePath) {
	parts := strings.Split(path.Normalized, "/")
	for index := 1; index < len(parts); index++ {
		parent, err := NormalizeArchivePath(strings.Join(parts[:index], "/"))
		if err == nil {
			paths[parent.Normalized] = parent
		}
	}
	paths[path.Normalized] = path
}

func addParentDirectories(paths map[string]ArchivePath, path ArchivePath) {
	parts := strings.Split(path.Normalized, "/")
	for index := 1; index < len(parts); index++ {
		parent, err := NormalizeArchivePath(strings.Join(parts[:index], "/"))
		if err == nil {
			paths[parent.Normalized] = parent
		}
	}
}

func parentPath(path string) string {
	index := strings.LastIndexByte(path, '/')
	if index < 0 {
		return ""
	}
	return path[:index]
}

func buildFileGraphMutationBatches(ctx context.Context, jobID string, artifact ExpandedArtifact) ([]contract.MutationBatch, error) {
	if artifact.SourceNode.ID == "" || artifact.ArtifactNode.ID == "" {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"expanded artifact root nodes are required",
			nil,
		)
	}
	batches := []contract.MutationBatch{}
	batch := NewEmptyBatch(jobID)
	appendOperation := func(kind string, value any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, err := common.CanonicalJSON(value)
		if err != nil {
			return err
		}
		if len(batch.Operations)+len(batch.Diagnostics) == maxMutationOperations {
			batches = append(batches, batch)
			batch = NewEmptyBatch(jobID)
		}
		batch.Operations = append(batch.Operations, contract.MutationOperation{Kind: kind, Payload: payload})
		return nil
	}
	appendNode := func(node contract.Node) error {
		if node.ID == "" {
			return governanceerrors.New(governanceerrors.CodeInputUnsupported, "node ID is required", nil)
		}
		return appendOperation("put_node", node)
	}
	appendRelation := func(relation contract.Relation) error {
		return appendOperation("put_relation", relation)
	}
	appendEvidence := func(evidence contract.Evidence) error {
		return appendOperation("put_evidence", evidence)
	}

	if err := appendNode(artifact.SourceNode); err != nil {
		return nil, err
	}
	if err := appendNode(artifact.ArtifactNode); err != nil {
		return nil, err
	}
	for _, node := range artifact.DirectoryNodes {
		if err := appendNode(node); err != nil {
			return nil, err
		}
	}
	for _, node := range artifact.FileNodes {
		if err := appendNode(node); err != nil {
			return nil, err
		}
	}
	for _, relation := range artifact.Relations {
		if err := appendRelation(relation); err != nil {
			return nil, err
		}
	}
	for _, evidence := range artifact.Evidence {
		if err := appendEvidence(evidence); err != nil {
			return nil, err
		}
	}
	for _, diagnostic := range artifact.Diagnostics {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(batch.Operations)+len(batch.Diagnostics) == maxMutationOperations {
			batches = append(batches, batch)
			batch = NewEmptyBatch(jobID)
		}
		batch.Diagnostics = append(batch.Diagnostics, diagnostic)
	}
	if len(batch.Operations)+len(batch.Diagnostics) > 0 || len(batches) == 0 {
		batches = append(batches, batch)
	}
	return batches, nil
}

func detectFileType(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".py"):
		return "python"
	case strings.HasSuffix(lower, ".json"):
		return "json"
	case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
		return "yaml"
	case strings.HasSuffix(lower, ".md"):
		return "markdown"
	default:
		return "file"
	}
}

func inferArchiveFormat(path string) ArchiveFormat {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return ArchiveZIP
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return ArchiveTARGZ
	case strings.HasSuffix(lower, ".tar.xz"), strings.HasSuffix(lower, ".txz"):
		return ArchiveTARXZ
	case strings.HasSuffix(lower, ".tar"):
		return ArchiveTAR
	case strings.HasSuffix(lower, ".deb"):
		return ArchiveDEB
	case strings.HasSuffix(lower, ".rpm"):
		return ArchiveRPM
	default:
		return ArchiveTAR
	}
}
