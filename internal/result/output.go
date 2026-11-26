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
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const outputManifestSchemaVersion = "result.output-manifest/v1"

// ReportHarvester adapts result reporting to the public frozen Harvester interface.
type ReportHarvester struct {
	OpenSnapshot func(context.Context, contract.FrozenJob) (ReadOnlySnapshot, error)
}

func NewHarvester(open func(context.Context, contract.FrozenJob) (ReadOnlySnapshot, error)) *ReportHarvester {
	return &ReportHarvester{OpenSnapshot: open}
}

func (harvester *ReportHarvester) Harvest(ctx context.Context, job contract.FrozenJob, options contract.OutputOptions) (contract.OutputManifest, error) {
	if harvester == nil || harvester.OpenSnapshot == nil {
		return contract.OutputManifest{}, resultError(common.ErrorReportNotAvailable, "frozen snapshot is unavailable", nil)
	}
	snapshot, err := harvester.OpenSnapshot(ctx, job)
	if err != nil {
		return contract.OutputManifest{}, normalizeResultError(err, common.ErrorReportNotAvailable, "frozen snapshot open failed")
	}
	if err := validateOpenedSnapshot(job, snapshot); err != nil {
		return contract.OutputManifest{}, err
	}
	return PublishOutput(ctx, snapshot, options)
}

type diskManifestEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type diskManifest struct {
	SchemaVersion   string              `json:"schema_version"`
	JobID           string              `json:"job_id"`
	SnapshotDigest  string              `json:"snapshot_digest"`
	CanonicalDigest string              `json:"canonical_digest"`
	Files           []diskManifestEntry `json:"files"`
}

// PublishOutput applies the public output protocol. Empty/all is the scan
// directory set (JSON+HTML); json/html/graph are explicit single-file modes.
// Graph mode never builds a formal report and therefore remains available for
// FAILED terminal snapshots.
func PublishOutput(ctx context.Context, snapshot ReadOnlySnapshot, options contract.OutputOptions) (contract.OutputManifest, error) {
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	format := strings.ToLower(strings.TrimSpace(options.Format))
	switch format {
	case "", "all":
		return publishReportDirectory(ctx, snapshot, options)
	case "json", "html":
		return publishReportFile(ctx, snapshot, options, format)
	case "graph":
		return publishGraphFile(ctx, snapshot, options)
	default:
		return contract.OutputManifest{}, formatError(options.Format)
	}
}

func publishReportDirectory(ctx context.Context, snapshot ReadOnlySnapshot, options contract.OutputOptions) (contract.OutputManifest, error) {
	job, err := ValidateReportSnapshot(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	target, err := validateOutputTarget(options.Path)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	bundle, err := BuildRenderBundle(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	jsonData, err := MarshalReport(bundle.Report)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	htmlData, err := BuildHTMLBundle(bundle)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}

	parent := filepath.Dir(target)
	if err := createSafeParent(parent); err != nil {
		return contract.OutputManifest{}, err
	}
	stage, err := cleanup.MkdirTemp(ctx, parent, "."+safePathPart(job.JobID)+"-output-*", "output", job.JobID)
	if err != nil {
		return contract.OutputManifest{}, atomicWriteError("output staging failed", err)
	}
	defer cleanup.Dispose(ctx, stage)
	if err := os.Chmod(stage, 0700); err != nil {
		return contract.OutputManifest{}, atomicWriteError("output staging permission failed", err)
	}

	payloads := []struct {
		name string
		data []byte
	}{{"report.html", []byte(htmlData)}, {"report.json", jsonData}}
	entries := make([]diskManifestEntry, 0, len(payloads))
	files := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		if err := ctx.Err(); err != nil {
			return contract.OutputManifest{}, err
		}
		if err := writeSyncedContext(ctx, filepath.Join(stage, payload.name), payload.data); err != nil {
			return contract.OutputManifest{}, err
		}
		entries = append(entries, diskManifestEntry{Name: payload.name, SHA256: bytesDigest(payload.data)})
		files = append(files, payload.name)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	sort.Strings(files)
	manifest := diskManifest{
		SchemaVersion:   outputManifestSchemaVersion,
		JobID:           job.JobID,
		SnapshotDigest:  job.SnapshotDigest,
		CanonicalDigest: bundle.Report.CanonicalDigest,
		Files:           entries,
	}
	manifestData, err := json.Marshal(manifest)
	if err != nil {
		return contract.OutputManifest{}, common.NewError(common.ErrorReportSchemaInvalid, "output manifest serialization failed", nil, err)
	}
	if err := writeSyncedContext(ctx, filepath.Join(stage, "output-manifest.json"), manifestData); err != nil {
		return contract.OutputManifest{}, err
	}
	if err := writeSyncedContext(ctx, filepath.Join(stage, "COMPLETED"), []byte(bytesDigest(manifestData)+"\n")); err != nil {
		return contract.OutputManifest{}, err
	}
	if err := syncDir(stage); err != nil {
		return contract.OutputManifest{}, atomicWriteError("output staging sync failed", err)
	}
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	if err := commitOutputDirectory(ctx, stage, target, options.ReplaceOwned, job); err != nil {
		return contract.OutputManifest{}, err
	}
	return contract.OutputManifest{Files: files, CanonicalDigest: bundle.Report.CanonicalDigest}, nil
}

func publishReportFile(ctx context.Context, snapshot ReadOnlySnapshot, options contract.OutputOptions, format string) (contract.OutputManifest, error) {
	job, err := ValidateReportSnapshot(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	target, err := validateOutputTarget(options.Path)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	bundle, err := BuildRenderBundle(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	var data []byte
	if format == "json" {
		data, err = MarshalReport(bundle.Report)
	} else {
		var htmlData string
		htmlData, err = BuildHTMLBundle(bundle)
		data = []byte(htmlData)
	}
	if err != nil {
		return contract.OutputManifest{}, err
	}
	if err := commitOutputFile(ctx, target, data, options.ReplaceOwned, job.JobID, format); err != nil {
		return contract.OutputManifest{}, err
	}
	return contract.OutputManifest{Files: []string{filepath.Base(target)}, CanonicalDigest: bundle.Report.CanonicalDigest}, nil
}

func publishGraphFile(ctx context.Context, snapshot ReadOnlySnapshot, options contract.OutputOptions) (contract.OutputManifest, error) {
	job, err := ValidateReadOnlySnapshot(snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	target, err := validateOutputTarget(options.Path)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	data, err := GraphExportJSON(ctx, snapshot)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	if err := commitOutputFile(ctx, target, data, options.ReplaceOwned, job.JobID, "graph"); err != nil {
		return contract.OutputManifest{}, err
	}
	digest := bytesDigest(data)
	if provider, ok := snapshot.(FrozenReportStateProvider); ok {
		if frozen := provider.FrozenReportState().CanonicalDigest; validDigest(frozen) {
			digest = frozen
		}
	}
	return contract.OutputManifest{Files: []string{filepath.Base(target)}, CanonicalDigest: digest}, nil
}

func validateOutputTarget(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", resultError(common.ErrorReportAtomicWriteFailed, "output path is empty", nil)
	}
	target, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil || target == string(filepath.Separator) {
		return "", common.NewError(common.ErrorReportAtomicWriteFailed, "output path is invalid", nil, err)
	}
	if err := rejectSymlinkComponents(target); err != nil {
		return "", err
	}
	return target, nil
}

func createSafeParent(parent string) error {
	if err := rejectSymlinkComponents(parent); err != nil {
		return err
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return atomicWriteError("output parent creation failed", err)
	}
	return rejectSymlinkComponents(parent)
}

func rejectSymlinkComponents(path string) error {
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return atomicWriteError("output path inspection failed", err)
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(clean, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return atomicWriteError("output path inspection failed", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return outputConflict("output path contains a symbolic link", nil)
		}
	}
	return nil
}

func commitOutputDirectory(ctx context.Context, stage, target string, replace bool, job contract.FrozenJob) error {
	outputJobID := job.JobID
	parent := filepath.Dir(target)
	info, statErr := os.Lstat(target)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return atomicWriteError("output target inspection failed", statErr)
	}
	if errors.Is(statErr, os.ErrNotExist) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := publishRename(stage, target); err != nil {
			return err
		}
		if err := syncDir(parent); err != nil {
			_ = publishRename(target, stage)
			_ = syncDir(parent)
			return atomicWriteError("output parent sync failed", err)
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return outputConflict("output target is not an owned directory", nil)
	}
	if !replace {
		return outputConflict("output target already exists", nil)
	}
	if err := verifyReplaceableOutputDirectory(target, job); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	backup, err := reserveSiblingPath(parent, "."+filepath.Base(target)+"-replaced-*")
	if err != nil {
		return atomicWriteError("output replacement staging failed", err)
	}
	if err := cleanup.TrackMove(ctx, target, backup, "backup", outputJobID); err != nil {
		return err
	}
	defer func() {
		if cleanup.FromContext(ctx) != nil {
			cleanup.Dispose(ctx, backup)
		}
	}()
	if err := publishRename(target, backup); err != nil {
		return err
	}
	if err := verifyReplaceableOutputDirectory(backup, job); err != nil {
		restoreErr := publishRename(backup, target)
		_ = syncDir(parent)
		return errors.Join(err, restoreErr)
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, publishRename(backup, target))
	}
	if err := publishRename(stage, target); err != nil {
		restoreErr := publishRename(backup, target)
		_ = syncDir(parent)
		return errors.Join(err, restoreErr)
	}
	if err := syncDir(parent); err != nil {
		moveErr := cleanup.Verify(ctx, stage, target)
		if moveErr == nil {
			moveErr = publishRename(target, stage)
		}
		var restoreErr error
		if moveErr == nil {
			restoreErr = publishRename(backup, target)
		}
		_ = syncDir(parent)
		return errors.Join(atomicWriteError("output replacement parent sync failed", err), moveErr, restoreErr)
	}
	cleanup.Disposable(ctx, backup)
	cleanup.Dispose(ctx, backup)
	return nil
}

func verifyOwnedOutputDirectory(target string, job contract.FrozenJob) error {
	manifestData, err := os.ReadFile(filepath.Join(target, "output-manifest.json"))
	if err != nil {
		return atomicWriteError("existing output manifest is unavailable", err)
	}
	var manifest diskManifest
	if _, err := decodeStrictJSON(manifestData); err != nil {
		return common.NewError(common.ErrorReportAtomicWriteFailed, "existing output manifest is invalid", nil, err)
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil || manifest.SchemaVersion != outputManifestSchemaVersion || manifest.JobID != job.JobID || manifest.SnapshotDigest != job.SnapshotDigest || !validDigest(manifest.CanonicalDigest) {
		return common.NewError(common.ErrorReportAtomicWriteFailed, "existing output ownership cannot be proven", nil, err)
	}
	if job.CanonicalDigest != "" && subtle.ConstantTimeCompare([]byte(job.CanonicalDigest), []byte(manifest.CanonicalDigest)) != 1 {
		return resultError(common.ErrorReportAtomicWriteFailed, "existing output canonical digest does not match frozen job", nil)
	}
	completed, err := os.ReadFile(filepath.Join(target, "COMPLETED"))
	if err != nil || strings.TrimSpace(string(completed)) != bytesDigest(manifestData) {
		return common.NewError(common.ErrorReportAtomicWriteFailed, "existing output completion marker is invalid", nil, err)
	}
	seen := map[string]struct{}{}
	for _, file := range manifest.Files {
		if file.Name == "" || filepath.Base(file.Name) != file.Name || !validDigest(file.SHA256) {
			return resultError(common.ErrorReportAtomicWriteFailed, "existing output manifest contains an invalid file", nil)
		}
		if _, exists := seen[file.Name]; exists {
			return resultError(common.ErrorReportAtomicWriteFailed, "existing output manifest contains duplicate files", nil)
		}
		seen[file.Name] = struct{}{}
		data, err := os.ReadFile(filepath.Join(target, file.Name))
		if err != nil || subtle.ConstantTimeCompare([]byte(bytesDigest(data)), []byte(file.SHA256)) != 1 {
			return common.NewError(common.ErrorReportAtomicWriteFailed, "existing output file digest is invalid", map[string]any{"file": file.Name}, err)
		}
	}
	return nil
}

// VerifyPublishedOutput verifies the durable directory commit point used by
// recovery: ownership, COMPLETED marker, per-file SHA-256 values and the
// frozen canonical digest.
func VerifyPublishedOutput(path string, job contract.FrozenJob) (contract.OutputManifest, error) {
	target, err := validateOutputTarget(path)
	if err != nil {
		return contract.OutputManifest{}, atomicWriteError("published output path is invalid", err)
	}
	if err := verifyOwnedOutputDirectory(target, job); err != nil {
		return contract.OutputManifest{}, err
	}
	data, err := os.ReadFile(filepath.Join(target, "output-manifest.json"))
	if err != nil {
		return contract.OutputManifest{}, atomicWriteError("output manifest read failed", err)
	}
	var disk diskManifest
	if err := json.Unmarshal(data, &disk); err != nil {
		return contract.OutputManifest{}, atomicWriteError("output manifest decode failed", err)
	}
	files := make([]string, 0, len(disk.Files))
	for _, file := range disk.Files {
		files = append(files, file.Name)
	}
	sort.Strings(files)
	return contract.OutputManifest{Files: files, CanonicalDigest: disk.CanonicalDigest}, nil
}

func commitOutputFile(ctx context.Context, target string, data []byte, replace bool, jobID, format string) error {
	outputJobID := jobID
	parent := filepath.Dir(target)
	if err := createSafeParent(parent); err != nil {
		return err
	}
	info, statErr := os.Lstat(target)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return atomicWriteError("output target inspection failed", statErr)
	}
	if statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return outputConflict("output target is not a regular file", nil)
		}
		if !replace {
			return outputConflict("output target already exists", nil)
		}
		if err := verifyOwnedOutputFile(target, jobID, format); err != nil {
			return err
		}
	}
	stage, err := os.CreateTemp(parent, "."+filepath.Base(target)+"-*")
	if err != nil {
		return atomicWriteError("output file staging failed", err)
	}
	stageName := stage.Name()
	if err := cleanup.Track(ctx, stageName, "output", jobID); err != nil {
		_ = stage.Close()
		_ = os.Remove(stageName)
		return err
	}
	defer cleanup.Dispose(ctx, stageName)
	if err := writeOpenStagedOutput(ctx, stage, data); err != nil {
		return err
	}
	staged, err := os.ReadFile(stageName)
	if err != nil || subtle.ConstantTimeCompare([]byte(bytesDigest(staged)), []byte(bytesDigest(data))) != 1 {
		return common.NewError(common.ErrorReportAtomicWriteFailed, "staged output verification failed", nil, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		if err := publishRename(stageName, target); err != nil {
			return err
		}
		if err := syncDir(parent); err != nil {
			return atomicWriteError("output file parent sync failed", err)
		}
		return nil
	}
	backup, err := reserveSiblingPath(parent, "."+filepath.Base(target)+"-replaced-*")
	if err != nil {
		return atomicWriteError("output file replacement staging failed", err)
	}
	if err := cleanup.TrackMove(ctx, target, backup, "backup", outputJobID); err != nil {
		return err
	}
	defer func() {
		if cleanup.FromContext(ctx) != nil {
			cleanup.Dispose(ctx, backup)
		}
	}()
	if err := publishRename(target, backup); err != nil {
		return err
	}
	if err := verifyOwnedOutputFile(backup, jobID, format); err != nil {
		restoreErr := publishRename(backup, target)
		_ = syncDir(parent)
		return errors.Join(err, restoreErr)
	}
	if err := ctx.Err(); err != nil {
		restoreErr := publishRename(backup, target)
		_ = syncDir(parent)
		return errors.Join(err, restoreErr)
	}
	if err := publishRename(stageName, target); err != nil {
		return errors.Join(err, publishRename(backup, target))
	}
	if err := syncDir(parent); err != nil {
		moveErr := cleanup.Verify(ctx, stageName, target)
		if moveErr == nil {
			moveErr = publishRename(target, stageName)
		}
		var restoreErr error
		if moveErr == nil {
			restoreErr = publishRename(backup, target)
		}
		_ = syncDir(parent)
		return errors.Join(atomicWriteError("output file parent sync failed", err), moveErr, restoreErr)
	}
	cleanup.Disposable(ctx, backup)
	cleanup.Dispose(ctx, backup)
	return nil
}

func verifyOwnedOutputFile(path, jobID, format string) error {
	if err := rejectSymlinkComponents(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return atomicWriteError("existing output file is unavailable", err)
	}
	switch format {
	case "json":
		var identity struct {
			Job struct {
				ID string `json:"id"`
			} `json:"job"`
		}
		if json.Unmarshal(data, &identity) != nil || identity.Job.ID != jobID {
			return outputConflict("existing report belongs to another owner", nil)
		}
		if _, err := ValidateReportJSON(data); err != nil {
			return atomicWriteError("existing report is invalid", err)
		}
	case "graph":
		var graph GraphExport
		if json.Unmarshal(data, &graph) != nil || graph.JobID != jobID {
			return outputConflict("existing graph belongs to another owner", nil)
		}
		if _, err := decodeStrictJSON(data); err != nil {
			return atomicWriteError("existing graph is invalid", err)
		}
		if err := ValidateGraphExport(graph); err != nil {
			return atomicWriteError("existing graph is invalid", err)
		}
	case "html":
		marker := `data-job-id="` + template.HTMLEscapeString(jobID) + `"`
		if !strings.Contains(string(data), marker) {
			return outputConflict("existing html belongs to another owner", nil)
		}
	default:
		return formatError(format)
	}
	return nil
}

func reserveSiblingPath(parent, pattern string) (string, error) {
	file, err := os.CreateTemp(parent, pattern)
	if err != nil {
		return "", err
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}

func writeSynced(path string, data []byte) error {
	return writeSyncedContext(context.Background(), path, data)
}

func writeSyncedContext(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return atomicWriteError("output file open failed", err)
	}

	var writeErr error
	if writeErr = file.Chmod(0600); writeErr == nil {
		writeErr = writeAll(file, data)
	}
	if writeErr == nil {
		writeErr = ctx.Err()
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if closeErr != nil {
		if writeErr == nil {
			writeErr = closeErr
		} else {
			writeErr = errors.Join(writeErr, closeErr)
		}
	}
	if writeErr != nil {
		// The caller owns the staging directory, but removing the newly created
		// file here also makes this primitive safe on its own and prevents a
		// failed write from being mistaken for a publishable artifact.
		_ = os.Remove(path)
		if errors.Is(writeErr, context.Canceled) || errors.Is(writeErr, context.DeadlineExceeded) {
			return writeErr
		}
		return atomicWriteError("output file write failed", writeErr)
	}
	return nil
}

// writeAll preserves the writer contract required by the publication
// boundary: a nil error is not success when the writer accepted fewer bytes.
func writeAll(writer io.Writer, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	n, err := writer.Write(data)
	if err != nil {
		return err
	}
	if n < 0 || n > len(data) || n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func syncDir(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		if closeErr != nil {
			return errors.Join(syncErr, closeErr)
		}
		return syncErr
	}
	return closeErr
}

func bytesDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return fmt.Sprintf("%x", digest[:])
}

func atomicWriteError(message string, cause error) error {
	return common.NewError(common.ErrorReportAtomicWriteFailed, message, nil, cause)
}

var unsafePathPart = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safePathPart(value string) string {
	value = unsafePathPart.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-.")
	if value == "" {
		return "job"
	}
	if len(value) > 64 {
		return value[:64]
	}
	return value
}

func formatError(format string) error {
	return resultError(common.ErrorReportSchemaInvalid, "unsupported output format", map[string]any{"format": format})
}

func writeOpenStagedOutput(ctx context.Context, file *os.File, data []byte) error {
	err := file.Chmod(0600)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = writeAll(file, data)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return atomicWriteError("output file write failed", err)
	}
	return nil
}
