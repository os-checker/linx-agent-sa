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

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
	"example.com/linx-agent-sa/internal/result"
	"example.com/linx-agent-sa/schemas"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// JobRuntime owns the Core lifecycle adapters for one scan. Capabilities receive
// its graph and blob interfaces, never its lifecycle operations.
type JobRuntime struct {
	Root       string
	Graph      *GraphStore
	Logger     common.Logger
	LogSink    io.Writer // Optional composition hook; nil writes to logFile.
	LogOpener  func(string) (*os.File, error)
	logFile    *os.File
	logClosed  bool
	Plan       core.ExecutionPlan
	Provenance result.Provenance
	FailOn     string
	RulePacks  []schemas.RulePackRecord
	Output     contract.OutputOptions
}

func (s *JobRuntime) Close() error {
	var logErr error
	if s.logFile != nil && !s.logClosed {
		logErr = s.CheckLog()
		if err := s.logFile.Close(); err != nil {
			logErr = errors.Join(logErr, common.NewError(common.ErrorStoreIO, "close job log", nil, err))
		}
		s.logClosed = true
	}
	if s.Graph != nil {
		return errors.Join(logErr, s.Graph.Close())
	}
	return logErr
}
func (s *JobRuntime) Initialize(ctx context.Context, j core.Job, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cleanup.BindJob(ctx, j.ID); err != nil {
		return err
	}
	p, err := ResolveGraphStorePaths(root, j.ID)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(p.JobDir, 0700); err != nil {
		return err
	}
	if err = cleanup.TrackProtected(ctx, p.JobDir, "bootstrap", j.ID); err != nil {
		_ = os.Remove(p.JobDir)
		return err
	}
	s.Root = root
	if err = os.Mkdir(filepath.Join(p.JobDir, "logs"), 0700); err != nil {
		err = common.NewError(common.ErrorStoreIO, "create job log directory", nil, err)
	} else {
		open := s.LogOpener
		if open == nil {
			open = func(path string) (*os.File, error) { return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) }
		}
		s.logFile, err = open(filepath.Join(p.JobDir, "logs", "job.jsonl"))
		if err != nil {
			err = common.NewError(common.ErrorStoreIO, "create job log file", nil, err)
		}
		if err == nil && s.logFile == nil {
			err = common.NewError(common.ErrorStoreIO, "job log opener returned no file", nil, nil)
		}
		if err == nil {
			if syncErr := syncDirectory(filepath.Join(p.JobDir, "logs")); syncErr != nil {
				err = common.NewError(common.ErrorStoreIO, "sync job log directory", nil, syncErr)
			}
		}
	}
	if err == nil {
		sink := io.Writer(s.logFile)
		if s.LogSink != nil {
			sink = s.LogSink
		}
		s.Logger = common.NewJSONLogger(sink, common.LoggerOptions{})
	}
	if err == nil {
		err = os.MkdirAll(filepath.Join(p.JobDir, "meta"), 0700)
	}
	if err == nil {
		err = syncDirectory(p.JobDir)
	}
	if err == nil {
		err = s.SaveJob(ctx, j)
	}
	if err != nil {
		if s.logFile != nil {
			_ = s.logFile.Close()
			s.logClosed = true
		}
		cleanup.Disposable(ctx, p.JobDir)
		cleanup.Dispose(ctx, p.JobDir)
	}
	if err == nil {
		cleanup.Forget(ctx, p.JobDir)
	}
	return err
}

// CheckLog makes the no-return Logger adapter's rejections and disk failures
// visible before the graph is frozen and before a terminal Job is published.
func (s *JobRuntime) CheckLog() error {
	if s.Logger == nil || s.logFile == nil || s.logClosed {
		return common.NewError(common.ErrorStoreIO, "job log is unavailable", nil, nil)
	}
	stats, ok := s.Logger.(interface{ Stats() common.LogStats })
	if !ok {
		return common.NewError(common.ErrorStoreIO, "job log statistics are unavailable", nil, nil)
	}
	if state := stats.Stats(); state.RejectedEvents != 0 || state.WriteErrors != 0 {
		return common.NewError(common.ErrorStoreIO, "job log write failed", map[string]any{"rejected_events": state.RejectedEvents, "write_errors": state.WriteErrors}, nil)
	}
	if err := s.logFile.Sync(); err != nil {
		return common.NewError(common.ErrorStoreIO, "sync job log", nil, err)
	}
	return nil
}
func (s *JobRuntime) sidecar(ctx context.Context, id, name string, v any) error {
	p, err := ResolveGraphStorePaths(s.Root, id)
	if err != nil {
		return err
	}
	return writeRuntimeJSONContext(ctx, filepath.Join(p.JobDir, "meta", name), id, v)
}
func writeRuntimeJSON(path string, v any) error {
	return writeRuntimeJSONContext(context.Background(), path, "", v)
}

func writeRuntimeJSONContext(ctx context.Context, path, jobID string, v any) error {
	b, err := common.CanonicalJSON(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err = cleanup.Track(ctx, name, "metadata", jobID); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return err
	}
	defer cleanup.Dispose(ctx, name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
func (s *JobRuntime) SaveJob(ctx context.Context, j core.Job) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Graph != nil && !s.Graph.ReadOnly() {
		var planned, completed, code any
		if j.PlannedTerminalStatus != "" {
			planned = string(j.PlannedTerminalStatus)
		}
		if j.CompletedAt != "" {
			completed = j.CompletedAt
		}
		if j.ReportErrorCode != "" {
			code = string(j.ReportErrorCode)
		}
		if _, err := s.Graph.db.ExecContext(ctx, `UPDATE jobs SET status=?,planned_terminal_status=?,completed_at=?,report_error_code=? WHERE job_id=?`, j.Status, planned, completed, code, j.ID); err != nil {
			return err
		}
	}
	if err := s.sidecar(ctx, j.ID, "job.json", j); err != nil {
		return err
	}
	// Record only bounded, non-sensitive lifecycle identifiers.
	if s.Logger != nil {
		status := strings.ToLower(string(j.Status))
		s.Logger.Log(ctx, "job."+status, map[string]any{"job_id": j.ID, "status": j.Status})
		return s.CheckLog()
	}
	return nil
}
func (s *JobRuntime) SavePlan(ctx context.Context, j core.Job, p core.ExecutionPlan) error {
	started, err := time.Parse(time.RFC3339Nano, j.StartedAt)
	if err != nil {
		return err
	}
	s.Provenance.Capabilities = []result.CapabilityProvenance{}
	for _, d := range p.Capabilities {
		s.Provenance.Capabilities = append(s.Provenance.Capabilities, result.CapabilityProvenance{ID: d.ID, Version: d.Version, APIVersion: d.APIVersion, ConfigSchemaDigest: d.ConfigSchemaDigest})
	}
	initialize := func(tx graphSQLExecutor) error {
		for _, r := range s.RulePacks {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rule_packs(job_id,pack_id,version,source_kind,schema_version,engine_range,digest,rule_count,manifest_json) VALUES(?,?,?,?,?,?,?,?,?)`, j.ID, r.PackID, r.Version, r.SourceKind, r.SchemaVersion, r.EngineRange, r.Digest, r.RuleCount, string(r.ManifestJSON)); err != nil {
				return err
			}
		}

		for key, v := range map[string]any{"execution.plan": p, "config.effective": p.Config.Redacted, "report.provenance": s.Provenance, "output.options": s.Output, "scan.artifact_type": p.ArtifactType} {
			b, err := common.CanonicalJSON(v)
			if err != nil {
				return err
			}
			if err = putMetadataTx(ctx, tx, j.ID, key, string(b), common.MetadataCanonical); err != nil {
				return err
			}
		}
		return nil
	}
	g, err := OpenGraphStore(ctx, s.Root, j.ID, GraphStoreOptions{BootstrapJob: &GraphJobSeed{Status: j.Status, InputDigest: j.InputDigest, ConfigDigest: j.ConfigDigest, SemanticConfigDigest: j.SemanticConfigDigest, StartedAt: &started}, bootstrapMetadata: initialize})
	if err != nil {
		return err
	}
	s.Graph = g
	s.Plan = p
	return nil
}

func (s *JobRuntime) RecordError(ctx context.Context, id string, e core.ErrorRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.sidecar(ctx, id, "error.json", e)
}
func (s *JobRuntime) SaveManifest(ctx context.Context, id string, m contract.OutputManifest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.sidecar(ctx, id, "output.json", m)
}
func (s *JobRuntime) Load(ctx context.Context, id string) (core.Job, error) {
	p, err := ResolveGraphStorePaths(s.Root, id)
	if err != nil {
		return core.Job{}, err
	}
	var j core.Job
	if err = readRuntimeJSON(ctx, filepath.Join(p.JobDir, "meta", "job.json"), &j); err != nil {
		return j, err
	}
	if j.ID != id {
		return j, fmt.Errorf("job identity mismatch")
	}
	// The immutable graph proves freeze even if the final sidecar write was lost.
	if g, e := OpenGraphStore(ctx, s.Root, id, GraphStoreOptions{ReadOnly: true}); e == nil {
		defer g.Close()
		if info, e := g.GetCurrentSnapshotInfo(ctx); e == nil {
			j.SnapshotDigest = info.SnapshotDigest
			var f result.FrozenReportState
			if e = g.readRuntimeMetadata(ctx, "report.header", &f); e != nil {
				return j, e
			}
			if j.ArtifactType != f.Metadata.ArtifactType {
				return j, storageSchemaError("job artifact type differs from frozen report", map[string]any{"job_id": id}, nil)
			}
			j.PlannedTerminalStatus = f.Metadata.Status
		}
	}
	return j, nil
}
func readRuntimeJSON(ctx context.Context, path string, v any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 16<<20 {
		return fmt.Errorf("invalid lifecycle file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil {
		return err
	}
	if len(b) > 16<<20 {
		return fmt.Errorf("lifecycle file exceeds budget")
	}
	return json.Unmarshal(b, v)
}
func (s *JobRuntime) VerifyOutput(ctx context.Context, j core.Job) (core.RecoveryProof, error) {
	// Output verification is supplied below using the same publisher manifest.
	return verifyRuntimeOutput(ctx, s.Root, j)
}
func (s *JobRuntime) SaveAIState(ctx context.Context, id string, p core.AIPhaseProvenance, metadata []core.RuntimeMetadata) error {
	s.Provenance.AI = &result.AIProvenance{Enabled: p.Enabled, Provider: p.Provider, Model: p.Model, PromptTemplateVersion: p.PromptTemplateVersion, SkillPromptTemplateVersion: p.SkillPromptTemplateVersion, ResponseCount: p.ResponseCount, CapabilityIDs: append([]string(nil), p.CapabilityIDs...)}
	return withImmediateSQLTransaction(ctx, s.Graph.db, func(tx graphSQLExecutor) error {
		for _, m := range metadata {
			if err := putMetadataTx(ctx, tx, id, m.Key, string(m.Value), m.Classification); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *JobRuntime) Freeze(ctx context.Context, j core.Job, summary core.AuditSummary) (contract.FrozenJob, error) {
	data, err := s.Graph.ReadResults(ctx)
	if err != nil {
		return contract.FrozenJob{}, err
	}
	ids := []string{}
	for _, d := range s.Plan.Capabilities {
		if d.Phase == contract.PhaseAI {
			ids = append(ids, d.ID)
		}
	}
	status := j.PlannedTerminalStatus
	state, err := result.PrepareFrozenReportState(contract.FrozenJob{JobID: j.ID, Status: status, ArtifactType: j.ArtifactType}, result.JobReport{ID: j.ID, Status: status, ArtifactType: j.ArtifactType, InputDigest: j.InputDigest, Platform: runtime.GOOS + "/" + runtime.GOARCH, StartedAt: j.StartedAt}, data, s.Provenance, result.AggregateOptions{JobStatus: status, FailOn: s.FailOn, PartialReasons: summary.PartialReasons, AIPartialReasons: summary.AIPartialReasons}, ids)
	if err != nil {
		return contract.FrozenJob{}, err
	}
	// The graph remains RUNNING until freeze, with a durable planned terminal.
	if _, err = s.Graph.db.ExecContext(ctx, `UPDATE jobs SET planned_terminal_status=? WHERE job_id=?`, status, j.ID); err != nil {
		return contract.FrozenJob{}, err
	}
	header := state
	header.Results = result.SnapshotResults{}
	raw, err := common.CanonicalJSON(header)
	if err != nil {
		return contract.FrozenJob{}, err
	}
	if err = putMetadataTx(ctx, s.Graph.db, j.ID, "report.header", string(raw), common.MetadataCanonical); err != nil {
		return contract.FrozenJob{}, err
	}
	raw, err = common.CanonicalJSON(state.Summary)
	if err != nil {
		return contract.FrozenJob{}, err
	}
	frozen, err := s.Graph.FreezeForReporting(ctx, raw)
	if err != nil {
		return frozen, err
	}
	frozen.CanonicalDigest = state.CanonicalDigest
	frozen.Status = status
	frozen.ArtifactType = j.ArtifactType
	return frozen, nil
}
func (s *GraphStore) SaveRun(ctx context.Context, r core.CapabilityRun) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO capability_runs(run_id,job_id,capability_id,capability_version,phase,task_id,status,duration_ms,error_code) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(run_id) DO UPDATE SET status=excluded.status,duration_ms=excluded.duration_ms,error_code=excluded.error_code`, r.RunID, r.JobID, r.CapabilityID, r.CapabilityVersion, r.Phase, r.TaskID, r.Status, r.DurationMS, runtimeNullableString(string(r.ErrorCode)))
	return err
}
func runtimeNullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func (s *GraphStore) readRuntimeMetadata(ctx context.Context, key string, v any) error {
	var value, digest string
	if err := s.db.QueryRowContext(ctx, `SELECT value,value_digest FROM metadata WHERE job_id=? AND key=?`, s.jobID, key).Scan(&value, &digest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return storageIOError("read runtime metadata", map[string]any{"job_id": s.jobID, "key": key}, err)
	}
	if common.SHA256Hex([]byte(value)) != digest {
		return storageSchemaError("runtime metadata digest mismatch", map[string]any{"job_id": s.jobID, "key": key}, nil)
	}
	if err := json.Unmarshal([]byte(value), v); err != nil {
		return storageSchemaError("runtime metadata is invalid", map[string]any{"job_id": s.jobID, "key": key}, err)
	}
	return nil
}
