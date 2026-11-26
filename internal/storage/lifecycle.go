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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contractv1 "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	emptySnapshotCommitID     = "commit:none"
	emptySnapshotCommitDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// FreezeForReporting persists the current summary and snapshot markers, then
// closes the writer and reopens this store in read-only mode.
func (s *GraphStore) FreezeForReporting(ctx context.Context, summary json.RawMessage) (contractv1.FrozenJob, error) {
	return s.freezeForReporting(ctx, "", summary)
}

// FreezeForReportingWithSnapshotID is the explicit-ID variant used when the
// caller already owns the snapshot naming policy.
func (s *GraphStore) FreezeForReportingWithSnapshotID(ctx context.Context, snapshotID string, summary json.RawMessage) (contractv1.FrozenJob, error) {
	return s.freezeForReporting(ctx, snapshotID, summary)
}

func (s *GraphStore) freezeForReporting(ctx context.Context, snapshotID string, summary json.RawMessage) (contractv1.FrozenJob, error) {
	if ctx == nil {
		return contractv1.FrozenJob{}, storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return contractv1.FrozenJob{}, err
	}
	if s == nil || s.db == nil {
		return contractv1.FrozenJob{}, storageSchemaError("graph store is not open", nil, nil)
	}
	if s.readOnly {
		return contractv1.FrozenJob{}, storageSchemaError("graph store is already read-only", map[string]any{"job_id": s.jobID}, nil)
	}
	canonicalSummary, err := common.CanonicalJSON(summary)
	if err != nil {
		return contractv1.FrozenJob{}, storageSchemaError("snapshot summary is invalid", map[string]any{"job_id": s.jobID}, err)
	}
	summaryDigest := common.SHA256Hex(canonicalSummary)

	// Ensure all prior mutation transactions are durable before publishing the
	// summary and its marker set.
	if err := checkpointWAL(ctx, s.db); err != nil {
		return contractv1.FrozenJob{}, err
	}

	var frozen contractv1.FrozenJob
	err = withImmediateSQLTransaction(ctx, s.db, func(tx graphSQLExecutor) error {
		latest, ok, err := latestCommitTx(ctx, tx, s.jobID)
		if err != nil {
			return err
		}
		commitID, commitDigest := emptySnapshotCommitID, emptySnapshotCommitDigest
		if ok {
			commitID = latest.CommitID
			commitDigest = latest.BatchDigest
		}
		sequence, err := nextSnapshotSequenceTx(ctx, tx, s.jobID)
		if err != nil {
			return err
		}
		if snapshotID == "" {
			snapshotID, err = common.StableID("snapshot", map[string]any{
				"job_id":          s.jobID,
				"snapshot_seq":    sequence,
				"snapshot_digest": summaryDigest,
				"commit_id":       commitID,
			})
			if err != nil {
				return storageSchemaError("compute snapshot id", map[string]any{"job_id": s.jobID}, err)
			}
		}
		if strings.TrimSpace(snapshotID) == "" {
			return storageSchemaError("snapshot id is empty", map[string]any{"job_id": s.jobID}, nil)
		}
		if err := putSummaryTx(ctx, tx, s.jobID, canonicalSummary, summaryDigest); err != nil {
			return err
		}
		if err := putSnapshotMarkersTx(ctx, tx, s.jobID, snapshotID, summaryDigest, commitID, commitDigest, sequence); err != nil {
			return err
		}
		frozen = contractv1.FrozenJob{JobID: s.jobID, Status: contractv1.JobReporting, SnapshotDigest: summaryDigest}
		return nil
	})
	if err != nil {
		return contractv1.FrozenJob{}, err
	}
	if err := checkpointWAL(ctx, s.db); err != nil {
		return contractv1.FrozenJob{}, err
	}
	if err := s.ReopenReadOnly(ctx); err != nil {
		return contractv1.FrozenJob{}, err
	}
	if _, err := s.GetCurrentSnapshotInfo(ctx); err != nil {
		return contractv1.FrozenJob{}, err
	}
	return frozen, nil
}

// Checkpoint truncates the SQLite WAL while the store is writable.
func (s *GraphStore) Checkpoint(ctx context.Context) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if s == nil || s.db == nil {
		return storageSchemaError("graph store is not open", nil, nil)
	}
	if s.readOnly {
		return storageSchemaError("cannot checkpoint a read-only graph store", map[string]any{"job_id": s.jobID}, nil)
	}
	return checkpointWAL(ctx, s.db)
}

func checkpointWAL(ctx context.Context, db *sql.DB) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if db == nil {
		return storageSchemaError("sqlite database handle is nil", nil, nil)
	}
	var busy, logFrames, checkpointed int64
	if err := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return storageIOError("checkpoint sqlite WAL", nil, err)
	}
	if busy != 0 {
		return storageIOError("sqlite WAL checkpoint is busy", map[string]any{"busy": busy, "log_frames": logFrames, "checkpointed_frames": checkpointed}, nil)
	}
	return nil
}

// ReopenReadOnly switches an open writable store to a mode=ro connection.
// The persistent snapshot marker prevents a later writable open from
// reopening the frozen database accidentally.
func (s *GraphStore) ReopenReadOnly(ctx context.Context) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if s == nil || s.db == nil {
		return storageSchemaError("graph store is not open", nil, nil)
	}
	if s.readOnly {
		return nil
	}
	if s.lock == nil {
		return storageSchemaError("writable graph store has no writer lock", map[string]any{"job_id": s.jobID}, nil)
	}
	if err := checkpointWAL(ctx, s.db); err != nil {
		return err
	}

	db := s.db
	lock := s.lock
	if err := db.Close(); err != nil {
		return storageIOError("close graph writer database", map[string]any{"job_id": s.jobID}, err)
	}
	s.db = nil
	s.lock = nil
	if err := releaseGraphWriterLock(lock); err != nil {
		s.readOnly = true
		return err
	}

	ro, err := openSQLite(ctx, s.paths.Database, GraphStoreOptions{SQLiteDriver: defaultSQLiteDriver, ReadOnly: true})
	if err != nil {
		s.readOnly = true
		return err
	}
	if err := configureSQLiteConnection(ctx, ro, true); err != nil {
		_ = ro.Close()
		s.readOnly = true
		return err
	}
	if err := ensureGraphStoreMetadata(ctx, ro, s.paths.Database, s.jobID, nil, false); err != nil {
		_ = ro.Close()
		s.readOnly = true
		return err
	}
	s.db = ro
	s.readOnly = true
	return nil
}

func ensureGraphStoreWritable(ctx context.Context, db *sql.DB, jobID string) error {
	var count int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM metadata WHERE job_id = ? AND key LIKE 'snapshot.current_%'`, jobID).Scan(&count); err != nil {
		return storageSchemaError("check graph freeze markers", map[string]any{"job_id": jobID}, err)
	}
	if count != 0 {
		return storageSchemaError("graph store is frozen", map[string]any{"job_id": jobID}, nil)
	}
	return nil
}

func latestCommitTx(ctx context.Context, tx graphSQLExecutor, jobID string) (*GraphCommitRecord, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT commit_id, job_id, producer, producer_version, batch_digest, operation_count, committed_at FROM commits WHERE job_id = ? ORDER BY committed_at DESC, commit_id DESC LIMIT 1`, jobID)
	if err != nil {
		return nil, false, storageIOError("query latest graph commit", map[string]any{"job_id": jobID}, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, false, storageIOError("iterate latest graph commit", map[string]any{"job_id": jobID}, err)
		}
		return nil, false, nil
	}
	commit, err := scanGraphCommit(rows, jobID)
	if err != nil {
		return nil, false, err
	}
	return &commit, true, nil
}

func nextSnapshotSequenceTx(ctx context.Context, tx graphSQLExecutor, jobID string) (uint64, error) {
	var value, digest, classification string
	err := tx.QueryRowContext(ctx, `SELECT value, value_digest, classification FROM metadata WHERE job_id = ? AND key = 'snapshot.current_seq'`, jobID).Scan(&value, &digest, &classification)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	if err != nil {
		return 0, storageIOError("lookup current snapshot sequence", map[string]any{"job_id": jobID}, err)
	}
	if classification != string(common.MetadataCanonical) || common.SHA256Hex([]byte(value)) != digest {
		return 0, storageSchemaError("current snapshot sequence metadata is invalid", map[string]any{"job_id": jobID}, nil)
	}
	sequence, err := strconv.ParseUint(value, 10, 64)
	if err != nil || sequence == ^uint64(0) {
		return 0, storageSchemaError("current snapshot sequence is invalid", map[string]any{"job_id": jobID, "value": value}, err)
	}
	return sequence + 1, nil
}

// CleanupTemp removes only files below GraphStore-owned temporary directories.
// The directories themselves and the authoritative database are preserved.
func CleanupGraphStoreTemp(paths GraphStorePaths) error {
	for _, dir := range []string{paths.GraphTempDir, paths.SnapshotTempDir} {
		if dir == "" {
			return storageIOError("temporary directory path is empty", nil, nil)
		}
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return storageIOError("stat graph temporary directory", map[string]any{"path": dir}, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return storageIOError("graph temporary path is not a directory", map[string]any{"path": dir}, nil)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return storageIOError("read graph temporary directory", map[string]any{"path": dir}, err)
		}
		for _, entry := range entries {
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return storageIOError("remove graph temporary entry", map[string]any{"path": filepath.Join(dir, entry.Name())}, err)
			}
		}
	}
	return nil
}

func (s *GraphStore) CleanupTemp() error {
	if s == nil {
		return nil
	}
	return CleanupGraphStoreTemp(s.paths)
}

// RestoreFromSnapshot replaces a closed store database with a validated
// snapshot database from the same Job directory. It leaves the store closed;
// callers should reopen it read-only because restored snapshots are frozen.
func (s *GraphStore) RestoreFromSnapshot(ctx context.Context, snapshotPath string) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil {
		return storageSchemaError("graph store is nil", nil, nil)
	}
	if s.db != nil || s.lock != nil {
		return storageSchemaError("restore requires a closed graph store", map[string]any{"job_id": s.jobID}, nil)
	}
	source, err := filepath.Abs(snapshotPath)
	if err != nil {
		return storageIOError("resolve graph snapshot path", map[string]any{"path": snapshotPath}, err)
	}
	target, err := filepath.Abs(s.paths.Database)
	if err != nil {
		return storageIOError("resolve graph database path", map[string]any{"path": s.paths.Database}, err)
	}
	inside, err := pathWithinRoot(s.paths.JobDir, source)
	if err != nil {
		return err
	}
	if !inside || source == target {
		return storageSchemaError("snapshot path must be inside the current Job and differ from graph.sqlite", map[string]any{"job_id": s.jobID, "path": snapshotPath}, nil)
	}
	if err := validateSnapshotSource(ctx, source, s); err != nil {
		return err
	}

	var lock *os.File
	var staging, backup string
	committed := false
	err = withGraphUmask(func() error {
		if err := EnsureGraphStoreDirs(s.paths); err != nil {
			return err
		}
		var err error
		lock, err = acquireGraphWriterLock(s.paths.LockFile)
		if err != nil {
			return err
		}
		staging = filepath.Join(s.paths.GraphTempDir, fmt.Sprintf(".restore-%d.sqlite", time.Now().UnixNano()))
		backup = filepath.Join(s.paths.GraphTempDir, fmt.Sprintf(".backup-%d.sqlite", time.Now().UnixNano()))
		defer func() {
			if cleanup.FromContext(ctx) == nil {
				_ = os.Remove(staging)
				_ = os.Remove(backup)
			}
		}()
		if err := copyRestrictedDatabaseContext(ctx, source, staging, s.jobID); err != nil {
			return err
		}
		if err := validateSnapshotSource(ctx, staging, s); err != nil {
			return err
		}

		targetExists, err := graphPathExists(target)
		if err != nil {
			return err
		}
		if targetExists {
			if err := cleanup.TrackMove(ctx, target, backup, "backup", s.jobID); err != nil {
				return err
			}
			if err := os.Rename(target, backup); err != nil {
				return storageIOError("stage current graph database for restore", map[string]any{"path": target}, err)
			}
		}
		replaced := false
		defer func() {
			if !replaced && targetExists {
				if restoreErr := os.Rename(backup, target); restoreErr != nil {
					cleanup.Warn(ctx, "rollback", "backup", restoreErr)
				}
			}
		}()
		if err := os.Rename(staging, target); err != nil {
			return storageIOError("install restored graph database", map[string]any{"path": target}, err)
		}
		if err := removeGraphSQLiteSidecars(s.paths.Database); err != nil {
			return err
		}
		if err := syncDirectory(s.paths.JobDir); err != nil {
			return err
		}
		replaced = true
		committed = true
		return nil
	})
	if lock != nil {
		if releaseErr := releaseGraphWriterLock(lock); err == nil {
			err = releaseErr
		}
	}
	if committed {
		cleanup.Disposable(ctx, backup)
	}
	if staging != "" {
		cleanup.Dispose(ctx, staging)
	}
	if backup != "" && cleanup.FromContext(ctx) != nil {
		cleanup.Dispose(ctx, backup)
	}
	s.readOnly = false
	if err != nil {
		return err
	}
	if cleanup.FromContext(ctx) != nil {
		return nil
	}
	return CleanupGraphStoreTemp(s.paths)
}

func validateSnapshotSource(ctx context.Context, path string, owner *GraphStore) error {
	info, err := os.Lstat(path)
	if err != nil {
		return storageIOError("stat graph snapshot database", map[string]any{"path": path}, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return storageSchemaError("graph snapshot path is not a regular file", map[string]any{"path": path}, nil)
	}
	db, err := openSQLite(ctx, path, GraphStoreOptions{SQLiteDriver: defaultSQLiteDriver, ReadOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	if err := configureSQLiteConnection(ctx, db, true); err != nil {
		return err
	}
	if err := ensureGraphStoreMetadata(ctx, db, path, owner.jobID, nil, false); err != nil {
		return err
	}
	probe := &GraphStore{jobID: owner.jobID, paths: owner.paths, db: db, readOnly: true}
	if _, err := probe.GetCurrentSnapshotInfo(ctx); err != nil {
		return storageSchemaError("graph snapshot is not a complete frozen snapshot", map[string]any{"path": path, "job_id": owner.jobID}, err)
	}
	return nil
}

func copyRestrictedDatabase(source, target string) error {
	return copyRestrictedDatabaseContext(context.Background(), source, target, "")
}

func copyRestrictedDatabaseContext(ctx context.Context, source, target, jobID string) error {
	in, err := os.Open(source)
	if err != nil {
		return storageIOError("open graph snapshot database", map[string]any{"path": source}, err)
	}
	defer in.Close()
	out, err := OpenRestrictedFile(target, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return err
	}
	if err := cleanup.Track(ctx, target, "graph", jobID); err != nil {
		_ = out.Close()
		return err
	}
	_, copyErr := copyContext(ctx, out, in)
	if copyErr == nil {
		copyErr = out.Sync()
	}
	closeErr := out.Close()
	if copyErr != nil {
		return storageIOError("copy graph snapshot database", map[string]any{"source": source, "target": target}, copyErr)
	}
	if closeErr != nil {
		return storageIOError("close restored graph database", map[string]any{"path": target}, closeErr)
	}
	return nil
}

func removeGraphSQLiteSidecars(databasePath string) error {
	for _, path := range []string{databasePath + "-wal", databasePath + "-shm"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return storageIOError("remove sqlite sidecar", map[string]any{"path": path}, err)
		}
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return storageIOError("open directory for sync", map[string]any{"path": path}, err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return storageIOError("sync graph directory", map[string]any{"path": path}, err)
	}
	if err := dir.Close(); err != nil {
		return storageIOError("close synced graph directory", map[string]any{"path": path}, err)
	}
	return nil
}
