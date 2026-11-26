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
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contractv1 "example.com/linx-agent-sa/internal/contract/v1"
	_ "github.com/mattn/go-sqlite3"
)

const (
	defaultSQLiteDriver = "sqlite3"
	maxPageLimit        = uint32(10000)
)

var (
	relationIDPattern = regexp.MustCompile(`^relation:[a-f0-9]{64}$`)
	graphUmaskMu      sync.Mutex
)

type (
	Node              = contractv1.Node
	Relation          = contractv1.Relation
	Evidence          = contractv1.Evidence
	Location          = contractv1.Location
	Finding           = contractv1.Finding
	Preview           = contractv1.Preview
	AIInsight         = contractv1.AIInsight
	Diagnostic        = contractv1.Diagnostic
	FactLevel         = contractv1.FactLevel
	Confidence        = contractv1.Confidence
	PageRequest       = contractv1.PageRequest
	Page[T any]       = contractv1.Page[T]
	NodeQuery         = contractv1.NodeQuery
	RelationQuery     = contractv1.RelationQuery
	EvidenceQuery     = contractv1.EvidenceQuery
	MutationOperation = contractv1.MutationOperation
	MutationBatch     = contractv1.MutationBatch
	CommitResult      = contractv1.CommitResult
	BlobRange         = contractv1.BlobRange
	BlobStat          = contractv1.BlobStat
	GraphReader       = contractv1.GraphReader
	BlobReader        = contractv1.BlobReader
)

// GraphStore owns one Job-scoped graph database handle. It never exposes the
// SQLite handle through public capability-facing interfaces.
type GraphStore struct {
	jobID    string
	paths    GraphStorePaths
	db       *sql.DB
	lock     *os.File
	readOnly bool
}

// GraphStoreOptions controls low-level database opening. The driver defaults
// to the frozen CGO-backed sqlite3 driver; SQLiteDriver is retained as an
// internal injection point and does not change the production build baseline.
type GraphStoreOptions struct {
	SQLiteDriver string
	ReadOnly     bool
	BootstrapJob *GraphJobSeed
	// Internal lifecycle metadata is initialized in the same transaction as jobs.
	bootstrapMetadata func(graphSQLExecutor) error
}

// GraphJobSeed provides the initial jobs row when a brand-new GraphStore
// database is bootstrapped.
type GraphJobSeed struct {
	Status                contractv1.JobStatus
	PlannedTerminalStatus *contractv1.JobStatus
	InputDigest           string
	ConfigDigest          string
	SemanticConfigDigest  string
	StartedAt             *time.Time
	CompletedAt           *time.Time
	ReportErrorCode       *string
}

// GraphStorePaths contains every GraphStore-owned path inside a single Job dir.
type GraphStorePaths struct {
	JobRoot         string
	JobID           string
	JobDir          string
	Database        string
	BlobsDir        string
	LocksDir        string
	LockFile        string
	GraphTempDir    string
	SnapshotTempDir string
	MetaDir         string
	StateFile       string
}

// NewGraphStore builds a Job-bound store skeleton without opening SQLite.
func NewGraphStore(jobRoot, jobID string) (*GraphStore, error) {
	paths, err := ResolveGraphStorePaths(jobRoot, jobID)
	if err != nil {
		return nil, err
	}
	return &GraphStore{jobID: jobID, paths: paths}, nil
}

// OpenGraphStore opens or bootstraps the Job-bound SQLite database. Writable
// opens can create schema_info and jobs when a BootstrapJob seed is supplied
// for a brand-new database.
func OpenGraphStore(ctx context.Context, jobRoot, jobID string, opts GraphStoreOptions) (*GraphStore, error) {
	store, err := NewGraphStore(jobRoot, jobID)
	if err != nil {
		return nil, err
	}
	databaseExisted, err := graphPathExists(store.paths.Database)
	if err != nil {
		return nil, err
	}
	if opts.ReadOnly && opts.BootstrapJob != nil {
		return nil, storageSchemaError("bootstrap job seed is not allowed for read-only open", map[string]any{"job_id": jobID}, nil)
	}
	if !opts.ReadOnly && !databaseExisted && opts.BootstrapJob == nil {
		return nil, storageSchemaError("bootstrap job seed is required for a new graph database", map[string]any{"job_id": jobID}, nil)
	}
	if opts.ReadOnly {
		db, err := openSQLite(ctx, store.paths.Database, opts)
		if err != nil {
			return nil, err
		}
		if err := configureSQLiteConnection(ctx, db, true); err != nil {
			_ = db.Close()
			return nil, err
		}
		if err := ensureGraphStoreMetadata(ctx, db, store.paths.Database, store.jobID, nil, false); err != nil {
			_ = db.Close()
			return nil, err
		}
		store.db = db
		store.readOnly = true
		return store, nil
	}

	var lockFile *os.File
	var db *sql.DB
	if err := withGraphUmask(func() error {
		if err := EnsureGraphStoreDirs(store.paths); err != nil {
			return err
		}
		var initErr error
		lockFile, initErr = acquireGraphWriterLock(store.paths.LockFile)
		if initErr != nil {
			return initErr
		}
		if initErr = precreateRestrictedFile(store.paths.Database); initErr != nil {
			_ = releaseGraphWriterLock(lockFile)
			lockFile = nil
			return initErr
		}
		db, initErr = openSQLite(ctx, store.paths.Database, opts)
		if initErr != nil {
			_ = releaseGraphWriterLock(lockFile)
			lockFile = nil
			return initErr
		}
		if initErr = configureSQLiteConnection(ctx, db, false); initErr != nil {
			_ = db.Close()
			db = nil
			_ = releaseGraphWriterLock(lockFile)
			lockFile = nil
			return initErr
		}
		if initErr = ensureGraphStoreMetadata(ctx, db, store.paths.Database, store.jobID, opts.BootstrapJob, !databaseExisted && opts.BootstrapJob != nil, opts.bootstrapMetadata); initErr != nil {
			_ = db.Close()
			db = nil
			_ = releaseGraphWriterLock(lockFile)
			lockFile = nil
			return initErr
		}
		if databaseExisted {
			var version string
			if e := db.QueryRowContext(ctx, "SELECT schema_version FROM schema_info WHERE component=?", GraphSchemaComponent).Scan(&version); e != nil {
				return e
			}
			if version != GraphSchemaVersion {
				return storageSchemaError("legacy graph databases are read-only; create a new Job", nil, nil)
			}
		}
		if initErr = ensureGraphStoreWritable(ctx, db, store.jobID); initErr != nil {
			_ = db.Close()
			db = nil
			_ = releaseGraphWriterLock(lockFile)
			lockFile = nil
			return initErr
		}
		return nil
	}); err != nil {
		if db != nil {
			_ = db.Close()
		}
		if lockFile != nil {
			_ = releaseGraphWriterLock(lockFile)
		}
		return nil, err
	}
	store.db = db
	store.lock = lockFile
	store.readOnly = false
	return store, nil
}

func (s *GraphStore) JobID() string {
	if s == nil {
		return ""
	}
	return s.jobID
}

func (s *GraphStore) Paths() GraphStorePaths {
	if s == nil {
		return GraphStorePaths{}
	}
	return s.paths
}

func (s *GraphStore) ReadOnly() bool {
	return s != nil && s.readOnly
}

func (s *GraphStore) Close() error {
	if s == nil {
		return nil
	}
	db := s.db
	lock := s.lock
	s.db = nil
	s.lock = nil

	var errs []error
	if db != nil {
		if err := db.Close(); err != nil {
			errs = append(errs, storageIOError("close graph sqlite database", map[string]any{"job_id": s.jobID, "path": s.paths.Database}, err))
		}
	}
	if lock != nil {
		if err := releaseGraphWriterLock(lock); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

func (s *GraphStore) database() (*sql.DB, error) {
	if s == nil || s.db == nil {
		return nil, storageSchemaError("graph store is not open", nil, nil)
	}
	return s.db, nil
}

// ResolveGraphStorePaths derives all storage paths from <job-root>/<job-id> and
// rejects job IDs that would escape the configured root.
func ResolveGraphStorePaths(jobRoot, jobID string) (GraphStorePaths, error) {
	if strings.TrimSpace(jobRoot) == "" {
		return GraphStorePaths{}, storageIOError("job root is empty", nil, nil)
	}
	if err := validateJobIDPathComponent(jobID); err != nil {
		return GraphStorePaths{}, err
	}

	rootAbs, err := filepath.Abs(jobRoot)
	if err != nil {
		return GraphStorePaths{}, storageIOError("resolve graph job root", map[string]any{"path": jobRoot}, err)
	}
	jobDir := filepath.Join(rootAbs, jobID)
	inside, err := pathWithinRoot(rootAbs, jobDir)
	if err != nil {
		return GraphStorePaths{}, err
	}
	if !inside {
		return GraphStorePaths{}, storageIOError("graph job path escapes job root", map[string]any{"job_id": jobID, "root": rootAbs}, nil)
	}

	return GraphStorePaths{
		JobRoot:         rootAbs,
		JobID:           jobID,
		JobDir:          jobDir,
		Database:        filepath.Join(jobDir, GraphDBFilename),
		BlobsDir:        filepath.Join(jobDir, GraphBlobsDir),
		LocksDir:        filepath.Join(jobDir, GraphLocksDir),
		LockFile:        filepath.Join(jobDir, filepath.FromSlash(GraphLockPath)),
		GraphTempDir:    filepath.Join(jobDir, filepath.FromSlash(GraphTempGraphDir)),
		SnapshotTempDir: filepath.Join(jobDir, filepath.FromSlash(GraphTempSnapshotDir)),
		MetaDir:         filepath.Join(jobDir, GraphMetaDir),
		StateFile:       filepath.Join(jobDir, filepath.FromSlash(GraphStatePath)),
	}, nil
}

// EnsureGraphStoreDirs creates the directory subset owned by GraphStore with
// restricted permissions. umask and writer locking are completed in GSTO-04.
func EnsureGraphStoreDirs(paths GraphStorePaths) error {
	for _, dir := range []string{
		paths.JobDir,
		paths.BlobsDir,
		paths.LocksDir,
		paths.GraphTempDir,
		paths.SnapshotTempDir,
		paths.MetaDir,
	} {
		if err := EnsureRestrictedDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func EnsureRestrictedDir(path string) error {
	if path == "" {
		return storageIOError("restricted directory path is empty", nil, nil)
	}
	if err := os.MkdirAll(path, GraphDirectoryMode); err != nil {
		return storageIOError("create restricted directory", map[string]any{"path": path}, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return storageIOError("stat restricted directory", map[string]any{"path": path}, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return storageIOError("restricted path is not a directory", map[string]any{"path": path}, nil)
	}
	if info.Mode().Perm() != GraphDirectoryMode {
		if err := os.Chmod(path, GraphDirectoryMode); err != nil {
			return storageIOError("chmod restricted directory", map[string]any{"path": path}, err)
		}
	}
	return nil
}

func EnsureRestrictedFile(path string) error {
	if path == "" {
		return storageIOError("restricted file path is empty", nil, nil)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return storageIOError("stat restricted file", map[string]any{"path": path}, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return storageIOError("restricted path is not a regular file", map[string]any{"path": path}, nil)
	}
	if info.Mode().Perm() != GraphFileMode {
		if err := os.Chmod(path, GraphFileMode); err != nil {
			return storageIOError("chmod restricted file", map[string]any{"path": path}, err)
		}
	}
	return nil
}

func OpenRestrictedFile(path string, flag int) (*os.File, error) {
	if path == "" {
		return nil, storageIOError("restricted file path is empty", nil, nil)
	}
	file, err := os.OpenFile(path, flag, GraphFileMode)
	if err != nil {
		return nil, storageIOError("open restricted file", map[string]any{"path": path}, err)
	}
	if err := file.Chmod(GraphFileMode); err != nil {
		_ = file.Close()
		return nil, storageIOError("chmod restricted file", map[string]any{"path": path}, err)
	}
	return file, nil
}

func withGraphUmask(fn func() error) error {
	graphUmaskMu.Lock()
	defer graphUmaskMu.Unlock()
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	return fn()
}

func precreateRestrictedFile(path string) error {
	file, err := OpenRestrictedFile(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return storageIOError("close restricted file", map[string]any{"path": path}, err)
	}
	return nil
}

func acquireGraphWriterLock(path string) (*os.File, error) {
	if path == "" {
		return nil, storageIOError("graph lock path is empty", nil, nil)
	}
	if err := EnsureRestrictedDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	file, err := OpenRestrictedFile(path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, storageIOError("acquire graph writer lock", map[string]any{"path": path}, err)
	}
	return file, nil
}

func releaseGraphWriterLock(file *os.File) error {
	if file == nil {
		return nil
	}
	var errs []error
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		errs = append(errs, storageIOError("release graph writer lock", map[string]any{"path": file.Name()}, err))
	}
	if err := file.Close(); err != nil {
		errs = append(errs, storageIOError("close graph writer lock", map[string]any{"path": file.Name()}, err))
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

func configureSQLiteConnection(ctx context.Context, db *sql.DB, readOnly bool) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA trusted_schema = OFF",
		"PRAGMA busy_timeout = 5000",
	}
	if !readOnly {
		var journalMode string
		if err := db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&journalMode); err != nil {
			return storageIOError("enable sqlite WAL mode", nil, err)
		}
		if !strings.EqualFold(strings.TrimSpace(journalMode), "wal") {
			return storageIOError("enable sqlite WAL mode", map[string]any{"journal_mode": journalMode}, nil)
		}
		pragmas = append(pragmas, "PRAGMA synchronous = FULL")
	}
	for _, pragma := range pragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return storageIOError("apply sqlite pragma", map[string]any{"pragma": pragma}, err)
		}
	}
	return nil
}

type graphSchemaInfoRow struct {
	Component     string
	SchemaVersion string
	SchemaDigest  string
	CreatedAt     string
}

type graphJobRow struct {
	JobID                 string
	Status                string
	PlannedTerminalStatus sql.NullString
	InputDigest           string
	ConfigDigest          string
	SemanticConfigDigest  string
	StartedAt             sql.NullString
	CompletedAt           sql.NullString
	ReportErrorCode       sql.NullString
}

var (
	graphJobStatusSet = map[string]struct{}{
		string(contractv1.JobCreated):    {},
		string(contractv1.JobValidating): {},
		string(contractv1.JobReady):      {},
		string(contractv1.JobRunning):    {},
		string(contractv1.JobReporting):  {},
		string(contractv1.JobSucceeded):  {},
		string(contractv1.JobPartial):    {},
		string(contractv1.JobFailed):     {},
	}
	graphJobTerminalStatusSet = map[string]struct{}{
		string(contractv1.JobSucceeded): {},
		string(contractv1.JobPartial):   {},
		string(contractv1.JobFailed):    {},
	}
)

func graphPathExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		_ = info
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, storageIOError("stat graph path", map[string]any{"path": path}, err)
}

func ensureGraphStoreMetadata(ctx context.Context, db *sql.DB, databasePath, jobID string, seed *GraphJobSeed, bootstrap bool, initializers ...func(graphSQLExecutor) error) error {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil {
		return storageSchemaError("sqlite database handle is nil", nil, nil)
	}
	if databasePath == "" {
		return storageIOError("sqlite database path is empty", nil, nil)
	}
	if bootstrap {
		if seed == nil {
			return storageSchemaError("bootstrap job seed is required", map[string]any{"job_id": jobID}, nil)
		}
		if err := seed.validate(); err != nil {
			return err
		}
		return withSQLTransaction(ctx, db, nil, func(tx *sql.Tx) error {
			if err := createGraphStoreMetadataTables(ctx, tx); err != nil {
				return err
			}
			if err := insertGraphSchemaInfo(ctx, tx); err != nil {
				return err
			}
			if err := insertGraphJobRow(ctx, tx, jobID, *seed); err != nil {
				return err
			}
			for _, initialize := range initializers {
				if initialize != nil {
					if err := initialize(tx); err != nil {
						return err
					}
				}
			}
			return validateGraphStoreMetadataTx(ctx, tx, jobID, seed)
		})
	}
	return withSQLTransaction(ctx, db, &sql.TxOptions{ReadOnly: true}, func(tx *sql.Tx) error {
		return validateGraphStoreMetadataTx(ctx, tx, jobID, seed)
	})
}

func createGraphStoreMetadataTables(ctx context.Context, tx *sql.Tx) error {
	statements := append([]string{graphSchemaInfoDDL, graphJobsDDL}, graphDataSchemaDDL...)
	for _, stmt := range statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return storageIOError("create graph schema table", map[string]any{"statement": stmt}, err)
		}
	}
	return nil
}

func insertGraphSchemaInfo(ctx context.Context, tx *sql.Tx) error {
	createdAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_info(component, schema_version, schema_digest, created_at) VALUES (?, ?, ?, ?)`, GraphSchemaComponent, GraphSchemaVersion, GraphSchemaDigest, createdAt); err != nil {
		return storageIOError("insert graph schema_info row", map[string]any{"component": GraphSchemaComponent}, err)
	}
	return nil
}

func insertGraphJobRow(ctx context.Context, tx *sql.Tx, jobID string, seed GraphJobSeed) error {
	row, err := seed.toRow(jobID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jobs(job_id, status, planned_terminal_status, input_digest, config_digest, semantic_config_digest, started_at, completed_at, report_error_code) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, row.JobID, row.Status, row.PlannedTerminalStatus, row.InputDigest, row.ConfigDigest, row.SemanticConfigDigest, row.StartedAt, row.CompletedAt, row.ReportErrorCode); err != nil {
		return storageIOError("insert graph jobs row", map[string]any{"job_id": jobID}, err)
	}
	return nil
}

func validateGraphStoreMetadataTx(ctx context.Context, tx *sql.Tx, jobID string, seed *GraphJobSeed) error {
	schemaCount, err := countGraphSchemaInfoRows(ctx, tx)
	if err != nil {
		return err
	}
	if schemaCount != 1 {
		return storageSchemaError("schema_info must contain exactly one row", map[string]any{"row_count": schemaCount}, nil)
	}
	schemaRow, err := loadGraphSchemaInfoRow(ctx, tx)
	if err != nil {
		return err
	}
	if err := validateGraphSchemaInfoRow(schemaRow); err != nil {
		return err
	}

	jobCount, err := countGraphJobRows(ctx, tx)
	if err != nil {
		return err
	}
	if jobCount != 1 {
		return storageSchemaError("jobs must contain exactly one row", map[string]any{"row_count": jobCount}, nil)
	}
	jobRow, err := loadGraphJobRow(ctx, tx)
	if err != nil {
		return err
	}
	if err := validateGraphJobRow(jobRow, jobID); err != nil {
		return err
	}
	if seed != nil {
		if err := validateGraphJobRowAgainstSeed(jobRow, jobID, *seed); err != nil {
			return err
		}
	}
	if err := checkGraphForeignKeyIntegrity(ctx, tx); err != nil {
		return err
	}
	if err := checkGraphIntegrity(ctx, tx); err != nil {
		return err
	}
	return nil
}

func countGraphSchemaInfoRows(ctx context.Context, tx *sql.Tx) (int64, error) {
	var count int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_info").Scan(&count); err != nil {
		return 0, storageSchemaError("count schema_info rows", nil, err)
	}
	return count, nil
}

func countGraphJobRows(ctx context.Context, tx *sql.Tx) (int64, error) {
	var count int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs").Scan(&count); err != nil {
		return 0, storageSchemaError("count jobs rows", nil, err)
	}
	return count, nil
}

func loadGraphSchemaInfoRow(ctx context.Context, tx *sql.Tx) (graphSchemaInfoRow, error) {
	var row graphSchemaInfoRow
	if err := tx.QueryRowContext(ctx, "SELECT component, schema_version, schema_digest, created_at FROM schema_info LIMIT 1").Scan(&row.Component, &row.SchemaVersion, &row.SchemaDigest, &row.CreatedAt); err != nil {
		return graphSchemaInfoRow{}, storageSchemaError("read schema_info row", nil, err)
	}
	return row, nil
}

func loadGraphJobRow(ctx context.Context, tx *sql.Tx) (graphJobRow, error) {
	var row graphJobRow
	if err := tx.QueryRowContext(ctx, "SELECT job_id, status, planned_terminal_status, input_digest, config_digest, semantic_config_digest, started_at, completed_at, report_error_code FROM jobs LIMIT 1").Scan(&row.JobID, &row.Status, &row.PlannedTerminalStatus, &row.InputDigest, &row.ConfigDigest, &row.SemanticConfigDigest, &row.StartedAt, &row.CompletedAt, &row.ReportErrorCode); err != nil {
		return graphJobRow{}, storageSchemaError("read jobs row", nil, err)
	}
	return row, nil
}

func validateGraphSchemaInfoRow(row graphSchemaInfoRow) error {
	if row.Component != GraphSchemaComponent {
		return storageSchemaError("schema_info component mismatch", map[string]any{"component": row.Component, "expected": GraphSchemaComponent}, nil)
	}
	legacy := row.SchemaVersion == "graph-schema-v1" && row.SchemaDigest == "4ed3414849662be948061195fcb9848db5ed2e720cd556a28c8aa431dfcb4319"
	if row.SchemaVersion != GraphSchemaVersion && !legacy {
		return storageSchemaError("schema_info version mismatch", map[string]any{"schema_version": row.SchemaVersion, "expected": GraphSchemaVersion}, nil)
	}
	if row.SchemaDigest != GraphSchemaDigest && !legacy {
		return storageSchemaError("schema_info digest mismatch", map[string]any{"schema_digest": row.SchemaDigest, "expected": GraphSchemaDigest}, nil)
	}
	if err := parseGraphTimestamp(row.CreatedAt); err != nil {
		return storageSchemaError("schema_info created_at is invalid", map[string]any{"created_at": row.CreatedAt}, err)
	}
	return nil
}

func validateGraphJobRow(row graphJobRow, jobID string) error {
	if row.JobID != jobID {
		return storageSchemaError("jobs job_id mismatch", map[string]any{"job_id": row.JobID, "expected": jobID}, nil)
	}
	if _, ok := graphJobStatusSet[row.Status]; !ok {
		return storageSchemaError("jobs status is invalid", map[string]any{"status": row.Status}, nil)
	}
	if row.PlannedTerminalStatus.Valid {
		if _, ok := graphJobTerminalStatusSet[row.PlannedTerminalStatus.String]; !ok {
			return storageSchemaError("jobs planned_terminal_status is invalid", map[string]any{"planned_terminal_status": row.PlannedTerminalStatus.String}, nil)
		}
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "input_digest", value: row.InputDigest},
		{name: "config_digest", value: row.ConfigDigest},
		{name: "semantic_config_digest", value: row.SemanticConfigDigest},
	} {
		if len(field.value) != 64 {
			return storageSchemaError("jobs digest length is invalid", map[string]any{"field": field.name, "digest": field.value}, nil)
		}
	}
	if row.StartedAt.Valid {
		if err := parseGraphTimestamp(row.StartedAt.String); err != nil {
			return storageSchemaError("jobs started_at is invalid", map[string]any{"started_at": row.StartedAt.String}, err)
		}
	}
	if row.CompletedAt.Valid {
		if err := parseGraphTimestamp(row.CompletedAt.String); err != nil {
			return storageSchemaError("jobs completed_at is invalid", map[string]any{"completed_at": row.CompletedAt.String}, err)
		}
	}
	return nil
}

func validateGraphJobRowAgainstSeed(row graphJobRow, jobID string, seed GraphJobSeed) error {
	expected, err := seed.toRow(jobID)
	if err != nil {
		return err
	}
	if row != expected {
		return storageSchemaError("jobs row does not match bootstrap seed", map[string]any{"job_id": jobID}, nil)
	}
	return nil
}

func parseGraphTimestamp(value string) error {
	if value == "" {
		return storageSchemaError("timestamp is empty", nil, nil)
	}
	if _, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, value); err == nil {
		return nil
	}
	return storageSchemaError("timestamp is not RFC3339", map[string]any{"timestamp": value}, nil)
}

func checkGraphForeignKeyIntegrity(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return storageSchemaError("run sqlite foreign_key_check", nil, err)
	}
	defer rows.Close()
	if rows.Next() {
		var tableName string
		var rowID sql.NullInt64
		var parentTable sql.NullString
		var fkID sql.NullInt64
		if err := rows.Scan(&tableName, &rowID, &parentTable, &fkID); err != nil {
			return storageSchemaError("read sqlite foreign_key_check result", nil, err)
		}
		return storageSchemaError("sqlite foreign key check failed", map[string]any{"table": tableName, "rowid": rowID.Int64, "parent": parentTable.String, "fkid": fkID.Int64}, nil)
	}
	if err := rows.Err(); err != nil {
		return storageSchemaError("iterate sqlite foreign_key_check", nil, err)
	}
	return nil
}

func checkGraphIntegrity(ctx context.Context, tx *sql.Tx) error {
	var result string
	if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return storageSchemaError("run sqlite integrity_check", nil, err)
	}
	if !strings.EqualFold(strings.TrimSpace(result), "ok") {
		return storageSchemaError("sqlite integrity check failed", map[string]any{"result": result}, nil)
	}
	return nil
}

func (seed GraphJobSeed) validate() error {
	if _, ok := graphJobStatusSet[string(seed.Status)]; !ok {
		return storageSchemaError("bootstrap job status is invalid", map[string]any{"status": seed.Status}, nil)
	}
	if seed.PlannedTerminalStatus != nil {
		if _, ok := graphJobTerminalStatusSet[string(*seed.PlannedTerminalStatus)]; !ok {
			return storageSchemaError("bootstrap planned terminal status is invalid", map[string]any{"planned_terminal_status": *seed.PlannedTerminalStatus}, nil)
		}
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "input_digest", value: seed.InputDigest},
		{name: "config_digest", value: seed.ConfigDigest},
		{name: "semantic_config_digest", value: seed.SemanticConfigDigest},
	} {
		if len(field.value) != 64 {
			return storageSchemaError("bootstrap job digest length is invalid", map[string]any{"field": field.name, "digest": field.value}, nil)
		}
	}
	return nil
}

func (seed GraphJobSeed) toRow(jobID string) (graphJobRow, error) {
	if err := seed.validate(); err != nil {
		return graphJobRow{}, err
	}
	row := graphJobRow{
		JobID:                jobID,
		Status:               string(seed.Status),
		InputDigest:          seed.InputDigest,
		ConfigDigest:         seed.ConfigDigest,
		SemanticConfigDigest: seed.SemanticConfigDigest,
	}
	if seed.PlannedTerminalStatus != nil {
		row.PlannedTerminalStatus = sql.NullString{String: string(*seed.PlannedTerminalStatus), Valid: true}
	}
	if seed.StartedAt != nil && !seed.StartedAt.IsZero() {
		row.StartedAt = sql.NullString{String: seed.StartedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	if seed.CompletedAt != nil && !seed.CompletedAt.IsZero() {
		row.CompletedAt = sql.NullString{String: seed.CompletedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	if seed.ReportErrorCode != nil {
		row.ReportErrorCode = sql.NullString{String: *seed.ReportErrorCode, Valid: true}
	}
	return row, nil
}

// RelationIdentity is the relation idempotency key used by GraphStore writes.
// relation_id remains the persisted record primary key carried by MutationBatch.
type RelationIdentity struct {
	Type        string `json:"type"`
	FromNode    string `json:"from"`
	ToNode      string `json:"to"`
	RelationKey string `json:"relation_key"`
}

// RelationIdentityFrom extracts the GSTO-01 idempotency key. It intentionally
// excludes relation_id, producer, producer_version, and properties.
func RelationIdentityFrom(relation Relation) RelationIdentity {
	return RelationIdentity{
		Type:        relation.Type,
		FromNode:    relation.FromNode,
		ToNode:      relation.ToNode,
		RelationKey: relation.RelationKey,
	}
}

// ValidateRelationRecordIdentity validates the split between relation_id and
// the relation idempotency key before a MutationBatch relation can be applied.
// It does not derive or rewrite the relation_id supplied by the batch.
func ValidateRelationRecordIdentity(relation Relation) error {
	if err := RelationIdentityFrom(relation).Validate(); err != nil {
		return err
	}
	if relation.JobID == "" {
		return storageSchemaError("relation job_id is empty", map[string]any{"relation_id": relation.ID}, nil)
	}
	if !relationIDPattern.MatchString(relation.ID) {
		return storageSchemaError("relation_id must be a relation record id", map[string]any{"relation_id": relation.ID}, nil)
	}
	if relation.ID == relation.RelationKey {
		return storageSchemaError("relation_id must not reuse relation_key", map[string]any{"relation_id": relation.ID}, nil)
	}
	return nil
}

func (identity RelationIdentity) Validate() error {
	missing := make([]string, 0, 4)
	if identity.Type == "" {
		missing = append(missing, "type")
	}
	if identity.FromNode == "" {
		missing = append(missing, "from")
	}
	if identity.ToNode == "" {
		missing = append(missing, "to")
	}
	if identity.RelationKey == "" {
		missing = append(missing, "relation_key")
	}
	if len(missing) > 0 {
		return storageSchemaError("relation identity is incomplete", map[string]any{"missing": missing}, nil)
	}
	return nil
}

// NodeQueryPlan is the read-side SQL plan for nodes. DisplaySubjectIDs carries
// NodeQuery.SubjectIDs forward for caller context only; it is never a physical
// SQL filter because the v1 nodes table has no subject column or index.
type NodeQueryPlan struct {
	SQL               string
	Args              []any
	DisplaySubjectIDs []string
}

// BuildNodeQueryPlan creates the current-state node query plan supported by
// the versioned graph schema. SubjectIDs are preserved for display
// context, but intentionally excluded from SQL and Args.
func BuildNodeQueryPlan(jobID string, query NodeQuery, page PageRequest) (NodeQueryPlan, error) {
	if jobID == "" {
		return NodeQueryPlan{}, storageSchemaError("node query job_id is empty", nil, nil)
	}
	queryLimit, err := normalizePageLimit(page)
	if err != nil {
		return NodeQueryPlan{}, err
	}

	types, err := normalizedFilterValues("type", query.Types)
	if err != nil {
		return NodeQueryPlan{}, err
	}

	where := []string{cursorJobPredicate(len(types) == 0 && query.Producer == "")}
	args := []any{jobID}
	if len(types) > 0 {
		where = append(where, fmt.Sprintf("type IN (%s)", placeholders(len(types))))
		for _, typ := range types {
			args = append(args, typ)
		}
	}
	if query.Producer != "" {
		where = append(where, "producer = ?")
		args = append(args, query.Producer)
	}
	if page.AfterID != "" {
		where = append(where, "node_id > ?")
		args = append(args, page.AfterID)
	}
	// Fetch one look-ahead row so the reader can produce an exclusive cursor
	// without issuing a second query.
	args = append(args, queryLimit+1)

	sql := "SELECT node_id, job_id, type, canonical_key, properties_json, producer, producer_version FROM nodes WHERE " + strings.Join(where, " AND ") + " ORDER BY node_id LIMIT ?"
	return NodeQueryPlan{SQL: sql, Args: args, DisplaySubjectIDs: copyStrings(query.SubjectIDs)}, nil
}

// cursorJobPredicate keeps whole-graph pages on the ID index. A bare job_id
// predicate makes SQLite pick a job-prefix index and sort the entire graph per
// page. job_id is STRICT TEXT, so the cast preserves the same scope predicate.
// Filtered queries still use the existing job-prefix indexes.
func cursorJobPredicate(wholeGraph bool) string {
	if wholeGraph {
		return "CAST(job_id AS TEXT) = ?"
	}
	return "job_id = ?"
}

// NodeSubjectIDsPhysicalFilterSupported reports the GSTO-02 storage boundary.
func NodeSubjectIDsPhysicalFilterSupported() bool {
	return false
}

func normalizePageLimit(page PageRequest) (int, error) {
	if page.Limit == 0 || page.Limit > maxPageLimit {
		return 0, storageSchemaError("query limit is outside supported bounds", map[string]any{"limit": page.Limit}, nil)
	}
	return int(page.Limit), nil
}

func finishPage[T any](items []T, limit uint32, idOf func(T) string) Page[T] {
	if len(items) == 0 {
		return Page[T]{Items: []T{}}
	}
	if limit == 0 || uint32(len(items)) <= limit {
		return Page[T]{Items: append([]T(nil), items...)}
	}
	visible := append([]T(nil), items[:limit]...)
	return Page[T]{Items: visible, NextAfterID: idOf(visible[len(visible)-1])}
}

func withSQLTransaction(ctx context.Context, db *sql.DB, opts *sql.TxOptions, fn func(*sql.Tx) error) (err error) {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil {
		return storageSchemaError("sqlite database handle is nil", nil, nil)
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return storageIOError("begin sqlite transaction", nil, err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return storageIOError("commit sqlite transaction", nil, err)
	}
	return nil
}

func openSQLite(ctx context.Context, databasePath string, opts GraphStoreOptions) (*sql.DB, error) {
	if ctx == nil {
		return nil, storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if databasePath == "" {
		return nil, storageIOError("sqlite database path is empty", nil, nil)
	}
	driver := opts.SQLiteDriver
	if driver == "" {
		driver = defaultSQLiteDriver
	}
	db, err := sql.Open(driver, sqliteFileDSN(databasePath, opts.ReadOnly))
	if err != nil {
		return nil, storageIOError("open sqlite database", map[string]any{"path": databasePath, "driver": driver}, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, storageIOError("ping sqlite database", map[string]any{"path": databasePath, "driver": driver}, err)
	}
	return db, nil
}

func sqliteFileDSN(databasePath string, readOnly bool) string {
	mode := "rwc"
	if readOnly {
		mode = "ro"
	}
	u := url.URL{Scheme: "file", Path: databasePath}
	q := u.Query()
	q.Set("mode", mode)
	u.RawQuery = q.Encode()
	return u.String()
}

func validateJobIDPathComponent(jobID string) error {
	if jobID == "" {
		return storageSchemaError("job_id is empty", nil, nil)
	}
	if filepath.IsAbs(jobID) || jobID == "." || jobID == ".." || strings.ContainsAny(jobID, `/\`) {
		return storageSchemaError("job_id is not a safe path component", map[string]any{"job_id": jobID}, nil)
	}
	return nil
}

func pathWithinRoot(root, target string) (bool, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false, storageIOError("compare graph path with job root", map[string]any{"root": root, "target": target}, err)
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

func normalizedFilterValues(name string, values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			return nil, storageSchemaError("query filter value is empty", map[string]any{"filter": name}, nil)
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimRight(strings.Repeat("?,", n), ",")
}

func copyStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

func storageSchemaError(message string, details map[string]any, cause error) error {
	return storageError(common.ErrorStoreSchemaInvalid, message, details, cause)
}

func storageReferenceError(message string, details map[string]any, cause error) error {
	return storageError(common.ErrorStoreReferenceInvalid, message, details, cause)
}

func storageConflictError(message string, details map[string]any, cause error) error {
	return storageError(common.ErrorStoreIDConflict, message, details, cause)
}

func storageIOError(message string, details map[string]any, cause error) error {
	return storageError(common.ErrorStoreIO, message, details, cause)
}

func storageError(code any, message string, details map[string]any, cause error) error {
	switch typed := code.(type) {
	case common.ErrorCode:
		return common.NewError(typed, message, details, cause)
	default:
		return common.NewError(common.ErrorStoreSchemaInvalid, "unknown storage error code", map[string]any{"code": fmt.Sprint(code)}, cause)
	}
}
