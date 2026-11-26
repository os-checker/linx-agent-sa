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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

const (
	blobShardLength  = 2
	GraphTempBlobDir = "tmp/blob"
)

var blobIDPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// BlobStore uses the range/stat storage facade while the runtime BlobReader
// remains a narrower compatibility interface. BlobRange and BlobStat come
// from internal/contract/v1 rather than being redefined in storage.
var _ interface {
	Open(context.Context, string, BlobRange) (io.ReadCloser, error)
	Stat(context.Context, string) (BlobStat, error)
} = (*BlobStore)(nil)

// BlobStore owns the Job-scoped content-addressed blob directory. It stores
// immutable bytes only and never exposes host paths or writable handles to
// callers.
type BlobStore struct {
	jobID    string
	paths    GraphStorePaths
	tempDir  string
	readOnly bool
	mu       sync.Mutex
}

// BlobStoreOptions controls whether the store can publish new blobs.
type BlobStoreOptions struct {
	ReadOnly bool
}

// NewBlobStore resolves the Job-owned blob layout and creates the required
// directories when opened writable.
func NewBlobStore(jobRoot, jobID string, opts BlobStoreOptions) (*BlobStore, error) {
	paths, err := ResolveGraphStorePaths(jobRoot, jobID)
	if err != nil {
		return nil, err
	}
	store := &BlobStore{
		jobID:    jobID,
		paths:    paths,
		tempDir:  filepath.Join(paths.JobDir, filepath.FromSlash(GraphTempBlobDir)),
		readOnly: opts.ReadOnly,
	}
	if opts.ReadOnly {
		if err := ensureBlobReadOnlyLayout(paths); err != nil {
			return nil, err
		}
		return store, nil
	}
	if err := withGraphUmask(func() error {
		if err := ensureBlobDirectory(paths.JobDir, true); err != nil {
			return err
		}
		if err := ensureBlobDirectory(paths.BlobsDir, true); err != nil {
			return err
		}
		return EnsureRestrictedDir(store.tempDir)
	}); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *BlobStore) JobID() string {
	if s == nil {
		return ""
	}
	return s.jobID
}

func (s *BlobStore) ReadOnly() bool {
	return s != nil && s.readOnly
}

// ReopenReadOnly switches the BlobStore to read-only. Already published blobs
// remain readable, and subsequent Put calls fail.
func (s *BlobStore) ReopenReadOnly() error {
	if s == nil {
		return storageSchemaError("blob store is nil", nil, nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readOnly = true
	return nil
}

// Put streams content into a restricted temporary file, computes its SHA-256
// digest, and atomically publishes it under blobs/<prefix>/<digest>.
func (s *BlobStore) Put(ctx context.Context, r io.Reader) (string, error) {
	if ctx == nil {
		return "", storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil {
		return "", storageSchemaError("blob store is nil", nil, nil)
	}
	if r == nil {
		return "", storageSchemaError("blob reader is nil", map[string]any{"job_id": s.jobID}, nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return "", storageSchemaError("blob store is read-only", map[string]any{"job_id": s.jobID}, nil)
	}

	var id string
	err := withGraphUmask(func() error {
		if err := ensureBlobDirectory(s.paths.JobDir, true); err != nil {
			return err
		}
		if err := ensureBlobDirectory(s.paths.BlobsDir, true); err != nil {
			return err
		}
		if err := ensureBlobDirectory(s.tempDir, true); err != nil {
			return err
		}

		tmp, err := createBlobTempFile(s.tempDir)
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		if err := cleanup.Track(ctx, tmpPath, "blob", s.jobID); err != nil {
			_ = tmp.Close()
			cleanup.Dispose(ctx, tmpPath)
			return err
		}
		removeTemp := true
		defer func() {
			if removeTemp {
				cleanup.Dispose(ctx, tmpPath)
			}
		}()

		hash := sha256.New()
		written, err := copyContext(ctx, io.MultiWriter(tmp, hash), r)
		if err != nil {
			_ = tmp.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return storageIOError("write blob temporary file", map[string]any{"job_id": s.jobID}, err)
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return storageIOError("fsync blob temporary file", map[string]any{"job_id": s.jobID}, err)
		}
		if err := tmp.Close(); err != nil {
			return storageIOError("close blob temporary file", map[string]any{"job_id": s.jobID}, err)
		}

		id = hex.EncodeToString(hash.Sum(nil))
		finalPath, err := s.pathForBlob(id)
		if err != nil {
			return err
		}
		if err := ensureBlobShardDir(filepath.Dir(finalPath), true); err != nil {
			return err
		}

		if exists, err := blobPathExists(finalPath); err != nil {
			return err
		} else if exists {
			if err := verifyExistingBlob(ctx, finalPath, id, written); err != nil {
				return err
			}
			return nil
		}

		if err := os.Link(tmpPath, finalPath); err != nil {
			if errors.Is(err, os.ErrExist) {
				if verifyErr := verifyExistingBlob(ctx, finalPath, id, written); verifyErr != nil {
					return verifyErr
				}
				return nil
			}
			return storageIOError("publish blob file", map[string]any{"job_id": s.jobID, "blob_id": id}, err)
		}
		if err := EnsureRestrictedFile(finalPath); err != nil {
			return err
		}
		if err := fsyncDir(filepath.Dir(finalPath)); err != nil {
			return err
		}
		cleanup.Dispose(ctx, tmpPath)
		removeTemp = false
		if err := fsyncDir(s.tempDir); err != nil {
			cleanup.Warn(ctx, "cleanup", "blob", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// Open returns a bounded read-only stream for the requested blob range.
func (s *BlobStore) Open(ctx context.Context, blobID string, blobRange BlobRange) (io.ReadCloser, error) {
	if ctx == nil {
		return nil, storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stat, path, err := s.statPath(ctx, blobID)
	if err != nil {
		return nil, err
	}
	if err := validateBlobRange(blobRange, stat.Size); err != nil {
		return nil, err
	}
	file, err := openBlobReadOnlyNoFollow(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, storageIOError("stat open blob file", map[string]any{"job_id": s.jobID, "blob_id": blobID}, err)
	}
	if !info.Mode().IsRegular() || info.Size() != stat.Size {
		_ = file.Close()
		return nil, storageSchemaError("blob changed while opening", map[string]any{"job_id": s.jobID, "blob_id": blobID}, nil)
	}
	if _, err := file.Seek(blobRange.Offset, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, storageIOError("seek blob file", map[string]any{"job_id": s.jobID, "blob_id": blobID}, err)
	}
	return &boundedBlobReader{file: file, remaining: blobRange.Length}, nil
}

// Stat validates and returns immutable metadata for a published blob.
func (s *BlobStore) Stat(ctx context.Context, blobID string) (BlobStat, error) {
	stat, _, err := s.statPath(ctx, blobID)
	if err != nil {
		return BlobStat{}, err
	}
	return stat, nil
}

func (s *BlobStore) statPath(ctx context.Context, blobID string) (BlobStat, string, error) {
	if ctx == nil {
		return BlobStat{}, "", storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return BlobStat{}, "", err
	}
	if s == nil {
		return BlobStat{}, "", storageSchemaError("blob store is nil", nil, nil)
	}
	path, err := s.pathForBlob(blobID)
	if err != nil {
		return BlobStat{}, "", err
	}
	file, err := openBlobReadOnlyNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		return BlobStat{}, "", storageReferenceError("blob does not exist in job", map[string]any{"job_id": s.jobID, "blob_id": blobID}, err)
	}
	if err != nil {
		return BlobStat{}, "", err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return BlobStat{}, "", storageIOError("stat blob file", map[string]any{"job_id": s.jobID, "blob_id": blobID}, err)
	}
	if !info.Mode().IsRegular() {
		return BlobStat{}, "", storageSchemaError("blob path is not a regular file", map[string]any{"job_id": s.jobID, "blob_id": blobID}, nil)
	}
	if info.Mode().Perm() != GraphFileMode || info.Mode()&0o111 != 0 {
		return BlobStat{}, "", storageSchemaError("blob file mode is invalid", map[string]any{"job_id": s.jobID, "blob_id": blobID, "mode": info.Mode().Perm()}, nil)
	}
	digest, err := digestOpenFile(ctx, file)
	if err != nil {
		return BlobStat{}, "", err
	}
	if digest != blobID {
		return BlobStat{}, "", storageSchemaError("blob digest does not match content", map[string]any{"job_id": s.jobID, "blob_id": blobID, "digest": digest}, nil)
	}
	return BlobStat{ID: blobID, Size: info.Size(), Digest: blobID}, path, nil
}

func (s *BlobStore) pathForBlob(blobID string) (string, error) {
	if s == nil {
		return "", storageSchemaError("blob store is nil", nil, nil)
	}
	if err := validateBlobID(blobID); err != nil {
		return "", err
	}
	path := filepath.Join(s.paths.BlobsDir, blobID[:blobShardLength], blobID)
	inside, err := pathWithinRoot(s.paths.BlobsDir, path)
	if err != nil {
		return "", err
	}
	if !inside {
		return "", storageReferenceError("blob path escapes job blob root", map[string]any{"job_id": s.jobID, "blob_id": blobID}, nil)
	}
	return path, nil
}

func validateBlobID(blobID string) error {
	if !blobIDPattern.MatchString(blobID) {
		return storageReferenceError("blob id is invalid", map[string]any{"blob_id": blobID}, nil)
	}
	if blobID != strings.ToLower(blobID) {
		return storageReferenceError("blob id must be lowercase hex", map[string]any{"blob_id": blobID}, nil)
	}
	return nil
}

func validateBlobRange(blobRange BlobRange, size int64) error {
	if blobRange.Offset < 0 {
		return storageReferenceError("blob range offset is negative", map[string]any{"offset": blobRange.Offset}, nil)
	}
	if blobRange.Length < 0 {
		return storageReferenceError("blob range length is negative", map[string]any{"length": blobRange.Length}, nil)
	}
	if blobRange.Offset > size {
		return storageReferenceError("blob range offset exceeds size", map[string]any{"offset": blobRange.Offset, "size": size}, nil)
	}
	if blobRange.Length > size-blobRange.Offset {
		return storageReferenceError("blob range exceeds size", map[string]any{"offset": blobRange.Offset, "length": blobRange.Length, "size": size}, nil)
	}
	return nil
}

func ensureBlobReadOnlyLayout(paths GraphStorePaths) error {
	if err := ensureBlobDirectory(paths.JobDir, false); err != nil {
		return err
	}
	return ensureBlobDirectory(paths.BlobsDir, false)
}

// ensureBlobDirectory validates a directory without ever accepting a symlink.
// Writable opens may repair its mode; read-only opens only validate it.
func ensureBlobDirectory(path string, create bool) error {
	if path == "" {
		return storageIOError("blob directory path is empty", nil, nil)
	}
	if create {
		if err := os.MkdirAll(path, GraphDirectoryMode); err != nil {
			return storageIOError("create blob directory", map[string]any{"path": path}, err)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storageReferenceError("blob directory does not exist", map[string]any{"path": path}, err)
		}
		return storageIOError("stat blob directory", map[string]any{"path": path}, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return storageReferenceError("blob path is not a directory", map[string]any{"path": path}, nil)
	}
	if info.Mode().Perm() != GraphDirectoryMode {
		if !create {
			return storageSchemaError("blob directory mode is invalid", map[string]any{"path": path, "mode": info.Mode().Perm()}, nil)
		}
		if err := os.Chmod(path, GraphDirectoryMode); err != nil {
			return storageIOError("chmod blob directory", map[string]any{"path": path}, err)
		}
	}
	return nil
}

func ensureBlobShardDir(path string, create bool) error {
	return ensureBlobDirectory(path, create)
}

// validateBlobParentDirs checks the shard, blobs, and job directories before
// a path is opened. Checking every parent prevents a symlinked directory from
// redirecting a valid digest outside the Job-owned tree.
func validateBlobParentDirs(path string) error {
	parent := filepath.Dir(path)
	for i := 0; i < 3; i++ {
		info, err := os.Lstat(parent)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return storageReferenceError("blob parent directory does not exist", map[string]any{"path": parent}, err)
			}
			return storageIOError("stat blob parent directory", map[string]any{"path": parent}, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return storageReferenceError("blob parent path is not a directory", map[string]any{"path": parent}, nil)
		}
		parent = filepath.Dir(parent)
	}
	return nil
}

func createBlobTempFile(tempDir string) (*os.File, error) {
	pattern := fmt.Sprintf(".blob-%d-*", os.Getpid())
	file, err := os.CreateTemp(tempDir, pattern)
	if err != nil {
		return nil, storageIOError("create blob temporary file", map[string]any{"path": tempDir}, err)
	}
	if err := file.Chmod(GraphFileMode); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, storageIOError("chmod blob temporary file", nil, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, storageIOError("stat blob temporary file", nil, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != GraphFileMode {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, storageIOError("blob temporary file is not restricted", nil, nil)
	}
	return file, nil
}

func blobPathExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, storageSchemaError("blob path is not a regular file", map[string]any{"path": path}, nil)
		}
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, storageIOError("stat blob path", map[string]any{"path": path}, err)
}

func verifyExistingBlob(ctx context.Context, path, blobID string, expectedSize int64) error {
	file, err := openBlobReadOnlyNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		return storageReferenceError("existing blob disappeared", map[string]any{"blob_id": blobID}, err)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return storageIOError("stat existing blob", map[string]any{"blob_id": blobID}, err)
	}
	if !info.Mode().IsRegular() || info.Size() != expectedSize {
		return storageConflictError("existing blob metadata conflicts with digest", map[string]any{"blob_id": blobID}, nil)
	}
	if info.Mode().Perm() != GraphFileMode || info.Mode()&0o111 != 0 {
		return storageSchemaError("existing blob file mode is invalid", map[string]any{"blob_id": blobID, "mode": info.Mode().Perm()}, nil)
	}
	digest, err := digestOpenFile(ctx, file)
	if err != nil {
		return err
	}
	if digest != blobID {
		return storageConflictError("existing blob content conflicts with digest", map[string]any{"blob_id": blobID, "digest": digest}, nil)
	}
	return nil
}

func openBlobReadOnlyNoFollow(path string) (*os.File, error) {
	if err := validateBlobParentDirs(path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, storageReferenceError("blob path is a symlink", map[string]any{"path": path}, err)
		}
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, storageIOError("open blob file", map[string]any{"path": path}, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func digestOpenFile(ctx context.Context, file *os.File) (string, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", storageIOError("seek blob for digest", nil, err)
	}
	hash := sha256.New()
	if _, err := copyContext(ctx, hash, file); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", storageIOError("digest blob content", nil, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", storageIOError("rewind blob after digest", nil, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func copyContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	var written int64
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			m, writeErr := dst.Write(buf[:n])
			written += int64(m)
			if writeErr != nil {
				return written, writeErr
			}
			if m != n {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return written, nil
			}
			return written, readErr
		}
	}
}

func fsyncDir(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return storageIOError("open directory for fsync", map[string]any{"path": path}, err)
	}
	defer syscall.Close(fd)
	if err := syscall.Fsync(fd); err != nil {
		return storageIOError("fsync directory", map[string]any{"path": path}, err)
	}
	return nil
}

type boundedBlobReader struct {
	file      *os.File
	remaining int64
}

func (r *boundedBlobReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:int(r.remaining)]
	}
	n, err := r.file.Read(p)
	r.remaining -= int64(n)
	if err != nil {
		return n, err
	}
	if r.remaining == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (r *boundedBlobReader) Close() error {
	return r.file.Close()
}
