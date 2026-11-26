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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
)

const stagingPrefix = "input-job-"

// JobStaging owns exactly one 0700 temporary directory below an application
// supplied staging parent. It never removes the parent or a sibling directory.
type JobStaging struct {
	mu        sync.Mutex
	parent    string
	root      string
	prefix    string
	parentDev uint64
	parentIno uint64
	rootDev   uint64
	rootIno   uint64
	cleaned   bool
}

type StagedFile struct {
	Path   ArchivePath
	Digest string
	Size   int64

	owner *JobStaging
	path  string
}

type StagedBlob struct {
	ID     string
	Digest string
	Size   int64
}

func CreateJobStaging(parent, jobID string) (*JobStaging, error) {
	return CreateJobStagingContext(context.Background(), parent, jobID)
}

func CreateJobStagingContext(ctx context.Context, parent, jobID string) (*JobStaging, error) {
	if strings.TrimSpace(jobID) == "" || strings.ContainsRune(jobID, '\x00') {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"job ID is required for staging",
			nil,
		)
	}
	base, err := filepath.Abs(parent)
	if err != nil {
		return nil, fmt.Errorf("resolve staging parent: %w", err)
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, fmt.Errorf("create staging parent: %w", err)
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return nil, fmt.Errorf("resolve staging parent symlinks: %w", err)
	}
	info, err := os.Stat(base)
	if err != nil {
		return nil, fmt.Errorf("stat staging parent: %w", err)
	}
	if !info.IsDir() {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staging parent must be a directory",
			nil,
		)
	}
	parentStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staging parent does not expose filesystem identity",
			nil,
		)
	}

	sum := sha256.Sum256([]byte(jobID))
	prefix := stagingPrefix + hex.EncodeToString(sum[:8]) + "-"
	root, err := cleanup.MkdirTemp(ctx, base, prefix, "input", jobID)
	if err != nil {
		return nil, fmt.Errorf("create job staging directory: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.Remove(root)
		return nil, fmt.Errorf("set job staging permissions: %w", err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		_ = os.Remove(root)
		return nil, fmt.Errorf("stat job staging directory: %w", err)
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		_ = os.Remove(root)
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"job staging directory does not expose filesystem identity",
			nil,
		)
	}
	return &JobStaging{
		parent:    base,
		root:      root,
		prefix:    prefix,
		parentDev: uint64(parentStat.Dev),
		parentIno: uint64(parentStat.Ino),
		rootDev:   uint64(rootStat.Dev),
		rootIno:   uint64(rootStat.Ino),
	}, nil
}

func (s *JobStaging) Root() string {
	if s == nil {
		return ""
	}
	return s.root
}

// WriteFile stores exactly expectedSize bytes in the job-owned staging area.
// Callers must reserve the entry in ExpansionPolicy before invoking it.
func (s *JobStaging) WriteFile(ctx context.Context, path ArchivePath, source io.Reader, expectedSize, maxFileBytes int64) (StagedFile, error) {
	if err := ctx.Err(); err != nil {
		return StagedFile{}, err
	}
	if source == nil {
		return StagedFile{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive entry reader is required",
			nil,
		)
	}
	if expectedSize < 0 || maxFileBytes <= 0 || expectedSize > maxFileBytes {
		return StagedFile{}, quotaError("archive entry exceeds maximum file size")
	}
	normalized, err := NormalizeArchivePath(path.Normalized)
	if err != nil || normalized.Normalized != path.Normalized {
		return StagedFile{}, archivePathError("staged archive path is not normalized")
	}
	source = &contextReader{ctx: ctx, reader: source}

	file, target, err := s.createRegularFile(normalized)
	if err != nil {
		return StagedFile{}, err
	}
	removeTarget := true
	defer func() {
		if removeTarget {
			_ = file.Close()
			_ = os.Remove(target)
		}
	}()

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(source, expectedSize))
	if copyErr != nil {
		return StagedFile{}, fmt.Errorf("write staged archive entry: %w", copyErr)
	}
	if written != expectedSize {
		return StagedFile{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive entry payload size does not match header",
			nil,
		)
	}
	var extra [1]byte
	n, readErr := source.Read(extra[:])
	if n != 0 {
		return StagedFile{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive entry payload exceeds header size",
			nil,
		)
	}
	if readErr != io.EOF {
		if readErr == nil {
			return StagedFile{}, fmt.Errorf("verify staged archive entry: %w", io.ErrNoProgress)
		}
		return StagedFile{}, fmt.Errorf("verify staged archive entry: %w", readErr)
	}
	if err := file.Sync(); err != nil {
		return StagedFile{}, fmt.Errorf("sync staged archive entry: %w", err)
	}
	if err := file.Close(); err != nil {
		return StagedFile{}, fmt.Errorf("close staged archive entry: %w", err)
	}
	removeTarget = false
	return StagedFile{
		Path:   normalized,
		Digest: hex.EncodeToString(hasher.Sum(nil)),
		Size:   written,
		owner:  s,
		path:   target,
	}, nil
}

// StageBlob writes a verified staged file to the BlobStager, then reads it
// back through BlobReader so the blob identity cannot be trusted blindly.
func (s *JobStaging) StageBlob(ctx context.Context, stager contract.BlobStager, blobs contract.BlobReader, staged StagedFile) (StagedBlob, error) {
	if err := ctx.Err(); err != nil {
		return StagedBlob{}, err
	}
	if stager == nil || blobs == nil {
		return StagedBlob{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"blob stager and blob reader are required",
			nil,
		)
	}
	if staged.owner != s {
		return StagedBlob{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged file does not belong to this job staging directory",
			nil,
		)
	}
	file, err := s.openStagedFile(staged)
	if err != nil {
		return StagedBlob{}, err
	}
	defer file.Close()

	reader := &exactReader{ctx: ctx, reader: file, remaining: staged.Size}
	id, err := stager.Put(ctx, reader)
	if err != nil {
		return StagedBlob{}, fmt.Errorf("stage blob: %w", err)
	}
	if id == "" {
		return StagedBlob{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"blob stager returned an empty blob ID",
			nil,
		)
	}
	expectedID := staged.Digest
	if id != expectedID {
		return StagedBlob{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"blob stager returned an ID that does not match the verified content",
			nil,
		)
	}
	if err := reader.ExpectEOF(); err != nil {
		return StagedBlob{}, fmt.Errorf("verify blob stager consumption: %w", err)
	}

	actualDigest, actualSize, err := digestBlob(ctx, blobs, id, staged.Size)
	if err != nil {
		return StagedBlob{}, err
	}
	if actualSize != staged.Size || actualDigest != staged.Digest {
		return StagedBlob{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged blob content does not match the verified archive entry",
			nil,
		)
	}
	return StagedBlob{ID: id, Digest: actualDigest, Size: actualSize}, nil
}

func (s *JobStaging) Cleanup() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return nil
	}
	if err := s.validateRootLocked(); err != nil {
		return err
	}
	if err := os.RemoveAll(s.root); err != nil {
		return fmt.Errorf("remove job staging directory: %w", err)
	}
	s.cleaned = true
	return nil
}

func (s *JobStaging) createRegularFile(path ArchivePath) (*os.File, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateRootLocked(); err != nil {
		return nil, "", err
	}
	directory := s.root
	parts := strings.Split(path.Normalized, "/")
	for _, part := range parts[:len(parts)-1] {
		directory = filepath.Join(directory, part)
		if err := os.Mkdir(directory, 0o700); err != nil && !os.IsExist(err) {
			return nil, "", fmt.Errorf("create staging directory: %w", err)
		}
		info, err := os.Lstat(directory)
		if err != nil {
			return nil, "", fmt.Errorf("stat staging directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, "", archivePathError("staging path contains a non-directory component")
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return nil, "", fmt.Errorf("set staging directory permissions: %w", err)
		}
	}
	target := filepath.Join(directory, parts[len(parts)-1])
	fd, err := syscall.Open(target, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("create staged archive entry: %w", err)
	}
	file := os.NewFile(uintptr(fd), target)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, "", fmt.Errorf("create staged archive entry: failed to allocate handle")
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(target)
		return nil, "", fmt.Errorf("set staged archive entry permissions: %w", err)
	}
	return file, target, nil
}

func (s *JobStaging) openStagedFile(staged StagedFile) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateRootLocked(); err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(s.root, staged.path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged file is outside the current job staging directory",
			nil,
		)
	}
	fd, err := syscall.Open(staged.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open staged archive entry: %w", err)
	}
	file := os.NewFile(uintptr(fd), staged.path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("open staged archive entry: failed to allocate handle")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("stat staged archive entry: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() != staged.Size {
		_ = file.Close()
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged archive entry changed before blob staging",
			nil,
		)
	}
	return file, nil
}

func (s *JobStaging) validateRootLocked() error {
	if s.cleaned {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"job staging directory has already been cleaned",
			nil,
		)
	}
	if s.parent == "" || s.root == "" || filepath.Dir(s.root) != s.parent || !strings.HasPrefix(filepath.Base(s.root), s.prefix) {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"invalid job staging directory",
			nil,
		)
	}
	parentInfo, err := os.Lstat(s.parent)
	if err != nil {
		return fmt.Errorf("stat job staging parent: %w", err)
	}
	parentStat, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !ok || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 ||
		uint64(parentStat.Dev) != s.parentDev || uint64(parentStat.Ino) != s.parentIno {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"job staging parent changed",
			nil,
		)
	}
	info, err := os.Lstat(s.root)
	if err != nil {
		return fmt.Errorf("stat job staging directory: %w", err)
	}
	rootStat, ok := info.Sys().(*syscall.Stat_t)
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 ||
		!ok || uint64(rootStat.Dev) != s.rootDev || uint64(rootStat.Ino) != s.rootIno {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"job staging directory is not a private directory",
			nil,
		)
	}
	return nil
}

type exactReader struct {
	ctx       context.Context
	reader    io.Reader
	remaining int64
}

func (r *exactReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.reader.Read(p)
	r.remaining -= int64(n)
	return n, err
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.reader.Read(p)
	if ctxErr := r.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, err
}

func (r *exactReader) ExpectEOF() error {
	if r.remaining != 0 {
		return fmt.Errorf("blob stager left %d bytes unread", r.remaining)
	}
	return nil
}

func digestBlob(ctx context.Context, blobs contract.BlobReader, id string, expectedSize int64) (string, int64, error) {
	if expectedSize < 0 {
		return "", 0, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"expected staged blob size is negative",
			nil,
		)
	}
	stat, err := blobs.Stat(ctx, id)
	if err != nil {
		return "", 0, fmt.Errorf("stat staged blob: %w", err)
	}
	if stat.Size < 0 {
		return "", 0, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged blob reported a negative size",
			nil,
		)
	}
	readLength := stat.Size
	if stat.Size > expectedSize {
		// Read one byte beyond the archive-declared size so the existing
		// overlong-blob check remains effective with bounded BlobReader.Open.
		readLength = expectedSize + 1
	}
	reader, err := blobs.Open(ctx, id, contract.BlobRange{Offset: 0, Length: readLength})
	if err != nil {
		return "", 0, fmt.Errorf("open staged blob: %w", err)
	}
	defer reader.Close()

	hasher := sha256.New()
	limited := io.LimitReader(&contextReader{ctx: ctx, reader: reader}, readLength)
	size, err := io.Copy(hasher, limited)
	if err != nil {
		return "", 0, fmt.Errorf("read staged blob: %w", err)
	}
	if size > expectedSize {
		return "", 0, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"staged blob exceeds verified archive entry size",
			nil,
		)
	}
	return hex.EncodeToString(hasher.Sum(nil)), size, nil
}
