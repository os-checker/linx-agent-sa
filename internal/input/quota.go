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
	"math"
	"strings"

	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
)

const (
	maxExpansionFiles      = 100000
	maxExpansionTotalBytes = 2147483648
	maxExpansionFileBytes  = 134217728
	maxExpansionRatio      = 100
	maxExpansionDepth      = 128
)

// ExpansionPolicy is intentionally sequential: archive cursors must register
// entries in stable order before an adapter writes any payload.
type ExpansionPolicy struct {
	limits          ExpansionLimits
	paths           *PathRegistry
	files           map[string]ArchivePath
	fileFolded      map[string]ArchivePath
	directories     map[string]ArchivePath
	directoryFolded map[string]ArchivePath
	implicitNFC     map[string]ArchivePath
	implicitFolded  map[string]ArchivePath
	fileCount       int
	totalBytes      int64
	compressedBytes int64
}

func NewExpansionPolicy(limits ExpansionLimits) (*ExpansionPolicy, error) {
	if err := validateExpansionLimits(limits); err != nil {
		return nil, err
	}
	return &ExpansionPolicy{
		limits:          limits,
		paths:           NewPathRegistry(),
		files:           make(map[string]ArchivePath),
		fileFolded:      make(map[string]ArchivePath),
		directories:     make(map[string]ArchivePath),
		directoryFolded: make(map[string]ArchivePath),
		implicitNFC:     make(map[string]ArchivePath),
		implicitFolded:  make(map[string]ArchivePath),
	}, nil
}

// AcceptDirectory validates and reserves a directory path without consuming a
// file-count or byte quota.
func (p *ExpansionPolicy) AcceptDirectory(rawPath string) (ArchivePath, error) {
	if p == nil {
		return ArchivePath{}, invalidPolicyError()
	}
	path, err := NormalizeArchivePath(rawPath)
	if err != nil {
		return ArchivePath{}, err
	}
	if err := p.checkDepth(path); err != nil {
		return ArchivePath{}, err
	}
	if _, ok := p.files[path.NFCKey]; ok {
		return ArchivePath{}, archivePathError("archive directory collides with a file path")
	} else if existing, ok := p.fileFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive directory collides with a case-folded file path")
	}
	if _, ok := p.directories[path.NFCKey]; ok {
		return ArchivePath{}, archivePathError("archive entry path duplicates an existing directory")
	}
	if existing, ok := p.directoryFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive directory collides with an existing case-folded path")
	}
	if existing, ok := p.implicitNFC[path.NFCKey]; ok {
		if existing.FoldedKey != path.FoldedKey {
			return ArchivePath{}, archivePathError("archive directory collides with a normalized parent path")
		}
	} else if existing, ok := p.implicitFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive directory collides with a case-folded parent path")
	}
	if err := p.validateImplicitParents(path); err != nil {
		return ArchivePath{}, err
	}
	registered, err := p.paths.Register(rawPath)
	if err != nil {
		return ArchivePath{}, err
	}
	delete(p.implicitNFC, registered.NFCKey)
	delete(p.implicitFolded, registered.FoldedKey)
	p.directories[registered.NFCKey] = registered
	p.directoryFolded[registered.FoldedKey] = registered
	p.reserveImplicitParents(registered)
	return registered, nil
}

// AcceptFile validates all entry metadata before any payload is written, then
// reserves the canonical path and quotas for that payload.
func (p *ExpansionPolicy) AcceptFile(rawPath string, size, compressedSize int64) (ArchivePath, error) {
	if p == nil {
		return ArchivePath{}, invalidPolicyError()
	}
	path, err := NormalizeArchivePath(rawPath)
	if err != nil {
		return ArchivePath{}, err
	}
	if err := p.checkDepth(path); err != nil {
		return ArchivePath{}, err
	}
	if _, ok := p.files[path.NFCKey]; ok {
		return ArchivePath{}, archivePathError("archive entry path duplicates an existing file")
	}
	if existing, ok := p.fileFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive file collides with an existing case-folded path")
	}
	if _, ok := p.directories[path.NFCKey]; ok {
		return ArchivePath{}, archivePathError("archive file collides with a directory path")
	}
	if existing, ok := p.directoryFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive file collides with a case-folded directory path")
	}
	if _, ok := p.implicitNFC[path.NFCKey]; ok {
		return ArchivePath{}, archivePathError("archive file collides with an implicit parent directory")
	}
	if existing, ok := p.implicitFolded[path.FoldedKey]; ok && existing.NFCKey != path.NFCKey {
		return ArchivePath{}, archivePathError("archive file collides with a case-folded parent path")
	}
	if err := p.validateImplicitParents(path); err != nil {
		return ArchivePath{}, err
	}
	if err := p.checkFileQuota(size, compressedSize); err != nil {
		return ArchivePath{}, err
	}
	registered, err := p.paths.Register(rawPath)
	if err != nil {
		return ArchivePath{}, err
	}
	p.files[registered.NFCKey] = registered
	p.fileFolded[registered.FoldedKey] = registered
	p.reserveImplicitParents(registered)

	p.reserveFileQuota(size, compressedSize)
	return path, nil
}

// ReserveRejectedEntry accounts for a rejected entry whose payload still has
// to be consumed so the cursor can safely advance to the next header.
func (p *ExpansionPolicy) ReserveRejectedEntry(size, compressedSize int64) error {
	if p == nil {
		return invalidPolicyError()
	}
	if err := p.checkFileQuota(size, compressedSize); err != nil {
		return err
	}
	p.reserveFileQuota(size, compressedSize)
	return nil
}

func (p *ExpansionPolicy) Limits() ExpansionLimits {
	if p == nil {
		return ExpansionLimits{}
	}
	return p.limits
}

func (p *ExpansionPolicy) FileCount() int {
	if p == nil {
		return 0
	}
	return p.fileCount
}

func (p *ExpansionPolicy) TotalBytes() int64 {
	if p == nil {
		return 0
	}
	return p.totalBytes
}

func validateExpansionLimits(limits ExpansionLimits) error {
	switch {
	case limits.MaxFiles <= 0:
		return invalidLimitError("max_files must be positive")
	case limits.MaxFiles > maxExpansionFiles:
		return invalidLimitError("max_files exceeds the configured maximum")
	case limits.MaxTotalBytes <= 0:
		return invalidLimitError("max_total_bytes must be positive")
	case limits.MaxTotalBytes > maxExpansionTotalBytes:
		return invalidLimitError("max_total_bytes exceeds the configured maximum")
	case limits.MaxFileBytes <= 0:
		return invalidLimitError("max_file_bytes must be positive")
	case limits.MaxFileBytes > maxExpansionFileBytes:
		return invalidLimitError("max_file_bytes exceeds the configured maximum")
	case limits.MaxRatio < 1 || limits.MaxRatio > maxExpansionRatio || math.IsNaN(limits.MaxRatio) || math.IsInf(limits.MaxRatio, 0):
		return invalidLimitError("max_ratio must be between 1 and 100")
	case limits.MaxDepth < 0:
		return invalidLimitError("max_depth must not be negative")
	case limits.MaxDepth > maxExpansionDepth:
		return invalidLimitError("max_depth exceeds the configured maximum")
	default:
		return nil
	}
}

func (p *ExpansionPolicy) checkDepth(path ArchivePath) error {
	if path.Depth > p.limits.MaxDepth {
		return governanceerrors.New(governanceerrors.CodeArchiveQuotaExceeded, "archive entry exceeds maximum path depth",
			map[string]any{"quota": "max_depth", "limit": p.limits.MaxDepth, "actual": path.Depth})
	}
	return nil
}

func (p *ExpansionPolicy) validateImplicitParents(path ArchivePath) error {
	parts := strings.Split(path.Normalized, "/")
	for index := 1; index < len(parts); index++ {
		parent, err := NormalizeArchivePath(strings.Join(parts[:index], "/"))
		if err != nil {
			continue
		}
		if _, exists := p.directories[parent.NFCKey]; exists {
			continue
		}
		if _, exists := p.files[parent.NFCKey]; exists {
			return archivePathError("archive path has a file as a parent directory")
		}
		if existing, exists := p.fileFolded[parent.FoldedKey]; exists && existing.NFCKey != parent.NFCKey {
			return archivePathError("archive path collides with a case-folded file parent")
		}
		if existing, exists := p.directoryFolded[parent.FoldedKey]; exists && existing.NFCKey != parent.NFCKey {
			return archivePathError("archive path collides with a case-folded directory parent")
		}
		if existing, exists := p.implicitNFC[parent.NFCKey]; exists && existing.FoldedKey != parent.FoldedKey {
			return archivePathError("archive path collides with a normalized parent")
		}
		if existing, exists := p.implicitFolded[parent.FoldedKey]; exists && existing.NFCKey != parent.NFCKey {
			return archivePathError("archive path collides with a case-folded parent")
		}
	}
	return nil
}

func (p *ExpansionPolicy) reserveImplicitParents(path ArchivePath) {
	parts := strings.Split(path.Normalized, "/")
	for index := 1; index < len(parts); index++ {
		parent, err := NormalizeArchivePath(strings.Join(parts[:index], "/"))
		if err != nil {
			continue
		}
		if _, exists := p.directories[parent.NFCKey]; exists {
			continue
		}
		if _, exists := p.files[parent.NFCKey]; exists {
			continue
		}
		p.implicitNFC[parent.NFCKey] = parent
		p.implicitFolded[parent.FoldedKey] = parent
	}
}

func (p *ExpansionPolicy) checkFileQuota(size, compressedSize int64) error {
	if size < 0 || compressedSize < 0 {
		return governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive entry size must not be negative",
			nil,
		)
	}
	if size > p.limits.MaxFileBytes {
		return quotaError("archive entry exceeds maximum file size")
	}
	if p.fileCount >= p.limits.MaxFiles {
		return quotaError("archive expansion exceeds maximum file count")
	}
	if size > p.limits.MaxTotalBytes-p.totalBytes {
		return quotaError("archive expansion exceeds maximum total size")
	}
	if compressedSize > math.MaxInt64-p.compressedBytes {
		return quotaError("archive expansion compressed size overflows")
	}
	if size > 0 && compressedSize == 0 && p.compressedBytes == 0 {
		return quotaError("archive entry has no compressed-size metadata")
	}
	nextTotal := p.totalBytes + size
	nextCompressed := p.compressedBytes + compressedSize
	if nextTotal > 0 && nextCompressed == 0 {
		return quotaError("archive expansion has no compressed-size metadata")
	}
	if nextCompressed > 0 && nextTotal > maxRatioBytes(nextCompressed, p.limits.MaxRatio) {
		return quotaError("archive expansion exceeds maximum compression ratio")
	}
	return nil
}

func (p *ExpansionPolicy) reserveFileQuota(size, compressedSize int64) {
	p.fileCount++
	p.totalBytes += size
	p.compressedBytes += compressedSize
}

func invalidPolicyError() error {
	return governanceerrors.New(
		governanceerrors.CodeInputUnsupported,
		"expansion policy is required",
		nil,
	)
}

func invalidLimitError(message string) error {
	return governanceerrors.New(governanceerrors.CodeInputUnsupported, message, nil)
}

func quotaError(message string) error {
	return governanceerrors.New(governanceerrors.CodeArchiveQuotaExceeded, message, nil)
}
