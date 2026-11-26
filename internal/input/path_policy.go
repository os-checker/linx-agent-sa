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
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// ArchivePath is the canonical representation of an archive-relative path.
// Normalized always uses slash separators and never contains a root prefix.
type ArchivePath struct {
	Normalized string
	URI        string
	NFCKey     string
	FoldedKey  string
	RawDigest  string
	Depth      int
}

// NormalizeArchivePath converts an untrusted archive entry name into its
// artifact-relative form. It deliberately rejects paths that could escape a
// staging root on another supported platform as well as the current one.
func NormalizeArchivePath(raw string) (ArchivePath, error) {
	if raw == "" {
		return ArchivePath{}, archivePathError("archive entry path is empty")
	}
	if !utf8.ValidString(raw) {
		return ArchivePath{}, archivePathError("archive entry path is not valid UTF-8")
	}
	if strings.ContainsRune(raw, '\x00') {
		return ArchivePath{}, archivePathError("archive entry path contains NUL")
	}

	slashed := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isDrivePath(slashed) {
		return ArchivePath{}, archivePathError("archive entry path must be relative")
	}
	if strings.HasSuffix(slashed, "/") {
		slashed = strings.TrimSuffix(slashed, "/")
		if slashed == "" || strings.HasSuffix(slashed, "/") {
			return ArchivePath{}, archivePathError("archive entry path contains an empty segment")
		}
	}

	parts := strings.Split(slashed, "/")
	normalizedParts := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "":
			return ArchivePath{}, archivePathError("archive entry path contains an empty segment")
		case ".":
			continue
		case "..":
			return ArchivePath{}, archivePathError("archive entry path contains parent traversal")
		}
		if isReservedPathSegment(part) {
			return ArchivePath{}, archivePathError("archive entry path contains a reserved segment")
		}
		normalizedParts = append(normalizedParts, norm.NFC.String(part))
	}
	if len(normalizedParts) == 0 {
		return ArchivePath{}, archivePathError("archive entry path is empty after normalization")
	}

	normalized := strings.Join(normalizedParts, "/")
	rawDigest := sha256.Sum256([]byte(raw))
	return ArchivePath{
		Normalized: normalized,
		URI:        canonicalArtifactURI(normalized),
		NFCKey:     normalized,
		FoldedKey:  cases.Fold().String(normalized),
		RawDigest:  hex.EncodeToString(rawDigest[:]),
		Depth:      len(normalizedParts) - 1,
	}, nil
}

func isDrivePath(path string) bool {
	return len(path) >= 2 &&
		((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) &&
		path[1] == ':'
}

func isReservedPathSegment(segment string) bool {
	base := strings.ToUpper(segment)
	if index := strings.IndexByte(base, '.'); index >= 0 {
		base = base[:index]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}

func archivePathError(message string) error {
	return governanceerrors.New(governanceerrors.CodeArchivePathEscape, message, nil)
}

// PathRegistry rejects different untrusted names that resolve to the same
// artifact URI, including Unicode NFC and platform-independent case folding.
type PathRegistry struct {
	byRaw    map[string]ArchivePath
	byNFC    map[string]ArchivePath
	byFolded map[string]ArchivePath
}

func NewPathRegistry() *PathRegistry {
	return &PathRegistry{
		byRaw:    make(map[string]ArchivePath),
		byNFC:    make(map[string]ArchivePath),
		byFolded: make(map[string]ArchivePath),
	}
}

func (r *PathRegistry) Register(raw string) (ArchivePath, error) {
	if r == nil {
		return ArchivePath{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"archive path registry is required",
			nil,
		)
	}
	path, err := NormalizeArchivePath(raw)
	if err != nil {
		return ArchivePath{}, err
	}
	if _, exists := r.byRaw[path.RawDigest]; exists {
		return ArchivePath{}, archivePathError("archive entry path duplicates an existing raw path")
	}
	if _, exists := r.byNFC[path.NFCKey]; exists {
		return ArchivePath{}, archivePathError("archive entry path duplicates an existing normalized path")
	}
	if _, exists := r.byFolded[path.FoldedKey]; exists {
		return ArchivePath{}, archivePathError("archive entry path collides with an existing case-folded path")
	}
	r.byRaw[path.RawDigest] = path
	r.byNFC[path.NFCKey] = path
	r.byFolded[path.FoldedKey] = path
	return path, nil
}
