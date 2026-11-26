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

package schemas

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const manifestFileName = "rule-pack.yaml"

var ruleFilePattern = regexp.MustCompile(`^rules/[A-Za-z0-9._-]+\.yaml$`)

type sourceRequest struct {
	source      RulePackSource
	manifestRel string
	editable    bool
}

type safeRoot struct {
	fd int
}

func (r *safeRoot) Close() error {
	if r == nil || r.fd < 0 {
		return nil
	}
	fd := r.fd
	r.fd = -1
	return syscall.Close(fd)
}

func openSafeRoot(root string) (*safeRoot, error) {
	if err := validateSourceRootSyntax(root); err != nil {
		return nil, err
	}
	cleaned := filepath.Clean(root)
	startPath := "."
	componentPath := cleaned
	if filepath.IsAbs(cleaned) {
		startPath = string(os.PathSeparator)
		componentPath = strings.TrimPrefix(cleaned, string(os.PathSeparator))
	}

	fd, err := syscall.Open(startPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open source root")
	}
	currentFD := fd
	if componentPath == "." || componentPath == "" {
		return &safeRoot{fd: currentFD}, nil
	}

	parts := strings.Split(componentPath, string(os.PathSeparator))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			syscall.Close(currentFD)
			return nil, fmt.Errorf("source root contains parent traversal")
		}
		nextFD, err := syscall.Openat(currentFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if currentFD != fd {
			syscall.Close(currentFD)
		}
		if err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("open source root component")
		}
		currentFD = nextFD
	}
	if currentFD != fd {
		syscall.Close(fd)
	}
	return &safeRoot{fd: currentFD}, nil
}

func validateSourceRootSyntax(root string) error {
	if root == "" || strings.TrimSpace(root) == "" {
		return fmt.Errorf("source root is empty")
	}
	if root == "-" || strings.Contains(root, "://") || strings.HasPrefix(root, "file:") {
		return fmt.Errorf("source root must be a local directory")
	}
	if strings.ContainsAny(root, "*?[") {
		return fmt.Errorf("source root must not contain glob syntax")
	}
	if strings.Contains(root, "\x00") {
		return fmt.Errorf("source root contains null byte")
	}
	if strings.ContainsRune(root, 92) || (len(root) >= 2 && root[1] == 58) || strings.Contains(root, "$"+"(") || strings.Contains(root, "$"+"{") || strings.Contains(root, "`") {
		return fmt.Errorf("source root contains unsupported path syntax")
	}
	return nil
}

func validateManifestPath(rel string) (string, error) {
	normalized, err := normalizeRelativePath(rel)
	if err != nil {
		return "", err
	}
	if path.Base(normalized) != manifestFileName {
		return "", fmt.Errorf("manifest path must end with %s", manifestFileName)
	}
	return normalized, nil
}

func validateRulePath(rel string) (string, error) {
	normalized, err := normalizeRelativePath(rel)
	if err != nil {
		return "", err
	}
	if !ruleFilePattern.MatchString(normalized) {
		return "", fmt.Errorf("rule file path is outside rules/*.yaml")
	}
	return normalized, nil
}

func normalizeRelativePath(rel string) (string, error) {
	if rel == "" || strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("relative path is empty")
	}
	if strings.Contains(rel, "\x00") || strings.Contains(rel, "\\") || strings.Contains(rel, ":") || strings.Contains(rel, "://") {
		return "", fmt.Errorf("relative path contains unsafe syntax")
	}
	if path.IsAbs(rel) || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("relative path must not be absolute")
	}
	normalized := path.Clean(rel)
	if normalized == "." || strings.HasPrefix(normalized, "../") || normalized == ".." {
		return "", fmt.Errorf("relative path escapes package root")
	}
	if normalized != rel {
		return "", fmt.Errorf("relative path is not normalized")
	}
	for _, part := range strings.Split(normalized, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("relative path contains unsafe component")
		}
	}
	return normalized, nil
}

func (r *safeRoot) readFile(ctx context.Context, rel string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || r.fd < 0 {
		return nil, fmt.Errorf("source root is closed")
	}
	parts := strings.Split(rel, "/")
	currentFD := r.fd
	opened := make([]int, 0, len(parts)-1)
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			syscall.Close(opened[i])
		}
	}()

	for _, part := range parts[:len(parts)-1] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		nextFD, err := syscall.Openat(currentFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open parent directory: %w", err)
		}
		opened = append(opened, nextFD)
		currentFD = nextFD
	}

	// NONBLOCK prevents FIFO opens from hanging before Fstat rejects non-regular files.
	fileFD, err := syscall.Openat(currentFD, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	file := os.NewFile(uintptr(fileFD), rel)
	if file == nil {
		syscall.Close(fileFD)
		return nil, fmt.Errorf("wrap file descriptor")
	}
	defer file.Close()

	var stat syscall.Stat_t
	if err := syscall.Fstat(fileFD, &stat); err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("path is not a regular file")
	}
	if stat.Size > maxBytes {
		return nil, errRuleFileByteLimitExceeded
	}
	data, err := readLimited(ctx, file, maxBytes)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func readLimited(ctx context.Context, reader io.Reader, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data := make([]byte, 0, 4096)
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := maxBytes + 1 - int64(len(data))
		if remaining <= 0 {
			return nil, errRuleFileByteLimitExceeded
		}
		want := len(buf)
		if int64(want) > remaining {
			want = int(remaining)
		}
		n, err := reader.Read(buf[:want])
		data = append(data, buf[:n]...)
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if int64(len(data)) > maxBytes {
			return nil, errRuleFileByteLimitExceeded
		}
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read file: %w", err)
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
}
