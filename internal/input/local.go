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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	governanceerrors "example.com/linx-agent-sa/internal/governance/errors"
)

const oPath = 0x200000

var errDirectoryMemberSymlink = errors.New("directory member is a symlink")

type OpenedInput struct {
	Ref  InputRef
	File *os.File
	Info os.FileInfo
}

func (o OpenedInput) Close() error {
	if o.File == nil {
		return nil
	}
	return o.File.Close()
}

func OpenExplicitPath(rawPath string) (InputRef, error) {
	return ResolveInputRef(rawPath)
}

func OpenExplicitPathReadOnly(rawPath string) (OpenedInput, error) {
	ref, err := ResolveInputRef(rawPath)
	if err != nil {
		return OpenedInput{}, err
	}
	return openResolvedInputReadOnly(ref, false)
}

func openResolvedInputReadOnly(ref InputRef, explicitKind bool) (OpenedInput, error) {
	file, err := openExplicitPathReadOnlyNoFollow(ref.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return OpenedInput{}, governanceerrors.New(
				governanceerrors.CodeInputNotFound,
				fmt.Sprintf("input path not found: %q", ref.Path),
				nil,
			)
		}
		if errors.Is(err, syscall.ELOOP) {
			return OpenedInput{}, governanceerrors.New(
				governanceerrors.CodeInputUnsupported,
				fmt.Sprintf("input path %q is a symlink", ref.Path),
				nil,
			)
		}
		return OpenedInput{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("open input path %q read-only: %v", ref.Path, err),
			nil,
		)
	}
	stat, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return OpenedInput{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("stat input path %q: %v", ref.Path, err),
			nil,
		)
	}
	switch {
	case stat.IsDir():
		if explicitKind && ref.Kind != SourceKindDirectory {
			_ = file.Close()
			return OpenedInput{}, governanceerrors.New(
				governanceerrors.CodeInputUnsupported,
				"input source_kind does not match a directory",
				nil,
			)
		}
		ref.Kind = SourceKindDirectory
	case stat.Mode().IsRegular():
		if explicitKind && ref.Kind == SourceKindDirectory {
			_ = file.Close()
			return OpenedInput{}, governanceerrors.New(
				governanceerrors.CodeInputUnsupported,
				"input source_kind does not match a regular file",
				nil,
			)
		}
		if !explicitKind && ref.Kind == "" {
			ref.Kind = SourceKindFile
		}
	default:
		_ = file.Close()
		return OpenedInput{}, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			fmt.Sprintf("unsupported input path type: %q", ref.Path),
			nil,
		)
	}

	return OpenedInput{Ref: ref, File: file, Info: stat}, nil
}

func openExplicitPathReadOnlyNoFollow(rawPath string) (*os.File, error) {
	path := rawPath
	if path == "." {
		fd, err := syscall.Open(".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), path)
		if file == nil {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("allocate handle for %q", path)
		}
		return file, nil
	}

	root := "."
	if filepath.IsAbs(path) {
		root = string(filepath.Separator)
	}
	baseFd, err := openDirectoryFD(root)
	if err != nil {
		return nil, err
	}
	currentFd := baseFd
	rawParts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	parts := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if part != "" {
			parts = append(parts, part)
		}
	}
	for i, part := range parts {
		isLast := i == len(parts)-1
		classFD, err := syscall.Openat(currentFd, part, oPath|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, err
		}
		var classStat syscall.Stat_t
		if statErr := syscall.Fstat(classFD, &classStat); statErr != nil {
			_ = syscall.Close(classFD)
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, statErr
		}
		mode := classStat.Mode & syscall.S_IFMT
		if mode == syscall.S_IFLNK {
			_ = syscall.Close(classFD)
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, syscall.ELOOP
		}
		if !isLast {
			if mode != syscall.S_IFDIR {
				_ = syscall.Close(classFD)
				if currentFd != baseFd {
					_ = syscall.Close(currentFd)
				}
				_ = syscall.Close(baseFd)
				return nil, syscall.ENOTDIR
			}
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			currentFd = classFD
			continue
		}
		if mode != syscall.S_IFDIR && mode != syscall.S_IFREG {
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			file := os.NewFile(uintptr(classFD), path)
			if file == nil {
				_ = syscall.Close(classFD)
				return nil, fmt.Errorf("allocate handle for %q", path)
			}
			return file, nil
		}

		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if mode == syscall.S_IFDIR {
			flags |= syscall.O_DIRECTORY
		}
		nextFd, err := syscall.Openat(currentFd, part, flags, 0)
		if err != nil {
			_ = syscall.Close(classFD)
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, err
		}
		var openedStat syscall.Stat_t
		if statErr := syscall.Fstat(nextFd, &openedStat); statErr != nil {
			_ = syscall.Close(nextFd)
			_ = syscall.Close(classFD)
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, statErr
		}
		if openedStat.Dev != classStat.Dev || openedStat.Ino != classStat.Ino || openedStat.Mode&syscall.S_IFMT != mode {
			_ = syscall.Close(nextFd)
			_ = syscall.Close(classFD)
			if currentFd != baseFd {
				_ = syscall.Close(currentFd)
			}
			_ = syscall.Close(baseFd)
			return nil, governanceerrors.New(
				governanceerrors.CodeInputUnsupported,
				"input path changed during safe open",
				nil,
			)
		}
		_ = syscall.Close(classFD)
		if currentFd != baseFd {
			_ = syscall.Close(currentFd)
		}
		_ = syscall.Close(baseFd)
		file := os.NewFile(uintptr(nextFd), path)
		if file == nil {
			_ = syscall.Close(nextFd)
			return nil, fmt.Errorf("allocate handle for %q", path)
		}
		return file, nil
	}
	file := os.NewFile(uintptr(baseFd), path)
	if file == nil {
		_ = syscall.Close(baseFd)
		return nil, fmt.Errorf("allocate handle for %q", path)
	}
	return file, nil
}

func openDirectoryFD(path string) (int, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	return fd, nil
}

// walkDirectoryNoFollow walks an already-open directory using openat and
// O_NOFOLLOW for every child. The callback owns no file handles; each file
// handle is closed immediately after the callback returns.
func walkDirectoryNoFollow(ctx context.Context, root *os.File, visit func(string, os.FileInfo, *os.File) error, rejected ...func(string) error) error {
	if root == nil || visit == nil {
		return governanceerrors.New(governanceerrors.CodeInputUnsupported, "directory walker requires a root and callback", nil)
	}
	var walk func(*os.File, string) error
	walk = func(directory *os.File, prefix string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := directory.ReadDir(-1)
		if err != nil {
			return governanceerrors.New(governanceerrors.CodeInputUnsupported, "directory entries could not be read", nil)
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			relative := name
			if prefix != "" {
				relative = filepath.Join(prefix, name)
			}
			child, err := openDirectoryChildNoFollow(directory, name)
			if err != nil {
				if errors.Is(err, errDirectoryMemberSymlink) {
					if len(rejected) != 0 && rejected[0] != nil {
						if rejectErr := rejected[0](relative); rejectErr != nil {
							return rejectErr
						}
						continue
					}
					return governanceerrors.New(governanceerrors.CodeArchiveUnsafeLink, "directory symlink entries are rejected", nil)
				}
				return governanceerrors.New(governanceerrors.CodeInputUnsupported, "directory entry could not be opened safely", nil)
			}
			info, statErr := child.Stat()
			if statErr != nil {
				_ = child.Close()
				return governanceerrors.New(governanceerrors.CodeInputUnsupported, "directory entry metadata could not be read", nil)
			}
			if info.IsDir() {
				if err := visit(relative, info, nil); err != nil {
					_ = child.Close()
					return err
				}
				if err := walk(child, relative); err != nil {
					_ = child.Close()
					return err
				}
				if err := child.Close(); err != nil {
					return fmt.Errorf("close directory entry: %w", err)
				}
				continue
			}
			if err := visit(relative, info, child); err != nil {
				_ = child.Close()
				return err
			}
			if err := child.Close(); err != nil {
				return fmt.Errorf("close directory entry: %w", err)
			}
		}
		return nil
	}
	return walk(root, "")
}

func openDirectoryChildNoFollow(parent *os.File, name string) (*os.File, error) {
	classFD, err := syscall.Openat(int(parent.Fd()), name, oPath|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var classStat syscall.Stat_t
	if err := syscall.Fstat(classFD, &classStat); err != nil {
		_ = syscall.Close(classFD)
		return nil, err
	}
	mode := classStat.Mode & syscall.S_IFMT
	if mode == syscall.S_IFLNK {
		_ = syscall.Close(classFD)
		return nil, errDirectoryMemberSymlink
	}
	if mode != syscall.S_IFDIR && mode != syscall.S_IFREG {
		file := os.NewFile(uintptr(classFD), name)
		if file == nil {
			_ = syscall.Close(classFD)
			return nil, fmt.Errorf("allocate directory entry handle")
		}
		return file, nil
	}

	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if mode == syscall.S_IFDIR {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, flags, 0)
	if err != nil {
		_ = syscall.Close(classFD)
		return nil, err
	}
	var openedStat syscall.Stat_t
	if err := syscall.Fstat(fd, &openedStat); err != nil {
		_ = syscall.Close(fd)
		_ = syscall.Close(classFD)
		return nil, err
	}
	if openedStat.Dev != classStat.Dev || openedStat.Ino != classStat.Ino || openedStat.Mode&syscall.S_IFMT != mode {
		_ = syscall.Close(fd)
		_ = syscall.Close(classFD)
		return nil, governanceerrors.New(
			governanceerrors.CodeInputUnsupported,
			"directory entry changed during safe open",
			nil,
		)
	}
	_ = syscall.Close(classFD)
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("allocate directory entry handle")
	}
	return file, nil
}
