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

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	maxConfigBytes = 1 << 20
	maxConfigDepth = 64
	maxConfigNodes = 100000
)

// readConfigFile pins the containing directory before resolving the filename.
// Root confines resolution to that directory; NOFOLLOW prevents final symlink
// substitution and NONBLOCK ensures opening an attacker-controlled FIFO cannot
// hang before we can inspect the actual opened file. All checks/reads refer to
// this same descriptor, not a second lookup of the mutable pathname.
func readConfigFile(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readConfigAt(ctx, root, filepath.Base(path))
}

func readConfigAt(ctx context.Context, root *os.Root, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if name == "." || name == ".." || filepath.Base(name) != name {
		return nil, errors.New("configuration name must be a single file component")
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	// Root.OpenFile resolves links inside Root even with O_NOFOLLOW. Use the
	// pinned directory descriptor directly so the final entry is never followed.
	fd, err := syscall.Openat(int(directory.Fd()), name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("configuration must be a regular file")
	}
	if info.Size() > maxConfigBytes {
		return nil, errors.New("configuration exceeds byte limit")
	}
	return readConfigBytes(ctx, f)
}

// Size is also enforced during reading: a regular file can grow after Stat.
// There are no background readers left behind when a request is cancelled.
func readConfigBytes(ctx context.Context, r io.Reader) ([]byte, error) {
	data := make([]byte, 0, 4096)
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		want := min(len(buf), maxConfigBytes+1-len(data))
		n, err := r.Read(buf[:want])
		data = append(data, buf[:n]...)
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if len(data) > maxConfigBytes {
			return nil, errors.New("configuration exceeds byte limit")
		}
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
}
