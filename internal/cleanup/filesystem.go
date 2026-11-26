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

package cleanup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Descend through separately bound directory handles. A directory swapped for
// a symlink cannot redirect a recursive walk into a sibling Job namespace.
func removeBounded(ctx context.Context, root *os.Root, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return removeExpected(ctx, root, name, fileIdentity(info))
}

func removeExpected(ctx context.Context, root *os.Root, name string, expected identity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fileIdentity(info) != expected {
		return errIdentity
	}
	if info.IsDir() {
		child, err := root.OpenRoot(name)
		if err != nil {
			return err
		}
		defer child.Close()
		actual, err := child.Stat(".")
		if err != nil {
			return err
		}
		if fileIdentity(actual) != expected {
			return errIdentity
		}
		dir, err := child.Open(".")
		if err != nil {
			return err
		}
		defer dir.Close()
		for {
			entries, readErr := dir.ReadDir(128)
			for _, entry := range entries {
				if err = removeBounded(ctx, child, entry.Name()); err != nil {
					return err
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	actual, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if fileIdentity(actual) != expected {
		return errIdentity
	}
	return root.Remove(name)
}
func noSymlinks(path string) error {
	path = filepath.Clean(path)
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errIdentity
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

// Create missing components through bound directory handles. In particular a
// symlink in Job meta/logs must not cause even directory creation outside it.
func privateDir(path string) error {
	path = filepath.Clean(path)
	ancestor := path
	var missing []string
	for {
		_, err := os.Lstat(ancestor)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, filepath.Base(ancestor))
		next := filepath.Dir(ancestor)
		if next == ancestor {
			return err
		}
		ancestor = next
	}
	if err := noSymlinks(ancestor); err != nil {
		return err
	}
	root, err := os.OpenRoot(ancestor)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for i := len(missing) - 1; i >= 0; i-- {
		name := missing[i]
		if err = root.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errIdentity
		}
		child, err := root.OpenRoot(name)
		if err != nil {
			return err
		}
		actual, err := child.Stat(".")
		if err != nil {
			child.Close()
			return err
		}
		if fileIdentity(info) != fileIdentity(actual) {
			child.Close()
			return errIdentity
		}
		if err = syncRoot(root); err != nil {
			child.Close()
			return err
		}
		_ = root.Close()
		root = child
	}
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || stat.Uid != uint32(os.Geteuid()) {
		return errIdentity
	}
	if strings.Contains(path, string(filepath.Separator)+".cleanup") && info.Mode().Perm() != 0700 {
		return errIdentity
	}
	return nil
}
func statIdentity(path string) (identity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return identity{}, err
	}
	return fileIdentity(info), nil
}
func fileIdentity(info os.FileInfo) identity {
	st := info.Sys().(*syscall.Stat_t)
	return identity{uint64(st.Dev), uint64(st.Ino), uint32(st.Mode & syscall.S_IFMT)}
}
func syncRoot(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func atomicJSON(dir, name string, value any) error {
	if err := noSymlinks(dir); err != nil {
		return err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".record-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(append(data, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}
func readJSON(path string, value any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Size() > 64*1024 || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) {
		return errRecord
	}
	decoder := json.NewDecoder(io.LimitReader(f, 64*1024+1))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(value); err != nil {
		return errRecord
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errRecord
	}
	return nil
}
func openLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errRecord
	}
	return f, nil
}
func openExistingLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errRecord
	}
	return f, nil
}
func flock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
func unlock(f *os.File) {
	if f != nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}
func registryLock(ctx context.Context, dir string, nonblocking bool) (*os.File, error) {
	f, err := openLock(filepath.Join(dir, "registry.lock"))
	if err != nil {
		return nil, err
	}
	for {
		err = flock(f)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || nonblocking {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func validatePrivateDir(path string) error {
	if err := noSymlinks(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errIdentity
	}
	return nil
}
