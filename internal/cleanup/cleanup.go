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

// Package cleanup owns disposable runtime resources, independently of frozen
// audit data. Its journal is private operational metadata, never report input.
package cleanup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"example.com/linx-agent-sa/internal/common"
)

const Budget = 5 * time.Second
const Code = string(common.ErrorJobCleanupFailed)

var identifier = regexp.MustCompile(`^[a-f0-9]{32}$`)
var jobIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var errIdentity = errors.New("filesystem identity changed")
var errRecord = errors.New("invalid cleanup record")
var errProtected = errors.New("recovery backup requires manual inspection")

// Warning is invocation telemetry, not a report Diagnostic or audit failure.
type Warning struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	Level             string `json:"level"`
	SessionID         string `json:"session_id"`
	JobID             string `json:"job_id,omitempty"`
	ResourceID        string `json:"resource_id,omitempty"`
	Kind              string `json:"kind,omitempty"`
	Stage             string `json:"stage"`
	Reason            string `json:"reason"`
	PersistenceFailed bool   `json:"persistence_failed,omitempty"`
}
type Observer func(Warning)
type identity struct {
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
	Mode uint32 `json:"mode"`
}
type record struct {
	Version   string   `json:"version"`
	ID        string   `json:"id"`
	JobID     string   `json:"job_id,omitempty"`
	Kind      string   `json:"kind"`
	Path      string   `json:"path"`
	Parent    identity `json:"parent"`
	Target    identity `json:"target"`
	Protected bool     `json:"protected"`
}
type sessionInfo struct {
	Version string `json:"version"`
	ID      string `json:"id"`
	JobID   string `json:"job_id,omitempty"`
}

// Session holds a kernel lease until all producers and resource handles close.
type Session struct {
	mu                   sync.Mutex
	root, dir, id, jobID string
	lock                 *os.File
	warn                 Observer
	// Fault hooks are private and used by deterministic package tests.
	remove func(context.Context, *os.Root, string) error
}
type contextKey struct{}

func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(ctx, contextKey{}, s)
}
func FromContext(ctx context.Context) *Session { s, _ := ctx.Value(contextKey{}).(*Session); return s }
func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func storeError(err error) error {
	return common.NewError(common.ErrorStoreIO, "cannot register temporary resource", nil, err)
}

func Begin(ctx context.Context, jobRoot string, warn Observer) (*Session, error) {
	root, err := filepath.Abs(jobRoot)
	if err != nil {
		return nil, storeError(err)
	}
	if err = privateDir(root); err != nil {
		return nil, storeError(err)
	}
	registry := filepath.Join(root, ".cleanup")
	for _, dir := range []string{registry, filepath.Join(registry, "sessions"), filepath.Join(registry, "diagnostics")} {
		if err = privateDir(dir); err != nil {
			return nil, storeError(err)
		}
	}
	guard, err := registryLock(ctx, registry, false)
	if err != nil {
		return nil, storeError(err)
	}
	defer unlock(guard)
	id, err := randomID()
	if err != nil {
		return nil, storeError(err)
	}
	dir := filepath.Join(registry, "sessions", id)
	if err = os.Mkdir(dir, 0700); err != nil {
		return nil, storeError(err)
	}
	lock, err := openLock(filepath.Join(dir, "lease"))
	if err != nil {
		return nil, storeError(err)
	}
	if err = flock(lock); err != nil {
		lock.Close()
		return nil, storeError(err)
	}
	s := &Session{root: root, dir: dir, id: id, lock: lock, warn: warn}
	if err = s.saveInfo(); err != nil {
		unlock(lock)
		return nil, storeError(err)
	}
	if err = syncDir(filepath.Dir(dir)); err != nil {
		unlock(lock)
		return nil, storeError(err)
	}
	return s, nil
}
func (s *Session) saveInfo() error {
	return atomicJSON(s.dir, "session.json", sessionInfo{"cleanup.session/v1", s.id, s.jobID})
}
func (s *Session) BindJob(id string) error {
	if !jobIdentifier.MatchString(id) {
		return storeError(errRecord)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobID != "" && s.jobID != id {
		return storeError(errRecord)
	}
	s.jobID = id
	if err := s.saveInfo(); err != nil {
		return storeError(err)
	}
	return nil
}
func BindJob(ctx context.Context, id string) error {
	if s := FromContext(ctx); s != nil {
		return s.BindJob(id)
	}
	return nil
}

// Track must run before payload writes. An empty newly-created resource may be
// left on registration failure, but no unjournaled artifact bytes are written.
func Track(ctx context.Context, path, kind, jobID string) error {
	return track(ctx, path, path, kind, jobID, false)
}

func TrackProtected(ctx context.Context, path, kind, jobID string) error {
	return track(ctx, path, path, kind, jobID, true)
}

// TrackMove durably protects a backup before its source is renamed into place.
func TrackMove(ctx context.Context, source, target, kind, jobID string) error {
	return track(ctx, source, target, kind, jobID, true)
}
func track(ctx context.Context, source, target, kind, jobID string, protected bool) error {
	s := FromContext(ctx)
	if s == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validKind(kind) || jobID != "" && !jobIdentifier.MatchString(jobID) {
		return storeError(errRecord)
	}
	path, err := filepath.Abs(target)
	if err != nil {
		return storeError(err)
	}
	parent := filepath.Dir(path)
	if err = noSymlinks(parent); err != nil {
		return storeError(err)
	}
	pi, err := statIdentity(parent)
	if err != nil {
		return storeError(err)
	}
	ti, err := statIdentity(source)
	if err != nil {
		return storeError(err)
	}
	if ti.Mode&syscall.S_IFMT != syscall.S_IFREG && ti.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return storeError(errIdentity)
	}
	if err := noSymlinks(filepath.Dir(source)); err != nil {
		return storeError(err)
	}
	entries, err := s.records()
	if err != nil {
		return storeError(err)
	}
	for _, r := range entries {
		if r.Path == path {
			return storeError(errors.New("temporary resource already registered"))
		}
	}
	id, err := randomID()
	if err != nil {
		return storeError(err)
	}
	r := record{"cleanup.resource/v1", id, jobID, kind, path, pi, ti, protected}
	if err = atomicJSON(s.dir, id+".json", r); err != nil {
		return storeError(err)
	}
	return nil
}
func validKind(k string) bool {
	switch k {
	case "input", "blob", "graph", "snapshot", "output", "backup", "resources", "bootstrap", "metadata":
		return true
	}
	return false
}
func MkdirTemp(ctx context.Context, parent, pattern, kind, jobID string) (string, error) {
	path, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		return "", err
	}
	if err = Track(ctx, path, kind, jobID); err != nil {
		if e := os.Remove(path); e != nil {
			Warn(ctx, "registration", kind, e)
		}
		return "", err
	}
	return path, nil
}
func Forget(ctx context.Context, path string) {
	if s := FromContext(ctx); s != nil {
		s.update(path, false, true)
	}
}

// Disposable is called only after the replacement commit and its fsync succeed.
func Disposable(ctx context.Context, path string) {
	if s := FromContext(ctx); s != nil {
		s.update(path, false, false)
	}
}
func (s *Session) update(path string, protected, forget bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.records()
	if err != nil {
		s.emit(record{}, "journal", err)
		return
	}
	for _, r := range entries {
		if r.Path == path {
			if forget {
				err = os.Remove(filepath.Join(s.dir, r.ID+".json"))
				if err == nil {
					err = syncDir(s.dir)
				}
			} else {
				r.Protected = protected
				err = atomicJSON(s.dir, r.ID+".json", r)
			}
			if err != nil {
				s.emit(r, "journal", err)
			}
			return
		}
	}
}

// Dispose reports cleanup failure without replacing a business result.
func Dispose(ctx context.Context, path string) {
	if s := FromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		entries, err := s.records()
		if err != nil {
			s.emit(record{}, "cleanup", err)
			return
		}
		for _, r := range entries {
			if r.Path == path {
				c, cancel := context.WithTimeout(context.WithoutCancel(ctx), Budget)
				defer cancel()
				s.consume(c, r, "cleanup")
				return
			}
		}
		// An unregistered/replaced path must never become a deletion candidate.
		return
	}
	_ = os.RemoveAll(path)
}
func Warn(ctx context.Context, stage, kind string, err error) {
	if s := FromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.emit(record{Kind: kind}, stage, err)
	}
}
func (s *Session) records() ([]record, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := []record{}
	for _, entry := range entries {
		name := entry.Name()
		if name == "session.json" || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !identifier.MatchString(id) {
			return nil, errRecord
		}
		var r record
		if err = readJSON(filepath.Join(s.dir, name), &r); err != nil {
			return nil, err
		}
		if r.Version != "cleanup.resource/v1" || r.ID != id || !validKind(r.Kind) || !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) != r.Path || filepath.Dir(r.Path) == r.Path || r.JobID != "" && !jobIdentifier.MatchString(r.JobID) {
			return nil, errRecord
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (s *Session) consume(ctx context.Context, r record, stage string) bool {
	if err := ctx.Err(); err != nil {
		s.emit(r, stage, err)
		return false
	}
	// Protected records may be absent after a successful restore. Check absence
	// before warning, but never treat a changed parent as proof of absence.
	err := s.removeRecord(ctx, r)
	if err != nil {
		s.emit(r, stage, err)
		return false
	}
	if err = os.Remove(filepath.Join(s.dir, r.ID+".json")); err == nil {
		err = syncDir(s.dir)
	}
	if err != nil {
		s.emit(r, "journal", err)
		return false
	}
	return true
}
func (s *Session) removeRecord(ctx context.Context, r record) error {
	parent := filepath.Dir(r.Path)
	if err := noSymlinks(parent); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if fileIdentity(info) != r.Parent {
		return errIdentity
	}
	info, err = root.Lstat(filepath.Base(r.Path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fileIdentity(info) != r.Target {
		return errIdentity
	}
	if r.Protected {
		return errProtected
	}
	var guard *os.File
	// Backups and other disposable records can also live in the shared graph
	// scratch directories. Their location, not just their kind, requires a lock.
	sharedGraph := false
	if jobIdentifier.MatchString(r.JobID) {
		for _, kind := range []string{"graph", "snapshot"} {
			relative, e := filepath.Rel(filepath.Join(s.root, r.JobID, "tmp", kind), r.Path)
			if e == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				sharedGraph = true
			}
		}
	}
	if r.Kind == "graph" || r.Kind == "snapshot" || sharedGraph {
		if !jobIdentifier.MatchString(r.JobID) {
			return errRecord
		}
		guardPath := filepath.Join(s.root, r.JobID, "locks", "graph.lock")
		if err = noSymlinks(guardPath); err != nil {
			return err
		}
		guard, err = openExistingLock(guardPath)
		if err != nil {
			return err
		}
		defer unlock(guard)
		if err = flock(guard); err != nil {
			return err
		}
	}
	if s.remove != nil {
		err = s.remove(ctx, root, filepath.Base(r.Path))
	} else {
		err = removeExpected(ctx, root, filepath.Base(r.Path), r.Target)
	}
	if err != nil {
		return err
	}
	return syncRoot(root)
}

func (s *Session) Finish(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), Budget)
	defer cancel()
	s.clean(c, "finish")
	unlock(s.lock)
	s.lock = nil
}
func (s *Session) clean(ctx context.Context, stage string) {
	entries, err := s.records()
	if err != nil {
		s.emit(record{}, stage, err)
		return
	}
	for _, r := range entries {
		if ctx.Err() != nil {
			s.emit(r, stage, ctx.Err())
			return
		}
		s.consume(ctx, r, stage)
	}
	remaining, err := s.records()
	if err != nil || len(remaining) != 0 {
		return
	}
	// All remaining files are journal metadata, never artifact payloads.
	// The registry guard closes the open-lease/removal race with other reapers.
	guard, e := registryLock(ctx, filepath.Join(s.root, ".cleanup"), false)
	if e != nil {
		s.emit(record{}, stage, e)
		return
	}
	defer unlock(guard)
	root, e := os.OpenRoot(filepath.Dir(s.dir))
	if e == nil {
		e = removeBounded(ctx, root, filepath.Base(s.dir))
		if e == nil {
			e = syncRoot(root)
		}
		_ = root.Close()
	}
	if e != nil {
		s.emit(record{}, stage, e)
	}
}

// Reap runs only at new-scan startup, never as a side effect of history reads.
func Reap(ctx context.Context, jobRoot string, warn Observer) {
	c, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()
	root, err := filepath.Abs(jobRoot)
	if err != nil {
		return
	}
	registry := filepath.Join(root, ".cleanup")
	if _, err = os.Lstat(registry); errors.Is(err, os.ErrNotExist) {
		return
	}
	fallback := &Session{root: root, id: "maintenance", warn: warn}
	if err = validatePrivateDir(registry); err != nil {
		fallback.emit(record{}, "startup", err)
		return
	}
	guard, err := registryLock(c, registry, true)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return
	}
	if err != nil {
		fallback.emit(record{}, "startup", err)
		return
	}
	if err = validatePrivateDir(filepath.Join(registry, "sessions")); err != nil {
		unlock(guard)
		fallback.emit(record{}, "startup", err)
		return
	}
	entries, err := os.ReadDir(filepath.Join(registry, "sessions"))
	unlock(guard)
	if err != nil {
		fallback.emit(record{}, "startup", err)
		return
	}
	for _, entry := range entries {
		if c.Err() != nil {
			return
		}
		id := entry.Name()
		if !identifier.MatchString(id) {
			fallback.emit(record{}, "startup", errRecord)
			continue
		}
		dir := filepath.Join(registry, "sessions", id)
		if err = validatePrivateDir(dir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fallback.emit(record{}, "startup", err)
			}
			continue
		}
		// Hold the registry guard while opening a lease: creators publish under it.
		guard, err = registryLock(c, registry, true)
		if err != nil {
			return
		}
		lease, e := openExistingLock(filepath.Join(dir, "lease"))
		if e == nil {
			e = flock(lease)
		}
		unlock(guard)
		if e != nil {
			if lease != nil {
				lease.Close()
			}
			if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, os.ErrNotExist) {
				fallback.emit(record{}, "startup", e)
			}
			continue
		}
		s := &Session{root: root, dir: dir, id: id, lock: lease, warn: warn}
		var info sessionInfo
		if err = readJSON(filepath.Join(dir, "session.json"), &info); err != nil || info.Version != "cleanup.session/v1" || info.ID != id || info.JobID != "" && !jobIdentifier.MatchString(info.JobID) {
			s.emit(record{}, "startup", errRecord)
		} else {
			s.jobID = info.JobID
			s.clean(c, "startup")
		}
		unlock(lease)
	}
}

// Verify checks the identity of a registered resource at a temporary new name,
// before rollback moves it back. It never approves a foreign replacement.
func Verify(ctx context.Context, registered, actual string) error {
	s := FromContext(ctx)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.records()
	if err != nil {
		return storeError(err)
	}
	for _, r := range entries {
		if r.Path == registered {
			if filepath.Dir(actual) != filepath.Dir(registered) {
				return storeError(errIdentity)
			}
			if err = noSymlinks(filepath.Dir(actual)); err != nil {
				return storeError(err)
			}
			p, e := statIdentity(filepath.Dir(actual))
			if e != nil {
				return storeError(e)
			}
			t, e := statIdentity(actual)
			if e != nil {
				return storeError(e)
			}
			if p != r.Parent || t != r.Target {
				return storeError(errIdentity)
			}
			return nil
		}
	}
	return storeError(errRecord)
}
