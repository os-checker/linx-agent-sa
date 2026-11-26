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
	"errors"
	"example.com/linx-agent-sa/internal/common"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func (s *Session) emit(r record, stage string, err error) {
	if err == nil {
		return
	}
	reason := "io_error"
	switch {
	case errors.Is(err, errIdentity):
		reason = "identity_changed"
	case errors.Is(err, errRecord):
		reason = "invalid_record"
	case errors.Is(err, errProtected):
		reason = "recovery_required"
	case errors.Is(err, context.Canceled):
		reason = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "budget_exceeded"
	case errors.Is(err, os.ErrPermission):
		reason = "permission_denied"
	}
	job := r.JobID
	if job == "" {
		job = s.jobID
	}
	w := Warning{Code: Code, Message: "临时数据清理失败，已保留原任务结果", Level: "WARN", SessionID: s.id, JobID: job, ResourceID: r.ID, Kind: r.Kind, Stage: stage, Reason: reason}
	if e := s.persistWarning(w); e != nil {
		w.PersistenceFailed = true
		w.Message += "；诊断或日志写入失败"
	}
	if s.warn != nil {
		s.warn(w)
	}
}
func (s *Session) persistWarning(w Warning) error {
	base := filepath.Join(s.root, ".cleanup")
	logPath := filepath.Join(base, "maintenance.jsonl")
	diagDir := filepath.Join(base, "diagnostics")
	if jobIdentifier.MatchString(w.JobID) {
		jobDir := filepath.Join(s.root, w.JobID)
		if err := noSymlinks(jobDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if info, err := os.Lstat(jobDir); err == nil && info.IsDir() {
			diagDir = filepath.Join(jobDir, "meta", "cleanup")
			logPath = filepath.Join(jobDir, "logs", "cleanup.jsonl")
		}
	}
	if err := privateDir(diagDir); err != nil {
		return err
	}
	id, err := randomID()
	if err != nil {
		return err
	}
	if err = atomicJSON(diagDir, id+".json", w); err != nil {
		return err
	}
	if err = privateDir(filepath.Dir(logPath)); err != nil {
		return err
	}
	if err = noSymlinks(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, writeErr := common.NewJSONLogWriter(f, common.LoggerOptions{}).Write(context.Background(), "cleanup.failed", map[string]any{"code": w.Code, "level": w.Level, "session_id": w.SessionID, "job_id": w.JobID, "resource_id": w.ResourceID, "kind": w.Kind, "stage": w.Stage, "reason": w.Reason})
	if writeErr == nil {
		writeErr = f.Sync()
	}
	return errors.Join(writeErr, f.Close(), syncDir(filepath.Dir(logPath)))
}

// String intentionally excludes host paths, which can contain credentials.
func (w Warning) String() string {
	return fmt.Sprintf("%s: 临时数据清理失败 (%s/%s)", w.Code, w.Stage, w.Reason)
}
