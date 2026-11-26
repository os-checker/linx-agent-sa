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

package app

import (
	"context"
	"sync"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
)

type observedTask struct{ capability, task string }

// scanFileObserver owns invocation statistics and optional progress, never facts or budgets.
type scanFileObserver struct {
	mu       sync.Mutex
	report   func(core.ScanProgress)
	jobID    string
	read     map[string]bool
	analyzed map[string]bool
	tasks    map[observedTask]string
}

func newScanFileObserver(report func(core.ScanProgress)) *scanFileObserver {
	return &scanFileObserver{report: report, read: map[string]bool{}, analyzed: map[string]bool{}, tasks: map[observedTask]string{}}
}

func (o *scanFileObserver) emit(metric string, count uint64, phase contract.Phase) {
	// A faulty observer must not change capability execution or persistence.
	defer func() { _ = recover() }()
	if o.report == nil {
		return
	}
	o.report(core.ScanProgress{Kind: "files", JobID: o.jobID, Phase: phase, FileMetric: metric, FileCount: count})
}

func (o *scanFileObserver) counts() core.FileCounts {
	o.mu.Lock()
	defer o.mu.Unlock()
	return core.FileCounts{Read: uint64(len(o.read)), Analyzed: uint64(len(o.analyzed))}
}

func (o *scanFileObserver) startPhase(jobID string, phase contract.Phase) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.jobID = jobID
	switch phase {
	case contract.PhaseInput:
		o.emit("read", uint64(len(o.read)), phase)
	case contract.PhaseFacts:
		o.emit("analyzed", uint64(len(o.analyzed)), phase)
	}
}

func (o *scanFileObserver) fileRead(path string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.read[path] {
		o.read[path] = true
		o.emit("read", uint64(len(o.read)), contract.PhaseInput)
	}
}

func (o *scanFileObserver) planned(capability string, tasks []contract.Task) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, task := range tasks {
		// Code analysis adapters plan one File subject per task. Other task
		// shapes cannot be treated as a completed file.
		if len(task.SubjectIDs) == 1 {
			o.tasks[observedTask{capability, task.ID}] = task.SubjectIDs[0]
		}
	}
}

func (o *scanFileObserver) saved(run core.CapabilityRun) {
	if run.Status != "SUCCEEDED" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	file, ok := o.tasks[observedTask{run.CapabilityID, run.TaskID}]
	if ok && !o.analyzed[file] {
		o.analyzed[file] = true
		o.emit("analyzed", uint64(len(o.analyzed)), contract.PhaseFacts)
	}
}

// observedCodeCapability delegates the existing per-file analyzer unchanged.
// Future per-file language analyzers can use the same presentation adapter.
type observedCodeCapability struct {
	contract.Capability
	observer *scanFileObserver
}

func (c *observedCodeCapability) Plan(ctx context.Context, p contract.PlanningContext) ([]contract.Task, error) {
	tasks, err := c.Capability.Plan(ctx, p)
	if err == nil {
		c.observer.planned(c.Descriptor().ID, tasks)
	}
	return tasks, err
}

type observedRunStore struct {
	core.CapabilityRunStore
	observer *scanFileObserver
}

func (s observedRunStore) SaveRun(ctx context.Context, run core.CapabilityRun) error {
	if err := s.CapabilityRunStore.SaveRun(ctx, run); err != nil {
		return err
	}
	s.observer.saved(run)
	return nil
}
