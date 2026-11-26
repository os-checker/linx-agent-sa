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
	"fmt"
	"io"
	"sync"
	"time"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
)

// scanProgressWriter keeps presentation separate from the scan's file statistics.
type scanProgressWriter struct {
	mu          sync.Mutex
	out         io.Writer
	terminal    bool
	interactive bool
	live        bool
	now         func() time.Time
	counts      map[string]*fileProgressCount
}

type fileProgressCount struct {
	label      string
	latest     uint64
	flushed    bool
	lastChange time.Time
}

func newScanProgressWriter(out io.Writer) *scanProgressWriter {
	return &scanProgressWriter{out: out, interactive: progressTerminal(out), now: time.Now, counts: map[string]*fileProgressCount{}}
}

func (p *scanProgressWriter) Report(event core.ScanProgress) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal {
		return
	}
	switch event.Kind {
	case "job":
		p.flushCounts()
		if event.Status == string(contract.JobSucceeded) || event.Status == string(contract.JobPartial) || event.Status == string(contract.JobFailed) {
			p.terminal = true
		}
		_, _ = fmt.Fprintf(p.out, "扫描状态: %s (Job %s)\n", event.Status, event.JobID)
	case "phase":
		p.flushCounts()
		_, _ = fmt.Fprintf(p.out, "分析阶段: %s %s\n", event.Phase, event.Status)
	case "files":
		p.reportCount(event)
	}
}

func (p *scanProgressWriter) reportCount(event core.ScanProgress) {
	label := ""
	switch event.FileMetric {
	case "read":
		label = "已读取文件"
	case "analyzed":
		label = "已分析代码文件"
	default:
		return
	}
	count := p.counts[event.FileMetric]
	if count == nil {
		count = &fileProgressCount{label: label}
		p.counts[event.FileMetric] = count
	} else if event.FileCount <= count.latest {
		return
	}
	count.latest, count.flushed = event.FileCount, false
	now := p.now()
	if p.interactive && (count.lastChange.IsZero() || now.Sub(count.lastChange) >= 200*time.Millisecond) {
		_, _ = fmt.Fprintf(p.out, "\r\x1b[2K%s：%d", count.label, count.latest)
		count.lastChange = now
		p.live = true
	}
}

func (p *scanProgressWriter) flushCounts() {
	if p.live {
		// Replace the transient line with the definitive count below.
		_, _ = fmt.Fprint(p.out, "\r\x1b[2K")
		p.live = false
	}
	for _, metric := range []string{"read", "analyzed"} {
		if count := p.counts[metric]; count != nil && !count.flushed {
			_, _ = fmt.Fprintf(p.out, "%s：%d\n", count.label, count.latest)
			count.flushed = true
		}
	}
}

func (p *scanProgressWriter) Finish(job core.Job, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal {
		return
	}
	p.flushCounts()
	status := job.Status
	if err != nil || status == "" {
		status = contract.JobFailed
	}
	if job.ID == "" {
		_, _ = fmt.Fprintf(p.out, "扫描状态: %s\n", status)
	} else {
		_, _ = fmt.Fprintf(p.out, "扫描状态: %s (Job %s)\n", status, job.ID)
	}
	p.terminal = true
}
