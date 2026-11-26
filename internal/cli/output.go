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
	"example.com/linx-agent-sa/internal/cleanup"
	"path/filepath"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/result"
)

// ResolveOutputOptions uses trusted JobRoot and a validated frozen Job ID. It
// never replaces the mixed Job directory itself: directory-mode publication
// owns only its output child. result reporting remains responsible for filesystem
// symlink checks, output ownership and the atomic commit protocol.
func ResolveOutputOptions(jobRoot string, job contract.FrozenJob, o contract.OutputOptions) (contract.OutputOptions, error) {
	if !validID(job.JobID) {
		return o, common.NewError(common.ErrorStoreSchemaInvalid, "invalid output Job identity", nil, nil)
	}
	if o.Path != "" {
		return o, nil
	}
	if !validPath(jobRoot) {
		return o, cfgError(common.ErrorCFGSchemaInvalid, "default output requires a Job root", "/output/job_root", "merged", nil)
	}
	root, err := filepath.Abs(jobRoot)
	if err != nil {
		return o, common.NewError(common.ErrorStoreIO, "cannot resolve Job root", nil, err)
	}
	o.Path = filepath.Join(root, job.JobID, "output")
	switch strings.ToLower(o.Format) {
	case "", "all":
	case "json", "html":
		o.Path = filepath.Join(o.Path, "report."+strings.ToLower(o.Format))
	case "graph":
		o.Path = filepath.Join(o.Path, "graph.json")
	default:
		return o, usage("invalid output format")
	}
	return o, nil
}

// ResultPublisher connects result reporting to the CLI's explicit/default path contract.
type ResultPublisher struct{}

func (ResultPublisher) Publish(ctx context.Context, s result.ReadOnlySnapshot, req OutputRequest) (contract.OutputManifest, error) {
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	job, err := result.ValidateReadOnlySnapshot(s)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	o, err := ResolveOutputOptions(req.JobRoot, job, req.OutputOptions)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	session, err := cleanup.Begin(ctx, req.JobRoot, req.Warning)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	ctx = cleanup.WithSession(ctx, session)
	defer session.Finish(ctx)
	if err = session.BindJob(job.JobID); err != nil {
		return contract.OutputManifest{}, err
	}
	return result.PublishOutput(ctx, s, o)
}

// NewJobHarvester is the scan composition boundary. Construct it with the same
// trusted root as ScanRequest.JobRoot when assembling Core dependencies. Core
// supplies the newly allocated frozen Job identity to Harvest; the adapter does
// not allocate IDs, open a writable Job or implement storage/scanning services.
func NewJobHarvester(jobRoot string, open result.SnapshotOpener) contract.Harvester {
	return &jobHarvester{jobRoot: jobRoot, next: result.NewHarvester(open)}
}

type jobHarvester struct {
	jobRoot string
	next    contract.Harvester
}

func (h *jobHarvester) Harvest(ctx context.Context, job contract.FrozenJob, o contract.OutputOptions) (contract.OutputManifest, error) {
	if err := ctx.Err(); err != nil {
		return contract.OutputManifest{}, err
	}
	options, err := ResolveOutputOptions(h.jobRoot, job, o)
	if err != nil {
		return contract.OutputManifest{}, err
	}
	return h.next.Harvest(ctx, job, options)
}
