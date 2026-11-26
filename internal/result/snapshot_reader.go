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

package result

import (
	"context"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	defaultSnapshotPageSize uint32 = 500
	maxSnapshotPageSize     uint32 = 10000
	defaultSnapshotBudget          = 1_000_000
)

// FrozenStateHeader contains the non-paged rows read from jobs, summaries and
// metadata in the same read-only frozen view as all paged graph/result rows.
type FrozenStateHeader struct {
	ReportVersion       string
	PermissionInventory *PermissionInventory
	DependencyInventory *DependencyInventory
	Metadata            JobReport
	Provenance          Provenance
	Summary             AuditSummary
	CanonicalDigest     string
	FailOn              string
	BasePartialReasons  []string
	AIPartialReasons    []string
	AICapabilityIDs     []string
}

// FrozenSnapshotPageSource is the read-only storage adapter consumed by
// result reporting. Every method must use the same mode=ro frozen database view.
type FrozenSnapshotPageSource interface {
	ReadOnlySnapshot
	Header(context.Context) (FrozenStateHeader, error)
	QueryNodes(context.Context, contract.PageRequest) (contract.Page[contract.Node], error)
	QueryRelations(context.Context, contract.PageRequest) (contract.Page[contract.Relation], error)
	QueryEvidence(context.Context, contract.PageRequest) (contract.Page[Evidence], error)
	QueryFindings(context.Context, contract.PageRequest) (contract.Page[Finding], error)
	QueryPreviews(context.Context, contract.PageRequest) (contract.Page[Preview], error)
	QueryAIInsights(context.Context, contract.PageRequest) (contract.Page[AIInsight], error)
	QueryDiagnostics(context.Context, contract.PageRequest) (contract.Page[Diagnostic], error)
	QueryResultEvidence(context.Context, contract.PageRequest) (contract.Page[ResultEvidence], error)
	QueryArtifactProfiles(context.Context, contract.PageRequest) (contract.Page[ArtifactProfile], error)
	Close() error
}

type SnapshotReadOptions struct {
	PageSize uint32
	MaxItems int
}

// ReadFrozenSnapshot exhausts every stable page, verifies that the source did
// not change mid-read, closes it on all paths, and exposes only a defensive
// in-memory frozen snapshot to renderers.
func ReadFrozenSnapshot(ctx context.Context, source FrozenSnapshotPageSource, options SnapshotReadOptions) (FrozenSnapshot, error) {
	if source == nil {
		return FrozenSnapshot{}, resultError(common.ErrorStoreSchemaInvalid, "frozen snapshot source is missing", nil)
	}
	defer source.Close()
	job, err := ValidateReadOnlySnapshot(source)
	if err != nil {
		return FrozenSnapshot{}, err
	}
	pageSize := options.PageSize
	if pageSize == 0 {
		pageSize = defaultSnapshotPageSize
	}
	if pageSize > maxSnapshotPageSize {
		return FrozenSnapshot{}, resultError(common.ErrorStoreSchemaInvalid, "snapshot page size exceeds limit", map[string]any{"limit": pageSize})
	}
	budget := options.MaxItems
	if budget == 0 {
		budget = defaultSnapshotBudget
	}
	if budget < 0 {
		return FrozenSnapshot{}, resultError(common.ErrorStoreSchemaInvalid, "snapshot item budget is invalid", nil)
	}
	header, err := source.Header(ctx)
	if err != nil {
		return FrozenSnapshot{}, normalizeResultError(err, common.ErrorStoreSchemaInvalid, "frozen snapshot header read failed")
	}
	remaining := &budget
	results := SnapshotResults{}
	if results.Nodes, err = readStablePages(ctx, pageSize, remaining, "nodes", func(ctx context.Context, page contract.PageRequest) (contract.Page[contract.Node], error) {
		return source.QueryNodes(ctx, page)
	}, func(item contract.Node) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.Relations, err = readStablePages(ctx, pageSize, remaining, "relations", func(ctx context.Context, page contract.PageRequest) (contract.Page[contract.Relation], error) {
		return source.QueryRelations(ctx, page)
	}, func(item contract.Relation) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.Evidence, err = readStablePages(ctx, pageSize, remaining, "evidence", func(ctx context.Context, page contract.PageRequest) (contract.Page[Evidence], error) {
		return source.QueryEvidence(ctx, page)
	}, func(item Evidence) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.Findings, err = readStablePages(ctx, pageSize, remaining, "findings", func(ctx context.Context, page contract.PageRequest) (contract.Page[Finding], error) {
		return source.QueryFindings(ctx, page)
	}, func(item Finding) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.Previews, err = readStablePages(ctx, pageSize, remaining, "previews", func(ctx context.Context, page contract.PageRequest) (contract.Page[Preview], error) {
		return source.QueryPreviews(ctx, page)
	}, func(item Preview) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.AIInsights, err = readStablePages(ctx, pageSize, remaining, "ai_insights", func(ctx context.Context, page contract.PageRequest) (contract.Page[AIInsight], error) {
		return source.QueryAIInsights(ctx, page)
	}, func(item AIInsight) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.Diagnostics, err = readStablePages(ctx, pageSize, remaining, "diagnostics", func(ctx context.Context, page contract.PageRequest) (contract.Page[Diagnostic], error) {
		return source.QueryDiagnostics(ctx, page)
	}, func(item Diagnostic) string { return item.ID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.ResultEvidence, err = readStablePages(ctx, pageSize, remaining, "result_evidence", func(ctx context.Context, page contract.PageRequest) (contract.Page[ResultEvidence], error) {
		return source.QueryResultEvidence(ctx, page)
	}, resultEvidencePageID); err != nil {
		return FrozenSnapshot{}, err
	}
	if results.ArtifactProfiles, err = readStablePages(ctx, pageSize, remaining, "artifact_profiles", func(ctx context.Context, page contract.PageRequest) (contract.Page[ArtifactProfile], error) {
		return source.QueryArtifactProfiles(ctx, page)
	}, func(item ArtifactProfile) string { return item.ArtifactID }); err != nil {
		return FrozenSnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return FrozenSnapshot{}, err
	}
	if source.FrozenJob() != job || !source.ReadOnly() {
		return FrozenSnapshot{}, resultError(common.ErrorStoreSchemaInvalid, "frozen snapshot changed while reading", map[string]any{"job_id": job.JobID})
	}
	snapshot := FrozenSnapshot{
		Job:                 job,
		ReadOnlyFlag:        true,
		ReportVersion:       header.ReportVersion,
		PermissionInventory: clonePermissionInventory(header.PermissionInventory),
		DependencyInventory: cloneDependencyInventory(header.DependencyInventory),
		ArtifactType:        header.Metadata.ArtifactType,
		InputDigest:         header.Metadata.InputDigest,
		ScanObject:          header.Metadata.ScanObject,
		Platform:            header.Metadata.Platform,
		StartedAt:           header.Metadata.StartedAt,
		CompletedAt:         header.Metadata.CompletedAt,
		DurationMS:          header.Metadata.DurationMS,
		ResultsData:         results.normalized(),
		ProvenanceData:      header.Provenance,
		PartialReasons:      header.BasePartialReasons,
		AIPartialReasons:    header.AIPartialReasons,
		AICapabilityIDs:     header.AICapabilityIDs,
		FailOnPolicy:        header.FailOn,
		SummaryData:         header.Summary,
		CanonicalDigestData: header.CanonicalDigest,
	}
	state := snapshot.FrozenReportState()
	if job.Status == contract.JobSucceeded || job.Status == contract.JobPartial {
		if err := validateFrozenReportStateEnvelope(job, state); err != nil {
			return FrozenSnapshot{}, err
		}
	}
	if err := ValidateFrozenClosure(job.JobID, state.Results, state.Provenance); err != nil {
		return FrozenSnapshot{}, err
	}
	return snapshot, nil
}

func readStablePages[T any](ctx context.Context, pageSize uint32, remaining *int, kind string, query func(context.Context, contract.PageRequest) (contract.Page[T], error), identity func(T) string) ([]T, error) {
	out := []T{}
	after := ""
	seen := map[string]struct{}{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := query(ctx, contract.PageRequest{Limit: pageSize, AfterID: after})
		if err != nil {
			return nil, normalizeResultError(err, common.ErrorStoreSchemaInvalid, "frozen snapshot page read failed")
		}
		if len(page.Items) > int(pageSize) {
			return nil, resultError(common.ErrorStoreSchemaInvalid, "snapshot page exceeds requested limit", map[string]any{"kind": kind})
		}
		last := after
		for _, item := range page.Items {
			id := identity(item)
			if strings.TrimSpace(id) == "" || (last != "" && id <= last) {
				return nil, resultError(common.ErrorStoreSchemaInvalid, "snapshot page order or cursor is invalid", map[string]any{"kind": kind, "id": id})
			}
			if _, exists := seen[id]; exists {
				return nil, resultError(common.ErrorStoreSchemaInvalid, "snapshot page contains a duplicate row", map[string]any{"kind": kind, "id": id})
			}
			if *remaining == 0 {
				return nil, resultError(common.ErrorStoreSchemaInvalid, "snapshot item budget exceeded", map[string]any{"kind": kind})
			}
			*remaining--
			seen[id] = struct{}{}
			out = append(out, item)
			last = id
		}
		if page.NextAfterID == "" {
			break
		}
		if len(page.Items) == 0 || page.NextAfterID != last || page.NextAfterID <= after {
			return nil, resultError(common.ErrorStoreSchemaInvalid, "snapshot page cursor did not advance", map[string]any{"kind": kind})
		}
		after = page.NextAfterID
	}
	return out, nil
}

func resultEvidencePageID(item ResultEvidence) string {
	return string(item.ResultType) + "\x00" + item.ResultID + "\x00" + item.EvidenceID
}
