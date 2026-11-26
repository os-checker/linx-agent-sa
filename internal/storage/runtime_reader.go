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

package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
	"example.com/linx-agent-sa/internal/result"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

func convertRuntime[T any](v any) (T, error) {
	var out T
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}
func runtimePages[T any](ctx context.Context, read func(context.Context, contract.PageRequest) (contract.Page[T], error)) ([]T, error) {
	out := []T{}
	cursor := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, err := read(ctx, contract.PageRequest{Limit: 1000, AfterID: cursor})
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if len(out) > 1_000_000 {
			return nil, fmt.Errorf("snapshot read budget exceeded")
		}
		if p.NextAfterID == "" {
			return out, nil
		}
		if p.NextAfterID <= cursor {
			return nil, fmt.Errorf("invalid snapshot cursor")
		}
		cursor = p.NextAfterID
	}
}
func (s *GraphStore) runtimeIDs(ctx context.Context, table, column, after string, limit uint32) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+column+` FROM `+table+` WHERE job_id=? AND `+column+`>? ORDER BY `+column+` LIMIT ?`, s.jobID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
func (s *GraphStore) QueryFindings(ctx context.Context, p contract.PageRequest) (contract.Page[contract.Finding], error) {
	if p.Limit == 0 {
		p.Limit = 1000
	}
	if p.Limit > 10000 {
		return contract.Page[contract.Finding]{}, fmt.Errorf("invalid page limit")
	}
	ids, err := s.runtimeIDs(ctx, "findings", "finding_id", p.AfterID, p.Limit+1)
	if err != nil {
		return contract.Page[contract.Finding]{}, err
	}
	out := contract.Page[contract.Finding]{Items: []contract.Finding{}}
	if len(ids) > int(p.Limit) {
		ids = ids[:p.Limit]
		out.NextAfterID = ids[len(ids)-1]
	}
	for _, id := range ids {
		f, ok, err := loadFinding(ctx, s.db, s.jobID, id)
		if err != nil {
			return out, err
		}
		if !ok {
			return out, fmt.Errorf("finding disappeared")
		}
		out.Items = append(out.Items, f)
	}
	return out, nil
}
func (s *GraphStore) ReadResults(ctx context.Context) (result.SnapshotResults, error) {
	var r result.SnapshotResults
	var err error
	r.Nodes, err = runtimePages(ctx, func(ctx context.Context, p contract.PageRequest) (contract.Page[contract.Node], error) {
		return s.QueryNodes(ctx, contract.NodeQuery{}, p)
	})
	if err != nil {
		return r, err
	}
	r.Relations, err = runtimePages(ctx, func(ctx context.Context, p contract.PageRequest) (contract.Page[contract.Relation], error) {
		return s.QueryRelations(ctx, contract.RelationQuery{}, p)
	})
	if err != nil {
		return r, err
	}
	ev, err := runtimePages(ctx, func(ctx context.Context, p contract.PageRequest) (contract.Page[contract.Evidence], error) {
		return s.QueryEvidence(ctx, contract.EvidenceQuery{}, p)
	})
	if err != nil {
		return r, err
	}
	r.Evidence, err = convertRuntime[[]result.Evidence](ev)
	if err != nil {
		return r, err
	}
	r.Findings, err = runtimePages(ctx, s.QueryFindings)
	if err != nil {
		return r, err
	}
	for _, kind := range []struct{ table, id string }{{"previews", "preview_id"}, {"ai_insights", "insight_id"}, {"diagnostics", "diagnostic_id"}} {
		ids, e := s.runtimeIDs(ctx, kind.table, kind.id, "", 1_000_001)
		if e != nil {
			return r, e
		}
		if len(ids) > 1_000_000 {
			return r, fmt.Errorf("result budget exceeded")
		}
		for _, id := range ids {
			switch kind.table {
			case "previews":
				v, _, e := loadPreview(ctx, s.db, s.jobID, id)
				if e != nil {
					return r, e
				}
				item, e := convertRuntime[result.Preview](v)
				if e != nil {
					return r, e
				}
				r.Previews = append(r.Previews, item)
			case "ai_insights":
				v, _, e := loadAIInsight(ctx, s.db, s.jobID, id)
				if e != nil {
					return r, e
				}
				item, e := convertRuntime[result.AIInsight](v)
				if e != nil {
					return r, e
				}
				r.AIInsights = append(r.AIInsights, item)
			case "diagnostics":
				v, _, e := loadDiagnostic(ctx, s.db, s.jobID, id)
				if e != nil {
					return r, e
				}
				item, e := convertRuntime[result.Diagnostic](v)
				if e != nil {
					return r, e
				}
				r.Diagnostics = append(r.Diagnostics, item)
			}
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,result_type,result_id,evidence_id,role FROM result_evidence WHERE job_id=? ORDER BY result_type,result_id,evidence_id`, s.jobID)
	if err != nil {
		return r, err
	}
	for rows.Next() {
		var link result.ResultEvidence
		if err = rows.Scan(&link.JobID, &link.ResultType, &link.ResultID, &link.EvidenceID, &link.Role); err != nil {
			rows.Close()
			return r, err
		}
		r.ResultEvidence = append(r.ResultEvidence, link)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return r, err
	}
	byID := make(map[string]contract.Node, len(r.Nodes))
	declared := map[string][]contract.Node{}
	for _, n := range r.Nodes {
		byID[n.ID] = n
	}
	for _, rel := range r.Relations {
		if rel.Type == "declares" {
			declared[rel.FromNode] = append(declared[rel.FromNode], byID[rel.ToNode])
		}
	}
	for _, n := range r.Nodes {
		if n.Type != "Agent" && n.Type != "SKILL" {
			continue
		}
		if err = ctx.Err(); err != nil {
			return r, err
		}
		var p struct {
			Artifact string `json:"artifact_id"`
			Entry    string `json:"entry_uri"`
		}
		if err = json.Unmarshal(n.Properties, &p); err != nil {
			return r, err
		}
		profile := result.ArtifactProfile{ArtifactID: "artifact:" + strings.TrimPrefix(p.Artifact, "node:"), Kind: n.Type, Confidence: contract.ConfidenceHigh, Entries: []string{}, Languages: []string{}, Permissions: []string{}, Tools: []string{}, Endpoints: []string{}, Dependencies: []string{}, EvidenceIDs: []string{}}
		if p.Entry != "" {
			profile.Entries = append(profile.Entries, p.Entry)
		}
		sourceIDs := map[string]bool{n.ID: true}
		for _, target := range declared[n.ID] {
			var props map[string]json.RawMessage
			if err = json.Unmarshal(target.Properties, &props); err != nil {
				return r, err
			}
			read := func(key string) string { var value string; _ = json.Unmarshal(props[key], &value); return value }
			switch target.Type {
			case "Manifest":
				sourceIDs[read("file_id")] = true
			case "Permission":
				value := read("policy_tag")
				if scope := read("scope"); scope != "" {
					value += "|" + scope
				}
				profile.Permissions = append(profile.Permissions, value)
			case "Tool":
				profile.Tools = append(profile.Tools, read("tool_identity"))
			case "Endpoint":
				profile.Endpoints = append(profile.Endpoints, read("scheme")+"://"+read("host")+read("path_template"))
			case "Dependency":
				profile.Dependencies = append(profile.Dependencies, read("normalized_name"))
			}
		}
		for _, target := range r.Nodes {
			if target.Type != "CodeUnit" {
				continue
			}
			var props struct {
				File string `json:"file_id"`
			}
			if err = json.Unmarshal(target.Properties, &props); err != nil {
				return r, err
			}
			file := byID[props.File]
			var fp struct {
				Artifact string `json:"artifact_id"`
				URI      string `json:"uri"`
			}
			if err = json.Unmarshal(file.Properties, &fp); err != nil {
				return r, err
			}
			if fp.Artifact == p.Artifact && fp.URI == p.Entry {
				profile.Languages = append(profile.Languages, "python")
				break
			}
		}
		for _, e := range ev {
			if sourceIDs[e.SourceNodeID] && e.Producer == "profile.resolver" {
				profile.EvidenceIDs = append(profile.EvidenceIDs, e.ID)
				profile.Confidence = e.Confidence
			}
		}
		for _, values := range []*[]string{&profile.Permissions, &profile.Tools, &profile.Endpoints, &profile.Dependencies, &profile.EvidenceIDs} {
			sort.Strings(*values)
			*values = slices.Compact(*values)
		}
		r.ArtifactProfiles = append(r.ArtifactProfiles, profile)
	}

	return r, nil
}

type RuntimeSnapshot struct{ result.FrozenSnapshot }

func (RuntimeSnapshot) Close() error { return nil }
func OpenRuntimeSnapshot(ctx context.Context, root, id string, terminalOnly bool) (RuntimeSnapshot, error) {
	g, err := OpenGraphStore(ctx, root, id, GraphStoreOptions{ReadOnly: true})
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	defer g.Close()
	info, err := g.GetCurrentSnapshotInfo(ctx)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	var header result.FrozenReportState
	if err = g.readRuntimeMetadata(ctx, "report.header", &header); err != nil {
		return RuntimeSnapshot{}, err
	}
	var persistedType contract.ArtifactType
	if err = g.readRuntimeMetadata(ctx, "scan.artifact_type", &persistedType); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return RuntimeSnapshot{}, err
	}
	if persistedType != header.Metadata.ArtifactType {
		return RuntimeSnapshot{}, storageSchemaError("saved artifact type differs from frozen report", nil, nil)
	}
	digest, err := common.CanonicalDigest(header.Summary)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	if digest != info.SummaryDigest {
		return RuntimeSnapshot{}, storageSchemaError("frozen summary mismatch", nil, nil)
	}
	if terminalOnly {
		var j core.Job
		if err = readRuntimeJSON(ctx, filepath.Join(g.paths.JobDir, "meta", "job.json"), &j); err != nil {
			return RuntimeSnapshot{}, err
		}
		if j.ID != id || (j.Status != contract.JobSucceeded && j.Status != contract.JobPartial) {
			return RuntimeSnapshot{}, common.NewError(common.ErrorReportNotAvailable, "job has no completed report", nil, nil)
		}
		if j.ArtifactType != header.Metadata.ArtifactType {
			return RuntimeSnapshot{}, storageSchemaError("job artifact type differs from frozen report", nil, nil)
		}
	}
	data, err := g.ReadResults(ctx)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	frozen := contract.FrozenJob{JobID: id, Status: header.Metadata.Status, ArtifactType: header.Metadata.ArtifactType, SnapshotDigest: info.SnapshotDigest, CanonicalDigest: header.CanonicalDigest}
	snap := RuntimeSnapshot{result.FrozenSnapshot{Job: frozen, ReadOnlyFlag: true, ReportVersion: header.ReportVersion, PermissionInventory: header.PermissionInventory, DependencyInventory: header.DependencyInventory, ArtifactType: header.Metadata.ArtifactType, InputDigest: header.Metadata.InputDigest, ScanObject: header.Metadata.ScanObject, Platform: header.Metadata.Platform, StartedAt: header.Metadata.StartedAt, CompletedAt: header.Metadata.CompletedAt, DurationMS: header.Metadata.DurationMS, ResultsData: data, ProvenanceData: header.Provenance, PartialReasons: header.BasePartialReasons, AIPartialReasons: header.AIPartialReasons, AICapabilityIDs: header.AICapabilityIDs, FailOnPolicy: header.FailOn, SummaryData: header.Summary, CanonicalDigestData: header.CanonicalDigest}}
	if _, err = result.BuildReport(snap); err != nil {
		return RuntimeSnapshot{}, err
	}
	return snap, nil
}
func verifyRuntimeOutput(ctx context.Context, root string, j core.Job) (core.RecoveryProof, error) {
	snap, err := OpenRuntimeSnapshot(ctx, root, j.ID, false)
	if err != nil {
		return core.RecoveryProof{}, nil
	}
	p, _ := ResolveGraphStorePaths(root, j.ID)
	out := filepath.Join(p.JobDir, "output")
	g, e := OpenGraphStore(ctx, root, j.ID, GraphStoreOptions{ReadOnly: true})
	if e != nil {
		return core.RecoveryProof{}, e
	}
	var options contract.OutputOptions
	e = g.readRuntimeMetadata(ctx, "output.options", &options)
	closeErr := g.Close()
	if e != nil {
		return core.RecoveryProof{}, e
	}
	if closeErr != nil {
		return core.RecoveryProof{}, closeErr
	}
	if options.Path != "" {
		out = options.Path
	}

	_, err = result.VerifyPublishedOutput(out, snap.Job)
	if err != nil {
		return core.RecoveryProof{}, nil
	}
	return core.RecoveryProof{OutputCommitted: true, FileDigestsValid: true, FrozenDigest: snap.Job.SnapshotDigest, PlannedTerminalStatus: snap.Job.Status}, nil
}
