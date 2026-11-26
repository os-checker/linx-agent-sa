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
	"fmt"
	"strconv"
	"strings"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contractv1 "example.com/linx-agent-sa/internal/contract/v1"
)

// GraphStore keeps the storage query surface separate from the narrower
// runtime GraphReader facade in internal/contract/v1. The parameter types are
// nevertheless owned by the shared contract package.
var _ interface {
	GetNode(context.Context, string) (Node, error)
	QueryNodes(context.Context, NodeQuery, PageRequest) (Page[Node], error)
	QueryRelations(context.Context, RelationQuery, PageRequest) (Page[Relation], error)
	GetEvidence(context.Context, string) (Evidence, error)
	QueryEvidence(context.Context, EvidenceQuery, PageRequest) (Page[Evidence], error)
} = (*GraphStore)(nil)

// GraphJobInfo is the read-only projection of the single jobs row owned by a
// GraphStore.
type GraphJobInfo struct {
	JobID                 string
	Status                contractv1.JobStatus
	PlannedTerminalStatus *contractv1.JobStatus
	InputDigest           string
	ConfigDigest          string
	SemanticConfigDigest  string
	StartedAt             *time.Time
	CompletedAt           *time.Time
	ReportErrorCode       string
}

// GraphCommitRecord is the batch-level commit audit record. The v1 schema has
// no per-operation event table, so this is the finest commit history exposed.
type GraphCommitRecord struct {
	CommitID        string
	JobID           string
	Producer        string
	ProducerVersion string
	BatchDigest     string
	OperationCount  uint32
	CommittedAt     time.Time
}

// GraphSnapshotInfo describes the current snapshot marker and summary. It is
// intentionally current-state only; historical snapshots require a schema
// extension.
type GraphSnapshotInfo struct {
	JobID                string
	SnapshotID           string
	SnapshotDigest       string
	SnapshotCommitID     string
	SnapshotCommitDigest string
	SnapshotSeq          uint64
	Summary              json.RawMessage
	SummaryDigest        string
	LatestCommit         *GraphCommitRecord
}

func (s *GraphStore) GetNode(ctx context.Context, nodeID string) (Node, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return Node{}, err
	}
	if !graphNodeIDPattern.MatchString(nodeID) {
		return Node{}, storageSchemaError("node id is invalid", map[string]any{"node_id": nodeID, "job_id": s.jobID}, nil)
	}

	node, ok, err := loadNode(ctx, db, nodeID)
	if err != nil {
		return Node{}, err
	}
	if !ok || node.JobID != s.jobID {
		return Node{}, storageReferenceError("node does not exist in graph job", map[string]any{"node_id": nodeID, "job_id": s.jobID}, nil)
	}
	if node.Properties, err = decodeStoredJSONObject(node.Properties, "node properties", node.ID); err != nil {
		return Node{}, err
	}
	return node, nil
}

func (s *GraphStore) QueryNodes(ctx context.Context, query NodeQuery, page PageRequest) (Page[Node], error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return Page[Node]{Items: []Node{}}, err
	}
	plan, err := BuildNodeQueryPlan(s.jobID, query, page)
	if err != nil {
		return Page[Node]{Items: []Node{}}, err
	}

	rows, err := db.QueryContext(ctx, plan.SQL, plan.Args...)
	if err != nil {
		return Page[Node]{Items: []Node{}}, storageIOError("query graph nodes", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()

	items := make([]Node, 0)
	for rows.Next() {
		var node Node
		var properties string
		if err := rows.Scan(&node.ID, &node.JobID, &node.Type, &node.CanonicalKey, &properties, &node.Producer, &node.ProducerVersion); err != nil {
			return Page[Node]{Items: []Node{}}, storageIOError("scan graph node", map[string]any{"job_id": s.jobID}, err)
		}
		if node.JobID != s.jobID {
			return Page[Node]{Items: []Node{}}, storageSchemaError("query returned a node from a different job", map[string]any{"node_id": node.ID, "job_id": node.JobID, "expected_job_id": s.jobID}, nil)
		}
		node.Properties, err = decodeStoredJSONObject(json.RawMessage(properties), "node properties", node.ID)
		if err != nil {
			return Page[Node]{Items: []Node{}}, err
		}
		items = append(items, node)
	}
	if err := rows.Err(); err != nil {
		return Page[Node]{Items: []Node{}}, storageIOError("iterate graph nodes", map[string]any{"job_id": s.jobID}, err)
	}
	return finishPage(items, page.Limit, func(node Node) string { return node.ID }), nil
}

func (s *GraphStore) QueryRelations(ctx context.Context, query RelationQuery, page PageRequest) (Page[Relation], error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, err
	}
	limit, err := normalizePageLimit(page)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, err
	}
	types, err := normalizedFilterValues("type", query.Types)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, err
	}
	fromIDs, err := normalizedFilterValues("from_id", query.FromIDs)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, err
	}
	toIDs, err := normalizedFilterValues("to_id", query.ToIDs)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, err
	}

	where := []string{cursorJobPredicate(len(types) == 0 && len(fromIDs) == 0 && len(toIDs) == 0)}
	args := []any{s.jobID}
	appendFilter := func(column string, values []string) {
		if len(values) == 0 {
			return
		}
		where = append(where, fmt.Sprintf("%s IN (%s)", column, placeholders(len(values))))
		for _, value := range values {
			args = append(args, value)
		}
	}
	appendFilter("type", types)
	appendFilter("from_node", fromIDs)
	appendFilter("to_node", toIDs)
	if page.AfterID != "" {
		where = append(where, "relation_id > ?")
		args = append(args, page.AfterID)
	}
	args = append(args, limit+1)

	querySQL := "SELECT relation_id, job_id, type, from_node, to_node, relation_key, properties_json, producer, producer_version FROM relations WHERE " + strings.Join(where, " AND ") + " ORDER BY relation_id LIMIT ?"
	rows, err := db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return Page[Relation]{Items: []Relation{}}, storageIOError("query graph relations", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()

	items := make([]Relation, 0)
	for rows.Next() {
		var relation Relation
		var properties string
		if err := rows.Scan(&relation.ID, &relation.JobID, &relation.Type, &relation.FromNode, &relation.ToNode, &relation.RelationKey, &properties, &relation.Producer, &relation.ProducerVersion); err != nil {
			return Page[Relation]{Items: []Relation{}}, storageIOError("scan graph relation", map[string]any{"job_id": s.jobID}, err)
		}
		if relation.JobID != s.jobID {
			return Page[Relation]{Items: []Relation{}}, storageSchemaError("query returned a relation from a different job", map[string]any{"relation_id": relation.ID, "job_id": relation.JobID, "expected_job_id": s.jobID}, nil)
		}
		relation.Properties, err = decodeStoredJSONObject(json.RawMessage(properties), "relation properties", relation.ID)
		if err != nil {
			return Page[Relation]{Items: []Relation{}}, err
		}
		items = append(items, relation)
	}
	if err := rows.Err(); err != nil {
		return Page[Relation]{Items: []Relation{}}, storageIOError("iterate graph relations", map[string]any{"job_id": s.jobID}, err)
	}
	return finishPage(items, page.Limit, func(relation Relation) string { return relation.ID }), nil
}

func (s *GraphStore) GetEvidence(ctx context.Context, evidenceID string) (Evidence, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return Evidence{}, err
	}
	if !graphEvidenceIDPattern.MatchString(evidenceID) {
		return Evidence{}, storageSchemaError("evidence id is invalid", map[string]any{"evidence_id": evidenceID, "job_id": s.jobID}, nil)
	}

	var evidence Evidence
	var artifactNodeID, locationJSON string
	var rowJobID string
	err = db.QueryRowContext(ctx, `SELECT job_id, evidence_id, artifact_id, source_node_id, uri, location_json, preview, digest, producer, producer_version, fact_level, confidence FROM evidence WHERE job_id = ? AND evidence_id = ?`, s.jobID, evidenceID).Scan(&rowJobID, &evidence.ID, &artifactNodeID, &evidence.SourceNodeID, &evidence.URI, &locationJSON, &evidence.Preview, &evidence.Digest, &evidence.Producer, &evidence.ProducerVersion, &evidence.FactLevel, &evidence.Confidence)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, storageReferenceError("evidence does not exist in graph job", map[string]any{"evidence_id": evidenceID, "job_id": s.jobID}, nil)
	}
	if err != nil {
		return Evidence{}, storageIOError("lookup graph evidence", map[string]any{"evidence_id": evidenceID, "job_id": s.jobID}, err)
	}
	if rowJobID != s.jobID {
		return Evidence{}, storageSchemaError("query returned evidence from a different job", map[string]any{"evidence_id": evidenceID, "job_id": rowJobID, "expected_job_id": s.jobID}, nil)
	}
	evidence.ArtifactID, err = logicalArtifactIDFromNodeID(artifactNodeID)
	if err != nil {
		return Evidence{}, err
	}
	if err := requireEvidenceArtifactReference(ctx, db, s.jobID, artifactNodeID, evidence.SourceNodeID); err != nil {
		return Evidence{}, err
	}
	evidence.Location, err = decodeStoredLocation(locationJSON, evidence.ID)
	if err != nil {
		return Evidence{}, err
	}
	return evidence, nil
}

func (s *GraphStore) QueryEvidence(ctx context.Context, query EvidenceQuery, page PageRequest) (Page[Evidence], error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return Page[Evidence]{Items: []Evidence{}}, err
	}
	limit, err := normalizePageLimit(page)
	if err != nil {
		return Page[Evidence]{Items: []Evidence{}}, err
	}
	artifactIDs, err := normalizedFilterValues("artifact_id", query.ArtifactIDs)
	if err != nil {
		return Page[Evidence]{Items: []Evidence{}}, err
	}
	artifactNodeIDs := make([]string, 0, len(artifactIDs))
	for _, artifactID := range artifactIDs {
		artifactNodeID, err := mutationArtifactNodeID(artifactID, "")
		if err != nil {
			return Page[Evidence]{Items: []Evidence{}}, err
		}
		artifactNodeIDs = append(artifactNodeIDs, artifactNodeID)
	}
	factLevels := make([]string, 0, len(query.FactLevels))
	for _, level := range query.FactLevels {
		factLevels = append(factLevels, string(level))
	}
	factLevels, err = normalizedFilterValues("fact_level", factLevels)
	if err != nil {
		return Page[Evidence]{Items: []Evidence{}}, err
	}
	for _, level := range factLevels {
		if !validFactLevel(FactLevel(level)) {
			return Page[Evidence]{Items: []Evidence{}}, storageSchemaError("evidence query fact_level is invalid", map[string]any{"fact_level": level}, nil)
		}
	}

	where := []string{cursorJobPredicate(len(artifactIDs) == 0 && query.Producer == "" && len(factLevels) == 0)}
	args := []any{s.jobID}
	if len(artifactNodeIDs) > 0 {
		where = append(where, fmt.Sprintf("artifact_id IN (%s)", placeholders(len(artifactNodeIDs))))
		for _, artifactNodeID := range artifactNodeIDs {
			args = append(args, artifactNodeID)
		}
	}
	if query.Producer != "" {
		where = append(where, "producer = ?")
		args = append(args, query.Producer)
	}
	if len(factLevels) > 0 {
		where = append(where, fmt.Sprintf("fact_level IN (%s)", placeholders(len(factLevels))))
		for _, level := range factLevels {
			args = append(args, level)
		}
	}
	if page.AfterID != "" {
		where = append(where, "evidence_id > ?")
		args = append(args, page.AfterID)
	}
	args = append(args, limit+1)

	querySQL := "SELECT evidence_id, artifact_id, source_node_id, uri, location_json, preview, digest, producer, producer_version, fact_level, confidence FROM evidence WHERE " + strings.Join(where, " AND ") + " ORDER BY evidence_id LIMIT ?"
	rows, err := db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return Page[Evidence]{Items: []Evidence{}}, storageIOError("query graph evidence", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()

	items := make([]Evidence, 0)
	for rows.Next() {
		var evidence Evidence
		var artifactNodeID, locationJSON string
		if err := rows.Scan(&evidence.ID, &artifactNodeID, &evidence.SourceNodeID, &evidence.URI, &locationJSON, &evidence.Preview, &evidence.Digest, &evidence.Producer, &evidence.ProducerVersion, &evidence.FactLevel, &evidence.Confidence); err != nil {
			return Page[Evidence]{Items: []Evidence{}}, storageIOError("scan graph evidence", map[string]any{"job_id": s.jobID}, err)
		}
		evidence.ArtifactID, err = logicalArtifactIDFromNodeID(artifactNodeID)
		if err != nil {
			return Page[Evidence]{Items: []Evidence{}}, err
		}
		evidence.Location, err = decodeStoredLocation(locationJSON, evidence.ID)
		if err != nil {
			return Page[Evidence]{Items: []Evidence{}}, err
		}
		items = append(items, evidence)
	}
	if err := rows.Err(); err != nil {
		return Page[Evidence]{Items: []Evidence{}}, storageIOError("iterate graph evidence", map[string]any{"job_id": s.jobID}, err)
	}
	return finishPage(items, page.Limit, func(evidence Evidence) string { return evidence.ID }), nil
}

// GetJobInfo reads the single job row bound to this store.
func (s *GraphStore) GetJobInfo(ctx context.Context) (GraphJobInfo, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return GraphJobInfo{}, err
	}
	var row graphJobRow
	err = db.QueryRowContext(ctx, `SELECT job_id, status, planned_terminal_status, input_digest, config_digest, semantic_config_digest, started_at, completed_at, report_error_code FROM jobs WHERE job_id = ?`, s.jobID).Scan(&row.JobID, &row.Status, &row.PlannedTerminalStatus, &row.InputDigest, &row.ConfigDigest, &row.SemanticConfigDigest, &row.StartedAt, &row.CompletedAt, &row.ReportErrorCode)
	if errors.Is(err, sql.ErrNoRows) {
		return GraphJobInfo{}, storageReferenceError("graph job does not exist", map[string]any{"job_id": s.jobID}, nil)
	}
	if err != nil {
		return GraphJobInfo{}, storageIOError("lookup graph job", map[string]any{"job_id": s.jobID}, err)
	}
	if err := validateGraphJobRow(row, s.jobID); err != nil {
		return GraphJobInfo{}, err
	}
	return graphJobInfoFromRow(row)
}

// GetCurrentSnapshotInfo reads the current summary and snapshot markers. The
// schema intentionally has no historical snapshots table.
func (s *GraphStore) GetCurrentSnapshotInfo(ctx context.Context) (GraphSnapshotInfo, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return GraphSnapshotInfo{}, err
	}
	var summaryJSON, summaryDigest string
	err = db.QueryRowContext(ctx, `SELECT summary_json, canonical_digest FROM summaries WHERE job_id = ?`, s.jobID).Scan(&summaryJSON, &summaryDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return GraphSnapshotInfo{}, storageReferenceError("current graph snapshot does not exist", map[string]any{"job_id": s.jobID}, nil)
	}
	if err != nil {
		return GraphSnapshotInfo{}, storageIOError("lookup current graph summary", map[string]any{"job_id": s.jobID}, err)
	}
	canonicalSummary, err := common.CanonicalJSON(json.RawMessage(summaryJSON))
	if err != nil {
		return GraphSnapshotInfo{}, storageSchemaError("stored graph summary is invalid", map[string]any{"job_id": s.jobID}, err)
	}
	if !graphHex64Pattern.MatchString(summaryDigest) || common.SHA256Hex(canonicalSummary) != summaryDigest {
		return GraphSnapshotInfo{}, storageSchemaError("stored graph summary digest is invalid", map[string]any{"job_id": s.jobID, "canonical_digest": summaryDigest}, nil)
	}

	markers, err := s.loadSnapshotMarkers(ctx, db)
	if err != nil {
		return GraphSnapshotInfo{}, err
	}
	sequence, err := strconv.ParseUint(markers["snapshot.current_seq"], 10, 64)
	if err != nil {
		return GraphSnapshotInfo{}, storageSchemaError("snapshot.current_seq is invalid", map[string]any{"job_id": s.jobID, "value": markers["snapshot.current_seq"]}, err)
	}
	if !graphHex64Pattern.MatchString(markers["snapshot.current_digest"]) || !graphHex64Pattern.MatchString(markers["snapshot.current_commit_digest"]) {
		return GraphSnapshotInfo{}, storageSchemaError("current snapshot marker digest is invalid", map[string]any{"job_id": s.jobID}, nil)
	}
	if markers["snapshot.current_digest"] != summaryDigest {
		return GraphSnapshotInfo{}, storageSchemaError("snapshot digest does not match current summary", map[string]any{"job_id": s.jobID, "snapshot_digest": markers["snapshot.current_digest"], "summary_digest": summaryDigest}, nil)
	}

	latest, err := s.getLatestCommit(ctx, db)
	if err != nil {
		code, ok := common.CodeOf(err)
		if !ok || code != common.ErrorStoreReferenceInvalid || markers["snapshot.current_commit_id"] != emptySnapshotCommitID || markers["snapshot.current_commit_digest"] != emptySnapshotCommitDigest {
			return GraphSnapshotInfo{}, err
		}
		latest = nil
	}
	if latest != nil {
		if latest.CommitID != markers["snapshot.current_commit_id"] || latest.BatchDigest != markers["snapshot.current_commit_digest"] {
			return GraphSnapshotInfo{}, storageSchemaError("snapshot commit marker does not match latest commit", map[string]any{"job_id": s.jobID, "snapshot_commit_id": markers["snapshot.current_commit_id"], "latest_commit_id": latest.CommitID}, nil)
		}
	}

	return GraphSnapshotInfo{
		JobID:                s.jobID,
		SnapshotID:           markers["snapshot.current_id"],
		SnapshotDigest:       markers["snapshot.current_digest"],
		SnapshotCommitID:     markers["snapshot.current_commit_id"],
		SnapshotCommitDigest: markers["snapshot.current_commit_digest"],
		SnapshotSeq:          sequence,
		Summary:              append(json.RawMessage(nil), canonicalSummary...),
		SummaryDigest:        summaryDigest,
		LatestCommit:         latest,
	}, nil
}

// GetLatestCommit returns the newest batch-level commit audit record.
func (s *GraphStore) GetLatestCommit(ctx context.Context) (GraphCommitRecord, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return GraphCommitRecord{}, err
	}
	commit, err := s.getLatestCommit(ctx, db)
	if err != nil {
		return GraphCommitRecord{}, err
	}
	return *commit, nil
}

// ListCommitHistory returns batch-level commit history in deterministic order.
func (s *GraphStore) ListCommitHistory(ctx context.Context) ([]GraphCommitRecord, error) {
	db, err := s.readerDatabase(ctx)
	if err != nil {
		return []GraphCommitRecord{}, err
	}
	rows, err := db.QueryContext(ctx, `SELECT commit_id, job_id, producer, producer_version, batch_digest, operation_count, committed_at FROM commits WHERE job_id = ? ORDER BY committed_at ASC, commit_id ASC`, s.jobID)
	if err != nil {
		return []GraphCommitRecord{}, storageIOError("query graph commit history", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()

	commits := make([]GraphCommitRecord, 0)
	for rows.Next() {
		commit, err := scanGraphCommit(rows, s.jobID)
		if err != nil {
			return []GraphCommitRecord{}, err
		}
		commits = append(commits, commit)
	}
	if err := rows.Err(); err != nil {
		return []GraphCommitRecord{}, storageIOError("iterate graph commit history", map[string]any{"job_id": s.jobID}, err)
	}
	return commits, nil
}

func (s *GraphStore) readerDatabase(ctx context.Context) (*sql.DB, error) {
	if ctx == nil {
		return nil, storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.database()
}

func (s *GraphStore) loadSnapshotMarkers(ctx context.Context, db *sql.DB) (map[string]string, error) {
	const keys = "('snapshot.current_id', 'snapshot.current_digest', 'snapshot.current_commit_id', 'snapshot.current_commit_digest', 'snapshot.current_seq')"
	rows, err := db.QueryContext(ctx, "SELECT key, value, value_digest, classification FROM metadata WHERE job_id = ? AND key IN "+keys, s.jobID)
	if err != nil {
		return nil, storageIOError("query current snapshot markers", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()
	markers := make(map[string]string, 5)
	for rows.Next() {
		var key, value, valueDigest, classification string
		if err := rows.Scan(&key, &value, &valueDigest, &classification); err != nil {
			return nil, storageIOError("scan current snapshot marker", map[string]any{"job_id": s.jobID}, err)
		}
		if classification != string(common.MetadataCanonical) || common.SHA256Hex([]byte(value)) != valueDigest {
			return nil, storageSchemaError("current snapshot marker metadata is invalid", map[string]any{"job_id": s.jobID, "key": key}, nil)
		}
		markers[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, storageIOError("iterate current snapshot markers", map[string]any{"job_id": s.jobID}, err)
	}
	for _, key := range []string{"snapshot.current_id", "snapshot.current_digest", "snapshot.current_commit_id", "snapshot.current_commit_digest", "snapshot.current_seq"} {
		if markers[key] == "" {
			return nil, storageReferenceError("current snapshot marker is incomplete", map[string]any{"job_id": s.jobID, "key": key}, nil)
		}
	}
	return markers, nil
}

func (s *GraphStore) getLatestCommit(ctx context.Context, db *sql.DB) (*GraphCommitRecord, error) {
	rows, err := db.QueryContext(ctx, `SELECT commit_id, job_id, producer, producer_version, batch_digest, operation_count, committed_at FROM commits WHERE job_id = ? ORDER BY committed_at DESC, commit_id DESC LIMIT 1`, s.jobID)
	if err != nil {
		return nil, storageIOError("query latest graph commit", map[string]any{"job_id": s.jobID}, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, storageIOError("iterate latest graph commit", map[string]any{"job_id": s.jobID}, err)
		}
		return nil, storageReferenceError("graph commit history is empty", map[string]any{"job_id": s.jobID}, nil)
	}
	commit, err := scanGraphCommit(rows, s.jobID)
	if err != nil {
		return nil, err
	}
	return &commit, nil
}

func scanGraphCommit(rows interface{ Scan(...any) error }, expectedJobID string) (GraphCommitRecord, error) {
	var commit GraphCommitRecord
	var operationCount int64
	var committedAt string
	if err := rows.Scan(&commit.CommitID, &commit.JobID, &commit.Producer, &commit.ProducerVersion, &commit.BatchDigest, &operationCount, &committedAt); err != nil {
		return GraphCommitRecord{}, storageIOError("scan graph commit", map[string]any{"job_id": expectedJobID}, err)
	}
	if commit.JobID != expectedJobID {
		return GraphCommitRecord{}, storageSchemaError("query returned a commit from a different job", map[string]any{"commit_id": commit.CommitID, "job_id": commit.JobID, "expected_job_id": expectedJobID}, nil)
	}
	if operationCount < 0 || operationCount > int64(^uint32(0)) {
		return GraphCommitRecord{}, storageSchemaError("commit operation_count is outside supported bounds", map[string]any{"commit_id": commit.CommitID, "operation_count": operationCount}, nil)
	}
	parsed, err := time.Parse(time.RFC3339Nano, committedAt)
	if err != nil {
		return GraphCommitRecord{}, storageSchemaError("commit committed_at is invalid", map[string]any{"commit_id": commit.CommitID, "committed_at": committedAt}, err)
	}
	commit.OperationCount = uint32(operationCount)
	commit.CommittedAt = parsed
	return commit, nil
}

func graphJobInfoFromRow(row graphJobRow) (GraphJobInfo, error) {
	info := GraphJobInfo{
		JobID:                row.JobID,
		Status:               contractv1.JobStatus(row.Status),
		InputDigest:          row.InputDigest,
		ConfigDigest:         row.ConfigDigest,
		SemanticConfigDigest: row.SemanticConfigDigest,
	}
	if row.PlannedTerminalStatus.Valid {
		status := contractv1.JobStatus(row.PlannedTerminalStatus.String)
		info.PlannedTerminalStatus = &status
	}
	if row.StartedAt.Valid {
		startedAt, err := time.Parse(time.RFC3339Nano, row.StartedAt.String)
		if err != nil {
			return GraphJobInfo{}, storageSchemaError("jobs started_at is invalid", map[string]any{"job_id": row.JobID}, err)
		}
		info.StartedAt = &startedAt
	}
	if row.CompletedAt.Valid {
		completedAt, err := time.Parse(time.RFC3339Nano, row.CompletedAt.String)
		if err != nil {
			return GraphJobInfo{}, storageSchemaError("jobs completed_at is invalid", map[string]any{"job_id": row.JobID}, err)
		}
		info.CompletedAt = &completedAt
	}
	if row.ReportErrorCode.Valid {
		info.ReportErrorCode = row.ReportErrorCode.String
	}
	return info, nil
}

func decodeStoredJSONObject(raw json.RawMessage, field, id string) (json.RawMessage, error) {
	canonical, _, err := canonicalJSONObject(raw, true, field, map[string]any{"id": id})
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func decodeStoredLocation(raw string, evidenceID string) (Location, error) {
	canonical, _, err := canonicalJSONObject(json.RawMessage(raw), true, "evidence location", map[string]any{"evidence_id": evidenceID})
	if err != nil {
		return Location{}, err
	}
	location, err := decodeStrictPayload[Location](canonical, map[string]any{"evidence_id": evidenceID})
	if err != nil {
		return Location{}, storageSchemaError("stored evidence location is invalid", map[string]any{"evidence_id": evidenceID}, err)
	}
	if issues := common.ValidateLocation(toCommonLocation(location)); len(issues) > 0 {
		return Location{}, storageSchemaError("stored evidence location is invalid", map[string]any{"evidence_id": evidenceID, "issues": issues}, nil)
	}
	return location, nil
}
