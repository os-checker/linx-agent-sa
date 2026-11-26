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
	"strings"
	"time"

	"example.com/linx-agent-sa/internal/common"
	"example.com/linx-agent-sa/internal/core"
)

var _ core.MutationStore = (*GraphStore)(nil)
var _ core.MutationTransaction = (*sqliteMutationTransaction)(nil)

// BeginImmediate opens the event transaction adapter on the GraphStore's
// SQLite connection. The connection remains reserved by the transaction
// object until Commit or Rollback releases it.
func (s *GraphStore) BeginImmediate(ctx context.Context, jobID string) (core.MutationTransaction, error) {
	if ctx == nil {
		return nil, storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if jobID == "" {
		return nil, storageSchemaError("job_id is empty", nil, nil)
	}
	if s == nil || s.db == nil {
		return nil, storageSchemaError("graph store is not open", map[string]any{"job_id": jobID}, nil)
	}
	if s.jobID != jobID {
		return nil, storageReferenceError("mutation job does not match graph store", map[string]any{"job_id": jobID, "store_job_id": s.jobID}, nil)
	}
	if s.readOnly {
		return nil, storageSchemaError("graph store is read-only", map[string]any{"job_id": jobID}, nil)
	}
	if err := ensureGraphStoreWritable(ctx, s.db, jobID); err != nil {
		return nil, err
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, storageIOError("open sqlite mutation connection", map[string]any{"job_id": jobID}, err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = conn.Close()
		return nil, storageIOError("begin immediate sqlite mutation transaction", map[string]any{"job_id": jobID}, err)
	}
	return &sqliteMutationTransaction{conn: conn, jobID: jobID}, nil
}

type sqliteMutationTransaction struct {
	conn  *sql.Conn
	jobID string
	done  bool
}

func (t *sqliteMutationTransaction) check(ctx context.Context) error {
	if t == nil || t.conn == nil {
		return storageSchemaError("mutation transaction is nil or closed", nil, nil)
	}
	if t.done {
		return storageSchemaError("mutation transaction is already closed", map[string]any{"job_id": t.jobID}, nil)
	}
	if ctx == nil {
		return storageSchemaError("context is nil", map[string]any{"job_id": t.jobID}, nil)
	}
	return ctx.Err()
}

func (t *sqliteMutationTransaction) Lookup(ctx context.Context, kind, id string) (core.StoredMutation, bool, error) {
	if err := t.check(ctx); err != nil {
		return core.StoredMutation{}, false, err
	}
	if kind == "" || id == "" {
		return core.StoredMutation{}, false, storageSchemaError("mutation lookup identity is incomplete", map[string]any{"kind": kind, "id": id}, nil)
	}

	switch kind {
	case "put_node":
		var node Node
		var properties string
		err := t.conn.QueryRowContext(ctx, `SELECT node_id, job_id, type, canonical_key, properties_json, producer, producer_version FROM nodes WHERE node_id = ?`, id).Scan(&node.ID, &node.JobID, &node.Type, &node.CanonicalKey, &properties, &node.Producer, &node.ProducerVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return core.StoredMutation{}, false, nil
		}
		if err != nil {
			return core.StoredMutation{}, false, storageIOError("lookup mutation node", map[string]any{"node_id": id}, err)
		}
		node.Properties = json.RawMessage(properties)
		stored, err := storedNodeMutation(node)
		return stored, err == nil, err
	case "put_relation":
		relation, found, err := lookupMutationRelation(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		stored, err := storedRelationMutation(relation)
		return stored, err == nil, err
	case "put_evidence":
		evidence, found, err := lookupMutationEvidence(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		return storedEvidenceMutation(evidence)
	case "put_finding":
		finding, jobID, found, err := lookupMutationFinding(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		return storedFindingMutation(jobID, finding)
	case "put_preview":
		preview, jobID, found, err := lookupMutationPreview(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		return storedPreviewMutation(jobID, preview)
	case "put_ai_insight":
		insight, jobID, found, err := lookupMutationAIInsight(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		return storedAIInsightMutation(jobID, insight)
	case "put_diagnostic":
		diagnostic, jobID, found, err := lookupMutationDiagnostic(ctx, t.conn, id)
		if err != nil || !found {
			return core.StoredMutation{}, found, err
		}
		return storedDiagnosticMutation(jobID, diagnostic)
	default:
		return core.StoredMutation{}, false, storageSchemaError("unsupported mutation kind", map[string]any{"kind": kind}, nil)
	}
}

func (t *sqliteMutationTransaction) LookupUnique(ctx context.Context, kind, key string) (core.StoredMutation, bool, error) {
	if err := t.check(ctx); err != nil {
		return core.StoredMutation{}, false, err
	}
	parts, err := mutationUniqueKeyParts(key)
	if err != nil {
		return core.StoredMutation{}, false, err
	}

	var id string
	switch kind {
	case "put_node":
		if len(parts) != 2 {
			return core.StoredMutation{}, false, storageSchemaError("node unique key has invalid shape", map[string]any{"key": key}, nil)
		}
		err = t.conn.QueryRowContext(ctx, `SELECT node_id FROM nodes WHERE job_id = ? AND type = ? AND canonical_key = ?`, t.jobID, parts[0], parts[1]).Scan(&id)
	case "put_relation":
		if len(parts) != 4 {
			return core.StoredMutation{}, false, storageSchemaError("relation unique key has invalid shape", map[string]any{"key": key}, nil)
		}
		err = t.conn.QueryRowContext(ctx, `SELECT relation_id FROM relations WHERE job_id = ? AND type = ? AND from_node = ? AND to_node = ? AND relation_key = ?`, t.jobID, parts[0], parts[1], parts[2], parts[3]).Scan(&id)
	default:
		return core.StoredMutation{}, false, storageSchemaError("unique lookup is unsupported for mutation kind", map[string]any{"kind": kind}, nil)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return core.StoredMutation{}, false, nil
	}
	if err != nil {
		return core.StoredMutation{}, false, storageIOError("lookup mutation unique identity", map[string]any{"kind": kind, "key": key, "job_id": t.jobID}, err)
	}
	return t.Lookup(ctx, kind, id)
}

func (t *sqliteMutationTransaction) ListRelations(ctx context.Context, relationType string) ([]core.StoredMutation, error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	if relationType == "" {
		return nil, storageSchemaError("relation type is empty", nil, nil)
	}
	rows, err := t.conn.QueryContext(ctx, `SELECT relation_id FROM relations WHERE job_id = ? AND type = ? ORDER BY relation_id`, t.jobID, relationType)
	if err != nil {
		return nil, storageIOError("list mutation relations", map[string]any{"job_id": t.jobID, "type": relationType}, err)
	}

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, storageIOError("scan mutation relation", map[string]any{"job_id": t.jobID, "type": relationType}, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, storageIOError("iterate mutation relations", map[string]any{"job_id": t.jobID, "type": relationType}, err)
	}
	if err := rows.Close(); err != nil {
		return nil, storageIOError("close mutation relation list", map[string]any{"job_id": t.jobID, "type": relationType}, err)
	}

	out := make([]core.StoredMutation, 0, len(ids))
	for _, id := range ids {
		stored, found, err := t.Lookup(ctx, "put_relation", id)
		if err != nil {
			return nil, err
		}
		if !found || stored.JobID != t.jobID {
			return nil, storageSchemaError("relation snapshot is inconsistent", map[string]any{"job_id": t.jobID, "type": relationType, "relation_id": id}, nil)
		}
		out = append(out, stored)
	}
	return out, nil
}

func (t *sqliteMutationTransaction) LookupCommit(ctx context.Context, digest string) (core.MutationCommitRecord, bool, error) {
	if err := t.check(ctx); err != nil {
		return core.MutationCommitRecord{}, false, err
	}
	if !graphHex64Pattern.MatchString(digest) {
		return core.MutationCommitRecord{}, false, storageSchemaError("commit digest is invalid", map[string]any{"digest": digest}, nil)
	}
	var record core.MutationCommitRecord
	var applied int64
	var committedAt string
	err := t.conn.QueryRowContext(ctx, `SELECT job_id, producer, producer_version, commit_id, batch_digest, operation_count, committed_at FROM commits WHERE job_id = ? AND batch_digest = ?`, t.jobID, digest).Scan(&record.JobID, &record.Producer, &record.ProducerVersion, &record.Result.CommitID, &record.Result.Digest, &applied, &committedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return core.MutationCommitRecord{}, false, nil
	}
	if err != nil {
		return core.MutationCommitRecord{}, false, storageIOError("lookup mutation commit", map[string]any{"job_id": t.jobID, "digest": digest}, err)
	}
	if applied < 0 || applied > int64(^uint32(0)) {
		return core.MutationCommitRecord{}, false, storageSchemaError("commit operation_count is outside supported bounds", map[string]any{"job_id": t.jobID, "digest": digest, "operation_count": applied}, nil)
	}
	if err := parseGraphTimestamp(committedAt); err != nil {
		return core.MutationCommitRecord{}, false, storageSchemaError("commit timestamp is invalid", map[string]any{"job_id": t.jobID, "digest": digest}, err)
	}
	record.Result.Applied = uint32(applied)
	return record, true, nil
}

func (t *sqliteMutationTransaction) Put(ctx context.Context, mutation core.StoredMutation) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if mutation.JobID != t.jobID {
		return storageReferenceError("mutation belongs to a different job", map[string]any{"job_id": mutation.JobID, "expected_job_id": t.jobID, "kind": mutation.Kind, "id": mutation.ID}, nil)
	}
	if mutation.ID == "" || len(mutation.Payload) == 0 {
		return storageSchemaError("stored mutation identity or payload is empty", map[string]any{"kind": mutation.Kind, "id": mutation.ID}, nil)
	}

	details := map[string]any{"kind": mutation.Kind, "id": mutation.ID, "job_id": t.jobID}
	switch mutation.Kind {
	case "put_node":
		// event assigns the normalized node identity; the adapter only persists it.
		node, err := decodeStrictPayload[Node](mutation.Payload, details)
		if err != nil {
			return err
		}
		properties, _, err := canonicalJSONObject(node.Properties, true, "properties", details)
		if err != nil {
			return err
		}
		node.Properties = properties
		if node.JobID != t.jobID || node.ID != mutation.ID {
			return storageConflictError("node payload identity differs from stored mutation", details, nil)
		}
		stored, err := storedNodeMutation(node)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putNode(ctx, t.conn, t.jobID, node)
	case "put_relation":
		relation, _, err := normalizeRelationPayload(t.jobID, "", "", mutation.Payload, details)
		if err != nil {
			return err
		}
		stored, err := storedRelationMutation(relation)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putRelation(ctx, t.conn, t.jobID, relation)
	case "put_evidence":
		evidence, _, err := normalizeEvidencePayload(t.jobID, "", "", mutation.Payload, details)
		if err != nil {
			return err
		}
		physicalArtifactID, err := mutationArtifactNodeID(evidence.ArtifactID, mutation.ArtifactNodeID)
		if err != nil {
			return err
		}
		stored, _, err := storedEvidenceMutation(storedEvidence{jobID: t.jobID, evidence: evidence, artifactNodeID: physicalArtifactID})
		if err != nil {
			return err
		}
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putEvidenceWithArtifactNodeID(ctx, t.conn, t.jobID, evidence, physicalArtifactID)
	case "put_finding":
		finding, _, err := normalizeFindingPayload("", mutation.Payload, details)
		if err != nil {
			return err
		}
		stored, _, err := storedFindingMutation(t.jobID, finding)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putFinding(ctx, t.conn, t.jobID, finding)
	case "put_preview":
		preview, _, err := normalizePreviewPayload("", mutation.Payload, details)
		if err != nil {
			return err
		}
		stored, _, err := storedPreviewMutation(t.jobID, preview)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putPreview(ctx, t.conn, t.jobID, preview)
	case "put_ai_insight":
		insight, _, err := normalizeAIInsightPayload("", mutation.Payload, details)
		if err != nil {
			return err
		}
		stored, _, err := storedAIInsightMutation(t.jobID, insight)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putAIInsight(ctx, t.conn, t.jobID, insight)
	case "put_diagnostic":
		diagnostic, _, err := normalizeDiagnosticPayload(t.jobID, "", mutation.Payload, details)
		if err != nil {
			return err
		}
		stored, _, err := storedDiagnosticMutation(t.jobID, diagnostic)
		if err := validateStoredMutation(mutation, stored); err != nil {
			return err
		}
		return putDiagnostic(ctx, t.conn, t.jobID, diagnostic)
	default:
		return storageSchemaError("unsupported mutation kind", map[string]any{"kind": mutation.Kind}, nil)
	}
}

func (t *sqliteMutationTransaction) LinkEvidence(ctx context.Context, link core.ResultEvidence) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if link.JobID != t.jobID {
		return storageReferenceError("result evidence link belongs to a different job", map[string]any{"job_id": link.JobID, "expected_job_id": t.jobID}, nil)
	}
	return putResultEvidenceLink(ctx, t.conn, t.jobID, link.ResultType, link.ResultID, link.EvidenceID, link.Role)
}

func (t *sqliteMutationTransaction) PutCommit(ctx context.Context, record core.MutationCommitRecord) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if record.JobID != t.jobID {
		return storageReferenceError("commit record belongs to a different job", map[string]any{"job_id": record.JobID, "expected_job_id": t.jobID}, nil)
	}
	if record.Producer == "" || record.ProducerVersion == "" || record.Result.CommitID == "" || !graphHex64Pattern.MatchString(record.Result.Digest) {
		return storageSchemaError("commit record is incomplete", map[string]any{"job_id": t.jobID}, nil)
	}
	if record.Result.CommitID != mustCommitID(t.jobID, record.Result.Digest) {
		return storageSchemaError("commit record id does not match stable identity", map[string]any{"job_id": t.jobID, "digest": record.Result.Digest}, nil)
	}

	var existing core.MutationCommitRecord
	var applied int64
	var committedAt string
	err := t.conn.QueryRowContext(ctx, `SELECT job_id, producer, producer_version, commit_id, batch_digest, operation_count, committed_at FROM commits WHERE job_id = ? AND batch_digest = ?`, t.jobID, record.Result.Digest).Scan(&existing.JobID, &existing.Producer, &existing.ProducerVersion, &existing.Result.CommitID, &existing.Result.Digest, &applied, &committedAt)
	if err == nil {
		if applied < 0 || applied > int64(^uint32(0)) {
			return storageSchemaError("existing commit operation_count is outside supported bounds", map[string]any{"job_id": t.jobID, "digest": record.Result.Digest}, nil)
		}
		existing.Result.Applied = uint32(applied)
		if existing.JobID == record.JobID && existing.Producer == record.Producer && existing.ProducerVersion == record.ProducerVersion && existing.Result == record.Result {
			return nil
		}
		return storageConflictError("commit digest already exists with different content", map[string]any{"job_id": t.jobID, "digest": record.Result.Digest}, nil)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return storageIOError("lookup existing mutation commit", map[string]any{"job_id": t.jobID, "digest": record.Result.Digest}, err)
	}

	committedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := t.conn.ExecContext(ctx, `INSERT INTO commits(commit_id, job_id, producer, producer_version, batch_digest, operation_count, committed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, record.Result.CommitID, record.JobID, record.Producer, record.ProducerVersion, record.Result.Digest, record.Result.Applied, committedAt); err != nil {
		return storageIOError("insert mutation commit", map[string]any{"job_id": t.jobID, "digest": record.Result.Digest}, err)
	}
	return nil
}

func (t *sqliteMutationTransaction) Commit(ctx context.Context) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if _, err := t.conn.ExecContext(ctx, "COMMIT"); err != nil {
		return storageIOError("commit sqlite mutation transaction", map[string]any{"job_id": t.jobID}, err)
	}
	t.done = true
	_ = t.conn.Close()
	t.conn = nil
	return nil
}

func (t *sqliteMutationTransaction) Rollback(ctx context.Context) error {
	if t == nil || t.done {
		return nil
	}
	if t.conn == nil {
		t.done = true
		return nil
	}
	cleanupCtx := ctx
	if cleanupCtx == nil || cleanupCtx.Err() != nil {
		cleanupCtx = context.Background()
	}
	var rollbackErr error
	if _, err := t.conn.ExecContext(cleanupCtx, "ROLLBACK"); err != nil && !errors.Is(err, sql.ErrConnDone) {
		rollbackErr = storageIOError("rollback sqlite mutation transaction", map[string]any{"job_id": t.jobID}, err)
	}
	if err := t.conn.Close(); err != nil && rollbackErr == nil {
		rollbackErr = storageIOError("close sqlite mutation connection", map[string]any{"job_id": t.jobID}, err)
	}
	t.done = true
	return rollbackErr
}

func validateStoredMutation(input, normalized core.StoredMutation) error {
	if input.ID != normalized.ID || input.Kind != normalized.Kind || input.JobID != normalized.JobID {
		return storageConflictError("stored mutation identity differs from payload", map[string]any{"kind": input.Kind, "id": input.ID}, nil)
	}
	if input.UniqueKey != normalized.UniqueKey || !canonicalRawEqual(input.Payload, normalized.Payload) {
		return storageConflictError("stored mutation payload differs from normalized payload", map[string]any{"kind": input.Kind, "id": input.ID}, nil)
	}
	if input.Kind == "put_evidence" && input.ArtifactNodeID != normalized.ArtifactNodeID {
		return storageReferenceError("stored evidence artifact mapping differs from payload", map[string]any{"evidence_id": input.ID}, nil)
	}
	return nil
}

func mutationUniqueKeyParts(key string) ([]string, error) {
	if key == "" {
		return nil, storageSchemaError("mutation unique key is empty", nil, nil)
	}
	canonical, err := common.CanonicalJSON(json.RawMessage(key))
	if err != nil || string(canonical) != key {
		return nil, storageSchemaError("mutation unique key is not canonical JSON", map[string]any{"key": key}, err)
	}
	var parts []string
	if err := json.Unmarshal(canonical, &parts); err != nil {
		return nil, storageSchemaError("mutation unique key is not a string array", map[string]any{"key": key}, err)
	}
	return parts, nil
}

func mutationArtifactNodeID(logicalID, suppliedPhysicalID string) (string, error) {
	if !graphArtifactIDPattern.MatchString(logicalID) {
		return "", storageSchemaError("evidence artifact_id is not a logical artifact identity", map[string]any{"artifact_id": logicalID}, nil)
	}
	physicalID := "node:" + strings.TrimPrefix(logicalID, "artifact:")
	if !graphNodeIDPattern.MatchString(physicalID) {
		return "", storageSchemaError("evidence artifact identity is invalid", map[string]any{"artifact_id": logicalID}, nil)
	}
	if suppliedPhysicalID != "" && suppliedPhysicalID != physicalID {
		return "", storageReferenceError("evidence physical artifact mapping differs from logical identity", map[string]any{"artifact_id": logicalID, "artifact_node_id": suppliedPhysicalID}, nil)
	}
	return physicalID, nil
}

func logicalArtifactIDFromNodeID(physicalID string) (string, error) {
	if !graphNodeIDPattern.MatchString(physicalID) {
		return "", storageSchemaError("stored evidence artifact_id is not a node identity", map[string]any{"artifact_node_id": physicalID}, nil)
	}
	return "artifact:" + strings.TrimPrefix(physicalID, "node:"), nil
}

func mustCommitID(jobID, digest string) string {
	id, err := common.StableID("commit", map[string]any{"job_id": jobID, "batch_digest": digest})
	if err != nil {
		return ""
	}
	return id
}

func storedNodeMutation(node Node) (core.StoredMutation, error) {
	key, err := common.CanonicalJSON([]any{node.Type, node.CanonicalKey})
	if err != nil {
		return core.StoredMutation{}, err
	}
	payload, err := common.CanonicalJSON(node)
	if err != nil {
		return core.StoredMutation{}, err
	}
	return core.StoredMutation{JobID: node.JobID, Kind: "put_node", ID: node.ID, UniqueKey: string(key), Payload: payload}, nil
}

func storedRelationMutation(relation Relation) (core.StoredMutation, error) {
	key, err := common.CanonicalJSON([]any{relation.Type, relation.FromNode, relation.ToNode, relation.RelationKey})
	if err != nil {
		return core.StoredMutation{}, err
	}
	payload, err := common.CanonicalJSON(relation)
	if err != nil {
		return core.StoredMutation{}, err
	}
	return core.StoredMutation{JobID: relation.JobID, Kind: "put_relation", ID: relation.ID, UniqueKey: string(key), Payload: payload}, nil
}

type storedEvidence struct {
	jobID          string
	evidence       Evidence
	artifactNodeID string
}

func storedEvidenceMutation(value storedEvidence) (core.StoredMutation, bool, error) {
	logicalArtifactID, err := logicalArtifactIDFromNodeID(value.artifactNodeID)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	value.evidence.ArtifactID = logicalArtifactID
	payload, err := common.CanonicalJSON(value.evidence)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	return core.StoredMutation{JobID: value.jobID, Kind: "put_evidence", ID: value.evidence.ID, Payload: payload, ArtifactNodeID: value.artifactNodeID}, true, nil
}

func storedFindingMutation(jobID string, finding Finding) (core.StoredMutation, bool, error) {
	payload, err := common.CanonicalJSON(finding)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	return core.StoredMutation{JobID: jobID, Kind: "put_finding", ID: finding.ID, Payload: payload}, true, nil
}

func storedPreviewMutation(jobID string, preview Preview) (core.StoredMutation, bool, error) {
	payload, err := common.CanonicalJSON(preview)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	return core.StoredMutation{JobID: jobID, Kind: "put_preview", ID: preview.ID, Payload: payload}, true, nil
}

func storedAIInsightMutation(jobID string, insight AIInsight) (core.StoredMutation, bool, error) {
	payload, err := common.CanonicalJSON(insight)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	return core.StoredMutation{JobID: jobID, Kind: "put_ai_insight", ID: insight.ID, Payload: payload}, true, nil
}

func storedDiagnosticMutation(jobID string, diagnostic Diagnostic) (core.StoredMutation, bool, error) {
	payload, err := common.CanonicalJSON(diagnostic)
	if err != nil {
		return core.StoredMutation{}, false, err
	}
	return core.StoredMutation{JobID: jobID, Kind: "put_diagnostic", ID: diagnostic.ID, Payload: payload}, true, nil
}

func lookupMutationRelation(ctx context.Context, tx graphSQLExecutor, id string) (Relation, bool, error) {
	var relation Relation
	var properties string
	err := tx.QueryRowContext(ctx, `SELECT relation_id, job_id, type, from_node, to_node, relation_key, properties_json, producer, producer_version FROM relations WHERE relation_id = ?`, id).Scan(&relation.ID, &relation.JobID, &relation.Type, &relation.FromNode, &relation.ToNode, &relation.RelationKey, &properties, &relation.Producer, &relation.ProducerVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Relation{}, false, nil
	}
	if err != nil {
		return Relation{}, false, storageIOError("lookup mutation relation", map[string]any{"relation_id": id}, err)
	}
	relation.Properties = json.RawMessage(properties)
	return relation, true, nil
}

func lookupMutationEvidence(ctx context.Context, tx graphSQLExecutor, id string) (storedEvidence, bool, error) {
	var value storedEvidence
	var locationJSON string
	err := tx.QueryRowContext(ctx, `SELECT job_id, evidence_id, artifact_id, source_node_id, uri, location_json, preview, digest, producer, producer_version, fact_level, confidence FROM evidence WHERE evidence_id = ?`, id).Scan(&value.jobID, &value.evidence.ID, &value.artifactNodeID, &value.evidence.SourceNodeID, &value.evidence.URI, &locationJSON, &value.evidence.Preview, &value.evidence.Digest, &value.evidence.Producer, &value.evidence.ProducerVersion, &value.evidence.FactLevel, &value.evidence.Confidence)
	if errors.Is(err, sql.ErrNoRows) {
		return storedEvidence{}, false, nil
	}
	if err != nil {
		return storedEvidence{}, false, storageIOError("lookup mutation evidence", map[string]any{"evidence_id": id}, err)
	}
	if err := decodeJSON([]byte(locationJSON), &value.evidence.Location); err != nil {
		return storedEvidence{}, false, storageSchemaError("stored evidence location is invalid", map[string]any{"evidence_id": id}, err)
	}
	if _, err := logicalArtifactIDFromNodeID(value.artifactNodeID); err != nil {
		return storedEvidence{}, false, err
	}
	return value, true, nil
}

func lookupMutationFinding(ctx context.Context, tx graphSQLExecutor, id string) (Finding, string, bool, error) {
	var finding Finding
	var jobID, details string
	err := tx.QueryRowContext(ctx, `SELECT job_id, finding_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, severity, confidence, subject_id, remediation, origin, status, details_json FROM findings WHERE finding_id = ?`, id).Scan(&jobID, &finding.ID, &finding.RuleID, &finding.RuleVersion, &finding.RulePackID, &finding.RulePackVersion, &finding.RulePackDigest, &finding.Title, &finding.Category, &finding.Severity, &finding.Confidence, &finding.SubjectID, &finding.Remediation, &finding.Origin, &finding.Status, &details)
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, "", false, nil
	}
	if err != nil {
		return Finding{}, "", false, storageIOError("lookup mutation finding", map[string]any{"finding_id": id}, err)
	}
	finding.Details, err = logicalOptionalJSONObject(details, "details", map[string]any{"finding_id": id, "job_id": jobID})
	if err != nil {
		return Finding{}, "", false, err
	}
	finding.EvidenceIDs, err = loadResultEvidenceIDs(ctx, tx, jobID, "finding", id)
	if err != nil {
		return Finding{}, "", false, err
	}
	return finding, jobID, true, nil
}

func lookupMutationPreview(ctx context.Context, tx graphSQLExecutor, id string) (Preview, string, bool, error) {
	var preview Preview
	var jobID string
	err := tx.QueryRowContext(ctx, `SELECT job_id, preview_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, confidence, subject_id, description, origin FROM previews WHERE preview_id = ?`, id).Scan(&jobID, &preview.ID, &preview.RuleID, &preview.RuleVersion, &preview.RulePackID, &preview.RulePackVersion, &preview.RulePackDigest, &preview.Title, &preview.Category, &preview.Confidence, &preview.SubjectID, &preview.Description, &preview.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		return Preview{}, "", false, nil
	}
	if err != nil {
		return Preview{}, "", false, storageIOError("lookup mutation preview", map[string]any{"preview_id": id}, err)
	}
	preview.EvidenceIDs, err = loadResultEvidenceIDs(ctx, tx, jobID, "preview", id)
	if err != nil {
		return Preview{}, "", false, err
	}
	return preview, jobID, true, nil
}

func lookupMutationAIInsight(ctx context.Context, tx graphSQLExecutor, id string) (AIInsight, string, bool, error) {
	var insight AIInsight
	var jobID string
	err := tx.QueryRowContext(ctx, `SELECT job_id, insight_id, title, category, suggested_severity, confidence, subject_id, analysis, remediation, provider, model, prompt_template_version, response_digest FROM ai_insights WHERE insight_id = ?`, id).Scan(&jobID, &insight.ID, &insight.Title, &insight.Category, &insight.SuggestedSeverity, &insight.Confidence, &insight.SubjectID, &insight.Analysis, &insight.Remediation, &insight.Provider, &insight.Model, &insight.PromptTemplateVersion, &insight.ResponseDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return AIInsight{}, "", false, nil
	}
	if err != nil {
		return AIInsight{}, "", false, storageIOError("lookup mutation ai insight", map[string]any{"insight_id": id}, err)
	}
	insight.EvidenceIDs, err = loadResultEvidenceIDs(ctx, tx, jobID, "ai_insight", id)
	if err != nil {
		return AIInsight{}, "", false, err
	}
	return insight, jobID, true, nil
}

func lookupMutationDiagnostic(ctx context.Context, tx graphSQLExecutor, id string) (Diagnostic, string, bool, error) {
	var diagnostic Diagnostic
	var jobID, details string
	var subject, limitation sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT job_id, diagnostic_id, code, level, phase, subject_id, message, limitation, producer, details_json FROM diagnostics WHERE diagnostic_id = ?`, id).Scan(&jobID, &diagnostic.ID, &diagnostic.Code, &diagnostic.Level, &diagnostic.Phase, &subject, &diagnostic.Message, &limitation, &diagnostic.Producer, &details)
	if errors.Is(err, sql.ErrNoRows) {
		return Diagnostic{}, "", false, nil
	}
	if err != nil {
		return Diagnostic{}, "", false, storageIOError("lookup mutation diagnostic", map[string]any{"diagnostic_id": id}, err)
	}
	if subject.Valid {
		diagnostic.SubjectID = subject.String
	}
	if limitation.Valid {
		diagnostic.Limitation = limitation.String
	}
	diagnostic.Details, err = logicalOptionalJSONObject(details, "details", map[string]any{"diagnostic_id": id, "job_id": jobID})
	if err != nil {
		return Diagnostic{}, "", false, err
	}
	return diagnostic, jobID, true, nil
}
