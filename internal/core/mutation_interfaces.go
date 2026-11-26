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

package core

import (
	"context"
	"encoding/json"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// MutationStore is owned by storage. BeginImmediate must serialize writers for a
// Job (including separate Committer instances), reject frozen/non-writable Jobs,
// and provide a consistent transaction snapshot. No capability receives it.
type MutationStore interface {
	BeginImmediate(context.Context, string) (MutationTransaction, error)
}

// StoredMutation holds the complete normalized wire object for content equality.
// Payload and references are immutable snapshots; adapters must not retain mutable
// caller buffers. ArtifactID on Evidence is a logical artifact: identity; the
// adapter maps it to ArtifactNodeID when writing the physical artifact_id FK.
type StoredMutation struct {
	JobID          string
	Kind           string // put_node, put_relation, put_evidence, put_finding, put_preview, put_ai_insight, put_diagnostic
	ID             string
	UniqueKey      string // canonical JSON array; empty if there is no additional key
	Payload        json.RawMessage
	ArtifactNodeID string
}
type ResultEvidence struct{ JobID, ResultType, ResultID, EvidenceID, Role string }
type MutationCommitRecord struct {
	JobID, Producer, ProducerVersion string
	Result                           contract.CommitResult
}

// MutationTransaction returns found=false for missing records. LookupUnique is
// scoped to kind+job; Lookup uses exact physical IDs. ListRelations is a stable
// snapshot of a Job's relations of the requested type, for cycle checks.
// Put and LinkEvidence must enforce the DDL constraints without overwriting
// conflicting content. PutCommit records digest, operation count and audit time.
// Commit must honor cancellation and return success only after atomic durability;
// an error guarantees no changes became visible. Rollback must release resources,
// including after a failed Commit. Methods must preserve StructuredError codes.
type MutationTransaction interface {
	Lookup(context.Context, string, string) (StoredMutation, bool, error)
	LookupUnique(context.Context, string, string) (StoredMutation, bool, error)
	ListRelations(context.Context, string) ([]StoredMutation, error)
	LookupCommit(context.Context, string) (MutationCommitRecord, bool, error)
	Put(context.Context, StoredMutation) error
	LinkEvidence(context.Context, ResultEvidence) error
	PutCommit(context.Context, MutationCommitRecord) error
	Commit(context.Context) error
	Rollback(context.Context) error
}
