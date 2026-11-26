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
	"errors"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// BlobMetadata is an injected read-only storage boundary used to check code ranges.
type BlobMetadata interface {
	Size(context.Context, string) (uint64, error)
}
type CommitterOptions struct {
	JobID        string
	Schema       *common.SchemaValidator
	Store        MutationStore
	Capabilities []contract.CapabilityDescriptor // selected, frozen descriptors
	Blobs        BlobMetadata                    // required when validating contains_code
}
type Committer struct {
	job       string
	schema    *common.SchemaValidator
	store     MutationStore
	producers map[string]contract.CapabilityDescriptor
	blobs     BlobMetadata
}
type preparedMutation struct {
	StoredMutation
	object map[string]any
	index  int
}

var mutationSchemas = map[string]common.SchemaID{
	"put_node": common.SchemaNode, "put_relation": common.SchemaRelation, "put_evidence": common.SchemaEvidence,
	"put_finding": common.SchemaFinding, "put_preview": common.SchemaPreview, "put_ai_insight": common.SchemaAIInsight, "put_diagnostic": common.SchemaDiagnostic,
}
var mutationRank = map[string]int{"put_node": 0, "put_relation": 1, "put_evidence": 2, "put_finding": 3, "put_preview": 4, "put_ai_insight": 5, "put_diagnostic": 6}
var emitNames = map[string]string{"put_evidence": "Evidence", "put_finding": "Finding", "put_preview": "Preview", "put_ai_insight": "AIInsight", "put_diagnostic": "Diagnostic"}

func NewCommitter(o CommitterOptions) (*Committer, error) {
	if o.JobID == "" || o.Schema == nil || o.Store == nil {
		return nil, schemaFailure("missing committer dependency")
	}
	c := &Committer{job: o.JobID, schema: o.Schema, store: o.Store, producers: map[string]contract.CapabilityDescriptor{}, blobs: o.Blobs}
	for _, d := range o.Capabilities {
		if !o.Schema.Validate(common.SchemaCapabilityDescriptor, d).Valid {
			return nil, schemaFailure("invalid frozen capability")
		}
		if _, ok := c.producers[d.ID]; ok {
			return nil, schemaFailure("duplicate frozen capability")
		}
		// Retain only values used for authorization, with an independent emits slice.
		d.Emits = append([]string{}, d.Emits...)
		c.producers[d.ID] = d
	}
	return c, nil
}
func (c *Committer) prepare(ctx context.Context, b contract.MutationBatch) ([]preparedMutation, string, error) {
	if b.SchemaVersion != "mutation/v1" || len(b.Operations) > contract.MaxMutationOperations || len(b.Diagnostics) > contract.MaxMutationDiagnostics {
		return nil, "", schemaFailure("invalid batch version or size")
	}
	d, ok := c.producers[b.Producer]
	if !ok || d.Version != b.ProducerVersion {
		return nil, "", schemaFailure("producer is outside frozen plan or version differs")
	}
	ops := append([]contract.MutationOperation{}, b.Operations...)
	for _, diagnostic := range b.Diagnostics {
		raw, err := common.CanonicalJSON(diagnostic)
		if err != nil {
			return nil, "", err
		}
		ops = append(ops, contract.MutationOperation{Kind: "put_diagnostic", Payload: raw})
	}
	out := make([]preparedMutation, 0, len(ops))
	for i, op := range ops {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		sid, ok := mutationSchemas[op.Kind]
		if !ok {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "unknown operation kind", i, nil)
		}
		m, err := safeObject(op.Payload)
		if err != nil {
			return nil, "", mutationError(err, i)
		}
		permission := emitNames[op.Kind]
		if op.Kind == "put_node" || op.Kind == "put_relation" {
			permission = stringField(m, "type")
		}
		allowed := false
		for _, v := range d.Emits {
			if v == permission {
				allowed = true
			}
		}
		if !allowed {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "operation is outside emits permission", i, nil)
		}
		if op.Kind == "put_finding" && stringField(m, "origin") == "ai" {
			if d.ID != "ai.auditor" || d.Phase != contract.PhaseAI {
				return nil, "", evtError(common.ErrorStoreSchemaInvalid, "AI finding requires the registered AI producer", i, nil)
			}
			var f contract.Finding
			raw, _ := json.Marshal(m)
			_ = json.Unmarshal(raw, &f)
			meta, e := contract.AIFindingSource(f)
			if e != nil || meta.ProducerVersion != d.Version {
				return nil, "", evtError(common.ErrorStoreSchemaInvalid, "AI finding provenance differs from producer", i, e)
			}
		} else if (op.Kind == "put_finding" || op.Kind == "put_preview") && d.Phase == contract.PhaseAI {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "AI cannot emit rule results", i, nil)
		}
		if p, exists := m["producer"]; exists && p != b.Producer {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "payload producer mismatch", i, nil)
		}
		if p, exists := m["producer_version"]; exists && p != b.ProducerVersion {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "payload producer version mismatch", i, nil)
		}
		if op.Kind == "put_node" || op.Kind == "put_relation" {
			if stringField(m, "job_id") != c.job {
				return nil, "", evtError(common.ErrorStoreReferenceInvalid, "cross Job mutation", i, nil)
			}
		}
		// Reject a wrongly typed ID/key instead of silently assigning over it.
		for _, field := range []string{"id", "canonical_key"} {
			if v, exists := m[field]; exists {
				if _, ok := v.(string); !ok {
					return nil, "", evtError(common.ErrorStoreSchemaInvalid, "identity field is not a string", i, nil)
				}
			}
		}
		if err = normalizePayload(c.schema, op.Kind, m); err != nil {
			return nil, "", mutationError(err, i)
		}
		if !c.schema.Validate(sid, m).Valid {
			return nil, "", evtError(common.ErrorStoreSchemaInvalid, "invalid mutation payload schema", i, nil)
		}
		raw, err := common.CanonicalJSON(m)
		if err != nil {
			return nil, "", mutationError(err, i)
		}
		unique := ""
		if op.Kind == "put_node" {
			key, _ := common.CanonicalJSON([]any{m["type"], m["canonical_key"]})
			unique = string(key)
		}
		if op.Kind == "put_relation" {
			key, _ := common.CanonicalJSON([]any{m["type"], m["from"], m["to"], m["relation_key"]})
			unique = string(key)
		}
		out = append(out, preparedMutation{StoredMutation: StoredMutation{JobID: c.job, Kind: op.Kind, ID: stringField(m, "id"), UniqueKey: unique, Payload: raw}, object: m, index: i})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return mutationRank[a.Kind] < mutationRank[b.Kind]
		}
		return a.ID < b.ID
	})
	normalized := contract.MutationBatch{Producer: b.Producer, ProducerVersion: b.ProducerVersion, SchemaVersion: b.SchemaVersion, Operations: []contract.MutationOperation{}, Diagnostics: []contract.Diagnostic{}}
	// Keep schema's separate diagnostics collection; digest uses one sorted stream.
	digestOps := []contract.MutationOperation{}
	for _, p := range out {
		op := contract.MutationOperation{Kind: p.Kind, Payload: p.Payload}
		digestOps = append(digestOps, op)
		if p.index < len(b.Operations) {
			normalized.Operations = append(normalized.Operations, op)
		} else {
			var d contract.Diagnostic
			if err := json.Unmarshal(p.Payload, &d); err != nil {
				return nil, "", err
			}
			normalized.Diagnostics = append(normalized.Diagnostics, d)
		}
	}
	if !c.schema.Validate(common.SchemaMutationBatch, normalized).Valid {
		return nil, "", schemaFailure("invalid normalized batch")
	}
	digest, err := common.CanonicalDigest(map[string]any{"job_id": c.job, "schema_version": b.SchemaVersion, "producer": b.Producer, "producer_version": b.ProducerVersion, "operations": digestOps})
	return out, digest, err
}
func (c *Committer) Commit(ctx context.Context, b contract.MutationBatch) (result contract.CommitResult, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	batch, digest, err := c.prepare(ctx, b)
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	tx, err := c.store.BeginImmediate(ctx, c.job)
	if err != nil {
		return result, mutationError(err, -1)
	}
	if tx == nil {
		return result, schemaFailure("store returned nil transaction")
	}
	committed := false
	defer func() {
		if !committed {
			if rollbackErr := tx.Rollback(context.WithoutCancel(ctx)); rollbackErr != nil {
				err = evtError(common.ErrorStoreIO, "mutation rollback failed", -1, errors.Join(err, rollbackErr))
			}
		}
	}()
	result, err = c.applyPrepared(ctx, tx, b, batch, digest)
	if err != nil {
		return contract.CommitResult{}, err
	}
	if err = ctx.Err(); err != nil {
		return contract.CommitResult{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return contract.CommitResult{}, mutationError(err, -1)
	}
	committed = true
	return result, nil
}

// CommitBatches keeps each wire batch within the existing schema limit while
// publishing the complete task output in a single storage transaction.
func (c *Committer) CommitBatches(ctx context.Context, batches []contract.MutationBatch) (results []contract.CommitResult, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if len(batches) == 0 {
		return nil, schemaFailure("empty batch sequence")
	}
	tx, err := c.store.BeginImmediate(ctx, c.job)
	if err != nil {
		return nil, mutationError(err, -1)
	}
	if tx == nil {
		return nil, schemaFailure("store returned nil transaction")
	}
	committed := false
	defer func() {
		if !committed {
			if rollbackErr := tx.Rollback(context.WithoutCancel(ctx)); rollbackErr != nil {
				err = evtError(common.ErrorStoreIO, "mutation rollback failed", -1, errors.Join(err, rollbackErr))
			}
		}
	}()
	for _, b := range batches {
		if b.Producer != batches[0].Producer || b.ProducerVersion != batches[0].ProducerVersion {
			return nil, schemaFailure("batch sequence mixes producers")
		}
		batch, digest, e := c.prepare(ctx, b)
		if e != nil {
			return nil, e
		}
		r, e := c.applyPrepared(ctx, tx, b, batch, digest)
		if e != nil {
			return nil, e
		}
		results = append(results, r)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, mutationError(err, -1)
	}
	committed = true
	return results, nil
}

func (c *Committer) applyPrepared(ctx context.Context, tx MutationTransaction, b contract.MutationBatch, batch []preparedMutation, digest string) (result contract.CommitResult, err error) {
	prior, found, e := tx.LookupCommit(ctx, digest)
	if e != nil {
		return result, mutationError(e, -1)
	}
	if found {
		expectedID, e := common.StableID("commit", map[string]any{"job_id": c.job, "batch_digest": digest})
		if e != nil {
			return result, e
		}
		uniqueIDs := map[string]bool{}
		for _, p := range batch {
			uniqueIDs[p.Kind+":"+p.ID] = true
		}
		if prior.Result.CommitID != expectedID || prior.Result.Applied != uint32(len(uniqueIDs)) || prior.JobID != c.job || prior.Producer != b.Producer || prior.ProducerVersion != b.ProducerVersion || prior.Result.Digest != digest || !c.schema.Validate(common.SchemaCommitResult, prior.Result).Valid {
			return result, schemaFailure("invalid stored commit record")
		}
		if e = ctx.Err(); e != nil {
			return result, e
		}
		return prior.Result, nil
	}
	view := mutationView{schema: c.schema, ctx: ctx, tx: tx, job: c.job, pending: map[string]*preparedMutation{}, unique: map[string]string{}}
	for i := range batch {
		p := &batch[i]
		key := p.Kind + ":" + p.ID
		if old := view.pending[key]; old != nil && string(old.Payload) != string(p.Payload) {
			return result, evtError(common.ErrorStoreIDConflict, "conflicting batch ID", p.index, nil)
		}
		if p.UniqueKey != "" {
			key := p.Kind + ":" + p.UniqueKey
			if id, exists := view.unique[key]; exists && id != p.ID {
				return result, evtError(common.ErrorStoreIDConflict, "conflicting batch unique key", p.index, nil)
			}
			view.unique[key] = p.ID
		}
		view.pending[key] = p
	}
	for i := range batch {
		p := &batch[i]
		if e = ctx.Err(); e != nil {
			return result, e
		}
		existing, ok, e := tx.Lookup(ctx, p.Kind, p.ID)
		if e != nil {
			return result, mutationError(e, p.index)
		}
		if ok && (existing.JobID != c.job || existing.Kind != p.Kind || existing.ID != p.ID || !equalPayload(existing.Payload, p.Payload)) {
			return result, evtError(common.ErrorStoreIDConflict, "stored ID content differs", p.index, nil)
		}
		if p.UniqueKey != "" {
			existing, ok, e = tx.LookupUnique(ctx, p.Kind, p.UniqueKey)
			if e != nil {
				return result, mutationError(e, p.index)
			}
			if ok && (existing.JobID != c.job || existing.Kind != p.Kind || existing.ID != p.ID || !equalPayload(existing.Payload, p.Payload)) {
				return result, evtError(common.ErrorStoreIDConflict, "stored unique key conflicts", p.index, nil)
			}
		}
		if e = c.validateReferences(&view, p); e != nil {
			return result, mutationError(e, p.index)
		}
	}
	// All references are checked before writes. Nodes may refer to one another in
	// properties; physical FKs are then written in node/relation/evidence/result order.
	written := map[string]bool{}
	for _, p := range batch {
		if e = ctx.Err(); e != nil {
			return result, e
		}
		key := p.Kind + ":" + p.ID
		if written[key] {
			continue
		}
		written[key] = true
		if e = tx.Put(ctx, p.StoredMutation); e != nil {
			return result, mutationError(e, p.index)
		}
		if ids, ok := p.object["evidence_ids"].([]any); ok {
			for _, id := range ids {
				if e = ctx.Err(); e != nil {
					return result, e
				}
				link := ResultEvidence{JobID: c.job, ResultType: strings.TrimPrefix(p.Kind, "put_"), ResultID: p.ID, EvidenceID: id.(string), Role: "supporting"}
				if e = tx.LinkEvidence(ctx, link); e != nil {
					return result, mutationError(e, p.index)
				}
			}
		}
	}
	commitID, e := common.StableID("commit", map[string]any{"job_id": c.job, "batch_digest": digest})
	if e != nil {
		return result, e
	}
	result = contract.CommitResult{CommitID: commitID, Digest: digest, Applied: uint32(len(written))}
	record := MutationCommitRecord{JobID: c.job, Producer: b.Producer, ProducerVersion: b.ProducerVersion, Result: result}
	if e = ctx.Err(); e != nil {
		return contract.CommitResult{}, e
	}
	if e = tx.PutCommit(ctx, record); e != nil {
		return contract.CommitResult{}, mutationError(e, -1)
	}
	return result, nil
}

func equalPayload(a, b json.RawMessage) bool {
	ca, e := common.CanonicalJSON(a)
	if e != nil {
		return false
	}
	cb, e := common.CanonicalJSON(b)
	return e == nil && string(ca) == string(cb)
}

var _ contract.MutationCommitter = (*Committer)(nil)

var _ contract.BatchMutationCommitter = (*Committer)(nil)
