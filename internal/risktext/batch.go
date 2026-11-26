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

package risktext

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// BuildMutationBatch is the risk-fragment handoff. Extractors retain responsibility
// for root/format/registration checks. The committer independently checks all
// sources, producer permissions, identities, ownership, and evidence locations.
func BuildMutationBatch(ctx context.Context, jobID, artifactID, producer, version string, fragments []contract.RiskFragment) (contract.MutationBatch, error) {
	batch := contract.MutationBatch{SchemaVersion: contract.MutationSchemaVersion, Producer: producer, ProducerVersion: version, Operations: []contract.MutationOperation{}, Diagnostics: []contract.Diagnostic{}}
	if err := ctx.Err(); err != nil {
		return batch, err
	}
	if jobID == "" || !nodeID(artifactID) || version == "" || len(fragments) > MaxFragments {
		return batch, common.NewError(common.ErrorRuleBudgetExceeded, "invalid risk batch envelope or fragment budget", nil, nil)
	}
	entries := map[string]contract.MutationOperation{}
	add := func(kind, id string, v any) error {
		raw, err := common.CanonicalJSON(v)
		if err != nil {
			return err
		}
		key := kind + ":" + id
		if old, ok := entries[key]; ok && !bytes.Equal(old.Payload, raw) {
			return common.NewError(common.ErrorStoreIDConflict, "conflicting risk source metadata", nil, nil)
		}
		entries[key] = contract.MutationOperation{Kind: kind, Payload: raw}
		return nil
	}
	count := 0
	for _, f := range fragments {
		if err := ctx.Err(); err != nil {
			return batch, err
		}
		if !nodeID(f.FileID) || !nodeID(f.SourceNodeID) || !strings.HasPrefix(f.URI, "artifact:///") || !contract.RiskProducerAllowsRole(producer, f.SourceRole) {
			return batch, common.NewError(common.ErrorStoreSchemaInvalid, "invalid risk source or producer", nil, nil)
		}
		signals, err := Analyze(ctx, f)
		if err != nil {
			return batch, err
		}
		for _, s := range signals {
			projection := SignalIdentity(s)
			id, err := common.StableID("node", projection)
			if err != nil {
				return batch, err
			}
			key, err := common.CanonicalJSON(projection)
			if err != nil {
				return batch, err
			}
			if utf8.RuneCount(key) > 2048 {
				return batch, common.NewError(common.ErrorStoreSchemaInvalid, "risk source identity exceeds canonical key budget", nil, nil)
			}
			props, err := common.CanonicalJSON(s)
			if err != nil {
				return batch, err
			}
			n := contract.Node{ID: id, JobID: jobID, Type: "RiskSignal", CanonicalKey: string(key), Properties: props, Producer: producer, ProducerVersion: version}
			if _, ok := entries["put_node:"+id]; !ok {
				count++
			}
			if count > MaxSignals {
				return batch, common.NewError(common.ErrorRuleBudgetExceeded, "risk signal budget exceeded", nil, nil)
			}
			if err = add("put_node", id, n); err != nil {
				return batch, err
			}
			rel, err := signalRelation(jobID, "has_risk_signal", f.FileID, id, id, producer, version, map[string]any{})
			if err != nil {
				return batch, err
			}
			if err = add("put_relation", rel.ID, rel); err != nil {
				return batch, err
			}
			if len(f.Entries) > MaxFragmentEntries {
				return batch, common.NewError(common.ErrorRuleBudgetExceeded, "risk entry budget exceeded", nil, nil)
			}
			for _, entry := range f.Entries {
				if err := ctx.Err(); err != nil {
					return batch, err
				}
				if !nodeID(entry.FileID) {
					return batch, common.NewError(common.ErrorStoreSchemaInvalid, "invalid risk reference entry", nil, nil)
				}
				key, err := common.CanonicalJSON(entry.Location)
				if err != nil {
					return batch, err
				}
				rel, err := signalRelation(jobID, "references_signal", entry.FileID, id, string(key), producer, version, map[string]any{"location": entry.Location})
				if err != nil {
					return batch, err
				}
				if err = add("put_relation", rel.ID, rel); err != nil {
					return batch, err
				}
				if len(entries) > contract.MaxMutationOperations {
					return batch, common.NewError(common.ErrorRuleBudgetExceeded, "risk operation budget exceeded", nil, nil)
				}
			}
			previewText := f.EvidenceText
			if previewText == "" {
				previewText = f.Text
			}
			preview := safePreview(previewText)
			ev := contract.Evidence{ArtifactID: "artifact:" + strings.TrimPrefix(artifactID, "node:"), SourceNodeID: id, URI: f.URI, Location: f.Location, Preview: preview, Producer: producer, ProducerVersion: version, FactLevel: s.FactLevel, Confidence: contract.ConfidenceHigh}
			if s.State == "preview" {
				ev.Confidence = contract.ConfidenceMedium
			}
			ev.Digest, _ = common.CanonicalDigest(map[string]any{"source_node_id": id, "uri": f.URI, "location": f.Location, "preview": preview, "signal_version": s.SignalVersion})
			ev.ID, err = common.StableID("evidence", map[string]any{"source_node_id": id, "uri": f.URI, "location": f.Location, "preview_digest": common.SHA256Hex([]byte(preview)), "fact_level": ev.FactLevel, "producer": producer, "producer_version": version})
			if err != nil {
				return batch, err
			}
			if err = add("put_evidence", ev.ID, ev); err != nil {
				return batch, err
			}
		}
	}
	if len(entries) > contract.MaxMutationOperations {
		return batch, common.NewError(common.ErrorRuleBudgetExceeded, "risk operation budget exceeded", nil, nil)
	}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		batch.Operations = append(batch.Operations, entries[key])
	}
	return batch, nil
}

func SignalIdentity(s contract.RiskSignal) map[string]any {
	return map[string]any{"file_id": s.FileID, "object_key": s.ObjectKey, "location": s.Location, "signal_kind": s.SignalKind, "signal_version": s.SignalVersion}
}
func nodeID(s string) bool {
	if !strings.HasPrefix(s, "node:") || len(s) != 69 {
		return false
	}
	for _, r := range s[5:] {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}
func signalRelation(job, typ, from, to, key, producer, version string, props map[string]any) (contract.Relation, error) {
	raw, err := common.CanonicalJSON(props)
	if err != nil {
		return contract.Relation{}, err
	}
	r := contract.Relation{JobID: job, Type: typ, FromNode: from, ToNode: to, RelationKey: key, Properties: raw, Producer: producer, ProducerVersion: version}
	r.ID, err = common.StableID("relation", map[string]any{"type": typ, "from": from, "to": to, "relation_key": key, "producer": producer, "producer_version": version})
	return r, err
}
func safePreview(text string) string {
	// The common policy runs before truncation, so secrets beyond the visible
	// prefix cannot be cut into fragments that evade redaction.
	safe, _, err := common.RedactFields(map[string]any{"preview": text})
	if err != nil {
		return "<redacted>"
	}
	var preview string
	switch v := safe["preview"].(type) {
	case string:
		preview = v
	case common.RedactedValue:
		preview = v.Preview
	default:
		return "<redacted>"
	}
	runes := []rune(preview)
	if len(runes) > 256 {
		preview = string(runes[:255]) + "…"
	}
	return preview
}

// DecodeSignal performs strict producer-side validation. The same wire object
// is also checked against Schema and source ownership by the committer.
func DecodeSignal(raw json.RawMessage) (contract.RiskSignal, error) {
	var s contract.RiskSignal
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, err
	}
	return s, s.Validate()
}
