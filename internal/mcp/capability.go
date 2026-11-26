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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/python"
	"example.com/linx-agent-sa/internal/risktext"
)

const (
	CapabilityID = "mcp.static"
	Version      = "mcp.static/v1.1"
	TaskType     = "mcp.extract_file"
)

type FileTask struct {
	FileID     string `json:"file_id"`
	ArtifactID string `json:"artifact_id"`
	URI        string `json:"uri"`
	BlobID     string `json:"blob_id"`
}
type Capability struct{}

func NewCapability() *Capability { return &Capability{} }
func (*Capability) Descriptor() contract.CapabilityDescriptor {
	return contract.CapabilityDescriptor{ID: CapabilityID, Version: Version, APIVersion: contract.APIVersion, Kind: "builtin", Phase: contract.PhaseFacts, Core: false, Requires: []string{"input.harvester", "python.parser"}, Optional: []string{}, Consumes: []string{"File", "CodeUnit"}, Emits: []string{"MCPObject", "contains_mcp_object", "handles_mcp_object", "RiskSignal", "has_risk_signal", "Evidence", "Diagnostic"}, Conflicts: []string{}, ConfigSchemaDigest: "a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"}
}
func (*Capability) Validate(ctx context.Context, _ contract.EffectiveConfig) error {
	if ctx == nil {
		return contract.NewError(contract.ErrorCLIInvalidArgument, "nil MCP context", nil, nil)
	}
	return ctx.Err()
}

var nodeIDPattern = regexp.MustCompile(`^node:[a-f0-9]{64}$`)

func validFile(f FileTask) bool {
	u, e := url.Parse(f.URI)
	return e == nil && u.Scheme == "artifact" && u.Host == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawPath == "" && u.User == nil && strings.HasPrefix(f.URI, "artifact:///") && path.Clean(u.Path) == u.Path && !strings.Contains(u.Path, "\\") && nodeIDPattern.MatchString(f.FileID) && nodeIDPattern.MatchString(f.ArtifactID) && f.BlobID != ""
}
func (*Capability) Plan(ctx context.Context, p contract.PlanningContext) ([]contract.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.ArtifactType != contract.ArtifactMCP {
		return []contract.Task{}, nil
	}
	if p.Graph == nil || p.JobID == "" {
		return nil, contract.NewError(contract.ErrorStoreReferenceInvalid, "MCP planning requires graph", nil, nil)
	}
	out := []contract.Task{}
	after := ""
	for {
		page, e := p.Graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{"File"}}, contract.PageRequest{Limit: 1000, AfterID: after})
		if e != nil {
			return nil, e
		}
		for _, n := range page.Items {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var props struct {
				ArtifactID string `json:"artifact_id"`
				URI        string `json:"uri"`
				BlobDigest string `json:"blob_digest"`
			}
			if e := json.Unmarshal(n.Properties, &props); e != nil {
				return nil, e
			}
			ext := strings.ToLower(path.Ext(props.URI))
			if ext != ".json" && ext != ".py" {
				continue
			}
			f := FileTask{n.ID, props.ArtifactID, props.URI, props.BlobDigest}
			if !validFile(f) {
				return nil, contract.NewError(contract.ErrorStoreReferenceInvalid, "invalid MCP file", nil, nil)
			}
			payload, _ := common.CanonicalJSON(f)
			id, _ := common.StableID("task", map[string]any{"kind": TaskType, "job_id": p.JobID, "file": f})
			out = append(out, contract.Task{ID: id, Type: TaskType, Phase: contract.PhaseFacts, SubjectIDs: []string{n.ID}, Producer: CapabilityID, Payload: payload})
		}
		if page.NextAfterID == "" {
			break
		}
		if page.NextAfterID == after {
			return nil, contract.NewError(contract.ErrorStoreReferenceInvalid, "MCP graph pagination did not advance", nil, nil)
		}
		after = page.NextAfterID
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := range out {
		out[i].Sequence = uint64(i)
	}
	return out, nil
}
func (*Capability) Execute(ctx context.Context, e contract.ExecutionContext, t contract.Task) (contract.MutationBatch, error) {
	empty := contract.MutationBatch{SchemaVersion: contract.MutationSchemaVersion, Producer: CapabilityID, ProducerVersion: Version, Operations: []contract.MutationOperation{}, Diagnostics: []contract.Diagnostic{}}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	var file FileTask
	if t.Type != TaskType || json.Unmarshal(t.Payload, &file) != nil || !validFile(file) || e.JobID == "" || e.Blobs == nil {
		return empty, contract.NewError(contract.ErrorStoreReferenceInvalid, "invalid MCP execution task", nil, nil)
	}
	if e.Graph == nil {
		return empty, contract.NewError(contract.ErrorStoreReferenceInvalid, "MCP execution requires graph", nil, nil)
	}
	n, err := e.Graph.GetNode(ctx, file.FileID)
	if err != nil {
		return empty, err
	}
	var saved struct {
		ArtifactID string `json:"artifact_id"`
		URI        string `json:"uri"`
		BlobDigest string `json:"blob_digest"`
	}
	if n.Type != "File" || n.JobID != e.JobID || json.Unmarshal(n.Properties, &saved) != nil || saved.ArtifactID != file.ArtifactID || saved.URI != file.URI || saved.BlobDigest != file.BlobID {
		return empty, contract.NewError(contract.ErrorStoreReferenceInvalid, "MCP task differs from source file", nil, nil)
	}
	x := extraction{file: file, ctx: ctx}
	stat, err := e.Blobs.Stat(ctx, file.BlobID)
	if err != nil {
		return empty, err
	}
	if stat.Size < 0 || stat.Size > MaxFileBytes {
		x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP file exceeds the 64 MiB read budget")
		return buildBatch(ctx, e.JobID, x)
	}
	r, err := e.Blobs.Open(ctx, file.BlobID, contract.BlobRange{Offset: 0, Length: stat.Size})
	if err != nil {
		return empty, err
	}
	if r == nil {
		return empty, contract.NewError(contract.ErrorStoreIO, "missing MCP blob reader", nil, nil)
	}
	src, err := io.ReadAll(io.LimitReader(contextReader{ctx, r}, MaxFileBytes+1))
	closeErr := r.Close()
	if err != nil {
		return empty, err
	}
	if closeErr != nil {
		return empty, closeErr
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if len(src) > MaxFileBytes {
		x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP file exceeds read budget")
		return buildBatch(ctx, e.JobID, x)
	}
	switch strings.ToLower(path.Ext(file.URI)) {
	case ".json":
		x, err = extractJSON(ctx, file, src)
	case ".py":
		var regs []python.MCPRegistration
		var diagnostics []python.MCPLimitation
		regs, diagnostics, err = python.ExtractMCPRegistrations(ctx, file.FileID, src)
		if err != nil && ctx.Err() == nil {
			x.diagnostic("MCP_STATIC_INVALID", "", "Python MCP registrations could not be parsed")
			err = nil
		}
		for _, d := range diagnostics {
			if d.Incomplete {
				code := "RULE_BUDGET_EXCEEDED"
				if strings.HasPrefix(d.Reason, "Python syntax errors") {
					code = "MCP_STATIC_INVALID"
				}
				x.diagnostic(code, d.Pointer, d.Reason)
			} else {
				x.warn(d.Pointer, d.Reason)
			}
		}
		x.diagnostic("MCP_STATIC_COVERAGE", "", "Python MCP checks cover definite imported FastMCP tool decorators and tool(...)(handler), plus official Python SDK add_tool(function); signatures are pinned per SDK; conditional bindings, custom wrappers and dynamic registrations are not inferred")
		for _, reg := range regs {
			if len(x.Objects) >= MaxObjects {
				x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP object limit reached")
				break
			}
			o := contract.MCPObject{ArtifactID: file.ArtifactID, FileID: file.FileID, Kind: "tool", Name: reg.Name, Location: reg.Location, Metadata: contract.MCPMetadata{Fields: map[string]contract.Location{"registration": reg.Location}}}
			if reg.DescriptionLocation.StartByte != nil {
				o.Metadata.Fields["description"] = reg.DescriptionLocation
			}
			x.add(o, reg.HandlerID)
			x.fragment(o, reg.Description, reg.DescriptionLocation, "mcp.registration")
		}
	default:
		x.warn("", "unsupported MCP file type")
	}
	if err != nil {
		return empty, err
	}
	return buildBatch(ctx, e.JobID, x)
}

// safeJSON applies the same redaction and flattening as Mutation Committer,
// before identities are calculated. In particular arguments are never logged.
func safeJSON(v any) (json.RawMessage, error) {
	raw, err := common.CanonicalJSON(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	safe, _, err := common.RedactFields(m)
	if err != nil {
		return nil, err
	}
	var flatten func(any) any
	flatten = func(v any) any {
		switch x := v.(type) {
		case common.RedactedValue:
			return x.Preview
		case map[string]any:
			for k, v := range x {
				x[k] = flatten(v)
			}
		case []any:
			for i, v := range x {
				x[i] = flatten(v)
			}
		}
		return v
	}
	return common.CanonicalJSON(flatten(safe))
}
func buildBatch(ctx context.Context, job string, x extraction) (contract.MutationBatch, error) {
	b := contract.MutationBatch{SchemaVersion: contract.MutationSchemaVersion, Producer: CapabilityID, ProducerVersion: Version, Operations: []contract.MutationOperation{}, Diagnostics: []contract.Diagnostic{}}
	add := func(kind string, v any) error {
		raw, err := common.CanonicalJSON(v)
		if err == nil {
			b.Operations = append(b.Operations, contract.MutationOperation{Kind: kind, Payload: raw})
		}
		return err
	}
	relation := func(kind, from, to string) error {
		r := contract.Relation{JobID: job, Type: kind, FromNode: from, ToNode: to, RelationKey: to, Properties: json.RawMessage(`{}`), Producer: CapabilityID, ProducerVersion: Version}
		r.ID, _ = common.StableID("relation", map[string]any{"type": kind, "from": from, "to": to, "relation_key": to, "producer": CapabilityID, "producer_version": Version})
		return add("put_relation", r)
	}
	ids := map[string]string{}
	handlers := map[string]string{}
	labels := map[string]string{}
	for _, r := range x.Objects {
		if err := ctx.Err(); err != nil {
			return b, err
		}
		raw, err := safeJSON(r.Object)
		if err != nil {
			return b, err
		}
		o, err := contract.DecodeMCPObject(raw)
		if err != nil {
			x.diagnostic("MCP_STATIC_INVALID", "", "MCP object metadata or location cannot be safely represented; object skipped")
			continue
		}
		old, _ := common.StableID("node", r.Object.Identity())
		id, _ := common.StableID("node", o.Identity())
		key, _ := common.CanonicalJSON(o.Identity())
		if len([]rune(string(key))) > 2048 {
			x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP object identity exceeds canonical key budget")
			continue
		}
		ids[old] = id
		handlers[old] = r.HandlerID
		label := []rune(o.Kind + ": " + o.Name)
		if len(label) > 96 {
			label = label[:96]
		}
		labels[old] = string(label)
		if err = add("put_node", contract.Node{ID: id, JobID: job, Type: "MCPObject", CanonicalKey: string(key), Properties: raw, Producer: CapabilityID, ProducerVersion: Version}); err != nil {
			return b, err
		}
		if err = relation("contains_mcp_object", o.FileID, id); err != nil {
			return b, err
		}
		if r.HandlerID != "" {
			if err = relation("handles_mcp_object", id, r.HandlerID); err != nil {
				return b, err
			}
		}
		preview := o.Kind + ": " + o.Name
		if len([]rune(preview)) > 256 {
			preview = string([]rune(preview)[:256])
		}
		ev := contract.Evidence{ArtifactID: "artifact:" + strings.TrimPrefix(o.ArtifactID, "node:"), SourceNodeID: id, URI: x.file.URI, Location: o.Location, Preview: preview, Producer: CapabilityID, ProducerVersion: Version, FactLevel: contract.FactObservation, Confidence: contract.ConfidenceHigh}
		ev.Digest, _ = common.CanonicalDigest(map[string]any{"source_node_id": id, "location": o.Location, "preview": preview})
		ev.ID, _ = common.StableID("evidence", map[string]any{"source_node_id": id, "uri": ev.URI, "location": ev.Location, "preview_digest": common.SHA256Hex([]byte(preview)), "fact_level": ev.FactLevel, "producer": CapabilityID, "producer_version": Version})
		if err = add("put_evidence", ev); err != nil {
			return b, err
		}
	}
	signalCount := 0
	seenFragments := map[string]bool{}
	for _, f := range x.Fragments {
		id, ok := ids[f.ObjectKey]
		if !ok {
			continue
		}
		oldKey := f.ObjectKey
		f.ObjectKey = id
		if f.SourceRole == "mcp.registration" && handlers[oldKey] != "" {
			f.ObjectKey = handlers[oldKey]
		}
		// Normalize provenance before BuildMutationBatch calculates stable IDs.
		raw, err := safeJSON(map[string]any{"location": f.Location, "uri": f.URI})
		if err != nil {
			return b, err
		}
		var p struct {
			Location contract.Location `json:"location"`
			URI      string            `json:"uri"`
		}
		if err = json.Unmarshal(raw, &p); err != nil {
			return b, err
		}
		f.Location = p.Location
		f.URI = p.URI
		identity, _ := common.CanonicalJSON(map[string]any{"role": f.SourceRole, "object": f.ObjectKey, "location": f.Location})
		if seenFragments[string(identity)] {
			continue
		}
		seenFragments[string(identity)] = true
		probe := contract.RiskSignal{FileID: f.FileID, ObjectKey: f.ObjectKey, Location: f.Location, SignalKind: "credential_exfiltration", SignalVersion: contract.RiskSignalVersion}
		key, _ := common.CanonicalJSON(risktext.SignalIdentity(probe))
		if len([]rune(string(key))) > 2048 {
			x.diagnostic("RULE_BUDGET_EXCEEDED", f.Location.JSONPointer, "MCP field exceeds the risk identity budget")
			continue
		}
		one, err := risktext.BuildMutationBatch(ctx, job, x.file.ArtifactID, CapabilityID, Version, []contract.RiskFragment{f})
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return b, err
		}
		if err != nil {
			if code, ok := common.CodeOf(err); !ok || code != common.ErrorRuleBudgetExceeded {
				return b, err
			}
			x.diagnostic("RULE_BUDGET_EXCEEDED", f.Location.JSONPointer, "MCP fragment exceeded analyzer budget")
			continue
		}
		count := 0
		for _, op := range one.Operations {
			if op.Kind == "put_node" {
				count++
			}
		}
		if signalCount+count > risktext.MaxSignals {
			x.diagnostic("RULE_BUDGET_EXCEEDED", "", "MCP signal budget reached; remaining candidates were not analyzed")
			break
		}
		signalCount += count
		if err := labelRiskEvidence(&one, labels[oldKey]); err != nil {
			return b, err
		}
		b.Operations = append(b.Operations, one.Operations...)
	}
	for _, i := range x.Issues {
		level := "WARN"
		if i.Code == "MCP_STATIC_COVERAGE" {
			level = "INFO"
		}
		raw, err := safeJSON(map[string]any{"code": i.Code, "level": level, "phase": contract.PhaseFacts, "subject_id": x.file.FileID, "message": "MCP static scan coverage", "limitation": i.Reason, "producer": CapabilityID, "details": map[string]any{"json_pointer": i.Pointer, "coverage_impact": coverageImpact(i.Incomplete)}})
		if err != nil {
			return b, err
		}
		var projection map[string]any
		_ = json.Unmarshal(raw, &projection)
		id, _ := common.StableID("diagnostic", projection)
		projection["id"] = id
		raw, _ = common.CanonicalJSON(projection)
		var d contract.Diagnostic
		_ = json.Unmarshal(raw, &d)
		b.Diagnostics = append(b.Diagnostics, d)
	}
	if err := ctx.Err(); err != nil {
		return b, err
	}
	return b, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Keep the object name visible beside its field location in existing report
// evidence, without adding names or metadata to the risk-matching text.
func labelRiskEvidence(batch *contract.MutationBatch, label string) error {
	for i, op := range batch.Operations {
		if op.Kind != "put_evidence" {
			continue
		}
		var ev contract.Evidence
		if err := json.Unmarshal(op.Payload, &ev); err != nil {
			return err
		}
		raw, err := safeJSON(map[string]any{"preview": label + "\n" + ev.Preview})
		if err != nil {
			return err
		}
		var value struct {
			Preview string `json:"preview"`
		}
		if err = json.Unmarshal(raw, &value); err != nil {
			return err
		}
		preview := []rune(value.Preview)
		if len(preview) > 256 {
			preview = preview[:255]
			preview = append(preview, '…')
		}
		ev.Preview = string(preview)
		ev.Digest, _ = common.CanonicalDigest(map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview": ev.Preview, "signal_version": contract.RiskSignalVersion})
		ev.ID, _ = common.StableID("evidence", map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview_digest": common.SHA256Hex([]byte(ev.Preview)), "fact_level": ev.FactLevel, "producer": ev.Producer, "producer_version": ev.ProducerVersion})
		batch.Operations[i].Payload, err = common.CanonicalJSON(ev)
		if err != nil {
			return err
		}
	}
	return nil
}

// coverageImpact is independent of WARN/INFO: unsupported static forms are
// informational boundaries, while invalid supported input and dropped work
// make an otherwise successful capability result incomplete.
func coverageImpact(incomplete bool) string {
	if incomplete {
		return "incomplete"
	}
	return "informational"
}
