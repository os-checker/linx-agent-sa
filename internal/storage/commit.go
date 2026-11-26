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
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contractv1 "example.com/linx-agent-sa/internal/contract/v1"
)

const resultEvidenceRole = "supporting"

var (
	graphNodeIDPattern       = regexp.MustCompile(`^node:[a-f0-9]{64}$`)
	graphArtifactIDPattern   = regexp.MustCompile(`^artifact:[a-f0-9]{64}$`)
	graphEvidenceIDPattern   = regexp.MustCompile(`^evidence:[a-f0-9]{64}$`)
	graphFindingIDPattern    = regexp.MustCompile(`^finding:[a-f0-9]{64}$`)
	graphPreviewIDPattern    = regexp.MustCompile(`^preview:[a-f0-9]{64}$`)
	graphAIInsightIDPattern  = regexp.MustCompile(`^ai-insight:[a-f0-9]{64}$`)
	graphDiagnosticIDPattern = regexp.MustCompile(`^diagnostic:[a-f0-9]{64}$`)
	graphHex64Pattern        = regexp.MustCompile(`^[a-f0-9]{64}$`)
	diagnosticCodePattern    = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
)

type graphSQLExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

var graphNodePropertyRequirements = map[string][]nodePropertyRequirement{
	"MCPObject":          {{name: "artifact_id", kind: propertyString}, {name: "file_id", kind: propertyString}, {name: "kind", kind: propertyString}, {name: "location", kind: propertyLocation}, {name: "name", kind: propertyString}, {name: "metadata", kind: propertyObject}},
	"RiskSignal":         {{name: "file_id", kind: propertyString}, {name: "source_node_id", kind: propertyString}, {name: "object_key", kind: propertyString}, {name: "location", kind: propertyLocation}, {name: "source_role", kind: propertyString}, {name: "context", kind: propertyString}, {name: "signal_kind", kind: propertyString}, {name: "signal_version", kind: propertyString}, {name: "state", kind: propertyString}, {name: "fact_level", kind: propertyFactLevel}},
	"Source":             {{name: "uri", kind: propertyString}, {name: "input_kind", kind: propertyString}, {name: "digest", kind: propertyHex64}},
	"Artifact":           {{name: "uri", kind: propertyString}, {name: "kind", kind: propertyString}, {name: "root_input_digest", kind: propertyHex64}},
	"Directory":          {{name: "uri", kind: propertyString}, {name: "artifact_id", kind: propertyString}},
	"File":               {{name: "uri", kind: propertyString}, {name: "artifact_id", kind: propertyString}, {name: "blob_digest", kind: propertyHex64}, {name: "file_type", kind: propertyString}},
	"Agent":              {{name: "name", kind: propertyString}, {name: "entry_uri", kind: propertyString}, {name: "artifact_id", kind: propertyString}, {name: "fact_level", kind: propertyFactLevel}},
	"SKILL":              {{name: "name", kind: propertyString}, {name: "entry_uri", kind: propertyString}, {name: "artifact_id", kind: propertyString}, {name: "fact_level", kind: propertyFactLevel}},
	"Manifest":           {{name: "file_id", kind: propertyString}, {name: "manifest_kind", kind: propertyString}, {name: "document_pointer", kind: propertyString}},
	"Permission":         {{name: "profile_id", kind: propertyString}, {name: "policy_tag", kind: propertyString}, {name: "scope", kind: propertyString}, {name: "fact_level", kind: propertyFactLevel}},
	"Tool":               {{name: "profile_id", kind: propertyString}, {name: "tool_identity", kind: propertyString}, {name: "config_digest", kind: propertyHex64}},
	"Endpoint":           {{name: "owner_node_id", kind: propertyString}, {name: "scheme", kind: propertyString}, {name: "host", kind: propertyString}, {name: "port", kind: propertyIntegerOrNull}, {name: "path_template", kind: propertyString}},
	"Dependency":         {{name: "profile_id", kind: propertyString}, {name: "ecosystem", kind: propertyString}, {name: "normalized_name", kind: propertyString}, {name: "exact_version", kind: propertyString}, {name: "location", kind: propertyLocation}},
	"CodeUnit":           {{name: "file_id", kind: propertyString}, {name: "kind", kind: propertyString}, {name: "start_byte", kind: propertyInteger}, {name: "end_byte", kind: propertyInteger}, {name: "parser_version", kind: propertyString}},
	"Call":               {{name: "code_unit_id", kind: propertyString}, {name: "api_identity", kind: propertyString}, {name: "location", kind: propertyLocation}, {name: "argument_state", kind: propertyArgumentState}},
	"SensitiveMaterial":  {{name: "owner_node_id", kind: propertyString}, {name: "kind", kind: propertyString}, {name: "location", kind: propertyLocation}, {name: "value_digest", kind: propertyHex64}, {name: "placeholder", kind: propertyBool}},
	"LocalFlow":          {{name: "code_unit_id", kind: propertyString}, {name: "source_id", kind: propertyString}, {name: "sink_id", kind: propertyString}, {name: "path_ids", kind: propertyArray}, {name: "complete", kind: propertyBool}, {name: "sink_kind", kind: propertyString}, {name: "fact_level", kind: propertyFactLevel}},
	"VulnerabilityMatch": {{name: "dependency_id", kind: propertyString}, {name: "dataset_id", kind: propertyString}, {name: "osv_id", kind: propertyString}, {name: "affected_range_id", kind: propertyString}, {name: "match_status", kind: propertyString}, {name: "effective_severity", kind: propertyString}},
}

type propertyKind int

const (
	propertyString propertyKind = iota
	propertyHex64
	propertyFactLevel
	propertyArgumentState
	propertyInteger
	propertyIntegerOrNull
	propertyBool
	propertyArray
	propertyLocation
	propertyObject
)

type nodePropertyRequirement struct {
	name string
	kind propertyKind
}

var graphRelationEndpointRules = map[string]relationEndpointRule{
	"contains_mcp_object":   {from: []string{"File"}, to: []string{"MCPObject"}},
	"handles_mcp_object":    {from: []string{"MCPObject"}, to: []string{"CodeUnit"}},
	"has_risk_signal":       {from: []string{"File"}, to: []string{"RiskSignal"}},
	"references_signal":     {from: []string{"File"}, to: []string{"RiskSignal"}},
	"contains":              {from: []string{"Artifact", "Directory"}, to: []string{"Directory", "File"}},
	"profiles":              {from: []string{"Artifact"}, to: []string{"Agent", "SKILL"}},
	"declares":              {from: []string{"Artifact", "Agent", "SKILL"}, to: []string{"Manifest", "Permission", "Tool", "Endpoint", "Dependency"}},
	"contains_code":         {from: []string{"File"}, to: []string{"CodeUnit"}},
	"invokes":               {from: []string{"CodeUnit"}, to: []string{"Call"}},
	"targets":               {from: []string{"Call", "Tool"}, to: []string{"Tool", "Endpoint"}},
	"defines_sensitive":     {from: []string{"File", "CodeUnit"}, to: []string{"SensitiveMaterial"}},
	"has_local_flow":        {from: []string{"CodeUnit"}, to: []string{"LocalFlow"}},
	"matches_vulnerability": {from: []string{"Dependency"}, to: []string{"VulnerabilityMatch"}},
	"derived_from":          {anyRegistered: true},
}

type relationEndpointRule struct {
	from          []string
	to            []string
	anyRegistered bool
}

var graphDataSchemaDDL = []string{
	`CREATE TABLE IF NOT EXISTS rule_packs (
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  pack_id TEXT NOT NULL,
  version TEXT NOT NULL,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('default','config','cli')),
  schema_version TEXT NOT NULL,
  engine_range TEXT NOT NULL,
  digest TEXT NOT NULL CHECK(length(digest)=64),
  rule_count INTEGER NOT NULL CHECK(rule_count>=0),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)),
  PRIMARY KEY(job_id, pack_id, version)
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS capability_runs (
  run_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  capability_id TEXT NOT NULL,
  capability_version TEXT NOT NULL,
  phase TEXT NOT NULL,
  task_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PLANNED','RUNNING','SUCCEEDED','FAILED','SKIPPED','CANCELLED')),
  duration_ms INTEGER CHECK(duration_ms>=0),
  error_code TEXT,
  UNIQUE(job_id, capability_id, task_id)
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS nodes (
  node_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  canonical_key TEXT NOT NULL,
  properties_json TEXT NOT NULL CHECK(json_valid(properties_json)),
  producer TEXT NOT NULL,
  producer_version TEXT NOT NULL,
  UNIQUE(job_id, type, canonical_key)
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_nodes_job_type ON nodes(job_id, type, node_id);`,
	`CREATE TABLE IF NOT EXISTS relations (
  relation_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  from_node TEXT NOT NULL REFERENCES nodes(node_id),
  to_node TEXT NOT NULL REFERENCES nodes(node_id),
  relation_key TEXT NOT NULL,
  properties_json TEXT NOT NULL CHECK(json_valid(properties_json)),
  producer TEXT NOT NULL,
  producer_version TEXT NOT NULL,
  UNIQUE(type, from_node, to_node, relation_key)
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_rel_from ON relations(job_id, from_node, type, relation_id);`,
	`CREATE INDEX IF NOT EXISTS idx_rel_to ON relations(job_id, to_node, type, relation_id);`,
	`CREATE TABLE IF NOT EXISTS evidence (
  evidence_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL REFERENCES nodes(node_id),
  source_node_id TEXT NOT NULL REFERENCES nodes(node_id),
  uri TEXT NOT NULL CHECK(uri LIKE 'artifact:///%'),
  location_json TEXT NOT NULL CHECK(json_valid(location_json)),
  preview TEXT NOT NULL,
  digest TEXT NOT NULL CHECK(length(digest)=64),
  producer TEXT NOT NULL,
  producer_version TEXT NOT NULL,
  fact_level TEXT NOT NULL CHECK(fact_level IN ('observation','inference','unresolved')),
  confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW'))
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_evidence_subject ON evidence(job_id, artifact_id, source_node_id, evidence_id);`,
	`CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  rule_pack_id TEXT NOT NULL,
  rule_pack_version TEXT NOT NULL,
  rule_pack_digest TEXT NOT NULL CHECK(length(rule_pack_digest)=64 OR rule_pack_digest=''),
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
  confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW')),
  subject_id TEXT NOT NULL REFERENCES nodes(node_id),
  remediation TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('rule','ai')),
  status TEXT NOT NULL CHECK(status='formal'),
  details_json TEXT NOT NULL CHECK(json_valid(details_json)),
  CHECK((origin='rule' AND length(rule_id)>0 AND length(rule_version)>0 AND length(rule_pack_id)>0 AND length(rule_pack_version)>0 AND length(rule_pack_digest)=64) OR (origin='ai' AND rule_id='' AND rule_version='' AND rule_pack_id='' AND rule_pack_version='' AND rule_pack_digest=''))
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_findings_report ON findings(job_id, severity, category, finding_id);`,
	`CREATE TABLE IF NOT EXISTS previews (
  preview_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  rule_pack_id TEXT NOT NULL,
  rule_pack_version TEXT NOT NULL,
  rule_pack_digest TEXT NOT NULL CHECK(length(rule_pack_digest)=64),
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW')),
  subject_id TEXT NOT NULL REFERENCES nodes(node_id),
  description TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin='rule'),
  details_json TEXT NOT NULL CHECK(json_valid(details_json))
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS ai_insights (
  insight_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  suggested_severity TEXT NOT NULL CHECK(suggested_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
  confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW')),
  subject_id TEXT NOT NULL REFERENCES nodes(node_id),
  analysis TEXT NOT NULL,
  remediation TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  prompt_template_version TEXT NOT NULL,
  response_digest TEXT NOT NULL CHECK(length(response_digest)=64),
  details_json TEXT NOT NULL CHECK(json_valid(details_json))
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS result_evidence (
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  result_type TEXT NOT NULL CHECK(result_type IN ('finding','preview','ai_insight')),
  result_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id),
  role TEXT NOT NULL,
  PRIMARY KEY(result_type, result_id, evidence_id)
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_result_evidence_job ON result_evidence(job_id, result_type, result_id);`,
	`CREATE TABLE IF NOT EXISTS diagnostics (
  diagnostic_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  level TEXT NOT NULL CHECK(level IN ('INFO','WARN','ERROR')),
  phase TEXT NOT NULL,
  subject_id TEXT,
  message TEXT NOT NULL,
  limitation TEXT,
  producer TEXT NOT NULL,
  details_json TEXT NOT NULL CHECK(json_valid(details_json))
) STRICT;`,
	`CREATE INDEX IF NOT EXISTS idx_diagnostics_report ON diagnostics(job_id, level, code, diagnostic_id);`,
	`CREATE TABLE IF NOT EXISTS summaries (
  job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
  summary_json TEXT NOT NULL CHECK(json_valid(summary_json)),
  canonical_digest TEXT NOT NULL CHECK(length(canonical_digest)=64)
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS metadata (
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  value_digest TEXT NOT NULL CHECK(length(value_digest)=64),
  classification TEXT NOT NULL CHECK(classification IN ('canonical','runtime','secret_ref')),
  PRIMARY KEY(job_id, key)
) STRICT;`,
	`CREATE TABLE IF NOT EXISTS commits (
  commit_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  producer TEXT NOT NULL,
  producer_version TEXT NOT NULL,
  batch_digest TEXT NOT NULL CHECK(length(batch_digest)=64),
  operation_count INTEGER NOT NULL CHECK(operation_count>=0),
  committed_at TEXT NOT NULL,
  UNIQUE(job_id, batch_digest)
) STRICT;`,
}

func withImmediateSQLTransaction(ctx context.Context, db *sql.DB, fn func(graphSQLExecutor) error) (err error) {
	if ctx == nil {
		return storageSchemaError("context is nil", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil {
		return storageSchemaError("sqlite database handle is nil", nil, nil)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return storageIOError("open sqlite connection", nil, err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			wrapped := storageIOError("close sqlite connection", nil, closeErr)
			if err != nil {
				err = errors.Join(err, wrapped)
			} else {
				err = wrapped
			}
		}
	}()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return storageIOError("begin immediate sqlite transaction", nil, err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if _, rollbackErr := conn.ExecContext(context.Background(), "ROLLBACK"); rollbackErr != nil {
			wrapped := storageIOError("rollback sqlite transaction", nil, rollbackErr)
			if err != nil {
				err = errors.Join(err, wrapped)
			} else {
				err = wrapped
			}
		}
	}()

	if err = fn(conn); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, "COMMIT"); err != nil {
		return storageIOError("commit sqlite transaction", nil, err)
	}
	committed = true
	return nil
}

func ensureGraphDataSchema(ctx context.Context, tx graphSQLExecutor) error {
	for _, stmt := range graphDataSchemaDDL {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return storageIOError("create graph data table", map[string]any{"statement": stmt}, err)
		}
	}
	return nil
}

func normalizeRelationPayload(jobID, batchProducer, batchProducerVersion string, raw json.RawMessage, details map[string]any) (Relation, json.RawMessage, error) {
	relation, err := decodeStrictPayload[Relation](raw, details)
	if err != nil {
		return Relation{}, nil, err
	}
	props, _, err := canonicalJSONObject(relation.Properties, true, "properties", details)
	if err != nil {
		return Relation{}, nil, err
	}
	relation.Properties = props
	if err := validateRelation(jobID, batchProducer, batchProducerVersion, relation, details); err != nil {
		return Relation{}, nil, err
	}
	canonical, err := common.CanonicalJSON(relation)
	if err != nil {
		return Relation{}, nil, storageSchemaError("canonicalize relation payload", details, err)
	}
	return relation, canonical, nil
}

func normalizeEvidencePayload(jobID, batchProducer, batchProducerVersion string, raw json.RawMessage, details map[string]any) (Evidence, json.RawMessage, error) {
	evidence, err := decodeStrictPayload[Evidence](raw, details)
	if err != nil {
		return Evidence{}, nil, err
	}
	if err := validateEvidence(jobID, batchProducer, batchProducerVersion, evidence, details); err != nil {
		return Evidence{}, nil, err
	}
	canonical, err := common.CanonicalJSON(evidence)
	if err != nil {
		return Evidence{}, nil, storageSchemaError("canonicalize evidence payload", details, err)
	}
	return evidence, canonical, nil
}

func normalizeFindingPayload(batchProducer string, raw json.RawMessage, details map[string]any) (Finding, json.RawMessage, error) {
	finding, err := decodeStrictPayload[Finding](raw, details)
	if err != nil {
		return Finding{}, nil, err
	}
	finding.EvidenceIDs = sortedUniqueStrings(finding.EvidenceIDs)
	finding.Details, err = canonicalOptionalJSONObject(finding.Details, "details", details)
	if err != nil {
		return Finding{}, nil, err
	}
	if err := validateFinding(batchProducer, finding, details); err != nil {
		return Finding{}, nil, err
	}
	canonical, err := common.CanonicalJSON(finding)
	if err != nil {
		return Finding{}, nil, storageSchemaError("canonicalize finding payload", details, err)
	}
	return finding, canonical, nil
}

func normalizePreviewPayload(batchProducer string, raw json.RawMessage, details map[string]any) (Preview, json.RawMessage, error) {
	preview, err := decodeStrictPayload[Preview](raw, details)
	if err != nil {
		return Preview{}, nil, err
	}
	preview.EvidenceIDs = sortedUniqueStrings(preview.EvidenceIDs)
	if err := validatePreview(batchProducer, preview, details); err != nil {
		return Preview{}, nil, err
	}
	canonical, err := common.CanonicalJSON(preview)
	if err != nil {
		return Preview{}, nil, storageSchemaError("canonicalize preview payload", details, err)
	}
	return preview, canonical, nil
}

func normalizeAIInsightPayload(batchProducer string, raw json.RawMessage, details map[string]any) (AIInsight, json.RawMessage, error) {
	insight, err := decodeStrictPayload[AIInsight](raw, details)
	if err != nil {
		return AIInsight{}, nil, err
	}
	insight.EvidenceIDs = sortedUniqueStrings(insight.EvidenceIDs)
	if err := validateAIInsight(batchProducer, insight, details); err != nil {
		return AIInsight{}, nil, err
	}
	canonical, err := common.CanonicalJSON(insight)
	if err != nil {
		return AIInsight{}, nil, storageSchemaError("canonicalize ai insight payload", details, err)
	}
	return insight, canonical, nil
}

func normalizeDiagnosticPayload(jobID, batchProducer string, raw json.RawMessage, details map[string]any) (Diagnostic, json.RawMessage, error) {
	diagnostic, err := decodeStrictPayload[Diagnostic](raw, details)
	if err != nil {
		return Diagnostic{}, nil, err
	}
	return normalizeDiagnostic(jobID, batchProducer, diagnostic, details)
}

func normalizeDiagnostic(jobID, batchProducer string, diagnostic Diagnostic, details map[string]any) (Diagnostic, json.RawMessage, error) {
	var err error
	diagnostic.Details, err = canonicalOptionalJSONObject(diagnostic.Details, "details", details)
	if err != nil {
		return Diagnostic{}, nil, err
	}
	if err := validateDiagnostic(jobID, batchProducer, diagnostic, details); err != nil {
		return Diagnostic{}, nil, err
	}
	canonical, err := common.CanonicalJSON(diagnostic)
	if err != nil {
		return Diagnostic{}, nil, storageSchemaError("canonicalize diagnostic payload", details, err)
	}
	return diagnostic, canonical, nil
}

func decodeStrictPayload[T any](raw json.RawMessage, details map[string]any) (T, error) {
	var out T
	canonical, err := common.CanonicalJSON(raw)
	if err != nil {
		return out, storageSchemaError("mutation payload is not canonicalizable json", details, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return out, storageSchemaError("mutation payload does not match operation schema", details, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return out, storageSchemaError("mutation payload has trailing data", details, err)
	}
	return out, nil
}

func validateRelation(jobID, batchProducer, batchProducerVersion string, relation Relation, details map[string]any) error {
	if err := ValidateRelationRecordIdentity(relation); err != nil {
		return err
	}
	if relation.JobID != jobID {
		return storageReferenceError("relation belongs to a different job", withDetail(details, "relation_job_id", relation.JobID), nil)
	}
	if !graphNodeIDPattern.MatchString(relation.FromNode) || !graphNodeIDPattern.MatchString(relation.ToNode) {
		return storageSchemaError("relation endpoint id is invalid", withDetail(withDetail(details, "from", relation.FromNode), "to", relation.ToNode), nil)
	}
	if _, ok := graphRelationEndpointRules[relation.Type]; !ok {
		return storageSchemaError("relation type is not registered", withDetail(details, "type", relation.Type), nil)
	}
	if err := validatePayloadProducer("relation", relation.Producer, relation.ProducerVersion, batchProducer, batchProducerVersion, details); err != nil {
		return err
	}
	expectedID, err := expectedRelationID(relation)
	if err != nil {
		return err
	}
	if relation.ID != expectedID {
		return storageSchemaError("relation id does not match stable identity", withDetail(withDetail(details, "relation_id", relation.ID), "expected_relation_id", expectedID), nil)
	}
	return nil
}

func validateEvidence(jobID, batchProducer, batchProducerVersion string, evidence Evidence, details map[string]any) error {
	_ = jobID
	if !graphEvidenceIDPattern.MatchString(evidence.ID) {
		return storageSchemaError("evidence id is invalid", withDetail(details, "evidence_id", evidence.ID), nil)
	}
	if !graphArtifactIDPattern.MatchString(evidence.ArtifactID) || !graphNodeIDPattern.MatchString(evidence.SourceNodeID) {
		return storageSchemaError("evidence node references are required", withDetail(withDetail(details, "artifact_id", evidence.ArtifactID), "source_node_id", evidence.SourceNodeID), nil)
	}
	if !strings.HasPrefix(evidence.URI, "artifact:///") {
		return storageSchemaError("evidence uri must use artifact scheme", withDetail(details, "uri", evidence.URI), nil)
	}
	if utf8.RuneCountInString(evidence.Preview) > 256 {
		return storageSchemaError("evidence preview is too long", withDetail(details, "preview_length", utf8.RuneCountInString(evidence.Preview)), nil)
	}
	if !graphHex64Pattern.MatchString(evidence.Digest) {
		return storageSchemaError("evidence digest is invalid", withDetail(details, "digest", evidence.Digest), nil)
	}
	if !validFactLevel(evidence.FactLevel) {
		return storageSchemaError("evidence fact_level is invalid", withDetail(details, "fact_level", evidence.FactLevel), nil)
	}
	if !validConfidence(evidence.Confidence) {
		return storageSchemaError("evidence confidence is invalid", withDetail(details, "confidence", evidence.Confidence), nil)
	}
	if issues := common.ValidateLocation(toCommonLocation(evidence.Location)); len(issues) > 0 {
		return storageSchemaError("evidence location is invalid", withDetail(details, "issues", issues), nil)
	}
	return validatePayloadProducer("evidence", evidence.Producer, evidence.ProducerVersion, batchProducer, batchProducerVersion, details)
}

func validateFinding(batchProducer string, finding Finding, details map[string]any) error {
	if !graphFindingIDPattern.MatchString(finding.ID) {
		return storageSchemaError("finding id is invalid", withDetail(details, "finding_id", finding.ID), nil)
	}
	if err := requireBoundedString("finding title", finding.Title, 1, 200, details); err != nil {
		return err
	}
	if err := requireBoundedString("finding category", finding.Category, 1, 80, details); err != nil {
		return err
	}
	if finding.Origin == "rule" && (finding.RuleID == "" || finding.RuleVersion == "" || finding.RulePackID == "" || finding.RulePackVersion == "") {
		return storageSchemaError("finding rule identity is incomplete", details, nil)
	}
	if finding.Origin == "rule" && !graphHex64Pattern.MatchString(finding.RulePackDigest) {
		return storageSchemaError("finding rule_pack_digest is invalid", withDetail(details, "rule_pack_digest", finding.RulePackDigest), nil)
	}
	if !validSeverity(finding.Severity) || !validConfidence(finding.Confidence) {
		return storageSchemaError("finding severity or confidence is invalid", withDetail(withDetail(details, "severity", finding.Severity), "confidence", finding.Confidence), nil)
	}
	if finding.SubjectID == "" || len(finding.EvidenceIDs) == 0 || finding.Remediation == "" {
		return storageSchemaError("finding references or remediation are incomplete", details, nil)
	}
	if finding.Origin == "ai" {
		if _, err := contractv1.AIFindingSource(finding); err != nil || (batchProducer != "" && batchProducer != "ai.auditor") {
			return storageSchemaError("invalid AI finding source", details, err)
		}
	}
	if (finding.Origin != "rule" && finding.Origin != "ai") || finding.Status != "formal" {
		return storageSchemaError("finding origin/status is invalid", withDetail(withDetail(details, "origin", finding.Origin), "status", finding.Status), nil)
	}
	if err := validateResultEvidenceIDs("finding", finding.EvidenceIDs, details); err != nil {
		return err
	}
	expectedID, err := expectedFindingID(finding)
	if err != nil {
		return err
	}
	if finding.ID != expectedID {
		return storageSchemaError("finding id does not match stable identity", withDetail(withDetail(details, "finding_id", finding.ID), "expected_finding_id", expectedID), nil)
	}
	_ = batchProducer
	return nil
}

func validatePreview(batchProducer string, preview Preview, details map[string]any) error {
	if !graphPreviewIDPattern.MatchString(preview.ID) {
		return storageSchemaError("preview id is invalid", withDetail(details, "preview_id", preview.ID), nil)
	}
	if err := requireBoundedString("preview title", preview.Title, 1, 200, details); err != nil {
		return err
	}
	if err := requireBoundedString("preview category", preview.Category, 1, 80, details); err != nil {
		return err
	}
	if preview.RuleID == "" || preview.RuleVersion == "" || preview.RulePackID == "" || preview.RulePackVersion == "" {
		return storageSchemaError("preview rule identity is incomplete", details, nil)
	}
	if !graphHex64Pattern.MatchString(preview.RulePackDigest) {
		return storageSchemaError("preview rule_pack_digest is invalid", withDetail(details, "rule_pack_digest", preview.RulePackDigest), nil)
	}
	if !validConfidence(preview.Confidence) {
		return storageSchemaError("preview confidence is invalid", withDetail(details, "confidence", preview.Confidence), nil)
	}
	if preview.SubjectID == "" {
		return storageSchemaError("preview references are incomplete", details, nil)
	}
	if utf8.RuneCountInString(preview.Description) > 4000 {
		return storageSchemaError("preview description is too long", withDetail(details, "description_length", utf8.RuneCountInString(preview.Description)), nil)
	}
	if preview.Origin != "rule" {
		return storageSchemaError("preview origin is invalid", withDetail(details, "origin", preview.Origin), nil)
	}
	if err := validateResultEvidenceIDs("preview", preview.EvidenceIDs, details); err != nil {
		return err
	}
	expectedID, err := expectedPreviewID(preview)
	if err != nil {
		return err
	}
	if preview.ID != expectedID {
		return storageSchemaError("preview id does not match stable identity", withDetail(withDetail(details, "preview_id", preview.ID), "expected_preview_id", expectedID), nil)
	}
	_ = batchProducer
	return nil
}

func validateAIInsight(batchProducer string, insight AIInsight, details map[string]any) error {
	if !graphAIInsightIDPattern.MatchString(insight.ID) {
		return storageSchemaError("ai insight id is invalid", withDetail(details, "insight_id", insight.ID), nil)
	}
	if err := requireBoundedString("ai insight title", insight.Title, 1, 200, details); err != nil {
		return err
	}
	if err := requireBoundedString("ai insight category", insight.Category, 1, 80, details); err != nil {
		return err
	}
	if !validSeverity(insight.SuggestedSeverity) || !validConfidence(insight.Confidence) {
		return storageSchemaError("ai insight severity or confidence is invalid", withDetail(withDetail(details, "suggested_severity", insight.SuggestedSeverity), "confidence", insight.Confidence), nil)
	}
	if insight.SubjectID == "" || len(insight.EvidenceIDs) == 0 || insight.Analysis == "" || insight.Provider == "" || insight.Model == "" || insight.PromptTemplateVersion == "" {
		return storageSchemaError("ai insight required fields are incomplete", details, nil)
	}
	if !graphHex64Pattern.MatchString(insight.ResponseDigest) {
		return storageSchemaError("ai insight response_digest is invalid", withDetail(details, "response_digest", insight.ResponseDigest), nil)
	}
	if err := validateResultEvidenceIDs("ai_insight", insight.EvidenceIDs, details); err != nil {
		return err
	}
	expectedID, err := expectedAIInsightID(insight)
	if err != nil {
		return err
	}
	if insight.ID != expectedID {
		return storageSchemaError("ai insight id does not match stable identity", withDetail(withDetail(details, "insight_id", insight.ID), "expected_insight_id", expectedID), nil)
	}
	_ = batchProducer
	return nil
}

func validateDiagnostic(jobID, batchProducer string, diagnostic Diagnostic, details map[string]any) error {
	_ = jobID
	if !graphDiagnosticIDPattern.MatchString(diagnostic.ID) {
		return storageSchemaError("diagnostic id is invalid", withDetail(details, "diagnostic_id", diagnostic.ID), nil)
	}
	if !diagnosticCodePattern.MatchString(diagnostic.Code) {
		return storageSchemaError("diagnostic code is invalid", withDetail(details, "code", diagnostic.Code), nil)
	}
	if diagnostic.Level != "INFO" && diagnostic.Level != "WARN" && diagnostic.Level != "ERROR" {
		return storageSchemaError("diagnostic level is invalid", withDetail(details, "level", diagnostic.Level), nil)
	}
	if !validPhase(diagnostic.Phase) {
		return storageSchemaError("diagnostic phase is invalid", withDetail(details, "phase", diagnostic.Phase), nil)
	}
	if utf8.RuneCountInString(diagnostic.Message) > 1000 || diagnostic.Message == "" {
		return storageSchemaError("diagnostic message is invalid", withDetail(details, "message_length", utf8.RuneCountInString(diagnostic.Message)), nil)
	}
	if utf8.RuneCountInString(diagnostic.Limitation) > 2000 {
		return storageSchemaError("diagnostic limitation is too long", withDetail(details, "limitation_length", utf8.RuneCountInString(diagnostic.Limitation)), nil)
	}
	if batchProducer != "" && diagnostic.Producer != batchProducer {
		return storageSchemaError("diagnostic producer does not match batch producer", withDetail(withDetail(details, "producer", diagnostic.Producer), "batch_producer", batchProducer), nil)
	}
	if diagnostic.Producer == "" {
		return storageSchemaError("diagnostic producer is empty", details, nil)
	}
	return nil
}

func validatePayloadProducer(objectType, producer, producerVersion, batchProducer, batchProducerVersion string, details map[string]any) error {
	if producer == "" || producerVersion == "" {
		return storageSchemaError(objectType+" producer is incomplete", withDetail(withDetail(details, "producer", producer), "producer_version", producerVersion), nil)
	}
	if batchProducer != "" && producer != batchProducer {
		return storageSchemaError(objectType+" producer does not match batch producer", withDetail(withDetail(details, "producer", producer), "batch_producer", batchProducer), nil)
	}
	if batchProducerVersion != "" && producerVersion != batchProducerVersion {
		return storageSchemaError(objectType+" producer_version does not match batch producer_version", withDetail(withDetail(details, "producer_version", producerVersion), "batch_producer_version", batchProducerVersion), nil)
	}
	return nil
}

func validateResultEvidenceIDs(resultType string, evidenceIDs []string, details map[string]any) error {
	if len(evidenceIDs) == 0 && resultType != "preview" {
		return storageSchemaError("result evidence list is empty", withDetail(details, "result_type", resultType), nil)
	}
	seen := make(map[string]struct{}, len(evidenceIDs))
	for _, evidenceID := range evidenceIDs {
		if !graphEvidenceIDPattern.MatchString(evidenceID) {
			return storageSchemaError("result evidence id is invalid", withDetail(withDetail(details, "result_type", resultType), "evidence_id", evidenceID), nil)
		}
		if _, ok := seen[evidenceID]; ok {
			return storageSchemaError("result evidence id is duplicated", withDetail(withDetail(details, "result_type", resultType), "evidence_id", evidenceID), nil)
		}
		seen[evidenceID] = struct{}{}
	}
	return nil
}

func putNode(ctx context.Context, tx graphSQLExecutor, jobID string, node Node) error {
	if node.JobID != jobID {
		return storageReferenceError("node belongs to a different job", map[string]any{"node_id": node.ID, "job_id": node.JobID, "expected_job_id": jobID}, nil)
	}
	if err := assertNodeBusinessKeyAvailable(ctx, tx, jobID, node); err != nil {
		return err
	}
	existing, ok, err := loadNode(ctx, tx, node.ID)
	if err != nil {
		return err
	}
	if ok {
		if existing.JobID != jobID {
			return storageReferenceError("node id belongs to a different job", map[string]any{"node_id": node.ID, "job_id": existing.JobID, "expected_job_id": jobID}, nil)
		}
		if existing.Type != node.Type || existing.CanonicalKey != node.CanonicalKey {
			return storageConflictError("node id already exists with different identity", map[string]any{"node_id": node.ID, "job_id": jobID}, nil)
		}
		if nodesEqual(existing, node) {
			return nil
		}
		return storageConflictError("node id already exists with different content", map[string]any{"node_id": node.ID, "job_id": jobID}, nil)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO nodes(node_id, job_id, type, canonical_key, properties_json, producer, producer_version) VALUES (?, ?, ?, ?, ?, ?, ?)`, node.ID, jobID, node.Type, node.CanonicalKey, string(node.Properties), node.Producer, node.ProducerVersion); err != nil {
		return storageIOError("insert node", map[string]any{"node_id": node.ID, "job_id": jobID}, err)
	}
	return nil
}

func assertNodeBusinessKeyAvailable(ctx context.Context, tx graphSQLExecutor, jobID string, node Node) error {
	var existingID string
	err := tx.QueryRowContext(ctx, `SELECT node_id FROM nodes WHERE job_id = ? AND type = ? AND canonical_key = ?`, jobID, node.Type, node.CanonicalKey).Scan(&existingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return storageIOError("lookup node business key", map[string]any{"job_id": jobID, "type": node.Type, "canonical_key": node.CanonicalKey}, err)
	}
	if existingID == node.ID {
		return nil
	}
	return storageConflictError("node business key already exists with different id", map[string]any{"node_id": node.ID, "existing_node_id": existingID, "job_id": jobID}, nil)
}

func putRelation(ctx context.Context, tx graphSQLExecutor, jobID string, relation Relation) error {
	fromType, err := requireNodeReference(ctx, tx, jobID, relation.FromNode)
	if err != nil {
		return err
	}
	toType, err := requireNodeReference(ctx, tx, jobID, relation.ToNode)
	if err != nil {
		return err
	}
	if err := validateRelationEndpointTypes(relation.Type, fromType, toType, relation.ID); err != nil {
		return err
	}
	if err := assertRelationIdentityAvailable(ctx, tx, jobID, relation); err != nil {
		return err
	}
	existing, ok, err := loadRelation(ctx, tx, relation.ID)
	if err != nil {
		return err
	}
	if ok {
		if existing.JobID != jobID {
			return storageReferenceError("relation id belongs to a different job", map[string]any{"relation_id": relation.ID, "job_id": existing.JobID, "expected_job_id": jobID}, nil)
		}
		if existing.Type != relation.Type || existing.FromNode != relation.FromNode || existing.ToNode != relation.ToNode || existing.RelationKey != relation.RelationKey {
			return storageConflictError("relation id already exists with different identity", map[string]any{"relation_id": relation.ID, "job_id": jobID}, nil)
		}
		if relationsEqual(existing, relation) {
			return nil
		}
		return storageConflictError("relation id already exists with different content", map[string]any{"relation_id": relation.ID, "job_id": jobID}, nil)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relations(relation_id, job_id, type, from_node, to_node, relation_key, properties_json, producer, producer_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, relation.ID, jobID, relation.Type, relation.FromNode, relation.ToNode, relation.RelationKey, string(relation.Properties), relation.Producer, relation.ProducerVersion); err != nil {
		return storageIOError("insert relation", map[string]any{"relation_id": relation.ID, "job_id": jobID}, err)
	}
	return nil
}

func assertRelationIdentityAvailable(ctx context.Context, tx graphSQLExecutor, jobID string, relation Relation) error {
	existing, ok, err := loadRelationByIdentity(ctx, tx, relation)
	if err != nil || !ok {
		return err
	}
	if existing.JobID != jobID {
		return storageReferenceError("relation identity belongs to a different job", map[string]any{"relation_id": existing.ID, "job_id": existing.JobID, "expected_job_id": jobID}, nil)
	}
	if existing.ID != relation.ID {
		return storageConflictError("relation identity already exists with different id", map[string]any{"relation_id": relation.ID, "existing_relation_id": existing.ID, "job_id": jobID}, nil)
	}
	return nil
}

func putEvidence(ctx context.Context, tx graphSQLExecutor, jobID string, evidence Evidence) error {
	artifactNodeID, err := mutationArtifactNodeID(evidence.ArtifactID, "")
	if err != nil {
		return err
	}
	return putEvidenceWithArtifactNodeID(ctx, tx, jobID, evidence, artifactNodeID)
}

func putEvidenceWithArtifactNodeID(ctx context.Context, tx graphSQLExecutor, jobID string, evidence Evidence, artifactNodeID string) error {
	var err error
	artifactNodeID, err = mutationArtifactNodeID(evidence.ArtifactID, artifactNodeID)
	if err != nil {
		return err
	}
	if err := requireEvidenceArtifactReference(ctx, tx, jobID, artifactNodeID, evidence.SourceNodeID); err != nil {
		return err
	}
	if existing, ok, err := loadEvidence(ctx, tx, evidence.ID); err != nil || ok {
		if err != nil {
			return err
		}
		if !evidenceEqual(existing, evidence) {
			return storageConflictError("evidence id already exists with different content", map[string]any{"evidence_id": evidence.ID, "job_id": jobID}, nil)
		}
		return nil
	}
	locationJSON, err := common.CanonicalJSON(evidence.Location)
	if err != nil {
		return storageSchemaError("canonicalize evidence location", map[string]any{"evidence_id": evidence.ID}, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO evidence(evidence_id, job_id, artifact_id, source_node_id, uri, location_json, preview, digest, producer, producer_version, fact_level, confidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, evidence.ID, jobID, artifactNodeID, evidence.SourceNodeID, evidence.URI, string(locationJSON), evidence.Preview, evidence.Digest, evidence.Producer, evidence.ProducerVersion, string(evidence.FactLevel), string(evidence.Confidence)); err != nil {
		return storageIOError("insert evidence", map[string]any{"evidence_id": evidence.ID, "job_id": jobID}, err)
	}
	return nil
}

func deleteNode(ctx context.Context, tx graphSQLExecutor, jobID, nodeID string) error {
	if !graphNodeIDPattern.MatchString(nodeID) {
		return storageSchemaError("node id is invalid", map[string]any{"node_id": nodeID, "job_id": jobID}, nil)
	}
	existing, ok, err := loadNode(ctx, tx, nodeID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if existing.JobID != jobID {
		return storageReferenceError("node id belongs to a different job", map[string]any{"node_id": nodeID, "job_id": existing.JobID, "expected_job_id": jobID}, nil)
	}

	statements := []struct {
		name string
		sql  string
		args []any
	}{
		{
			name: "delete result evidence for removed evidence",
			sql: `DELETE FROM result_evidence
WHERE job_id = ? AND evidence_id IN (
  SELECT evidence_id FROM evidence WHERE job_id = ? AND (artifact_id = ? OR source_node_id = ?)
)`,
			args: []any{jobID, jobID, nodeID, nodeID},
		},
		{
			name: "delete result evidence for removed findings",
			sql: `DELETE FROM result_evidence
WHERE job_id = ? AND result_type = 'finding' AND result_id IN (
  SELECT finding_id FROM findings WHERE job_id = ? AND subject_id = ?
)`,
			args: []any{jobID, jobID, nodeID},
		},
		{
			name: "delete result evidence for removed previews",
			sql: `DELETE FROM result_evidence
WHERE job_id = ? AND result_type = 'preview' AND result_id IN (
  SELECT preview_id FROM previews WHERE job_id = ? AND subject_id = ?
)`,
			args: []any{jobID, jobID, nodeID},
		},
		{
			name: "delete result evidence for removed ai insights",
			sql: `DELETE FROM result_evidence
WHERE job_id = ? AND result_type = 'ai_insight' AND result_id IN (
  SELECT insight_id FROM ai_insights WHERE job_id = ? AND subject_id = ?
)`,
			args: []any{jobID, jobID, nodeID},
		},
		{name: "delete findings for node", sql: `DELETE FROM findings WHERE job_id = ? AND subject_id = ?`, args: []any{jobID, nodeID}},
		{name: "delete previews for node", sql: `DELETE FROM previews WHERE job_id = ? AND subject_id = ?`, args: []any{jobID, nodeID}},
		{name: "delete ai insights for node", sql: `DELETE FROM ai_insights WHERE job_id = ? AND subject_id = ?`, args: []any{jobID, nodeID}},
		{name: "delete diagnostics for node", sql: `DELETE FROM diagnostics WHERE job_id = ? AND subject_id = ?`, args: []any{jobID, nodeID}},
		{name: "delete evidence for node", sql: `DELETE FROM evidence WHERE job_id = ? AND (artifact_id = ? OR source_node_id = ?)`, args: []any{jobID, nodeID, nodeID}},
		{name: "delete relations for node", sql: `DELETE FROM relations WHERE job_id = ? AND (from_node = ? OR to_node = ?)`, args: []any{jobID, nodeID, nodeID}},
		{name: "delete node", sql: `DELETE FROM nodes WHERE job_id = ? AND node_id = ?`, args: []any{jobID, nodeID}},
	}
	for _, stmt := range statements {
		if _, err := tx.ExecContext(ctx, stmt.sql, stmt.args...); err != nil {
			return storageIOError(stmt.name, map[string]any{"node_id": nodeID, "job_id": jobID}, err)
		}
	}
	return nil
}

func deleteRelation(ctx context.Context, tx graphSQLExecutor, jobID, relationID string) error {
	if !relationIDPattern.MatchString(relationID) {
		return storageSchemaError("relation id is invalid", map[string]any{"relation_id": relationID, "job_id": jobID}, nil)
	}
	existing, ok, err := loadRelation(ctx, tx, relationID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if existing.JobID != jobID {
		return storageReferenceError("relation id belongs to a different job", map[string]any{"relation_id": relationID, "job_id": existing.JobID, "expected_job_id": jobID}, nil)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relations WHERE job_id = ? AND relation_id = ?`, jobID, relationID); err != nil {
		return storageIOError("delete relation", map[string]any{"relation_id": relationID, "job_id": jobID}, err)
	}
	return nil
}

func deleteEvidence(ctx context.Context, tx graphSQLExecutor, jobID, evidenceID string) error {
	if !graphEvidenceIDPattern.MatchString(evidenceID) {
		return storageSchemaError("evidence id is invalid", map[string]any{"evidence_id": evidenceID, "job_id": jobID}, nil)
	}
	rowJobID, ok, err := loadEvidenceJobID(ctx, tx, evidenceID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if rowJobID != jobID {
		return storageReferenceError("evidence id belongs to a different job", map[string]any{"evidence_id": evidenceID, "job_id": rowJobID, "expected_job_id": jobID}, nil)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM result_evidence WHERE job_id = ? AND evidence_id = ?`, jobID, evidenceID); err != nil {
		return storageIOError("delete result evidence for evidence", map[string]any{"evidence_id": evidenceID, "job_id": jobID}, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence WHERE job_id = ? AND evidence_id = ?`, jobID, evidenceID); err != nil {
		return storageIOError("delete evidence", map[string]any{"evidence_id": evidenceID, "job_id": jobID}, err)
	}
	return nil
}

func putFinding(ctx context.Context, tx graphSQLExecutor, jobID string, finding Finding) error {
	if _, err := requireNodeReference(ctx, tx, jobID, finding.SubjectID); err != nil {
		return err
	}
	if err := requireEvidenceReferences(ctx, tx, jobID, finding.EvidenceIDs); err != nil {
		return err
	}
	if existing, ok, err := loadFinding(ctx, tx, jobID, finding.ID); err != nil || ok {
		if err != nil {
			return err
		}
		if !findingsEqual(existing, finding) {
			return storageConflictError("finding id already exists with different content", map[string]any{"finding_id": finding.ID, "job_id": jobID}, nil)
		}
		return putResultEvidenceLinks(ctx, tx, jobID, "finding", finding.ID, finding.EvidenceIDs)
	}
	detailsJSON, err := physicalOptionalJSONObject(finding.Details, "details", map[string]any{"finding_id": finding.ID, "job_id": jobID})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings(finding_id, job_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, severity, confidence, subject_id, remediation, origin, status, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, finding.ID, jobID, finding.RuleID, finding.RuleVersion, finding.RulePackID, finding.RulePackVersion, finding.RulePackDigest, finding.Title, finding.Category, string(finding.Severity), string(finding.Confidence), finding.SubjectID, finding.Remediation, finding.Origin, finding.Status, detailsJSON); err != nil {
		return storageIOError("insert finding", map[string]any{"finding_id": finding.ID, "job_id": jobID}, err)
	}
	return putResultEvidenceLinks(ctx, tx, jobID, "finding", finding.ID, finding.EvidenceIDs)
}

func putPreview(ctx context.Context, tx graphSQLExecutor, jobID string, preview Preview) error {
	if _, err := requireNodeReference(ctx, tx, jobID, preview.SubjectID); err != nil {
		return err
	}
	if err := requireEvidenceReferences(ctx, tx, jobID, preview.EvidenceIDs); err != nil {
		return err
	}
	if existing, ok, err := loadPreview(ctx, tx, jobID, preview.ID); err != nil || ok {
		if err != nil {
			return err
		}
		if !previewsEqual(existing, preview) {
			return storageConflictError("preview id already exists with different content", map[string]any{"preview_id": preview.ID, "job_id": jobID}, nil)
		}
		return putResultEvidenceLinks(ctx, tx, jobID, "preview", preview.ID, preview.EvidenceIDs)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO previews(preview_id, job_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, confidence, subject_id, description, origin, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, preview.ID, jobID, preview.RuleID, preview.RuleVersion, preview.RulePackID, preview.RulePackVersion, preview.RulePackDigest, preview.Title, preview.Category, string(preview.Confidence), preview.SubjectID, preview.Description, preview.Origin, `{}`); err != nil {
		return storageIOError("insert preview", map[string]any{"preview_id": preview.ID, "job_id": jobID}, err)
	}
	return putResultEvidenceLinks(ctx, tx, jobID, "preview", preview.ID, preview.EvidenceIDs)
}

func putAIInsight(ctx context.Context, tx graphSQLExecutor, jobID string, insight AIInsight) error {
	if _, err := requireNodeReference(ctx, tx, jobID, insight.SubjectID); err != nil {
		return err
	}
	if err := requireEvidenceReferences(ctx, tx, jobID, insight.EvidenceIDs); err != nil {
		return err
	}
	if existing, ok, err := loadAIInsight(ctx, tx, jobID, insight.ID); err != nil || ok {
		if err != nil {
			return err
		}
		if !aiInsightsEqual(existing, insight) {
			return storageConflictError("ai insight id already exists with different content", map[string]any{"insight_id": insight.ID, "job_id": jobID}, nil)
		}
		return putResultEvidenceLinks(ctx, tx, jobID, "ai_insight", insight.ID, insight.EvidenceIDs)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ai_insights(insight_id, job_id, title, category, suggested_severity, confidence, subject_id, analysis, remediation, provider, model, prompt_template_version, response_digest, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, insight.ID, jobID, insight.Title, insight.Category, string(insight.SuggestedSeverity), string(insight.Confidence), insight.SubjectID, insight.Analysis, insight.Remediation, insight.Provider, insight.Model, insight.PromptTemplateVersion, insight.ResponseDigest, `{}`); err != nil {
		return storageIOError("insert ai insight", map[string]any{"insight_id": insight.ID, "job_id": jobID}, err)
	}
	return putResultEvidenceLinks(ctx, tx, jobID, "ai_insight", insight.ID, insight.EvidenceIDs)
}

func putDiagnostic(ctx context.Context, tx graphSQLExecutor, jobID string, diagnostic Diagnostic) error {
	if diagnostic.SubjectID != "" {
		if _, err := requireNodeReference(ctx, tx, jobID, diagnostic.SubjectID); err != nil {
			return err
		}
	}
	if existing, ok, err := loadDiagnostic(ctx, tx, jobID, diagnostic.ID); err != nil || ok {
		if err != nil {
			return err
		}
		if !diagnosticsEqual(existing, diagnostic) {
			return storageConflictError("diagnostic id already exists with different content", map[string]any{"diagnostic_id": diagnostic.ID, "job_id": jobID}, nil)
		}
		return nil
	}
	var subject any
	if diagnostic.SubjectID != "" {
		subject = diagnostic.SubjectID
	}
	var limitation any
	if diagnostic.Limitation != "" {
		limitation = diagnostic.Limitation
	}
	detailsJSON, err := physicalOptionalJSONObject(diagnostic.Details, "details", map[string]any{"diagnostic_id": diagnostic.ID, "job_id": jobID})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO diagnostics(diagnostic_id, job_id, code, level, phase, subject_id, message, limitation, producer, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, diagnostic.ID, jobID, diagnostic.Code, diagnostic.Level, string(diagnostic.Phase), subject, diagnostic.Message, limitation, diagnostic.Producer, detailsJSON); err != nil {
		return storageIOError("insert diagnostic", map[string]any{"diagnostic_id": diagnostic.ID, "job_id": jobID}, err)
	}
	return nil
}

func putResultEvidenceLinks(ctx context.Context, tx graphSQLExecutor, jobID, resultType, resultID string, evidenceIDs []string) error {
	for _, evidenceID := range evidenceIDs {
		if err := putResultEvidenceLink(ctx, tx, jobID, resultType, resultID, evidenceID, resultEvidenceRole); err != nil {
			return err
		}
	}
	return nil
}

func putResultEvidenceLink(ctx context.Context, tx graphSQLExecutor, jobID, resultType, resultID, evidenceID, role string) error {
	if err := requireResultReference(ctx, tx, jobID, resultType, resultID); err != nil {
		return err
	}
	if err := requireEvidenceReferences(ctx, tx, jobID, []string{evidenceID}); err != nil {
		return err
	}

	var existingJobID, existingRole string
	err := tx.QueryRowContext(ctx, `SELECT job_id, role FROM result_evidence WHERE result_type = ? AND result_id = ? AND evidence_id = ?`, resultType, resultID, evidenceID).Scan(&existingJobID, &existingRole)
	if err == nil {
		if existingJobID != jobID {
			return storageReferenceError("result evidence link belongs to a different job", map[string]any{"result_type": resultType, "result_id": resultID, "evidence_id": evidenceID, "job_id": existingJobID, "expected_job_id": jobID}, nil)
		}
		if existingRole != role {
			return storageConflictError("result evidence link already exists with different role", map[string]any{"result_type": resultType, "result_id": resultID, "evidence_id": evidenceID}, nil)
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return storageIOError("lookup result evidence link", map[string]any{"result_type": resultType, "result_id": resultID, "evidence_id": evidenceID}, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO result_evidence(job_id, result_type, result_id, evidence_id, role) VALUES (?, ?, ?, ?, ?)`, jobID, resultType, resultID, evidenceID, role); err != nil {
		return storageIOError("insert result evidence link", map[string]any{"result_type": resultType, "result_id": resultID, "evidence_id": evidenceID}, err)
	}
	return nil
}

func putSummaryTx(ctx context.Context, tx graphSQLExecutor, jobID string, summary json.RawMessage, canonicalDigest string) error {
	if jobID == "" {
		return storageSchemaError("summary job_id is empty", nil, nil)
	}
	canonicalSummary, err := common.CanonicalJSON(summary)
	if err != nil {
		return storageSchemaError("summary_json is invalid", map[string]any{"job_id": jobID}, err)
	}
	if !graphHex64Pattern.MatchString(canonicalDigest) {
		return storageSchemaError("summary canonical_digest is invalid", map[string]any{"job_id": jobID, "canonical_digest": canonicalDigest}, nil)
	}
	if got := common.SHA256Hex(canonicalSummary); got != canonicalDigest {
		return storageSchemaError("summary canonical_digest does not match summary_json", map[string]any{"job_id": jobID, "canonical_digest": canonicalDigest, "expected_digest": got}, nil)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO summaries(job_id, summary_json, canonical_digest) VALUES (?, ?, ?)
ON CONFLICT(job_id) DO UPDATE SET summary_json = excluded.summary_json, canonical_digest = excluded.canonical_digest`, jobID, string(canonicalSummary), canonicalDigest); err != nil {
		return storageIOError("upsert summary", map[string]any{"job_id": jobID}, err)
	}
	return nil
}

func putMetadataTx(ctx context.Context, tx graphSQLExecutor, jobID, key, value string, classification common.MetadataClassification) error {
	if jobID == "" {
		return storageSchemaError("metadata job_id is empty", nil, nil)
	}
	if key == "" {
		return storageSchemaError("metadata key is empty", map[string]any{"job_id": jobID}, nil)
	}
	if !classification.Valid() {
		return storageSchemaError("metadata classification is invalid", map[string]any{"job_id": jobID, "key": key, "classification": classification}, nil)
	}
	digest := common.SHA256Hex([]byte(value))
	if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(job_id, key, value, value_digest, classification) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(job_id, key) DO UPDATE SET value = excluded.value, value_digest = excluded.value_digest, classification = excluded.classification`, jobID, key, value, digest, string(classification)); err != nil {
		return storageIOError("upsert metadata", map[string]any{"job_id": jobID, "key": key}, err)
	}
	return nil
}

func putSnapshotMarkersTx(ctx context.Context, tx graphSQLExecutor, jobID, snapshotID, snapshotDigest, commitID, commitDigest string, snapshotSeq uint64) error {
	if snapshotID == "" || commitID == "" {
		return storageSchemaError("snapshot marker identity is incomplete", map[string]any{"job_id": jobID, "snapshot_id": snapshotID, "commit_id": commitID}, nil)
	}
	if !graphHex64Pattern.MatchString(snapshotDigest) || !graphHex64Pattern.MatchString(commitDigest) {
		return storageSchemaError("snapshot marker digest is invalid", map[string]any{"job_id": jobID, "snapshot_digest": snapshotDigest, "commit_digest": commitDigest}, nil)
	}
	markers := []struct {
		key   string
		value string
	}{
		{key: "snapshot.current_id", value: snapshotID},
		{key: "snapshot.current_digest", value: snapshotDigest},
		{key: "snapshot.current_commit_id", value: commitID},
		{key: "snapshot.current_commit_digest", value: commitDigest},
		{key: "snapshot.current_seq", value: fmt.Sprint(snapshotSeq)},
	}
	for _, marker := range markers {
		if err := putMetadataTx(ctx, tx, jobID, marker.key, marker.value, common.MetadataCanonical); err != nil {
			return err
		}
	}
	return nil
}

func requireNodeReference(ctx context.Context, tx graphSQLExecutor, jobID, nodeID string) (string, error) {
	if nodeID == "" {
		return "", storageReferenceError("node reference is empty", map[string]any{"job_id": jobID}, nil)
	}
	var rowJobID, nodeType string
	err := tx.QueryRowContext(ctx, `SELECT job_id, type FROM nodes WHERE node_id = ?`, nodeID).Scan(&rowJobID, &nodeType)
	if errors.Is(err, sql.ErrNoRows) {
		return "", storageReferenceError("node reference does not exist", map[string]any{"job_id": jobID, "node_id": nodeID}, nil)
	}
	if err != nil {
		return "", storageIOError("lookup node reference", map[string]any{"job_id": jobID, "node_id": nodeID}, err)
	}
	if rowJobID != jobID {
		return "", storageReferenceError("node reference belongs to a different job", map[string]any{"job_id": rowJobID, "expected_job_id": jobID, "node_id": nodeID}, nil)
	}
	return nodeType, nil
}

func requireEvidenceArtifactReference(ctx context.Context, tx graphSQLExecutor, jobID, artifactNodeID, sourceNodeID string) error {
	artifactType, err := requireNodeReference(ctx, tx, jobID, artifactNodeID)
	if err != nil {
		return err
	}
	if artifactType != "Artifact" {
		return storageReferenceError("evidence artifact reference is not an Artifact node", map[string]any{"job_id": jobID, "artifact_node_id": artifactNodeID, "node_type": artifactType}, nil)
	}
	if _, err := requireNodeReference(ctx, tx, jobID, sourceNodeID); err != nil {
		return err
	}
	owner, err := artifactOwnerNodeID(ctx, tx, jobID, sourceNodeID, map[string]bool{})
	if err != nil {
		return err
	}
	if owner != artifactNodeID {
		return storageReferenceError("evidence artifact does not own source node", map[string]any{"job_id": jobID, "artifact_node_id": artifactNodeID, "source_node_id": sourceNodeID, "source_artifact_node_id": owner}, nil)
	}
	return nil
}

func artifactOwnerNodeID(ctx context.Context, tx graphSQLExecutor, jobID, nodeID string, seen map[string]bool) (string, error) {
	if seen[nodeID] {
		return "", storageReferenceError("evidence source ownership is cyclic", map[string]any{"job_id": jobID, "node_id": nodeID}, nil)
	}
	seen[nodeID] = true
	node, ok, err := loadNode(ctx, tx, nodeID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", storageReferenceError("evidence source node does not exist", map[string]any{"job_id": jobID, "node_id": nodeID}, nil)
	}
	if node.JobID != jobID {
		return "", storageReferenceError("evidence source node belongs to a different job", map[string]any{"job_id": node.JobID, "expected_job_id": jobID, "node_id": nodeID}, nil)
	}
	if node.Type == "Artifact" {
		return node.ID, nil
	}

	properties, err := decodeStoredJSONObject(node.Properties, "node properties", node.ID)
	if err != nil {
		return "", err
	}
	var object map[string]any
	if err := json.Unmarshal(properties, &object); err != nil {
		return "", storageSchemaError("stored node properties are invalid", map[string]any{"node_id": node.ID, "job_id": jobID}, err)
	}
	for _, key := range []string{"artifact_id", "file_id", "profile_id", "owner_node_id", "code_unit_id", "dependency_id"} {
		if ownerID, ok := object[key].(string); ok && ownerID != "" {
			return artifactOwnerNodeID(ctx, tx, jobID, ownerID, seen)
		}
	}
	return "", storageReferenceError("evidence source node is not owned by an Artifact", map[string]any{"job_id": jobID, "node_id": nodeID}, nil)
}

func requireResultReference(ctx context.Context, tx graphSQLExecutor, jobID, resultType, resultID string) error {
	if resultType == "" || resultID == "" {
		return storageReferenceError("result reference is incomplete", map[string]any{"job_id": jobID, "result_type": resultType, "result_id": resultID}, nil)
	}
	var query string
	switch resultType {
	case "finding":
		query = `SELECT job_id FROM findings WHERE finding_id = ?`
	case "preview":
		query = `SELECT job_id FROM previews WHERE preview_id = ?`
	case "ai_insight":
		query = `SELECT job_id FROM ai_insights WHERE insight_id = ?`
	default:
		return storageSchemaError("result_type is invalid", map[string]any{"job_id": jobID, "result_type": resultType, "result_id": resultID}, nil)
	}

	var rowJobID string
	err := tx.QueryRowContext(ctx, query, resultID).Scan(&rowJobID)
	if errors.Is(err, sql.ErrNoRows) {
		return storageReferenceError("result reference does not exist", map[string]any{"job_id": jobID, "result_type": resultType, "result_id": resultID}, nil)
	}
	if err != nil {
		return storageIOError("lookup result reference", map[string]any{"job_id": jobID, "result_type": resultType, "result_id": resultID}, err)
	}
	if rowJobID != jobID {
		return storageReferenceError("result reference belongs to a different job", map[string]any{"job_id": rowJobID, "expected_job_id": jobID, "result_type": resultType, "result_id": resultID}, nil)
	}
	return nil
}

func requireEvidenceReferences(ctx context.Context, tx graphSQLExecutor, jobID string, evidenceIDs []string) error {
	for _, evidenceID := range evidenceIDs {
		var rowJobID string
		err := tx.QueryRowContext(ctx, `SELECT job_id FROM evidence WHERE evidence_id = ?`, evidenceID).Scan(&rowJobID)
		if errors.Is(err, sql.ErrNoRows) {
			return storageReferenceError("evidence reference does not exist", map[string]any{"job_id": jobID, "evidence_id": evidenceID}, nil)
		}
		if err != nil {
			return storageIOError("lookup evidence reference", map[string]any{"job_id": jobID, "evidence_id": evidenceID}, err)
		}
		if rowJobID != jobID {
			return storageReferenceError("evidence reference belongs to a different job", map[string]any{"job_id": rowJobID, "expected_job_id": jobID, "evidence_id": evidenceID}, nil)
		}
	}
	return nil
}

func loadNode(ctx context.Context, tx graphSQLExecutor, nodeID string) (Node, bool, error) {
	var node Node
	var properties string
	err := tx.QueryRowContext(ctx, `SELECT node_id, job_id, type, canonical_key, properties_json, producer, producer_version FROM nodes WHERE node_id = ?`, nodeID).Scan(&node.ID, &node.JobID, &node.Type, &node.CanonicalKey, &properties, &node.Producer, &node.ProducerVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, false, nil
	}
	if err != nil {
		return Node{}, false, storageIOError("lookup node", map[string]any{"node_id": nodeID}, err)
	}
	node.Properties = json.RawMessage(properties)
	return node, true, nil
}

func loadRelation(ctx context.Context, tx graphSQLExecutor, relationID string) (Relation, bool, error) {
	var relation Relation
	var properties string
	err := tx.QueryRowContext(ctx, `SELECT relation_id, job_id, type, from_node, to_node, relation_key, properties_json, producer, producer_version FROM relations WHERE relation_id = ?`, relationID).Scan(&relation.ID, &relation.JobID, &relation.Type, &relation.FromNode, &relation.ToNode, &relation.RelationKey, &properties, &relation.Producer, &relation.ProducerVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Relation{}, false, nil
	}
	if err != nil {
		return Relation{}, false, storageIOError("lookup relation", map[string]any{"relation_id": relationID}, err)
	}
	relation.Properties = json.RawMessage(properties)
	return relation, true, nil
}

func loadRelationByIdentity(ctx context.Context, tx graphSQLExecutor, relation Relation) (Relation, bool, error) {
	var existing Relation
	var properties string
	err := tx.QueryRowContext(ctx, `SELECT relation_id, job_id, type, from_node, to_node, relation_key, properties_json, producer, producer_version FROM relations WHERE type = ? AND from_node = ? AND to_node = ? AND relation_key = ?`, relation.Type, relation.FromNode, relation.ToNode, relation.RelationKey).Scan(&existing.ID, &existing.JobID, &existing.Type, &existing.FromNode, &existing.ToNode, &existing.RelationKey, &properties, &existing.Producer, &existing.ProducerVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Relation{}, false, nil
	}
	if err != nil {
		return Relation{}, false, storageIOError("lookup relation identity", map[string]any{"relation_id": relation.ID}, err)
	}
	existing.Properties = json.RawMessage(properties)
	return existing, true, nil
}

func loadEvidenceJobID(ctx context.Context, tx graphSQLExecutor, evidenceID string) (string, bool, error) {
	var jobID string
	err := tx.QueryRowContext(ctx, `SELECT job_id FROM evidence WHERE evidence_id = ?`, evidenceID).Scan(&jobID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, storageIOError("lookup evidence job", map[string]any{"evidence_id": evidenceID}, err)
	}
	return jobID, true, nil
}

func loadEvidence(ctx context.Context, tx graphSQLExecutor, evidenceID string) (Evidence, bool, error) {
	var evidence Evidence
	var artifactNodeID string
	var locationJSON string
	err := tx.QueryRowContext(ctx, `SELECT evidence_id, artifact_id, source_node_id, uri, location_json, preview, digest, producer, producer_version, fact_level, confidence FROM evidence WHERE evidence_id = ?`, evidenceID).Scan(&evidence.ID, &artifactNodeID, &evidence.SourceNodeID, &evidence.URI, &locationJSON, &evidence.Preview, &evidence.Digest, &evidence.Producer, &evidence.ProducerVersion, &evidence.FactLevel, &evidence.Confidence)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, false, nil
	}
	if err != nil {
		return Evidence{}, false, storageIOError("lookup evidence", map[string]any{"evidence_id": evidenceID}, err)
	}
	evidence.ArtifactID, err = logicalArtifactIDFromNodeID(artifactNodeID)
	if err != nil {
		return Evidence{}, false, err
	}
	if err := decodeJSON([]byte(locationJSON), &evidence.Location); err != nil {
		return Evidence{}, false, storageSchemaError("stored evidence location is invalid", map[string]any{"evidence_id": evidenceID}, err)
	}
	return evidence, true, nil
}

func loadFinding(ctx context.Context, tx graphSQLExecutor, jobID, findingID string) (Finding, bool, error) {
	var finding Finding
	var details string
	err := tx.QueryRowContext(ctx, `SELECT finding_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, severity, confidence, subject_id, remediation, origin, status, details_json FROM findings WHERE job_id = ? AND finding_id = ?`, jobID, findingID).Scan(&finding.ID, &finding.RuleID, &finding.RuleVersion, &finding.RulePackID, &finding.RulePackVersion, &finding.RulePackDigest, &finding.Title, &finding.Category, &finding.Severity, &finding.Confidence, &finding.SubjectID, &finding.Remediation, &finding.Origin, &finding.Status, &details)
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, false, nil
	}
	if err != nil {
		return Finding{}, false, storageIOError("lookup finding", map[string]any{"finding_id": findingID, "job_id": jobID}, err)
	}
	finding.Details, err = logicalOptionalJSONObject(details, "details", map[string]any{"finding_id": findingID, "job_id": jobID})
	if err != nil {
		return Finding{}, false, err
	}
	evidenceIDs, err := loadResultEvidenceIDs(ctx, tx, jobID, "finding", findingID)
	if err != nil {
		return Finding{}, false, err
	}
	finding.EvidenceIDs = evidenceIDs
	return finding, true, nil
}

func loadPreview(ctx context.Context, tx graphSQLExecutor, jobID, previewID string) (Preview, bool, error) {
	var preview Preview
	err := tx.QueryRowContext(ctx, `SELECT preview_id, rule_id, rule_version, rule_pack_id, rule_pack_version, rule_pack_digest, title, category, confidence, subject_id, description, origin FROM previews WHERE job_id = ? AND preview_id = ?`, jobID, previewID).Scan(&preview.ID, &preview.RuleID, &preview.RuleVersion, &preview.RulePackID, &preview.RulePackVersion, &preview.RulePackDigest, &preview.Title, &preview.Category, &preview.Confidence, &preview.SubjectID, &preview.Description, &preview.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		return Preview{}, false, nil
	}
	if err != nil {
		return Preview{}, false, storageIOError("lookup preview", map[string]any{"preview_id": previewID, "job_id": jobID}, err)
	}
	evidenceIDs, err := loadResultEvidenceIDs(ctx, tx, jobID, "preview", previewID)
	if err != nil {
		return Preview{}, false, err
	}
	preview.EvidenceIDs = evidenceIDs
	return preview, true, nil
}

func loadAIInsight(ctx context.Context, tx graphSQLExecutor, jobID, insightID string) (AIInsight, bool, error) {
	var insight AIInsight
	err := tx.QueryRowContext(ctx, `SELECT insight_id, title, category, suggested_severity, confidence, subject_id, analysis, remediation, provider, model, prompt_template_version, response_digest FROM ai_insights WHERE job_id = ? AND insight_id = ?`, jobID, insightID).Scan(&insight.ID, &insight.Title, &insight.Category, &insight.SuggestedSeverity, &insight.Confidence, &insight.SubjectID, &insight.Analysis, &insight.Remediation, &insight.Provider, &insight.Model, &insight.PromptTemplateVersion, &insight.ResponseDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return AIInsight{}, false, nil
	}
	if err != nil {
		return AIInsight{}, false, storageIOError("lookup ai insight", map[string]any{"insight_id": insightID, "job_id": jobID}, err)
	}
	evidenceIDs, err := loadResultEvidenceIDs(ctx, tx, jobID, "ai_insight", insightID)
	if err != nil {
		return AIInsight{}, false, err
	}
	insight.EvidenceIDs = evidenceIDs
	return insight, true, nil
}

func loadDiagnostic(ctx context.Context, tx graphSQLExecutor, jobID, diagnosticID string) (Diagnostic, bool, error) {
	var diagnostic Diagnostic
	var subject, limitation sql.NullString
	var details string
	err := tx.QueryRowContext(ctx, `SELECT diagnostic_id, code, level, phase, subject_id, message, limitation, producer, details_json FROM diagnostics WHERE job_id = ? AND diagnostic_id = ?`, jobID, diagnosticID).Scan(&diagnostic.ID, &diagnostic.Code, &diagnostic.Level, &diagnostic.Phase, &subject, &diagnostic.Message, &limitation, &diagnostic.Producer, &details)
	if errors.Is(err, sql.ErrNoRows) {
		return Diagnostic{}, false, nil
	}
	if err != nil {
		return Diagnostic{}, false, storageIOError("lookup diagnostic", map[string]any{"diagnostic_id": diagnosticID, "job_id": jobID}, err)
	}
	if subject.Valid {
		diagnostic.SubjectID = subject.String
	}
	if limitation.Valid {
		diagnostic.Limitation = limitation.String
	}
	diagnostic.Details, err = logicalOptionalJSONObject(details, "details", map[string]any{"diagnostic_id": diagnosticID, "job_id": jobID})
	if err != nil {
		return Diagnostic{}, false, err
	}
	return diagnostic, true, nil
}

func loadResultEvidenceIDs(ctx context.Context, tx graphSQLExecutor, jobID, resultType, resultID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT evidence_id FROM result_evidence WHERE job_id = ? AND result_type = ? AND result_id = ? ORDER BY evidence_id`, jobID, resultType, resultID)
	if err != nil {
		return nil, storageIOError("query result evidence links", map[string]any{"result_type": resultType, "result_id": resultID}, err)
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var evidenceID string
		if err := rows.Scan(&evidenceID); err != nil {
			return nil, storageIOError("scan result evidence link", map[string]any{"result_type": resultType, "result_id": resultID}, err)
		}
		out = append(out, evidenceID)
	}
	if err := rows.Err(); err != nil {
		return nil, storageIOError("iterate result evidence links", map[string]any{"result_type": resultType, "result_id": resultID}, err)
	}
	return out, nil
}

func validateRelationEndpointTypes(relationType, fromType, toType, relationID string) error {
	rule, ok := graphRelationEndpointRules[relationType]
	if !ok {
		return storageSchemaError("relation type is not registered", map[string]any{"relation_id": relationID, "type": relationType}, nil)
	}
	if rule.anyRegistered {
		if _, ok := graphNodePropertyRequirements[fromType]; !ok {
			return storageReferenceError("relation from endpoint type is not registered", map[string]any{"relation_id": relationID, "from_type": fromType}, nil)
		}
		if _, ok := graphNodePropertyRequirements[toType]; !ok {
			return storageReferenceError("relation to endpoint type is not registered", map[string]any{"relation_id": relationID, "to_type": toType}, nil)
		}
		return nil
	}
	if !stringInSet(fromType, rule.from) || !stringInSet(toType, rule.to) {
		return storageReferenceError("relation endpoint type is invalid", map[string]any{"relation_id": relationID, "type": relationType, "from_type": fromType, "to_type": toType}, nil)
	}
	return nil
}

func nodesEqual(a, b Node) bool {
	return a.ID == b.ID && a.JobID == b.JobID && a.Type == b.Type && a.CanonicalKey == b.CanonicalKey && a.Producer == b.Producer && a.ProducerVersion == b.ProducerVersion && canonicalRawEqual(a.Properties, b.Properties)
}

func relationsEqual(a, b Relation) bool {
	return a.ID == b.ID && a.JobID == b.JobID && a.Type == b.Type && a.FromNode == b.FromNode && a.ToNode == b.ToNode && a.RelationKey == b.RelationKey && a.Producer == b.Producer && a.ProducerVersion == b.ProducerVersion && canonicalRawEqual(a.Properties, b.Properties)
}

func evidenceEqual(a, b Evidence) bool {
	return a.ID == b.ID && a.ArtifactID == b.ArtifactID && a.SourceNodeID == b.SourceNodeID && a.URI == b.URI && a.Preview == b.Preview && a.Digest == b.Digest && a.Producer == b.Producer && a.ProducerVersion == b.ProducerVersion && a.FactLevel == b.FactLevel && a.Confidence == b.Confidence && canonicalValueEqual(a.Location, b.Location)
}

func findingsEqual(a, b Finding) bool {
	return a.ID == b.ID && a.RuleID == b.RuleID && a.RuleVersion == b.RuleVersion && a.RulePackID == b.RulePackID && a.RulePackVersion == b.RulePackVersion && a.RulePackDigest == b.RulePackDigest && a.Title == b.Title && a.Category == b.Category && a.Severity == b.Severity && a.Confidence == b.Confidence && a.SubjectID == b.SubjectID && a.Remediation == b.Remediation && a.Origin == b.Origin && a.Status == b.Status && stringSlicesEqual(sortedUniqueStrings(a.EvidenceIDs), sortedUniqueStrings(b.EvidenceIDs)) && optionalRawEqual(a.Details, b.Details)
}

func previewsEqual(a, b Preview) bool {
	return a.ID == b.ID && a.RuleID == b.RuleID && a.RuleVersion == b.RuleVersion && a.RulePackID == b.RulePackID && a.RulePackVersion == b.RulePackVersion && a.RulePackDigest == b.RulePackDigest && a.Title == b.Title && a.Category == b.Category && a.Confidence == b.Confidence && a.SubjectID == b.SubjectID && a.Description == b.Description && a.Origin == b.Origin && stringSlicesEqual(sortedUniqueStrings(a.EvidenceIDs), sortedUniqueStrings(b.EvidenceIDs))
}

func aiInsightsEqual(a, b AIInsight) bool {
	return a.ID == b.ID && a.Title == b.Title && a.Category == b.Category && a.SuggestedSeverity == b.SuggestedSeverity && a.Confidence == b.Confidence && a.SubjectID == b.SubjectID && a.Analysis == b.Analysis && a.Remediation == b.Remediation && a.Provider == b.Provider && a.Model == b.Model && a.PromptTemplateVersion == b.PromptTemplateVersion && a.ResponseDigest == b.ResponseDigest && stringSlicesEqual(sortedUniqueStrings(a.EvidenceIDs), sortedUniqueStrings(b.EvidenceIDs))
}

func diagnosticsEqual(a, b Diagnostic) bool {
	return a.ID == b.ID && a.Code == b.Code && a.Level == b.Level && a.Phase == b.Phase && a.SubjectID == b.SubjectID && a.Message == b.Message && a.Limitation == b.Limitation && a.Producer == b.Producer && optionalRawEqual(a.Details, b.Details)
}

func expectedRelationID(relation Relation) (string, error) {
	return common.StableID("relation", map[string]any{"type": relation.Type, "from": relation.FromNode, "to": relation.ToNode, "relation_key": relation.RelationKey, "producer": relation.Producer, "producer_version": relation.ProducerVersion})
}

func expectedFindingID(finding Finding) (string, error) {
	if finding.Origin == "ai" {
		return contractv1.AIFindingIdentity(finding)
	}
	return common.StableID("finding", map[string]any{"rule_pack_id": finding.RulePackID, "rule_pack_version": finding.RulePackVersion, "rule_pack_digest": finding.RulePackDigest, "rule_id": finding.RuleID, "rule_version": finding.RuleVersion, "subject_id": finding.SubjectID, "evidence_ids": sortedUniqueStrings(finding.EvidenceIDs), "output_kind": "finding"})
}

func expectedPreviewID(preview Preview) (string, error) {
	return common.StableID("preview", map[string]any{"rule_pack_id": preview.RulePackID, "rule_pack_version": preview.RulePackVersion, "rule_pack_digest": preview.RulePackDigest, "rule_id": preview.RuleID, "rule_version": preview.RuleVersion, "subject_id": preview.SubjectID, "evidence_ids": sortedUniqueStrings(preview.EvidenceIDs), "output_kind": "preview"})
}

func expectedAIInsightID(insight AIInsight) (string, error) {
	return common.StableID("ai-insight", map[string]any{"provider": insight.Provider, "model": insight.Model, "prompt_template_version": insight.PromptTemplateVersion, "subject_id": insight.SubjectID, "evidence_ids": sortedUniqueStrings(insight.EvidenceIDs), "response_digest": insight.ResponseDigest})
}

func relationIdentityKey(relation Relation) string {
	return relation.Type + "\x00" + relation.FromNode + "\x00" + relation.ToNode + "\x00" + relation.RelationKey
}

func canonicalJSONObject(raw json.RawMessage, required bool, field string, details map[string]any) (json.RawMessage, map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		if required {
			return nil, nil, storageSchemaError(field+" json is required", details, nil)
		}
		return json.RawMessage(`{}`), map[string]any{}, nil
	}
	canonical, err := common.CanonicalJSON(raw)
	if err != nil {
		return nil, nil, storageSchemaError(field+" json is invalid", details, err)
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, nil, storageSchemaError(field+" json cannot be decoded", details, err)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, nil, storageSchemaError(field+" json must be an object", details, nil)
	}
	return json.RawMessage(canonical), object, nil
}

func canonicalOptionalJSONObject(raw json.RawMessage, field string, details map[string]any) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	canonical, _, err := canonicalJSONObject(raw, true, field, details)
	return canonical, err
}

// physicalOptionalJSONObject keeps the NOT NULL DDL satisfied without changing
// the canonical wire payload: JSON null is a storage-only marker for omission.
func physicalOptionalJSONObject(raw json.RawMessage, field string, details map[string]any) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "null", nil
	}
	canonical, err := canonicalOptionalJSONObject(raw, field, details)
	if err != nil {
		return "", err
	}
	return string(canonical), nil
}

// logicalOptionalJSONObject reverses the storage-only omission marker before
// objects are used for identity, equality, or returned as a wire payload.
func logicalOptionalJSONObject(raw string, field string, details map[string]any) (json.RawMessage, error) {
	canonical, err := common.CanonicalJSON(json.RawMessage(raw))
	if err != nil {
		return nil, storageSchemaError(field+" json is invalid", details, err)
	}
	if bytes.Equal(canonical, []byte("null")) {
		return nil, nil
	}
	canonical, _, err = canonicalJSONObject(json.RawMessage(canonical), true, field, details)
	return canonical, err
}

func canonicalRawEqual(a, b json.RawMessage) bool {
	ca, erra := common.CanonicalJSON(a)
	cb, errb := common.CanonicalJSON(b)
	return erra == nil && errb == nil && bytes.Equal(ca, cb)
}

func optionalRawEqual(a, b json.RawMessage) bool {
	leftMissing := len(bytes.TrimSpace(a)) == 0
	rightMissing := len(bytes.TrimSpace(b)) == 0
	if leftMissing || rightMissing {
		return leftMissing && rightMissing
	}
	return canonicalRawEqual(a, b)
}

func canonicalValueEqual(a, b any) bool {
	ca, erra := common.CanonicalJSON(a)
	cb, errb := common.CanonicalJSON(b)
	return erra == nil && errb == nil && bytes.Equal(ca, cb)
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	unique := out[:0]
	for _, value := range out {
		if len(unique) > 0 && unique[len(unique)-1] == value {
			continue
		}
		unique = append(unique, value)
	}
	return unique
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stringInSet(value string, candidates []string) bool {
	for _, candidate := range candidates {
		if value == candidate {
			return true
		}
	}
	return false
}

func requireBoundedString(name, value string, min, max int, details map[string]any) error {
	length := utf8.RuneCountInString(value)
	if length < min || length > max {
		return storageSchemaError(name+" length is outside supported bounds", withDetail(withDetail(details, "value", value), "length", length), nil)
	}
	return nil
}

func validConfidence(confidence Confidence) bool {
	switch confidence {
	case contractv1.ConfidenceHigh, contractv1.ConfidenceMedium, contractv1.ConfidenceLow:
		return true
	default:
		return false
	}
}

func validFactLevel(level FactLevel) bool {
	switch level {
	case contractv1.FactObservation, contractv1.FactInference, contractv1.FactUnresolved:
		return true
	default:
		return false
	}
}

func validSeverity(severity contractv1.Severity) bool {
	switch severity {
	case contractv1.SeverityCritical, contractv1.SeverityHigh, contractv1.SeverityMedium, contractv1.SeverityLow, contractv1.SeverityUnknown:
		return true
	default:
		return false
	}
}

func validPhase(phase contractv1.Phase) bool {
	switch phase {
	case contractv1.PhaseInput, contractv1.PhaseProfile, contractv1.PhaseFacts, contractv1.PhaseRisk, contractv1.PhaseAI, contractv1.PhaseAggregate, contractv1.PhaseReport:
		return true
	default:
		return false
	}
}

func jsonNumberIsInteger(value any) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		var numeric float64
		if err := json.Unmarshal([]byte(text), &numeric); err != nil {
			return false
		}
		return numeric == float64(int64(numeric))
	}
	if strings.HasPrefix(text, "-") {
		_, err := fmt.Sscan(text, new(int64))
		return err == nil
	}
	_, err := fmt.Sscan(text, new(uint64))
	return err == nil
}

func toCommonLocation(location Location) common.Location {
	return common.Location{
		StartLine:   location.StartLine,
		StartColumn: location.StartColumn,
		EndLine:     location.EndLine,
		EndColumn:   location.EndColumn,
		StartByte:   location.StartByte,
		EndByte:     location.EndByte,
		JSONPointer: location.JSONPointer,
	}
}

func withDetail(details map[string]any, key string, value any) map[string]any {
	out := make(map[string]any, len(details)+1)
	for k, v := range details {
		out[k] = v
	}
	out[key] = value
	return out
}

func decodeJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(target)
}
