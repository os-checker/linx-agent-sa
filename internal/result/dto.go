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
	"encoding/json"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// ResultType identifies the independent persisted result partitions.
type ResultType string

const (
	ResultFinding    ResultType = "finding"
	ResultPreview    ResultType = "preview"
	ResultAIInsight  ResultType = "ai_insight"
	ResultDiagnostic ResultType = "diagnostic"
)

// ResultEvidence is one frozen result_evidence join row. Role is validation
// metadata only and never changes an Evidence fact level or confidence.
type ResultEvidence struct {
	JobID      string     `json:"job_id,omitempty"`
	ResultType ResultType `json:"result_type"`
	ResultID   string     `json:"result_id"`
	EvidenceID string     `json:"evidence_id"`
	Role       string     `json:"role"`
}

type Location = common.Location
type Evidence = common.Evidence
type Finding = contract.Finding

type ArtifactProfile struct {
	ArtifactID   string              `json:"artifact_id"`
	Kind         string              `json:"kind"`
	Confidence   contract.Confidence `json:"confidence"`
	Entries      []string            `json:"entries"`
	Languages    []string            `json:"languages"`
	Permissions  []string            `json:"permissions"`
	Tools        []string            `json:"tools"`
	Endpoints    []string            `json:"endpoints"`
	Dependencies []string            `json:"dependencies"`
	EvidenceIDs  []string            `json:"evidence_ids"`
}

type Preview struct {
	ID              string              `json:"id"`
	RuleID          string              `json:"rule_id"`
	RuleVersion     string              `json:"rule_version"`
	RulePackID      string              `json:"rule_pack_id"`
	RulePackVersion string              `json:"rule_pack_version"`
	RulePackDigest  string              `json:"rule_pack_digest"`
	Title           string              `json:"title"`
	Category        string              `json:"category"`
	Confidence      contract.Confidence `json:"confidence"`
	SubjectID       string              `json:"subject_id"`
	EvidenceIDs     []string            `json:"evidence_ids"`
	Description     string              `json:"description"`
	Origin          string              `json:"origin"`
}

type AIInsight struct {
	ID                    string              `json:"id"`
	Title                 string              `json:"title"`
	Category              string              `json:"category"`
	SuggestedSeverity     contract.Severity   `json:"suggested_severity"`
	Confidence            contract.Confidence `json:"confidence"`
	SubjectID             string              `json:"subject_id"`
	EvidenceIDs           []string            `json:"evidence_ids"`
	Analysis              string              `json:"analysis"`
	Remediation           string              `json:"remediation"`
	Provider              string              `json:"provider"`
	Model                 string              `json:"model"`
	PromptTemplateVersion string              `json:"prompt_template_version"`
	ResponseDigest        string              `json:"response_digest"`
}

type Diagnostic struct {
	ID         string          `json:"id"`
	Code       string          `json:"code"`
	Level      string          `json:"level"`
	Phase      contract.Phase  `json:"phase"`
	SubjectID  string          `json:"subject_id,omitempty"`
	Message    string          `json:"message"`
	Limitation string          `json:"limitation,omitempty"`
	Producer   string          `json:"producer"`
	Details    json.RawMessage `json:"details,omitempty"`
	// AIOnly is frozen classification metadata from the execution plan. It is
	// intentionally excluded from report.json and is used only by the base
	// canonical projection; callers must not infer it from an error-code prefix.
	AIOnly bool `json:"-"`
}

// SnapshotResults is the immutable result set consumed by result reporting. All
// collection fields are normalized to non-nil empty slices.
type SnapshotResults struct {
	Findings         []Finding           `json:"findings"`
	Previews         []Preview           `json:"previews"`
	AIInsights       []AIInsight         `json:"ai_insights"`
	Diagnostics      []Diagnostic        `json:"diagnostics"`
	Evidence         []Evidence          `json:"evidence"`
	ResultEvidence   []ResultEvidence    `json:"result_evidence"`
	Nodes            []contract.Node     `json:"nodes,omitempty"`
	Relations        []contract.Relation `json:"relations,omitempty"`
	ArtifactProfiles []ArtifactProfile   `json:"artifact_profiles,omitempty"`
}

func (r SnapshotResults) normalized() SnapshotResults {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Previews == nil {
		r.Previews = []Preview{}
	}
	if r.AIInsights == nil {
		r.AIInsights = []AIInsight{}
	}
	if r.Diagnostics == nil {
		r.Diagnostics = []Diagnostic{}
	}
	if r.Evidence == nil {
		r.Evidence = []Evidence{}
	}
	if r.ResultEvidence == nil {
		r.ResultEvidence = []ResultEvidence{}
	}
	if r.Nodes == nil {
		r.Nodes = []contract.Node{}
	}
	if r.Relations == nil {
		r.Relations = []contract.Relation{}
	}
	if r.ArtifactProfiles == nil {
		r.ArtifactProfiles = []ArtifactProfile{}
	}
	return r
}

// FrozenSnapshot is a convenient in-process ReadOnlySnapshot implementation.
// Results and provenance are returned as defensive deep copies.
type FrozenSnapshot struct {
	Job                 contract.FrozenJob
	ReadOnlyFlag        bool
	ReportVersion       string
	PermissionInventory *PermissionInventory
	DependencyInventory *DependencyInventory
	ArtifactType        contract.ArtifactType
	InputDigest         string
	ScanObject          string
	Platform            string
	StartedAt           string
	CompletedAt         string
	DurationMS          uint64
	ResultsData         SnapshotResults
	ProvenanceData      Provenance
	PartialReasons      []string
	AIPartialReasons    []string
	AICapabilityIDs     []string
	FailOnPolicy        string
	SummaryData         AuditSummary
	CanonicalDigestData string
}

func (s FrozenSnapshot) FrozenJob() contract.FrozenJob { return s.Job }
func (s FrozenSnapshot) ReadOnly() bool                { return s.ReadOnlyFlag }
func (s FrozenSnapshot) Results() SnapshotResults      { return cloneSnapshotResults(s.ResultsData) }
func (s FrozenSnapshot) Provenance() Provenance        { return cloneProvenance(s.ProvenanceData) }
func (s FrozenSnapshot) ReportMetadata() JobReport {
	return JobReport{
		ID:           s.Job.JobID,
		Status:       s.Job.Status,
		ArtifactType: s.ArtifactType,
		ScanObject:   s.ScanObject,
		InputDigest:  s.InputDigest,
		Platform:     s.Platform,
		StartedAt:    s.StartedAt,
		CompletedAt:  s.CompletedAt,
		DurationMS:   s.DurationMS,
	}
}
func (s FrozenSnapshot) PartialReasonSets() ([]string, []string) {
	return cloneStrings(s.PartialReasons), cloneStrings(s.AIPartialReasons)
}

func (s FrozenSnapshot) FrozenReportState() FrozenReportState {
	return cloneFrozenReportState(FrozenReportState{
		Job:                 s.Job,
		ReportVersion:       s.ReportVersion,
		PermissionInventory: clonePermissionInventory(s.PermissionInventory),
		DependencyInventory: cloneDependencyInventory(s.DependencyInventory),
		Metadata:            s.ReportMetadata(),
		Results:             s.ResultsData,
		Provenance:          s.ProvenanceData,
		Summary:             s.SummaryData,
		CanonicalDigest:     s.CanonicalDigestData,
		FailOn:              s.FailOnPolicy,
		BasePartialReasons:  s.PartialReasons,
		AIPartialReasons:    s.AIPartialReasons,
		AICapabilityIDs:     s.AICapabilityIDs,
	})
}

// FrozenReportState is the complete immutable hand-off produced at the
// REPORTING freeze boundary. Report generation must consume this object as a
// unit and must not reconstruct missing metadata, summary, provenance or
// canonical digest from runtime defaults.
type FrozenReportState struct {
	Job                 contract.FrozenJob   `json:"-"`
	ReportVersion       string               `json:"report_version,omitempty"`
	PermissionInventory *PermissionInventory `json:"permission_inventory,omitempty"`
	DependencyInventory *DependencyInventory `json:"dependency_inventory,omitempty"`
	Metadata            JobReport            `json:"metadata"`
	Results             SnapshotResults      `json:"results"`
	Provenance          Provenance           `json:"provenance"`
	Summary             AuditSummary         `json:"summary"`
	CanonicalDigest     string               `json:"canonical_digest"`
	FailOn              string               `json:"fail_on"`
	BasePartialReasons  []string             `json:"base_partial_reasons"`
	AIPartialReasons    []string             `json:"ai_partial_reasons"`
	AICapabilityIDs     []string             `json:"ai_capability_ids"`
}

// RenderBundle is the single immutable, validated and redacted source used by
// all report renderers. Evidence stays outside the strict report.json object
// while remaining available to the HTML renderer.
type RenderBundle struct {
	Report              Report
	Evidence            []Evidence
	DiagnosticLocations map[string]string
}

type CorrelatedResults struct {
	Findings    []Finding    `json:"findings"`
	Previews    []Preview    `json:"previews"`
	AIInsights  []AIInsight  `json:"ai_insights"`
	Diagnostics []Diagnostic `json:"diagnostics"`
	Evidence    []Evidence   `json:"evidence"`
}

func (c CorrelatedResults) normalized() CorrelatedResults {
	if c.Findings == nil {
		c.Findings = []Finding{}
	}
	if c.Previews == nil {
		c.Previews = []Preview{}
	}
	if c.AIInsights == nil {
		c.AIInsights = []AIInsight{}
	}
	if c.Diagnostics == nil {
		c.Diagnostics = []Diagnostic{}
	}
	if c.Evidence == nil {
		c.Evidence = []Evidence{}
	}
	return c
}

type AuditCounts struct {
	Findings    uint64                       `json:"findings"`
	Previews    uint64                       `json:"previews"`
	AIInsights  uint64                       `json:"ai_insights"`
	Diagnostics uint64                       `json:"diagnostics"`
	BySeverity  map[contract.Severity]uint64 `json:"by_severity"`
	ByCategory  map[string]uint64            `json:"by_category"`
	ByArtifact  map[string]uint64            `json:"by_artifact"`
}

type AuditSummary struct {
	JobStatus            contract.JobStatus `json:"job_status"`
	Counts               AuditCounts        `json:"counts"`
	HighestSeverity      contract.Severity  `json:"highest_severity"`
	FailOnTriggered      bool               `json:"fail_on_triggered"`
	PartialReasons       []string           `json:"partial_reasons"`
	AIOnlyPartialReasons []string           `json:"ai_only_partial_reasons,omitempty"`
}

type AggregateOptions struct {
	JobStatus        contract.JobStatus
	FailOn           string
	PartialReasons   []string
	AIPartialReasons []string
}

type JobReport struct {
	ID           string                `json:"id"`
	Status       contract.JobStatus    `json:"status"`
	ArtifactType contract.ArtifactType `json:"artifact_type,omitempty"`
	ScanObject   string                `json:"scan_object"`
	InputDigest  string                `json:"input_digest"`
	Platform     string                `json:"platform"`
	StartedAt    string                `json:"started_at,omitempty"`
	CompletedAt  string                `json:"completed_at,omitempty"`
	DurationMS   uint64                `json:"duration_ms,omitempty"`
}

type RuleProvenance struct {
	PackID        string         `json:"pack_id"`
	Version       string         `json:"version"`
	SourceKind    string         `json:"source_kind"`
	SchemaVersion string         `json:"schema_version"`
	EngineRange   string         `json:"engine_range"`
	Digest        string         `json:"digest"`
	Rules         []RuleIdentity `json:"rules"`
}

type RuleIdentity struct {
	CaseOutputKinds []string `json:"case_output_kinds,omitempty"`
	RuleID          string   `json:"rule_id"`
	Version         string   `json:"version"`
	SourcePath      string   `json:"source_path"`
	Digest          string   `json:"digest"`
	OutputKind      string   `json:"output_kind"`
}

type RuleSetProvenance struct {
	Digest string           `json:"digest"`
	Packs  []RuleProvenance `json:"packs"`
}

type CapabilityProvenance struct {
	ID                 string `json:"id"`
	Version            string `json:"version"`
	APIVersion         string `json:"api_version"`
	ConfigSchemaDigest string `json:"config_schema_digest"`
}

type ParserProvenance struct {
	Language       string `json:"language"`
	Implementation string `json:"implementation"`
	Version        string `json:"version"`
	GrammarDigest  string `json:"grammar_digest"`
}

type DatasetProvenance struct {
	Unavailable   bool     `json:"unavailable,omitempty"`
	DatasetID     string   `json:"dataset_id,omitempty"`
	SchemaVersion string   `json:"schema_version,omitempty"`
	Digest        string   `json:"digest,omitempty"`
	Ecosystems    []string `json:"ecosystems"`
}

type AIProvenance struct {
	Enabled                    bool     `json:"enabled"`
	Provider                   string   `json:"provider,omitempty"`
	Model                      string   `json:"model,omitempty"`
	PromptTemplateVersion      string   `json:"prompt_template_version,omitempty"`
	SkillPromptTemplateVersion string   `json:"skill_prompt_template_version,omitempty"`
	ResponseCount              uint64   `json:"response_count"`
	CapabilityIDs              []string `json:"capability_ids,omitempty"`
}

type ToolProvenance struct {
	Version string `json:"version"`
}

type Provenance struct {
	Tool                 *ToolProvenance        `json:"tool,omitempty"`
	SemanticConfigDigest string                 `json:"semantic_config_digest"`
	Ruleset              RuleSetProvenance      `json:"ruleset"`
	Capabilities         []CapabilityProvenance `json:"capabilities"`
	Parser               ParserProvenance       `json:"parser"`
	Dataset              DatasetProvenance      `json:"dataset"`
	AI                   *AIProvenance          `json:"ai,omitempty"`
}

func (p Provenance) normalized() Provenance {
	if p.Capabilities == nil {
		p.Capabilities = []CapabilityProvenance{}
	}
	if p.Ruleset.Packs == nil {
		p.Ruleset.Packs = []RuleProvenance{}
	}
	if p.Dataset.Ecosystems == nil {
		p.Dataset.Ecosystems = []string{}
	}
	if p.AI != nil {
		p.AI.CapabilityIDs = stableStrings(p.AI.CapabilityIDs)
	}
	for i := range p.Ruleset.Packs {
		if p.Ruleset.Packs[i].Rules == nil {
			p.Ruleset.Packs[i].Rules = []RuleIdentity{}
		}
	}
	return p
}

type Report struct {
	SchemaVersion       string                    `json:"schema_version"`
	Job                 JobReport                 `json:"job"`
	ArtifactProfiles    []ArtifactProfile         `json:"artifact_profiles"`
	PermissionInventory *PermissionInventory      `json:"permission_inventory,omitempty"`
	DependencyInventory *DependencyInventory      `json:"dependency_inventory,omitempty"`
	Findings            []Finding                 `json:"findings"`
	Previews            []Preview                 `json:"previews"`
	Summary             AuditSummary              `json:"summary"`
	Vulnerabilities     *VulnerabilityAggregation `json:"vulnerability_aggregation,omitempty"`
	AIInsights          []AIInsight               `json:"ai_insights"`
	Diagnostics         []Diagnostic              `json:"diagnostics"`
	Provenance          Provenance                `json:"provenance"`
	CanonicalDigest     string                    `json:"canonical_digest"`
}

type GraphProvenance struct {
	SemanticConfigDigest string                 `json:"semantic_config_digest"`
	RulesetDigest        string                 `json:"ruleset_digest"`
	Capabilities         []CapabilityProvenance `json:"capabilities"`
	Parser               ParserProvenance       `json:"parser"`
	Datasets             DatasetProvenance      `json:"datasets"`
}

type GraphExport struct {
	SchemaVersion string              `json:"schema_version"`
	JobID         string              `json:"job_id"`
	Nodes         []contract.Node     `json:"nodes"`
	Relations     []contract.Relation `json:"relations"`
	Evidence      []Evidence          `json:"evidence"`
	Provenance    GraphProvenance     `json:"provenance"`
}

type ReportMetadataProvider interface{ ReportMetadata() JobReport }
type CompletenessProvider interface{ PartialReasonSets() ([]string, []string) }

type SnapshotData interface{ Results() SnapshotResults }
type ProvenanceProvider interface{ Provenance() Provenance }
type FrozenReportStateProvider interface{ FrozenReportState() FrozenReportState }

func cloneSnapshotResults(in SnapshotResults) SnapshotResults {
	in = in.normalized()
	out := in
	out.Findings = append([]Finding(nil), in.Findings...)
	for i := range out.Findings {
		out.Findings[i].EvidenceIDs = append([]string(nil), in.Findings[i].EvidenceIDs...)
		out.Findings[i].Details = cloneRaw(in.Findings[i].Details)
	}
	out.Previews = append([]Preview(nil), in.Previews...)
	for i := range out.Previews {
		out.Previews[i].EvidenceIDs = append([]string(nil), in.Previews[i].EvidenceIDs...)
	}
	out.AIInsights = append([]AIInsight(nil), in.AIInsights...)
	for i := range out.AIInsights {
		out.AIInsights[i].EvidenceIDs = append([]string(nil), in.AIInsights[i].EvidenceIDs...)
	}
	out.Diagnostics = append([]Diagnostic(nil), in.Diagnostics...)
	for i := range out.Diagnostics {
		out.Diagnostics[i].Details = cloneRaw(in.Diagnostics[i].Details)
	}
	out.Evidence = append([]Evidence(nil), in.Evidence...)
	out.ResultEvidence = append([]ResultEvidence(nil), in.ResultEvidence...)
	out.Nodes = append([]contract.Node(nil), in.Nodes...)
	for i := range out.Nodes {
		out.Nodes[i].Properties = cloneRaw(in.Nodes[i].Properties)
	}
	out.Relations = append([]contract.Relation(nil), in.Relations...)
	for i := range out.Relations {
		out.Relations[i].Properties = cloneRaw(in.Relations[i].Properties)
	}
	out.ArtifactProfiles = append([]ArtifactProfile(nil), in.ArtifactProfiles...)
	for i := range out.ArtifactProfiles {
		cloneArtifactProfileSlices(&out.ArtifactProfiles[i])
	}
	return out.normalized()
}

func cloneProvenance(in Provenance) Provenance {
	out := in.normalized()
	if out.Tool != nil {
		tool := *out.Tool
		out.Tool = &tool
	}
	out.Capabilities = append([]CapabilityProvenance(nil), out.Capabilities...)
	out.Ruleset.Packs = append([]RuleProvenance(nil), out.Ruleset.Packs...)
	for i := range out.Ruleset.Packs {
		out.Ruleset.Packs[i].Rules = append([]RuleIdentity(nil), out.Ruleset.Packs[i].Rules...)
		for j := range out.Ruleset.Packs[i].Rules {
			out.Ruleset.Packs[i].Rules[j].CaseOutputKinds = append([]string(nil), out.Ruleset.Packs[i].Rules[j].CaseOutputKinds...)
		}
	}
	out.Dataset.Ecosystems = append([]string(nil), out.Dataset.Ecosystems...)
	if out.AI != nil {
		ai := *out.AI
		ai.CapabilityIDs = cloneStrings(out.AI.CapabilityIDs)
		out.AI = &ai
	}
	return out
}

func cloneArtifactProfileSlices(p *ArtifactProfile) {
	p.Entries = cloneStrings(p.Entries)
	p.Languages = cloneStrings(p.Languages)
	p.Permissions = cloneStrings(p.Permissions)
	p.Tools = cloneStrings(p.Tools)
	p.Endpoints = cloneStrings(p.Endpoints)
	p.Dependencies = cloneStrings(p.Dependencies)
	p.EvidenceIDs = cloneStrings(p.EvidenceIDs)
}

func cloneStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	return append(json.RawMessage(nil), raw...)
}

func cloneFrozenReportState(in FrozenReportState) FrozenReportState {
	out := in
	out.PermissionInventory = clonePermissionInventory(in.PermissionInventory)
	out.DependencyInventory = cloneDependencyInventory(in.DependencyInventory)
	out.Results = cloneSnapshotResults(in.Results)
	out.Provenance = cloneProvenance(in.Provenance)
	out.Summary = cloneSummary(in.Summary)
	out.BasePartialReasons = cloneStrings(in.BasePartialReasons)
	out.AIPartialReasons = cloneStrings(in.AIPartialReasons)
	out.AICapabilityIDs = cloneStrings(in.AICapabilityIDs)
	return out
}

func cloneSummary(in AuditSummary) AuditSummary {
	out := in
	out.PartialReasons = cloneStrings(in.PartialReasons)
	out.AIOnlyPartialReasons = cloneStrings(in.AIOnlyPartialReasons)
	out.Counts.BySeverity = cloneSeverityCounts(in.Counts.BySeverity)
	out.Counts.ByCategory = cloneNamedCounts(in.Counts.ByCategory)
	out.Counts.ByArtifact = cloneNamedCounts(in.Counts.ByArtifact)
	return out
}
