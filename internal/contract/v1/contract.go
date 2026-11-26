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

package v1

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"example.com/linx-agent-sa/internal/common"
)

const APIVersion = "capability.api/v1"
const MutationSchemaVersion = "mutation/v1"

// MaxMutationOperations and MaxMutationDiagnostics bound each wire collection
// independently. Producers may impose a stricter combined budget.
const MaxMutationOperations = 50000
const MaxMutationDiagnostics = 50000

// ErrorCode and StructuredError are aliases to the repository-wide error
// contract.  Keeping one authoritative type is required for errors.As and
// common.CodeOf to preserve capability error classifications.
type ErrorCode = common.ErrorCode

const (
	ErrorCLIUnknownCommand          = common.ErrorCLIUnknownCommand
	ErrorCLIInvalidArgument         = common.ErrorCLIInvalidArgument
	ErrorCLIOutputExists            = common.ErrorCLIOutputExists
	ErrorCFGSchemaInvalid           = common.ErrorCFGSchemaInvalid
	ErrorCFGForbiddenKey            = common.ErrorCFGForbiddenKey
	ErrorInputNotFound              = common.ErrorInputNotFound
	ErrorInputUnsupported           = common.ErrorInputUnsupported
	ErrorArchivePathEscape          = common.ErrorArchivePathEscape
	ErrorArchiveUnsafeLink          = common.ErrorArchiveUnsafeLink
	ErrorArchiveQuotaExceeded       = common.ErrorArchiveQuotaExceeded
	ErrorProfileAmbiguous           = common.ErrorProfileAmbiguous
	ErrorPythonSyntax               = common.ErrorPythonSyntax
	ErrorPythonUnresolved           = common.ErrorPythonUnresolved
	ErrorDependencyVersionAmbiguous = common.ErrorDependencyVersionAmbiguous
	ErrorOSVUnknown                 = common.ErrorOSVUnknown
	ErrorOSVUnsupported             = common.ErrorOSVUnsupported
	ErrorRuleSchemaInvalid          = common.ErrorRuleSchemaInvalid
	ErrorRuleDigestMismatch         = common.ErrorRuleDigestMismatch
	ErrorRuleBudgetExceeded         = common.ErrorRuleBudgetExceeded
	ErrorStoreSchemaInvalid         = common.ErrorStoreSchemaInvalid
	ErrorStoreReferenceInvalid      = common.ErrorStoreReferenceInvalid
	ErrorStoreIDConflict            = common.ErrorStoreIDConflict
	ErrorStoreIO                    = common.ErrorStoreIO
	ErrorAITLSVerificationDisabled  = common.ErrorAITLSVerificationDisabled
	ErrorAIAuthFailed               = common.ErrorAIAuthFailed
	ErrorAITimeout                  = common.ErrorAITimeout
	ErrorAISchemaInvalid            = common.ErrorAISchemaInvalid
	ErrorReportSchemaInvalid        = common.ErrorReportSchemaInvalid
	ErrorReportAtomicWriteFailed    = common.ErrorReportAtomicWriteFailed
	ErrorReportNotAvailable         = common.ErrorReportNotAvailable
)

type StructuredError = common.StructuredError

type OutputKind string

const (
	OutputFinding OutputKind = "finding"
	OutputPreview OutputKind = "preview"
)

type JobStatus string

const (
	JobCreated    JobStatus = "CREATED"
	JobValidating JobStatus = "VALIDATING"
	JobReady      JobStatus = "READY"
	JobRunning    JobStatus = "RUNNING"
	JobReporting  JobStatus = "REPORTING"
	JobSucceeded  JobStatus = "SUCCEEDED"
	JobPartial    JobStatus = "PARTIAL"
	JobFailed     JobStatus = "FAILED"
)

type Phase string

const (
	PhaseInput     Phase = "INPUT"
	PhaseProfile   Phase = "PROFILE"
	PhaseFacts     Phase = "FACTS"
	PhaseRisk      Phase = "RISK"
	PhaseAI        Phase = "AI"
	PhaseAggregate Phase = "AGGREGATE"
	PhaseReport    Phase = "REPORT"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "HIGH"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceLow    Confidence = "LOW"
)

type FactLevel string

const (
	FactObservation FactLevel = "observation"
	FactInference   FactLevel = "inference"
	FactUnresolved  FactLevel = "unresolved"
)

type CapabilityDescriptor struct {
	ID                 string   `json:"id"`
	Version            string   `json:"version"`
	APIVersion         string   `json:"api_version"`
	Kind               string   `json:"kind"`
	Phase              Phase    `json:"phase"`
	Core               bool     `json:"core"`
	Requires           []string `json:"requires"`
	Optional           []string `json:"optional"`
	Consumes           []string `json:"consumes"`
	Emits              []string `json:"emits"`
	Conflicts          []string `json:"conflicts"`
	ConfigSchemaDigest string   `json:"config_schema_digest"`
}

type EffectiveConfig struct {
	SchemaVersion  string          `json:"schema_version"`
	SemanticDigest string          `json:"semantic_digest"`
	Redacted       json.RawMessage `json:"redacted"`
}

// ArtifactType is the caller-selected scan entry, independent of detected profiles.
type ArtifactType string

const (
	ArtifactAgent ArtifactType = "Agent"
	ArtifactSkill ArtifactType = "Skill"
	ArtifactMCP   ArtifactType = "MCP"
)

func (t ArtifactType) Valid() bool {
	return t == ArtifactAgent || t == ArtifactSkill || t == ArtifactMCP
}

type PlanningContext struct {
	JobID        string
	ArtifactType ArtifactType
	Config       EffectiveConfig
	Graph        GraphReader
}

type ExecutionContext struct {
	JobID      string
	Phase      Phase
	Capability CapabilityDescriptor
	Config     EffectiveConfig
	Graph      GraphReader
	Results    ResultReader
	Blobs      BlobReader
	BlobStager BlobStager
	Logger     Logger
}

type Task struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Phase      Phase           `json:"phase"`
	SubjectIDs []string        `json:"subject_ids"`
	Producer   string          `json:"producer"`
	Sequence   uint64          `json:"sequence"`
	Payload    json.RawMessage `json:"payload"`
}

type Event struct {
	SchemaVersion string          `json:"schema_version"`
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	JobID         string          `json:"job_id"`
	Phase         Phase           `json:"phase"`
	SubjectIDs    []string        `json:"subject_ids"`
	Producer      string          `json:"producer"`
	Sequence      uint64          `json:"sequence"`
	Summary       json.RawMessage `json:"summary"`
}

type MutationOperation struct {
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

type MutationBatch struct {
	Producer        string              `json:"producer"`
	ProducerVersion string              `json:"producer_version"`
	SchemaVersion   string              `json:"schema_version"`
	Operations      []MutationOperation `json:"operations"`
	Diagnostics     []Diagnostic        `json:"diagnostics"`
}

type Diagnostic struct {
	ID         string          `json:"id"`
	Code       string          `json:"code"`
	Level      string          `json:"level"`
	Phase      Phase           `json:"phase"`
	SubjectID  string          `json:"subject_id,omitempty"`
	Message    string          `json:"message"`
	Limitation string          `json:"limitation,omitempty"`
	Producer   string          `json:"producer"`
	Details    json.RawMessage `json:"details,omitempty"`
}

type PageRequest struct {
	Limit   uint32 `json:"limit"`
	AfterID string `json:"after_id,omitempty"`
}

type Page[T any] struct {
	Items       []T    `json:"items"`
	NextAfterID string `json:"next_after_id,omitempty"`
}

// NodeQuery describes the storage-side node filters. SubjectIDs are retained
// as caller context by GraphStore and are not a physical v1 filter.
type NodeQuery struct {
	Types      []string
	SubjectIDs []string
	Producer   string
}

// RelationQuery describes the storage-side relation filters.
type RelationQuery struct {
	Types   []string
	FromIDs []string
	ToIDs   []string
}

// EvidenceQuery describes the storage-side evidence filters.
type EvidenceQuery struct {
	ArtifactIDs []string
	Producer    string
	FactLevels  []FactLevel
}

// BlobRange selects a bounded byte range from a blob.
type BlobRange struct {
	Offset int64
	Length int64
}

// BlobStat describes a stored blob.
type BlobStat struct {
	ID     string
	Size   int64
	Digest string
}

type Node struct {
	ID              string          `json:"id"`
	JobID           string          `json:"job_id"`
	Type            string          `json:"type"`
	CanonicalKey    string          `json:"canonical_key"`
	Properties      json.RawMessage `json:"properties"`
	Producer        string          `json:"producer"`
	ProducerVersion string          `json:"producer_version"`
}

type Relation struct {
	ID              string          `json:"id"`
	JobID           string          `json:"job_id"`
	Type            string          `json:"type"`
	FromNode        string          `json:"from"`
	ToNode          string          `json:"to"`
	RelationKey     string          `json:"relation_key"`
	Properties      json.RawMessage `json:"properties"`
	Producer        string          `json:"producer"`
	ProducerVersion string          `json:"producer_version"`
}

type Location struct {
	StartLine   *uint32 `json:"start_line,omitempty"`
	StartColumn *uint32 `json:"start_column,omitempty"`
	EndLine     *uint32 `json:"end_line,omitempty"`
	EndColumn   *uint32 `json:"end_column,omitempty"`
	StartByte   *uint64 `json:"start_byte,omitempty"`
	EndByte     *uint64 `json:"end_byte,omitempty"`
	JSONPointer string  `json:"json_pointer,omitempty"`
}

type Evidence struct {
	ID              string     `json:"id"`
	ArtifactID      string     `json:"artifact_id"`
	SourceNodeID    string     `json:"source_node_id"`
	URI             string     `json:"uri"`
	Location        Location   `json:"location"`
	Preview         string     `json:"preview"`
	Digest          string     `json:"digest"`
	Producer        string     `json:"producer"`
	ProducerVersion string     `json:"producer_version"`
	FactLevel       FactLevel  `json:"fact_level"`
	Confidence      Confidence `json:"confidence"`
}

type ArtifactProfile struct {
	ArtifactID   string     `json:"artifact_id"`
	Kind         string     `json:"kind"`
	Confidence   Confidence `json:"confidence"`
	Entries      []string   `json:"entries"`
	Languages    []string   `json:"languages"`
	Permissions  []string   `json:"permissions"`
	Tools        []string   `json:"tools"`
	Endpoints    []string   `json:"endpoints"`
	Dependencies []string   `json:"dependencies"`
	EvidenceIDs  []string   `json:"evidence_ids"`
}

type Finding struct {
	ID              string          `json:"id"`
	RuleID          string          `json:"rule_id,omitempty"`
	RuleVersion     string          `json:"rule_version,omitempty"`
	RulePackID      string          `json:"rule_pack_id,omitempty"`
	RulePackVersion string          `json:"rule_pack_version,omitempty"`
	RulePackDigest  string          `json:"rule_pack_digest,omitempty"`
	Title           string          `json:"title"`
	Category        string          `json:"category"`
	Severity        Severity        `json:"severity"`
	Confidence      Confidence      `json:"confidence"`
	SubjectID       string          `json:"subject_id"`
	EvidenceIDs     []string        `json:"evidence_ids"`
	Remediation     string          `json:"remediation"`
	Origin          string          `json:"origin"`
	Status          string          `json:"status"`
	Details         json.RawMessage `json:"details,omitempty"`
}

type Preview struct {
	ID              string     `json:"id"`
	RuleID          string     `json:"rule_id"`
	RuleVersion     string     `json:"rule_version"`
	RulePackID      string     `json:"rule_pack_id"`
	RulePackVersion string     `json:"rule_pack_version"`
	RulePackDigest  string     `json:"rule_pack_digest"`
	Title           string     `json:"title"`
	Category        string     `json:"category"`
	Confidence      Confidence `json:"confidence"`
	SubjectID       string     `json:"subject_id"`
	EvidenceIDs     []string   `json:"evidence_ids"`
	Description     string     `json:"description"`
	Origin          string     `json:"origin"`
}

type AIInsight struct {
	ID                    string     `json:"id"`
	Title                 string     `json:"title"`
	Category              string     `json:"category"`
	SuggestedSeverity     Severity   `json:"suggested_severity"`
	Confidence            Confidence `json:"confidence"`
	SubjectID             string     `json:"subject_id"`
	EvidenceIDs           []string   `json:"evidence_ids"`
	Analysis              string     `json:"analysis"`
	Remediation           string     `json:"remediation"`
	Provider              string     `json:"provider"`
	Model                 string     `json:"model"`
	PromptTemplateVersion string     `json:"prompt_template_version"`
	ResponseDigest        string     `json:"response_digest"`
}

type GraphReader interface {
	GetNode(context.Context, string) (Node, error)
	QueryNodes(context.Context, NodeQuery, PageRequest) (Page[Node], error)
	QueryRelations(context.Context, RelationQuery, PageRequest) (Page[Relation], error)
	GetEvidence(context.Context, string) (Evidence, error)
	QueryEvidence(context.Context, EvidenceQuery, PageRequest) (Page[Evidence], error)
}

type ResultReader interface {
	QueryFindings(context.Context, PageRequest) (Page[Finding], error)
}

type BlobReader interface {
	Open(context.Context, string, BlobRange) (io.ReadCloser, error)
	Stat(context.Context, string) (BlobStat, error)
}

type BlobStager interface {
	Put(context.Context, io.Reader) (string, error)
}

type MutationCommitter interface {
	Commit(context.Context, MutationBatch) (CommitResult, error)
}

// BatchMutationCommitter applies ordered, individually bounded batches in one
// transaction. Later batches may reference earlier ones. Any failure, including
// cancellation, rolls back every batch and its commit record.
type BatchMutationCommitter interface {
	MutationCommitter
	CommitBatches(context.Context, []MutationBatch) ([]CommitResult, error)
}

type CommitResult struct {
	CommitID string `json:"commit_id"`
	Digest   string `json:"digest"`
	Applied  uint32 `json:"applied"`
}

type Capability interface {
	Descriptor() CapabilityDescriptor
	Validate(context.Context, EffectiveConfig) error
	Plan(context.Context, PlanningContext) ([]Task, error)
	Execute(context.Context, ExecutionContext, Task) (MutationBatch, error)
}

// BatchedCapability is an optional in-process extension for a task whose output
// exceeds one wire batch. References must be in the same or an earlier batch.
// The scheduler must publish the complete sequence atomically.
type BatchedCapability interface {
	Capability
	ExecuteBatches(context.Context, ExecutionContext, Task) ([]MutationBatch, error)
}

type Logger interface {
	Log(context.Context, string, map[string]any)
}

type FrozenJob struct {
	JobID           string
	Status          JobStatus
	ArtifactType    ArtifactType
	SnapshotDigest  string
	CanonicalDigest string
}

type OutputOptions struct {
	Format       string
	Path         string
	ReplaceOwned bool
}

type OutputManifest struct {
	Files           []string
	CanonicalDigest string
}

type Harvester interface {
	Harvest(context.Context, FrozenJob, OutputOptions) (OutputManifest, error)
}

type Budget struct {
	Timeout         time.Duration
	MaxInputChars   int
	MaxOutputTokens int
}

type NetworkPolicy struct {
	AllowedHosts []string
	VerifyTLS    bool
}

type AIRequest struct {
	SchemaVersion string          `json:"schema_version"`
	Model         string          `json:"model"`
	System        string          `json:"system"`
	Input         json.RawMessage `json:"input"`
}

type AIResponseInsight struct {
	Title             string     `json:"title"`
	Category          string     `json:"category"`
	SuggestedSeverity Severity   `json:"suggested_severity"`
	Confidence        Confidence `json:"confidence"`
	SubjectID         string     `json:"subject_id"`
	EvidenceIDs       []string   `json:"evidence_ids"`
	Analysis          string     `json:"analysis"`
	Remediation       string     `json:"remediation"`
}

type AIResponse struct {
	SchemaVersion string              `json:"schema_version"`
	Provider      string              `json:"provider"`
	Model         string              `json:"model"`
	Insights      []AIResponseInsight `json:"insights"`
	SkillResult   *AISkillResult      `json:"skill_result,omitempty"`
}

type AIProvider interface {
	Complete(context.Context, AIRequest, Budget, NetworkPolicy) (AIResponse, error)
}

// AISkillResult is the independent semantic detector response; an empty array is a valid clean review.
type AISkillResult struct {
	Findings []AISkillFinding `json:"findings"`
}
type AISkillCitation struct {
	DocumentID string `json:"document_id"`
	Quote      string `json:"quote"`
}
type AISkillFinding struct {
	Title       string            `json:"title"`
	Category    string            `json:"category"`
	Severity    Severity          `json:"severity"`
	Confidence  Confidence        `json:"confidence"`
	Verdict     string            `json:"verdict"`
	Analysis    string            `json:"analysis"`
	Remediation string            `json:"remediation"`
	Citations   []AISkillCitation `json:"citations"`
}
type AIFindingMetadata struct {
	Producer              string `json:"producer"`
	ProducerVersion       string `json:"producer_version"`
	Provider              string `json:"provider"`
	Model                 string `json:"model"`
	PromptTemplateVersion string `json:"prompt_template_version"`
	Verdict               string `json:"verdict"`
	Analysis              string `json:"analysis"`
	RequestDigest         string `json:"request_digest"`
	ResponseDigest        string `json:"response_digest"`
}
