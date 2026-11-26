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
	"example.com/linx-agent-sa/internal/cleanup"
	"time"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Types in this file are in-process contracts. AuditSummary and AuditCounts
// serialize as the existing report/v1 summary, not a new wire protocol.
// Adapters must not retain or mutate arguments after their methods return.
type ScanRequest struct {
	InputPath    string
	ArtifactType contract.ArtifactType
	JobRoot      string
	Config       contract.EffectiveConfig
	Resources    InstallationResources
	Output       contract.OutputOptions
	Policy       ResultPolicy
	// Progress is an in-process observation hook. It is never persisted.
	Progress func(ScanProgress)
	// Warning is operational telemetry, independent of progress and audit results.
	Warning cleanup.Observer
}

type ScanProgress struct {
	Kind   string
	JobID  string
	Status string
	Phase  contract.Phase
	// FileMetric is "read" or "analyzed" for Kind "files". FileCount is
	// cumulative for this Job; neither field is part of a persisted contract.
	FileMetric string
	FileCount  uint64
}

type InstallationResources struct {
	UserRulesPath      string // Editable default directory; absent uses built-in rules.
	SchemaBundle       json.RawMessage
	RuleSources        []string
	RuleSourcesFromCLI bool // Effective sources were supplied by explicit --rules.
	DatasetPath        string
	Builtins           []contract.CapabilityDescriptor
}

type ResultPolicy struct {
	FailOn             string // none (default), low, medium, high, critical
	PartialAsFailure   bool
	AIPartialOnFailure bool
}

type ResourceVersion struct {
	ID, Version, Digest string
	Unavailable         bool `json:",omitempty"`
}

type ValidatedScan struct {
	InputDigest  string
	ConfigDigest string
	RuleSet      []ResourceVersion
	Dataset      ResourceVersion
}

// Preflight validates the input without executing it, the complete merged
// configuration against config/v1 (including policy consistency), output
// ownership, installed schemas, rule packs and offline dataset metadata.
// Config only contains the redacted snapshot and credential references.
// Invalid user input must return a StructuredError with its stable usage code;
// storage/internal failures must preserve their runtime error codes.
// Successful validation guarantees ConfigDigest covers the full effective
// configuration and Config.SemanticDigest excludes runtime-only settings.
type Preflight interface {
	Validate(context.Context, ScanRequest) (ValidatedScan, error)
}

type ExecutionPlan struct {
	// schedulerSeal binds a concrete scheduler plan to its complete configuration.
	// It is in-process only; interrupted jobs cannot resume execution.
	schedulerSeal string
	Capabilities  []contract.CapabilityDescriptor
	Order         []string
	Config        contract.EffectiveConfig
	ArtifactType  contract.ArtifactType
	RuleSet       []ResourceVersion
	Dataset       ResourceVersion
	Digest        string
}

// Scheduler owns registration, dependency resolution, phase barriers and task
// execution. It validates builtins before READY, executes through AGGREGATE,
// and never changes Job status or performs harvesting. FatalError indicates
// the base graph is unusable; otherwise Summary counts only formal Findings.
// Summary.PartialReasons describes base completeness limitations, excluding
// AI failures (Core applies AIPartialOnFailure). Failure Core/AI flags must
// match the frozen descriptor and its phase. Plan.Order is deterministic.
// Core validates the entire failure list against its frozen plan before
// recording individual failures or applying degradation policy.
type Scheduler interface {
	RegisterBuiltins(context.Context, []contract.CapabilityDescriptor) error
	BuildPlan(context.Context, contract.EffectiveConfig) (ExecutionPlan, error)
	ExecutePhases(context.Context, string, ExecutionPlan) (PhaseResult, error)
}

type CapabilityFailure struct {
	// CapabilityID must identify a selected capability in the frozen plan.
	// Core must equal descriptor.Core; AI must equal (descriptor.Phase == AI).
	// Err is required. A mismatch is a STORE_SCHEMA_INVALID job failure.
	CapabilityID        string
	TaskID              string
	DiagnosticID        string
	ErrorCode           common.ErrorCode
	Core                bool
	AI                  bool
	AffectsCompleteness bool
	Err                 error
}

type PhaseResult struct {
	Summary      AuditSummary
	Failures     []CapabilityFailure
	AIProvenance *AIPhaseProvenance
	AIMetadata   []RuntimeMetadata
	FatalError   error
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
	JobStatus        contract.JobStatus `json:"job_status"`
	Counts           AuditCounts        `json:"counts"`
	HighestSeverity  contract.Severity  `json:"highest_severity"`
	FailOnTriggered  bool               `json:"fail_on_triggered"`
	PartialReasons   []string           `json:"partial_reasons"`
	AIPartialReasons []string           `json:"-"`
}

// JobStore is the storage adapter. Initialize exclusively allocates a new Job
// directory (0700), state file (0600), and database/schema resources; no reuse.
// An initialization error must clean up resources owned by that attempt;
// Core does not write to a directory whose ownership was not established.
// Before input digests exist it may persist CREATED/VALIDATING in the state
// file only: it must not insert placeholder digests into the jobs table.
// SavePlan atomically inserts the single jobs row plus redacted configuration,
// version/provenance metadata and frozen plan before READY. SaveJob thereafter
// persists jobs plus the atomic state file, surfacing either write failure.
// After graph freeze, SaveJob/SaveManifest use the lifecycle sidecar; they must
// not reopen the frozen graph for writing. Load reconciles these with the
// frozen graph. Errors and diagnostics use a sidecar after freeze as well.
// An adapter must fsync files/parent directories and release owned resources.
type JobStore interface {
	Initialize(context.Context, Job, string) error
	SaveJob(context.Context, Job) error
	SavePlan(context.Context, Job, ExecutionPlan) error
	RecordError(context.Context, string, ErrorRecord) error
	SaveManifest(context.Context, string, contract.OutputManifest) error
	Load(context.Context, string) (Job, error)
	// VerifyOutput checks the output commit point (atomic directory or valid
	// manifest+COMPLETED), every file digest, and the frozen graph/summary digest.
	// Missing/invalid evidence returns a false field; I/O failure returns error.
	VerifyOutput(context.Context, Job) (RecoveryProof, error)
}

// AIStateStore persists the complete pre-freeze AI report provenance and runtime metadata.
// Storage adapters implementing AI-enabled plans must support this boundary.
type AIStateStore interface {
	SaveAIState(context.Context, string, AIPhaseProvenance, []RuntimeMetadata) error
}

type ErrorRecord struct {
	// Code is empty only for the context cancellation/deadline exceptions;
	// Details then identifies the context condition without inventing a code.
	Code    common.ErrorCode
	Message string
	Details map[string]any
}

// Freeze stops all mutation producers, drains commits, persists Summary and
// planned status, checkpoints WAL, closes writers and opens a read-only graph.
// Its returned status must be the planned terminal, never REPORTING.
type SnapshotFreezer interface {
	Freeze(context.Context, Job, AuditSummary) (contract.FrozenJob, error)
}

// StateEvents is a synchronous observer. Events are published only after state
// persistence succeeds. It cannot mutate the Core-owned job.
type StateEvents interface {
	Publish(context.Context, StateEvent)
}
type StateEvent struct {
	Job      Job
	Previous contract.JobStatus
}

type RecoveryProof struct {
	OutputCommitted       bool
	FileDigestsValid      bool
	FrozenDigest          string
	PlannedTerminalStatus contract.JobStatus
}

type RecoveryResult struct {
	Job         Job
	Interrupted bool
	Diagnostic  string // RECOVERY_INTERRUPTED; observation, not a persisted mutation
	Repaired    bool
}

// FileCounts is per-invocation telemetry, outside persisted report contracts.
type FileCounts struct {
	Read     uint64
	Analyzed uint64
}

type JobResult struct {
	FileCounts FileCounts
	Job        Job
	Plan       ExecutionPlan
	Summary    AuditSummary
	Manifest   contract.OutputManifest
	ExitCode   int
}

type Dependencies struct {
	Preflight Preflight
	Scheduler Scheduler
	Store     JobStore
	Freezer   SnapshotFreezer
	Events    StateEvents
	Harvester contract.Harvester
	// Optional deterministic clock and ID generator for tests. Production uses
	// UTC and a cryptographically random ID. IDs must be safe directory names.
	Now   func() time.Time
	NewID func() (string, error)
}
