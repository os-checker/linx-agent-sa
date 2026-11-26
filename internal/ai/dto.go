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

package ai

import (
	"encoding/json"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	TaskProfileVersion    = "m-ai.task/v1"
	InputProfileVersion   = "m-ai.input/v1"
	RequestSchemaVersion  = "ai.request/v1"
	ResponseSchemaVersion = "ai.response/v1"
)

type AITask struct {
	ProfileVersion string                `json:"profile_version"`
	ArtifactType   contract.ArtifactType `json:"artifact_type,omitempty"`
	RequestID      string                `json:"request_id,omitempty"`
	Unit           *RequestUnit          `json:"unit,omitempty"`
}

type FrozenInput struct {
	JobID        string
	ArtifactType contract.ArtifactType
	Nodes        []contract.Node
	Relations    []contract.Relation
	Findings     []contract.Finding
	Evidence     []contract.Evidence
}

type SubjectProjection struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Properties json.RawMessage `json:"properties"`
}

type FactProjection struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Properties json.RawMessage `json:"properties"`
	Producer   string          `json:"producer"`
}

type FindingProjection struct {
	ID          string              `json:"id"`
	RuleID      string              `json:"rule_id"`
	Title       string              `json:"title"`
	Category    string              `json:"category"`
	Severity    contract.Severity   `json:"severity"`
	Confidence  contract.Confidence `json:"confidence"`
	SubjectID   string              `json:"subject_id"`
	EvidenceIDs []string            `json:"evidence_ids"`
	Remediation string              `json:"remediation"`
}

type EvidenceProjection struct {
	ID           string              `json:"id"`
	ArtifactID   string              `json:"artifact_id"`
	SourceNodeID string              `json:"source_node_id"`
	URI          string              `json:"uri"`
	Location     contract.Location   `json:"location"`
	Preview      string              `json:"preview,omitempty"`
	Digest       string              `json:"digest"`
	FactLevel    contract.FactLevel  `json:"fact_level"`
	Confidence   contract.Confidence `json:"confidence"`
	Code         string              `json:"code,omitempty"`
}

type InputProfile struct {
	ProfileVersion string               `json:"profile_version"`
	RequestID      string               `json:"request_id"`
	ArtifactID     string               `json:"artifact_id"`
	Provider       string               `json:"provider"`
	Model          string               `json:"model"`
	Subject        SubjectProjection    `json:"subject"`
	Facts          []FactProjection     `json:"facts"`
	Findings       []FindingProjection  `json:"findings"`
	Evidence       []EvidenceProjection `json:"evidence"`
	Truncated      bool                 `json:"truncated"`
}

type RequestUnit struct {
	Skill      *SkillInput     `json:"skill,omitempty"`
	ID         string          `json:"id"`
	ArtifactID string          `json:"artifact_id"`
	SubjectID  string          `json:"subject_id"`
	Profile    InputProfile    `json:"profile"`
	InputJSON  json.RawMessage `json:"input_json"`
}

type ExecutionFailure struct {
	RequestID           string
	Code                string
	Diagnostic          contract.Diagnostic
	Err                 error
	AffectsCompleteness bool
}

type ExecutionResult struct {
	RequestID        string
	Batch            contract.MutationBatch
	Failure          *ExecutionFailure
	ResponseAccepted bool
	InsightCount     uint64
}

type Provenance struct {
	Enabled                    bool     `json:"enabled"`
	Provider                   string   `json:"provider,omitempty"`
	Model                      string   `json:"model,omitempty"`
	PromptTemplateVersion      string   `json:"prompt_template_version,omitempty"`
	SkillPromptTemplateVersion string   `json:"skill_prompt_template_version,omitempty"`
	ResponseCount              uint64   `json:"response_count"`
	CapabilityIDs              []string `json:"capability_ids,omitempty"`
}
