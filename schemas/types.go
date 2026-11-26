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

package schemas

import (
	"encoding/json"
	"time"
)

const (
	RulePackSchemaVersion = "rule-pack/v1"
	RuleSchemaVersion     = "rule/v1"
	RuleStatusFormal      = "formal"

	CurrentRuleEngineVersion        = "1.1.0"
	MaximumMatchesPerRule    uint32 = 1_000_000

	DefaultBuiltinRoot         = "docs"
	DefaultBuiltinManifestPath = "rules/rule-pack.yaml"
)

type SourceKind string

const (
	SourceDefault SourceKind = "default"
	SourceConfig  SourceKind = "config"
	SourceCLI     SourceKind = "cli"
)

type RulePackSource struct {
	Kind SourceKind
	Root string
}

type ResourceBudget struct {
	MaxFiles             uint32
	MaxFileBytes         int64
	MaxTotalRuleBytes    int64
	MaxRulesPerPack      uint32
	MaxExpressionNodes   uint32
	MaxMatchesPerRule    uint32
	MaxOutputsPerRule    uint32
	MaxConfigSourceCount uint32
	MaxCLISourceCount    uint32
}

func DefaultResourceBudget() ResourceBudget {
	return ResourceBudget{
		MaxFiles:             256,
		MaxFileBytes:         1 << 20,
		MaxTotalRuleBytes:    16 << 20,
		MaxRulesPerPack:      1000,
		MaxExpressionNodes:   512,
		MaxMatchesPerRule:    100000,
		MaxOutputsPerRule:    1000,
		MaxConfigSourceCount: 32,
		MaxCLISourceCount:    32,
	}
}

type LoaderOptions struct {
	// UserRulesRoot replaces the built-in default only when this directory exists.
	UserRulesRoot       string
	BuiltinRoot         string
	BuiltinManifestPath string
	EngineVersion       string
	Budget              ResourceBudget
}

func DefaultLoaderOptions() LoaderOptions {
	return LoaderOptions{
		BuiltinRoot:         DefaultBuiltinRoot,
		BuiltinManifestPath: DefaultBuiltinManifestPath,
		EngineVersion:       CurrentRuleEngineVersion,
		Budget:              DefaultResourceBudget(),
	}
}

type Loader struct {
	userRulesRoot       string
	builtinRoot         string
	builtinManifestPath string
	engineVersion       string
	budget              ResourceBudget
	optionsErr          error
}

type RulePackManifest struct {
	SchemaVersion string    `json:"schema_version"`
	PackID        string    `json:"pack_id"`
	Version       string    `json:"version"`
	EngineRange   string    `json:"engine_range"`
	RuleFiles     []string  `json:"rule_files"`
	GeneratedAt   time.Time `json:"generated_at"`
	Digest        string    `json:"digest"`
}

type RulePackRef struct {
	PackID  string `json:"pack_id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type FrozenPack struct {
	PackID        string     `json:"pack_id"`
	Version       string     `json:"version"`
	SchemaVersion string     `json:"schema_version"`
	EngineRange   string     `json:"engine_range"`
	Digest        string     `json:"digest"`
	SourceKind    SourceKind `json:"source_kind"`
	RuleCount     uint32     `json:"rule_count"`
	ManifestJSON  []byte     `json:"manifest_json"`
}

type RuleOperator string

const (
	OperatorEqual          RuleOperator = "eq"
	OperatorNotEqual       RuleOperator = "ne"
	OperatorIn             RuleOperator = "in"
	OperatorNotIn          RuleOperator = "not_in"
	OperatorExists         RuleOperator = "exists"
	OperatorContains       RuleOperator = "contains"
	OperatorStartsWith     RuleOperator = "starts_with"
	OperatorEndsWith       RuleOperator = "ends_with"
	OperatorMatchesRE2     RuleOperator = "matches_re2"
	OperatorGreaterThan    RuleOperator = "gt"
	OperatorGreaterOrEqual RuleOperator = "ge"
	OperatorLessThan       RuleOperator = "lt"
	OperatorLessOrEqual    RuleOperator = "le"
	OperatorSetIntersects  RuleOperator = "set_intersects"
	OperatorPathUnder      RuleOperator = "path_under"
	OperatorAll            RuleOperator = "all"
	OperatorAny            RuleOperator = "any"
	OperatorNot            RuleOperator = "not"
)

type RuleFact struct {
	Type  string `json:"type"`
	Field string `json:"field"`
}

type RuleExpression struct {
	Fact     *RuleFact        `json:"fact,omitempty"`
	Op       RuleOperator     `json:"op,omitempty"`
	Value    any              `json:"value,omitempty"`
	HasValue bool             `json:"-"`
	All      []RuleExpression `json:"all,omitempty"`
	Any      []RuleExpression `json:"any,omitempty"`
	Not      *RuleExpression  `json:"not,omitempty"`
}

type ruleExpressionJSON struct {
	Fact  *RuleFact        `json:"fact,omitempty"`
	Op    RuleOperator     `json:"op,omitempty"`
	Value json.RawMessage  `json:"value,omitempty"`
	All   []RuleExpression `json:"all,omitempty"`
	Any   []RuleExpression `json:"any,omitempty"`
	Not   *RuleExpression  `json:"not,omitempty"`
}

func (expr RuleExpression) MarshalJSON() ([]byte, error) {
	wire := ruleExpressionJSON{
		Fact: expr.Fact,
		Op:   expr.Op,
		All:  expr.All,
		Any:  expr.Any,
		Not:  expr.Not,
	}
	if expr.HasValue {
		encoded, err := json.Marshal(expr.Value)
		if err != nil {
			return nil, err
		}
		raw := json.RawMessage(encoded)
		wire.Value = raw
	}
	return json.Marshal(wire)
}

func (expr *RuleExpression) UnmarshalJSON(data []byte) error {
	var wire ruleExpressionJSON
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}

	out := RuleExpression{
		Fact: wire.Fact,
		Op:   wire.Op,
		All:  wire.All,
		Any:  wire.Any,
		Not:  wire.Not,
	}
	if wire.Value != nil {
		var value any
		if err := json.Unmarshal(wire.Value, &value); err != nil {
			return err
		}
		out.Value = value
		out.HasValue = true
	}
	*expr = out
	return nil
}

type EvidencePolicy struct {
	MinCount         uint32   `json:"min_count"`
	Roles            []string `json:"roles"`
	RequireLocatable bool     `json:"require_locatable"`
}

type RuleCase struct {
	OutputKind                string            `json:"output_kind,omitempty"`
	ID                        string            `json:"id"`
	When                      RuleExpression    `json:"when"`
	Severity                  string            `json:"severity,omitempty"`
	Confidence                string            `json:"confidence,omitempty"`
	SeverityByFactLevel       map[string]string `json:"severity_by_fact_level,omitempty"`
	ConfidenceByFactLevel     map[string]string `json:"confidence_by_fact_level,omitempty"`
	SeverityByArgumentState   map[string]string `json:"severity_by_argument_state,omitempty"`
	ConfidenceByArgumentState map[string]string `json:"confidence_by_argument_state,omitempty"`
}

type Rule struct {
	SchemaVersion         string            `json:"schema_version"`
	ID                    string            `json:"id"`
	Version               string            `json:"version"`
	Status                string            `json:"status"`
	Title                 string            `json:"title"`
	Category              string            `json:"category"`
	AppliesTo             []string          `json:"applies_to"`
	Severity              string            `json:"severity"`
	Confidence            string            `json:"confidence"`
	OutputKind            string            `json:"output_kind"`
	Operators             []RuleOperator    `json:"operators"`
	When                  RuleExpression    `json:"when"`
	Cases                 []RuleCase        `json:"cases,omitempty"`
	SeverityFrom          string            `json:"severity_from,omitempty"`
	SeverityByFactLevel   map[string]string `json:"severity_by_fact_level,omitempty"`
	ConfidenceByFactLevel map[string]string `json:"confidence_by_fact_level,omitempty"`
	Evidence              EvidencePolicy    `json:"evidence"`
	Remediation           string            `json:"remediation"`
	SourcePath            string            `json:"source_path"`
	SourceDigest          string            `json:"-"` // SHA-256 of canonical source bytes validated by the loader.
	Pack                  RulePackRef       `json:"pack"`
}

type ValidatedPack struct {
	pack      FrozenPack
	rules     []Rule
	filePaths []string
}

func (p ValidatedPack) Pack() FrozenPack {
	return clonePack(p.pack)
}

func (p ValidatedPack) Rules() []Rule {
	return cloneRules(p.rules)
}

func (p ValidatedPack) FilePaths() []string {
	return cloneStringSlice(p.filePaths)
}

type ValidatedRuleSet struct {
	packs           []FrozenPack
	rules           []Rule
	effectiveDigest string
	budget          ResourceBudget
	frozen          bool
}

func (s ValidatedRuleSet) Packs() []FrozenPack {
	return clonePacks(s.packs)
}

func (s ValidatedRuleSet) Rules() []Rule {
	return cloneRules(s.rules)
}

func (s ValidatedRuleSet) EffectiveDigest() string {
	return s.effectiveDigest
}

func (s ValidatedRuleSet) Budget() ResourceBudget {
	return s.budget
}

func (s ValidatedRuleSet) Frozen() bool {
	return s.frozen
}

type RuleDescriptor struct {
	RuleID          string     `json:"rule_id"`
	RuleVersion     string     `json:"rule_version"`
	Title           string     `json:"title"`
	Category        string     `json:"category"`
	OutputKind      string     `json:"output_kind"`
	AppliesTo       []string   `json:"applies_to"`
	SourcePath      string     `json:"source_path"`
	SourceKind      SourceKind `json:"source_kind"`
	RulePackID      string     `json:"rule_pack_id"`
	RulePackVersion string     `json:"rule_pack_version"`
	RulePackDigest  string     `json:"rule_pack_digest"`
}

type RulePackRecord struct {
	JobID         string          `json:"job_id,omitempty"`
	PackID        string          `json:"pack_id"`
	Version       string          `json:"version"`
	SourceKind    SourceKind      `json:"source_kind"`
	SchemaVersion string          `json:"schema_version"`
	EngineRange   string          `json:"engine_range"`
	Digest        string          `json:"digest"`
	RuleCount     uint32          `json:"rule_count"`
	ManifestJSON  json.RawMessage `json:"manifest_json"`
}
