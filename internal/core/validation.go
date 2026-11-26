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
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// Validate the entire list before recording or classifying any individual
// failure. Only the Core-owned frozen plan establishes capability identity;
// registration alone does not mean that a capability ran in this job.
func validateCapabilityFailures(plan ExecutionPlan, failures []CapabilityFailure) error {
	byID := make(map[string]contract.CapabilityDescriptor, len(plan.Capabilities))
	for _, descriptor := range plan.Capabilities {
		byID[descriptor.ID] = descriptor
	}
	for _, failure := range failures {
		descriptor, exists := byID[failure.CapabilityID]
		var message string
		switch {
		case failure.CapabilityID == "":
			message = "capability failure has no identity"
		case !exists:
			message = "capability failure is outside the frozen plan"
		case failure.Err == nil:
			message = "capability failure has no error"
		case failure.Core != descriptor.Core:
			message = "capability failure core flag differs from frozen descriptor"
		case failure.AI != (descriptor.Phase == contract.PhaseAI):
			message = "capability failure AI flag differs from frozen phase"
		case failure.AI && failure.ErrorCode != "" && (!common.IsKnownErrorCode(failure.ErrorCode) || !isAIErrorCode(failure.ErrorCode)):
			message = "AI capability failure has an invalid error code"
		case failure.AI && failure.ErrorCode != "" && failure.DiagnosticID == "":
			message = "AI capability failure has no diagnostic identity"
		case failure.ErrorCode != "" && errorCodeDiffers(failure.Err, failure.ErrorCode):
			message = "capability failure error code differs from its error"
		default:
			continue
		}
		return common.NewError(common.ErrorStoreSchemaInvalid, message,
			map[string]any{"capability_id": failure.CapabilityID}, failure.Err)
	}
	return nil
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validateRequest(r *ScanRequest) error {
	bad := func(message string) error { return coreError(common.ErrorCFGSchemaInvalid, message, nil) }
	if !r.ArtifactType.Valid() {
		return coreError(common.ErrorCLIInvalidArgument, "scan requires exactly one artifact type: --agent, --skill or --mcp", nil)
	}
	if strings.TrimSpace(r.InputPath) == "" || !utf8.ValidString(r.InputPath) || strings.ContainsRune(r.InputPath, 0) {
		return coreError(common.ErrorCLIInvalidArgument, "input path is invalid", nil)
	}
	r.Policy.FailOn = strings.ToLower(r.Policy.FailOn)
	if r.Policy.FailOn == "" {
		r.Policy.FailOn = "none"
	}
	switch r.Policy.FailOn {
	case "none", "low", "medium", "high", "critical":
	default:
		return coreError(common.ErrorCLIInvalidArgument, "invalid fail-on threshold", nil)
	}
	validator, err := common.NewSchemaValidator(common.StaticSchemaLoader{common.ContractBundleV1SchemaID: r.Resources.SchemaBundle})
	if err != nil {
		return bad("installed contract schema is invalid")
	}
	if !validator.Validate(common.SchemaEffectiveConfig, r.Config).Valid {
		return bad("effective configuration is invalid")
	}
	var raw map[string]any
	if err = json.Unmarshal(r.Config.Redacted, &raw); err != nil {
		return bad("effective configuration is not an object")
	}
	if aiValue, exists := raw["ai"]; exists {
		aiObject, ok := aiValue.(map[string]any)
		if !ok {
			return bad("AI configuration is not an object")
		}
		partial, ok := aiObject["partial_on_failure"].(bool)
		if !ok || partial != r.Policy.AIPartialOnFailure {
			return bad("AI partial policy differs from the frozen effective configuration")
		}
	}
	// Reject a falsely labelled redacted snapshot instead of changing its digest.
	safe, report, err := common.RedactFields(raw)
	if err != nil || report.RedactedFields != 0 || !reflect.DeepEqual(safe, raw) {
		return bad("effective configuration contains unredacted data")
	}
	seen := map[string]bool{}
	if len(r.Resources.Builtins) == 0 {
		return bad("no builtin capabilities installed")
	}
	for _, d := range r.Resources.Builtins {
		if !validator.Validate(common.SchemaCapabilityDescriptor, d).Valid || seen[d.ID] {
			return bad("builtin descriptor is invalid or duplicated")
		}
		seen[d.ID] = true
	}
	return nil
}

func freezePlan(plan *ExecutionPlan, installed []contract.CapabilityDescriptor) error {
	bad := func(message string) error { return coreError(common.ErrorCFGSchemaInvalid, message, nil) }
	if len(plan.Capabilities) == 0 {
		return bad("execution plan is empty")
	}
	available := map[string]contract.CapabilityDescriptor{}
	for _, d := range installed {
		available[d.ID] = d
	}
	selected := map[string]bool{}
	for i := range plan.Capabilities {
		d := &plan.Capabilities[i]
		original, ok := available[d.ID]
		if !ok || selected[d.ID] || !reflect.DeepEqual(*d, original) {
			return bad("plan contains an unknown or changed capability")
		}
		selected[d.ID] = true
	}
	if len(plan.Order) != len(plan.Capabilities) {
		return bad("plan order does not cover every capability")
	}
	ranks := map[contract.Phase]int{contract.PhaseInput: 0, contract.PhaseProfile: 1, contract.PhaseFacts: 2, contract.PhaseRisk: 3, contract.PhaseAI: 4, contract.PhaseAggregate: 5}
	visited := map[string]bool{}
	previous := -1
	for _, id := range plan.Order {
		d := available[id]
		rank, ok := ranks[d.Phase]
		if !selected[id] || visited[id] || !ok || rank < previous {
			return bad("plan has an invalid phase order")
		}
		for _, req := range d.Requires {
			if !visited[req] {
				return bad("plan dependency is missing or ordered after consumer")
			}
		}
		for _, conflict := range d.Conflicts {
			if selected[conflict] {
				return bad("plan contains conflicting capabilities")
			}
		}
		visited[id] = true
		previous = rank
	}
	// Scheduler supplies the deterministic topological order. Descriptor and
	// resource collections are normalized independently for the frozen digest.
	sort.Slice(plan.Capabilities, func(i, j int) bool { return plan.Capabilities[i].ID < plan.Capabilities[j].ID })
	for i := range plan.Capabilities {
		d := &plan.Capabilities[i]
		for _, list := range [][]string{d.Requires, d.Optional, d.Consumes, d.Emits, d.Conflicts} {
			sort.Strings(list)
		}
	}
	sort.Slice(plan.RuleSet, func(i, j int) bool { return plan.RuleSet[i].ID < plan.RuleSet[j].ID })
	for i, r := range plan.RuleSet {
		if r.ID == "" || r.Version == "" || !validDigest(r.Digest) || i > 0 && plan.RuleSet[i-1].ID == r.ID {
			return bad("frozen rule set is invalid")
		}
	}
	if (!plan.Dataset.Unavailable && (plan.Dataset.ID == "" || plan.Dataset.Version == "" || !validDigest(plan.Dataset.Digest))) || (plan.Dataset.Unavailable && (plan.Dataset.ID != "" || plan.Dataset.Version != "" || plan.Dataset.Digest != "")) {
		return bad("frozen dataset is invalid")
	}
	// Exclude redacted runtime options (paths/concurrency/logging) from identity;
	// the semantic digest supplied by preflight is the configuration identity.
	digest, err := common.CanonicalDigest(struct {
		Capabilities         []contract.CapabilityDescriptor
		Order                []string
		SemanticConfigDigest string
		ArtifactType         contract.ArtifactType
		RuleSet              []ResourceVersion
		Dataset              ResourceVersion
	}{plan.Capabilities, plan.Order, plan.Config.SemanticDigest, plan.ArtifactType, plan.RuleSet, plan.Dataset})
	if err != nil {
		return coreError(common.ErrorCFGSchemaInvalid, "cannot digest execution plan", err)
	}
	plan.Digest = digest
	return nil
}

func validateManifest(m contract.OutputManifest) error {
	if !validDigest(m.CanonicalDigest) || len(m.Files) == 0 {
		return coreError(common.ErrorReportSchemaInvalid, "invalid output manifest", nil)
	}
	seen := map[string]bool{}
	for _, file := range m.Files {
		clean := filepath.Clean(file)
		if file == "" || clean == "." || seen[clean] || !utf8.ValidString(file) || strings.ContainsRune(file, 0) {
			return coreError(common.ErrorReportSchemaInvalid, "invalid output manifest file", nil)
		}
		seen[clean] = true
	}
	return nil
}

func cloneConfig(c contract.EffectiveConfig) contract.EffectiveConfig {
	c.Redacted = append(json.RawMessage(nil), c.Redacted...)
	return c
}
func cloneDescriptors(in []contract.CapabilityDescriptor) []contract.CapabilityDescriptor {
	out := append([]contract.CapabilityDescriptor{}, in...)
	for i := range out {
		d := &out[i]
		d.Requires = append([]string{}, d.Requires...)
		d.Optional = append([]string{}, d.Optional...)
		d.Consumes = append([]string{}, d.Consumes...)
		d.Emits = append([]string{}, d.Emits...)
		d.Conflicts = append([]string{}, d.Conflicts...)
	}
	return out
}
func cloneRequest(r ScanRequest) ScanRequest {
	r.Config = cloneConfig(r.Config)
	r.Resources.SchemaBundle = append(json.RawMessage(nil), r.Resources.SchemaBundle...)
	r.Resources.RuleSources = append([]string{}, r.Resources.RuleSources...)
	r.Resources.Builtins = cloneDescriptors(r.Resources.Builtins)
	return r
}
func clonePlan(p ExecutionPlan) ExecutionPlan {
	p.Capabilities = cloneDescriptors(p.Capabilities)
	p.Order = append([]string{}, p.Order...)
	p.Config = cloneConfig(p.Config)
	p.RuleSet = append([]ResourceVersion{}, p.RuleSet...)
	return p
}
func cloneManifest(m contract.OutputManifest) contract.OutputManifest {
	m.Files = append([]string{}, m.Files...)
	return m
}
func cloneMap[K comparable](m map[K]uint64) map[K]uint64 {
	out := make(map[K]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
func cloneSummary(s AuditSummary) AuditSummary {
	s.PartialReasons = append([]string{}, s.PartialReasons...)
	s.AIPartialReasons = append([]string{}, s.AIPartialReasons...)
	s.Counts.BySeverity = cloneMap(s.Counts.BySeverity)
	s.Counts.ByCategory = cloneMap(s.Counts.ByCategory)
	s.Counts.ByArtifact = cloneMap(s.Counts.ByArtifact)
	return s
}
func errorCodeDiffers(err error, expected common.ErrorCode) bool {
	actual, ok := common.CodeOf(err)
	return ok && actual != expected
}
