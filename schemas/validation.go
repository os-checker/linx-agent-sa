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
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"
)

var (
	packIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,127}$`)
	ruleIDPattern = regexp.MustCompile(`^rule\.[a-z0-9][a-z0-9._-]{1,126}$`)
	caseIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

var supportedOperators = map[RuleOperator]struct{}{
	OperatorEqual:          {},
	OperatorNotEqual:       {},
	OperatorIn:             {},
	OperatorNotIn:          {},
	OperatorExists:         {},
	OperatorContains:       {},
	OperatorStartsWith:     {},
	OperatorEndsWith:       {},
	OperatorMatchesRE2:     {},
	OperatorGreaterThan:    {},
	OperatorGreaterOrEqual: {},
	OperatorLessThan:       {},
	OperatorLessOrEqual:    {},
	OperatorSetIntersects:  {},
	OperatorPathUnder:      {},
	OperatorAll:            {},
	OperatorAny:            {},
	OperatorNot:            {},
}

var supportedLeafOperators = map[RuleOperator]struct{}{
	OperatorEqual:          {},
	OperatorNotEqual:       {},
	OperatorIn:             {},
	OperatorNotIn:          {},
	OperatorExists:         {},
	OperatorContains:       {},
	OperatorStartsWith:     {},
	OperatorEndsWith:       {},
	OperatorMatchesRE2:     {},
	OperatorGreaterThan:    {},
	OperatorGreaterOrEqual: {},
	OperatorLessThan:       {},
	OperatorLessOrEqual:    {},
	OperatorSetIntersects:  {},
	OperatorPathUnder:      {},
}

func validateSourceKind(kind SourceKind) error {
	switch kind {
	case SourceDefault, SourceConfig, SourceCLI:
		return nil
	default:
		return fmt.Errorf("invalid source kind %q", kind)
	}
}

func normalizeBudget(budget ResourceBudget) (ResourceBudget, error) {
	defaults := DefaultResourceBudget()
	if budget == (ResourceBudget{}) {
		return defaults, nil
	}
	if budget.MaxFiles == 0 || budget.MaxFileBytes == 0 || budget.MaxTotalRuleBytes == 0 || budget.MaxRulesPerPack == 0 || budget.MaxExpressionNodes == 0 || budget.MaxMatchesPerRule == 0 || budget.MaxOutputsPerRule == 0 || budget.MaxConfigSourceCount == 0 || budget.MaxCLISourceCount == 0 {
		return ResourceBudget{}, fmt.Errorf("resource budget fields must be greater than zero")
	}
	if budget.MaxFiles > defaults.MaxFiles || budget.MaxFileBytes > defaults.MaxFileBytes || budget.MaxTotalRuleBytes > defaults.MaxTotalRuleBytes || budget.MaxRulesPerPack > defaults.MaxRulesPerPack || budget.MaxExpressionNodes > defaults.MaxExpressionNodes || budget.MaxMatchesPerRule > MaximumMatchesPerRule || budget.MaxOutputsPerRule > defaults.MaxOutputsPerRule || budget.MaxConfigSourceCount > defaults.MaxConfigSourceCount || budget.MaxCLISourceCount > defaults.MaxCLISourceCount {
		return ResourceBudget{}, fmt.Errorf("resource budget exceeds protocol maximum")
	}
	return budget, nil
}

func parseManifest(source RulePackSource, object map[string]any, engineVersion string) (RulePackManifest, map[string]any, error) {
	allowed := map[string]struct{}{
		"schema_version": {}, "pack_id": {}, "version": {}, "engine_range": {},
		"rule_files": {}, "generated_at": {}, "digest": {},
	}
	if err := requireObjectFields(object, allowed, keysOf(allowed), ""); err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest is invalid", addDetails(sourceDetails(source), "field", err.Error()), nil)
	}

	schemaVersion, err := requiredString(object, "schema_version", 1, len(RulePackSchemaVersion))
	if err != nil || schemaVersion != RulePackSchemaVersion {
		return RulePackManifest{}, nil, schemaError("rule pack manifest schema_version is invalid", addDetails(sourceDetails(source), "field", "schema_version"), err)
	}
	packID, err := requiredString(object, "pack_id", 2, 128)
	if err != nil || !packIDPattern.MatchString(packID) {
		return RulePackManifest{}, nil, schemaError("rule pack manifest pack_id is invalid", addDetails(sourceDetails(source), "field", "pack_id"), err)
	}
	version, err := requiredString(object, "version", 1, 64)
	if err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest version is invalid", addDetails(sourceDetails(source), "field", "version"), err)
	}
	engineRange, err := requiredString(object, "engine_range", 1, 128)
	if err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest engine_range is invalid", addDetails(sourceDetails(source), "field", "engine_range"), err)
	}
	if ok, err := versionRangeContains(engineRange, engineVersion); err != nil || !ok {
		details := addDetails(sourceDetails(source), "field", "engine_range")
		details["actual"] = engineRange
		details["engine_version"] = engineVersion
		return RulePackManifest{}, nil, schemaError("rule pack engine range is incompatible", details, err)
	}
	ruleFiles, err := requiredStringArray(object, "rule_files", 1, 1000)
	if err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest rule_files is invalid", addDetails(sourceDetails(source), "field", "rule_files"), err)
	}
	normalizedFiles := make([]string, len(ruleFiles))
	seenFiles := make(map[string]struct{}, len(ruleFiles))
	for i, rel := range ruleFiles {
		normalized, err := validateRulePath(rel)
		if err != nil {
			details := addDetails(sourceDetails(source), "field", "rule_files")
			details["relative_path"] = rel
			return RulePackManifest{}, nil, schemaError("rule file path is invalid", details, err)
		}
		if _, exists := seenFiles[normalized]; exists {
			details := addDetails(sourceDetails(source), "field", "rule_files")
			details["relative_path"] = normalized
			return RulePackManifest{}, nil, schemaError("rule file path is duplicated", details, nil)
		}
		seenFiles[normalized] = struct{}{}
		normalizedFiles[i] = normalized
	}
	sort.Strings(normalizedFiles)
	generatedAtRaw, err := requiredString(object, "generated_at", 1, 128)
	if err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest generated_at is invalid", addDetails(sourceDetails(source), "field", "generated_at"), err)
	}
	generatedAt, err := time.Parse(time.RFC3339Nano, generatedAtRaw)
	if err != nil {
		return RulePackManifest{}, nil, schemaError("rule pack manifest generated_at is invalid", addDetails(sourceDetails(source), "field", "generated_at"), err)
	}
	digest, err := requiredString(object, "digest", 64, 64)
	if err != nil || !digestPattern.MatchString(digest) {
		return RulePackManifest{}, nil, schemaError("rule pack manifest digest is invalid", addDetails(sourceDetails(source), "field", "digest"), err)
	}

	manifest := RulePackManifest{
		SchemaVersion: schemaVersion,
		PackID:        packID,
		Version:       version,
		EngineRange:   engineRange,
		RuleFiles:     normalizedFiles,
		GeneratedAt:   generatedAt,
		Digest:        digest,
	}
	snapshot := manifestSnapshot(manifest, generatedAtRaw)
	return manifest, snapshot, nil
}

func parseRule(source RulePackSource, rel string, object map[string]any, pack RulePackRef, budget ResourceBudget) (Rule, error) {
	allowed := map[string]struct{}{
		"schema_version": {}, "id": {}, "version": {}, "status": {}, "title": {}, "category": {},
		"applies_to": {}, "severity": {}, "confidence": {}, "output_kind": {}, "operators": {},
		"when": {}, "cases": {}, "severity_from": {}, "severity_by_fact_level": {},
		"confidence_by_fact_level": {}, "evidence": {}, "remediation": {},
	}
	required := []string{"schema_version", "id", "version", "status", "title", "category", "applies_to", "severity", "confidence", "output_kind", "operators", "when", "evidence", "remediation"}
	if err := requireObjectFields(object, allowed, required, ""); err != nil {
		return Rule{}, schemaError("rule file is invalid", addDetails(pathDetails(source, rel), "field", err.Error()), nil)
	}

	rule := Rule{SourcePath: rel, Pack: pack}
	var err error
	rule.SchemaVersion, err = requiredString(object, "schema_version", 1, len(RuleSchemaVersion))
	if err != nil || rule.SchemaVersion != RuleSchemaVersion {
		return Rule{}, ruleFieldError(source, rel, "schema_version", err)
	}
	rule.ID, err = requiredString(object, "id", 7, 132)
	if err != nil || !ruleIDPattern.MatchString(rule.ID) {
		return Rule{}, ruleFieldError(source, rel, "id", err)
	}
	rule.Version, err = requiredString(object, "version", 1, 64)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "version", err)
	}
	rule.Status, err = requiredString(object, "status", len(RuleStatusFormal), len(RuleStatusFormal))
	if err != nil || rule.Status != RuleStatusFormal {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "status", err)
	}
	rule.Title, err = requiredString(object, "title", 1, 200)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "title", err)
	}
	rule.Category, err = requiredString(object, "category", 1, 80)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "category", err)
	}
	rule.AppliesTo, err = requiredEnumStringArray(object, "applies_to", 1, 0, map[string]struct{}{"Artifact": {}, "Agent": {}, "SKILL": {}})
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "applies_to", err)
	}
	rule.Severity, err = requiredEnumString(object, "severity", validSeverity)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "severity", err)
	}
	rule.Confidence, err = requiredEnumString(object, "confidence", validConfidence)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "confidence", err)
	}
	rule.OutputKind, err = requiredEnumString(object, "output_kind", func(s string) bool { return s == "finding" || s == "preview" })
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "output_kind", err)
	}
	rule.Operators, err = requiredOperatorArray(object, "operators")
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "operators", err)
	}

	used := make(map[RuleOperator]struct{})
	nodes := uint32(0)
	rule.When, err = parseExpression(object["when"], joinPointer("", "when"), used, &nodes)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "when", err)
	}

	if casesValue, exists := object["cases"]; exists {
		rule.Cases, err = parseCases(source, rel, rule, casesValue, used, &nodes)
		if err != nil {
			return Rule{}, err
		}
	}
	if nodes > budget.MaxExpressionNodes {
		details := ruleDetails(source, rel, rule)
		details["actual"] = nodes
		details["limit"] = budget.MaxExpressionNodes
		return Rule{}, budgetError("rule expression node budget exceeded", details, nil)
	}

	if value, exists := object["severity_from"]; exists {
		rule.SeverityFrom, err = stringValue(value, 1, 256)
		if err != nil {
			return Rule{}, ruleFieldErrorWithID(source, rel, rule, "severity_from", err)
		}
	}
	rule.SeverityByFactLevel, err = optionalEnumMap(object, "severity_by_fact_level", validSeverity)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "severity_by_fact_level", err)
	}
	rule.ConfidenceByFactLevel, err = optionalEnumMap(object, "confidence_by_fact_level", validConfidence)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "confidence_by_fact_level", err)
	}
	rule.Evidence, err = parseEvidence(object["evidence"])
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "evidence", err)
	}
	rule.Remediation, err = requiredString(object, "remediation", 1, 2000)
	if err != nil {
		return Rule{}, ruleFieldErrorWithID(source, rel, rule, "remediation", err)
	}

	declared := make(map[RuleOperator]struct{}, len(rule.Operators))
	for _, operator := range rule.Operators {
		declared[operator] = struct{}{}
	}
	for operator := range used {
		if _, exists := declared[operator]; !exists {
			details := ruleDetails(source, rel, rule)
			details["operator"] = string(operator)
			return Rule{}, schemaError("rule expression uses undeclared operator", details, nil)
		}
	}
	return rule, nil
}

func parseCases(source RulePackSource, rel string, rule Rule, value any, used map[RuleOperator]struct{}, nodes *uint32) ([]RuleCase, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, ruleFieldErrorWithID(source, rel, rule, "cases", fmt.Errorf("cases must be an array"))
	}
	if len(items) > 100 {
		return nil, ruleFieldErrorWithID(source, rel, rule, "cases", fmt.Errorf("cases array exceeds 100"))
	}
	cases := make([]RuleCase, len(items))
	seen := make(map[string]struct{}, len(items))
	for i, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d", i), fmt.Errorf("case must be an object"))
		}
		allowed := map[string]struct{}{
			"id": {}, "when": {}, "output_kind": {}, "severity": {}, "confidence": {}, "severity_by_fact_level": {},
			"confidence_by_fact_level": {}, "severity_by_argument_state": {}, "confidence_by_argument_state": {},
		}
		if err := requireObjectFields(object, allowed, []string{"id", "when"}, joinPointer("/cases", strconv.Itoa(i))); err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d", i), err)
		}
		id, err := requiredString(object, "id", 1, 128)
		if err != nil || !caseIDPattern.MatchString(id) {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/id", i), err)
		}
		if _, exists := seen[id]; exists {
			details := ruleDetails(source, rel, rule)
			details["case_id"] = id
			return nil, schemaError("rule case id is duplicated", details, nil)
		}
		seen[id] = struct{}{}
		caseRule := RuleCase{ID: id}
		if v, exists := object["output_kind"]; exists {
			caseRule.OutputKind, err = enumStringValue(v, func(s string) bool { return s == "finding" || s == "preview" })
			if err != nil {
				return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/output_kind", i), err)
			}
		}
		caseRule.When, err = parseExpression(object["when"], fmt.Sprintf("/cases/%d/when", i), used, nodes)
		if err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/when", i), err)
		}
		if v, exists := object["severity"]; exists {
			caseRule.Severity, err = enumStringValue(v, validSeverity)
			if err != nil {
				return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/severity", i), err)
			}
		}
		if v, exists := object["confidence"]; exists {
			caseRule.Confidence, err = enumStringValue(v, validConfidence)
			if err != nil {
				return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/confidence", i), err)
			}
		}
		caseRule.SeverityByFactLevel, err = optionalEnumMap(object, "severity_by_fact_level", validSeverity)
		if err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/severity_by_fact_level", i), err)
		}
		caseRule.ConfidenceByFactLevel, err = optionalEnumMap(object, "confidence_by_fact_level", validConfidence)
		if err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/confidence_by_fact_level", i), err)
		}
		caseRule.SeverityByArgumentState, err = optionalEnumMap(object, "severity_by_argument_state", validSeverity)
		if err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/severity_by_argument_state", i), err)
		}
		caseRule.ConfidenceByArgumentState, err = optionalEnumMap(object, "confidence_by_argument_state", validConfidence)
		if err != nil {
			return nil, ruleFieldErrorWithID(source, rel, rule, fmt.Sprintf("cases/%d/confidence_by_argument_state", i), err)
		}
		cases[i] = caseRule
	}
	return cases, nil
}

func parseExpression(value any, pointer string, used map[RuleOperator]struct{}, nodes *uint32) (RuleExpression, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return RuleExpression{}, fmt.Errorf("expression must be an object")
	}
	(*nodes)++
	leaf := hasAny(object, "fact", "op", "value")
	branches := 0
	if leaf {
		branches++
	}
	for _, key := range []string{"all", "any", "not"} {
		if _, exists := object[key]; exists {
			branches++
		}
	}
	if branches != 1 {
		return RuleExpression{}, fmt.Errorf("expression must contain exactly one branch")
	}
	if leaf {
		return parseLeafExpression(object, pointer, used)
	}
	if value, exists := object["all"]; exists {
		if err := requireObjectFields(object, map[string]struct{}{"all": {}}, []string{"all"}, pointer); err != nil {
			return RuleExpression{}, err
		}
		used[OperatorAll] = struct{}{}
		children, err := parseExpressionArray(value, joinPointer(pointer, "all"), used, nodes)
		if err != nil {
			return RuleExpression{}, err
		}
		return RuleExpression{All: children}, nil
	}
	if value, exists := object["any"]; exists {
		if err := requireObjectFields(object, map[string]struct{}{"any": {}}, []string{"any"}, pointer); err != nil {
			return RuleExpression{}, err
		}
		used[OperatorAny] = struct{}{}
		children, err := parseExpressionArray(value, joinPointer(pointer, "any"), used, nodes)
		if err != nil {
			return RuleExpression{}, err
		}
		return RuleExpression{Any: children}, nil
	}
	used[OperatorNot] = struct{}{}
	if err := requireObjectFields(object, map[string]struct{}{"not": {}}, []string{"not"}, pointer); err != nil {
		return RuleExpression{}, err
	}
	child, err := parseExpression(object["not"], joinPointer(pointer, "not"), used, nodes)
	if err != nil {
		return RuleExpression{}, err
	}
	return RuleExpression{Not: &child}, nil
}

func parseLeafExpression(object map[string]any, pointer string, used map[RuleOperator]struct{}) (RuleExpression, error) {
	allowed := map[string]struct{}{"fact": {}, "op": {}, "value": {}}
	if err := requireObjectFields(object, allowed, []string{"fact", "op"}, pointer); err != nil {
		return RuleExpression{}, err
	}
	factObj, ok := object["fact"].(map[string]any)
	if !ok {
		return RuleExpression{}, fmt.Errorf("fact must be an object")
	}
	if err := requireObjectFields(factObj, map[string]struct{}{"type": {}, "field": {}}, []string{"type", "field"}, joinPointer(pointer, "fact")); err != nil {
		return RuleExpression{}, err
	}
	factType, err := requiredString(factObj, "type", 1, 80)
	if err != nil {
		return RuleExpression{}, err
	}
	factField, err := requiredString(factObj, "field", 1, 256)
	if err != nil {
		return RuleExpression{}, err
	}
	opText, err := requiredString(object, "op", 1, 80)
	if err != nil {
		return RuleExpression{}, err
	}
	operator := RuleOperator(opText)
	if _, ok := supportedLeafOperators[operator]; !ok {
		return RuleExpression{}, fmt.Errorf("unsupported leaf operator %q", opText)
	}
	used[operator] = struct{}{}
	value, hasValue := object["value"]
	if operator != OperatorExists && !hasValue {
		return RuleExpression{}, fmt.Errorf("operator %q requires value", opText)
	}
	if operator == OperatorMatchesRE2 {
		pattern, ok := value.(string)
		if !ok {
			return RuleExpression{}, fmt.Errorf("matches_re2 value must be a string")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return RuleExpression{}, fmt.Errorf("matches_re2 pattern is invalid")
		}
	}
	return RuleExpression{Fact: &RuleFact{Type: factType, Field: factField}, Op: operator, Value: cloneJSONValue(value), HasValue: hasValue}, nil
}

func parseExpressionArray(value any, pointer string, used map[RuleOperator]struct{}, nodes *uint32) ([]RuleExpression, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("expression branch must be an array")
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("expression branch must not be empty")
	}
	out := make([]RuleExpression, len(items))
	for i, item := range items {
		expr, err := parseExpression(item, joinPointer(pointer, strconv.Itoa(i)), used, nodes)
		if err != nil {
			return nil, err
		}
		out[i] = expr
	}
	return out, nil
}

func parseEvidence(value any) (EvidencePolicy, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return EvidencePolicy{}, fmt.Errorf("evidence must be an object")
	}
	allowed := map[string]struct{}{"min_count": {}, "roles": {}, "require_locatable": {}}
	if err := requireObjectFields(object, allowed, []string{"min_count", "roles", "require_locatable"}, "evidence"); err != nil {
		return EvidencePolicy{}, err
	}
	minCount, err := requiredUint32(object, "min_count", 1, 100)
	if err != nil {
		return EvidencePolicy{}, err
	}
	roles, err := requiredStringArray(object, "roles", 1, 0)
	if err != nil {
		return EvidencePolicy{}, err
	}
	seen := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if len(role) == 0 || utf8.RuneCountInString(role) > 80 {
			return EvidencePolicy{}, fmt.Errorf("evidence role is invalid")
		}
		if _, exists := seen[role]; exists {
			return EvidencePolicy{}, fmt.Errorf("evidence role is duplicated")
		}
		seen[role] = struct{}{}
	}
	requireLocatable, ok := object["require_locatable"].(bool)
	if !ok || !requireLocatable {
		return EvidencePolicy{}, fmt.Errorf("require_locatable must be true")
	}
	return EvidencePolicy{MinCount: minCount, Roles: roles, RequireLocatable: true}, nil
}

func requireObjectFields(object map[string]any, allowed map[string]struct{}, required []string, pointer string) error {
	for _, name := range required {
		if _, exists := object[name]; !exists {
			return fmt.Errorf("%s required", joinPointer(pointer, name))
		}
	}
	for name := range object {
		if _, ok := allowed[name]; !ok {
			return fmt.Errorf("%s additionalProperties", joinPointer(pointer, name))
		}
	}
	return nil
}

func keysOf(in map[string]struct{}) []string {
	out := make([]string, 0, len(in))
	for key := range in {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func requiredString(object map[string]any, key string, minLength, maxLength int) (string, error) {
	value, exists := object[key]
	if !exists {
		return "", fmt.Errorf("%s is required", key)
	}
	return stringValue(value, minLength, maxLength)
}

func stringValue(value any, minLength, maxLength int) (string, error) {
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("value must be a string")
	}
	if !utf8.ValidString(text) {
		return "", fmt.Errorf("value must be utf-8")
	}
	length := utf8.RuneCountInString(text)
	if minLength > 0 && length < minLength {
		return "", fmt.Errorf("string is shorter than %d", minLength)
	}
	if maxLength > 0 && length > maxLength {
		return "", fmt.Errorf("string exceeds %d", maxLength)
	}
	return text, nil
}

func requiredEnumString(object map[string]any, key string, valid func(string) bool) (string, error) {
	value, err := requiredString(object, key, 1, 200)
	if err != nil {
		return "", err
	}
	if !valid(value) {
		return "", fmt.Errorf("value is not allowed")
	}
	return value, nil
}

func enumStringValue(value any, valid func(string) bool) (string, error) {
	text, err := stringValue(value, 1, 200)
	if err != nil {
		return "", err
	}
	if !valid(text) {
		return "", fmt.Errorf("value is not allowed")
	}
	return text, nil
}

func requiredStringArray(object map[string]any, key string, minItems, maxItems int) ([]string, error) {
	value, exists := object[key]
	if !exists {
		return nil, fmt.Errorf("%s is required", key)
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array", key)
	}
	if len(items) < minItems {
		return nil, fmt.Errorf("%s array is shorter than %d", key, minItems)
	}
	if maxItems > 0 && len(items) > maxItems {
		return nil, fmt.Errorf("%s array exceeds %d", key, maxItems)
	}
	out := make([]string, len(items))
	seen := make(map[string]struct{}, len(items))
	for i, item := range items {
		text, err := stringValue(item, 1, 0)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
		}
		if _, exists := seen[text]; exists {
			return nil, fmt.Errorf("%s has duplicate item", key)
		}
		seen[text] = struct{}{}
		out[i] = text
	}
	return out, nil
}

func requiredEnumStringArray(object map[string]any, key string, minItems, maxItems int, allowed map[string]struct{}) ([]string, error) {
	items, err := requiredStringArray(object, key, minItems, maxItems)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if _, ok := allowed[item]; !ok {
			return nil, fmt.Errorf("%s item %q is not allowed", key, item)
		}
	}
	return items, nil
}

func requiredOperatorArray(object map[string]any, key string) ([]RuleOperator, error) {
	items, err := requiredStringArray(object, key, 1, 0)
	if err != nil {
		return nil, err
	}
	out := make([]RuleOperator, len(items))
	for i, item := range items {
		operator := RuleOperator(item)
		if _, ok := supportedOperators[operator]; !ok {
			return nil, fmt.Errorf("operator %q is not supported", item)
		}
		out[i] = operator
	}
	return out, nil
}

func requiredUint32(object map[string]any, key string, min, max uint32) (uint32, error) {
	value, exists := object[key]
	if !exists {
		return 0, fmt.Errorf("%s is required", key)
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	out := uint32(parsed)
	if out < min || out > max {
		return 0, fmt.Errorf("%s is outside allowed range", key)
	}
	return out, nil
}

func optionalEnumMap(object map[string]any, key string, valid func(string) bool) (map[string]string, error) {
	value, exists := object[key]
	if !exists {
		return nil, nil
	}
	items, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", key)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%s must not be empty", key)
	}
	out := make(map[string]string, len(items))
	for mapKey, item := range items {
		if !validFactStateKey(mapKey) {
			return nil, fmt.Errorf("%s key %q is not allowed", key, mapKey)
		}
		text, err := enumStringValue(item, valid)
		if err != nil {
			return nil, fmt.Errorf("%s[%s]: %w", key, mapKey, err)
		}
		out[mapKey] = text
	}
	return out, nil
}

func validSeverity(value string) bool {
	switch value {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN":
		return true
	default:
		return false
	}
}

func validConfidence(value string) bool {
	switch value {
	case "HIGH", "MEDIUM", "LOW":
		return true
	default:
		return false
	}
}

func validFactStateKey(value string) bool {
	switch value {
	case "observation", "inference", "unresolved", "static", "dynamic", "unknown":
		return true
	default:
		return false
	}
}

func hasAny(object map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, exists := object[key]; exists {
			return true
		}
	}
	return false
}

func ruleFieldError(source RulePackSource, rel, field string, cause error) error {
	details := addDetails(pathDetails(source, rel), "field", field)
	return schemaError("rule file is invalid", details, cause)
}

func ruleFieldErrorWithID(source RulePackSource, rel string, rule Rule, field string, cause error) error {
	details := ruleDetails(source, rel, rule)
	details["field"] = field
	return schemaError("rule file is invalid", details, cause)
}

func ruleDetails(source RulePackSource, rel string, rule Rule) map[string]any {
	details := pathDetails(source, rel)
	if rule.ID != "" {
		details["rule_id"] = rule.ID
	}
	if rule.Version != "" {
		details["rule_version"] = rule.Version
	}
	if rule.Pack.PackID != "" {
		details["pack_id"] = rule.Pack.PackID
	}
	if rule.Pack.Version != "" {
		details["pack_version"] = rule.Pack.Version
	}
	return details
}
