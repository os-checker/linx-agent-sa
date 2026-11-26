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

package common

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const JSONSchema202012 = "https://json-schema.org/draft/2020-12/schema"

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown:
		return true
	default:
		return false
	}
}

type Confidence string

const (
	ConfidenceHigh   Confidence = "HIGH"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceLow    Confidence = "LOW"
)

func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		return true
	default:
		return false
	}
}

type FactLevel string

const (
	FactObservation FactLevel = "observation"
	FactInference   FactLevel = "inference"
	FactUnresolved  FactLevel = "unresolved"
)

func (f FactLevel) Valid() bool {
	switch f {
	case FactObservation, FactInference, FactUnresolved:
		return true
	default:
		return false
	}
}

type MetadataClassification string

const (
	MetadataCanonical MetadataClassification = "canonical"
	MetadataRuntime   MetadataClassification = "runtime"
	MetadataSecretRef MetadataClassification = "secret_ref"
)

func (c MetadataClassification) Valid() bool {
	switch c {
	case MetadataCanonical, MetadataRuntime, MetadataSecretRef:
		return true
	default:
		return false
	}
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

type SchemaID string

const (
	SchemaEffectiveConfig      SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/effective_config"
	SchemaCapabilityDescriptor SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/capability_descriptor"
	ContractBundleV1SchemaID   SchemaID = "https://linx.example/schemas/contract-bundle-v1.json"
	ContractBundleV1SchemaPath SchemaID = "contracts/schemas/contract-bundle-v1.json"
	SchemaSeverity             SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/severity"
	SchemaConfidence           SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/confidence"
	SchemaFactLevel            SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/fact_level"
	SchemaLocation             SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/location"
	SchemaEvidence             SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/evidence"
	SchemaDiagnostic           SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/diagnostic"
	SchemaMCPObject            SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/mcp_object"
	SchemaRiskSignal           SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/risk_signal"
	SchemaNode                 SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/node"
	SchemaRelation             SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/relation"
	SchemaFinding              SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/finding"
	SchemaPreview              SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/preview"
	SchemaAIInsight            SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_insight"
	SchemaAIRequest            SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_request"
	SchemaAIResponse           SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_response"
	SchemaAIResponseInsight    SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_response_insight"
	SchemaAISkillResult        SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_skill_result"
	SchemaAIModelSuggestion    SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/ai_model_suggestion"
	SchemaTask                 SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/task"
	SchemaEvent                SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/event"
	SchemaMutationBatch        SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/mutation_batch"
	SchemaCommitResult         SchemaID = "https://linx.example/schemas/contract-bundle-v1.json#/$defs/commit_result"
)

type ValidationIssue struct {
	InstancePath string `json:"instance_path"`
	Keyword      string `json:"keyword"`
	Message      string `json:"message"`
}

type ValidationResult struct {
	SchemaID SchemaID          `json:"schema_id"`
	Valid    bool              `json:"valid"`
	Issues   []ValidationIssue `json:"issues"`
}

type SchemaLoader interface {
	Load(SchemaID) ([]byte, error)
}

type StaticSchemaLoader map[SchemaID][]byte

func (l StaticSchemaLoader) Load(id SchemaID) ([]byte, error) {
	data, ok := l[id]
	if !ok {
		return nil, fmt.Errorf("schema %s not found", id)
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

type SchemaValidator struct {
	defs map[string]any
}

var schemaEntrypoints = map[SchemaID]string{
	SchemaMCPObject:            "mcp_object",
	SchemaRiskSignal:           "risk_signal",
	SchemaCommitResult:         "commit_result",
	SchemaMutationBatch:        "mutation_batch",
	SchemaEvent:                "event",
	SchemaTask:                 "task",
	SchemaEffectiveConfig:      "effective_config",
	SchemaCapabilityDescriptor: "capability_descriptor",
	SchemaSeverity:             "severity",
	SchemaConfidence:           "confidence",
	SchemaFactLevel:            "fact_level",
	SchemaLocation:             "location",
	SchemaEvidence:             "evidence",
	SchemaDiagnostic:           "diagnostic",
	SchemaNode:                 "node",
	SchemaRelation:             "relation",
	SchemaFinding:              "finding",
	SchemaPreview:              "preview",
	SchemaAIInsight:            "ai_insight",
	SchemaAIRequest:            "ai_request",
	SchemaAIResponse:           "ai_response",
	SchemaAIResponseInsight:    "ai_response_insight",
	SchemaAISkillResult:        "ai_skill_result",
	SchemaAIModelSuggestion:    "ai_model_suggestion",
}

var schemaEntrypointFragments = map[string]string{
	"#/$defs/risk_signal":           "risk_signal",
	"#/$defs/commit_result":         "commit_result",
	"#/$defs/mutation_batch":        "mutation_batch",
	"#/$defs/event":                 "event",
	"#/$defs/task":                  "task",
	"#/$defs/effective_config":      "effective_config",
	"#/$defs/capability_descriptor": "capability_descriptor",
	"#/$defs/severity":              "severity",
	"#/$defs/confidence":            "confidence",
	"#/$defs/fact_level":            "fact_level",
	"#/$defs/location":              "location",
	"#/$defs/evidence":              "evidence",
	"#/$defs/diagnostic":            "diagnostic",
	"#/$defs/node":                  "node",
	"#/$defs/relation":              "relation",
	"#/$defs/finding":               "finding",
	"#/$defs/preview":               "preview",
	"#/$defs/ai_insight":            "ai_insight",
	"#/$defs/ai_request":            "ai_request",
	"#/$defs/ai_response":           "ai_response",
	"#/$defs/ai_response_insight":   "ai_response_insight",
	"#/$defs/ai_model_suggestion":   "ai_model_suggestion",
}

// NewSchemaValidator compiles the frozen contract bundle from an injected loader.
func NewSchemaValidator(loader SchemaLoader) (*SchemaValidator, error) {
	if loader == nil {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema loader is nil", nil, nil)
	}
	data, err := loader.Load(ContractBundleV1SchemaID)
	if err != nil {
		data, err = loader.Load(ContractBundleV1SchemaPath)
	}
	if err != nil {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle load failed", nil, err)
	}
	rootValue, err := parseJSONRaw(data)
	if err != nil {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle is invalid json", nil, err)
	}
	root, ok := rootValue.(map[string]any)
	if !ok {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle root is not object", nil, nil)
	}
	if got, _ := root["$schema"].(string); got != JSONSchema202012 {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "unsupported json schema draft", map[string]any{"schema": root["$schema"]}, nil)
	}
	if got, _ := root["$id"].(string); got != string(ContractBundleV1SchemaID) {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "unexpected schema bundle id", map[string]any{"schema_id": got}, nil)
	}
	defs, ok := root["$defs"].(map[string]any)
	if !ok {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle missing defs", nil, nil)
	}
	for _, name := range schemaEntrypoints {
		if _, ok := defs[name]; !ok {
			return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle missing entrypoint", map[string]any{"entrypoint": name}, nil)
		}
	}
	if _, ok := defs["phase"]; !ok {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle missing phase dependency", nil, nil)
	}
	if err := rejectRemoteRefs(root, defs); err != nil {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "schema bundle contains disallowed ref", nil, err)
	}
	return &SchemaValidator{defs: defs}, nil
}

func schemaNameForID(schemaID SchemaID) (string, bool) {
	if name, ok := schemaEntrypoints[schemaID]; ok {
		return name, true
	}
	id := string(schemaID)
	for _, base := range []SchemaID{ContractBundleV1SchemaID, ContractBundleV1SchemaPath} {
		prefix := string(base)
		if strings.HasPrefix(id, prefix) {
			fragment := strings.TrimPrefix(id, prefix)
			name, ok := schemaEntrypointFragments[fragment]
			return name, ok
		}
	}
	return "", false
}

func (v *SchemaValidator) Validate(schemaID SchemaID, dto any) ValidationResult {
	result := ValidationResult{SchemaID: schemaID, Issues: make([]ValidationIssue, 0)}
	if v == nil {
		result.Issues = append(result.Issues, issue("", "schema", "schema validator is nil"))
		return finalizeValidation(result)
	}
	name, ok := schemaNameForID(schemaID)
	if !ok {
		result.Issues = append(result.Issues, issue("", "schema", "schema id is not whitelisted"))
		return finalizeValidation(result)
	}
	jsonValue, err := toJSONValue(dto)
	if err != nil {
		result.Issues = append(result.Issues, issue("", "type", err.Error()))
		return finalizeValidation(result)
	}
	result.Issues = append(result.Issues, v.validateSchema(v.defs[name], jsonValue, "")...)
	result.Issues = append(result.Issues, semanticIssues(name, jsonValue)...)
	return finalizeValidation(result)
}

func ValidateLocation(location Location) []ValidationIssue {
	jsonValue, err := toJSONValue(location)
	if err != nil {
		return []ValidationIssue{issue("", "type", err.Error())}
	}
	issues := validateLocationValue(jsonValue, "")
	sortValidationIssues(issues)
	return issues
}

func ValidateEvidence(evidence Evidence) []ValidationIssue {
	jsonValue, err := toJSONValue(evidence)
	if err != nil {
		return []ValidationIssue{issue("", "type", err.Error())}
	}
	issues := validateEvidenceValue(jsonValue, "")
	sortValidationIssues(issues)
	return issues
}

func finalizeValidation(result ValidationResult) ValidationResult {
	sortValidationIssues(result.Issues)
	result.Valid = len(result.Issues) == 0
	if result.Issues == nil {
		result.Issues = make([]ValidationIssue, 0)
	}
	return result
}

func sortValidationIssues(issues []ValidationIssue) {
	sort.SliceStable(issues, func(i, j int) bool {
		if issues[i].InstancePath != issues[j].InstancePath {
			return issues[i].InstancePath < issues[j].InstancePath
		}
		if issues[i].Keyword != issues[j].Keyword {
			return issues[i].Keyword < issues[j].Keyword
		}
		return issues[i].Message < issues[j].Message
	})
}

func (v *SchemaValidator) validateSchema(schema any, value any, path string) []ValidationIssue {
	schemaObj, ok := schema.(map[string]any)
	if !ok {
		return []ValidationIssue{issue(path, "schema", "schema node is not object")}
	}
	if ref, ok := schemaObj["$ref"].(string); ok {
		resolved, err := v.resolveRef(ref)
		if err != nil {
			return []ValidationIssue{issue(path, "$ref", err.Error())}
		}
		return v.validateSchema(resolved, value, path)
	}

	var issues []ValidationIssue
	if typeName, ok := schemaObj["type"].(string); ok && !matchesJSONType(value, typeName) {
		issues = append(issues, issue(path, "type", fmt.Sprintf("expected %s, got %s", typeName, jsonTypeName(value))))
	}
	if enum, ok := schemaObj["enum"].([]any); ok && !matchesEnum(value, enum) {
		issues = append(issues, issue(path, "enum", "value is not in enum"))
	}
	if constValue, ok := schemaObj["const"]; ok && !jsonValuesEqual(value, constValue) {
		issues = append(issues, issue(path, "const", "value does not match const"))
	}
	if pattern, ok := schemaObj["pattern"].(string); ok {
		if s, ok := value.(string); ok {
			matched, err := regexp.MatchString(pattern, s)
			if err != nil {
				issues = append(issues, issue(path, "pattern", "schema pattern is invalid"))
			} else if !matched {
				issues = append(issues, issue(path, "pattern", "string does not match pattern"))
			}
		}
	}
	if min, ok := schemaNumber(schemaObj["minimum"]); ok {
		if n, ok := jsonNumberFloat(value); ok && n < min {
			issues = append(issues, issue(path, "minimum", fmt.Sprintf("number is less than %s", trimFloat(min))))
		}
	}
	if minLen, ok := schemaInt(schemaObj["minLength"]); ok {
		if s, ok := value.(string); ok && utf8.RuneCountInString(s) < minLen {
			issues = append(issues, issue(path, "minLength", fmt.Sprintf("string length is less than %d", minLen)))
		}
	}
	if maxLen, ok := schemaInt(schemaObj["maxLength"]); ok {
		if s, ok := value.(string); ok && utf8.RuneCountInString(s) > maxLen {
			issues = append(issues, issue(path, "maxLength", fmt.Sprintf("string length exceeds %d", maxLen)))
		}
	}
	if minItems, ok := schemaInt(schemaObj["minItems"]); ok {
		if items, ok := value.([]any); ok && len(items) < minItems {
			issues = append(issues, issue(path, "minItems", fmt.Sprintf("array length is less than %d", minItems)))
		}
	}
	if maxItems, ok := schemaInt(schemaObj["maxItems"]); ok {
		if items, ok := value.([]any); ok && len(items) > maxItems {
			issues = append(issues, issue(path, "maxItems", fmt.Sprintf("array length exceeds %d", maxItems)))
		}
	}
	if unique, ok := schemaObj["uniqueItems"].(bool); ok && unique {
		if items, ok := value.([]any); ok {
			issues = append(issues, uniqueItemIssues(items, path)...)
		}
	}
	if anyOf, ok := schemaObj["anyOf"].([]any); ok {
		var matched bool
		for _, candidate := range anyOf {
			if len(v.validateSchema(candidate, value, path)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			issues = append(issues, issue(path, "anyOf", "value does not satisfy any allowed shape"))
		}
	}
	if oneOf, ok := schemaObj["oneOf"].([]any); ok {
		matches := 0
		for _, candidate := range oneOf {
			if len(v.validateSchema(candidate, value, path)) == 0 {
				matches++
			}
		}
		if matches != 1 {
			issues = append(issues, issue(path, "oneOf", "value does not satisfy exactly one allowed shape"))
		}
	}

	object, isObject := value.(map[string]any)
	if isObject {
		properties, _ := schemaObj["properties"].(map[string]any)
		if required, ok := stringArray(schemaObj["required"]); ok {
			for _, name := range required {
				if _, exists := object[name]; !exists {
					issues = append(issues, issue(joinPath(path, name), "required", "required property is missing"))
				}
			}
		}
		for name, propertySchema := range properties {
			if propertyValue, exists := object[name]; exists {
				issues = append(issues, v.validateSchema(propertySchema, propertyValue, joinPath(path, name))...)
			}
		}
		if additional, exists := schemaObj["additionalProperties"]; exists {
			switch a := additional.(type) {
			case bool:
				if !a {
					for name := range object {
						if _, known := properties[name]; !known {
							issues = append(issues, issue(joinPath(path, name), "additionalProperties", "unknown property is not allowed"))
						}
					}
				}
			case map[string]any:
				for name, propertyValue := range object {
					if _, known := properties[name]; !known {
						issues = append(issues, v.validateSchema(a, propertyValue, joinPath(path, name))...)
					}
				}
			}
		}
	}
	if itemsSchema, ok := schemaObj["items"]; ok {
		if items, ok := value.([]any); ok {
			for i, item := range items {
				issues = append(issues, v.validateSchema(itemsSchema, item, joinPath(path, strconv.Itoa(i)))...)
			}
		}
	}
	return issues
}

func (v *SchemaValidator) resolveRef(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/$defs/") {
		return nil, fmt.Errorf("remote or non-def ref %q is not allowed", ref)
	}
	name := strings.TrimPrefix(ref, "#/$defs/")
	resolved, ok := v.defs[name]
	if !ok {
		return nil, fmt.Errorf("ref %q is unknown", ref)
	}
	return resolved, nil
}

func rejectRemoteRefs(value any, defs map[string]any) error {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "$ref" {
				ref, ok := child.(string)
				if !ok {
					return fmt.Errorf("$ref is not string")
				}
				if !strings.HasPrefix(ref, "#/$defs/") {
					return fmt.Errorf("remote ref %q", ref)
				}
				if _, ok := defs[strings.TrimPrefix(ref, "#/$defs/")]; !ok {
					return fmt.Errorf("unknown ref %q", ref)
				}
			}
			if err := rejectRemoteRefs(child, defs); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := rejectRemoteRefs(child, defs); err != nil {
				return err
			}
		}
	}
	return nil
}

func semanticIssues(schemaName string, value any) []ValidationIssue {
	switch schemaName {
	case "location":
		return validateLocationValue(value, "")
	case "evidence":
		return validateEvidenceValue(value, "")
	default:
		return nil
	}
}

func validateLocationValue(value any, path string) []ValidationIssue {
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	var issues []ValidationIssue
	lineKeys := []string{"start_line", "start_column", "end_line", "end_column"}
	byteKeys := []string{"start_byte", "end_byte"}
	linePresent := hasAnyKey(object, lineKeys...)
	lineComplete := hasAllKeys(object, lineKeys...)
	bytePresent := hasAnyKey(object, byteKeys...)
	byteComplete := hasAllKeys(object, byteKeys...)
	_, jsonPointerPresent := object["json_pointer"]

	if linePresent && !lineComplete {
		issues = append(issues, issue(path, "required", "line location requires start_line, start_column, end_line and end_column"))
	}
	if bytePresent && !byteComplete {
		issues = append(issues, issue(path, "required", "byte location requires start_byte and end_byte"))
	}
	if lineComplete {
		startLine, okSL := jsonNumberUint(object["start_line"])
		startColumn, okSC := jsonNumberUint(object["start_column"])
		endLine, okEL := jsonNumberUint(object["end_line"])
		endColumn, okEC := jsonNumberUint(object["end_column"])
		if okSL && okSC && okEL && okEC {
			if endLine < startLine || (endLine == startLine && endColumn < startColumn) {
				issues = append(issues, issue(path, "order", "line end position is before start position"))
			}
		}
	}
	if byteComplete {
		startByte, okSB := jsonNumberUint(object["start_byte"])
		endByte, okEB := jsonNumberUint(object["end_byte"])
		if okSB && okEB && endByte < startByte {
			issues = append(issues, issue(path, "order", "byte end position is before start position"))
		}
	}
	if pointer, ok := object["json_pointer"].(string); ok && pointer != "" && !strings.HasPrefix(pointer, "/") {
		issues = append(issues, issue(joinPath(path, "json_pointer"), "format", "json_pointer must be empty or start with /"))
	}
	if !lineComplete && !byteComplete && !jsonPointerPresent {
		issues = append(issues, issue(path, "anyOf", "location must include line, byte or json pointer coordinates"))
	}
	return issues
}

func validateEvidenceValue(value any, path string) []ValidationIssue {
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	var issues []ValidationIssue
	if preview, ok := object["preview"].(string); ok && containsSensitiveText(preview) {
		issues = append(issues, issue(joinPath(path, "preview"), "redacted", "preview contains sensitive-looking content"))
	}
	if factLevel, ok := object["fact_level"].(string); ok && !FactLevel(factLevel).Valid() {
		issues = append(issues, issue(joinPath(path, "fact_level"), "enum", "invalid fact level"))
	}
	if confidence, ok := object["confidence"].(string); ok && !Confidence(confidence).Valid() {
		issues = append(issues, issue(joinPath(path, "confidence"), "enum", "invalid confidence"))
	}
	if location, ok := object["location"]; ok {
		issues = append(issues, validateLocationValue(location, joinPath(path, "location"))...)
	}
	return issues
}

func uniqueItemIssues(items []any, path string) []ValidationIssue {
	seen := make(map[string]int, len(items))
	var issues []ValidationIssue
	for i, item := range items {
		canonical, err := canonicalJSONFromValue(item)
		if err != nil {
			issues = append(issues, issue(joinPath(path, strconv.Itoa(i)), "uniqueItems", "item cannot be compared"))
			continue
		}
		key := string(canonical)
		if first, exists := seen[key]; exists {
			issues = append(issues, issue(joinPath(path, strconv.Itoa(i)), "uniqueItems", fmt.Sprintf("item duplicates index %d", first)))
			continue
		}
		seen[key] = i
	}
	return issues
}

func matchesJSONType(value any, typeName string) bool {
	switch typeName {
	case "null":
		return value == nil
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "integer":
		return isJSONInteger(value)
	case "number":
		_, ok := value.(json.Number)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	default:
		return false
	}
}

func jsonTypeName(value any) string {
	if value == nil {
		return "null"
	}
	switch value.(type) {
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if isJSONInteger(value) {
			return "integer"
		}
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		return fmt.Sprintf("%T", value)
	}
}

func isJSONInteger(value any) bool {
	n, ok := value.(json.Number)
	if !ok {
		return false
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	return err == nil && isFiniteFloat(f) && math.Trunc(f) == f
}

func jsonNumberFloat(value any) (float64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	return f, err == nil && isFiniteFloat(f)
}

func jsonNumberUint(value any) (uint64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	if strings.ContainsAny(n.String(), ".eE-") {
		f, ok := jsonNumberFloat(value)
		if !ok || math.Trunc(f) != f || f < 0 {
			return 0, false
		}
		return uint64(f), true
	}
	parsed, err := strconv.ParseUint(n.String(), 10, 64)
	return parsed, err == nil
}

func schemaNumber(value any) (float64, bool) {
	return jsonNumberFloat(value)
}

func schemaInt(value any) (int, bool) {
	n, ok := jsonNumberUint(value)
	if !ok || n > uint64(math.MaxInt) {
		return 0, false
	}
	return int(n), true
}

func stringArray(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func matchesEnum(value any, enum []any) bool {
	for _, candidate := range enum {
		if jsonValuesEqual(value, candidate) {
			return true
		}
	}
	return false
}

func jsonValuesEqual(a, b any) bool {
	canonicalA, errA := canonicalJSONFromValue(a)
	canonicalB, errB := canonicalJSONFromValue(b)
	return errA == nil && errB == nil && string(canonicalA) == string(canonicalB)
}

func hasAnyKey(object map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := object[key]; ok {
			return true
		}
	}
	return false
}

func hasAllKeys(object map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

func issue(path, keyword, message string) ValidationIssue {
	return ValidationIssue{InstancePath: path, Keyword: keyword, Message: message}
}

func joinPath(base, token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	if base == "" {
		return "/" + token
	}
	return base + "/" + token
}

func trimFloat(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func isFiniteFloat(f float64) bool {
	return !math.IsNaN(f) && !math.IsInf(f, 0)
}
