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
	"embed"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
)

//go:embed schema_assets/*.json
var resultSchemaAssets embed.FS

type schemaDocument struct {
	name string
	root map[string]any
}

type resultSchemaRegistry struct {
	report   schemaDocument
	reportV2 schemaDocument
	contract schemaDocument
}

var (
	resultSchemasOnce sync.Once
	resultSchemas     resultSchemaRegistry
	resultSchemasErr  error
)

func validateAuthoritativeReport(value any) error {
	registry, err := loadResultSchemas()
	if err != nil {
		return common.NewError(common.ErrorReportSchemaInvalid, "authoritative report schema is unavailable", nil, err)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return resultError(common.ErrorReportSchemaInvalid, "report root is not an object", nil)
	}
	document := registry.report
	if root["schema_version"] == ReportSchemaVersionV2 {
		document = registry.reportV2
	} else if root["schema_version"] != ReportSchemaVersionV1 {
		return resultError(common.ErrorReportSchemaInvalid, "report schema version is unknown", nil)
	}
	issues := registry.validate(document, document.root, value, "")
	if len(issues) != 0 {
		return resultError(common.ErrorReportSchemaInvalid, "report does not satisfy authoritative schema", map[string]any{"path": issues[0].path, "keyword": issues[0].keyword, "reason": issues[0].message})
	}
	return nil
}

func validateAuthoritativeGraph(value any) error {
	registry, err := loadResultSchemas()
	if err != nil {
		return common.NewError(common.ErrorReportSchemaInvalid, "authoritative graph schema is unavailable", nil, err)
	}
	schema, err := resolveJSONPointer(registry.contract.root, "/$defs/graph_export")
	if err != nil {
		return common.NewError(common.ErrorReportSchemaInvalid, "authoritative graph schema is invalid", nil, err)
	}
	issues := registry.validate(registry.contract, schema, value, "")
	if len(issues) != 0 {
		return resultError(common.ErrorReportSchemaInvalid, "graph export does not satisfy authoritative schema", map[string]any{"path": issues[0].path, "keyword": issues[0].keyword, "reason": issues[0].message})
	}
	return nil
}

func loadResultSchemas() (*resultSchemaRegistry, error) {
	resultSchemasOnce.Do(func() {
		load := func(name string) (schemaDocument, error) {
			data, err := resultSchemaAssets.ReadFile("schema_assets/" + name)
			if err != nil {
				return schemaDocument{}, err
			}
			value, err := decodeStrictJSON(data)
			if err != nil {
				return schemaDocument{}, err
			}
			root, ok := value.(map[string]any)
			if !ok {
				return schemaDocument{}, fmt.Errorf("schema %s root is not object", name)
			}
			if root["$schema"] != common.JSONSchema202012 {
				return schemaDocument{}, fmt.Errorf("schema %s does not use json schema 2020-12", name)
			}
			return schemaDocument{name: name, root: root}, nil
		}
		resultSchemas.report, resultSchemasErr = load("report-v1.json")
		if resultSchemasErr != nil {
			return
		}
		resultSchemas.reportV2, resultSchemasErr = load("report-v2.json")
		if resultSchemasErr != nil {
			return
		}
		resultSchemas.contract, resultSchemasErr = load("contract-bundle-v1.json")
	})
	return &resultSchemas, resultSchemasErr
}

type schemaIssue struct {
	path    string
	keyword string
	message string
}

func (r *resultSchemaRegistry) validate(document schemaDocument, schema any, value any, path string) []schemaIssue {
	object, ok := schema.(map[string]any)
	if !ok {
		return []schemaIssue{{path, "schema", "schema node is not an object"}}
	}
	if ref, ok := object["$ref"].(string); ok {
		targetDocument, target, err := r.resolve(document, ref)
		if err != nil {
			return []schemaIssue{{path, "$ref", err.Error()}}
		}
		return r.validate(targetDocument, target, value, path)
	}
	var issues []schemaIssue
	if typeName, ok := object["type"].(string); ok && !schemaTypeMatches(value, typeName) {
		issues = append(issues, schemaIssue{path, "type", "unexpected json type"})
		return issues
	}
	if enum, ok := object["enum"].([]any); ok && !schemaEnumMatches(value, enum) {
		issues = append(issues, schemaIssue{path, "enum", "value is not allowed"})
	}
	if constant, exists := object["const"]; exists && !schemaValuesEqual(value, constant) {
		issues = append(issues, schemaIssue{path, "const", "value does not match constant"})
	}
	if pattern, ok := object["pattern"].(string); ok {
		if text, ok := value.(string); ok {
			matched, err := regexp.MatchString(pattern, text)
			if err != nil || !matched {
				issues = append(issues, schemaIssue{path, "pattern", "string does not match pattern"})
			}
		}
	}
	if text, ok := value.(string); ok {
		if minimum, ok := schemaInteger(object["minLength"]); ok && utf8.RuneCountInString(text) < minimum {
			issues = append(issues, schemaIssue{path, "minLength", "string is too short"})
		}
		if maximum, ok := schemaInteger(object["maxLength"]); ok && utf8.RuneCountInString(text) > maximum {
			issues = append(issues, schemaIssue{path, "maxLength", "string is too long"})
		}
		if format, _ := object["format"].(string); format == "date-time" {
			if _, err := time.Parse(time.RFC3339, text); err != nil {
				issues = append(issues, schemaIssue{path, "format", "string is not an RFC3339 date-time"})
			}
		}
	}
	if number, ok := schemaNumberValue(value); ok {
		if minimum, ok := schemaNumberValue(object["minimum"]); ok && number < minimum {
			issues = append(issues, schemaIssue{path, "minimum", "number is below minimum"})
		}
		if maximum, ok := schemaNumberValue(object["maximum"]); ok && number > maximum {
			issues = append(issues, schemaIssue{path, "maximum", "number exceeds maximum"})
		}
	}
	if items, ok := value.([]any); ok {
		if minimum, ok := schemaInteger(object["minItems"]); ok && len(items) < minimum {
			issues = append(issues, schemaIssue{path, "minItems", "array is too short"})
		}
		if maximum, ok := schemaInteger(object["maxItems"]); ok && len(items) > maximum {
			issues = append(issues, schemaIssue{path, "maxItems", "array is too long"})
		}
		if unique, _ := object["uniqueItems"].(bool); unique {
			seen := map[string]struct{}{}
			for index, item := range items {
				canonical, err := common.CanonicalJSON(item)
				if err != nil {
					issues = append(issues, schemaIssue{joinSchemaPath(path, strconv.Itoa(index)), "uniqueItems", "array item is not canonicalizable"})
					continue
				}
				key := string(canonical)
				if _, exists := seen[key]; exists {
					issues = append(issues, schemaIssue{joinSchemaPath(path, strconv.Itoa(index)), "uniqueItems", "array item is duplicated"})
				}
				seen[key] = struct{}{}
			}
		}
		if itemSchema, exists := object["items"]; exists {
			for index, item := range items {
				issues = append(issues, r.validate(document, itemSchema, item, joinSchemaPath(path, strconv.Itoa(index)))...)
			}
		}
	}
	if instance, ok := value.(map[string]any); ok {
		properties, _ := object["properties"].(map[string]any)
		if required, ok := schemaStringArray(object["required"]); ok {
			for _, key := range required {
				if _, exists := instance[key]; !exists {
					issues = append(issues, schemaIssue{joinSchemaPath(path, key), "required", "required property is missing"})
				}
			}
		}
		for key, propertySchema := range properties {
			if propertyValue, exists := instance[key]; exists {
				issues = append(issues, r.validate(document, propertySchema, propertyValue, joinSchemaPath(path, key))...)
			}
		}
		if propertyNames, exists := object["propertyNames"]; exists {
			for key := range instance {
				issues = append(issues, r.validate(document, propertyNames, key, joinSchemaPath(path, key))...)
			}
		}
		if additional, exists := object["additionalProperties"]; exists {
			for key, propertyValue := range instance {
				if _, known := properties[key]; known {
					continue
				}
				switch typed := additional.(type) {
				case bool:
					if !typed {
						issues = append(issues, schemaIssue{joinSchemaPath(path, key), "additionalProperties", "unknown property is not allowed"})
					}
				case map[string]any:
					issues = append(issues, r.validate(document, typed, propertyValue, joinSchemaPath(path, key))...)
				}
			}
		}
	}
	if allOf, ok := object["allOf"].([]any); ok {
		for _, candidate := range allOf {
			issues = append(issues, r.validate(document, candidate, value, path)...)
		}
	}
	if anyOf, ok := object["anyOf"].([]any); ok {
		matched := false
		for _, candidate := range anyOf {
			if len(r.validate(document, candidate, value, path)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			issues = append(issues, schemaIssue{path, "anyOf", "value does not match any allowed schema"})
		}
	}
	if oneOf, ok := object["oneOf"].([]any); ok {
		matches := 0
		for _, candidate := range oneOf {
			if len(r.validate(document, candidate, value, path)) == 0 {
				matches++
			}
		}
		if matches != 1 {
			issues = append(issues, schemaIssue{path, "oneOf", "value does not match exactly one allowed schema"})
		}
	}
	if condition, exists := object["if"]; exists {
		if len(r.validate(document, condition, value, path)) == 0 {
			if thenSchema, exists := object["then"]; exists {
				issues = append(issues, r.validate(document, thenSchema, value, path)...)
			}
		} else if elseSchema, exists := object["else"]; exists {
			issues = append(issues, r.validate(document, elseSchema, value, path)...)
		}
	}
	return issues
}

func (r *resultSchemaRegistry) resolve(document schemaDocument, ref string) (schemaDocument, any, error) {
	targetDocument := document
	fragment := ""
	switch {
	case strings.HasPrefix(ref, "#"):
		fragment = strings.TrimPrefix(ref, "#")
	case strings.HasPrefix(ref, "contract-bundle-v1.json#"):
		targetDocument = r.contract
		fragment = strings.TrimPrefix(ref, "contract-bundle-v1.json#")
	case strings.HasPrefix(ref, "https://linx.example/schemas/contract-bundle-v1.json#"):
		targetDocument = r.contract
		fragment = strings.TrimPrefix(ref, "https://linx.example/schemas/contract-bundle-v1.json#")
	case strings.HasPrefix(ref, "https://linx.example/schemas/report-v1.json#"):
		targetDocument = r.report
		fragment = strings.TrimPrefix(ref, "https://linx.example/schemas/report-v1.json#")
	case strings.HasPrefix(ref, "report-v1.json#"):
		targetDocument = r.report
		fragment = strings.TrimPrefix(ref, "report-v1.json#")
	default:
		return schemaDocument{}, nil, fmt.Errorf("schema ref %q is not in the offline allowlist", ref)
	}
	target, err := resolveJSONPointer(targetDocument.root, fragment)
	return targetDocument, target, err
}

func resolveJSONPointer(root any, pointer string) (any, error) {
	if pointer == "" {
		return root, nil
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, fmt.Errorf("invalid json pointer %q", pointer)
	}
	current := root
	for _, raw := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		key := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		object, ok := current.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("json pointer %q crosses a non-object", pointer)
		}
		current, ok = object[key]
		if !ok {
			return nil, fmt.Errorf("json pointer %q is missing", pointer)
		}
	}
	return current, nil
}

func schemaTypeMatches(value any, typeName string) bool {
	switch typeName {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "integer":
		number, ok := schemaNumberValue(value)
		return ok && math.Trunc(number) == number
	case "number":
		_, ok := schemaNumberValue(value)
		return ok
	case "null":
		return value == nil
	default:
		return false
	}
}

func schemaNumberValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case json.Number:
		value, err := strconv.ParseFloat(typed.String(), 64)
		return value, err == nil && !math.IsNaN(value) && !math.IsInf(value, 0)
	case float64:
		return typed, !math.IsNaN(typed) && !math.IsInf(typed, 0)
	case int:
		return float64(typed), true
	case uint64:
		return float64(typed), true
	default:
		return 0, false
	}
}

func schemaInteger(value any) (int, bool) {
	number, ok := schemaNumberValue(value)
	if !ok || math.Trunc(number) != number || number < 0 || number > math.MaxInt {
		return 0, false
	}
	return int(number), true
}

func schemaStringArray(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

func schemaEnumMatches(value any, enum []any) bool {
	for _, candidate := range enum {
		if schemaValuesEqual(value, candidate) {
			return true
		}
	}
	return false
}

func schemaValuesEqual(left, right any) bool {
	a, errA := common.CanonicalJSON(left)
	b, errB := common.CanonicalJSON(right)
	return errA == nil && errB == nil && string(a) == string(b)
}

func joinSchemaPath(base, token string) string {
	token = strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
	if base == "" {
		return "/" + token
	}
	return base + "/" + token
}
