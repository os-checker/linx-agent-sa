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

package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"reflect"
	"regexp"
	"strings"
)

var ErrUnknownOperator = errors.New("rules: unknown operator")

type OperatorFunc func(actual, expected any, exists bool) (bool, error)

type OperatorRegistry struct {
	operators map[RuleOperator]OperatorFunc
}

func NewOperatorRegistry() OperatorRegistry {
	return OperatorRegistry{operators: map[RuleOperator]OperatorFunc{
		OperatorEqual:          equalOperator,
		OperatorNotEqual:       notEqualOperator,
		OperatorIn:             inOperator,
		OperatorNotIn:          notInOperator,
		OperatorExists:         existsOperator,
		OperatorContains:       containsOperator,
		OperatorStartsWith:     startsWithOperator,
		OperatorEndsWith:       endsWithOperator,
		OperatorMatchesRE2:     matchesRE2Operator,
		OperatorGreaterThan:    greaterThanOperator,
		OperatorGreaterOrEqual: greaterOrEqualOperator,
		OperatorLessThan:       lessThanOperator,
		OperatorLessOrEqual:    lessOrEqualOperator,
		OperatorSetIntersects:  setIntersectsOperator,
		OperatorPathUnder:      pathUnderOperator,
	}}
}

func DefaultOperatorRegistry() OperatorRegistry { return NewOperatorRegistry() }

func (registry OperatorRegistry) Apply(op RuleOperator, actual, expected any, exists bool) (bool, error) {
	operator, ok := registry.operators[op]
	if !ok {
		return false, fmt.Errorf("%w: %s", ErrUnknownOperator, op)
	}
	return operator(actual, expected, exists)
}

func (registry OperatorRegistry) Evaluate(ctx context.Context, expr RuleExpression, candidate Candidate) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if expr.Fact == nil {
		return false, fmt.Errorf("%w: expression is not a leaf", ErrUnknownOperator)
	}
	actual, exists, err := ResolveFactValue(candidate, *expr.Fact)
	if err != nil {
		return false, err
	}
	return registry.Apply(expr.Op, actual, expr.Value, exists)
}

func EvaluateWithOperators(ctx context.Context, expr RuleExpression, candidate Candidate, registry OperatorRegistry) (bool, error) {
	return EvaluateExpression(ctx, expr, candidate, registry.Evaluate)
}

func SupportedOperators() []RuleOperator {
	return []RuleOperator{
		OperatorEqual, OperatorNotEqual, OperatorIn, OperatorNotIn, OperatorExists,
		OperatorContains, OperatorStartsWith, OperatorEndsWith, OperatorMatchesRE2,
		OperatorGreaterThan, OperatorGreaterOrEqual, OperatorLessThan, OperatorLessOrEqual,
		OperatorSetIntersects, OperatorPathUnder, OperatorAll, OperatorAny, OperatorNot,
	}
}

func ResolveFactValue(candidate Candidate, fact RuleFact) (any, bool, error) {
	if candidate.Node.Type != fact.Type {
		return nil, false, nil
	}
	switch {
	case fact.Field == "id":
		return candidate.Node.ID, candidate.Node.ID != "", nil
	case fact.Field == "type":
		return candidate.Node.Type, candidate.Node.Type != "", nil
	case fact.Field == "canonical_key":
		return candidate.Node.CanonicalKey, candidate.Node.CanonicalKey != "", nil
	case fact.Field == "producer":
		return candidate.Node.Producer, candidate.Node.Producer != "", nil
	case fact.Field == "producer_version":
		return candidate.Node.ProducerVersion, candidate.Node.ProducerVersion != "", nil
	case fact.Field == "properties":
		if len(candidate.Node.Properties) == 0 {
			return nil, false, nil
		}
		var properties map[string]any
		if err := json.Unmarshal(candidate.Node.Properties, &properties); err != nil {
			return nil, false, fmt.Errorf("rules: decode node properties: %w", err)
		}
		return properties, true, nil
	case strings.HasPrefix(fact.Field, "properties."):
		return resolvePropertyPath(candidate.Node.Properties, strings.TrimPrefix(fact.Field, "properties."))
	default:
		return nil, false, fmt.Errorf("rules: unsupported fact field %q", fact.Field)
	}
}

func resolvePropertyPath(raw []byte, field string) (any, bool, error) {
	if field == "" || len(raw) == 0 {
		return nil, false, nil
	}
	var current any
	if err := json.Unmarshal(raw, &current); err != nil {
		return nil, false, fmt.Errorf("rules: decode node properties: %w", err)
	}
	for _, segment := range strings.Split(field, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false, nil
		}
		current, ok = object[segment]
		if !ok {
			return nil, false, nil
		}
	}
	return current, true, nil
}

func equalOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	return equalValues(actual, expected), nil
}
func notEqualOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	return !equalValues(actual, expected), nil
}

func inOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	values, ok := sliceValues(expected)
	if !ok {
		return false, fmt.Errorf("rules: in expects an array")
	}
	for _, value := range values {
		if equalValues(actual, value) {
			return true, nil
		}
	}
	return false, nil
}

func notInOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	matched, err := inOperator(actual, expected, exists)
	return !matched, err
}
func existsOperator(_ any, _ any, exists bool) (bool, error) { return exists, nil }

func containsOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	if text, ok := actual.(string); ok {
		value, ok := expected.(string)
		if !ok {
			return false, fmt.Errorf("rules: contains string expects a string")
		}
		return strings.Contains(text, value), nil
	}
	values, ok := sliceValues(actual)
	if !ok {
		return false, fmt.Errorf("rules: contains expects a string or array")
	}
	for _, value := range values {
		if equalValues(value, expected) {
			return true, nil
		}
	}
	return false, nil
}

func startsWithOperator(actual, expected any, exists bool) (bool, error) {
	return stringPrefixOperator(actual, expected, exists, strings.HasPrefix)
}
func endsWithOperator(actual, expected any, exists bool) (bool, error) {
	return stringPrefixOperator(actual, expected, exists, strings.HasSuffix)
}
func stringPrefixOperator(actual, expected any, exists bool, matcher func(string, string) bool) (bool, error) {
	if !exists {
		return false, nil
	}
	actualText, actualOK := actual.(string)
	expectedText, expectedOK := expected.(string)
	if !actualOK || !expectedOK {
		return false, fmt.Errorf("rules: string operator expects strings")
	}
	return matcher(actualText, expectedText), nil
}

func matchesRE2Operator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	actualText, actualOK := actual.(string)
	pattern, expectedOK := expected.(string)
	if !actualOK || !expectedOK {
		return false, fmt.Errorf("rules: matches_re2 expects strings")
	}
	expression, err := regexp.Compile(pattern)
	if err != nil {
		return false, fmt.Errorf("rules: invalid matches_re2 pattern: %w", err)
	}
	return expression.MatchString(actualText), nil
}

func greaterThanOperator(actual, expected any, exists bool) (bool, error) {
	return compareOperator(actual, expected, exists, func(order int) bool { return order > 0 })
}
func greaterOrEqualOperator(actual, expected any, exists bool) (bool, error) {
	return compareOperator(actual, expected, exists, func(order int) bool { return order >= 0 })
}
func lessThanOperator(actual, expected any, exists bool) (bool, error) {
	return compareOperator(actual, expected, exists, func(order int) bool { return order < 0 })
}
func lessOrEqualOperator(actual, expected any, exists bool) (bool, error) {
	return compareOperator(actual, expected, exists, func(order int) bool { return order <= 0 })
}
func compareOperator(actual, expected any, exists bool, predicate func(int) bool) (bool, error) {
	if !exists {
		return false, nil
	}
	order, err := compareValues(actual, expected)
	if err != nil {
		return false, err
	}
	return predicate(order), nil
}

func compareValues(actual, expected any) (int, error) {
	if left, ok := numberValue(actual); ok {
		right, rightOK := numberValue(expected)
		if !rightOK {
			return 0, fmt.Errorf("rules: comparison requires values of the same kind")
		}
		if left < right {
			return -1, nil
		}
		if left > right {
			return 1, nil
		}
		return 0, nil
	}
	left, leftOK := actual.(string)
	right, rightOK := expected.(string)
	if leftOK && rightOK {
		return strings.Compare(left, right), nil
	}
	return 0, fmt.Errorf("rules: comparison requires numbers or strings")
}

func setIntersectsOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	left, leftOK := sliceValues(actual)
	right, rightOK := sliceValues(expected)
	if !leftOK || !rightOK {
		return false, fmt.Errorf("rules: set_intersects expects arrays")
	}
	for _, leftValue := range left {
		for _, rightValue := range right {
			if equalValues(leftValue, rightValue) {
				return true, nil
			}
		}
	}
	return false, nil
}

func pathUnderOperator(actual, expected any, exists bool) (bool, error) {
	if !exists {
		return false, nil
	}
	actualPath, actualOK := actual.(string)
	basePath, expectedOK := expected.(string)
	if !actualOK || !expectedOK || actualPath == "" || basePath == "" {
		return false, fmt.Errorf("rules: path_under expects non-empty paths")
	}
	actualPath = path.Clean(actualPath)
	basePath = path.Clean(basePath)
	return actualPath == basePath || basePath == "/" || strings.HasPrefix(actualPath, basePath+"/"), nil
}

func sliceValues(value any) ([]any, bool) {
	reflected := reflect.ValueOf(value)
	if !reflected.IsValid() || (reflected.Kind() != reflect.Array && reflected.Kind() != reflect.Slice) {
		return nil, false
	}
	values := make([]any, reflected.Len())
	for i := range values {
		values[i] = reflected.Index(i).Interface()
	}
	return values, true
}

func equalValues(left, right any) bool {
	if leftNumber, ok := numberValue(left); ok {
		rightNumber, rightOK := numberValue(right)
		return rightOK && leftNumber == rightNumber
	}
	leftValues, leftOK := sliceValues(left)
	rightValues, rightOK := sliceValues(right)
	if leftOK || rightOK {
		if !leftOK || !rightOK || len(leftValues) != len(rightValues) {
			return false
		}
		for i := range leftValues {
			if !equalValues(leftValues[i], rightValues[i]) {
				return false
			}
		}
		return true
	}
	leftObject, leftOK := left.(map[string]any)
	rightObject, rightOK := right.(map[string]any)
	if leftOK || rightOK {
		if !leftOK || !rightOK || len(leftObject) != len(rightObject) {
			return false
		}
		for key, value := range leftObject {
			other, ok := rightObject[key]
			if !ok || !equalValues(value, other) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(left, right)
}

func numberValue(value any) (float64, bool) {
	reflected := reflect.ValueOf(value)
	if !reflected.IsValid() {
		return 0, false
	}
	switch reflected.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(reflected.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return float64(reflected.Uint()), true
	case reflect.Float32, reflect.Float64:
		number := reflected.Float()
		return number, !math.IsNaN(number)
	default:
		return 0, false
	}
}
