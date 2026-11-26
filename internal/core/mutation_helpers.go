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
	"errors"

	"example.com/linx-agent-sa/internal/common"
)

func evtError(code common.ErrorCode, message string, index int, cause error) error {
	details := map[string]any{}
	if index >= 0 {
		details["operation_index"] = index
	}
	return common.NewError(code, message, details, cause)
}
func mutationError(err error, index int) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	code, ok := common.CodeOf(err)
	if !ok {
		code = common.ErrorStoreIO
	}
	return evtError(code, "mutation failed", index, err)
}
func decodeObject(raw json.RawMessage) (map[string]any, error) {
	canonical, err := common.CanonicalJSON(raw)
	if err != nil {
		return nil, evtError(common.ErrorStoreSchemaInvalid, "invalid object JSON", -1, err)
	}
	var m map[string]any
	if err = json.Unmarshal(canonical, &m); err != nil || m == nil {
		return nil, evtError(common.ErrorStoreSchemaInvalid, "expected object", -1, err)
	}
	return m, nil
}
func safeObject(raw json.RawMessage) (map[string]any, error) {
	m, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	safe, _, err := common.RedactFields(m)
	if err != nil {
		return nil, err
	}
	return flattenRedactions(safe).(map[string]any), nil
}
func flattenRedactions(v any) any {
	switch x := v.(type) {
	case common.RedactedValue:
		return x.Preview
	case map[string]any:
		for k, v := range x {
			x[k] = flattenRedactions(v)
		}
	case []any:
		for i, v := range x {
			x[i] = flattenRedactions(v)
		}
	}
	return v
}
func stringField(m map[string]any, k string) string         { s, _ := m[k].(string); return s }
func objectField(m map[string]any, k string) map[string]any { x, _ := m[k].(map[string]any); return x }
func selectFields(m map[string]any, keys ...string) map[string]any {
	r := map[string]any{}
	for _, k := range keys {
		r[k] = m[k]
	}
	return r
}
