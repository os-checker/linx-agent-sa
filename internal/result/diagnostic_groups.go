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
	"encoding/json"
	"sort"

	"example.com/linx-agent-sa/internal/common"
)

type htmlDiagnosticMember struct{ ID, RequestID string }
type htmlDiagnosticGroup struct {
	Diagnostic
	Members []htmlDiagnosticMember
}

// Group on original fields, not translated/redacted display strings: distinct
// locations or coverage must not collapse just because their previews match.
func groupHTMLDiagnostics(original, safe []Diagnostic) ([]htmlDiagnosticGroup, error) {
	unique, err := deduplicateByID(original, func(d Diagnostic) string { return d.ID }, ResultDiagnostic)
	if err != nil {
		return nil, err
	}
	safeByID := make(map[string]Diagnostic, len(safe))
	for _, d := range safe {
		safeByID[d.ID] = d
	}
	groups := []htmlDiagnosticGroup{}
	byKey := map[string]int{}
	for _, d := range unique {
		fields := map[string]any{}
		raw, err := common.CanonicalJSON(d)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		delete(fields, "id")
		if len(d.Details) > 0 {
			var details map[string]json.RawMessage
			if err := json.Unmarshal(d.Details, &details); err != nil {
				return nil, err
			}
			delete(details, "request_id")
			if len(details) > 0 {
				fields["details"] = details
			} else {
				delete(fields, "details")
			}
		}
		key, err := common.CanonicalJSON(fields)
		if err != nil {
			return nil, err
		}
		display, ok := safeByID[d.ID]
		if !ok {
			return nil, resultError(common.ErrorReportSchemaInvalid, "diagnostic display identity is missing", nil)
		}
		index, exists := byKey[string(key)]
		if !exists {
			index = len(groups)
			byKey[string(key)] = index
			groups = append(groups, htmlDiagnosticGroup{Diagnostic: display, Members: []htmlDiagnosticMember{}})
		}
		var details struct {
			RequestID json.RawMessage `json:"request_id"`
		}
		_ = json.Unmarshal(display.Details, &details)
		var requestID string
		_ = json.Unmarshal(details.RequestID, &requestID)
		groups[index].Members = append(groups[index].Members, htmlDiagnosticMember{ID: display.ID, RequestID: requestID})
	}
	// Representative and member order are independent of input traversal order.
	for i := range groups {
		sort.Slice(groups[i].Members, func(a, b int) bool { return groups[i].Members[a].ID < groups[i].Members[b].ID })
		groups[i].Diagnostic = safeByID[groups[i].Members[0].ID]
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Members[0].ID < groups[j].Members[0].ID })
	return groups, nil
}
