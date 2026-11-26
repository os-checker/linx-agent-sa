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
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	maxScanObjectLength = 256
	rootScanObject      = "input:///"
)

// extractScanObject derives the report subject from the single authoritative
// Source node. Agent and SKILL names are deliberately not consulted because a
// single input may contain zero or many such nodes.
func extractScanObject(results SnapshotResults) (string, error) {
	var source *contract.Node
	for i := range results.Nodes {
		if results.Nodes[i].Type != "Source" {
			continue
		}
		if source != nil {
			return "", resultError(common.ErrorReportSchemaInvalid, "frozen results contain multiple Source nodes", nil)
		}
		source = &results.Nodes[i]
	}
	if source == nil {
		return "", resultError(common.ErrorReportSchemaInvalid, "frozen results do not contain a Source node", nil)
	}

	value, err := decodeStrictJSON(source.Properties)
	if err != nil {
		return "", common.NewError(common.ErrorReportSchemaInvalid, "Source node properties are invalid", map[string]any{"node_id": source.ID}, err)
	}
	properties, ok := value.(map[string]any)
	if !ok {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node properties are not an object", map[string]any{"node_id": source.ID})
	}
	rawURI, ok := properties["uri"].(string)
	if !ok {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri is missing or invalid", map[string]any{"node_id": source.ID})
	}

	parsed, err := url.Parse(rawURI)
	if err != nil {
		return "", common.NewError(common.ErrorReportSchemaInvalid, "Source node uri is not a valid URI", map[string]any{"node_id": source.ID}, err)
	}
	if parsed.String() != rawURI || parsed.Scheme != "input" || parsed.Host != "" || parsed.User != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(rawURI, "#") || !strings.HasPrefix(rawURI, "input:///") || strings.HasPrefix(rawURI, "input:////") {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri must be an input root URI without host, query or fragment", map[string]any{"node_id": source.ID})
	}
	escapedPath := parsed.EscapedPath()
	if escapedPath == "" {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri path does not contain a subject name", map[string]any{"node_id": source.ID})
	}
	if escapedPath == "/" {
		return rootScanObject, nil
	}
	if strings.HasSuffix(escapedPath, "/") {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri path does not contain a subject name", map[string]any{"node_id": source.ID})
	}

	encodedName := path.Base(escapedPath)
	name, err := url.PathUnescape(encodedName)
	if err != nil {
		return "", common.NewError(common.ErrorReportSchemaInvalid, "Source node uri subject name is not correctly URL-decoded", map[string]any{"node_id": source.ID}, err)
	}
	if !utf8.ValidString(name) {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri subject name is not valid UTF-8", map[string]any{"node_id": source.ID})
	}
	if strings.ContainsRune(name, '\x00') {
		return "", resultError(common.ErrorReportSchemaInvalid, "Source node uri subject name is invalid", map[string]any{"node_id": source.ID})
	}
	return scanObjectDisplayValue(name), nil
}

// scanObjectDisplayValue keeps ordinary names readable while representing
// valid input names that cannot safely appear in the report as plain text.
func scanObjectDisplayValue(name string) string {
	if validScanObject(name) {
		return name
	}
	encoded := url.PathEscape(name)
	if validScanObject(encoded) {
		return encoded
	}

	// A filesystem name can be valid input and still expand beyond the report's
	// 256-rune display limit after URL encoding. Keep a readable prefix and a
	// stable digest so the value remains bounded and uniquely traceable.
	digest := sha256.Sum256([]byte(name))
	suffix := "~" + hex.EncodeToString(digest[:])
	prefixLength := maxScanObjectLength - len(suffix)
	prefix := encoded
	if len(prefix) > prefixLength {
		prefix = prefix[:prefixLength]
		if index := strings.LastIndexByte(prefix, '%'); index >= 0 && len(prefix)-index < 3 {
			prefix = prefix[:index]
		}
	}
	return prefix + suffix
}

func validScanObject(value string) bool {
	if !validText(value, 1, maxScanObjectLength) || strings.TrimSpace(value) == "" {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}
