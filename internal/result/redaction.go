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
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

var (
	absolutePathPattern = regexp.MustCompile(`(?i)(?:^|[\s"'(])(?:/[A-Za-z0-9._-]+){2,}|(?:^|[\s"'(])[A-Z]:\\`)
	privateURLPattern   = regexp.MustCompile(`(?i)https?://(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)`)
	jsonPointerPattern  = regexp.MustCompile(`(?:^|[\s"'(])/(?:permissions|dependencies|tools|endpoints)/[0-9]+(?:/[A-Za-z0-9_~.-]+)*(?:$|[\s.,;:!?)}\]，。；：])`)
)

func RedactReport(report *Report) error {
	if report == nil {
		return resultError(common.ErrorReportSchemaInvalid, "report is nil", nil)
	}
	var err error
	if report.Vulnerabilities != nil {
		for i := range report.Vulnerabilities.Groups {
			group := &report.Vulnerabilities.Groups[i]
			for _, field := range []*string{&group.Package, &group.Version} {
				if *field, err = redactOutputText(*field); err != nil {
					return redactionError(err)
				}
			}
		}
	}
	report.Job.Platform, err = redactOutputText(report.Job.Platform)
	if err != nil {
		return redactionError(err)
	}
	for i := range report.ArtifactProfiles {
		profile := &report.ArtifactProfiles[i]
		for _, values := range []*[]string{&profile.Entries, &profile.Languages, &profile.Permissions, &profile.Tools, &profile.Endpoints, &profile.Dependencies} {
			if err := redactStringSlice(values); err != nil {
				return redactionError(err)
			}
		}
	}
	if report.PermissionInventory != nil {
		for i := range report.PermissionInventory.Items {
			for j := range report.PermissionInventory.Items[i].Groups {
				group := &report.PermissionInventory.Items[i].Groups[j]
				if group.Capability, err = redactOutputText(group.Capability); err != nil {
					return redactionError(err)
				}
				if group.Scope, err = redactOutputText(group.Scope); err != nil {
					return redactionError(err)
				}
				for k := range group.Evidence {
					if group.Evidence[k].Preview, err = redactOutputText(group.Evidence[k].Preview); err != nil {
						return redactionError(err)
					}
				}
			}
		}
	}
	if report.DependencyInventory != nil {
		for i := range report.DependencyInventory.Items {
			item := &report.DependencyInventory.Items[i]
			for _, field := range []*string{&item.NormalizedName, &item.ExactVersion, &item.PURL} {
				if *field, err = redactOutputText(*field); err != nil {
					return redactionError(err)
				}
			}
			for j := range item.Evidence {
				if item.Evidence[j].Preview, err = redactOutputText(item.Evidence[j].Preview); err != nil {
					return redactionError(err)
				}
			}
		}
	}
	for i := range report.Findings {
		finding := &report.Findings[i]
		if finding.Title, err = redactOutputText(finding.Title); err != nil {
			return redactionError(err)
		}
		if finding.Remediation, err = redactOutputText(finding.Remediation); err != nil {
			return redactionError(err)
		}
		if finding.Details, err = redactRawObject(finding.Details); err != nil {
			return redactionError(err)
		}
	}
	for i := range report.Previews {
		preview := &report.Previews[i]
		if preview.Title, err = redactOutputText(preview.Title); err != nil {
			return redactionError(err)
		}
		if preview.Description, err = redactOutputText(preview.Description); err != nil {
			return redactionError(err)
		}
	}
	for i := range report.AIInsights {
		insight := &report.AIInsights[i]
		fields := []*string{&insight.Title, &insight.Analysis, &insight.Remediation, &insight.Provider, &insight.Model}
		for _, field := range fields {
			if *field, err = redactOutputText(*field); err != nil {
				return redactionError(err)
			}
		}
	}
	for i := range report.Diagnostics {
		diagnostic := &report.Diagnostics[i]
		if diagnostic.Message, err = redactOutputText(diagnostic.Message); err != nil {
			return redactionError(err)
		}
		if diagnostic.Limitation, err = redactOutputText(diagnostic.Limitation); err != nil {
			return redactionError(err)
		}
		if diagnostic.Details, err = redactRawObject(diagnostic.Details); err != nil {
			return redactionError(err)
		}
	}
	if report.Provenance.Tool != nil {
		if report.Provenance.Tool.Version, err = redactOutputText(report.Provenance.Tool.Version); err != nil {
			return redactionError(err)
		}
	}
	if report.Provenance.AI != nil {
		if report.Provenance.AI.Provider, err = redactOutputText(report.Provenance.AI.Provider); err != nil {
			return redactionError(err)
		}
		if report.Provenance.AI.Model, err = redactOutputText(report.Provenance.AI.Model); err != nil {
			return redactionError(err)
		}
	}
	return nil
}

func redactStringSlice(values *[]string) error {
	for i := range *values {
		redacted, err := redactOutputText((*values)[i])
		if err != nil {
			return err
		}
		(*values)[i] = redacted
	}
	return nil
}

func redactOutputText(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if unsafeRuntimeText(value) {
		return "[redacted:runtime]", nil
	}
	safe, _, err := common.RedactFields(map[string]any{"value": value})
	if err != nil && safe == nil {
		return "", err
	}
	switch output := safe["value"].(type) {
	case string:
		return output, nil
	case common.RedactedValue:
		return output.Preview + "#" + output.Digest, nil
	case map[string]any:
		preview, _ := output["preview"].(string)
		digest, _ := output["digest"].(string)
		if preview != "" && digest != "" {
			return preview + "#" + digest, nil
		}
	}
	return "", fmt.Errorf("redactor returned unsupported text value")
}

func unsafeRuntimeText(value string) bool {
	// Evidence locations such as /permissions/0 are JSON Pointers, not local
	// filesystem paths. Remove those tokens only from the detection input so
	// they remain readable in the published text while genuine runtime paths
	// elsewhere in the same text are still detected.
	pathDetectionText := jsonPointerPattern.ReplaceAllString(value, " ")
	if absolutePathPattern.MatchString(pathDetectionText) || privateURLPattern.MatchString(value) {
		return true
	}
	for _, token := range strings.Fields(value) {
		if unsafeRuntimeHostToken(strings.Trim(token, ".,;(){}<>\"'")) {
			return true
		}
	}
	return false
}

func unsafeRuntimeHostToken(token string) bool {
	if token == "" {
		return false
	}
	if parsed, err := url.Parse(token); err == nil && parsed.Hostname() != "" {
		if unsafeRuntimeHost(parsed.Hostname()) {
			return true
		}
	}
	if unsafeRuntimeHost(token) {
		return true
	}
	if host, _, err := net.SplitHostPort(token); err == nil && unsafeRuntimeHost(host) {
		return true
	}
	return false
}

func unsafeRuntimeHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	// net.ParseIP does not accept IPv6 zone identifiers. They do not change
	// whether the address is local/private, so classify the address portion.
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

func redactRawObject(raw json.RawMessage) (json.RawMessage, error) {
	return redactObject(raw, false)
}

func redactGraphProperties(raw json.RawMessage) (json.RawMessage, error) {
	return redactObject(raw, true)
}

// MCPObject has a closed, typed contract. Redaction objects may appear in
// open graph properties, but cannot occupy its string or string[] positions.
// Convert only already-redacted output; never restore the original text.
func redactMCPObjectProperties(raw json.RawMessage) (json.RawMessage, error) {
	safe, err := redactGraphProperties(raw)
	if err != nil {
		return nil, err
	}
	original, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	published, err := decodeStrictJSON(safe)
	if err != nil {
		return nil, err
	}
	return json.Marshal(preserveRedactedStringTypes(original, published))
}

func preserveRedactedStringTypes(original, published any) any {
	switch source := original.(type) {
	case string:
		if uri, err := url.Parse(source); err == nil && strings.EqualFold(uri.Scheme, "file") {
			return "[redacted:runtime]"
		}
		if redacted, ok := published.(map[string]any); ok {
			preview, p := redacted["preview"].(string)
			digest, d := redacted["digest"].(string)
			if p && d {
				return preview + "#" + digest
			}
		}
	case map[string]any:
		if target, ok := published.(map[string]any); ok {
			for key, value := range source {
				target[key] = preserveRedactedStringTypes(value, target[key])
			}
		}
	case []any:
		if target, ok := published.([]any); ok && len(source) == len(target) {
			for i, value := range source {
				target[i] = preserveRedactedStringTypes(value, target[i])
			}
		}
	}
	return published
}

func redactObject(raw json.RawMessage, locations bool) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("redacted value is not an object")
	}
	object = normalizeJSONNumbers(object).(map[string]any)
	safe, _, redactErr := common.RedactFields(object)
	if redactErr != nil && safe == nil {
		return nil, redactErr
	}
	published := addPolicyTags(safe)
	if locations {
		preserveLocationPointers(object, published, nil)
	}
	return json.Marshal(published)
}

func normalizeJSONNumbers(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if strings.ContainsAny(typed.String(), ".eE") {
			if number, err := strconv.ParseFloat(typed.String(), 64); err == nil {
				return number
			}
		} else if number, err := strconv.ParseInt(typed.String(), 10, 64); err == nil {
			return number
		} else if number, err := strconv.ParseUint(typed.String(), 10, 64); err == nil {
			return number
		}
		return typed.String()
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = normalizeJSONNumbers(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = normalizeJSONNumbers(child)
		}
		return out
	default:
		return value
	}
}

func addPolicyTags(value any) any {
	switch typed := value.(type) {
	case common.RedactedValue:
		return map[string]any{
			"type":       typed.Type,
			"policy_tag": "sensitive",
			"preview":    typed.Preview,
			"digest":     typed.Digest,
		}
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = addPolicyTags(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = addPolicyTags(child)
		}
		return out
	case string:
		if unsafeRuntimeText(typed) {
			digest := sha256.Sum256([]byte("runtime-redacted"))
			return map[string]any{
				"type":       "runtime",
				"policy_tag": "runtime_path_or_host",
				"preview":    "[redacted:runtime]",
				"digest":     fmt.Sprintf("%x", digest[:]),
			}
		}
		return typed
	default:
		return value
	}
}

func redactionError(cause error) error {
	return common.NewError(common.ErrorReportSchemaInvalid, "report redaction failed", nil, cause)
}

// Location is a typed structural envelope. A leading slash in its RFC 6901
// pointer is not evidence of a host filesystem path. Restore only validated
// location scalars after the general policies; sensitive values still use a
// scalar redaction so exported graph property types remain valid.
func preserveLocationPointers(original, published any, path []string) {
	switch source := original.(type) {
	case map[string]any:
		target, ok := published.(map[string]any)
		if !ok {
			return
		}
		if pointer, ok := source["json_pointer"].(string); ok && structuralLocationPath(path) && isLocationObject(source) && validJSONPointer(pointer) {
			safe, _, err := common.RedactFields(map[string]any{"value": pointer})
			if err == nil {
				switch value := safe["value"].(type) {
				case string:
					target["json_pointer"] = value
				case common.RedactedValue:
					target["json_pointer"] = value.Preview + "#" + value.Digest
				}
			}
		}
		for key, child := range source {
			preserveLocationPointers(child, target[key], append(append([]string(nil), path...), key))
		}
	case []any:
		target, ok := published.([]any)
		if !ok || len(source) != len(target) {
			return
		}
		for i := range source {
			preserveLocationPointers(source[i], target[i], path)
		}
	}
}

func isLocationObject(object map[string]any) bool {
	for key := range object {
		switch key {
		case "json_pointer", "start_line", "start_column", "end_line", "end_column", "start_byte", "end_byte":
		default:
			return false
		}
	}
	return true
}

func validJSONPointer(pointer string) bool {
	if pointer != "" && !strings.HasPrefix(pointer, "/") {
		return false
	}
	for i := 0; i < len(pointer); i++ {
		if pointer[i] == '~' {
			i++
			if i >= len(pointer) || (pointer[i] != '0' && pointer[i] != '1') {
				return false
			}
		}
	}
	return true
}

func structuralLocationPath(path []string) bool {
	if len(path) > 0 && path[len(path)-1] == "location" {
		return true
	}
	return len(path) >= 3 && path[len(path)-3] == "metadata" && path[len(path)-2] == "fields"
}
