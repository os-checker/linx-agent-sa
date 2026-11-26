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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

// SecretType classifies why a value was redacted.
type SecretType string

const (
	SecretGeneric    SecretType = "generic"
	SecretToken      SecretType = "token"
	SecretCredential SecretType = "credential"
	SecretPrivateKey SecretType = "private_key"
	SecretSource     SecretType = "source"
	SecretBlob       SecretType = "blob"
)

type RedactedValue struct {
	Type    SecretType `json:"type"`
	Preview string     `json:"preview"`
	Digest  string     `json:"digest"`
}

type RedactionReport struct {
	RedactedFields uint32         `json:"redacted_fields"`
	RejectedFields uint32         `json:"rejected_fields"`
	Hits           []RedactionHit `json:"hits,omitempty"`
}

type RedactionHit struct {
	Category string `json:"category"`
	Reason   string `json:"reason"`
	Count    uint32 `json:"count"`
}

var (
	pemPrivateKeyRE = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	jwtRE           = regexp.MustCompile(`\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	authorizationRE = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	tokenValueRE    = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b`)
	assignmentRE    = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])['"]?(password|passwd|api[_-]?key|client[_-]?secret|secret|token)['"]?\s*[:=]\s*['"]?[^\s'"{},]{6,}`)
	stringerType    = reflect.TypeOf((*fmt.Stringer)(nil)).Elem()
	policyDigestRE  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type redactionMode uint8

const (
	redactionPermissive redactionMode = iota
	redactionStrict
)

// Valid reports whether t is a known redaction type.
func (t SecretType) Valid() bool {
	switch t {
	case SecretGeneric, SecretToken, SecretCredential, SecretPrivateKey, SecretSource, SecretBlob:
		return true
	default:
		return false
	}
}

// Redact summarizes a secret without exposing raw value bytes in the preview.
func Redact(value any, secretType SecretType) (RedactedValue, error) {
	if secretType == "" {
		secretType = SecretGeneric
	}
	if !secretType.Valid() {
		return RedactedValue{}, newSafeStructuredError(ErrorStoreSchemaInvalid, "unknown secret type", map[string]any{"secret_type": string(secretType)}, nil)
	}
	digest, err := digestRedactionValue(value)
	if err != nil {
		return RedactedValue{}, newSafeStructuredError(ErrorStoreSchemaInvalid, "cannot safely redact value", map[string]any{"secret_type": string(secretType)}, err)
	}
	return RedactedValue{Type: secretType, Preview: redactionPreview(secretType), Digest: digest}, nil
}

// RedactFields returns a deep redacted copy. Source/blob-like fields are reported as rejected.
func RedactFields(fields map[string]any) (map[string]any, RedactionReport, error) {
	if fields == nil {
		return map[string]any{}, RedactionReport{}, nil
	}
	out, report, rejected := redactMap(fields, redactionStrict)
	if rejected {
		return out, report, newSafeStructuredError(ErrorStoreSchemaInvalid, "redaction rejected unsafe fields", map[string]any{
			"rejected_fields": report.RejectedFields,
			"hits":            report.Hits,
		}, nil)
	}
	return out, report, nil
}

func redactDetailsMap(fields map[string]any) map[string]any {
	if fields == nil {
		return nil
	}
	out, _, _ := redactMap(fields, redactionPermissive)
	return out
}

func redactMap(fields map[string]any, mode redactionMode) (map[string]any, RedactionReport, bool) {
	report := RedactionReport{}
	out := make(map[string]any, len(fields))
	seen := map[visit]bool{}
	var rejected bool
	for key, value := range fields {
		safeKey, keyRejected := redactMapKey(key, mode, &report)
		if keyRejected {
			rejected = true
		}
		redacted, itemRejected := redactAny(value, key, mode, &report, seen)
		if itemRejected {
			rejected = true
		}
		out[safeKey] = redacted
	}
	return out, report, rejected
}

func redactMapKey(key string, mode redactionMode, report *RedactionReport) (string, bool) {
	if !utf8.ValidString(key) {
		report.addRejected("invalid_map_key", "invalid utf-8 map key rejected")
		return redactedMapKey(key, SecretGeneric), mode == redactionStrict
	}
	if secretType, matched := classifySensitiveText(key); matched {
		report.addRejected("sensitive_map_key", "map key matched sensitive pattern")
		return redactedMapKey(key, secretType), mode == redactionStrict
	}
	return key, false
}

func redactAny(value any, fieldName string, mode redactionMode, report *RedactionReport, seen map[visit]bool) (any, bool) {
	if object, ok := value.(map[string]any); ok && isPolicyRedactedMap(object) {
		return clonePolicyRedactedMap(object), false
	}
	// config/v1 carries credential references, never resolved credential values.
	// Keep only the exact contract field and safe reference forms; all other
	// credential-like fields continue through the normal sensitive-field policy.
	if fieldName == "credential_ref" {
		if ref, ok := value.(string); ok && safeCredentialReference(ref) {
			return ref, false
		}
	}
	if fieldName != "" {
		if isSourceLikeField(fieldName) {
			// Registered provenance envelopes may legitimately use the
			// field name "source" (for example Dependency.source). Their
			// structured members are still traversed recursively so raw
			// bytes or nested source/blob fields remain rejected.
			if normalizeFieldName(fieldName) == "source" && isStructuredSourceEnvelope(value) {
				return redactReflect(reflect.ValueOf(value), mode, report, seen)
			}
			report.addRejected("source_field", "raw source or blob field rejected")
			return redactedOrMarker(value, classifySourceField(fieldName)), mode == redactionStrict
		}
		if isSensitiveField(fieldName) {
			report.addRedacted("sensitive_field", "field name matched sensitive policy")
			return redactedOrMarker(value, classifySensitiveField(fieldName)), false
		}
	}
	if value == nil {
		return nil, false
	}
	if s, ok := value.(string); ok {
		if secretType, matched := classifySensitiveText(s); matched {
			report.addRedacted("sensitive_value", "value matched sensitive pattern")
			return redactedOrMarker(s, secretType), false
		}
		return s, false
	}
	return redactReflect(reflect.ValueOf(value), mode, report, seen)
}

func isPolicyRedactedMap(value any) bool {
	object, ok := value.(map[string]any)
	if !ok || len(object) != 4 {
		return false
	}
	typeName, typeOK := object["type"].(string)
	policy, policyOK := object["policy_tag"].(string)
	preview, previewOK := object["preview"].(string)
	digest, digestOK := object["digest"].(string)
	if !typeOK || !policyOK || !previewOK || !digestOK || !policyDigestRE.MatchString(digest) {
		return false
	}
	if policy == "sensitive" {
		if !SecretType(typeName).Valid() || preview != redactionPreview(SecretType(typeName)) {
			return false
		}
		return true
	}
	return policy == "runtime_path_or_host" && typeName == "runtime" && preview == "[redacted:runtime]"
}

func clonePolicyRedactedMap(value map[string]any) map[string]any {
	return map[string]any{
		"type":       value["type"].(string),
		"policy_tag": value["policy_tag"].(string),
		"preview":    value["preview"].(string),
		"digest":     value["digest"].(string),
	}
}

func redactReflect(v reflect.Value, mode redactionMode, report *RedactionReport, seen map[visit]bool) (any, bool) {
	if !v.IsValid() {
		return nil, false
	}
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil, false
		}
		return redactReflect(v.Elem(), mode, report, seen)
	}
	if isUnsafeRedactionValue(v) {
		report.addRedacted("unsupported_value", "value has unsafe formatter or error interface")
		return redactionPreview(SecretGeneric), false
	}

	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil, false
		}
		mark := visit{typ: v.Type(), ptr: v.Pointer()}
		if seen[mark] {
			report.addRejected("cycle", "cyclic value rejected")
			return redactionPreview(SecretGeneric), mode == redactionStrict
		}
		seen[mark] = true
		out, rejected := redactReflect(v.Elem(), mode, report, seen)
		delete(seen, mark)
		return out, rejected
	case reflect.Bool:
		return v.Bool(), false
	case reflect.String:
		s := v.String()
		if !utf8.ValidString(s) {
			report.addRejected("invalid_string", "invalid utf-8 rejected")
			return redactionPreview(SecretGeneric), mode == redactionStrict
		}
		if secretType, matched := classifySensitiveText(s); matched {
			report.addRedacted("sensitive_value", "value matched sensitive pattern")
			return redactedOrMarker(s, secretType), false
		}
		return s, false
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), false
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint(), false
	case reflect.Float32, reflect.Float64:
		return v.Float(), false
	case reflect.Map:
		return redactMapValue(v, mode, report, seen)
	case reflect.Slice:
		if v.IsNil() {
			return nil, false
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			report.addRejected("raw_bytes", "raw bytes rejected")
			return redactedOrMarker(v.Bytes(), SecretBlob), mode == redactionStrict
		}
		return redactSliceValue(v, mode, report, seen)
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			report.addRejected("raw_bytes", "raw byte array rejected")
			return redactionPreview(SecretBlob), mode == redactionStrict
		}
		return redactSliceValue(v, mode, report, seen)
	case reflect.Struct:
		return redactStructValue(v, mode, report, seen)
	default:
		report.addRedacted("unsupported_value", "unsupported value replaced")
		return redactionPreview(SecretGeneric), false
	}
}

func redactMapValue(v reflect.Value, mode redactionMode, report *RedactionReport, seen map[visit]bool) (any, bool) {
	if v.IsNil() {
		return nil, false
	}
	if v.Type().Key().Kind() != reflect.String {
		report.addRejected("unsupported_map_key", "non-string map key rejected")
		return redactionPreview(SecretGeneric), mode == redactionStrict
	}
	mark := visit{typ: v.Type(), ptr: v.Pointer()}
	if seen[mark] {
		report.addRejected("cycle", "cyclic map rejected")
		return redactionPreview(SecretGeneric), mode == redactionStrict
	}
	seen[mark] = true
	out := make(map[string]any, v.Len())
	var rejected bool
	iter := v.MapRange()
	for iter.Next() {
		key := iter.Key().String()
		safeKey, keyRejected := redactMapKey(key, mode, report)
		if keyRejected {
			rejected = true
		}
		item, itemRejected := redactAny(iter.Value().Interface(), key, mode, report, seen)
		if itemRejected {
			rejected = true
		}
		out[safeKey] = item
	}
	delete(seen, mark)
	return out, rejected
}

func redactSliceValue(v reflect.Value, mode redactionMode, report *RedactionReport, seen map[visit]bool) (any, bool) {
	if v.Kind() == reflect.Slice {
		mark := visit{typ: v.Type(), ptr: v.Pointer()}
		if seen[mark] {
			report.addRejected("cycle", "cyclic slice rejected")
			return redactionPreview(SecretGeneric), mode == redactionStrict
		}
		seen[mark] = true
		defer delete(seen, mark)
	}
	out := make([]any, v.Len())
	var rejected bool
	for i := 0; i < v.Len(); i++ {
		item, itemRejected := redactReflect(v.Index(i), mode, report, seen)
		if itemRejected {
			rejected = true
		}
		out[i] = item
	}
	return out, rejected
}

func redactStructValue(v reflect.Value, mode redactionMode, report *RedactionReport, seen map[visit]bool) (any, bool) {
	out := make(map[string]any)
	t := v.Type()
	var rejected bool
	for i := 0; i < v.NumField(); i++ {
		field := t.Field(i)
		if field.PkgPath != "" {
			continue
		}
		name, omitEmpty, skip, unsupportedString := parseJSONTag(field)
		if skip {
			continue
		}
		if unsupportedString {
			report.addRejected("unsupported_json_tag", "json string option rejected")
			rejected = rejected || mode == redactionStrict
			out[name] = redactionPreview(SecretGeneric)
			continue
		}
		fv := v.Field(i)
		if omitEmpty && isEmptyValue(fv) {
			continue
		}
		item, itemRejected := redactAny(fv.Interface(), name, mode, report, seen)
		if itemRejected {
			rejected = true
		}
		out[name] = item
	}
	return out, rejected
}

func isUnsafeRedactionValue(v reflect.Value) bool {
	if !v.IsValid() || !v.CanInterface() {
		return false
	}
	t := v.Type()
	if t.Implements(errorType) || t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) || t.Implements(stringerType) {
		return true
	}
	if t.Kind() != reflect.Pointer {
		pt := reflect.PointerTo(t)
		if pt.Implements(errorType) || pt.Implements(jsonMarshalerType) || pt.Implements(textMarshalerType) || pt.Implements(stringerType) {
			return true
		}
	}
	return false
}

func isStructuredSourceEnvelope(value any) bool {
	if value == nil {
		return false
	}
	v := reflect.ValueOf(value)
	for v.IsValid() && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if !v.IsValid() {
		return false
	}
	allowed := map[string]bool{
		"uri": true, "pointer": true, "line": true, "direct": true,
		"manifest": true, "parser_version": true,
	}
	switch v.Kind() {
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String || v.Len() == 0 {
			return false
		}
		iter := v.MapRange()
		for iter.Next() {
			if !allowed[iter.Key().String()] {
				return false
			}
		}
		return true
	case reflect.Struct:
		t := v.Type()
		found := false
		for i := 0; i < v.NumField(); i++ {
			field := t.Field(i)
			if field.PkgPath != "" {
				continue
			}
			name, omitEmpty, skip, unsupportedString := parseJSONTag(field)
			if skip || unsupportedString {
				return false
			}
			if omitEmpty && isEmptyValue(v.Field(i)) {
				continue
			}
			if !allowed[name] {
				return false
			}
			found = true
		}
		return found
	default:
		return false
	}
}

func redactedOrMarker(value any, secretType SecretType) any {
	redacted, err := Redact(value, secretType)
	if err != nil {
		return redactionPreview(secretType)
	}
	return redacted
}

func digestRedactionValue(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return SHA256Hex([]byte("null")), nil
	case string:
		return SHA256Hex([]byte(v)), nil
	case []byte:
		return SHA256Hex(v), nil
	}
	canonical, err := canonicalJSONNoWrap(value)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canonical), nil
}

func redactionPreview(secretType SecretType) string {
	if !secretType.Valid() {
		secretType = SecretGeneric
	}
	return "<redacted:" + string(secretType) + ">"
}

func redactedMapKey(key string, secretType SecretType) string {
	if !secretType.Valid() {
		secretType = SecretGeneric
	}
	return "<redacted-key:" + string(secretType) + ":" + SHA256Hex([]byte(key)) + ">"
}

func isSensitiveField(fieldName string) bool {
	n := normalizeFieldName(fieldName)
	if n == "password" || n == "passwd" || n == "authorization" || n == "cookie" || n == "credential" || n == "apikey" || n == "privatekey" || n == "clientsecret" || n == "accesskey" || n == "refreshtoken" {
		return true
	}
	if strings.Contains(n, "password") || strings.Contains(n, "secret") || strings.Contains(n, "apikey") || strings.Contains(n, "privatekey") || strings.Contains(n, "clientsecret") || strings.Contains(n, "credential") || strings.Contains(n, "authorization") || strings.Contains(n, "cookie") || strings.Contains(n, "accesskey") || strings.Contains(n, "refreshtoken") {
		return true
	}
	return n == "token" || strings.HasSuffix(n, "token") || strings.Contains(n, "authtoken")
}

func isSourceLikeField(fieldName string) bool {
	n := normalizeFieldName(fieldName)
	if n == "source" || n == "sourcebytes" || n == "blob" || n == "content" || n == "raw" {
		return true
	}
	return strings.Contains(n, "sourcebytes") || strings.Contains(n, "rawbody") || strings.Contains(n, "requestbody") || strings.Contains(n, "responsebody")
}

func classifySensitiveField(fieldName string) SecretType {
	n := normalizeFieldName(fieldName)
	switch {
	case strings.Contains(n, "privatekey"):
		return SecretPrivateKey
	case strings.Contains(n, "token") || strings.Contains(n, "authorization") || strings.Contains(n, "cookie") || strings.Contains(n, "accesskey"):
		return SecretToken
	case strings.Contains(n, "password") || strings.Contains(n, "passwd") || strings.Contains(n, "credential") || strings.Contains(n, "secret"):
		return SecretCredential
	default:
		return SecretGeneric
	}
}

func classifySourceField(fieldName string) SecretType {
	n := normalizeFieldName(fieldName)
	if strings.Contains(n, "blob") {
		return SecretBlob
	}
	return SecretSource
}

func normalizeFieldName(fieldName string) string {
	fieldName = strings.ToLower(fieldName)
	return strings.Map(func(r rune) rune {
		switch r {
		case '_', '-', '.', ' ':
			return -1
		default:
			return r
		}
	}, fieldName)
}

func containsSensitiveText(value string) bool {
	_, matched := classifySensitiveText(value)
	return matched
}

// Dotted Python API names are not tokens. Require a JOSE JSON header
// before treating a three-part base64url-shaped string as a JWT.
func containsJWT(value string) bool {
	for _, candidate := range jwtRE.FindAllString(value, -1) {
		header, _, _ := strings.Cut(candidate, ".")
		decoded, err := base64.RawURLEncoding.DecodeString(header)
		if err != nil {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(decoded, &fields) == nil && fields != nil {
			return true
		}
	}
	return false
}

func classifySensitiveText(value string) (SecretType, bool) {
	if value == "" || !utf8.ValidString(value) {
		return SecretGeneric, !utf8.ValidString(value)
	}
	switch {
	case pemPrivateKeyRE.MatchString(value):
		return SecretPrivateKey, true
	case authorizationRE.MatchString(value), containsJWT(value), tokenValueRE.MatchString(value):
		return SecretToken, true
	case assignmentRE.MatchString(value):
		return SecretCredential, true
	default:
		return SecretGeneric, false
	}
}

func (r *RedactionReport) addRedacted(category, reason string) {
	r.RedactedFields++
	r.addHit(category, reason)
}

func (r *RedactionReport) addRejected(category, reason string) {
	r.RejectedFields++
	r.addHit(category, reason)
}

func (r *RedactionReport) addHit(category, reason string) {
	for i := range r.Hits {
		if r.Hits[i].Category == category && r.Hits[i].Reason == reason {
			r.Hits[i].Count++
			return
		}
	}
	r.Hits = append(r.Hits, RedactionHit{Category: category, Reason: reason, Count: 1})
}

func safeCredentialReference(ref string) bool {
	if ref == "" {
		return true
	}
	if !utf8.ValidString(ref) || len(ref) > 512 || containsSensitiveText(ref) || strings.ContainsAny(ref, "\x00\r\n") {
		return false
	}
	for _, prefix := range []string{"env:", "file:"} {
		if strings.HasPrefix(ref, prefix) && strings.TrimSpace(strings.TrimPrefix(ref, prefix)) != "" {
			return true
		}
	}
	return false
}
