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
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// maxRawJSONNestingDepth bounds recursive raw JSON validation and the
	// downstream recursive normalization and canonical rendering phases. The
	// limit leaves stack headroom for the validator's recursive call frames
	// under the runtime's minimum goroutine stack.
	maxRawJSONNestingDepth = 128
)

var (
	jsonMarshalerType     = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType     = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	errorType             = reflect.TypeOf((*error)(nil)).Elem()
	canonicalStringerType = reflect.TypeOf((*fmt.Stringer)(nil)).Elem()
	jsonNumberRE          = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
)

type visit struct {
	typ reflect.Type
	ptr uintptr
}

// CanonicalJSON serializes value with deterministic JSON semantics suitable for stable IDs.
func CanonicalJSON(value any) ([]byte, error) {
	out, err := canonicalJSONNoWrap(value)
	if err != nil {
		return nil, newSafeStructuredError(ErrorStoreSchemaInvalid, "invalid canonical json projection", map[string]any{"reason": err.Error()}, err)
	}
	return out, nil
}

func canonicalJSONNoWrap(value any) ([]byte, error) {
	jsonValue, err := toJSONValue(value)
	if err != nil {
		return nil, err
	}
	return canonicalJSONFromValue(jsonValue)
}

func canonicalJSONFromValue(value any) ([]byte, error) {
	var buf bytes.Buffer
	if err := appendCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SHA256Hex returns a lower-case hexadecimal SHA-256 digest.
func SHA256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

// CanonicalDigest returns SHA256Hex(CanonicalJSON(value)).
func CanonicalDigest(value any) (string, error) {
	canonical, err := CanonicalJSON(value)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canonical), nil
}

// StableID returns <objectType>:<sha256-rfc8785-projection>.
func StableID(objectType string, projection any) (string, error) {
	if err := validateStableIDPrefix(objectType); err != nil {
		return "", err
	}
	digest, err := CanonicalDigest(projection)
	if err != nil {
		return "", err
	}
	return objectType + ":" + digest, nil
}

func validateStableIDPrefix(prefix string) error {
	if prefix == "" {
		return newSafeStructuredError(ErrorStoreSchemaInvalid, "stable id prefix is empty", nil, nil)
	}
	if strings.Contains(prefix, ":") {
		return newSafeStructuredError(ErrorStoreSchemaInvalid, "stable id prefix contains colon", nil, nil)
	}
	if !utf8.ValidString(prefix) {
		return newSafeStructuredError(ErrorStoreSchemaInvalid, "stable id prefix is not utf-8", nil, nil)
	}
	for _, r := range prefix {
		if r < 0x20 || r == 0x7f {
			return newSafeStructuredError(ErrorStoreSchemaInvalid, "stable id prefix contains control character", nil, nil)
		}
	}
	return nil
}

func toJSONValue(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	switch v := value.(type) {
	case json.RawMessage:
		return parseJSONRaw(v)
	case json.Number:
		return normalizeJSONNumber(v)
	}
	return reflectToJSONValue(reflect.ValueOf(value), map[visit]bool{})
}

func parseJSONRaw(data []byte) (any, error) {
	if err := validateJCSRawJSON(data); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid json: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid json: trailing data")
	}
	return normalizeParsedJSONValue(value)
}

type rawJSONValidator struct {
	data   []byte
	offset int
	depth  int
}

func validateJCSRawJSON(data []byte) error {
	validator := rawJSONValidator{data: data}
	validator.skipWhitespace()
	if validator.eof() {
		return fmt.Errorf("invalid json: empty input")
	}
	if err := validator.parseValue(); err != nil {
		return err
	}
	validator.skipWhitespace()
	if !validator.eof() {
		return validator.errorf("trailing data")
	}
	return nil
}

func (v *rawJSONValidator) parseValue() error {
	v.skipWhitespace()
	if v.eof() {
		return v.errorf("unexpected end of input")
	}

	switch b := v.data[v.offset]; b {
	case '{':
		if err := v.ensureContainerDepth(); err != nil {
			return err
		}
		return v.parseObject()
	case '[':
		if err := v.ensureContainerDepth(); err != nil {
			return err
		}
		return v.parseArray()
	case '"':
		_, err := v.parseString()
		return err
	case 't':
		return v.consumeLiteral("true")
	case 'f':
		return v.consumeLiteral("false")
	case 'n':
		return v.consumeLiteral("null")
	case '-':
		return v.parseNumber()
	default:
		if isJSONDigit(b) {
			return v.parseNumber()
		}
		return v.errorf("unexpected byte %q", b)
	}
}

func (v *rawJSONValidator) parseObject() error {
	v.depth++
	defer func() { v.depth-- }()

	v.offset++
	v.skipWhitespace()
	keys := make(map[string]struct{})
	if v.consumeByte('}') {
		return nil
	}

	for {
		v.skipWhitespace()
		if v.eof() || v.data[v.offset] != '"' {
			return v.errorf("expected object key")
		}
		key, err := v.parseString()
		if err != nil {
			return err
		}
		if _, exists := keys[key]; exists {
			return v.errorf("duplicate object key %q", key)
		}
		keys[key] = struct{}{}

		v.skipWhitespace()
		if !v.consumeByte(':') {
			return v.errorf("expected ':' after object key")
		}
		if err := v.parseValue(); err != nil {
			return err
		}

		v.skipWhitespace()
		if v.consumeByte('}') {
			return nil
		}
		if !v.consumeByte(',') {
			return v.errorf("expected ',' or '}' after object value")
		}
	}
}

func (v *rawJSONValidator) parseArray() error {
	v.depth++
	defer func() { v.depth-- }()

	v.offset++
	v.skipWhitespace()
	if v.consumeByte(']') {
		return nil
	}

	for {
		if err := v.parseValue(); err != nil {
			return err
		}
		v.skipWhitespace()
		if v.consumeByte(']') {
			return nil
		}
		if !v.consumeByte(',') {
			return v.errorf("expected ',' or ']' after array value")
		}
	}
}

func (v *rawJSONValidator) ensureContainerDepth() error {
	if v.depth >= maxRawJSONNestingDepth {
		return v.errorf("exceeded max nesting depth %d", maxRawJSONNestingDepth)
	}
	return nil
}

func (v *rawJSONValidator) parseString() (string, error) {
	if !v.consumeByte('"') {
		return "", v.errorf("expected string")
	}
	start := v.offset
	escaped := false
	var builder strings.Builder

	for {
		if v.eof() {
			return "", v.errorf("unterminated string")
		}
		b := v.data[v.offset]
		switch {
		case b == '"':
			rawEnd := v.offset
			v.offset++
			if !escaped {
				return string(v.data[start:rawEnd]), nil
			}
			return builder.String(), nil
		case b == '\\':
			if !escaped {
				builder.Write(v.data[start:v.offset])
				escaped = true
			}
			v.offset++
			r, err := v.parseEscape()
			if err != nil {
				return "", err
			}
			builder.WriteRune(r)
		case b < 0x20:
			return "", v.errorf("unescaped control character in string")
		default:
			r, size := utf8.DecodeRune(v.data[v.offset:])
			if r == utf8.RuneError && size == 1 {
				return "", v.errorf("invalid utf-8 in string")
			}
			if !utf8.ValidRune(r) {
				return "", v.errorf("invalid unicode code point in string")
			}
			if escaped {
				builder.WriteRune(r)
			}
			v.offset += size
		}
	}
}

func (v *rawJSONValidator) parseEscape() (rune, error) {
	if v.eof() {
		return 0, v.errorf("unterminated escape sequence")
	}
	escape := v.data[v.offset]
	v.offset++
	switch escape {
	case '"', '\\', '/':
		return rune(escape), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
		r, err := v.parseHex4()
		if err != nil {
			return 0, err
		}
		if r >= 0xd800 && r <= 0xdbff {
			if v.offset+2 > len(v.data) || v.data[v.offset] != '\\' || v.data[v.offset+1] != 'u' {
				return 0, v.errorf("invalid unicode surrogate pair")
			}
			v.offset += 2
			low, err := v.parseHex4()
			if err != nil {
				return 0, err
			}
			if low < 0xdc00 || low > 0xdfff {
				return 0, v.errorf("invalid unicode surrogate pair")
			}
			return utf16.DecodeRune(rune(r), rune(low)), nil
		}
		if r >= 0xdc00 && r <= 0xdfff {
			return 0, v.errorf("invalid unicode surrogate pair")
		}
		return rune(r), nil
	default:
		return 0, v.errorf("invalid escape sequence")
	}
}

func (v *rawJSONValidator) parseHex4() (uint16, error) {
	if v.offset+4 > len(v.data) {
		return 0, v.errorf("short unicode escape")
	}
	var out uint16
	for i := 0; i < 4; i++ {
		nibble, ok := hexValue(v.data[v.offset+i])
		if !ok {
			return 0, v.errorf("invalid unicode escape")
		}
		out = out<<4 | uint16(nibble)
	}
	v.offset += 4
	return out, nil
}

func (v *rawJSONValidator) parseNumber() error {
	if v.consumeByte('-') && v.eof() {
		return v.errorf("invalid number")
	}

	if v.eof() {
		return v.errorf("invalid number")
	}
	if v.consumeByte('0') {
		if !v.eof() && isJSONDigit(v.data[v.offset]) {
			return v.errorf("invalid number")
		}
	} else if v.offset < len(v.data) && isJSONNonZeroDigit(v.data[v.offset]) {
		v.offset++
		for !v.eof() && isJSONDigit(v.data[v.offset]) {
			v.offset++
		}
	} else {
		return v.errorf("invalid number")
	}

	if !v.eof() && v.data[v.offset] == '.' {
		v.offset++
		if v.eof() || !isJSONDigit(v.data[v.offset]) {
			return v.errorf("invalid number")
		}
		for !v.eof() && isJSONDigit(v.data[v.offset]) {
			v.offset++
		}
	}

	if !v.eof() && (v.data[v.offset] == 'e' || v.data[v.offset] == 'E') {
		v.offset++
		if !v.eof() && (v.data[v.offset] == '+' || v.data[v.offset] == '-') {
			v.offset++
		}
		if v.eof() || !isJSONDigit(v.data[v.offset]) {
			return v.errorf("invalid number")
		}
		for !v.eof() && isJSONDigit(v.data[v.offset]) {
			v.offset++
		}
	}
	return nil
}

func (v *rawJSONValidator) consumeLiteral(literal string) error {
	if len(v.data)-v.offset < len(literal) || string(v.data[v.offset:v.offset+len(literal)]) != literal {
		return v.errorf("invalid literal")
	}
	v.offset += len(literal)
	return nil
}

func (v *rawJSONValidator) consumeByte(b byte) bool {
	if v.eof() || v.data[v.offset] != b {
		return false
	}
	v.offset++
	return true
}

func (v *rawJSONValidator) skipWhitespace() {
	for !v.eof() {
		switch v.data[v.offset] {
		case ' ', '\n', '\r', '\t':
			v.offset++
		default:
			return
		}
	}
}

func (v *rawJSONValidator) eof() bool {
	return v.offset >= len(v.data)
}

func (v *rawJSONValidator) errorf(format string, args ...any) error {
	return fmt.Errorf("invalid json at byte %d: %s", v.offset, fmt.Sprintf(format, args...))
}

func isJSONDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isJSONNonZeroDigit(b byte) bool {
	return b >= '1' && b <= '9'
}

func hexValue(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func normalizeParsedJSONValue(value any) (any, error) {
	switch v := value.(type) {
	case nil, bool, string:
		return v, nil
	case json.Number:
		return normalizeJSONNumber(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			normalized, err := normalizeParsedJSONValue(item)
			if err != nil {
				return nil, err
			}
			out[i] = normalized
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			normalized, err := normalizeParsedJSONValue(item)
			if err != nil {
				return nil, err
			}
			out[key] = normalized
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported parsed json value %T", value)
	}
}

func reflectToJSONValue(v reflect.Value, seen map[visit]bool) (any, error) {
	if !v.IsValid() {
		return nil, nil
	}
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil, nil
		}
		return reflectToJSONValue(v.Elem(), seen)
	}
	if v.CanInterface() {
		if raw, ok := v.Interface().(json.RawMessage); ok {
			return parseJSONRaw(raw)
		}
		if number, ok := v.Interface().(json.Number); ok {
			return normalizeJSONNumber(number)
		}
	}
	if hasCustomJSONEncoding(v) {
		return nil, fmt.Errorf("unsupported custom json value %s", v.Type())
	}

	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil, nil
		}
		mark := visit{typ: v.Type(), ptr: v.Pointer()}
		if seen[mark] {
			return nil, fmt.Errorf("cycle detected at %s", v.Type())
		}
		seen[mark] = true
		out, err := reflectToJSONValue(v.Elem(), seen)
		delete(seen, mark)
		return out, err
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.String:
		s := v.String()
		if !utf8.ValidString(s) {
			return nil, fmt.Errorf("invalid utf-8 string")
		}
		return s, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return jsonNumberFromInt(v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return jsonNumberFromUint(v.Uint())
	case reflect.Float32:
		return jsonNumberFromFloat(v.Float(), 32)
	case reflect.Float64:
		return jsonNumberFromFloat(v.Float(), 64)
	case reflect.Map:
		return mapToJSONValue(v, seen)
	case reflect.Slice:
		if v.IsNil() {
			return nil, nil
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil, fmt.Errorf("raw byte slices are not canonical json values")
		}
		return sliceToJSONValue(v, seen)
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil, fmt.Errorf("raw byte arrays are not canonical json values")
		}
		return sliceToJSONValue(v, seen)
	case reflect.Struct:
		return structToJSONValue(v, seen)
	default:
		return nil, fmt.Errorf("unsupported json value %s", v.Type())
	}
}

func hasCustomJSONEncoding(v reflect.Value) bool {
	if !v.IsValid() || !v.CanInterface() {
		return false
	}
	t := v.Type()
	if t == reflect.TypeOf(json.RawMessage{}) || t == reflect.TypeOf(json.Number("")) {
		return false
	}
	if t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) || t.Implements(errorType) || t.Implements(canonicalStringerType) {
		return true
	}
	if t.Kind() != reflect.Pointer {
		pt := reflect.PointerTo(t)
		if pt.Implements(jsonMarshalerType) || pt.Implements(textMarshalerType) || pt.Implements(errorType) || pt.Implements(canonicalStringerType) {
			return true
		}
	}
	return false
}

func jsonNumberFromInt(i int64) (json.Number, error) {
	return jsonNumberFromFloat(float64(i), 64)
}

func jsonNumberFromUint(u uint64) (json.Number, error) {
	return jsonNumberFromFloat(float64(u), 64)
}

func jsonNumberFromFloat(f float64, bitSize int) (json.Number, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite json number")
	}
	return json.Number(formatECMANumber(f, bitSize)), nil
}

func normalizeJSONNumber(n json.Number) (json.Number, error) {
	s := n.String()
	if !jsonNumberRE.MatchString(s) {
		return "", fmt.Errorf("invalid json number")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		numErr, ok := err.(*strconv.NumError)
		if !ok || numErr.Err != strconv.ErrRange || math.IsInf(f, 0) {
			return "", fmt.Errorf("non-finite json number")
		}
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite json number")
	}
	return json.Number(formatECMANumber(f, 64)), nil
}

func formatECMANumber(f float64, bitSize int) string {
	if f == 0 {
		return "0"
	}
	format := byte('f')
	abs := math.Abs(f)
	if abs < 1e-6 || abs >= 1e21 {
		format = 'e'
	}
	s := strconv.FormatFloat(f, format, -1, bitSize)
	if format == 'e' {
		s = cleanExponent(s)
	}
	return s
}

func cleanExponent(s string) string {
	i := strings.IndexByte(s, 'e')
	if i < 0 {
		i = strings.IndexByte(s, 'E')
	}
	if i < 0 {
		return s
	}
	mantissa := s[:i]
	exp := s[i+1:]
	sign := ""
	if strings.HasPrefix(exp, "+") || strings.HasPrefix(exp, "-") {
		sign = exp[:1]
		exp = exp[1:]
	}
	exp = strings.TrimLeft(exp, "0")
	if exp == "" {
		exp = "0"
	}
	return mantissa + "e" + sign + exp
}

func mapToJSONValue(v reflect.Value, seen map[visit]bool) (any, error) {
	if v.IsNil() {
		return nil, nil
	}
	if v.Type().Key().Kind() != reflect.String {
		return nil, fmt.Errorf("map key %s is not a string", v.Type().Key())
	}
	mark := visit{typ: v.Type(), ptr: v.Pointer()}
	if seen[mark] {
		return nil, fmt.Errorf("cycle detected at %s", v.Type())
	}
	seen[mark] = true
	out := make(map[string]any, v.Len())
	iter := v.MapRange()
	for iter.Next() {
		key := iter.Key().String()
		if !utf8.ValidString(key) {
			return nil, fmt.Errorf("invalid utf-8 object key")
		}
		item, err := reflectToJSONValue(iter.Value(), seen)
		if err != nil {
			delete(seen, mark)
			return nil, err
		}
		out[key] = item
	}
	delete(seen, mark)
	return out, nil
}

func sliceToJSONValue(v reflect.Value, seen map[visit]bool) (any, error) {
	if v.Kind() == reflect.Slice {
		mark := visit{typ: v.Type(), ptr: v.Pointer()}
		if seen[mark] {
			return nil, fmt.Errorf("cycle detected at %s", v.Type())
		}
		seen[mark] = true
		defer delete(seen, mark)
	}
	out := make([]any, v.Len())
	for i := 0; i < v.Len(); i++ {
		item, err := reflectToJSONValue(v.Index(i), seen)
		if err != nil {
			return nil, err
		}
		out[i] = item
	}
	return out, nil
}

func structToJSONValue(v reflect.Value, seen map[visit]bool) (any, error) {
	out := make(map[string]any)
	t := v.Type()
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
			return nil, fmt.Errorf("json string tag option is unsupported")
		}
		fv := v.Field(i)
		if omitEmpty && isEmptyValue(fv) {
			continue
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("duplicate json field %q", name)
		}
		item, err := reflectToJSONValue(fv, seen)
		if err != nil {
			return nil, err
		}
		out[name] = item
	}
	return out, nil
}

func parseJSONTag(field reflect.StructField) (name string, omitEmpty bool, skip bool, unsupportedString bool) {
	name = field.Name
	tag := field.Tag.Get("json")
	if tag == "-" {
		return "", false, true, false
	}
	if tag == "" {
		return name, false, false, false
	}
	parts := strings.Split(tag, ",")
	if parts[0] != "" {
		name = parts[0]
	}
	for _, option := range parts[1:] {
		switch option {
		case "omitempty":
			omitEmpty = true
		case "string":
			unsupportedString = true
		}
	}
	return name, omitEmpty, false, unsupportedString
}

func isEmptyValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}

func appendCanonicalValue(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return appendCanonicalString(buf, v)
	case json.Number:
		if !jsonNumberRE.MatchString(v.String()) {
			return fmt.Errorf("invalid json number")
		}
		buf.WriteString(v.String())
	case map[string]any:
		return appendCanonicalObject(buf, v)
	case []any:
		return appendCanonicalArray(buf, v)
	default:
		converted, err := toJSONValue(v)
		if err != nil {
			return err
		}
		return appendCanonicalValue(buf, converted)
	}
	return nil
}

func appendCanonicalObject(buf *bytes.Buffer, value map[string]any) error {
	keys := make([]string, 0, len(value))
	for key := range value {
		if !utf8.ValidString(key) {
			return fmt.Errorf("invalid utf-8 object key")
		}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })

	buf.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := appendCanonicalString(buf, key); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := appendCanonicalValue(buf, value[key]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func appendCanonicalArray(buf *bytes.Buffer, value []any) error {
	buf.WriteByte('[')
	for i, item := range value {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := appendCanonicalValue(buf, item); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func appendCanonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("invalid utf-8 string")
	}
	const hexChars = "0123456789abcdef"
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			buf.WriteString(`\\`)
		case '"':
			buf.WriteString(`\"`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexChars[byte(r)>>4])
				buf.WriteByte(hexChars[byte(r)&0x0f])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func lessUTF16(a, b string) bool {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	for i := 0; i < len(au) && i < len(bu); i++ {
		if au[i] != bu[i] {
			return au[i] < bu[i]
		}
	}
	return len(au) < len(bu)
}
