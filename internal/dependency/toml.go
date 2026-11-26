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

package dependency

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// minimalTOML parses a restricted TOML subset sufficient for the dependency analysis
// manifest formats: pyproject.toml (PEP 621 + Poetry), poetry.lock and
// uv.lock. It intentionally rejects constructs the dependency analysis scorers do not need
// (dates, floats and literal control characters). Unsupported or malformed
// manifests return an error; the caller preserves the existing failure policy.
//
// Supported constructs:
//   - comments (# to end of line, outside strings)
//   - key = value with basic/literal strings, including triple-quoted values,
//     integers, booleans
//   - arrays and inline tables, including nested containers
//   - table headers [a.b] (dotted path) and array-of-tables [[a.b]]
//
// The returned value is a map[string]any tree: tables are map[string]any,
// arrays-of-tables are []any, scalar values are string/int64/bool, nested
// inline tables are map[string]any.
//
// The reader has no third-party TOML runtime dependency.
func minimalTOML(data []byte) (map[string]any, error) {
	root := map[string]any{}
	cur := root
	declaredTables := map[string]bool{}
	declaredArrayTables := map[string]bool{}
	// Assemble complete statements while preserving physical source positions.
	lines, err := joinContinuations(strings.Split(string(data), "\n"))
	if err != nil {
		return nil, err
	}
	for _, statement := range lines {
		line := statement.Text
		if line == "" {
			continue
		}
		// Table headers / array-of-tables.
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			path, keyErr := parseTOMLKeyPath(strings.TrimSpace(line[2 : len(line)-2]))
			if keyErr != nil {
				return nil, fmt.Errorf("toml line %d: %w", statement.Line, keyErr)
			}
			pathKey := tomlDeclarationKey(root, path)
			if declaredTables[pathKey] {
				return nil, fmt.Errorf("toml line %d: array-of-tables %q conflicts with table", statement.Line, strings.Join(path, "."))
			}
			cur, err = descendArrayOfTable(root, path)
			if err != nil {
				return nil, fmt.Errorf("toml line %d: %w", statement.Line, err)
			}
			declaredArrayTables[pathKey] = true
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			path, keyErr := parseTOMLKeyPath(strings.TrimSpace(line[1 : len(line)-1]))
			if keyErr != nil {
				return nil, fmt.Errorf("toml line %d: %w", statement.Line, keyErr)
			}
			pathKey := tomlDeclarationKey(root, path)
			if declaredTables[pathKey] {
				return nil, fmt.Errorf("toml line %d: duplicate table %q", statement.Line, strings.Join(path, "."))
			}
			if declaredArrayTables[pathKey] {
				return nil, fmt.Errorf("toml line %d: table %q conflicts with array-of-tables", statement.Line, strings.Join(path, "."))
			}
			declaredTables[pathKey] = true
			cur, err = descendTable(root, path)
			if err != nil {
				return nil, fmt.Errorf("toml line %d: %w", statement.Line, err)
			}
			continue
		}
		// key = value
		eq := indexOutsideString(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("toml line %d: expected key = value", statement.Line)
		}
		keyText := strings.TrimSpace(line[:eq])
		valText := strings.TrimSpace(line[eq+1:])
		path, keyErr := parseTOMLKeyPath(keyText)
		if keyErr != nil {
			return nil, fmt.Errorf("toml line %d: %w", statement.Line, keyErr)
		}
		val, err := parseTOMLValue(valText)
		if err != nil {
			return nil, fmt.Errorf("toml line %d: %w", statement.Line, err)
		}
		if len(path) == 1 {
			key := path[0]
			if _, exists := cur[key]; exists {
				return nil, fmt.Errorf("toml line %d: duplicate key %q", statement.Line, key)
			}
			cur[key] = val
			continue
		}
		// dotted key within current table: create intermediate tables.
		node := cur
		for _, part := range path[:len(path)-1] {
			child, ok := node[part].(map[string]any)
			if !ok {
				newChild := map[string]any{}
				if _, exists := node[part]; exists {
					return nil, fmt.Errorf("toml line %d: key %q conflicts", statement.Line, part)
				}
				node[part] = newChild
				child = newChild
			}
			node = child
		}
		leaf := path[len(path)-1]
		if _, exists := node[leaf]; exists {
			return nil, fmt.Errorf("toml line %d: duplicate key %q", statement.Line, leaf)
		}
		node[leaf] = val
	}
	return root, nil
}

// tomlDeclarationKey distinguishes child declarations of each array element.
// The textual path alone would conflate [package.optional-dependencies] in
// separate [[package]] elements. Indices are parser-local, never persisted.
func tomlDeclarationKey(root map[string]any, path []string) string {
	node := root
	var key strings.Builder
	for i, part := range path {
		key.WriteString(strconv.Quote(part))
		key.WriteByte('/')
		if i == len(path)-1 {
			break
		}
		switch child := node[part].(type) {
		case map[string]any:
			node = child
		case []any:
			if len(child) == 0 {
				node = nil
				continue
			}
			fmt.Fprintf(&key, "[%d]/", len(child)-1)
			node, _ = child[len(child)-1].(map[string]any)
		default:
			node = nil
		}
	}
	return key.String()
}

// tomlStatement retains the physical start line after joining a value.
type tomlStatement struct {
	Text string
	Line int
}

// joinContinuations removes comments outside strings and assembles complete
// statements. Quoted values are copied verbatim, including their newlines.
func joinContinuations(lines []string) ([]tomlStatement, error) {
	source := strings.Join(lines, "\n")
	var out []tomlStatement
	var value strings.Builder
	var brackets []byte
	line, start := 1, 0
	emit := func() {
		if text := strings.TrimSpace(value.String()); text != "" {
			out = append(out, tomlStatement{Text: text, Line: start})
		}
		value.Reset()
		start = 0
	}
	for i := 0; i < len(source); {
		c := source[i]
		if c == '#' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\n' {
			if len(brackets) == 0 {
				emit()
			} else {
				value.WriteByte(c)
			}
			line++
			i++
			continue
		}
		if start == 0 && c != ' ' && c != '\t' && c != '\r' {
			start = line
		}
		if c == '"' || c == '\'' {
			end, err := tomlQuotedEnd(source, i)
			if err != nil {
				return nil, fmt.Errorf("toml line %d: %w", start, err)
			}
			token := source[i:end]
			value.WriteString(token)
			line += strings.Count(token, "\n")
			i = end
			continue
		}
		switch c {
		case '[', '{':
			brackets = append(brackets, c)
		case ']', '}':
			if len(brackets) == 0 || (c == ']' && brackets[len(brackets)-1] != '[') || (c == '}' && brackets[len(brackets)-1] != '{') {
				return nil, fmt.Errorf("toml line %d: mismatched closing bracket", line)
			}
			brackets = brackets[:len(brackets)-1]
		}
		value.WriteByte(c)
		i++
	}
	if len(brackets) != 0 {
		return nil, fmt.Errorf("toml line %d: unterminated multi-line TOML value", start)
	}
	emit()
	return out, nil
}

// tomlQuotedEnd finds one complete quoted token without interpreting its
// contents. It is shared by statement, key and container tokenization.
func tomlQuotedEnd(s string, start int) (int, error) {
	q := s[start]
	width := 1
	if len(s)-start >= 3 && s[start+1] == q && s[start+2] == q {
		width = 3
	}
	for i := start + width; i < len(s); {
		c := s[i]
		if q == '"' && c == '\\' {
			if i+1 >= len(s) {
				break
			}
			if width == 1 && (s[i+1] == '\n' || s[i+1] == '\r') {
				return 0, fmt.Errorf("newline in single-line string")
			}
			i += 2
			continue
		}
		if c == q {
			if width == 1 {
				return i + 1, nil
			}
			end := i
			for end < len(s) && s[end] == q {
				end++
			}
			count := end - i
			if count >= 3 {
				if count > 5 {
					return 0, fmt.Errorf("too many closing string quotes")
				}
				return end, nil
			}
			i = end
			continue
		}
		if width == 1 && (c == '\n' || c == '\r') {
			return 0, fmt.Errorf("newline in single-line string")
		}
		i++
	}
	return 0, fmt.Errorf("unterminated string")
}

// descendTable navigates/creates the map chain [a][b]; returns the leaf map.
func descendTable(root map[string]any, path []string) (map[string]any, error) {
	node := root
	for i, p := range path {
		value, exists := node[p]
		if !exists {
			child := map[string]any{}
			node[p] = child
			node = child
			continue
		}
		if child, ok := value.(map[string]any); ok {
			node = child
			continue
		}
		if elements, ok := value.([]any); ok {
			if len(elements) == 0 {
				return nil, fmt.Errorf("table %q has no array element", p)
			}
			child, ok := elements[len(elements)-1].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("table %q has invalid array element", p)
			}
			// A table header may address a child table of the most recent
			// array-of-tables element (for example [package.source]).
			if i == len(path)-1 {
				return nil, fmt.Errorf("table %q conflicts with array-of-tables", strings.Join(path, "."))
			}
			node = child
			continue
		}
		return nil, fmt.Errorf("table %q conflicts with existing value", p)
	}
	return node, nil
}

// descendArrayOfTable navigates [[a][b]]; each [[..]] header pushes a NEW
// element map into the array.
func descendArrayOfTable(root map[string]any, path []string) (map[string]any, error) {
	node := root
	for i, p := range path {
		last := i == len(path)-1
		r, ok := node[p]
		if !ok {
			if !last {
				newChild := map[string]any{}
				node[p] = newChild
				node = newChild
				continue
			}
			arr := []any{map[string]any{}}
			node[p] = arr
			return arr[0].(map[string]any), nil
		}
		if last {
			arr, ok := r.([]any)
			if !ok {
				if m, ok := r.(map[string]any); ok {
					// convert previous table to array-of-tables
					node[p] = []any{m, map[string]any{}}
					arr = node[p].([]any)
					return arr[len(arr)-1].(map[string]any), nil
				}
				return nil, fmt.Errorf("[[%s]] conflicts with existing value", strings.Join(path, "."))
			}
			// push a new element into the existing array
			el := map[string]any{}
			arr = append(arr, el)
			node[p] = arr
			return el, nil
		}
		switch rr := r.(type) {
		case map[string]any:
			node = rr
		case []any:
			if len(rr) == 0 {
				return nil, fmt.Errorf("empty array in path %q", p)
			}
			node = rr[len(rr)-1].(map[string]any)
		default:
			return nil, fmt.Errorf("path %q conflicts", p)
		}
	}
	return node, nil
}

// indexOutsideString returns an offset outside any quoted token.
func indexOutsideString(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\'' {
			end, err := tomlQuotedEnd(s, i)
			if err != nil {
				return -1
			}
			i = end - 1
			continue
		}
		if s[i] == b {
			return i
		}
	}
	return -1
}

// parseTOMLValue parses one complete value, including multi-line strings.
func parseTOMLValue(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty value")
	}
	switch s[0] {
	case '"', '\'':
		return parseTOMLString(s)
	case '[':
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("unterminated array")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []any{}, nil
		}
		items := splitTopLevel(inner, ',')
		arr := make([]any, 0, len(items))
		for _, it := range items {
			it = strings.TrimSpace(it)
			if it == "" {
				// trailing comma in array is legal TOML
				continue
			}
			v, err := parseTOMLValue(it)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case '{':
		if !strings.HasSuffix(s, "}") {
			return nil, fmt.Errorf("unterminated inline table")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		m := map[string]any{}
		if inner == "" {
			return m, nil
		}
		for _, pair := range splitTopLevel(inner, ',') {
			eq := indexOutsideString(pair, '=')
			if eq < 0 {
				return nil, fmt.Errorf("malformed inline table entry %q", pair)
			}
			keyPath, keyErr := parseTOMLKeyPath(strings.TrimSpace(pair[:eq]))
			if keyErr != nil || len(keyPath) != 1 {
				if keyErr != nil {
					return nil, fmt.Errorf("bad inline table key %q: %w", pair[:eq], keyErr)
				}
				return nil, fmt.Errorf("inline table key must be a single key %q", pair[:eq])
			}
			v, err := parseTOMLValue(pair[eq+1:])
			if err != nil {
				return nil, err
			}
			k := keyPath[0]
			if _, exists := m[k]; exists {
				return nil, fmt.Errorf("duplicate inline table key %q", k)
			}
			m[k] = v
		}
		return m, nil
	default:
		// integer (try first: strconv.ParseBool accepts "1"/"0") then boolean
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
		if strings.EqualFold(s, "true") {
			return true, nil
		}
		if strings.EqualFold(s, "false") {
			return false, nil
		}
		return nil, fmt.Errorf("unsupported value %q", s)
	}
}

// splitTopLevel skips separators inside strings and nested containers.
func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\'' {
			end, err := tomlQuotedEnd(s, i)
			if err != nil {
				return []string{s}
			}
			i = end - 1
			continue
		}
		switch s[i] {
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		default:
			if s[i] == sep && depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// parseTOMLString decodes exactly one basic or literal string. Triple-quoted
// values preserve newlines; only basic strings interpret escapes.
func parseTOMLString(s string) (string, error) {
	if len(s) == 0 || (s[0] != '"' && s[0] != '\'') {
		return "", fmt.Errorf("expected string")
	}
	end, err := tomlQuotedEnd(s, 0)
	if err != nil {
		return "", err
	}
	if end != len(s) {
		return "", fmt.Errorf("trailing content after string")
	}
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("string contains invalid UTF-8")
	}
	q := s[0]
	width := 1
	if len(s) >= 3 && s[1] == q && s[2] == q {
		width = 3
	}
	body := s[width : len(s)-width]
	if width == 3 {
		body = strings.TrimPrefix(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	}
	var out strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c < 0x20 && c != '\t' && !(width == 3 && c == '\n') || c == 0x7f {
			return "", fmt.Errorf("string contains control character")
		}
		if q != '"' || c != '\\' {
			out.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", fmt.Errorf("trailing escape")
		}
		if width == 3 {
			j := i
			for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
				j++
			}
			if j < len(body) && body[j] == '\n' {
				for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n') {
					j++
				}
				i = j - 1
				continue
			}
		}
		switch body[i] {
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 't':
			out.WriteByte('\t')
		case 'r':
			out.WriteByte('\r')
		case '\\', '"':
			out.WriteByte(body[i])
		case 'u', 'U':
			digits := 4
			if body[i] == 'U' {
				digits = 8
			}
			if len(body)-i-1 < digits {
				return "", fmt.Errorf("incomplete Unicode escape")
			}
			raw := body[i+1 : i+1+digits]
			for _, c := range raw {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
					return "", fmt.Errorf("invalid Unicode escape")
				}
			}
			n, err := strconv.ParseUint(raw, 16, 32)
			if err != nil || n > utf8.MaxRune || n >= 0xd800 && n <= 0xdfff {
				return "", fmt.Errorf("invalid Unicode scalar")
			}
			out.WriteRune(rune(n))
			i += digits
		default:
			return "", fmt.Errorf("unsupported escape \\%c", body[i])
		}
	}
	return out.String(), nil
}

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// parseTOMLKeyPath parses dotted TOML keys while honoring quoted key
// components. Bare keys are restricted to the TOML ASCII key grammar; quoted
// keys use the same string decoder as values.
func parseTOMLKeyPath(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty TOML key")
	}
	parts := splitTopLevel(raw, '.')
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty TOML key component")
		}
		var key string
		if part[0] == '"' || part[0] == '\'' {
			if strings.HasPrefix(part, `"""`) || strings.HasPrefix(part, "'''") {
				return nil, fmt.Errorf("multi-line strings are not allowed in keys")
			}
			var err error
			key, err = parseTOMLString(part)
			if err != nil {
				return nil, err
			}
		} else {
			if !validKey(part) {
				return nil, fmt.Errorf("invalid TOML key %q", part)
			}
			key = part
		}
		if key == "" {
			return nil, fmt.Errorf("empty TOML key component")
		}
		out = append(out, key)
	}
	return out, nil
}
