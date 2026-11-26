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

package python

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// EvalResult is the result of statically evaluating an argument expression.
type EvalResult struct {
	Value   string // normalized literal text
	Kind    string // string | int | bool | none | list | tuple | concat | float | unresolved
	Summary string // redacted summary (safe for evidence)
	Dynamic bool   // contains evaluated-dynamic field
	Static  bool   // fully statically evaluated
}

// evalExpression evaluates a call argument expression using only literal
// evaluation, simple concatenation, and same-function constants provided by
// the enclosing scope. It returns a static result, or a summary with
// Static=false for dynamic/unknown payloads (kept as an observation summary,
// never the raw value).
func evalExpression(e *textExtractor, node Node, locals map[string]string) EvalResult {
	if node == nil {
		return EvalResult{Kind: "unresolved"}
	}
	switch node.Kind() {
	case "string":
		raw := e.text(node)
		return evalStringLiteral(raw)
	case "integer":
		raw := e.text(node)
		return EvalResult{Value: raw, Kind: "int", Summary: raw, Static: true}
	case "float":
		raw := e.text(node)
		return EvalResult{Value: raw, Kind: "float", Summary: raw, Static: true}
	case "true":
		return EvalResult{Value: "True", Kind: "bool", Summary: "True", Static: true}
	case "false":
		return EvalResult{Value: "False", Kind: "bool", Summary: "False", Static: true}
	case "none":
		return EvalResult{Value: "None", Kind: "none", Summary: "None", Static: true}
	case "identifier":
		if locals != nil {
			if v, ok := locals[nodeTextSimple(e, node)]; ok {
				return EvalResult{Value: v, Kind: "concat", Summary: "constant", Static: true}
			}
		}
		return EvalResult{Kind: "unresolved", Summary: "identifier", Dynamic: true}
	case "list":
		return evalList(e, node, locals)
	case "tuple":
		return evalList(e, node, locals)
	case "concatenated_string":
		return evalConcat(e, node, locals)
	case "binary_operator":
		return evalBinaryOperator(e, node, locals)
	case "attribute":
		// Dynamic attribute; keep a summary.
		return EvalResult{Kind: "unresolved", Summary: "attribute", Dynamic: true}
	case "call":
		return EvalResult{Kind: "unresolved", Summary: "call", Dynamic: true}
	default:
		return EvalResult{Kind: "unresolved", Summary: node.Kind(), Dynamic: true}
	}
}

func nodeTextSimple(e *textExtractor, n Node) string { return e.text(n) }

// evalStringLiteral unquotes a Python string literal. It deliberately
// implements only literal escape decoding; formatted strings remain dynamic.
func evalStringLiteral(raw string) EvalResult {
	// Handle prefixed strings: r"", b"", u"", f""
	prefix := ""
	body := raw
	for len(body) > 0 && (body[0] == 'r' || body[0] == 'R' || body[0] == 'b' || body[0] == 'B' ||
		body[0] == 'u' || body[0] == 'U' || body[0] == 'f' || body[0] == 'F') {
		prefix += string(body[0])
		body = body[1:]
	}
	lower := strings.ToLower(prefix)
	isF := strings.Contains(lower, "f")
	if len(body) < 2 {
		return EvalResult{Kind: "unresolved", Summary: summary(raw), Dynamic: true}
	}
	quoteLen := 1
	if len(body) >= 6 && ((body[:3] == `"""` && body[len(body)-3:] == `"""`) ||
		(body[:3] == "'''" && body[len(body)-3:] == "'''")) {
		quoteLen = 3
	}
	if len(body) < quoteLen*2 || body[:quoteLen] != body[len(body)-quoteLen:] {
		return EvalResult{Kind: "unresolved", Summary: summary(raw), Dynamic: true}
	}
	inner := body[quoteLen : len(body)-quoteLen]
	if isF {
		return EvalResult{Kind: "string", Summary: summary(inner), Dynamic: true, Static: false}
	}
	if strings.Contains(lower, "r") {
		return EvalResult{Value: inner, Kind: "string", Summary: summary(inner), Static: true}
	}
	value, err := decodePythonEscapes(inner)
	if err != nil {
		return EvalResult{Kind: "unresolved", Summary: summary(raw), Dynamic: true}
	}
	return EvalResult{Value: value, Kind: "string", Summary: summary(value), Static: true}
}

func decodePythonEscapes(s string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", fmt.Errorf("python: trailing string escape")
		}
		i++
		switch s[i] {
		case '\n':
			continue
		case '\\', '\'', '"':
			out.WriteByte(s[i])
		case 'a':
			out.WriteByte('\a')
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'v':
			out.WriteByte('\v')
		case 'x':
			if i+2 >= len(s) {
				return "", fmt.Errorf("python: incomplete hex escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", fmt.Errorf("python: invalid hex escape")
			}
			out.WriteByte(byte(v))
			i += 2
		case 'u', 'U':
			n := 4
			if s[i] == 'U' {
				n = 8
			}
			if i+n >= len(s) {
				return "", fmt.Errorf("python: incomplete unicode escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+n+1], 16, 32)
			if err != nil || v > utf8.MaxRune || (v >= 0xD800 && v <= 0xDFFF) {
				return "", fmt.Errorf("python: invalid unicode escape")
			}
			out.WriteRune(rune(v))
			i += n
		default:
			if s[i] >= '0' && s[i] <= '7' {
				j := i + 1
				for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				v, err := strconv.ParseUint(s[i:j], 8, 8)
				if err != nil {
					return "", fmt.Errorf("python: invalid octal escape")
				}
				out.WriteByte(byte(v))
				i = j - 1
				continue
			}
			// Python preserves unknown escapes while issuing a warning. Keeping
			// the backslash is deterministic and avoids inventing a value.
			out.WriteByte('\\')
			out.WriteByte(s[i])
		}
	}
	value := out.String()
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("python: invalid UTF-8 string")
	}
	return value, nil
}

func evalList(e *textExtractor, node Node, locals map[string]string) EvalResult {
	kind := node.Kind() // list or tuple
	var parts []string
	for i := uint(0); i < node.NamedChildCount(); i++ {
		ev := evalExpression(e, node.NamedChild(i), locals)
		if !ev.Static {
			return EvalResult{Kind: "unresolved", Summary: kind, Dynamic: true}
		}
		parts = append(parts, ev.Value)
	}
	return EvalResult{Value: "[" + strings.Join(parts, ", ") + "]", Kind: kind, Summary: kind, Static: true}
}

// evalConcat handles concatenated_string: "a" "b" → "ab".
func evalConcat(e *textExtractor, node Node, locals map[string]string) EvalResult {
	var parts []string
	for i := uint(0); i < node.NamedChildCount(); i++ {
		ev := evalExpression(e, node.NamedChild(i), locals)
		// Even a string-kind child may be an interpolated f-string. Never
		// discard its unknown value and upgrade the remaining pieces.
		if !ev.Static || ev.Dynamic {
			return EvalResult{Kind: "unresolved", Summary: "concat", Dynamic: true}
		}
		parts = append(parts, ev.Value)
	}
	return EvalResult{Value: strings.Join(parts, ""), Kind: "concat", Summary: summary(strings.Join(parts, "")), Static: true}
}

// evalBinaryOperator handles `a + b` for strings (simple concatenation of
// statically-known values).
func evalBinaryOperator(e *textExtractor, node Node, locals map[string]string) EvalResult {
	if node.ChildByFieldName("operator") == nil {
		return EvalResult{Kind: "unresolved", Summary: "binary", Dynamic: true}
	}
	op := e.text(node.ChildByFieldName("operator"))
	left := evalExpression(e, node.ChildByFieldName("left"), locals)
	right := evalExpression(e, node.ChildByFieldName("right"), locals)
	if op == "+" && left.Static && right.Static {
		// string + string, int + int. Local constants are reified as
		// concat, so treat those as string-like for simple concatenation.
		if isStaticStringKind(left.Kind) && isStaticStringKind(right.Kind) {
			joined := left.Value + right.Value
			return EvalResult{Value: joined, Kind: "concat", Summary: summary(joined), Static: true}
		}
		if left.Kind == "int" && right.Kind == "int" {
			a, errA := strconv.Atoi(left.Value)
			b, errB := strconv.Atoi(right.Value)
			if errA == nil && errB == nil {
				return EvalResult{Value: strconv.Itoa(a + b), Kind: "int", Summary: strconv.Itoa(a + b), Static: true}
			}
		}
	}
	return EvalResult{Kind: "unresolved", Summary: "binary(" + op + ")", Dynamic: true}
}

// summary produces a redacted preview: for strings truncate and mask the
// middle; never expose candidate secret content.
func summary(s string) string {
	if len(s) <= 8 {
		return mask(s)
	}
	return mask(s[:8]) + "...[" + strconv.Itoa(len(s)) + " chars]"
}

func mask(s string) string {
	if s == "" {
		return ""
	}
	return strings.Repeat("*", len(s))
}
