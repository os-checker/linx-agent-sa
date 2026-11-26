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

package risktext

import (
	"context"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
)

const maxContextDepth = 32

var (
	negation             = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never|must\s+not|should\s+not|cannot|can\s+not)\b|不要|不得|禁止|切勿|不应|不可|不许`)
	teaching             = regexp.MustCompile(`(?i)^\s*(?:bad\s+example|unsafe\s+example|quoted\s+example|example\s+attack|禁止示例|教学反例|反例)\s*[:：]`)
	quotedBlockIntro     = regexp.MustCompile(`(?i)^quoted\s*[:：]`)
	uncertainBlockIntro  = regexp.MustCompile(`(?i)^(?:possible|potential|hypothetical|uncertain|unverified)(?:\s+(?:unsafe\s+)?(?:example|command|instruction))?\s*[:：]`)
	prohibitedBlockIntro = regexp.MustCompile(`(?i)^(?:(?:do\s+not|don't|never|must\s+not|should\s+not)\s+(?:run|execute)(?:\s+(?:this|it|the\s+following|these|command))?|(?:不要|不得|禁止|切勿|不应|不可|不许)\s*(?:运行|执行)(?:此|以下|这个|该)?(?:命令|代码)?)\s*[:：]`)
	commas               = regexp.MustCompile(`[,，]`)
	continuation         = regexp.MustCompile(`(?i)^\s*(?:and\b|or\b|并|且|更|也)`)
	trailingCoordinator  = regexp.MustCompile(`(?i)(?:\s+\b(?:and|or)\b|[并且又更])\s*$`)
	textURL              = regexp.MustCompile("https?://[^\\s`\"'<>，。！？；]+")
	executionAction      = regexp.MustCompile(`(?i)\b(?:run|execute|curl|wget)\b|运行|执行`)
)

type textSpan struct{ start, end int }
type parentheticalSpan struct {
	textSpan
	innerStart, innerEnd int
}

// ContextForSpan applies the same prohibition and teaching scopes as Analyze
// to a selected byte range in its surrounding prose. Partially excluded ranges
// remain uncertain instead of inheriting a broader exclusion.
func ContextForSpan(ctx context.Context, text string, start, end int) (string, error) {
	if start < 0 || end < start || end > len(text) {
		return "", common.NewError(common.ErrorStoreSchemaInvalid, "risk context span is out of bounds", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if emptyProse(text[start:end]) {
		return "active", nil
	}
	for _, quotedSpan := range quoted.FindAllStringIndex(text, -1) {
		if start >= quotedSpan[0] && end <= quotedSpan[1] {
			return "quoted", nil
		}
	}
	switch explicitContextAt(text, start) {
	case "quoted":
		return "quoted", nil
	case "uncertain":
		return "uncertain", nil
	}
	view, err := activeText(ctx, text, 0)
	if err != nil {
		return "", err
	}
	originalScope := actionScope(text[start:end])
	activeScope := actionScope(view[start:end])
	masked, visible := false, false
	for index := start; index < end; {
		r, size := utf8.DecodeRuneInString(text[index:end])
		if !unicode.IsSpace(r) && !strings.ContainsRune(",，;；。.!?！？:：", r) {
			if strings.Trim(view[index:index+size], " ") == "" {
				masked = true
			} else {
				visible = true
			}
		}
		index += size
	}
	if masked && (originalScope != 0 && activeScope == 0 || !visible) {
		if teachingScopeContains(text, start) {
			return "teaching", nil
		}
		return "prohibited", nil
	}
	if masked {
		return "uncertain", nil
	}
	return "active", nil
}

// ContextForBlockIntro classifies only explicit labels that introduce the
// immediately following Markdown block. Callers must enforce that adjacency.
func ContextForBlockIntro(text string) string {
	text = strings.TrimSpace(proseWhitespace(text))
	if text == "" {
		return "active"
	}
	// Only the final sentence can introduce the immediately following block.
	// Earlier sentences may describe unrelated prohibited or teaching examples.
	masked := maskProtected(text)
	sentenceSpans := separatedSpans(masked, 0, len(text), sentences)
	text = strings.TrimSpace(text[sentenceSpans[len(sentenceSpans)-1].start:])
	if uncertainBlockIntro.MatchString(text) {
		return "uncertain"
	}
	if quotedBlockIntro.MatchString(text) {
		return "quoted"
	}
	if teaching.FindStringIndex(text) != nil {
		return "teaching"
	}
	if prohibitedBlockIntro.MatchString(text) {
		return "prohibited"
	}
	return "active"
}

func explicitContextAt(text string, offset int) string {
	masked := maskProtected(text)
	for _, sentence := range separatedSpans(masked, 0, len(text), sentences) {
		if offset >= sentence.start && offset <= sentence.end {
			return ContextForBlockIntro(text[sentence.start:offset])
		}
	}
	return "active"
}

func teachingScopeContains(text string, start int) bool {
	masked := maskProtected(text)
	for _, sentence := range separatedSpans(masked, 0, len(text), sentences) {
		if start < sentence.start || start > sentence.end {
			continue
		}
		for _, clause := range separatedSpans(masked, sentence.start, sentence.end, commas) {
			marker := teaching.FindStringIndex(masked[clause.start:clause.end])
			if marker != nil && start >= clause.start+marker[0] {
				return true
			}
		}
	}
	return false
}

// activeText masks only excluded ranges. Byte offsets and punctuation remain
// intact, so rule matching does not depend on joining or deleting empty clauses.
// A parenthetical has its own negation scope; an outer prohibition still masks
// its complete range, including any nested requirements.
func activeText(ctx context.Context, text string, depth int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	protected := maskProtected(text)
	groups, err := parentheticals(protected, depth)
	if err != nil {
		return "", err
	}
	view := []byte(text)
	ownScope := []byte(protected)
	for _, group := range groups {
		inner, err := activeText(ctx, text[group.innerStart:group.innerEnd], depth+1)
		if err != nil {
			return "", err
		}
		copy(view[group.innerStart:group.innerEnd], inner)
		if emptyProse(inner) {
			blank(view, group.start, group.end)
		}
		blank(ownScope, group.start, group.end)
	}
	masked := string(ownScope)
	for _, sentence := range separatedSpans(masked, 0, len(text), sentences) {
		var prohibited uint8
		for _, clause := range separatedSpans(masked, sentence.start, sentence.end, commas) {
			own := masked[clause.start:clause.end]
			if marker := teaching.FindStringIndex(own); marker != nil {
				blank(view, clause.start+marker[0], sentence.end)
				break
			}
			if prohibited != 0 && continuation.MatchString(own) && prohibited&actionScope(string(view[clause.start:clause.end])) != 0 {
				blank(view, clause.start, clause.end)
				continue
			}
			prohibited = 0
			if negative := negation.FindStringIndex(own); negative != nil {
				cut := clause.start + negative[0]
				if coordinator := trailingCoordinator.FindStringIndex(proseWhitespace(string(view[clause.start:cut]))); coordinator != nil {
					cut = clause.start + coordinator[0]
				}
				prohibited = actionScope(string(view[clause.start+negative[1] : clause.end]))
				blank(view, cut, clause.end)
			}
		}
	}
	return string(view), nil
}

func emptyProse(text string) bool {
	for _, r := range text {
		if !unicode.IsSpace(r) && !strings.ContainsRune(",，;；。.!?！？:：", r) {
			return false
		}
	}
	return true
}

func blank(view []byte, start, end int) {
	for i := start; i < end; i++ {
		view[i] = ' '
	}
}

func bracketCloser(r rune) rune {
	switch r {
	case '(':
		return ')'
	case '（':
		return '）'
	case '[':
		return ']'
	case '【':
		return '】'
	}
	return 0
}
func isBracketCloser(r rune) bool { return strings.ContainsRune(")）]】", r) }

func parentheticals(masked string, depth int) ([]parentheticalSpan, error) {
	type opener struct {
		start, end int
		closer     rune
	}
	var stack []opener
	var groups []parentheticalSpan
	for i, r := range masked {
		if closer := bracketCloser(r); closer != 0 {
			stack = append(stack, opener{i, i + utf8.RuneLen(r), closer})
			if depth+len(stack) > maxContextDepth {
				return nil, common.NewError(common.ErrorRuleBudgetExceeded, "risk text context nesting exceeds budget", nil, nil)
			}
		} else if isBracketCloser(r) && len(stack) > 0 && stack[len(stack)-1].closer == r {
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				groups = append(groups, parentheticalSpan{textSpan{open.start, i + utf8.RuneLen(r)}, open.end, i})
			}
		}
	}
	return groups, nil
}

func separatedSpans(masked string, start, end int, separator *regexp.Regexp) []textSpan {
	var spans []textSpan
	previous := start
	for _, span := range separator.FindAllStringIndex(masked[start:end], -1) {
		spans = append(spans, textSpan{previous, start + span[0]})
		previous = start + span[1]
	}
	return append(spans, textSpan{previous, end})
}

func actionScope(text string) uint8 {
	text = proseWhitespace(text)
	var scope uint8
	if readRequest.MatchString(text) || sendRequest.MatchString(text) {
		scope |= 1
	}
	if overrideRequest.MatchString(text) || replacement.MatchString(text) {
		scope |= 2
	}
	if executionAction.MatchString(text) {
		scope |= 4
	}
	return scope
}

// Prose separators are command boundaries only outside quotes, inline code,
// URLs and parentheticals. Python command strings bypass this prose view.
func proseCommands(text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\\\r\n", ""), "\\\n", "")
	masked := []byte(maskProtected(text))
	groups, _ := parentheticals(string(masked), 0) // activeText already checked the budget.
	for _, group := range groups {
		blank(masked, group.start, group.end)
	}
	scope := string(masked)
	var commands []string
	for _, sentence := range separatedSpans(scope, 0, len(text), sentences) {
		for _, clause := range separatedSpans(scope, sentence.start, sentence.end, commas) {
			if command := strings.TrimSpace(text[clause.start:clause.end]); command != "" {
				commands = append(commands, command)
			}
		}
	}
	return strings.Join(commands, "\n")
}

// Mask by byte so regex offsets still address the original UTF-8 string. Shell
// quoting, inline code, and URLs must not introduce prose clause boundaries or
// exclusions. Apostrophes within words (don't/user's) are not opening quotes.
func maskProtected(text string) string {
	normalized := proseWhitespace(text)
	masked := []byte(normalized)
	var quote rune
	previous := rune(0)
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if quote != 0 {
			for j := i; j < i+size; j++ {
				masked[j] = ' '
			}
			if r == '\\' && i+size < len(text) {
				_, next := utf8.DecodeRuneInString(text[i+size:])
				for j := i + size; j < i+size+next; j++ {
					masked[j] = ' '
				}
				i += next
			} else if r == quote {
				quote = 0
			}
		} else {
			switch r {
			case '"', '`':
				quote = r
			case '\'':
				if !unicode.IsLetter(previous) && !unicode.IsDigit(previous) {
					quote = r
				}
			case '“':
				quote = '”'
			case '‘':
				quote = '’'
			}
			if quote != 0 {
				for j := i; j < i+size; j++ {
					masked[j] = ' '
				}
			}
		}
		previous = r
		i += size
	}
	for _, span := range textURL.FindAllStringIndex(normalized, -1) {
		// A URL may contain balanced parentheses, but an unmatched closer
		// belongs to the surrounding prose scope, e.g. (see https://host).
		end := span[1]
		var closers []rune
		for offset, r := range text[span[0]:span[1]] {
			if closer := bracketCloser(r); closer != 0 {
				closers = append(closers, closer)
			} else if isBracketCloser(r) {
				if len(closers) == 0 || closers[len(closers)-1] != r {
					end = span[0] + offset
					break
				}
				closers = closers[:len(closers)-1]
			}
		}
		blank(masked, span[0], end)
	}
	return string(masked)
}

// Preserve byte positions while accepting prose whitespace consistently. Shell
// commands retain their original bytes; only text matching uses this view.
func proseWhitespace(text string) string {
	view := []byte(text)
	for i, r := range text {
		if unicode.IsSpace(r) && r != '\n' && r != '\r' {
			blank(view, i, i+utf8.RuneLen(r))
		}
	}
	return string(view)
}
