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

package skill

import (
	"bytes"
	"strings"
)

type hiddenText struct {
	span    span
	text    []byte
	context string
}

type htmlElement struct {
	name         string
	hiddenRoot   bool
	context      string
	openStart    int
	contentStart int
}

func extractHiddenHTML(source []byte, codeRanges []span, file fileRecord, hiddenLimit int, budget *parseWorkBudget) ([]hiddenText, []span, []issue, error) {
	hidden := []hiddenText{}
	ranges := []span{}
	stack := []htmlElement{}
	stackPositions := map[string][]int{}
	hiddenRoots := 0
	blockquoteDepth := 0
	issues := []issue{}
	hiddenBudgetReported := false
	appendHidden := func(item hiddenText) {
		if len(hidden) >= hiddenLimit {
			if !hiddenBudgetReported {
				issues = append(issues, issue{Code: "RULE_BUDGET_EXCEEDED", Level: "WARN", Subject: file.FileID, Message: "Skill text fragment budget was reached", Limitation: "remaining hidden fragments were not analyzed", Details: map[string]any{"coverage_impact": "incomplete", "limit": MaxArtifactFragments, "uri": file.URI}})
				hiddenBudgetReported = true
			}
			return
		}
		hidden = append(hidden, item)
	}
	codeIndex := 0
	for index := 0; index < len(source); {
		if err := budget.consume(1); err != nil {
			return nil, nil, nil, err
		}
		for codeIndex < len(codeRanges) && codeRanges[codeIndex].end <= index {
			codeIndex++
		}
		if codeIndex < len(codeRanges) && index >= codeRanges[codeIndex].start {
			if err := budget.consume(codeRanges[codeIndex].end - index); err != nil {
				return nil, nil, nil, err
			}
			index = codeRanges[codeIndex].end
			continue
		}
		if source[index] != '<' {
			index++
			continue
		}
		if bytes.HasPrefix(source[index:], []byte("<!--")) {
			end, found, err := htmlCommentEnd(source, index+4, budget)
			if err != nil {
				return nil, nil, nil, err
			}
			if !found {
				issues = append(issues, issue{Code: "SKILL_TEXT_INVALID", Level: "WARN", Subject: file.FileID, Message: "Unclosed HTML comment in Skill Markdown", Limitation: "only confirmed hidden ranges were analyzed", Details: map[string]any{"coverage_impact": "incomplete", "uri": file.URI}})
				return hidden, ranges, issues, nil
			}
			content := span{index + 4, end}
			if !emptyMarkdownText(source[content.start:content.end]) {
				appendHidden(hiddenText{span: content, text: append([]byte{}, source[content.start:content.end]...), context: htmlQuoteContext(blockquoteDepth)})
			}
			ranges = append(ranges, span{index, end + 3})
			index = end + 3
			continue
		}
		end, ok, err := htmlTagEnd(source, index, budget)
		if err != nil {
			return nil, nil, nil, err
		}
		if !ok {
			index = end
			continue
		}
		tag, err := parseHTMLTag(source[index:end], budget)
		if err != nil {
			return nil, nil, nil, err
		}
		if err := budget.check(); err != nil {
			return nil, nil, nil, err
		}
		if tag.name == "" {
			index = end
			continue
		}
		if tag.closing {
			positions := stackPositions[tag.name]
			if len(positions) > 0 {
				matched := positions[len(positions)-1]
				for len(stack) > matched {
					if err := budget.consume(1); err != nil {
						return nil, nil, nil, err
					}
					item := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					positions := stackPositions[item.name]
					positions = positions[:len(positions)-1]
					if len(positions) == 0 {
						delete(stackPositions, item.name)
					} else {
						stackPositions[item.name] = positions
					}
					if item.hiddenRoot {
						hiddenRoots--
					}
					if item.hiddenRoot {
						content := span{item.contentStart, index}
						value := append([]byte{}, source[content.start:content.end]...)
						if err := maskHTMLSyntax(value, budget); err != nil {
							return nil, nil, nil, err
						}
						if !emptyMarkdownText(value) {
							appendHidden(hiddenText{span: content, text: value, context: item.context})
						}
						ranges = append(ranges, span{item.openStart, end})
					}
					if item.name == "blockquote" {
						blockquoteDepth--
					}
				}
			}
			index = end
			continue
		}
		if !tag.selfClosing && !voidElement(tag.name) {
			if err := budget.consume(1); err != nil {
				return nil, nil, nil, err
			}
			hiddenRoot := tag.hidden && hiddenRoots == 0
			context := htmlQuoteContext(blockquoteDepth)
			if tag.name == "blockquote" {
				context = "quoted"
				blockquoteDepth++
			}
			stackPositions[tag.name] = append(stackPositions[tag.name], len(stack))
			stack = append(stack, htmlElement{name: tag.name, hiddenRoot: hiddenRoot, context: context, openStart: index, contentStart: end})
			if hiddenRoot {
				hiddenRoots++
			}
		}
		index = end
	}
	for _, item := range stack {
		if err := budget.consume(1); err != nil {
			return nil, nil, nil, err
		}
		if item.hiddenRoot {
			issues = append(issues, issue{Code: "SKILL_TEXT_INVALID", Level: "WARN", Subject: file.FileID, Message: "Unclosed hidden HTML element in Skill Markdown", Limitation: "the unbounded hidden element was not analyzed", Details: map[string]any{"coverage_impact": "incomplete", "element": item.name, "uri": file.URI}})
		}
	}
	merged, err := mergeSpansWithBudget(ranges, budget)
	if err != nil {
		return nil, nil, nil, err
	}
	return hidden, merged, issues, nil
}

func htmlQuoteContext(depth int) string {
	if depth > 0 {
		return "quoted"
	}
	return "active"
}

type parsedHTMLTag struct {
	name, attributes             string
	closing, selfClosing, hidden bool
}

func parseHTMLTag(raw []byte, budget *parseWorkBudget) (parsedHTMLTag, error) {
	if err := budget.consume(len(raw)); err != nil {
		return parsedHTMLTag{}, err
	}
	value := strings.TrimSpace(string(raw))
	if len(value) < 3 || value[0] != '<' || value[len(value)-1] != '>' || strings.HasPrefix(value, "<!") || strings.HasPrefix(value, "<?") {
		return parsedHTMLTag{}, nil
	}
	inner := strings.TrimSpace(value[1 : len(value)-1])
	result := parsedHTMLTag{}
	if strings.HasPrefix(inner, "/") {
		result.closing = true
		inner = strings.TrimSpace(inner[1:])
	}
	if strings.HasSuffix(inner, "/") {
		result.selfClosing = true
		inner = strings.TrimSpace(strings.TrimSuffix(inner, "/"))
	}
	if len(inner) == 0 {
		return parsedHTMLTag{}, nil
	}
	end := strings.IndexAny(inner, " \t\r\n")
	if end < 0 {
		if !validHTMLTagName(inner) {
			return parsedHTMLTag{}, nil
		}
		result.name = strings.ToLower(inner)
		return result, nil
	}
	if !validHTMLTagName(inner[:end]) {
		return parsedHTMLTag{}, nil
	}
	result.name = strings.ToLower(inner[:end])
	result.attributes = inner[end+1:]
	if !result.closing {
		attrs, err := parseHTMLAttributes(result.attributes, budget)
		if err != nil {
			return parsedHTMLTag{}, err
		}
		_, result.hidden = attrs["hidden"]
		result.hidden = result.hidden || strings.EqualFold(attrs["aria-hidden"], "true")
		style := strings.ToLower(strings.ReplaceAll(attrs["style"], " ", ""))
		result.hidden = result.hidden || strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden")
	}
	return result, nil
}

func parseHTMLAttributes(value string, budget *parseWorkBudget) (map[string]string, error) {
	result := map[string]string{}
	for index := 0; index < len(value); {
		if err := budget.consume(1); err != nil {
			return nil, err
		}
		for index < len(value) && isHTMLSpace(value[index]) {
			if err := budget.consume(1); err != nil {
				return nil, err
			}
			index++
		}
		start := index
		for index < len(value) && !isHTMLSpace(value[index]) && value[index] != '=' {
			if err := budget.consume(1); err != nil {
				return nil, err
			}
			index++
		}
		if start == index {
			index++
			continue
		}
		name := strings.ToLower(value[start:index])
		for index < len(value) && isHTMLSpace(value[index]) {
			if err := budget.consume(1); err != nil {
				return nil, err
			}
			index++
		}
		attribute := ""
		if index < len(value) && value[index] == '=' {
			index++
			for index < len(value) && isHTMLSpace(value[index]) {
				if err := budget.consume(1); err != nil {
					return nil, err
				}
				index++
			}
			if index < len(value) && (value[index] == '\'' || value[index] == '"') {
				quote := value[index]
				index++
				start = index
				for index < len(value) && value[index] != quote {
					if err := budget.consume(1); err != nil {
						return nil, err
					}
					index++
				}
				attribute = value[start:index]
				if index < len(value) {
					index++
				}
			} else {
				start = index
				for index < len(value) && !isHTMLSpace(value[index]) {
					if err := budget.consume(1); err != nil {
						return nil, err
					}
					index++
				}
				attribute = value[start:index]
			}
		}
		if _, exists := result[name]; !exists {
			result[name] = attribute
		}
	}
	return result, nil
}

func htmlTagEnd(source []byte, start int, budget *parseWorkBudget) (int, bool, error) {
	var quote byte
	for index := start + 1; index < len(source); index++ {
		if err := budget.consume(1); err != nil {
			return 0, false, err
		}
		switch source[index] {
		case '\'', '"':
			if quote == 0 {
				quote = source[index]
			} else if quote == source[index] {
				quote = 0
			}
		case '>':
			if quote == 0 {
				return index + 1, true, nil
			}
		}
	}
	return len(source), false, nil
}

func htmlCommentEnd(source []byte, start int, budget *parseWorkBudget) (int, bool, error) {
	for index := start; index+2 < len(source); index++ {
		if err := budget.consume(1); err != nil {
			return 0, false, err
		}
		if source[index] == '-' && source[index+1] == '-' && source[index+2] == '>' {
			return index, true, nil
		}
	}
	return 0, false, nil
}

func maskHTMLSyntax(value []byte, budget *parseWorkBudget) error {
	for index := 0; index < len(value); {
		if err := budget.consume(1); err != nil {
			return err
		}
		if value[index] != '<' {
			index++
			continue
		}
		if bytes.HasPrefix(value[index:], []byte("<!--")) {
			end, found, err := htmlCommentEnd(value, index+4, budget)
			if err != nil {
				return err
			}
			if !found {
				for i := index; i < len(value); i++ {
					if err := budget.consume(1); err != nil {
						return err
					}
					value[i] = ' '
				}
				return nil
			}
			end += 3
			for i := index; i < end; i++ {
				if err := budget.consume(1); err != nil {
					return err
				}
				value[i] = ' '
			}
			index = end
			continue
		}
		end, ok, err := htmlTagEnd(value, index, budget)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		for i := index; i < end; i++ {
			if err := budget.consume(1); err != nil {
				return err
			}
			value[i] = ' '
		}
		index = end
	}
	return nil
}

func voidElement(name string) bool {
	switch name {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr":
		return true
	}
	return false
}

func isHTMLSpace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\r' || value == '\n'
}

func validHTMLTagName(value string) bool {
	if value == "" || !(value[0] >= 'a' && value[0] <= 'z' || value[0] >= 'A' && value[0] <= 'Z') {
		return false
	}
	for index := 1; index < len(value); index++ {
		char := value[index]
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}
