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

package schemas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

var jsonNumberPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

func parseYAMLDocument(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("yaml is not valid utf-8")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if err == io.EOF {
			return nil, fmt.Errorf("yaml document is empty")
		}
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	if document.Kind == 0 || len(document.Content) != 1 {
		return nil, fmt.Errorf("yaml document is empty")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("decode yaml stream: %w", err)
		}
		return nil, fmt.Errorf("yaml stream contains multiple documents")
	}
	if err := validateYAMLNode(&document, ""); err != nil {
		return nil, err
	}
	value, err := yamlNodeToJSON(&document)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("yaml document root must be an object")
	}
	return object, nil
}

func validateYAMLNode(node *yaml.Node, pointer string) error {
	if node == nil {
		return fmt.Errorf("nil yaml node at %s", pointer)
	}
	if node.Anchor != "" {
		return fmt.Errorf("yaml anchor is not allowed at %s", pointer)
	}
	if node.Kind == yaml.AliasNode {
		return fmt.Errorf("yaml alias is not allowed at %s", pointer)
	}
	if node.Tag != "" && !allowedYAMLTag(node.Tag) {
		return fmt.Errorf("yaml tag %q is not allowed at %s", node.Tag, pointer)
	}

	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) != 1 {
			return fmt.Errorf("yaml document must contain exactly one root node")
		}
		return validateYAMLNode(node.Content[0], pointer)
	case yaml.MappingNode:
		seen := make(map[string]struct{}, len(node.Content)/2)
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("yaml mapping has an invalid key/value pair count at %s", pointer)
		}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			value := node.Content[i+1]
			if key.Anchor != "" || key.Kind == yaml.AliasNode {
				return fmt.Errorf("yaml mapping key must not use anchor or alias at %s", pointer)
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("yaml mapping key must be a string at %s", pointer)
			}
			if key.Value == "<<" {
				return fmt.Errorf("yaml merge key is not allowed at %s", pointer)
			}
			if _, exists := seen[key.Value]; exists {
				return fmt.Errorf("duplicate yaml key %q at %s", key.Value, pointer)
			}
			seen[key.Value] = struct{}{}
			if err := validateYAMLNode(value, joinPointer(pointer, key.Value)); err != nil {
				return err
			}
		}
		return nil
	case yaml.SequenceNode:
		for i, child := range node.Content {
			if err := validateYAMLNode(child, joinPointer(pointer, strconv.Itoa(i))); err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		return nil
	default:
		return fmt.Errorf("unsupported yaml node kind at %s", pointer)
	}
}

func allowedYAMLTag(tag string) bool {
	switch tag {
	case "!!map", "!!seq", "!!str", "!!bool", "!!int", "!!float", "!!null":
		return true
	default:
		return false
	}
}

func yamlNodeToJSON(node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.DocumentNode:
		return yamlNodeToJSON(node.Content[0])
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			value, err := yamlNodeToJSON(node.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[key.Value] = value
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, len(node.Content))
		for i, child := range node.Content {
			value, err := yamlNodeToJSON(child)
			if err != nil {
				return nil, err
			}
			out[i] = value
		}
		return out, nil
	case yaml.ScalarNode:
		return yamlScalarToJSON(node)
	default:
		return nil, fmt.Errorf("unsupported yaml node kind")
	}
}

func yamlScalarToJSON(node *yaml.Node) (any, error) {
	switch node.Tag {
	case "!!str":
		return node.Value, nil
	case "!!bool":
		switch strings.ToLower(node.Value) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("invalid yaml bool scalar")
		}
	case "!!int":
		return jsonNumberFromYAML(node.Value, true)
	case "!!float":
		return jsonNumberFromYAML(node.Value, false)
	case "!!null":
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported yaml scalar tag %q", node.Tag)
	}
}

func jsonNumberFromYAML(raw string, integer bool) (json.Number, error) {
	if !jsonNumberPattern.MatchString(raw) {
		return "", fmt.Errorf("yaml number is not a json number")
	}
	if integer && strings.ContainsAny(raw, ".eE") {
		return "", fmt.Errorf("yaml integer is not a decimal integer")
	}
	parsed, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
		return "", fmt.Errorf("yaml number is not finite")
	}
	return json.Number(raw), nil
}

func joinPointer(base, token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	if base == "" {
		return "/" + token
	}
	return base + "/" + token
}
