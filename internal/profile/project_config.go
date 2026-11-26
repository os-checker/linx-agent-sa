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

package profile

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Only a static configuration subset is supported. Unsupported syntax leaves a
// weak candidate. Values from unrelated tables never become dependency signals.
type projectField struct {
	label      string
	start, end int
}

type projectSignals struct {
	name         string
	manifestKind string
	frameworks   []string
	fields       []projectField
}

type configValue struct {
	text       string
	array      []configValue
	isArray    bool
	start, end int
}

func parseProjectConfig(uri string, data []byte) (projectSignals, bool) {
	if !utf8.Valid(data) || len(data) > maxAgentManifestBytes {
		return projectSignals{}, false
	}
	var values map[string]configValue
	var ok bool
	var nameKey, depsKey string
	switch path.Base(uri) {
	case "pyproject.toml":
		values, ok = parseStaticTOML(string(data))
		nameKey, depsKey = "project.name", "project.dependencies"
	case "setup.cfg":
		values, ok = parseStaticCFG(string(data))
		nameKey, depsKey = "metadata.name", "options.install_requires"
	default:
		// setup.py cannot be promoted by textual matching.
		return projectSignals{}, false
	}
	if !ok {
		return projectSignals{}, false
	}
	if _, dynamic := values["project.dynamic"]; dynamic {
		return projectSignals{}, false
	}
	name, nameOK := values[nameKey]
	deps, depsOK := values[depsKey]
	if !nameOK || name.isArray || !validInferredName(name.text) || !depsOK || !deps.isArray {
		return projectSignals{}, false
	}
	result := projectSignals{name: name.text, manifestKind: path.Base(uri), fields: []projectField{{"python.project.name", name.start, name.end}}}
	found := map[string]bool{}
	for _, dep := range deps.array {
		pkg, valid := requirementPackage(dep.text)
		if !valid {
			return projectSignals{}, false
		}
		if framework, supported := supportedFrameworks[pkg]; supported && !found[framework] {
			found[framework] = true
			result.fields = append(result.fields, projectField{"python.framework." + framework, dep.start, dep.end})
		}
	}
	for framework := range found {
		result.frameworks = append(result.frameworks, framework)
	}
	sort.Strings(result.frameworks)
	return result, len(result.frameworks) > 0
}

var (
	bareConfigKey     = regexp.MustCompile("^[A-Za-z0-9_-]+$")
	packageSeparators = regexp.MustCompile("[-_.]+")
	// Static names, extras and version constraints only. Direct URLs, dynamic
	// values and environment markers are conservatively left unresolved.
	staticRequirement = regexp.MustCompile("^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\\[[A-Za-z0-9][A-Za-z0-9._-]*(?:\\s*,\\s*[A-Za-z0-9][A-Za-z0-9._-]*)*\\])?\\s*(?:(?:~=|==|!=|<=|>=|<|>)\\s*[0-9][A-Za-z0-9.*+!_-]*(?:\\s*,\\s*(?:~=|==|!=|<=|>=|<|>)\\s*[0-9][A-Za-z0-9.*+!_-]*)*)?$")
)

func requirementPackage(value string) (string, bool) {
	match := staticRequirement.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return "", false
	}
	return packageSeparators.ReplaceAllString(strings.ToLower(match[1]), "-"), true
}

// Supported TOML: bare keys, ordinary tables, single-line strings and arrays
// of strings (including multiline arrays and comments). All other syntax is
// rejected, including duplicate keys, conflicting tables and trailing tokens.
// Offsets refer to the original input, allowing exact field evidence.
func parseStaticTOML(text string) (map[string]configValue, bool) {
	for _, ch := range text {
		if ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r' || ch == 0x7f {
			return nil, false
		}
	}
	p := tomlSubset{text: text}
	values := map[string]configValue{}
	tables := map[string]bool{}
	tablePaths := map[string]bool{}
	section := ""
	for {
		p.space(true)
		if p.pos == len(text) {
			return values, true
		}
		if text[p.pos] == '[' {
			p.pos++
			start := p.pos
			for p.pos < len(text) && text[p.pos] != ']' && text[p.pos] != '\n' && text[p.pos] != '\r' {
				p.pos++
			}
			if p.pos == len(text) || text[p.pos] != ']' {
				return nil, false
			}
			parts := strings.Split(strings.Trim(text[start:p.pos], " \t"), ".")
			if len(parts) > maxAgentManifestDepth {
				return nil, false
			}
			for i, part := range parts {
				parts[i] = strings.Trim(part, " \t")
				if !bareConfigKey.MatchString(parts[i]) {
					return nil, false
				}
				if _, exists := values[strings.Join(parts[:i+1], ".")]; exists {
					return nil, false
				}
				tablePaths[strings.Join(parts[:i+1], ".")] = true
			}
			section = strings.Join(parts, ".")
			if tables[section] {
				return nil, false
			}
			tables[section] = true
			p.pos++
			if !p.endLine() {
				return nil, false
			}
			continue
		}
		start := p.pos
		for p.pos < len(text) && (text[p.pos] == '-' || text[p.pos] == '_' || text[p.pos] >= 'a' && text[p.pos] <= 'z' || text[p.pos] >= 'A' && text[p.pos] <= 'Z' || text[p.pos] >= '0' && text[p.pos] <= '9') {
			p.pos++
		}
		key := text[start:p.pos]
		if key == "" {
			return nil, false
		}
		if section != "" {
			key = section + "." + key
		}
		if _, duplicate := values[key]; duplicate {
			return nil, false
		}
		if tablePaths[key] {
			return nil, false
		}
		p.space(false)
		if p.pos == len(text) || text[p.pos] != '=' {
			return nil, false
		}
		p.pos++
		p.space(false)
		value, ok := p.value()
		if !ok || !p.endLine() {
			return nil, false
		}
		values[key] = value
	}
}

type tomlSubset struct {
	text string
	pos  int
}

func (p *tomlSubset) space(lines bool) {
	for p.pos < len(p.text) {
		switch p.text[p.pos] {
		case ' ', '\t':
			p.pos++
		case '\n':
			if !lines {
				return
			}
			p.pos++
		case '\r':
			if !lines || p.pos+1 == len(p.text) || p.text[p.pos+1] != '\n' {
				return
			}
			p.pos += 2
		case '#':
			if !lines {
				return
			}
			for p.pos < len(p.text) && p.text[p.pos] != '\n' && p.text[p.pos] != '\r' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *tomlSubset) endLine() bool {
	p.space(false)
	if p.pos < len(p.text) && p.text[p.pos] == '#' {
		for p.pos < len(p.text) && p.text[p.pos] != '\n' && p.text[p.pos] != '\r' {
			p.pos++
		}
	}
	if p.pos == len(p.text) {
		return true
	}
	if p.text[p.pos] == '\r' {
		p.pos++
		if p.pos == len(p.text) || p.text[p.pos] != '\n' {
			return false
		}
	}
	if p.text[p.pos] != '\n' {
		return false
	}
	p.pos++
	return true
}

func (p *tomlSubset) value() (configValue, bool) {
	start := p.pos
	if p.pos == len(p.text) {
		return configValue{}, false
	}
	if p.text[p.pos] != '[' {
		return p.quoted()
	}
	p.pos++
	items := []configValue{}
	for {
		p.space(true)
		if p.pos == len(p.text) {
			return configValue{}, false
		}
		if p.text[p.pos] == ']' {
			p.pos++
			return configValue{array: items, isArray: true, start: start, end: p.pos}, true
		}
		item, ok := p.quoted()
		if !ok {
			return configValue{}, false
		}
		items = append(items, item)
		p.space(true)
		if p.pos == len(p.text) {
			return configValue{}, false
		}
		if p.text[p.pos] == ']' {
			continue
		}
		if p.text[p.pos] != ',' {
			return configValue{}, false
		}
		p.pos++
	}
}

func (p *tomlSubset) quoted() (configValue, bool) {
	start := p.pos
	if p.pos == len(p.text) || (p.text[p.pos] != '\'' && p.text[p.pos] != '"') {
		return configValue{}, false
	}
	quote := p.text[p.pos]
	p.pos++
	for p.pos < len(p.text) {
		ch := p.text[p.pos]
		if ch < 0x20 && ch != '\t' || ch == 0x7f {
			return configValue{}, false
		}
		if ch == quote {
			p.pos++
			value := p.text[start+1 : p.pos-1]
			if quote == '"' {
				decoded, err := strconv.Unquote(strings.ReplaceAll(p.text[start:p.pos], "\t", "\\t"))
				if err != nil {
					return configValue{}, false
				}
				value = decoded
			}
			return configValue{text: value, start: start, end: p.pos}, true
		}
		if quote == '"' && ch == '\\' {
			p.pos++
			if p.pos == len(p.text) || !strings.ContainsRune("btnfr\"\\uU", rune(p.text[p.pos])) {
				return configValue{}, false
			}
		}
		p.pos++
	}
	return configValue{}, false
}

// setup.cfg uses exact metadata.name/options.install_requires fields. Only
// dependency lists may span lines; interpolation is unsupported.
func parseStaticCFG(text string) (map[string]configValue, bool) {
	values := map[string]configValue{}
	sections := map[string]bool{}
	section, current := "", ""
	offset := 0
	for _, raw := range strings.SplitAfter(text, "\n") {
		line := strings.TrimSpace(raw)
		start, end := offset, offset+len(strings.TrimRight(raw, "\r\n"))
		offset += len(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.ContainsAny(line, "\x00\r\n%") {
			return nil, false
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, false
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == "" || strings.ContainsAny(section, "[]") || sections[section] {
				return nil, false
			}
			sections[section], current = true, ""
			continue
		}
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			if current != "options.install_requires" {
				return nil, false
			}
			v := values[current]
			v.array = append(v.array, configValue{text: line, start: start, end: end})
			values[current] = v
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || section == "" || !bareConfigKey.MatchString(key) {
			return nil, false
		}
		current = section + "." + key
		if _, duplicate := values[current]; duplicate {
			return nil, false
		}
		v := configValue{text: value, start: start, end: end}
		if current == "options.install_requires" {
			v.isArray = true
			if value != "" {
				v.array = []configValue{{text: value, start: start, end: end}}
			}
		}
		values[current] = v
	}
	return values, true
}
