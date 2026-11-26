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

// Package dependency implements dependency analysis: PyPI/npm manifest and lock parser,
// offline OSV dataset import, and four-state vulnerability matching.
package dependency

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	"go.yaml.in/yaml/v3"

	npmsemver "example.com/linx-agent-sa/internal/dependency/version/npmsemver"
	pep440 "example.com/linx-agent-sa/internal/dependency/version/pep440"
)

// Ecosystem values supported by dependency analysis.
const (
	EcosystemPyPI = "PyPI"
	EcosystemNPM  = "npm"
)

// DepSource describes where a dependency was declared (for evidence).
type DepSource struct {
	URI       string `json:"uri"`            // artifact:///... manifest URI
	Pointer   string `json:"pointer"`        // JSON pointer / TOML path / line:col
	Line      *int   `json:"line,omitempty"` // 1-based line when available
	Direct    bool   `json:"direct"`         // direct vs indirect dependency
	Manifest  string `json:"manifest"`       // manifest kind (e.g. requirements.txt)
	ParserVer string `json:"parser_version"` // parser version producing this fact
}

// Dependency is a parsed, exact-version dependency fact (see schema
// governance registry: producer dependency.parser).
type Dependency struct {
	Ecosystem      string    `json:"ecosystem"` // PyPI | npm
	NormalizedName string    `json:"normalized_name"`
	ExactVersion   string    `json:"exact_version"`
	PURL           string    `json:"purl"`
	Source         DepSource `json:"source"`
	// HasExact is false when the declared constraint is not an exact version
	// (only a Diagnostic is emitted in that case; no Dependency fact).
	HasExact bool `json:"-"`
}

// ParseManifestKind selects a parser for the given manifest kind and returns
// the parsed exact-version dependencies in stable name order plus any
// limitation diagnostics (WARN) generated while parsing.
func ParseManifest(kind, uri string, data []byte) (deps []Dependency, issues []ManifestIssue, err error) {
	defer func() {
		err = ensureDependencyError(err, contract.ErrorStoreSchemaInvalid, "manifest parse failed")
	}()
	switch kind {
	case "requirements.txt":
		return parseRequirements(uri, data)
	case "pyproject.toml":
		return parsePyProject(uri, data)
	case "poetry.lock":
		return parsePoetryLock(uri, data)
	case "uv.lock":
		return parseUvLock(uri, data)
	case "Pipfile.lock":
		return parsePipfileLock(uri, data)
	case "package.json":
		return parsePackageJSON(uri, data)
	case "package-lock.json":
		return parsePackageLock(uri, data)
	case "yarn.lock":
		return parseYarnLock(uri, data)
	case "pnpm-lock.yaml":
		return parsePnpmLock(uri, data)
	default:
		return nil, nil, fmt.Errorf("dependency: unsupported manifest kind %q", kind)
	}
}

// ManifestIssue mirrors a Diagnostic for the parsing phase.
type ManifestIssue struct {
	Code       string
	Message    string
	Limitation string
	Pointer    string
}

// ---------------------------------------------------------------------------
// requirements.txt (PEP 508 subset)
// ---------------------------------------------------------------------------

func parseRequirements(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	var deps []Dependency
	var issues []ManifestIssue
	lines := bytes.Split(data, []byte{'\n'})
	for i, raw := range lines {
		line := strings.TrimSpace(string(raw))
		lineNo := i + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip an inline comment preceded by whitespace or start.
		if idx := commentIndex(line); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		// Split requirement specifier: name[extras]==ver
		name, ver, ok := splitPEP508Pinned(line)
		if !ok {
			// Requirements are declarations, not a resolved environment.
			// Ranges and source references are outside exact-version OSV matching.
			continue
		}
		norm := normalizePyPIName(name)
		if norm == "" {
			issues = append(issues, ManifestIssue{
				Code: "DEPENDENCY_VERSION_AMBIGUOUS", Message: fmt.Sprintf("invalid PyPI package name %q", name),
				Pointer: fmt.Sprintf("/requirements/%d", lineNo),
			})
			continue
		}
		// Validate and normalize the exact version before it becomes a graph
		// identity. Equivalent PEP 440 spellings must not produce distinct
		// Dependency nodes or later fail the batch canonicalization gate.
		parsed, err := pep440.ParseExact(ver)
		if err != nil {
			issues = append(issues, ManifestIssue{
				Code: "DEPENDENCY_VERSION_AMBIGUOUS", Message: fmt.Sprintf("invalid exact version %q", ver),
				Pointer: fmt.Sprintf("/requirements/%d", lineNo),
			})
			continue
		}
		ver = parsed.Normalized()
		linePtr := fmt.Sprintf("/requirements/%d", lineNo)
		ln := lineNo
		deps = append(deps, Dependency{
			Ecosystem: EcosystemPyPI, NormalizedName: norm, ExactVersion: ver,
			PURL: pypiPURL(norm, ver), HasExact: true,
			Source: DepSource{URI: uri, Pointer: linePtr, Line: &ln, Direct: true, Manifest: "requirements.txt", ParserVer: ParserVersion},
		})
	}
	return sortDeps(deps), issues, nil
}

// commentIndex returns the index of an unquoted '#' not preceded by an escape.
func commentIndex(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return i
		}
	}
	return -1
}

// splitPEP508Pinned splits "name==version" (bare exact pin). Returns false for
// spaces, ranges, URLs, VCS and extras.
func splitPEP508Pinned(s string) (name, ver string, ok bool) {
	if strings.ContainsAny(s, " <>~;[]") {
		return "", "", false
	}
	idx := strings.Index(s, "==")
	if idx < 0 {
		return "", "", false
	}
	name = strings.TrimSpace(s[:idx])
	ver = strings.TrimSpace(s[idx+2:])
	if name == "" || ver == "" {
		return "", "", false
	}
	if strings.ContainsAny(ver, "<>!") || strings.Contains(ver, "@") {
		return "", "", false
	}
	return name, ver, true
}

// ---------------------------------------------------------------------------
// pyproject.toml (PEP 621 / Poetry)
// ---------------------------------------------------------------------------

func parsePyProject(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	doc, err := minimalTOML(data)
	if err != nil {
		return nil, issuesFor(err, uri, "pyproject.toml"), fmt.Errorf("dependency: pyproject.toml parse: %w", err)
	}
	var deps []Dependency
	var issues []ManifestIssue

	appendPinned := func(s, ptr string) {
		name, ver, ok := splitPEP508Pinned(s)
		if !ok {
			return
		}
		if normalizePyPIName(name) == "" {
			issues = append(issues, ManifestIssue{
				Code: "DEPENDENCY_VERSION_AMBIGUOUS", Message: fmt.Sprintf("invalid PyPI package name %q", name),
				Pointer: ptr,
			})
			return
		}
		if !pep440Valid(ver) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("dependency %q version %q not exact", name, ver), Pointer: ptr})
			return
		}
		addPypiDependency(&deps, name, ver, uri, ptr, true, "pyproject.toml")
	}

	// PEP 621 [project.dependencies] and [project.optional-dependencies].
	if project, ok := doc["project"].(map[string]any); ok {
		if raw, ok := project["dependencies"].([]any); ok {
			for i, item := range raw {
				s, _ := item.(string)
				appendPinned(s, fmt.Sprintf("/project/dependencies/%d", i))
			}
		}
		if opt, ok := project["optional-dependencies"].(map[string]any); ok {
			for _, g := range sortedKeys(opt) {
				if arr, ok := opt[g].([]any); ok {
					for i, item := range arr {
						s, _ := item.(string)
						appendPinned(s, fmt.Sprintf("/project/optional-dependencies/%s/%d", g, i))
					}
				}
			}
		}
	}

	// Poetry [tool.poetry.dependencies] with pinned versions.
	if tool, ok := doc["tool"].(map[string]any); ok {
		if poetry, ok := tool["poetry"].(map[string]any); ok {
			if poetryDeps, ok := poetry["dependencies"].(map[string]any); ok {
				for _, n := range sortedKeys(poetryDeps) {
					if n == "python" {
						continue
					}
					v := poetryDeps[n]
					if vs, ok := v.(string); ok {
						if normalizePyPIName(n) == "" {
							issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
								Message: fmt.Sprintf("invalid PyPI package name %q", n),
								Pointer: "/tool/poetry/dependencies/" + n})
						} else if pep440Valid(vs) {
							addPypiDependency(&deps, n, vs, uri, "/tool/poetry/dependencies/"+n, true, "pyproject.toml")
						}
						continue
					}
					// dict form {version = "..."} pinned.
					if m, ok := v.(map[string]any); ok {
						if normalizePyPIName(n) == "" {
							issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
								Message: fmt.Sprintf("invalid PyPI package name %q", n),
								Pointer: "/tool/poetry/dependencies/" + n})
						} else if vs, ok := m["version"].(string); ok && pep440Valid(vs) {
							addPypiDependency(&deps, n, vs, uri, "/tool/poetry/dependencies/"+n, true, "pyproject.toml")
						}
					}
				}
			}
		}
	}
	return sortDeps(deps), issues, nil
}

func addPypiDependency(deps *[]Dependency, name, ver, uri, ptr string, direct bool, kind string) {
	norm := normalizePyPIName(name)
	if norm == "" {
		return
	}
	parsed, err := pep440.ParseExact(ver)
	if err != nil {
		return
	}
	ver = parsed.Normalized()
	*deps = append(*deps, Dependency{
		Ecosystem: EcosystemPyPI, NormalizedName: norm, ExactVersion: ver, PURL: pypiPURL(norm, ver), HasExact: true,
		Source: DepSource{URI: uri, Pointer: ptr, Direct: direct, Manifest: kind, ParserVer: ParserVersion},
	})
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func pep440Valid(ver string) bool {
	_, err := pep440.ParseExact(ver)
	return err == nil
}

// ---------------------------------------------------------------------------
// poetry.lock (lock-version 2.0/2.1)
// ---------------------------------------------------------------------------

func parsePoetryLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	doc, err := minimalTOML(data)
	if err != nil {
		return nil, nil, fmt.Errorf("dependency: poetry.lock parse: %w", err)
	}
	metadata, _ := doc["metadata"].(map[string]any)
	lockVersion, _ := metadata["lock-version"].(string)
	if lockVersion != "2.0" && lockVersion != "2.1" {
		return nil, []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message:    fmt.Sprintf("poetry.lock lock-version %q unsupported", lockVersion),
			Limitation: "仅支持 lock-version 2.0/2.1",
			Pointer:    "/metadata/lock-version"}}, nil
	}
	packages, _ := doc["package"].([]any)
	var deps []Dependency
	var issues []ManifestIssue
	for i, item := range packages {
		m, _ := item.(map[string]any)
		name, _ := m["name"].(string)
		version, _ := m["version"].(string)
		ptr := fmt.Sprintf("/package/%d", i)
		if name == "" || version == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: "poetry.lock package missing name/version", Pointer: ptr})
			continue
		}
		if normalizePyPIName(name) == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("invalid PyPI package name %q", name), Pointer: ptr})
			continue
		}
		if !pep440Valid(version) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("poetry.lock version %q not exact", version), Pointer: ptr})
			continue
		}
		addPypiDependency(&deps, name, version, uri, ptr, false, "poetry.lock")
	}
	return sortDeps(deps), issues, nil
}

// ---------------------------------------------------------------------------
// uv.lock (revision 1)
// ---------------------------------------------------------------------------

func parseUvLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	doc, err := minimalTOML(data)
	if err != nil {
		return nil, nil, fmt.Errorf("dependency: uv.lock parse: %w", err)
	}
	var lockVersion, revision int64
	switch r := doc["version"].(type) {
	case int64:
		lockVersion = r
	case uint64:
		lockVersion = int64(r)
	}
	switch r := doc["revision"].(type) {
	case int64:
		revision = r
	case uint64:
		revision = int64(r)
	}
	packages, _ := doc["package"].([]any)
	var deps []Dependency
	var issues []ManifestIssue
	if lockVersion != 1 || revision != 1 {
		issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message:    fmt.Sprintf("uv.lock version/revision %d/%d unsupported", lockVersion, revision),
			Limitation: "仅支持 version=1 且 revision=1", Pointer: "/revision"})
		return nil, issues, nil
	}
	for i, item := range packages {
		m, _ := item.(map[string]any)
		name, _ := m["name"].(string)
		version, _ := m["version"].(string)
		ptr := fmt.Sprintf("/package/%d", i)
		if name == "" || version == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: "uv.lock package missing name/version", Pointer: ptr})
			continue
		}
		if normalizePyPIName(name) == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("invalid PyPI package name %q", name), Pointer: ptr})
			continue
		}
		// Only an explicit registry source is considered exact. Local,
		// editable, URL and VCS sources remain ambiguous and are diagnosed.
		src, ok := m["source"].(map[string]any)
		registry, hasRegistry := "", false
		if ok && src != nil {
			registry, hasRegistry = src["registry"].(string)
		}
		if !hasRegistry || strings.TrimSpace(registry) == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message:    "uv.lock package source is not an explicit registry",
				Limitation: "仅 registry 包进入准确依赖集合", Pointer: ptr})
			continue
		}
		if !pep440Valid(version) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("uv.lock version %q not exact", version), Pointer: ptr})
			continue
		}
		addPypiDependency(&deps, name, version, uri, ptr, false, "uv.lock")
	}
	return sortDeps(deps), issues, nil
}

// ---------------------------------------------------------------------------
// Pipfile.lock (JSON, _meta + default/develop)
// ---------------------------------------------------------------------------

func parsePipfileLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	if err := validateUniqueJSON(data); err != nil {
		return nil, nil, fmt.Errorf("dependency: Pipfile.lock contains invalid JSON: %w", err)
	}
	var doc struct {
		Meta    json.RawMessage         `json:"_meta"`
		Default map[string]pipfileEntry `json:"default"`
		Develop map[string]pipfileEntry `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("dependency: Pipfile.lock parse: %w", err)
	}
	var deps []Dependency
	var issues []ManifestIssue
	if err := validatePipfileMeta(doc.Meta); err != nil {
		return nil, []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message: err.Error(), Limitation: "Pipfile.lock 必须包含可解析的 _meta", Pointer: "/_meta"}}, nil
	}
	for _, group := range []struct {
		name    string
		entries map[string]pipfileEntry
		direct  bool
	}{{"default", doc.Default, true}, {"develop", doc.Develop, false}} {
		for _, n := range sortedKeySet(group.entries) {
			e := group.entries[n]
			if normalizePyPIName(n) == "" {
				issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
					Message: fmt.Sprintf("invalid PyPI package name %q", n),
					Pointer: "/" + group.name + "/" + escapeJSONPtr(n)})
				continue
			}
			ver, ok := pinnedPipfileVersion(e.Version)
			if !ok {
				issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
					Message: fmt.Sprintf("Pipfile.lock %q version %q not ==x.y.z", n, e.Version),
					Pointer: "/" + group.name + "/" + escapeJSONPtr(n)})
				continue
			}
			addPypiDependency(&deps, n, ver, uri, "/"+group.name+"/"+escapeJSONPtr(n), group.direct, "Pipfile.lock")
		}
	}
	return sortDeps(deps), issues, nil
}

func validatePipfileMeta(raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("Pipfile.lock is missing _meta")
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(raw, &meta); err != nil || meta == nil {
		return fmt.Errorf("Pipfile.lock _meta must be an object")
	}
	return nil
}

type pipfileEntry struct {
	Version string `json:"version"`
}

func pinnedPipfileVersion(v string) (string, bool) {
	if !strings.HasPrefix(v, "==") {
		return "", false
	}
	ver := strings.TrimPrefix(v, "==")
	if !pep440Valid(ver) {
		return "", false
	}
	return ver, true
}

func sortedKeySet(m map[string]pipfileEntry) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ---------------------------------------------------------------------------
// package.json (npm manifest, direct exact)
// ---------------------------------------------------------------------------

func parsePackageJSON(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	if err := validateUniqueJSON(data); err != nil {
		return nil, nil, fmt.Errorf("dependency: package.json contains invalid JSON: %w", err)
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("dependency: package.json parse: %w", err)
	}
	var deps []Dependency
	var issues []ManifestIssue
	groups := []struct {
		name    string
		entries map[string]string
		direct  bool
		ptr     string
	}{{"dependencies", doc.Dependencies, true, "/dependencies"}, {"devDependencies", doc.DevDependencies, false, "/devDependencies"}}
	for _, g := range groups {
		names := sortedKeysS(g.entries)
		for _, n := range names {
			ver := g.entries[n]
			if !validNPMName(n) {
				issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
					Message: fmt.Sprintf("invalid npm package name %q", n),
					Pointer: g.ptr + "/" + escapeJSONPtr(n)})
				continue
			}
			if isWorkspaceOrFileOrGit(ver) {
				continue
			}
			if !npmsemverExact(ver) {
				continue
			}
			addNpmDependency(&deps, n, ver, uri, g.ptr+"/"+escapeJSONPtr(n), g.direct, "package.json")
		}
	}
	return sortDeps(deps), issues, nil
}

// ---------------------------------------------------------------------------
// package-lock.json (lockfileVersion 2/3)
// ---------------------------------------------------------------------------

func parsePackageLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	if err := validateUniqueJSON(data); err != nil {
		return nil, nil, fmt.Errorf("dependency: package-lock.json contains invalid JSON: %w", err)
	}
	var doc struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("dependency: package-lock.json parse: %w", err)
	}
	if doc.LockfileVersion < 2 || doc.LockfileVersion > 3 {
		return nil, []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message:    fmt.Sprintf("package-lock.json lockfileVersion %d unsupported", doc.LockfileVersion),
			Limitation: "仅支持 lockfileVersion 2/3"}}, nil
	}
	var deps []Dependency
	var issues []ManifestIssue
	for _, path := range sortedKeysS(doc.Packages) {
		if path == "" {
			continue // root
		}
		p := doc.Packages[path]
		if !validPackageLockPath(path) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("package-lock entry %q is not a node_modules package path", path),
				Pointer: "/packages/" + escapeJSONPtr(path)})
			continue
		}
		if p.Version == "" || strings.HasPrefix(p.Version, "file:") || strings.HasPrefix(p.Version, "link:") {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("package-lock entry %q has non-registry version", path),
				Pointer: "/packages/" + escapeJSONPtr(path)})
			continue
		}
		if !npmsemverExact(p.Version) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("package-lock entry %q version %q not exact", path, p.Version),
				Pointer: "/packages/" + escapeJSONPtr(path)})
			continue
		}
		name := nameFromNodeModulesPath(path)
		if !validNPMName(name) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("invalid npm package name %q in path %q", name, path),
				Pointer: "/packages/" + escapeJSONPtr(path)})
			continue
		}
		addNpmDependency(&deps, name, p.Version, uri, "/packages/"+escapeJSONPtr(path), false, "package-lock.json")
	}
	return sortDeps(deps), issues, nil
}

// ---------------------------------------------------------------------------
// yarn.lock (Classic v1)
// ---------------------------------------------------------------------------

func parseYarnLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	// Yarn Classic output is not strict YAML; entries look like:
	//   "name@^1.0.0", "name@~1.2.3":
	//     version "1.2.3"
	// v1 syntax is version "x.y.z" without colon after key.
	text := string(data)
	if strings.Contains(text, "'@yarnpkg/shell'") || strings.Contains(text, "__metadata:") {
		return nil, []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message: "yarn.lock Berry format not supported", Limitation: "仅支持 Classic v1"}}, nil
	}
	var deps []Dependency
	var issues []ManifestIssue
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		// Entry header: starts at col 0 (no indent), quoted or unquoted
		// selector key(s).
		if line != "" && (line[0] == ' ' || line[0] == '\t' || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "yarn lockfile")) {
			continue
		}
		if !strings.HasSuffix(trimmed, ":") {
			continue
		}
		// Header line: '"a@x", "b@y":' with trailing ':'. The version is on the
		// following indented '  version "v"' line.
		names, headerErr := parseYarnHeaderKeysStrict(trimmed)
		if headerErr != nil || len(names) == 0 {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message:    fmt.Sprintf("invalid yarn.lock selector header %q", trimmed),
				Limitation: "仅接受 Yarn Classic v1 的合法 selector header", Pointer: fmt.Sprintf("/entry/%d", i+1)})
			continue
		}
		// Look ahead for the version line for the matching key.
		var ver string
		for j := i + 1; j < len(lines) && ver == ""; j++ {
			rawLine := lines[j]
			// Stop at the next unindented entry header.
			if rawLine != "" && rawLine[0] != ' ' && rawLine[0] != '\t' && strings.TrimSpace(rawLine) != "" {
				break
			}
			vline := strings.TrimSpace(rawLine)
			if vline == "" {
				continue
			}
			if v, ok := parseYarnVersionLine(vline); ok {
				ver = v
			}
		}
		if ver == "" {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("yarn.lock entry %q missing version", names), Pointer: fmt.Sprintf("/entry/%d", i+1)})
			continue
		}
		if !npmsemverExact(ver) {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("yarn.lock version %q not exact", ver), Pointer: fmt.Sprintf("/entry/%d", i+1)})
			continue
		}
		seenNames := map[string]struct{}{}
		for _, n := range names {
			name := yarnEntryName(n)
			if !validNPMName(name) {
				issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
					Message: fmt.Sprintf("invalid npm package selector %q", n), Pointer: fmt.Sprintf("/entry/%d", i+1)})
				continue
			}
			if _, seen := seenNames[name]; seen {
				continue
			}
			seenNames[name] = struct{}{}
			addNpmDependency(&deps, name, ver, uri, fmt.Sprintf("/entry/%d", i+1), false, "yarn.lock")
		}
	}
	return sortDeps(deps), issues, nil
}

// parseYarnHeaderKeys extracts quoted "name@range" keys from a header line.
func parseYarnHeaderKeys(trimmed string) []string {
	names, err := parseYarnHeaderKeysStrict(trimmed)
	if err != nil {
		return nil
	}
	return names
}

func parseYarnHeaderKeysStrict(trimmed string) ([]string, error) {
	if !strings.HasSuffix(trimmed, ":") {
		return nil, fmt.Errorf("yarn selector header must end with ':'")
	}
	var names []string
	header := strings.TrimSpace(strings.TrimSuffix(trimmed, ":"))
	if header == "" {
		return nil, fmt.Errorf("yarn selector header is empty")
	}
	selectors, err := splitYarnSelectorsStrict(header)
	if err != nil {
		return nil, err
	}
	for _, selector := range selectors {
		selector = strings.TrimSpace(selector)
		if selector == "" {
			return nil, fmt.Errorf("yarn selector header contains an empty selector")
		}
		if len(selector) >= 2 && selector[0] == '"' {
			decoded, err := strconv.Unquote(selector)
			if err != nil {
				return nil, fmt.Errorf("invalid quoted yarn selector: %w", err)
			}
			selector = decoded
		} else if len(selector) >= 2 && selector[0] == '\'' {
			if selector[len(selector)-1] != '\'' || strings.Contains(selector[1:len(selector)-1], "'") {
				return nil, fmt.Errorf("invalid single-quoted yarn selector")
			}
			selector = selector[1 : len(selector)-1]
		} else if strings.ContainsAny(selector, "\"'\r\n\t ") {
			return nil, fmt.Errorf("invalid unquoted yarn selector")
		}
		if selector == "" || strings.ContainsAny(selector, "\r\n:") {
			return nil, fmt.Errorf("invalid yarn selector %q", selector)
		}
		names = append(names, selector)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("yarn selector header has no selectors")
	}
	return names, nil
}

func splitYarnSelectors(header string) []string {
	out, err := splitYarnSelectorsStrict(header)
	if err != nil {
		return nil
	}
	return out
}

func splitYarnSelectorsStrict(header string) ([]string, error) {
	var out []string
	start := 0
	var quote byte
	escaped := false
	for i := 0; i < len(header); i++ {
		c := header[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if quote == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ',' {
			out = append(out, header[start:i])
			start = i + 1
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("unterminated quoted yarn selector")
	}
	out = append(out, header[start:])
	return out, nil
}

// parseYarnVersionLine parses 'version "1.2.3"' classic v1.
func parseYarnVersionLine(vline string) (string, bool) {
	vline = strings.TrimSpace(vline)
	if !strings.HasPrefix(vline, "version") {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(vline, "version"))
	if len(rest) < 2 || !strings.HasPrefix(rest, "\"") || !strings.HasSuffix(rest, "\"") {
		return "", false
	}
	value, err := strconv.Unquote(rest)
	if err != nil {
		return "", false
	}
	return value, true
}

// yarnEntryName maps a "name@range" key to the package name (handles scoped).
func yarnEntryName(key string) string {
	at := strings.LastIndex(key, "@")
	if at <= 0 {
		return ""
	}
	name := key[:at]
	// Reject protocol/workspace references.
	if strings.Contains(name, ",") || name == "" {
		return ""
	}
	return strings.Trim(name, "\"")
}

// nameFromNodeModulesPath derives the package name from a
// node_modules/... path in package-lock.json packages.
func nameFromNodeModulesPath(path string) string {
	if idx := strings.LastIndex(path, "/node_modules/"); idx >= 0 {
		return path[idx+len("/node_modules/"):]
	}
	if strings.HasPrefix(path, "node_modules/") {
		return strings.TrimPrefix(path, "node_modules/")
	}
	return path
}

func validPackageLockPath(path string) bool {
	if path == "" {
		return true
	}
	if !strings.HasPrefix(path, "node_modules/") {
		return false
	}
	name := nameFromNodeModulesPath(path)
	return validNPMName(name)
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml (lockfileVersion 6/9)
// ---------------------------------------------------------------------------

func parsePnpmLock(uri string, data []byte) ([]Dependency, []ManifestIssue, error) {
	var doc struct {
		LockfileVersion any                    `yaml:"lockfileVersion"`
		Packages        map[string]pnpmPackage `yaml:"packages"`
		Snapshots       map[string]pnpmPackage `yaml:"snapshots"`
	}
	if err := validatePnpmYAML(data); err != nil {
		return nil, nil, fmt.Errorf("dependency: pnpm-lock.yaml rejected: %w", err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, fmt.Errorf("dependency: pnpm-lock.yaml parse: %w", err)
	}
	if err := root.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("dependency: pnpm-lock.yaml parse: %w", err)
	}
	ver := pnpmLockVersion(doc.LockfileVersion)
	if ver != 6 && ver != 9 {
		return nil, []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
			Message:    fmt.Sprintf("pnpm-lock.yaml lockfileVersion %v unsupported", doc.LockfileVersion),
			Limitation: "仅支持 lockfileVersion 6/9"}}, nil
	}
	var deps []Dependency
	var issues []ManifestIssue
	seen := map[string]bool{}
	appendEntry := func(section, path string, p pnpmPackage) {
		id, version, ok := pnpmEntryIdentity(path, p.Version)
		ptr := "/" + section + "/" + escapeYAMLKey(path)
		if !ok {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message:    fmt.Sprintf("pnpm-lock entry %q has no exact package version", path),
				Limitation: "packages/snapshots 仅接受可确定的 registry 精确版本",
				Pointer:    ptr})
			return
		}
		normalizedVersion, err := (npmAdapter{}).NormalizeExact(version)
		if err != nil {
			issues = append(issues, ManifestIssue{Code: "DEPENDENCY_VERSION_AMBIGUOUS",
				Message: fmt.Sprintf("pnpm-lock version %q not exact", version), Pointer: ptr})
			return
		}
		key := normalizeNPMName(id) + "\x00" + normalizedVersion
		if seen[key] {
			return
		}
		seen[key] = true
		addNpmDependency(&deps, id, normalizedVersion, uri, ptr, false, "pnpm-lock.yaml")
	}
	for _, path := range sortedKeysS(doc.Packages) {
		appendEntry("packages", path, doc.Packages[path])
	}
	for _, path := range sortedKeysS(doc.Snapshots) {
		appendEntry("snapshots", path, doc.Snapshots[path])
	}
	return sortDeps(deps), issues, nil
}

type pnpmPackage struct {
	Version string `yaml:"version"`
}

// validatePnpmYAML enforces the repository-wide YAML safety boundary before
// decoding lockfile data. Explicit tags, aliases, merge keys and duplicate
// mapping keys are rejected; implicit YAML scalar tags remain allowed.
func validatePnpmYAML(data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return err
	}
	if root.Kind == 0 {
		return fmt.Errorf("empty YAML document")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return fmt.Errorf("multiple YAML documents are not supported")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	var walk func(*yaml.Node) error
	walk = func(node *yaml.Node) error {
		if node == nil {
			return nil
		}
		if node.Kind == yaml.AliasNode {
			return fmt.Errorf("YAML aliases are not supported")
		}
		if node.Anchor != "" {
			return fmt.Errorf("YAML anchors are not supported")
		}
		if node.Style&yaml.TaggedStyle != 0 {
			return fmt.Errorf("explicit YAML tag %q is not supported", node.Tag)
		}
		switch node.Kind {
		case yaml.DocumentNode:
			for _, child := range node.Content {
				if err := walk(child); err != nil {
					return err
				}
			}
		case yaml.MappingNode:
			seen := make(map[string]struct{}, len(node.Content)/2)
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				if key.Kind != yaml.ScalarNode || key.Value == "" {
					return fmt.Errorf("YAML mapping keys must be non-empty scalars")
				}
				if key.Value == "<<" {
					return fmt.Errorf("YAML merge keys are not supported")
				}
				if _, exists := seen[key.Value]; exists {
					return fmt.Errorf("duplicate YAML key %q", key.Value)
				}
				seen[key.Value] = struct{}{}
				if err := walk(key); err != nil {
					return err
				}
				if err := walk(value); err != nil {
					return err
				}
			}
		case yaml.SequenceNode:
			for _, child := range node.Content {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(&root)
}

func pnpmLockVersion(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case float64:
		return int(t)
	case string:
		var n int
		_, _ = fmt.Sscanf(t, "%d", &n)
		return n
	default:
		return 0
	}
}

// pnpmEntryName extracts package name from a /name@version or /name path.
func pnpmEntryName(path string) string {
	name, _, ok := pnpmEntryIdentity(path, "")
	if ok {
		return name
	}
	return strings.TrimPrefix(path, "/")
}

// pnpmEntryIdentity handles v6 /name@version keys and v9 name@version keys.
// If the value contains an explicit version, the key is checked for a
// matching exact version before it is accepted.
func pnpmEntryIdentity(path, explicitVersion string) (name, version string, ok bool) {
	p := strings.TrimPrefix(strings.TrimSpace(path), "/")
	if p == "" {
		return "", "", false
	}
	// pnpm peer-suffixes are part of the lock key, not the package identity.
	if peer := strings.IndexByte(p, '('); peer >= 0 {
		p = p[:peer]
	}
	if explicitVersion != "" {
		normalizedExplicit, err := (npmAdapter{}).NormalizeExact(explicitVersion)
		if err != nil {
			return "", explicitVersion, false
		}
		at := strings.LastIndexByte(p, '@')
		for at > 0 {
			name = p[:at]
			keyVersion := stripPnpmPeerSuffix(p[at+1:])
			normalizedKey, keyErr := (npmAdapter{}).NormalizeExact(keyVersion)
			if keyErr == nil && normalizedKey == normalizedExplicit && validNPMName(name) {
				return name, normalizedExplicit, true
			}
			at = strings.LastIndexByte(p[:at], '@')
		}
		return "", explicitVersion, false
	}
	for i := len(p) - 1; i > 0; i-- {
		if p[i] != '@' {
			continue
		}
		candidateName := p[:i]
		candidateVersion := stripPnpmPeerSuffix(p[i+1:])
		if !validNPMName(candidateName) {
			continue
		}
		if normalized, err := (npmAdapter{}).NormalizeExact(candidateVersion); err == nil {
			return candidateName, normalized, true
		}
	}
	return "", "", false
}

func stripPnpmPeerSuffix(version string) string {
	if idx := strings.IndexByte(version, '_'); idx >= 0 {
		version = version[:idx]
	}
	return strings.TrimSpace(version)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func addNpmDependency(deps *[]Dependency, name, ver, uri, ptr string, direct bool, kind string) {
	norm := normalizeNPMName(name)
	if !validNPMName(norm) {
		return
	}
	parsed, err := npmsemver.ParseExact(ver)
	if err != nil {
		return
	}
	ver = parsed.Normalized()
	*deps = append(*deps, Dependency{
		Ecosystem: EcosystemNPM, NormalizedName: norm, ExactVersion: ver, PURL: npmPURL(norm, ver), HasExact: true,
		Source: DepSource{URI: uri, Pointer: ptr, Direct: direct, Manifest: kind, ParserVer: ParserVersion},
	})
}

func npmPURL(name, version string) string {
	name = normalizeNPMName(name)
	path := name
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(strings.TrimPrefix(name, "@"), "/", 2)
		if len(parts) == 2 {
			path = "%40" + parts[0] + "/" + parts[1]
		}
	}
	if version != "" {
		path += "@" + version
	}
	return "pkg:npm/" + path
}

func pypiPURL(name, version string) string {
	purl := "pkg:pypi/" + normalizePyPIName(name)
	if version != "" {
		purl += "@" + version
	}
	return purl
}

// normalizePyPIName applies PEP 503 normalization: lowercase, collapse
// [-_.] runs to a single hyphen.
func normalizePyPIName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	var b strings.Builder
	prevSep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			if !prevSep {
				b.WriteByte('-')
			}
			prevSep = true
			continue
		}
		if !validPypiChar(c) {
			return ""
		}
		b.WriteByte(c)
		prevSep = false
	}
	out := strings.Trim(b.String(), "-")
	return out
}

func validPypiChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// normalizeNPMName lowercases and preserves @scope/name.
func normalizeNPMName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func validNPMName(name string) bool {
	name = normalizeNPMName(name)
	if name == "" || strings.ContainsAny(name, "\\:()") {
		return false
	}
	if strings.HasPrefix(name, "@") {
		if strings.Count(name, "/") != 1 {
			return false
		}
		slash := strings.IndexByte(name, '/')
		return slash > 1 && slash < len(name)-1 &&
			validNPMNamePart(name[1:slash]) &&
			validNPMNamePart(name[slash+1:])
	}
	return !strings.Contains(name, "/") && validNPMNamePart(name)
}

func validNPMNamePart(part string) bool {
	if part == "" || part == "." || part == ".." {
		return false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func isWorkspaceOrFileOrGit(v string) bool {
	lower := strings.ToLower(v)
	return strings.HasPrefix(lower, "workspace:") || strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "git") ||
		strings.HasPrefix(lower, "link:") || strings.HasPrefix(lower, "http")
}

func npmsemverExact(v string) bool {
	_, err := npmsemver.ParseExact(v)
	return err == nil
}

func sortDeps(deps []Dependency) []Dependency {
	sort.SliceStable(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].NormalizedName != deps[j].NormalizedName {
			return deps[i].NormalizedName < deps[j].NormalizedName
		}
		if deps[i].ExactVersion != deps[j].ExactVersion {
			return deps[i].ExactVersion < deps[j].ExactVersion
		}
		return deps[i].Source.Pointer < deps[j].Source.Pointer
	})
	return deps
}

func sortedKeysS[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func escapeJSONPtr(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func escapeYAMLKey(s string) string {
	return escapeJSONPtr(s)
}

func issuesFor(err error, uri, kind string) []ManifestIssue {
	return []ManifestIssue{{Code: "DEPENDENCY_VERSION_AMBIGUOUS", Message: kind + " parse error: " + err.Error()}}
}

// ParserVersion is the frozen parser version contributed to facts and evidence.
const ParserVersion = "dependency.parser/v1"
