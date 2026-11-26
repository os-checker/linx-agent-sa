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
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

const agentManifestSchemaID = "https://linx.example/schemas/agent-manifest-v1.json"

const (
	maxAgentManifestBytes = 1 << 20
	maxAgentManifestDepth = 64
	maxAgentManifestNodes = 100000
	maxProfileKeyChars    = 2048
)

var (
	//go:embed assets/agent-manifest-v1.json
	agentManifestSchemaAsset embed.FS
	agentManifestSchemaOnce  sync.Once
	agentManifestSchema      *jsonschema.Schema
	agentManifestSchemaErr   error
)

var ErrInvalidAgentManifest = errors.New("profile: invalid agent manifest")

var errProfileReadLimit = errors.New("profile: marker exceeds read limit")
var errProfileIdentityInvalid = errors.New("profile: output identity is not representable")
var errProfileOutputQuota = errors.New("profile: output operation quota exceeded")

var (
	ErrSkillFrontmatterMissing = errors.New("profile: skill frontmatter is missing")
	ErrInvalidSkillFrontmatter = errors.New("profile: invalid skill frontmatter")
)

// AgentManifest is the typed projection of agent-manifest-v1. Optional arrays
// are always initialized so later profile stages cannot observe nil sets.
type AgentManifest struct {
	SchemaVersion string
	Name          string
	Version       string
	Entry         string
	Language      string
	Permissions   []string
	Tools         []string
	Endpoints     []string
	Dependencies  []string
}

// SkillFrontmatter is the minimum identity projection accepted from the first
// YAML frontmatter block of a SKILL.md. Resource keys are retained only as
// classification metadata and never participate in profile identity.
type SkillFrontmatter struct {
	Name        string
	Description string
	Resources   []string
	Permissions []string
}

// ProfileFacts contains the graph facts created after a valid agent manifest
// has also resolved to a File in the same Artifact.
type ProfileFacts struct {
	ProfileNode  contract.Node
	ManifestNode contract.Node
	Nodes        []contract.Node
	Relations    []contract.Relation
}

type profileDeclaration struct {
	NodeType     string
	PolicyTag    string
	Scope        string
	ToolIdentity string
	ConfigDigest string
	Scheme       string
	Host         string
	Port         any
	PathTemplate string
}

// ParseAgentManifest parses one safe YAML document and validates its JSON
// projection against the embedded authoritative agent-manifest-v1 schema.
func ParseAgentManifest(data []byte) (AgentManifest, error) {
	if !utf8.Valid(data) {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	object, err := parseSafeYAMLDocument(data)
	if err != nil {
		return AgentManifest{}, fmt.Errorf("%w: yaml document is invalid", ErrInvalidAgentManifest)
	}
	if err := validateAgentManifestSchema(object); err != nil {
		return AgentManifest{}, fmt.Errorf("%w: schema validation failed", ErrInvalidAgentManifest)
	}
	manifest, err := mapAgentManifest(object)
	if err != nil {
		return AgentManifest{}, fmt.Errorf("%w: manifest projection is invalid", ErrInvalidAgentManifest)
	}
	normalizedEntry, err := normalizeAgentEntryPath(manifest.Entry)
	if err != nil {
		return AgentManifest{}, fmt.Errorf("%w: entry path is invalid", ErrInvalidAgentManifest)
	}
	manifest.Entry = normalizedEntry
	if _, err := agentDeclarations(manifest); err != nil {
		return AgentManifest{}, err
	}
	return manifest, nil
}

// ParseSkillFrontmatter accepts only a leading `---` delimited YAML mapping.
// Everything after the closing delimiter is Markdown content and is ignored.
func ParseSkillFrontmatter(data []byte) (SkillFrontmatter, error) {
	if int64(len(data)) > maxAgentManifestBytes || !utf8.Valid(data) {
		return SkillFrontmatter{}, ErrInvalidSkillFrontmatter
	}
	frontmatter, present, err := extractSkillFrontmatter(data)
	if err != nil {
		return SkillFrontmatter{}, err
	}
	if !present {
		return SkillFrontmatter{}, ErrSkillFrontmatterMissing
	}
	object, err := parseSafeYAMLDocument(frontmatter)
	if err != nil {
		return SkillFrontmatter{}, fmt.Errorf("%w: yaml mapping is invalid", ErrInvalidSkillFrontmatter)
	}
	name, nameOK := object["name"].(string)
	description, descriptionOK := object["description"].(string)
	if !nameOK || strings.TrimSpace(name) == "" || !descriptionOK || strings.TrimSpace(description) == "" {
		return SkillFrontmatter{}, fmt.Errorf("%w: name and description are required", ErrInvalidSkillFrontmatter)
	}
	resources := make([]string, 0, 3)
	for _, key := range []string{"scripts", "references", "assets"} {
		if _, exists := object[key]; exists {
			resources = append(resources, key)
		}
	}
	permissions := []string{}
	if raw, exists := object["permissions"]; exists {
		items, ok := raw.([]any)
		if !ok {
			return SkillFrontmatter{}, fmt.Errorf("%w: permissions must be an array", ErrInvalidSkillFrontmatter)
		}
		for _, item := range items {
			value, ok := item.(string)
			if !ok {
				return SkillFrontmatter{}, fmt.Errorf("%w: permission must be a string", ErrInvalidSkillFrontmatter)
			}
			permissions = append(permissions, value)
		}
	}
	if _, err := permissionDeclarations(permissions, ErrInvalidSkillFrontmatter); err != nil {
		return SkillFrontmatter{}, err
	}
	sort.Strings(permissions)
	return SkillFrontmatter{
		Name:        strings.TrimSpace(name),
		Description: strings.TrimSpace(description),
		Resources:   resources,
		Permissions: permissions,
	}, nil
}

func extractSkillFrontmatter(data []byte) ([]byte, bool, error) {
	firstEnd := bytes.IndexByte(data, '\n')
	firstLine := data
	position := len(data)
	if firstEnd >= 0 {
		firstLine = data[:firstEnd]
		position = firstEnd + 1
	}
	firstLine = bytes.TrimSuffix(firstLine, []byte{'\r'})
	if string(firstLine) != "---" {
		return nil, false, nil
	}
	contentStart := position
	for position <= len(data) {
		lineEnd := bytes.IndexByte(data[position:], '\n')
		line := data[position:]
		next := len(data)
		if lineEnd >= 0 {
			next = position + lineEnd
			line = data[position:next]
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if string(line) == "---" {
			return data[contentStart:position], true, nil
		}
		if lineEnd < 0 {
			break
		}
		position = next + 1
	}
	return nil, true, ErrInvalidSkillFrontmatter
}

func mapAgentManifest(object map[string]any) (AgentManifest, error) {
	manifest := AgentManifest{
		Permissions:  []string{},
		Tools:        []string{},
		Endpoints:    []string{},
		Dependencies: []string{},
	}
	readString := func(key string) (string, bool) {
		value, ok := object[key].(string)
		return value, ok
	}
	var ok bool
	if manifest.SchemaVersion, ok = readString("schema_version"); !ok {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	if manifest.Name, ok = readString("name"); !ok {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	if manifest.Version, ok = readString("version"); !ok {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	if manifest.Entry, ok = readString("entry"); !ok {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	if manifest.Language, ok = readString("language"); !ok {
		return AgentManifest{}, ErrInvalidAgentManifest
	}
	for key, target := range map[string]*[]string{
		"permissions":  &manifest.Permissions,
		"tools":        &manifest.Tools,
		"endpoints":    &manifest.Endpoints,
		"dependencies": &manifest.Dependencies,
	} {
		value, exists := object[key]
		if !exists {
			continue
		}
		items, ok := value.([]any)
		if !ok {
			return AgentManifest{}, ErrInvalidAgentManifest
		}
		for _, item := range items {
			text, ok := item.(string)
			if !ok {
				return AgentManifest{}, ErrInvalidAgentManifest
			}
			*target = append(*target, text)
		}
		sort.Strings(*target)
	}
	return manifest, nil
}

func validateAgentManifestSchema(object map[string]any) error {
	agentManifestSchemaOnce.Do(func() {
		raw, err := agentManifestSchemaAsset.ReadFile("assets/agent-manifest-v1.json")
		if err != nil {
			agentManifestSchemaErr = err
			return
		}
		var document map[string]any
		if err := json.Unmarshal(raw, &document); err != nil {
			agentManifestSchemaErr = err
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource(agentManifestSchemaID, document); err != nil {
			agentManifestSchemaErr = err
			return
		}
		agentManifestSchema, agentManifestSchemaErr = compiler.Compile(agentManifestSchemaID)
	})
	if agentManifestSchemaErr != nil || agentManifestSchema == nil {
		return ErrInvalidAgentManifest
	}
	if err := agentManifestSchema.Validate(object); err != nil {
		return ErrInvalidAgentManifest
	}
	return nil
}

func parseSafeYAMLDocument(data []byte) (map[string]any, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("yaml stream contains multiple documents")
		}
		return nil, err
	}
	if err := validateSafeYAMLNode(&document, ""); err != nil {
		return nil, err
	}
	value, err := yamlNodeToJSONValue(&document)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("yaml document root is not an object")
	}
	return object, nil
}

func validateSafeYAMLNode(node *yaml.Node, pointer string) error {
	state := yamlValidationState{}
	return validateSafeYAMLNodeWithState(node, pointer, 1, &state)
}

type yamlValidationState struct {
	nodes int
}

func validateSafeYAMLNodeWithState(node *yaml.Node, pointer string, depth int, state *yamlValidationState) error {
	if node == nil {
		return errors.New("nil yaml node")
	}
	state.nodes++
	if depth > maxAgentManifestDepth || state.nodes > maxAgentManifestNodes {
		return errors.New("yaml document exceeds safety limits")
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode || node.Style&yaml.TaggedStyle != 0 {
		return errors.New("yaml anchors, aliases and explicit tags are not allowed")
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) != 1 {
			return errors.New("yaml document must contain one root node")
		}
		return validateSafeYAMLNodeWithState(node.Content[0], pointer, depth+1, state)
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return errors.New("yaml mapping has an invalid pair count")
		}
		seen := map[string]struct{}{}
		for index := 0; index < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Style&yaml.TaggedStyle != 0 {
				return errors.New("yaml mapping key must be an untagged string")
			}
			if key.Value == "<<" {
				return errors.New("yaml merge keys are not allowed")
			}
			if _, exists := seen[key.Value]; exists {
				return errors.New("yaml mapping contains a duplicate key")
			}
			seen[key.Value] = struct{}{}
			if err := validateSafeYAMLNodeWithState(value, pointer+"/"+escapeJSONPointer(key.Value), depth+1, state); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			if err := validateSafeYAMLNodeWithState(child, pointer+"/"+strconv.Itoa(index), depth+1, state); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!str", "!!bool", "!!int", "!!float", "!!null":
		default:
			return errors.New("yaml scalar tag is not allowed")
		}
	default:
		return errors.New("yaml node kind is not allowed")
	}
	return nil
}

func yamlNodeToJSONValue(node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.DocumentNode:
		return yamlNodeToJSONValue(node.Content[0])
	case yaml.MappingNode:
		object := make(map[string]any, len(node.Content)/2)
		for index := 0; index < len(node.Content); index += 2 {
			value, err := yamlNodeToJSONValue(node.Content[index+1])
			if err != nil {
				return nil, err
			}
			object[node.Content[index].Value] = value
		}
		return object, nil
	case yaml.SequenceNode:
		items := make([]any, len(node.Content))
		for index, child := range node.Content {
			value, err := yamlNodeToJSONValue(child)
			if err != nil {
				return nil, err
			}
			items[index] = value
		}
		return items, nil
	case yaml.ScalarNode:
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
				return nil, errors.New("yaml boolean is invalid")
			}
		case "!!int", "!!float":
			return json.Number(node.Value), nil
		case "!!null":
			return nil, nil
		}
	}
	return nil, errors.New("yaml value is invalid")
}

func escapeJSONPointer(value string) string {
	value = strings.ReplaceAll(value, "~", "~0")
	return strings.ReplaceAll(value, "/", "~1")
}

func normalizeAgentEntry(entry string) (string, error) {
	path, err := safeAgentEntryPath(entry)
	if err != nil {
		return "", err
	}
	return path.URI, nil
}

func normalizeAgentEntryPath(entry string) (string, error) {
	path, err := safeAgentEntryPath(entry)
	if err != nil {
		return "", err
	}
	return path.Normalized, nil
}

type agentEntryPath struct {
	Normalized string
	URI        string
}

func safeAgentEntryPath(entry string) (agentEntryPath, error) {
	if !utf8.ValidString(entry) || strings.ContainsRune(entry, '\x00') || strings.ContainsRune(entry, '\\') {
		return agentEntryPath{}, ErrInvalidAgentManifest
	}
	if entry == "" || strings.HasPrefix(entry, "/") || isWindowsAbsolutePath(entry) {
		return agentEntryPath{}, ErrInvalidAgentManifest
	}
	parts := strings.Split(entry, "/")
	normalizedParts := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "":
			return agentEntryPath{}, ErrInvalidAgentManifest
		case ".":
			continue
		case "..":
			return agentEntryPath{}, ErrInvalidAgentManifest
		default:
			normalizedParts = append(normalizedParts, part)
		}
	}
	if len(normalizedParts) == 0 {
		return agentEntryPath{}, ErrInvalidAgentManifest
	}
	normalized := strings.Join(normalizedParts, "/")
	u := url.URL{Scheme: "artifact", Path: "/" + normalized}
	return agentEntryPath{Normalized: normalized, URI: u.String()}, nil
}

func isWindowsAbsolutePath(value string) bool {
	return len(value) >= 2 && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) && value[1] == ':'
}

func readBlobForAgentManifest(ctx context.Context, blobs contract.BlobReader, digest string) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	stat, err := blobs.Stat(ctx, digest)
	if err != nil {
		return nil, profileReadError(err)
	}
	if stat.Size < 0 {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile blob size is invalid", nil, nil)
	}
	if stat.Size > maxAgentManifestBytes {
		return nil, errProfileReadLimit
	}
	reader, err := blobs.Open(ctx, digest, contract.BlobRange{Length: stat.Size})
	if err != nil {
		return nil, profileReadError(err)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxAgentManifestBytes+1))
	if err != nil {
		return nil, profileReadError(err)
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if int64(len(data)) != stat.Size {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "profile blob size changed while reading", nil, nil)
	}
	return data, nil
}

func profileReadError(err error) error {
	var structured common.StructuredError
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.As(err, &structured) {
		return err
	}
	return common.NewError(common.ErrorStoreIO, "profile blob read failed", nil, err)
}

func findFileByURI(files []contract.Node, uri string) (contract.Node, bool) {
	for _, file := range files {
		properties, err := propertiesOf(file)
		if err != nil {
			continue
		}
		if value, ok := properties["uri"].(string); ok && value == uri {
			return file, true
		}
	}
	return contract.Node{}, false
}

func buildAgentProfileFacts(jobID, artifactID string, manifestFile contract.Node, manifest AgentManifest, entryURI string) (ProfileFacts, error) {
	declarations, err := agentDeclarations(manifest)
	if err != nil {
		return ProfileFacts{}, err
	}
	if profileFactsOperationCount(len(declarations)) > maxProfileMutationOperations {
		return ProfileFacts{}, fmt.Errorf("%w: formal Agent facts exceed the operation limit", errProfileOutputQuota)
	}
	return buildProfileFactsWithLevel(jobID, artifactID, manifestFile, "Agent", SignalAgentManifest, manifest.Name, entryURI, declarations, contract.FactObservation)
}

func profileFactsOperationCount(declarations int) int {
	return 4 + 2*declarations
}

func validateProfileKey(value []byte) error {
	characters := utf8.RuneCount(value)
	if characters == 0 || characters > maxProfileKeyChars {
		return fmt.Errorf("%w: canonical key exceeds the schema limit", errProfileIdentityInvalid)
	}
	return nil
}

func buildSkillProfileFacts(jobID, artifactID string, skillFile contract.Node, frontmatter SkillFrontmatter) (ProfileFacts, error) {
	declarations, err := permissionDeclarations(frontmatter.Permissions, ErrInvalidSkillFrontmatter)
	if err != nil {
		return ProfileFacts{}, err
	}
	if profileFactsOperationCount(len(declarations)) > maxProfileMutationOperations {
		return ProfileFacts{}, fmt.Errorf("%w: formal SKILL facts exceed the operation limit", errProfileOutputQuota)
	}
	sort.SliceStable(declarations, func(i, j int) bool { return declarationSortKey(declarations[i]) < declarationSortKey(declarations[j]) })
	return buildProfileFacts(jobID, artifactID, skillFile, "SKILL", SignalSkillManifest, frontmatter.Name, skillFileURI(skillFile), declarations)
}

func skillFileURI(file contract.Node) string {
	properties, err := propertiesOf(file)
	if err != nil {
		return ""
	}
	uri, _ := properties["uri"].(string)
	return uri
}

func buildProfileFacts(jobID, artifactID string, manifestFile contract.Node, profileKind, manifestKind, name, entryURI string, declarations []profileDeclaration) (ProfileFacts, error) {
	return buildProfileFactsWithLevel(jobID, artifactID, manifestFile, profileKind, manifestKind, name, entryURI, declarations, contract.FactObservation)
}

func buildProfileFactsWithLevel(jobID, artifactID string, manifestFile contract.Node, profileKind, manifestKind, name, entryURI string, declarations []profileDeclaration, factLevel contract.FactLevel) (ProfileFacts, error) {
	profileProperties := map[string]any{
		"name":        name,
		"entry_uri":   entryURI,
		"artifact_id": artifactID,
		"fact_level":  string(factLevel),
	}
	profileIdentity := map[string]any{
		"artifact_id": artifactID,
		"type":        profileKind,
		"entry_uri":   entryURI,
		"name":        name,
	}
	profileKey, err := common.CanonicalJSON(profileIdentity)
	if err != nil {
		return ProfileFacts{}, err
	}
	if err := validateProfileKey(profileKey); err != nil {
		return ProfileFacts{}, err
	}
	profileID, err := common.StableID("node", profileIdentity)
	if err != nil {
		return ProfileFacts{}, err
	}
	profilePropertiesJSON, err := common.CanonicalJSON(profileProperties)
	if err != nil {
		return ProfileFacts{}, err
	}
	profileNode := contract.Node{
		ID:              profileID,
		JobID:           jobID,
		Type:            profileKind,
		CanonicalKey:    string(profileKey),
		Properties:      profilePropertiesJSON,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
	}

	manifestProperties := map[string]any{
		"file_id":          manifestFile.ID,
		"manifest_kind":    manifestKind,
		"document_pointer": "/",
	}
	manifestKey, err := common.CanonicalJSON(manifestProperties)
	if err != nil {
		return ProfileFacts{}, err
	}
	if err := validateProfileKey(manifestKey); err != nil {
		return ProfileFacts{}, err
	}
	manifestID, err := common.StableID("node", manifestProperties)
	if err != nil {
		return ProfileFacts{}, err
	}
	manifestNode := contract.Node{
		ID:              manifestID,
		JobID:           jobID,
		Type:            "Manifest",
		CanonicalKey:    string(manifestKey),
		Properties:      manifestKey,
		Producer:        CapabilityID,
		ProducerVersion: CapabilityVersion,
	}
	nodes := []contract.Node{profileNode, manifestNode}

	profilesKey, err := common.CanonicalJSON([]any{profileKind, entryURI})
	if err != nil {
		return ProfileFacts{}, err
	}
	if err := validateProfileKey(profilesKey); err != nil {
		return ProfileFacts{}, err
	}
	profilesID, err := common.StableID("relation", map[string]any{
		"type":             "profiles",
		"from":             artifactID,
		"to":               profileID,
		"relation_key":     string(profilesKey),
		"producer":         CapabilityID,
		"producer_version": CapabilityVersion,
	})
	if err != nil {
		return ProfileFacts{}, err
	}
	declaresKey := manifestID
	declaresID, err := common.StableID("relation", map[string]any{
		"type":             "declares",
		"from":             profileID,
		"to":               manifestID,
		"relation_key":     declaresKey,
		"producer":         CapabilityID,
		"producer_version": CapabilityVersion,
	})
	if err != nil {
		return ProfileFacts{}, err
	}
	emptyProperties := json.RawMessage(`{}`)
	relations := []contract.Relation{
		{ID: profilesID, JobID: jobID, Type: "profiles", FromNode: artifactID, ToNode: profileID, RelationKey: string(profilesKey), Properties: emptyProperties, Producer: CapabilityID, ProducerVersion: CapabilityVersion},
		{ID: declaresID, JobID: jobID, Type: "declares", FromNode: profileID, ToNode: manifestID, RelationKey: declaresKey, Properties: json.RawMessage(`{}`), Producer: CapabilityID, ProducerVersion: CapabilityVersion},
	}
	for _, declaration := range declarations {
		node, err := buildDeclarationNode(jobID, profileID, declaration)
		if err != nil {
			return ProfileFacts{}, err
		}
		nodes = append(nodes, node)
		declaresID, err := common.StableID("relation", map[string]any{
			"type":             "declares",
			"from":             profileID,
			"to":               node.ID,
			"relation_key":     node.ID,
			"producer":         CapabilityID,
			"producer_version": CapabilityVersion,
		})
		if err != nil {
			return ProfileFacts{}, err
		}
		relations = append(relations, contract.Relation{
			ID:              declaresID,
			JobID:           jobID,
			Type:            "declares",
			FromNode:        profileID,
			ToNode:          node.ID,
			RelationKey:     node.ID,
			Properties:      json.RawMessage(`{}`),
			Producer:        CapabilityID,
			ProducerVersion: CapabilityVersion,
		})
	}
	return ProfileFacts{ProfileNode: profileNode, ManifestNode: manifestNode, Nodes: nodes, Relations: relations}, nil
}

func agentDeclarations(manifest AgentManifest) ([]profileDeclaration, error) {
	declarations, err := permissionDeclarations(manifest.Permissions, ErrInvalidAgentManifest)
	if err != nil {
		return nil, err
	}
	for _, raw := range manifest.Tools {
		identity := strings.TrimSpace(raw)
		if identity == "" {
			return nil, fmt.Errorf("%w: tool identity is empty", ErrInvalidAgentManifest)
		}
		declarations = append(declarations, profileDeclaration{NodeType: "Tool", ToolIdentity: identity, ConfigDigest: common.SHA256Hex([]byte(identity))})
	}
	for _, raw := range manifest.Endpoints {
		declaration, err := parseEndpointDeclaration(raw)
		if err != nil {
			return nil, err
		}
		declarations = append(declarations, declaration)
	}
	sort.SliceStable(declarations, func(i, j int) bool {
		if declarations[i].NodeType != declarations[j].NodeType {
			return declarations[i].NodeType < declarations[j].NodeType
		}
		return declarationSortKey(declarations[i]) < declarationSortKey(declarations[j])
	})
	return declarations, nil
}

func permissionDeclarations(values []string, invalid error) ([]profileDeclaration, error) {
	declarations := make([]profileDeclaration, 0, len(values))
	for _, raw := range values {
		policyTag, scope, ok := strings.Cut(strings.TrimSpace(raw), "|")
		if !ok {
			policyTag, scope = strings.TrimSpace(raw), ""
		}
		if policyTag == "" {
			return nil, fmt.Errorf("%w: permission policy_tag is empty", invalid)
		}
		declarations = append(declarations, profileDeclaration{NodeType: "Permission", PolicyTag: policyTag, Scope: strings.TrimSpace(scope)})
	}
	return declarations, nil
}

func parseEndpointDeclaration(raw string) (profileDeclaration, error) {
	value := strings.TrimSpace(raw)
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !utf8.ValidString(value) {
		return profileDeclaration{}, fmt.Errorf("%w: endpoint is invalid", ErrInvalidAgentManifest)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return profileDeclaration{}, fmt.Errorf("%w: endpoint scheme is unsupported", ErrInvalidAgentManifest)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return profileDeclaration{}, fmt.Errorf("%w: endpoint host is empty", ErrInvalidAgentManifest)
	}
	var port any
	if u.Port() != "" {
		parsedPort, parseErr := strconv.Atoi(u.Port())
		if parseErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return profileDeclaration{}, fmt.Errorf("%w: endpoint port is invalid", ErrInvalidAgentManifest)
		}
		port = parsedPort
	}
	pathTemplate := u.EscapedPath()
	if pathTemplate == "" {
		pathTemplate = "/"
	}
	pathTemplate = path.Clean("/" + strings.TrimPrefix(pathTemplate, "/"))
	return profileDeclaration{NodeType: "Endpoint", Scheme: scheme, Host: host, Port: port, PathTemplate: pathTemplate}, nil
}

func declarationSortKey(declaration profileDeclaration) string {
	return fmt.Sprintf("%s|%s|%s|%s|%v|%s", declaration.PolicyTag, declaration.Scope, declaration.ToolIdentity, declaration.Scheme, declaration.Port, declaration.PathTemplate)
}

func buildDeclarationNode(jobID, profileID string, declaration profileDeclaration) (contract.Node, error) {
	var properties map[string]any
	var identity map[string]any
	switch declaration.NodeType {
	case "Permission":
		properties = map[string]any{"profile_id": profileID, "policy_tag": declaration.PolicyTag, "scope": declaration.Scope, "fact_level": string(contract.FactObservation)}
		identity = map[string]any{"profile_id": profileID, "policy_tag": declaration.PolicyTag, "scope": declaration.Scope, "fact_level": string(contract.FactObservation)}
	case "Tool":
		properties = map[string]any{"profile_id": profileID, "tool_identity": declaration.ToolIdentity, "config_digest": declaration.ConfigDigest}
		identity = map[string]any{"profile_id": profileID, "tool_identity": declaration.ToolIdentity, "config_digest": declaration.ConfigDigest}
	case "Endpoint":
		properties = map[string]any{"owner_node_id": profileID, "scheme": declaration.Scheme, "host": declaration.Host, "port": declaration.Port, "path_template": declaration.PathTemplate}
		identity = map[string]any{"owner_node_id": profileID, "scheme": declaration.Scheme, "host": declaration.Host, "port": declaration.Port, "path_template": declaration.PathTemplate}
	default:
		return contract.Node{}, fmt.Errorf("%w: unsupported profile declaration", ErrInvalidAgentManifest)
	}
	key, err := common.CanonicalJSON(identity)
	if err != nil {
		return contract.Node{}, err
	}
	if err := validateProfileKey(key); err != nil {
		return contract.Node{}, err
	}
	id, err := common.StableID("node", identity)
	if err != nil {
		return contract.Node{}, err
	}
	encoded, err := common.CanonicalJSON(properties)
	if err != nil {
		return contract.Node{}, err
	}
	return contract.Node{ID: id, JobID: jobID, Type: declaration.NodeType, CanonicalKey: string(key), Properties: encoded, Producer: CapabilityID, ProducerVersion: CapabilityVersion}, nil
}

// permissionDeclarationEvidence binds each permission to its own declaration.
// Duplicate declarations share a fact but retain all source locations.
func permissionDeclarationEvidence(artifactID string, facts ProfileFacts, uri, digest string, content []byte) ([]contract.Evidence, error) {
	var doc yaml.Node
	if len(content) == 0 {
		return nil, nil
	}
	if facts.ProfileNode.Type == "SKILL" {
		frontmatter, present, err := extractSkillFrontmatter(content)
		if err != nil || !present {
			return nil, ErrInvalidSkillFrontmatter
		}
		content = frontmatter
	}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, nil
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	root := doc.Content[0]
	nodes := map[[2]string]contract.Node{}
	for _, node := range facts.Nodes {
		if node.Type != "Permission" {
			continue
		}
		var p struct {
			Tag   string `json:"policy_tag"`
			Scope string `json:"scope"`
		}
		if err := json.Unmarshal(node.Properties, &p); err != nil {
			return nil, err
		}
		nodes[[2]string{p.Tag, p.Scope}] = node
	}
	var out []contract.Evidence
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "permissions" {
			continue
		}
		for index, item := range root.Content[i+1].Content {
			tag, scope, _ := strings.Cut(strings.TrimSpace(item.Value), "|")
			if node, ok := nodes[[2]string{strings.TrimSpace(tag), strings.TrimSpace(scope)}]; ok {
				location := contract.Location{JSONPointer: fmt.Sprintf("/permissions/%d", index)}
				// The policy tag is a vocabulary value; never expose a raw scope.
				preview := "权限声明：" + strings.TrimSpace(tag)
				id, err := common.StableID("evidence", map[string]any{"source_node_id": node.ID, "uri": uri, "location": location, "fact_level": contract.FactObservation, "producer": CapabilityID, "producer_version": CapabilityVersion, "preview_digest": common.SHA256Hex([]byte(preview))})
				if err != nil {
					return nil, err
				}
				out = append(out, contract.Evidence{ID: id, ArtifactID: logicalArtifactID(artifactID), SourceNodeID: node.ID, URI: uri, Location: location, Preview: preview, Digest: digest, Producer: CapabilityID, ProducerVersion: CapabilityVersion, FactLevel: contract.FactObservation, Confidence: contract.ConfidenceHigh})
			}
		}
	}
	return out, nil
}
