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
	"context"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var supportedFrameworks = map[string]string{
	"anthropic": "anthropic", "autogen": "autogen", "crewai": "crewai",
	"haystack-ai": "haystack-ai", "instructor": "instructor", "langchain": "langchain",
	"llama-index": "llama-index", "openai": "openai", "pydantic-ai": "pydantic-ai",
	"semantic-kernel": "semantic-kernel",
}

type inferredAgent struct {
	Name         string
	EntryURI     string
	ManifestKind string
	ConfigFile   contract.Node
	EntryFile    contract.Node
	Frameworks   []string
	Evidence     []contract.Evidence
}

func inferAgentFromProject(ctx context.Context, exec contract.ExecutionContext, graph artifactGraph, artifactID string, evidenceByFile map[string]contract.Evidence, blobsByDigest map[string][]byte) (*inferredAgent, error) {
	var configs, entries []contract.Node
	for _, file := range graph.Files {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		typ, _ := fileProperty(file, "file_type")
		signal, _, _, ok := discoverSignal(fileURI(file), typ)
		if !ok {
			continue
		}
		switch signal {
		case SignalPythonConfig:
			configs = append(configs, file)
		case SignalPythonEntry:
			entries = append(entries, file)
		}
	}
	if len(configs) != 1 || len(entries) != 1 || artifactID == "" {
		return nil, nil
	}
	config, entry := configs[0], entries[0]
	// Discovery is the single source of eligible, successfully read candidates.
	// Never reopen rejected/oversized configurations or excluded resources here.
	configEvidence, configOK := evidenceByFile[config.ID]
	entryEvidence, entryOK := evidenceByFile[entry.ID]
	if !configOK || !entryOK || !evidenceForFile(configEvidence, config, artifactID) || !evidenceForFile(entryEvidence, entry, artifactID) {
		return nil, nil
	}
	digest, _ := fileProperty(config, "blob_digest")
	data, ok := blobsByDigest[digest]
	if !ok {
		return nil, nil
	}
	project, ok := parseProjectConfig(fileURI(config), data)
	if !ok {
		return nil, nil
	}
	evidence := []contract.Evidence{entryEvidence}
	for _, field := range project.fields {
		item, err := projectFieldEvidence(artifactID, config, digest, field)
		if err != nil {
			return nil, err
		}
		evidence = append(evidence, item)
	}
	if len(evidence) < 3 {
		return nil, nil
	}
	sortEvidence(evidence)
	return &inferredAgent{Name: project.name, EntryURI: fileURI(entry), ManifestKind: project.manifestKind, ConfigFile: config, EntryFile: entry, Frameworks: project.frameworks, Evidence: evidence}, nil
}

func evidenceForFile(e contract.Evidence, file contract.Node, artifactID string) bool {
	digest, _ := fileProperty(file, "blob_digest")
	return e.ID != "" && e.SourceNodeID == file.ID && e.ArtifactID == logicalArtifactID(artifactID) && e.URI == fileURI(file) && e.Digest == digest
}

func projectFieldEvidence(artifactID string, file contract.Node, digest string, field projectField) (contract.Evidence, error) {
	e, err := markerEvidence(artifactID, file.ID, fileURI(file), digest, field.label)
	if err != nil {
		return e, err
	}
	e.Location = contract.Location{StartByte: uint64Pointer(uint64(field.start)), EndByte: uint64Pointer(uint64(field.end))}
	e.ID, err = common.StableID("evidence", map[string]any{
		"source_node_id": e.SourceNodeID, "uri": e.URI, "location": e.Location,
		"fact_level": e.FactLevel, "producer": e.Producer, "producer_version": e.ProducerVersion,
		"preview_digest": common.SHA256Hex([]byte(e.Preview)),
	})
	return e, err
}

func fileURI(file contract.Node) string { value, _ := fileProperty(file, "uri"); return value }

func fileProperty(file contract.Node, key string) (string, bool) {
	properties, err := propertiesOf(file)
	if err != nil {
		return "", false
	}
	value, ok := properties[key].(string)
	return value, ok
}

func validInferredName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for index, char := range name {
		if char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			continue
		}
		if index == 0 || !strings.ContainsRune("._-", char) {
			return false
		}
	}
	return true
}

func inferredProfileFacts(ctx context.Context, exec contract.ExecutionContext, inferred *inferredAgent, artifactID string) (ProfileFacts, error) {
	if inferred == nil || len(inferred.Evidence) < 3 || inferred.ManifestKind == "" {
		return ProfileFacts{}, common.NewError(common.ErrorStoreSchemaInvalid, "inferred profile evidence is incomplete", nil, nil)
	}
	return buildProfileFactsWithLevel(exec.JobID, artifactID, inferred.ConfigFile, "Agent", inferred.ManifestKind, inferred.Name, inferred.EntryURI, []profileDeclaration{}, contract.FactInference)
}
