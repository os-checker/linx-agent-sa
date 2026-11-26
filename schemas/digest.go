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
	"fmt"
	"sort"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
)

type ruleFileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func canonicalRuleFileBytes(data []byte) ([]byte, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("rule file is not valid utf-8")
	}
	canonical := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	canonical = bytes.ReplaceAll(canonical, []byte("\r"), []byte("\n"))
	canonical = bytes.TrimRight(canonical, "\n")
	canonical = append(canonical, '\n')
	return canonical, nil
}

func computePackDigest(manifest RulePackManifest, fileDigests []ruleFileDigest) (string, error) {
	sortedFiles := make([]ruleFileDigest, len(fileDigests))
	copy(sortedFiles, fileDigests)
	sort.Slice(sortedFiles, func(i, j int) bool { return sortedFiles[i].Path < sortedFiles[j].Path })
	projection := map[string]any{
		"manifest": map[string]any{
			"schema_version": manifest.SchemaVersion,
			"pack_id":        manifest.PackID,
			"version":        manifest.Version,
			"engine_range":   manifest.EngineRange,
			"rule_files":     cloneStringSlice(manifest.RuleFiles),
		},
		"files": sortedFiles,
	}
	return common.CanonicalDigest(projection)
}

func manifestSnapshot(manifest RulePackManifest, generatedAt string) map[string]any {
	return map[string]any{
		"schema_version": manifest.SchemaVersion,
		"pack_id":        manifest.PackID,
		"version":        manifest.Version,
		"engine_range":   manifest.EngineRange,
		"rule_files":     cloneStringSlice(manifest.RuleFiles),
		"generated_at":   generatedAt,
		"digest":         manifest.Digest,
	}
}

func canonicalManifestJSON(snapshot map[string]any) ([]byte, error) {
	return common.CanonicalJSON(snapshot)
}

func computeEffectiveDigest(packs []FrozenPack, rules []Rule) (string, error) {
	orderedPacks := append([]FrozenPack(nil), packs...)
	sort.Slice(orderedPacks, func(i, j int) bool {
		if orderedPacks[i].PackID != orderedPacks[j].PackID {
			return orderedPacks[i].PackID < orderedPacks[j].PackID
		}
		if orderedPacks[i].Version != orderedPacks[j].Version {
			return orderedPacks[i].Version < orderedPacks[j].Version
		}
		return orderedPacks[i].Digest < orderedPacks[j].Digest
	})
	packProjection := make([]map[string]any, len(orderedPacks))
	for i, pack := range orderedPacks {
		packProjection[i] = map[string]any{
			"pack_id": pack.PackID,
			"version": pack.Version,
			"digest":  pack.Digest,
		}
	}
	orderedRules := append([]Rule(nil), rules...)
	sort.Slice(orderedRules, func(i, j int) bool {
		if orderedRules[i].Pack.PackID != orderedRules[j].Pack.PackID {
			return orderedRules[i].Pack.PackID < orderedRules[j].Pack.PackID
		}
		if orderedRules[i].ID != orderedRules[j].ID {
			return orderedRules[i].ID < orderedRules[j].ID
		}
		if orderedRules[i].Version != orderedRules[j].Version {
			return orderedRules[i].Version < orderedRules[j].Version
		}
		return orderedRules[i].SourcePath < orderedRules[j].SourcePath
	})
	ruleProjection := make([]map[string]any, len(orderedRules))
	for i, rule := range orderedRules {
		ruleProjection[i] = map[string]any{
			"pack_id":     rule.Pack.PackID,
			"rule_id":     rule.ID,
			"version":     rule.Version,
			"source_path": rule.SourcePath,
		}
	}
	return common.CanonicalDigest(map[string]any{"packs": packProjection, "rules": ruleProjection})
}
