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
	"context"
	"errors"
	"os"
	"sort"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

func NewLoader(options LoaderOptions) Loader {
	defaults := DefaultLoaderOptions()
	if options.BuiltinRoot == "" {
		options.BuiltinRoot = defaults.BuiltinRoot
	}
	if options.BuiltinManifestPath == "" {
		options.BuiltinManifestPath = defaults.BuiltinManifestPath
	}
	if options.EngineVersion == "" {
		options.EngineVersion = defaults.EngineVersion
	}
	budget, budgetErr := normalizeBudget(options.Budget)
	return Loader{
		userRulesRoot:       options.UserRulesRoot,
		builtinRoot:         options.BuiltinRoot,
		builtinManifestPath: options.BuiltinManifestPath,
		engineVersion:       options.EngineVersion,
		budget:              budget,
		optionsErr:          budgetErr,
	}
}

func LoadRuleSet(ctx context.Context, configSources []string, cliSources []string) (ValidatedRuleSet, error) {
	return NewLoader(DefaultLoaderOptions()).LoadRuleSet(ctx, configSources, cliSources)
}

func ValidateRulePack(ctx context.Context, source RulePackSource) (ValidatedPack, error) {
	return NewLoader(DefaultLoaderOptions()).ValidateRulePack(ctx, source)
}

func GetDescriptors(ruleSet ValidatedRuleSet) []RuleDescriptor {
	return ruleSet.Descriptors()
}

func (l Loader) LoadRuleSet(ctx context.Context, configSources []string, cliSources []string) (ValidatedRuleSet, error) {
	if l.optionsErr != nil {
		return ValidatedRuleSet{}, schemaError("rule loader budget is invalid", map[string]any{"field": "budget"}, l.optionsErr)
	}
	if err := ctx.Err(); err != nil {
		return ValidatedRuleSet{}, err
	}
	if uint32(len(configSources)) > l.budget.MaxConfigSourceCount {
		return ValidatedRuleSet{}, budgetError("too many config rule sources", map[string]any{"source_kind": string(SourceConfig), "actual": len(configSources), "limit": l.budget.MaxConfigSourceCount}, nil)
	}
	if uint32(len(cliSources)) > l.budget.MaxCLISourceCount {
		return ValidatedRuleSet{}, budgetError("too many cli rule sources", map[string]any{"source_kind": string(SourceCLI), "actual": len(cliSources), "limit": l.budget.MaxCLISourceCount}, nil)
	}

	sources := []sourceRequest{{source: RulePackSource{Kind: SourceDefault, Root: l.builtinRoot}, manifestRel: l.builtinManifestPath}}
	if l.userRulesRoot != "" {
		_, err := os.Lstat(l.userRulesRoot)
		if err == nil {
			sources[0] = sourceRequest{source: RulePackSource{Kind: SourceConfig, Root: l.userRulesRoot}, manifestRel: manifestFileName, editable: true}
		} else if !errors.Is(err, os.ErrNotExist) {
			return ValidatedRuleSet{}, schemaError("cannot inspect user rules directory", map[string]any{"path": l.userRulesRoot}, err)
		}
	}
	for _, root := range configSources {
		sources = append(sources, sourceRequest{source: RulePackSource{Kind: SourceConfig, Root: root}, manifestRel: manifestFileName})
	}
	for _, root := range cliSources {
		sources = append(sources, sourceRequest{source: RulePackSource{Kind: SourceCLI, Root: root}, manifestRel: manifestFileName})
	}

	validated := make([]ValidatedPack, 0, len(sources))
	for _, request := range sources {
		pack, err := l.validateRulePackRequest(ctx, request)
		if err != nil {
			return ValidatedRuleSet{}, err
		}
		validated = append(validated, pack)
	}
	return l.freeze(validated)
}

func (l Loader) ValidateRulePack(ctx context.Context, source RulePackSource) (ValidatedPack, error) {
	if l.optionsErr != nil {
		return ValidatedPack{}, schemaError("rule loader budget is invalid", map[string]any{"field": "budget"}, l.optionsErr)
	}
	return l.validateRulePackRequest(ctx, sourceRequest{source: source, manifestRel: manifestFileName})
}

func (l Loader) validateRulePackRequest(ctx context.Context, request sourceRequest) (ValidatedPack, error) {
	if err := ctx.Err(); err != nil {
		return ValidatedPack{}, err
	}
	if err := validateSourceKind(request.source.Kind); err != nil {
		return ValidatedPack{}, schemaError("rule pack source kind is invalid", sourceDetails(request.source), err)
	}
	manifestRel, err := validateManifestPath(request.manifestRel)
	if err != nil {
		return ValidatedPack{}, schemaError("rule pack manifest path is invalid", sourceDetails(request.source), err)
	}
	root, err := openSafeRoot(request.source.Root)
	if err != nil {
		return ValidatedPack{}, schemaError("rule pack source root is invalid", sourceDetails(request.source), nil)
	}
	defer root.Close()

	manifestObject, err := l.readManifest(ctx, root, request, manifestRel)
	if err != nil {
		return ValidatedPack{}, err
	}
	if err := ctx.Err(); err != nil {
		return ValidatedPack{}, err
	}
	manifest, manifestSnapshot, err := parseManifest(request.source, manifestObject, l.engineVersion)
	if err != nil {
		return ValidatedPack{}, err
	}
	if err := ctx.Err(); err != nil {
		return ValidatedPack{}, err
	}
	fileLimit := minUint32(l.budget.MaxFiles, 256)
	if uint32(len(manifest.RuleFiles)+1) > fileLimit {
		details := sourceDetails(request.source)
		details["pack_id"] = manifest.PackID
		details["pack_version"] = manifest.Version
		details["actual"] = len(manifest.RuleFiles) + 1
		details["limit"] = fileLimit
		return ValidatedPack{}, budgetError("rule pack file count budget exceeded", details, nil)
	}

	packRef := RulePackRef{PackID: manifest.PackID, Version: manifest.Version, Digest: manifest.Digest}
	rules := make([]Rule, 0, len(manifest.RuleFiles))
	fileDigests := make([]ruleFileDigest, 0, len(manifest.RuleFiles))
	totalRuleBytes := int64(0)
	for _, rel := range manifest.RuleFiles {
		if err := ctx.Err(); err != nil {
			return ValidatedPack{}, err
		}
		readPath := rel
		if request.editable {
			readPath = strings.TrimPrefix(rel, "rules/")
		}
		data, err := root.readFile(ctx, readPath, l.budget.MaxFileBytes)
		if err != nil {
			return ValidatedPack{}, fileReadError(request.source, rel, err)
		}
		if err := ctx.Err(); err != nil {
			return ValidatedPack{}, err
		}
		totalRuleBytes += int64(len(data))
		if totalRuleBytes > l.budget.MaxTotalRuleBytes {
			details := pathDetails(request.source, rel)
			details["pack_id"] = manifest.PackID
			details["pack_version"] = manifest.Version
			details["actual"] = totalRuleBytes
			details["limit"] = l.budget.MaxTotalRuleBytes
			return ValidatedPack{}, budgetError("rule pack total byte budget exceeded", details, nil)
		}
		canonicalBytes, err := canonicalRuleFileBytes(data)
		if err != nil {
			return ValidatedPack{}, schemaError("rule file bytes are invalid", pathDetails(request.source, rel), err)
		}
		if err := ctx.Err(); err != nil {
			return ValidatedPack{}, err
		}
		fileDigests = append(fileDigests, ruleFileDigest{Path: rel, SHA256: sha256Hex(canonicalBytes)})
		ruleObject, err := parseYAMLDocument(canonicalBytes)
		if err != nil {
			return ValidatedPack{}, schemaError("rule file yaml is invalid", pathDetails(request.source, rel), err)
		}
		if err := ctx.Err(); err != nil {
			return ValidatedPack{}, err
		}
		rule, err := parseRule(request.source, rel, ruleObject, packRef, l.budget)
		if err != nil {
			return ValidatedPack{}, err
		}
		if err := ctx.Err(); err != nil {
			return ValidatedPack{}, err
		}
		rule.SourceDigest = sha256Hex(canonicalBytes)
		rules = append(rules, rule)
		if uint32(len(rules)) > l.budget.MaxRulesPerPack || uint32(len(rules)) > 1000 {
			details := pathDetails(request.source, rel)
			details["pack_id"] = manifest.PackID
			details["pack_version"] = manifest.Version
			details["actual"] = len(rules)
			details["limit"] = minUint32(l.budget.MaxRulesPerPack, 1000)
			return ValidatedPack{}, budgetError("rule count budget exceeded", details, nil)
		}
	}

	computedDigest, err := computePackDigest(manifest, fileDigests)
	if err != nil {
		return ValidatedPack{}, schemaError("rule pack digest projection is invalid", sourceDetails(request.source), err)
	}
	if request.editable {
		manifest.Digest = computedDigest
		manifestSnapshot["digest"] = computedDigest
		for i := range rules {
			rules[i].Pack.Digest = computedDigest
		}
	} else if computedDigest != manifest.Digest {
		details := sourceDetails(request.source)
		details["pack_id"] = manifest.PackID
		details["pack_version"] = manifest.Version
		details["expected_digest"] = manifest.Digest
		details["observed_digest"] = computedDigest
		return ValidatedPack{}, digestError("rule pack digest mismatch", details, nil)
	}
	manifestJSON, err := canonicalManifestJSON(manifestSnapshot)
	if err != nil {
		return ValidatedPack{}, schemaError("rule pack manifest snapshot is invalid", sourceDetails(request.source), err)
	}

	pack := FrozenPack{
		PackID:        manifest.PackID,
		Version:       manifest.Version,
		SchemaVersion: manifest.SchemaVersion,
		EngineRange:   manifest.EngineRange,
		Digest:        manifest.Digest,
		SourceKind:    request.source.Kind,
		RuleCount:     uint32(len(rules)),
		ManifestJSON:  manifestJSON,
	}
	if err := rejectPackRuleConflicts(request.source, rules); err != nil {
		return ValidatedPack{}, err
	}
	return ValidatedPack{pack: pack, rules: cloneRules(rules), filePaths: cloneStringSlice(manifest.RuleFiles)}, nil
}

func (l Loader) freeze(validated []ValidatedPack) (ValidatedRuleSet, error) {
	if err := rejectConflicts(validated); err != nil {
		return ValidatedRuleSet{}, err
	}
	packs := make([]FrozenPack, 0, len(validated))
	rules := make([]Rule, 0)
	for _, pack := range validated {
		packs = append(packs, pack.Pack())
		rules = append(rules, pack.Rules()...)
	}
	sort.SliceStable(packs, func(i, j int) bool {
		if packs[i].SourceKind != packs[j].SourceKind {
			return packs[i].SourceKind < packs[j].SourceKind
		}
		if packs[i].PackID != packs[j].PackID {
			return packs[i].PackID < packs[j].PackID
		}
		if packs[i].Version != packs[j].Version {
			return packs[i].Version < packs[j].Version
		}
		return packs[i].Digest < packs[j].Digest
	})
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].ID != rules[j].ID {
			return rules[i].ID < rules[j].ID
		}
		if rules[i].Version != rules[j].Version {
			return rules[i].Version < rules[j].Version
		}
		if rules[i].Pack.PackID != rules[j].Pack.PackID {
			return rules[i].Pack.PackID < rules[j].Pack.PackID
		}
		return rules[i].SourcePath < rules[j].SourcePath
	})
	digest, err := computeEffectiveDigest(packs, rules)
	if err != nil {
		return ValidatedRuleSet{}, schemaError("rule set digest projection is invalid", nil, err)
	}
	return ValidatedRuleSet{packs: clonePacks(packs), rules: cloneRules(rules), effectiveDigest: digest, budget: l.budget, frozen: true}, nil
}

func rejectConflicts(validated []ValidatedPack) error {
	packByID := make(map[string]FrozenPack)
	ruleByID := make(map[string]Rule)
	digestByValue := make(map[string]digestIdentity)
	for _, pack := range validated {
		frozen := pack.Pack()
		packKey := frozen.PackID + "\x00" + frozen.Version
		if previous, exists := packByID[packKey]; exists {
			details := map[string]any{"source_kind": string(frozen.SourceKind), "pack_id": frozen.PackID, "pack_version": frozen.Version, "digest": frozen.Digest, "conflict_digest": previous.Digest}
			return schemaError("duplicate rule pack identity", details, nil)
		}
		packByID[packKey] = frozen

		rules := pack.Rules()
		ruleIDs := make([]string, len(rules))
		for i, rule := range rules {
			ruleKey := ruleIdentity(rule)
			if previous, exists := ruleByID[ruleKey]; exists {
				return duplicateRuleIdentityError(RulePackSource{Kind: frozen.SourceKind}, rule, previous)
			}
			ruleByID[ruleKey] = rule
			ruleIDs[i] = rule.ID + "@" + rule.Version
		}
		sort.Strings(ruleIDs)
		identity := digestIdentity{packKey: packKey, files: strings.Join(pack.FilePaths(), "\n"), rules: strings.Join(ruleIDs, "\n")}
		if previous, exists := digestByValue[frozen.Digest]; exists && previous != identity {
			details := map[string]any{"source_kind": string(frozen.SourceKind), "pack_id": frozen.PackID, "pack_version": frozen.Version, "digest": frozen.Digest}
			return schemaError("rule pack digest has conflicting identity", details, nil)
		}
		digestByValue[frozen.Digest] = identity
	}
	return nil
}

func rejectPackRuleConflicts(source RulePackSource, rules []Rule) error {
	seen := make(map[string]Rule, len(rules))
	for _, rule := range rules {
		key := ruleIdentity(rule)
		if previous, exists := seen[key]; exists {
			return duplicateRuleIdentityError(source, rule, previous)
		}
		seen[key] = rule
	}
	return nil
}

func duplicateRuleIdentityError(source RulePackSource, rule, previous Rule) error {
	details := ruleDetails(source, rule.SourcePath, rule)
	details["conflict_pack_id"] = previous.Pack.PackID
	details["conflict_source_path"] = previous.SourcePath
	return schemaError("duplicate rule identity", details, nil)
}

func ruleIdentity(rule Rule) string {
	return rule.ID + "\x00" + rule.Version
}

type digestIdentity struct {
	packKey string
	files   string
	rules   string
}

func (s ValidatedRuleSet) Descriptors() []RuleDescriptor {
	if !s.frozen {
		return []RuleDescriptor{}
	}
	sourceKinds := make(map[string]SourceKind, len(s.packs))
	for _, pack := range s.packs {
		sourceKinds[pack.PackID+"\x00"+pack.Version+"\x00"+pack.Digest] = pack.SourceKind
	}
	out := make([]RuleDescriptor, len(s.rules))
	for i, rule := range s.rules {
		out[i] = RuleDescriptor{
			RuleID:          rule.ID,
			RuleVersion:     rule.Version,
			Title:           rule.Title,
			Category:        rule.Category,
			OutputKind:      rule.OutputKind,
			AppliesTo:       cloneStringSlice(rule.AppliesTo),
			SourcePath:      rule.SourcePath,
			SourceKind:      sourceKinds[rule.Pack.PackID+"\x00"+rule.Pack.Version+"\x00"+rule.Pack.Digest],
			RulePackID:      rule.Pack.PackID,
			RulePackVersion: rule.Pack.Version,
			RulePackDigest:  rule.Pack.Digest,
		}
	}
	return out
}

func (s ValidatedRuleSet) RulePackRecords(jobID string) []RulePackRecord {
	if !s.frozen {
		return []RulePackRecord{}
	}
	out := make([]RulePackRecord, len(s.packs))
	for i, pack := range s.packs {
		out[i] = pack.RulePackRecord(jobID)
	}
	return out
}

func (p FrozenPack) RulePackRecord(jobID string) RulePackRecord {
	return RulePackRecord{
		JobID:         jobID,
		PackID:        p.PackID,
		Version:       p.Version,
		SourceKind:    p.SourceKind,
		SchemaVersion: p.SchemaVersion,
		EngineRange:   p.EngineRange,
		Digest:        p.Digest,
		RuleCount:     p.RuleCount,
		ManifestJSON:  cloneRawMessage(p.ManifestJSON),
	}
}

func fileReadError(source RulePackSource, rel string, cause error) error {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	if errors.Is(cause, errRuleFileByteLimitExceeded) {
		details := pathDetails(source, rel)
		return budgetError("rule pack file byte budget exceeded", details, cause)
	}
	return schemaError("rule pack file cannot be read", pathDetails(source, rel), cause)
}

func minUint32(left, right uint32) uint32 {
	if left < right {
		return left
	}
	return right
}

func sha256Hex(data []byte) string {
	return common.SHA256Hex(data)
}
