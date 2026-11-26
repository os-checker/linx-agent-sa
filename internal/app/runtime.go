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

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"example.com/linx-agent-sa/internal/ai"
	"example.com/linx-agent-sa/internal/cli"
	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
	"example.com/linx-agent-sa/internal/dependency"
	"example.com/linx-agent-sa/internal/input"
	"example.com/linx-agent-sa/internal/mcp"
	"example.com/linx-agent-sa/internal/profile"
	"example.com/linx-agent-sa/internal/python"
	"example.com/linx-agent-sa/internal/result"
	"example.com/linx-agent-sa/internal/rules"
	"example.com/linx-agent-sa/internal/skill"
	"example.com/linx-agent-sa/internal/storage"
	"example.com/linx-agent-sa/schemas"
)

type production struct {
	toolVersion string
	logSink     io.Writer
	logOpener   func(string) (*os.File, error)
}
type preflightFunc func(context.Context, core.ScanRequest) (core.ValidatedScan, error)

func (f preflightFunc) Validate(c context.Context, r core.ScanRequest) (core.ValidatedScan, error) {
	return f(c, r)
}

func isSkippedSymlink(d result.Diagnostic) bool {
	var details struct {
		EntryKind    string `json:"entry_kind"`
		RelativePath string `json:"relative_path"`
	}
	if err := json.Unmarshal(d.Details, &details); err != nil {
		return false
	}
	return details.EntryKind == "symlink" || details.RelativePath != ""
}

func hasIncompleteCoverageImpact(d result.Diagnostic) bool {
	var details struct {
		CoverageImpact string `json:"coverage_impact"`
	}
	return json.Unmarshal(d.Details, &details) == nil && details.CoverageImpact == "incomplete"
}

type blobMetadata struct{ b *storage.BlobStore }

func (b blobMetadata) Size(ctx context.Context, id string) (uint64, error) {
	s, e := b.b.Stat(ctx, id)
	return uint64(s.Size), e
}

func runtimeSchema() (*common.SchemaValidator, error) {
	b, e := schemas.RuntimeAssets.ReadFile("runtime_assets/contract-bundle-v1.json")
	if e != nil {
		return nil, e
	}
	return common.NewSchemaValidator(common.StaticSchemaLoader{common.ContractBundleV1SchemaID: b})
}
func dataRoot() string {
	root := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(root) {
		home, _ := os.UserHomeDir()
		root = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(root, "linx-agent-sa", "datasets")
}
func (production) OpenReadOnly(ctx context.Context, root, id string) (cli.Snapshot, error) {
	return storage.OpenRuntimeSnapshot(ctx, root, id, true)
}
func (production) ValidateRulePack(ctx context.Context, path string) error {
	if _, err := os.Lstat(filepath.Join(path, "rule-pack.yaml")); errors.Is(err, os.ErrNotExist) {
		_, err = schemas.NewLoader(schemas.DefaultLoaderOptions()).ValidateEditableRules(ctx, path)
		return err
	}
	_, err := schemas.ValidateRulePack(ctx, schemas.RulePackSource{Kind: schemas.SourceCLI, Root: path})
	return err
}

func builtins(schema *common.SchemaValidator, source string, set schemas.ValidatedRuleSet, lookup dependency.CandidateLookup) ([]contract.Capability, error) {
	d := dependency.NewCapability()
	d.Lookup = lookup
	a, err := ai.NewCapability(ai.CapabilityOptions{Schema: schema})
	if err != nil {
		return nil, err
	}
	return []contract.Capability{input.ScanCapability{Capability: input.NewCapability(), SourcePath: source}, profile.NewCapability(), python.NewCapability(), d, &rules.Capability{Set: set}, a, mcp.NewCapability(), skill.NewCapability()}, nil
}
func (production) List(ctx context.Context, cfg contract.EffectiveConfig) ([]cli.CapabilityInfo, error) {
	schema, err := runtimeSchema()
	if err != nil {
		return nil, err
	}
	caps, err := builtins(schema, "", schemas.ValidatedRuleSet{}, nil)
	if err != nil {
		return nil, err
	}
	ac, err := ai.ParseConfig(cfg)
	if err != nil {
		return nil, err
	}
	out := []cli.CapabilityInfo{}
	for _, c := range caps {
		d := c.Descriptor()
		enabled := d.Phase != contract.PhaseAI || ac.Enabled
		reason := "builtin"
		if !enabled {
			reason = "AI disabled"
		}
		out = append(out, cli.CapabilityInfo{Descriptor: d, Enabled: enabled, Reason: reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Descriptor.ID < out[j].Descriptor.ID })
	return out, ctx.Err()
}

func (p production) RunScan(ctx context.Context, r core.ScanRequest) (core.JobResult, error) {
	fail := func(err error) (core.JobResult, error) {
		code := 3
		var structured common.StructuredError
		if errors.As(err, &structured) {
			for _, prefix := range []string{"CFG_", "CLI_", "INPUT_", "RULE_"} {
				if strings.HasPrefix(string(structured.Code()), prefix) {
					code = 2
					break
				}
			}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			code = 3
		}
		return core.JobResult{ExitCode: code}, err
	}
	if r.Output.Path != "" {
		absolute, err := filepath.Abs(r.Output.Path)
		if err != nil {
			return fail(err)
		}
		r.Output.Path = absolute
	}
	// Validate before startup maintenance or allocating operation resources.
	openedInput, err := input.OpenExplicitPathReadOnly(r.InputPath)
	if err != nil {
		return fail(err)
	}
	if err = openedInput.Close(); err != nil {
		return fail(common.NewError(common.ErrorStoreIO, "close input preflight handle", nil, err))
	}
	if err := result.CheckNewOutputTarget(r.Output.Path); err != nil {
		return fail(err)
	}
	cleanup.Reap(ctx, r.JobRoot, r.Warning)
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	session, err := cleanup.Begin(ctx, r.JobRoot, r.Warning)
	if err != nil {
		return fail(err)
	}
	ctx = cleanup.WithSession(ctx, session)
	defer session.Finish(ctx)
	root, err := schemas.MaterializeRuntimeContext(ctx)
	if err != nil {
		return fail(err)
	}
	defer cleanup.Dispose(ctx, root)
	schema, err := runtimeSchema()
	if err != nil {
		return fail(err)
	}
	var limits struct {
		Rules struct {
			Files       uint32 `json:"max_files"`
			Expressions uint32 `json:"max_expression_nodes"`
			Matches     uint32 `json:"max_matches_per_rule"`
			Outputs     uint32 `json:"max_outputs_per_rule"`
		} `json:"rules"`
	}
	if err = json.Unmarshal(r.Config.Redacted, &limits); err != nil {
		return fail(err)
	}
	budget := schemas.DefaultResourceBudget()
	if limits.Rules.Files > 0 {
		budget.MaxFiles = limits.Rules.Files
	}
	if limits.Rules.Expressions > 0 {
		budget.MaxExpressionNodes = limits.Rules.Expressions
	}
	if limits.Rules.Matches > 0 {
		budget.MaxMatchesPerRule = limits.Rules.Matches
	}
	if limits.Rules.Outputs > 0 {
		budget.MaxOutputsPerRule = limits.Rules.Outputs
	}
	loader := schemas.NewLoader(schemas.LoaderOptions{BuiltinRoot: root, Budget: budget, UserRulesRoot: r.Resources.UserRulesPath})
	configSources, cliSources := r.Resources.RuleSources, []string(nil)
	if r.Resources.RuleSourcesFromCLI {
		configSources, cliSources = nil, r.Resources.RuleSources
	}
	set, err := loader.LoadRuleSet(ctx, configSources, cliSources)
	if err != nil {
		return fail(err)
	}
	var cfg struct {
		Vulnerability struct {
			Dataset  string `json:"dataset"`
			IndexDir string `json:"index_dir"`
		} `json:"vulnerability"`
	}
	if err = json.Unmarshal(r.Config.Redacted, &cfg); err != nil {
		return fail(err)
	}
	dsRoot := dataRoot()
	if r.Resources.DatasetPath != "" && r.Resources.DatasetPath != "builtin" {
		dsRoot = r.Resources.DatasetPath
	} else {
		dsRoot, err = selectDatasetRoot(dsRoot, cfg.Vulnerability.Dataset)
		if err != nil {
			return fail(err)
		}
	}
	// Published bundled roots must remain readable by unprivileged users without
	// chmod/mkdir writes. An absent user root represents unavailable coverage.
	var ds *storage.SQLiteVulnerabilityStore
	if _, e := os.Lstat(dsRoot); errors.Is(e, os.ErrNotExist) {
		ds, err = storage.NewSQLiteVulnerabilityStore(dsRoot)
	} else {
		ds, err = storage.NewSQLiteVulnerabilityStoreReadOnly(dsRoot)
	}
	if err != nil {
		return fail(err)
	}
	defer ds.Close()
	dataset := core.ResourceVersion{Unavailable: true}
	dp := result.DatasetProvenance{Unavailable: true, Ecosystems: []string{}}
	selected := cfg.Vulnerability.Dataset
	activeDigest := ""
	if selected == "builtin" || selected == "" {
		selected, activeDigest, err = ds.ActiveDatasetIdentity(ctx)

		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
		if err != nil && cfg.Vulnerability.IndexDir != "builtin" {
			return fail(err)
		}
	}
	if selected != "" {
		meta, e := dependency.InspectDatasetWith(ctx, selected, ds)
		if e != nil {
			return fail(e)
		}
		if activeDigest != "" && meta.DatabaseDigest != activeDigest {
			return fail(common.NewError(common.ErrorStoreSchemaInvalid, "active vulnerability dataset digest differs from verified content", map[string]any{"dataset_id": selected}, nil))
		}
		dataset = core.ResourceVersion{ID: meta.DatasetID, Version: meta.SchemaVersion, Digest: meta.DatabaseDigest}
		dp = result.DatasetProvenance{DatasetID: meta.DatasetID, SchemaVersion: meta.SchemaVersion, Digest: meta.DatabaseDigest, Ecosystems: []string{}}
		for ecosystem := range meta.Ecosystems {
			dp.Ecosystems = append(dp.Ecosystems, ecosystem)
		}
		sort.Strings(dp.Ecosystems)
	}
	lookup := ds.CandidateLookup()
	caps, err := builtins(schema, r.InputPath, set, lookup)
	if err != nil {
		return fail(err)
	}
	inputCapability := caps[0].(input.ScanCapability)
	inputCapability.ArtifactType = r.ArtifactType
	caps[0] = inputCapability
	files := newScanFileObserver(r.Progress)
	inputCapability.OnFileRead = files.fileRead
	caps[0] = inputCapability
	caps[2] = &observedCodeCapability{Capability: caps[2], observer: files}
	// Bind the selected dataset in the owning dependency adapter without changing
	// the effective configuration or silently resolving active during a task.
	dep := caps[3].(*dependency.DependencyCapability)
	dep.DatasetID = dataset.ID
	dep.DatasetUnavailable = dataset.Unavailable
	descriptors := []contract.CapabilityDescriptor{}
	for _, c := range caps {
		descriptors = append(descriptors, c.Descriptor())
	}
	r.Resources.Builtins = descriptors
	bundle, _ := schemas.RuntimeAssets.ReadFile("runtime_assets/contract-bundle-v1.json")
	r.Resources.SchemaBundle = bundle
	configSchema, _ := schemas.RuntimeAssets.ReadFile("runtime_assets/config-v1.json")
	var configObject struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err = json.Unmarshal(configSchema, &configObject); err != nil {
		return fail(err)
	}
	configDigest, _ := common.CanonicalDigest(json.RawMessage(configSchema))
	schemaMap := map[string]json.RawMessage{configDigest: configSchema, ai.ConfigSchemaDigest: configObject.Properties["ai"]}
	objectSchema := json.RawMessage(`{"type":"object"}`)
	objectDigest, _ := common.CanonicalDigest(objectSchema)
	schemaMap[objectDigest] = objectSchema
	provenance := result.Provenance{SemanticConfigDigest: r.Config.SemanticDigest, Ruleset: result.RuleSetProvenance{Digest: set.EffectiveDigest(), Packs: []result.RuleProvenance{}}, Capabilities: []result.CapabilityProvenance{}, Parser: result.ParserProvenance{Language: "python", Implementation: "tree-sitter", Version: python.ParserVersion, GrammarDigest: python.GrammarDigest}, Dataset: dp}
	versions := []core.ResourceVersion{}
	if p.toolVersion != "" {
		provenance.Tool = &result.ToolProvenance{Version: p.toolVersion}
	}
	for _, p := range set.Packs() {
		rp := result.RuleProvenance{PackID: p.PackID, Version: p.Version, SourceKind: string(p.SourceKind), SchemaVersion: p.SchemaVersion, EngineRange: p.EngineRange, Digest: p.Digest, Rules: []result.RuleIdentity{}}
		for _, rule := range set.Rules() {
			if rule.Pack.PackID == p.PackID {
				identity := result.RuleIdentity{RuleID: rule.ID, Version: rule.Version, SourcePath: rule.SourcePath, Digest: rule.SourceDigest, OutputKind: rule.OutputKind}
				for _, c := range rule.Cases {
					if c.OutputKind != "" && c.OutputKind != rule.OutputKind {
						seen := false
						for _, kind := range identity.CaseOutputKinds {
							seen = seen || kind == c.OutputKind
						}
						if !seen {
							identity.CaseOutputKinds = append(identity.CaseOutputKinds, c.OutputKind)
						}
					}
				}
				rp.Rules = append(rp.Rules, identity)
			}
		}
		provenance.Ruleset.Packs = append(provenance.Ruleset.Packs, rp)
		versions = append(versions, core.ResourceVersion{ID: p.PackID, Version: p.Version, Digest: p.Digest})
	}
	store := &storage.JobRuntime{Root: r.JobRoot, Provenance: provenance, FailOn: r.Policy.FailOn, RulePacks: set.RulePackRecords(""), Output: r.Output, LogSink: p.logSink, LogOpener: p.logOpener}
	defer func() {
		if err := store.Close(); err != nil {
			cleanup.Warn(ctx, "close", "graph", err)
		}
	}()
	bus, err := core.NewEventBus(schema, 10000)
	if err != nil {
		return fail(err)
	}
	for _, eventType := range []string{"phase.started", "phase.completed", "phase.failed"} {
		if err = bus.Subscribe(eventType, "app.scan-observer", func(ctx context.Context, event contract.Event) error {
			if store.Logger != nil {
				store.Logger.Log(ctx, event.Type, map[string]any{"job_id": event.JobID, "phase": event.Phase, "status": strings.TrimPrefix(event.Type, "phase.")})
			}
			if r.Progress != nil {
				r.Progress(core.ScanProgress{Kind: "phase", JobID: event.JobID, Status: strings.TrimPrefix(event.Type, "phase."), Phase: event.Phase})
				if event.Type == "phase.started" {
					files.startPhase(event.JobID, event.Phase)
				}
			}
			return nil
		}); err != nil {
			return fail(err)
		}
	}
	scheduler, err := core.NewBuiltinScheduler(core.SchedulerOptions{Schema: schema, Builtins: caps, ConfigSchemas: schemaMap, Events: bus, OpenJob: func(ctx context.Context, id string, p core.ExecutionPlan) (core.SchedulerJob, error) {
		blobs, err := storage.NewBlobStore(r.JobRoot, id, storage.BlobStoreOptions{})
		if err != nil {
			return core.SchedulerJob{}, err
		}
		committer, err := core.NewCommitter(core.CommitterOptions{JobID: id, Schema: schema, Store: store.Graph, Capabilities: p.Capabilities, Blobs: blobMetadata{blobs}})
		if err != nil {
			return core.SchedulerJob{}, err
		}
		diagnostics, err := core.NewCommitter(core.CommitterOptions{JobID: id, Schema: schema, Store: store.Graph, Capabilities: []contract.CapabilityDescriptor{core.SchedulerDiagnosticDescriptor()}})
		if err != nil {
			return core.SchedulerJob{}, err
		}
		store.Provenance.Capabilities = []result.CapabilityProvenance{}
		for _, d := range p.Capabilities {
			store.Provenance.Capabilities = append(store.Provenance.Capabilities, result.CapabilityProvenance{ID: d.ID, Version: d.Version, APIVersion: d.APIVersion, ConfigSchemaDigest: d.ConfigSchemaDigest})
		}
		var runs core.CapabilityRunStore = store.Graph
		if files != nil {
			runs = observedRunStore{CapabilityRunStore: runs, observer: files}
		}
		return core.SchedulerJob{Graph: store.Graph, Results: store.Graph, Blobs: blobs, BlobStager: blobs, Logger: store.Logger, Committer: committer, Diagnostics: diagnostics, Runs: runs, Close: store.CheckLog, Summary: func(ctx context.Context) (core.AuditSummary, error) {
			data, e := store.Graph.ReadResults(ctx)
			if e != nil {
				return core.AuditSummary{}, e
			}
			partial := []string{}
			if dataset.Unavailable {
				partial = append(partial, "OSV_DATASET_UNAVAILABLE")
			}
			for _, d := range data.Diagnostics {
				if hasIncompleteCoverageImpact(d) {
					partial = append(partial, d.Code)
					continue
				}
				switch d.Code {
				case "MCP_STATIC_INVALID", "RULE_BUDGET_EXCEEDED", "PYTHON_SYNTAX_ERROR", "PYTHON_UNRESOLVED", "INPUT_NOT_FOUND", "INPUT_UNSUPPORTED", "LANGUAGE_UNSUPPORTED", "OSV_UNSUPPORTED", "DEPENDENCY_VERSION_AMBIGUOUS", "PROFILE_AMBIGUOUS", "PROFILE_OUTPUT_QUOTA_EXCEEDED", "ARCHIVE_QUOTA_EXCEEDED", "ARCHIVE_PATH_ESCAPE":
					partial = append(partial, d.Code)
				case "ARCHIVE_UNSAFE_LINK":
					if !isSkippedSymlink(d) {
						partial = append(partial, d.Code)
					}
				}
			}
			status := contract.JobSucceeded
			if len(partial) > 0 {
				status = contract.JobPartial
			}
			summary, e := result.Aggregate(data, result.AggregateOptions{JobStatus: status, FailOn: r.Policy.FailOn, PartialReasons: partial})
			if e != nil {
				return core.AuditSummary{}, e
			}
			raw, e := json.Marshal(summary)
			if e != nil {
				return core.AuditSummary{}, e
			}
			var out core.AuditSummary
			e = json.Unmarshal(raw, &out)
			return out, e
		}}, nil
	}})
	if err != nil {
		return fail(err)
	}
	events, err := core.NewStateEventObserver(bus, func(ctx context.Context, delivery core.DeliveryResult, err error) {
		if err == nil && r.Progress != nil {
			var summary struct {
				Status string `json:"status"`
			}
			if json.Unmarshal(delivery.Event.Summary, &summary) == nil {
				r.Progress(core.ScanProgress{Kind: "job", JobID: delivery.Event.JobID, Status: summary.Status})
			}
		}
		if err != nil || len(delivery.Diagnostics) > 0 {
			_ = store.RecordError(context.WithoutCancel(ctx), delivery.Event.JobID, core.ErrorRecord{Code: common.ErrorStoreIO, Message: "state event delivery failed"})
		}
	})
	if err != nil {
		return fail(err)
	}
	engine, err := core.New(core.Dependencies{Store: store, Freezer: store, Scheduler: scheduler, Events: events, Harvester: cli.NewJobHarvester(r.JobRoot, func(ctx context.Context, j contract.FrozenJob) (result.ReadOnlySnapshot, error) {
		return storage.OpenRuntimeSnapshot(ctx, r.JobRoot, j.JobID, false)
	}), Preflight: preflightFunc(func(ctx context.Context, r core.ScanRequest) (core.ValidatedScan, error) {
		if _, e := input.ResolveInputRef(r.InputPath); e != nil {
			return core.ValidatedScan{}, e
		}
		digest, e := inputDigest(ctx, r.InputPath)
		if e != nil {
			return core.ValidatedScan{}, e
		}
		configDigest, e := common.CanonicalDigest(r.Config.Redacted)
		return core.ValidatedScan{InputDigest: digest, ConfigDigest: configDigest, RuleSet: versions, Dataset: dataset}, e
	})})
	if err != nil {
		return fail(err)
	}
	scanResult, scanErr := engine.RunScan(ctx, r)
	scanResult.FileCounts = files.counts()
	return scanResult, scanErr
}

func inputDigest(ctx context.Context, path string) (string, error) {
	entries := map[string]string{}
	err := filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), p)
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("input changed while hashing")
		}
		h := sha256.New()
		size, e := io.Copy(h, io.LimitReader(f, 128<<20+1))
		if e != nil {
			return e
		}
		if size > 128<<20 {
			return fmt.Errorf("input file exceeds digest budget")
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		rel, e := filepath.Rel(path, p)
		if e != nil {
			return e
		}
		entries[rel] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		return "", err
	}
	return common.CanonicalDigest(entries)
}
