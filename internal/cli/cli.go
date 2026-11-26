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

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cleanup"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
	"example.com/linx-agent-sa/internal/result"
	"example.com/linx-agent-sa/schemas"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type Request struct {
	Args     []string
	Version  string
	Out      io.Writer
	ErrOut   io.Writer
	Services Services
	Config   ConfigLoader
}

func usage(message string) error {
	return common.NewError(common.ErrorCLIInvalidArgument, message, nil, nil)
}
func missing(service string) error {
	return common.NewError(common.ErrorStoreIO, "required service adapter is unavailable", map[string]any{"service": service}, nil)
}
func absent(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}
func validPath(v string) bool {
	return strings.TrimSpace(v) != "" && utf8.ValidString(v) && !strings.ContainsRune(v, 0)
}
func validID(v string) bool {
	return validPath(v) && v != "." && v != ".." && !strings.ContainsAny(v, "/\\")
}

// Execute is retained for embedding callers that only need an error. Run is the
// process-facing entrypoint and preserves CI risk/partial exit statuses.
func Execute(req Request) error { _, err := execute(context.Background(), req); return err }
func Run(ctx context.Context, req Request) int {
	if req.Out == nil {
		req.Out = io.Discard
	}
	if req.ErrOut == nil {
		req.ErrOut = io.Discard
	}
	code, err := execute(ctx, req)
	if err == nil {
		return code
	}
	if code != 2 && code != 3 {
		code = errorExit(err)
	}
	var se common.StructuredError
	if !errors.As(err, &se) || !common.IsKnownErrorCode(se.Code()) {
		err = common.NewError(common.ErrorStoreIO, "command execution failed", nil, err)
		_ = errors.As(err, &se)
	}
	safe := common.NewError(se.Code(), strings.TrimPrefix(se.Error(), string(se.Code())+": "), se.Details(), nil)
	var redacted common.StructuredError
	_ = errors.As(safe, &redacted)
	_ = json.NewEncoder(req.ErrOut).Encode(map[string]any{"code": redacted.Code(), "message": localizedError(string(redacted.Code()), strings.TrimPrefix(redacted.Error(), string(redacted.Code())+": ")), "details": redacted.Details()})
	return code
}
func errorExit(err error) int {
	code, _ := common.CodeOf(err)
	switch code {
	case common.ErrorCLIUnknownCommand, common.ErrorCLIInvalidArgument, common.ErrorCLIOutputExists, common.ErrorCFGSchemaInvalid, common.ErrorCFGForbiddenKey, common.ErrorInputNotFound, common.ErrorInputUnsupported, common.ErrorRuleSchemaInvalid, common.ErrorRuleDigestMismatch:
		return 2
	default:
		return 3
	}
}
func writeJSON(w io.Writer, v any) error {
	safe, err := redactedJSON(v)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(safe)
}

func redactedJSON(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "service returned invalid output", nil, err)
	}
	var raw any
	if err = json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	safe, _, err := common.RedactFields(map[string]any{"result": raw})
	if err != nil {
		return nil, err
	}
	return safe["result"], nil
}

// Category names are data labels, while their values are counts. Validate each
// label as text before restoring the typed counts after field-name redaction.
func writeScanJSON(w io.Writer, v any, categories map[string]uint64) error {
	safe, err := redactedJSON(v)
	if err != nil {
		return err
	}
	root, ok := safe.(map[string]any)
	if !ok {
		return common.NewError(common.ErrorStoreSchemaInvalid, "invalid scan output", nil, nil)
	}
	summary, ok := root["summary"].(map[string]any)
	if !ok {
		return common.NewError(common.ErrorStoreSchemaInvalid, "invalid scan summary", nil, nil)
	}
	counts, ok := summary["counts"].(map[string]any)
	if !ok {
		return common.NewError(common.ErrorStoreSchemaInvalid, "invalid scan counts", nil, nil)
	}
	verified := make(map[string]uint64, len(categories))
	for label, count := range categories {
		checked, _, checkErr := common.RedactFields(map[string]any{"category": label})
		if checkErr != nil || checked["category"] != label {
			return common.NewError(common.ErrorStoreSchemaInvalid, "unsafe finding category", nil, checkErr)
		}
		verified[label] = count
	}
	counts["by_category"] = verified
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(root)
}

// countedValue prevents pflag's usual last-scalar-wins behavior.
type countedValue struct {
	pflag.Value
	set bool
}

func (v *countedValue) Set(s string) error {
	if v.set {
		return fmt.Errorf("scalar flag cannot be repeated")
	}
	v.set = true
	return v.Value.Set(s)
}

func artifactTypeFlagHasValue(args []string, flags *pflag.FlagSet) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		name, _, hasValue := strings.Cut(arg[2:], "=")
		if hasValue && (name == "agent" || name == "skill" || name == "mcp") {
			return true
		}
		// pflag consumes the next token as the value of a non-boolean option.
		if !hasValue {
			if flag := flags.Lookup(name); flag != nil && flag.NoOptDefVal == "" {
				i++
			}
		}
	}
	return false
}

func execute(ctx context.Context, req Request) (int, error) {
	if req.Out == nil {
		req.Out = io.Discard
	}
	if req.ErrOut == nil {
		req.ErrOut = io.Discard
	}
	if err := ctx.Err(); err != nil {
		return 3, err
	}
	exit := 0
	root := &cobra.Command{Use: "linx-agent-sa", Short: "凝思智能体静态安全审计工具", SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetUsageTemplate(`用法：
  {{.UseLine}}
{{if .HasAvailableSubCommands}}子命令：
{{range .Commands}}{{if .IsAvailableCommand}}  {{.Name}}  {{.Short}}
{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}选项：
{{.LocalFlags.FlagUsages}}{{end}}{{if .HasAvailableInheritedFlags}}全局选项：
{{.InheritedFlags.FlagUsages}}{{end}}`)
	root.SetHelpTemplate(`{{.Short}}

{{.UsageString}}`)
	root.SetOut(req.Out)
	root.SetErr(req.ErrOut)
	root.SetArgs(req.Args)
	root.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error { return usage("invalid, unknown or repeated flag") })
	groupArgs := func(_ *cobra.Command, args []string) error {
		if len(args) > 0 {
			return common.NewError(common.ErrorCLIUnknownCommand, "unknown command", nil, nil)
		}
		return nil
	}
	root.Args = groupArgs
	root.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	group := func(parent *cobra.Command, name string) *cobra.Command {
		c := &cobra.Command{Use: name, Args: groupArgs, RunE: func(*cobra.Command, []string) error { return usage("a subcommand is required") }}
		parent.AddCommand(c)
		return c
	}
	command := func(parent *cobra.Command, use string, n int, run func(*cobra.Command, []string) error) *cobra.Command {
		c := &cobra.Command{Use: use, Args: func(_ *cobra.Command, args []string) error {
			if len(args) != n {
				return usage("incorrect number of arguments")
			}
			for _, a := range args {
				if !validPath(a) {
					return usage("argument must be nonempty UTF-8 text")
				}
			}
			return nil
		}, RunE: run}
		parent.AddCommand(c)
		return c
	}
	configFor := func(c *cobra.Command, input string) (Configuration, error) {
		overrides := map[string]any{}
		put := func(section, key string, v any) {
			m, ok := overrides[section].(map[string]any)
			if !ok {
				m = map[string]any{}
				overrides[section] = m
			}
			m[key] = v
		}
		if c.Flags().Changed("fail-on") {
			v, _ := c.Flags().GetString("fail-on")
			v, err := enum(v, "none", "low", "medium", "high", "critical")
			if err != nil {
				return Configuration{}, err
			}
			put("rules", "fail_on", v)
		}
		if c.Flags().Changed("enable-ai") {
			v, _ := c.Flags().GetBool("enable-ai")
			put("ai", "enabled", v)
		}
		if c.Flags().Changed("rules") {
			v, _ := c.Flags().GetStringArray("rules")
			items := make([]any, 0, len(v))
			for _, s := range v {
				if !validPath(s) {
					return Configuration{}, usage("rules path is invalid")
				}
				items = append(items, s)
			}
			put("rules", "sources", items)
		}
		path, _ := c.Flags().GetString("config")
		if c.Flags().Changed("config") && !validPath(path) {
			return Configuration{}, usage("config path is invalid")
		}
		return req.Config.Load(ctx, ConfigRequest{InputPath: input, ExplicitPath: path, Overrides: overrides})
	}
	scan := command(root, "scan <path>", 1, func(c *cobra.Command, args []string) error {
		selected := []contract.ArtifactType{}
		for _, flag := range []struct {
			name string
			kind contract.ArtifactType
		}{{"agent", contract.ArtifactAgent}, {"skill", contract.ArtifactSkill}, {"mcp", contract.ArtifactMCP}} {
			if c.Flags().Changed(flag.name) {
				value, _ := c.Flags().GetBool(flag.name)
				if !value {
					return usage("artifact type flags do not accept values")
				}
				selected = append(selected, flag.kind)
			}
		}
		if len(selected) != 1 {
			_ = c.Usage()
			return usage("scan requires exactly one of --agent, --skill or --mcp")
		}
		if artifactTypeFlagHasValue(req.Args, c.Flags()) {
			return usage("artifact type flags do not accept values")
		}
		output, err := outputOption(c, true)
		if err != nil {
			return err
		}
		cfg, err := configFor(c, args[0])
		if err != nil {
			return err
		}
		if absent(req.Services.Scanner) {
			return missing("scan")
		}
		// Reject invalid formats/foreign output before creating user defaults.
		initialFormats := cfg.Values["output"].(map[string]any)["formats"].([]any)
		if len(initialFormats) == 0 {
			return cfgError(common.ErrorCFGSchemaInvalid, "scan requires at least one report format", "/output/formats", "merged", nil)
		}
		initialTarget := output.Path
		if len(initialFormats) == 1 && initialTarget != "" {
			initialTarget = filepath.Join(initialTarget, "report."+initialFormats[0].(string))
		}
		if err := result.CheckNewOutputTarget(initialTarget); err != nil {
			return err
		}
		if !c.Flags().Changed("config") && !req.Config.SkipUser {
			if err := req.Config.ensureUserFiles(ctx); err != nil {
				return err
			}
			// Re-read the winner of concurrent initialization, including validation.
			cfg, err = configFor(c, args[0])
			if err != nil {
				return err
			}
		}
		rules := cfg.Values["rules"].(map[string]any)
		runtime := cfg.Values["runtime"].(map[string]any)
		outputConfig := cfg.Values["output"].(map[string]any)
		ai := cfg.Values["ai"].(map[string]any)
		policy := core.ResultPolicy{FailOn: rules["fail_on"].(string), PartialAsFailure: runtime["partial_as_failure"].(bool), AIPartialOnFailure: ai["partial_on_failure"].(bool)}
		resources := req.Services.Resources
		resources.UserRulesPath, err = req.Config.userRulesPath()
		if err != nil {
			return err
		}
		if len(resources.SchemaBundle) == 0 {
			resources.SchemaBundle, _ = assets.ReadFile("assets/contract-bundle-v1.json")
		}
		resources.RuleSourcesFromCLI = c.Flags().Changed("rules")
		resources.RuleSources = append([]string{}, resources.RuleSources...)
		for _, s := range rules["sources"].([]any) {
			resources.RuleSources = append(resources.RuleSources, s.(string))
		}
		if dataset := cfg.Values["vulnerability"].(map[string]any)["index_dir"].(string); dataset != "builtin" {
			resources.DatasetPath = dataset
		}
		formats := cfg.Values["output"].(map[string]any)["formats"].([]any)
		if len(formats) == 0 {
			return cfgError(common.ErrorCFGSchemaInvalid, "scan requires at least one report format", "/output/formats", "merged", nil)
		}
		output.Format = "all"
		// Single-format publishing takes a file path in result reporting; scan --output is a directory.
		if len(formats) == 1 {
			output.Format = formats[0].(string)
			if output.Path != "" {
				output.Path = filepath.Join(output.Path, "report."+output.Format)
			}
		}
		if err := result.CheckNewOutputTarget(output.Path); err != nil {
			return err
		}

		if outputConfig["progress"].(bool) {
			path, _ := c.Flags().GetString("config")
			if path == "" && !req.Config.SkipUser {
				path, _ = req.Config.userConfigPath()
			}
			if path != "" {
				absolute, _ := filepath.Abs(path)
				fmt.Fprintf(req.ErrOut, "配置文件：%s\n", absolute)
			}
		}
		var progress *scanProgressWriter
		if outputConfig["progress"].(bool) {
			progress = newScanProgressWriter(req.ErrOut)
		}
		scanRequest := core.ScanRequest{Warning: warningWriter(req.ErrOut, progress), InputPath: args[0], ArtifactType: selected[0], JobRoot: cfg.JobRoot, Config: cfg.Effective, Resources: resources, Output: output, Policy: policy}
		if progress != nil {
			scanRequest.Progress = progress.Report
		}
		r, err := req.Services.Scanner.RunScan(ctx, scanRequest)
		if progress != nil {
			progress.Finish(r.Job, err)
		}
		if err != nil {
			// Core knows whether failure occurred before or after READY; its
			// exit policy must survive joined persistence errors and wrapping.
			if r.ExitCode == 2 || r.ExitCode == 3 {
				exit = r.ExitCode
			}
			return err
		}
		switch r.Job.Status {
		case contract.JobFailed:
			exit = 3
		case contract.JobSucceeded, contract.JobPartial:
			exit = r.ExitCode
			if exit != 0 && exit != 1 && exit != 4 {
				return common.NewError(common.ErrorStoreSchemaInvalid, "scan returned invalid exit code", nil, nil)
			}
		default:
			return common.NewError(common.ErrorStoreSchemaInvalid, "scan did not return a terminal Job", nil, nil)
		}
		summary := r.Summary
		// Merge only the public view; frozen base and AI reasons stay separate.
		reasons := make(map[string]struct{})
		for _, list := range [][]string{summary.PartialReasons, summary.AIPartialReasons} {
			for _, reason := range list {
				if reason != "" {
					reasons[reason] = struct{}{}
				}
			}
		}
		summary.PartialReasons = make([]string, 0, len(reasons))
		for reason := range reasons {
			summary.PartialReasons = append(summary.PartialReasons, reason)
		}
		sort.Strings(summary.PartialReasons)
		summary.Counts.ByCategory = map[string]uint64{}
		return writeScanJSON(req.Out, map[string]any{"job_id": r.Job.ID, "status": r.Job.Status, "summary": summary, "output": r.Manifest, "exit_code": exit, "file_counts": map[string]uint64{"read": r.FileCounts.Read, "analyzed": r.FileCounts.Analyzed}}, r.Summary.Counts.ByCategory)
	})
	scan.Flags().String("config", "", "指定配置文件")
	scan.Flags().StringArray("rules", nil, "指定本地规则包（可重复）")
	scan.Flags().String("fail-on", "none", "风险阻断阈值：none|low|medium|high|critical")
	scan.Flags().String("output", "", "输出目录")
	scan.Flags().Bool("enable-ai", false, "启用已配置的 AI 服务")
	scan.Flags().Bool("agent", false, "指定 Agent 或普通 Python 源码制品类型")
	scan.Flags().Bool("skill", false, "指定 Skill 制品类型")
	scan.Flags().Bool("mcp", false, "指定 MCP 制品类型")
	publish := func(graph bool) func(*cobra.Command, []string) error {
		return func(c *cobra.Command, args []string) (err error) {
			if !validID(args[0]) {
				return usage("invalid Job ID")
			}
			format, _ := c.Flags().GetString("format")
			allowed := []string{"json", "html"}
			if graph {
				allowed = []string{"json"}
			}
			format, err = enum(format, allowed...)
			if err != nil {
				return err
			}
			output, err := outputOption(c, false)
			if err != nil {
				return err
			}
			output.Format = format
			if graph {
				output.Format = "graph"
			}
			cfg, err := configFor(c, "")
			if err != nil {
				return err
			}
			if absent(req.Services.Jobs) {
				return missing("read-only jobs")
			}
			if absent(req.Services.Outputs) {
				return missing("output publisher")
			}
			snap, err := req.Services.Jobs.OpenReadOnly(ctx, cfg.JobRoot, args[0])
			if err != nil {
				return err
			}
			if absent(snap) {
				return common.NewError(common.ErrorStoreSchemaInvalid, "missing snapshot", nil, nil)
			}
			defer func() {
				if closeErr := snap.Close(); err == nil {
					err = closeErr
				}
			}()
			var job contract.FrozenJob
			if graph {
				job, err = result.ValidateReadOnlySnapshot(snap)
			} else {
				job, err = result.ValidateReportSnapshot(snap)
			}
			if err != nil {
				return err
			}
			if job.JobID != args[0] {
				return common.NewError(common.ErrorStoreSchemaInvalid, "snapshot Job identity mismatch", nil, nil)
			}
			if job.Status != contract.JobSucceeded && job.Status != contract.JobPartial && job.Status != contract.JobFailed {
				return common.NewError(common.ErrorReportNotAvailable, "terminal Job is required", nil, nil)
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			manifest, err := req.Services.Outputs.Publish(ctx, snap, OutputRequest{JobRoot: cfg.JobRoot, OutputOptions: output, Warning: warningWriter(req.ErrOut, nil)})
			if err != nil {
				return err
			}
			return writeJSON(req.Out, manifest)
		}
	}
	report := command(root, "report <job-id>", 1, publish(false))
	report.Flags().String("format", "json", "json|html")
	report.Flags().String("output", "", "输出文件")
	graph := command(group(root, "graph"), "export <job-id>", 1, publish(true))
	graph.Flags().String("format", "json", "json")
	graph.Flags().String("output", "", "输出文件")
	caps := group(root, "capabilities")
	listCaps := func(c *cobra.Command) ([]CapabilityInfo, error) {
		cfg, err := configFor(c, "")
		if err != nil {
			return nil, err
		}
		if absent(req.Services.Capabilities) {
			return nil, missing("capability catalog")
		}
		items, err := req.Services.Capabilities.List(ctx, cfg.Effective)
		if err != nil {
			return nil, err
		}
		bundle, _ := assets.ReadFile("assets/contract-bundle-v1.json")
		validator, err := common.NewSchemaValidator(common.StaticSchemaLoader{common.ContractBundleV1SchemaID: bundle})
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, item := range items {
			if !validator.Validate(common.SchemaCapabilityDescriptor, item.Descriptor).Valid || seen[item.Descriptor.ID] {
				return nil, common.NewError(common.ErrorStoreSchemaInvalid, "invalid or duplicate capability descriptor", nil, nil)
			}
			seen[item.Descriptor.ID] = true
		}
		items = append([]CapabilityInfo{}, items...)
		sort.Slice(items, func(i, j int) bool { return items[i].Descriptor.ID < items[j].Descriptor.ID })
		return items, nil
	}
	list := command(caps, "list", 0, func(c *cobra.Command, _ []string) error {
		k, _ := c.Flags().GetString("kind")
		k, err := enum(k, "all", "builtin")
		if err != nil {
			return err
		}
		e, _ := c.Flags().GetString("enabled")
		e, err = enum(e, "all", "true", "false")
		if err != nil {
			return err
		}
		items, err := listCaps(c)
		if err != nil {
			return err
		}
		var b strings.Builder
		b.WriteString("ID\tVERSION\tKIND\tENABLED\n")
		for _, item := range items {
			if k != "all" && item.Descriptor.Kind != k {
				continue
			}
			if e != "all" && fmt.Sprint(item.Enabled) != e {
				continue
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%t\n", item.Descriptor.ID, item.Descriptor.Version, item.Descriptor.Kind, item.Enabled)
		}
		// Apply the same redaction boundary to human-readable tables.
		safe, _, err := common.RedactFields(map[string]any{"text": b.String()})
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(req.Out, safe["text"])
		return err
	})
	list.Flags().String("kind", "all", "all|builtin")
	list.Flags().String("enabled", "all", "all|true|false")
	command(caps, "inspect <id>", 1, func(c *cobra.Command, args []string) error {
		items, err := listCaps(c)
		if err != nil {
			return err
		}
		for _, item := range items {
			if item.Descriptor.ID == args[0] {
				return writeJSON(req.Out, item)
			}
		}
		return usage("capability ID does not exist")
	})
	config := group(root, "config")
	command(config, "init", 0, func(_ *cobra.Command, _ []string) error {
		path, err := req.Config.initUserConfig(ctx)
		if err != nil {
			return err
		}
		return writeJSON(req.Out, map[string]string{"path": path})
	})
	validate := command(config, "validate", 0, func(c *cobra.Command, _ []string) error {
		cfg, err := configFor(c, "")
		if err != nil {
			return err
		}
		effective, _ := c.Flags().GetBool("effective")
		if effective {
			return writeJSON(req.Out, cfg.Values)
		}
		_, err = fmt.Fprintln(req.Out, "configuration valid")
		return err
	})
	validate.Flags().String("config", "", "指定配置文件")
	validate.Flags().Bool("effective", false, "显示脱敏后的有效配置")
	datasets := group(root, "datasets")
	for _, op := range []string{"list", "import", "inspect"} {
		op := op
		n := 1
		use := op + " <dataset-id>"
		if op == "list" {
			n = 0
			use = op
		}
		if op == "import" {
			use = op + " <path>"
		}
		command(datasets, use, n, func(c *cobra.Command, args []string) error {
			if op == "inspect" && !validID(args[0]) {
				return usage("invalid dataset ID")
			}
			cfg, err := configFor(c, "")
			if err != nil {
				return err
			}
			if absent(req.Services.Datasets) {
				return missing("datasets")
			}
			switch op {
			case "list":
				items, err := req.Services.Datasets.List(ctx, cfg.DatasetRoot)
				if err != nil {
					return err
				}
				items = append([]DatasetInfo{}, items...)
				sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
				return writeJSON(req.Out, items)
			case "import":
				item, err := req.Services.Datasets.Import(ctx, cfg.DatasetRoot, args[0])
				if err != nil {
					return err
				}
				return writeJSON(req.Out, item)
			default:
				item, err := req.Services.Datasets.Inspect(ctx, cfg.DatasetRoot, args[0])
				if err != nil {
					return err
				}
				return writeJSON(req.Out, item)
			}
		})
	}
	rulesGroup := group(root, "rules")
	command(rulesGroup, "init", 0, func(_ *cobra.Command, _ []string) error {
		path, err := req.Config.userRulesPath()
		if err != nil {
			return err
		}
		if err = schemas.InitEditableRules(ctx, path); err != nil {
			return err
		}
		return writeJSON(req.Out, map[string]string{"path": path})
	})
	command(rulesGroup, "validate <path>", 1, func(_ *cobra.Command, args []string) error {
		if absent(req.Services.Rules) {
			return missing("规则包校验通过ator")
		}
		if err := req.Services.Rules.ValidateRulePack(ctx, args[0]); err != nil {
			return err
		}
		_, err := fmt.Fprintln(req.Out, "规则包校验通过")
		return err
	})
	command(root, "version", 0, func(*cobra.Command, []string) error {
		v := map[string]any{"cli": req.Version, "go": runtime.Version(), "report_schema": result.ReportSchemaVersionV2, "capability_api": "capability.api/v1", "config_schema": "config/v1", "contract_schema": "contract-bundle/v1"}
		return writeJSON(req.Out, v)
	})
	root.SetHelpCommand(&cobra.Command{Use: "help [command]", RunE: func(_ *cobra.Command, args []string) error {
		c, rest, err := root.Find(args)
		if err != nil || len(rest) > 0 {
			return common.NewError(common.ErrorCLIUnknownCommand, "unknown help command", nil, nil)
		}
		return c.Help()
	}})
	var wrap func(*cobra.Command)
	wrap = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		if f := c.Flags().Lookup("help"); f != nil {
			f.Usage = "显示帮助"
		}
		descriptions := map[string]string{"scan": "扫描输入并生成安全审计报告", "report": "从冻结作业重新生成报告", "graph": "导出审计事实图", "export": "导出 JSON 事实图", "datasets": "管理离线 OSV 漏洞库", "import": "导入原生 OSV JSON/ZIP 或内部数据包", "list": "列出可用条目", "inspect": "查看条目详情", "config": "管理用户配置", "init": "初始化用户文件，保留已有内容", "validate": "校验配置或规则包", "rules": "管理本地规则包", "capabilities": "查看分析能力", "version": "显示版本信息", "help": "显示命令帮助"}
		if c.Short == "" {
			c.Short = descriptions[c.Name()]
		}
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if f.Name != "rules" {
				f.Value = &countedValue{Value: f.Value}
			}
		})
		for _, child := range c.Commands() {
			wrap(child)
		}
	}
	wrap(root)
	if _, _, err := root.Find(req.Args); err != nil {
		return 2, common.NewError(common.ErrorCLIUnknownCommand, "unknown command", nil, nil)
	}
	if err := root.ExecuteContext(ctx); err != nil {
		if exit == 2 || exit == 3 {
			return exit, err
		}
		return errorExit(err), err
	}
	return exit, nil
}

func enum(value string, allowed ...string) (string, error) {
	v := strings.ToLower(value)
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", usage("invalid enum value")
}
func outputOption(c *cobra.Command, directory bool) (contract.OutputOptions, error) {
	p, _ := c.Flags().GetString("output")
	o := contract.OutputOptions{Path: p, ReplaceOwned: true}
	if !c.Flags().Changed("output") {
		return o, nil
	}
	if !validPath(p) {
		return o, usage("output path is invalid")
	}
	info, err := os.Lstat(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return o, common.NewError(common.ErrorStoreIO, "cannot inspect output path", nil, err)
	}
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return o, common.NewError(common.ErrorCLIOutputExists, "output is a symbolic link", nil, nil)
		}
		if info.IsDir() != directory {
			return o, common.NewError(common.ErrorCLIOutputExists, "output target has an incompatible file type", nil, nil)
		}
	}
	// Existing matching paths are decided by the owning service, including race-safe checks.
	return o, nil
}

func localizedError(code, fallback string) string {
	messages := map[string]string{
		"CLI_INVALID_ARGUMENT": "命令参数无效，请查看 --help。", "CLI_UNKNOWN_COMMAND": "未知命令，请查看 --help。", "CLI_OUTPUT_EXISTS": "输出路径已存在，请指定新路径。",
		"CFG_SCHEMA_INVALID": "配置无法读取或格式无效；请使用普通配置文件并核对字段。", "CFG_FORBIDDEN_KEY": "配置包含不允许的字段。",
		"INPUT_NOT_FOUND": "输入路径不存在或无法读取。", "INPUT_UNSUPPORTED": "不支持此输入类型。",
		"RULE_SCHEMA_INVALID": "规则校验或执行失败，未生成完整报告；请保留作业编号供排查。", "RULE_DIGEST_MISMATCH": "规则包摘要不一致，请核对规则文件。",
		"STORE_IO_ERROR": "读取、写入或作业执行失败，请检查路径权限并保留作业编号供排查。", "STORE_SCHEMA_INVALID": "数据校验失败，未发布本次结果；请核对输入数据格式。",
		"STORE_ID_CONFLICT": "数据身份冲突；重复导入相同数据集时请使用已发布的数据集。", "REPORT_NOT_AVAILABLE": "此作业尚无可用报告，请查看作业状态或重新扫描。", "REPORT_ATOMIC_WRITE_FAILED": "报告发布失败，请检查输出路径和权限。",
	}
	if text, ok := messages[code]; ok {
		return text + "（" + fallback + "）"
	}
	return "操作未完成：" + fallback
}

// Warnings never enter machine-readable stdout and remain visible with progress off.
func warningWriter(out io.Writer, progress *scanProgressWriter) cleanup.Observer {
	return func(w cleanup.Warning) {
		if progress != nil {
			progress.mu.Lock()
			defer progress.mu.Unlock()
			progress.flushCounts()
		}
		_ = json.NewEncoder(out).Encode(w)
	}
}
