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
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"go.yaml.in/yaml/v3"
)

// Assets are copies of authoritative docs resources, checked for parity in tests.
//
//go:embed assets/*
var assets embed.FS

// ConfigLoader permits isolated filesystem/environment tests. Empty UserPath
// resolves the user's XDG config path; SkipUser is intended for embedding/tests.
type ConfigLoader struct {
	UserPath  string
	SkipUser  bool
	LookupEnv func(string) (string, bool)
}

type ConfigRequest struct {
	InputPath    string
	ExplicitPath string
	Overrides    map[string]any
}

type Configuration struct {
	Effective   contract.EffectiveConfig
	Values      map[string]any
	JobRoot     string
	DatasetRoot string
}

func cfgError(code common.ErrorCode, message, path, source string, cause error) error {
	return common.NewError(code, message, map[string]any{"path": path, "source_layer": source}, cause)
}

func decodeYAML(data []byte, source string) (map[string]any, error) {
	bad := func(path string) error {
		return cfgError(common.ErrorCFGSchemaInvalid, "invalid YAML configuration", path, source, nil)
	}
	if len(data) > maxConfigBytes || !utf8.Valid(data) {
		return nil, bad("")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, bad("")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, bad("")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, bad("")
	}
	var check func(*yaml.Node, string, int) error
	nodes := 0
	check = func(n *yaml.Node, path string, depth int) error {
		nodes++
		if depth > maxConfigDepth || nodes > maxConfigNodes {
			return bad(path)
		}
		if n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
			return bad(path)
		}
		switch n.Tag {
		case "!!map", "!!seq", "!!str", "!!bool", "!!int", "!!float", "!!null":
		default:
			return bad(path)
		}
		if n.Kind == yaml.MappingNode {
			seen := map[string]bool{}
			for i := 0; i < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Tag != "!!str" || k.Style&yaml.TaggedStyle != 0 || seen[k.Value] {
					return bad(path + "/" + k.Value)
				}
				seen[k.Value] = true
				if err := check(k, path+"/"+k.Value, depth+1); err != nil {
					return err
				}
				if err := check(n.Content[i+1], path+"/"+k.Value, depth+1); err != nil {
					return err
				}
			}
		} else {
			for i, c := range n.Content {
				if err := check(c, fmt.Sprintf("%s/%d", path, i), depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := check(doc.Content[0], "", 1); err != nil {
		return nil, err
	}
	var value map[string]any
	if err := doc.Decode(&value); err != nil {
		return nil, bad("")
	}
	// Convert YAML numbers and collections to the JSON instance model.
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, bad("")
	}
	if err = json.Unmarshal(encoded, &value); err != nil {
		return nil, bad("")
	}
	return value, nil
}

type offlineLoader struct{}

func (offlineLoader) Load(string) (any, error) {
	return nil, errors.New("external schema resolution disabled")
}

func configSchema(partial bool) (*jsonschema.Schema, error) {
	b, _ := assets.ReadFile("assets/config-v1.json")
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if partial {
		var strip func(any)
		strip = func(x any) {
			switch t := x.(type) {
			case map[string]any:
				delete(t, "required")
				delete(t, "allOf")
				for _, v := range t {
					strip(v)
				}
			case []any:
				for _, v := range t {
					strip(v)
				}
			}
		}
		strip(v)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(offlineLoader{})
	c.AssertFormat()
	id := v["$id"].(string)
	if err := c.AddResource(id, v); err != nil {
		return nil, err
	}
	return c.Compile(id)
}

func mergeConfig(dst, src map[string]any, source, path string, origins map[string]string) {
	for k, v := range src {
		p := path + "/" + k
		origins[p] = source
		sub, ok := v.(map[string]any)
		if ok {
			target, ok := dst[k].(map[string]any)
			if !ok {
				target = map[string]any{}
				dst[k] = target
			}
			mergeConfig(target, sub, source, p, origins)
		} else {
			dst[k] = v
		}
	}
}

func validationError(err error, source string, origins map[string]string) error {
	path := ""
	var ve *jsonschema.ValidationError
	if errors.As(err, &ve) {
		for len(ve.Causes) > 0 {
			ve = ve.Causes[0]
		}
		tokens := append([]string{}, ve.InstanceLocation...)
		switch k := ve.ErrorKind.(type) {
		case *kind.AdditionalProperties:
			if len(k.Properties) > 0 {
				tokens = append(tokens, k.Properties[0])
			}
		case *kind.Required:
			if len(k.Missing) > 0 {
				tokens = append(tokens, k.Missing[0])
			}
		}
		for i, t := range tokens {
			tokens[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1")
		}
		path = "/" + strings.Join(tokens, "/")
	}
	if source == "" {
		for p := path; p != ""; {
			if s := origins[p]; s != "" {
				source = s
				break
			}
			i := strings.LastIndex(p, "/")
			if i < 0 {
				break
			}
			p = p[:i]
		}
	}
	return cfgError(common.ErrorCFGSchemaInvalid, "configuration does not satisfy config/v1", path, source, err)
}

func (l ConfigLoader) Load(ctx context.Context, req ConfigRequest) (Configuration, error) {
	var out Configuration
	if err := ctx.Err(); err != nil {
		return out, err
	}
	full, err := configSchema(false)
	if err != nil {
		return out, common.NewError(common.ErrorStoreSchemaInvalid, "cannot compile embedded config schema", nil, err)
	}
	partial, err := configSchema(true)
	if err != nil {
		return out, err
	}
	defaults, _ := assets.ReadFile("assets/defaults.yaml")
	values, err := decodeYAML(defaults, "builtin")
	if err != nil {
		return out, err
	}
	origins := map[string]string{}
	mergeConfig(map[string]any{}, values, "builtin", "", origins)
	apply := func(layer map[string]any, source string) error {
		if len(layer) == 0 {
			return nil
		}
		if err := partial.Validate(layer); err != nil {
			return validationError(err, source, nil)
		}
		mergeConfig(values, layer, source, "", origins)
		return nil
	}
	read := func(path, source string, optional bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := readConfigFile(ctx, path)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if optional && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return cfgError(common.ErrorCFGSchemaInvalid, "cannot read configuration", path, source, err)
		}
		layer, err := decodeYAML(b, source)
		if err != nil {
			return err
		}
		return apply(layer, source)
	}
	if req.ExplicitPath == "" && !l.SkipUser {
		path, e := l.userConfigPath()
		if e != nil {
			return out, e
		}
		if err = read(path, "user", true); err != nil {
			return out, err
		}
	}
	if req.InputPath != "" {
		info, e := os.Stat(req.InputPath)
		if e != nil {
			code := common.ErrorStoreIO
			if errors.Is(e, os.ErrNotExist) {
				code = common.ErrorInputNotFound
			}
			return out, common.NewError(code, "cannot access scan input", nil, e)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return out, common.NewError(common.ErrorInputUnsupported, "scan input must be a directory or regular file", nil, nil)
		}

	}
	if req.ExplicitPath != "" {
		if err = read(req.ExplicitPath, "explicit", false); err != nil {
			return out, err
		}
	}
	if err = apply(req.Overrides, "cli"); err != nil {
		return out, err
	}
	if err = full.Validate(values); err != nil {
		return out, validationError(err, "", origins)
	}
	ai := values["ai"].(map[string]any)
	endpoint, _ := url.Parse(ai["endpoint"].(string))
	if endpoint == nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return out, cfgError(common.ErrorCFGSchemaInvalid, "AI endpoint must be an HTTPS URL without credentials, query or fragment", "/ai/endpoint", origins["/ai/endpoint"], nil)
	}
	if ai["enabled"].(bool) {
		allowed := false
		for _, h := range ai["allowed_hosts"].([]any) {
			if strings.EqualFold(h.(string), endpoint.Hostname()) {
				allowed = true
			}
		}
		if !allowed {
			return out, cfgError(common.ErrorCFGSchemaInvalid, "AI endpoint host is not allowed", "/ai/allowed_hosts", origins["/ai/allowed_hosts"], nil)
		}
	}
	safe, _, err := common.RedactFields(values)
	if err != nil {
		return out, cfgError(common.ErrorCFGSchemaInvalid, "configuration cannot be safely redacted", "", "merged", err)
	}
	safe = configRedactionStrings(safe).(map[string]any)
	if err = full.Validate(safe); err != nil {
		return out, validationError(err, "redacted", nil)
	}
	raw, err := json.Marshal(safe)
	if err != nil {
		return out, err
	}
	// AI-only settings and execution/output policies do not contribute to
	// base identity; the complete redacted configuration above is retained.
	var semantic map[string]any
	_ = json.Unmarshal(raw, &semantic)
	delete(semantic, "ai")
	delete(semantic, "runtime")
	delete(semantic, "output")
	delete(semantic["rules"].(map[string]any), "fail_on")
	digest, err := common.CanonicalDigest(semantic)
	if err != nil {
		return out, err
	}
	jobRoot := safe["output"].(map[string]any)["job_root"].(string)
	if jobRoot == "xdg" {
		base, e := l.resolveDirectory("XDG_STATE_HOME", ".local/state")
		if e != nil {
			return out, e
		}
		jobRoot = filepath.Join(base, "linx-agent-sa/jobs")
	}
	if !validPath(jobRoot) {
		return out, cfgError(common.ErrorCFGSchemaInvalid, "invalid job root", "/output/job_root", origins["/output/job_root"], nil)
	}
	base, err := l.resolveDirectory("XDG_DATA_HOME", ".local/share")
	if err != nil {
		return out, err
	}
	out = Configuration{Effective: contract.EffectiveConfig{SchemaVersion: "config/v1", SemanticDigest: digest, Redacted: raw}, Values: safe, JobRoot: jobRoot, DatasetRoot: filepath.Join(base, "linx-agent-sa/datasets")}
	return out, ctx.Err()
}

// Configuration retains its schema's scalar types after policy redaction.
func configRedactionStrings(v any) any {
	switch x := v.(type) {
	case common.RedactedValue:
		return x.Preview
	case map[string]any:
		if preview, ok := x["preview"].(string); ok && x["digest"] != nil && x["type"] != nil && len(x) == 3 {
			return preview
		}
		for k, item := range x {
			x[k] = configRedactionStrings(item)
		}
	case []any:
		for i, item := range x {
			x[i] = configRedactionStrings(item)
		}
	}
	return v
}
