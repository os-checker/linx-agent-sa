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

package ai

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const ProviderOpenAICompatible = "openai-compatible"

// Config is the immutable AI configuration projection of the already merged EffectiveConfig.
type Config struct {
	ResponseFormat     string
	SchemaRetries      int
	Provider           string
	Enabled            bool
	Endpoint           string
	APIURL             string
	Model              string
	CredentialRef      string
	AllowedHosts       []string
	VerifyTLS          bool
	SendCode           bool
	PartialOnFailure   bool
	Budget             contract.Budget
	MaxRequests        int
	MaxJobAttempts     int
	MaxConcurrency     int
	MaxJobInputChars   int
	MaxJobOutputTokens int
}

type aiConfigWire struct {
	ResponseFormat string   `json:"response_format"`
	Provider       string   `json:"provider"`
	Enabled        bool     `json:"enabled"`
	Endpoint       string   `json:"endpoint"`
	Model          string   `json:"model"`
	CredentialRef  string   `json:"credential_ref"`
	AllowedHosts   []string `json:"allowed_hosts"`
	TLS            struct {
		InsecureSkipVerify bool `json:"insecure_skip_verify"`
	} `json:"tls"`
	SendCode         bool   `json:"send_code"`
	PartialOnFailure bool   `json:"partial_on_failure"`
	Timeout          string `json:"timeout"`
	MaxInputChars    int    `json:"max_input_chars"`
	MaxOutputTokens  int    `json:"max_output_tokens"`
	SchemaRetries    int    `json:"schema_retries"`
}

// ParseConfig consumes only the frozen redacted snapshot. It never resolves credentials.
func ParseConfig(effective contract.EffectiveConfig) (Config, error) {
	if len(effective.Redacted) == 0 {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration snapshot is missing", nil, nil)
	}
	if _, err := common.CanonicalJSON(effective.Redacted); err != nil {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration snapshot is invalid", err, nil)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(effective.Redacted, &root); err != nil {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration snapshot is not an object", err, nil)
	}
	raw, ok := root["ai"]
	if !ok {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration is missing", nil, nil)
	}
	if err := validateAIConfigShape(raw); err != nil {
		return Config{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire aiConfigWire
	if err := decoder.Decode(&wire); err != nil {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration is invalid", err, nil)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI configuration has trailing data", err, nil)
	}
	if wire.Provider != ProviderOpenAICompatible {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI provider is unsupported", nil, nil)
	}
	timeout, err := time.ParseDuration(wire.Timeout)
	if err != nil || timeout <= 0 {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI timeout is invalid", err, nil)
	}
	if wire.MaxInputChars < 1 || wire.MaxInputChars > 200000 || wire.MaxOutputTokens < 1 || wire.MaxOutputTokens > 8192 {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI request budget is invalid", nil, nil)
	}
	endpoint, apiURL, host, err := NormalizeEndpoint(wire.Endpoint)
	if err != nil {
		return Config{}, err
	}
	hosts, err := normalizeAllowedHosts(wire.AllowedHosts)
	if err != nil {
		return Config{}, err
	}
	if wire.ResponseFormat == "" {
		wire.ResponseFormat = "json_schema"
	}
	if wire.ResponseFormat != "json_schema" && wire.ResponseFormat != "json_object" {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "unsupported response format", nil, nil)
	}
	if wire.SchemaRetries < 0 || wire.SchemaRetries > 5 {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI schema retry count is invalid", nil, nil)
	}
	attempts := 128 * (wire.SchemaRetries + 1)
	cfg := Config{ResponseFormat: wire.ResponseFormat, SchemaRetries: wire.SchemaRetries,
		Provider: ProviderOpenAICompatible, Enabled: wire.Enabled, Endpoint: endpoint, APIURL: apiURL,
		Model: wire.Model, CredentialRef: wire.CredentialRef, AllowedHosts: hosts,
		VerifyTLS: !wire.TLS.InsecureSkipVerify, SendCode: wire.SendCode,
		PartialOnFailure: wire.PartialOnFailure,
		Budget:           contract.Budget{Timeout: timeout, MaxInputChars: wire.MaxInputChars, MaxOutputTokens: wire.MaxOutputTokens},
		MaxRequests:      128, MaxJobAttempts: attempts, MaxConcurrency: 1,
		MaxJobInputChars: wire.MaxInputChars * attempts, MaxJobOutputTokens: wire.MaxOutputTokens * attempts,
	}
	if runtimeRaw, exists := root["runtime"]; exists {
		var runtimeFields map[string]json.RawMessage
		if err := json.Unmarshal(runtimeRaw, &runtimeFields); err != nil {
			return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "runtime configuration is invalid", err, nil)
		}
		if rawConcurrency, exists := runtimeFields["max_concurrency"]; exists {
			if err := json.Unmarshal(rawConcurrency, &cfg.MaxConcurrency); err != nil || cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 1024 {
				return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI concurrency source is invalid", err, nil)
			}
		}
	}
	if !cfg.Enabled {
		return cfg.clone(), nil
	}
	if strings.TrimSpace(cfg.Model) == "" || utf8.RuneCountInString(cfg.Model) > 200 {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI model is invalid", nil, nil)
	}
	if err := validateCredentialReference(cfg.CredentialRef); err != nil {
		return Config{}, err
	}
	if len(cfg.AllowedHosts) == 0 || !containsString(cfg.AllowedHosts, host) {
		return Config{}, moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint host is outside the allowlist", nil, nil)
	}
	return cfg.clone(), nil
}

func (c Config) clone() Config {
	c.AllowedHosts = append([]string{}, c.AllowedHosts...)
	return c
}

func (c Config) NetworkPolicy() contract.NetworkPolicy {
	return contract.NetworkPolicy{AllowedHosts: append([]string{}, c.AllowedHosts...), VerifyTLS: c.VerifyTLS}
}

func (c Config) ValidatePartialPolicy(coreValue bool) error {
	if c.PartialOnFailure != coreValue {
		return moduleError(common.ErrorCFGSchemaInvalid, "AI partial policy differs from frozen Core policy", nil, nil)
	}
	return nil
}

func normalizeAllowedHosts(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		host, err := normalizeHost(value)
		if err != nil {
			return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI allowed host is invalid", err, nil)
		}
		if _, exists := seen[host]; exists {
			return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI allowed hosts contain duplicates", nil, nil)
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeHost(value string) (string, error) {
	if strings.ContainsAny(value, "*/\\:@[]") || strings.TrimSpace(value) != value || value == "" {
		return "", moduleError(common.ErrorCFGSchemaInvalid, "host is invalid", nil, nil)
	}
	host := strings.ToLower(strings.TrimSuffix(value, "."))
	if host == "" || !utf8.ValidString(host) {
		return "", moduleError(common.ErrorCFGSchemaInvalid, "host is invalid", nil, nil)
	}
	for _, r := range host {
		if r > 127 || !(r == '.' || r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return "", moduleError(common.ErrorCFGSchemaInvalid, "host must use normalized ASCII DNS form", nil, nil)
		}
	}
	if parsed := netParseHost(host); parsed == "" {
		return "", moduleError(common.ErrorCFGSchemaInvalid, "host is invalid", nil, nil)
	}
	return host, nil
}

func netParseHost(host string) string {
	u, err := url.Parse("https://" + host)
	if err != nil || u.Hostname() == "" || u.Host != host {
		return ""
	}
	return u.Hostname()
}

func containsString(values []string, value string) bool {
	i := sort.SearchStrings(values, value)
	return i < len(values) && values[i] == value
}
func validateAIConfigShape(raw json.RawMessage) error {
	if _, err := common.CanonicalJSON(raw); err != nil {
		return moduleError(common.ErrorCFGSchemaInvalid, "AI configuration JSON is invalid", err, nil)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return moduleError(common.ErrorCFGSchemaInvalid, "AI configuration is not an object", err, nil)
	}
	required := []string{"provider", "enabled", "endpoint", "model", "credential_ref", "allowed_hosts", "tls", "send_code", "partial_on_failure", "timeout", "max_input_chars", "max_output_tokens", "schema_retries"}
	if _, ok := fields["response_format"]; ok {
		required = append(required, "response_format")
	}
	if len(fields) != len(required) {
		return moduleError(common.ErrorCFGSchemaInvalid, "AI configuration fields are incomplete or unknown", nil, nil)
	}
	for _, key := range required {
		if _, exists := fields[key]; !exists {
			return moduleError(common.ErrorCFGSchemaInvalid, "AI configuration is missing a required field", nil, map[string]any{"field": key})
		}
	}
	var tlsFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["tls"], &tlsFields); err != nil || len(tlsFields) != 1 || tlsFields["insecure_skip_verify"] == nil {
		return moduleError(common.ErrorCFGSchemaInvalid, "AI TLS configuration is invalid", err, nil)
	}
	return nil
}
