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
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	ProviderProfileVersion   = "openai-compatible.chat-completions/v1"
	maxProviderRequestBytes  = 1 << 20
	maxProviderResponseBytes = 2 << 20
	maxProviderErrorBytes    = 4096
)

type OpenAIProviderOptions struct {
	ResponseFormat string
	Schema         *common.SchemaValidator
	Endpoint       string
	CredentialRef  string
	AllowedHosts   []string
	VerifyTLS      bool
	Credentials    CredentialResolver
	RootCAs        *x509.CertPool
}

type OpenAIProvider struct {
	responseFormat string
	schema         *common.SchemaValidator
	endpoint       string
	endpointHost   string
	apiURL         string
	credentialRef  string
	allowedHosts   []string
	verifyTLS      bool
	credentials    CredentialResolver
	client         *restrictedClient
}

func NewOpenAIProvider(options OpenAIProviderOptions) (*OpenAIProvider, error) {
	if options.ResponseFormat == "" {
		options.ResponseFormat = "json_schema"
	}
	if options.ResponseFormat != "json_schema" && options.ResponseFormat != "json_object" {
		return nil, moduleError(common.ErrorCFGSchemaInvalid, "unsupported response format", nil, nil)
	}
	if options.Schema == nil {
		return nil, moduleError(common.ErrorStoreSchemaInvalid, "AI schema validator is missing", nil, nil)
	}
	endpoint, apiURL, host, err := NormalizeEndpoint(options.Endpoint)
	if err != nil {
		return nil, err
	}
	hosts, err := normalizeAllowedHosts(options.AllowedHosts)
	if err != nil {
		return nil, err
	}
	if !containsString(hosts, host) {
		return nil, moduleError(common.ErrorCFGSchemaInvalid, "AI endpoint host is outside the allowlist", nil, nil)
	}
	resolver := options.Credentials
	if resolver == nil {
		resolver = DefaultCredentialResolver{}
	}
	client, err := newRestrictedClient(endpoint, hosts, options.VerifyTLS, options.RootCAs)
	if err != nil {
		return nil, err
	}
	return &OpenAIProvider{
		schema: options.Schema, responseFormat: options.ResponseFormat,
		endpoint: endpoint, endpointHost: host, apiURL: apiURL, credentialRef: options.CredentialRef,
		allowedHosts: hosts, verifyTLS: options.VerifyTLS, credentials: resolver, client: client,
	}, nil
}

func (p *OpenAIProvider) Complete(parent context.Context, request contract.AIRequest, budget contract.Budget, policy contract.NetworkPolicy) (contract.AIResponse, error) {
	if err := parent.Err(); err != nil {
		return contract.AIResponse{}, err
	}
	if p == nil || p.client == nil || p.credentials == nil {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider is not initialized", nil, nil)
	}
	if (request.SchemaVersion != RequestSchemaVersion && request.SchemaVersion != SkillRequestVersion) || request.Model == "" || request.System == "" || len(request.Input) == 0 {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI request is invalid", nil, nil)
	}
	if _, err := common.CanonicalJSON(request.Input); err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI request input is invalid", err, nil)
	}
	if budget.Timeout <= 0 || budget.MaxInputChars <= 0 || budget.MaxOutputTokens <= 0 || utf8.RuneCount(request.Input) > budget.MaxInputChars {
		return contract.AIResponse{}, moduleError(common.ErrorAIBudgetExceeded, "AI request budget is invalid or exceeded", nil, nil)
	}
	hosts, err := normalizeAllowedHosts(policy.AllowedHosts)
	if err != nil || policy.VerifyTLS != p.verifyTLS || !equalStrings(hosts, p.allowedHosts) {
		return contract.AIResponse{}, moduleError(common.ErrorCFGSchemaInvalid, "AI network policy differs from the frozen provider", err, nil)
	}
	ctx, cancel := context.WithTimeout(parent, budget.Timeout)
	defer cancel()
	secret, err := p.credentials.Resolve(ctx, p.credentialRef)
	if err != nil {
		return contract.AIResponse{}, classifyContextError(parent, ctx, err)
	}
	authorization, err := credentialHeader(secret)
	secret = ""
	if err != nil {
		return contract.AIResponse{}, err
	}
	wire := chatRequest{
		Model:          request.Model,
		Messages:       []chatMessage{{Role: "system", Content: request.System}, {Role: "user", Content: string(request.Input)}},
		ResponseFormat: responseFormat{Type: "json_schema", JSONSchema: &responseJSONSchema{Name: "ai_model_suggestion", Strict: true, Schema: responseSchemaObject()}},
		Temperature:    0, TopP: 1, N: 1, Stream: false, MaxTokens: budget.MaxOutputTokens, ToolChoice: "none",
	}
	if request.SchemaVersion == SkillRequestVersion {
		wire.ResponseFormat.JSONSchema.Name = "skill_semantic_findings"
		wire.ResponseFormat.JSONSchema.Schema = skillResponseSchemaObject()
	}
	wire.Thinking = thinkingModeForHost(p.endpointHost)
	if p.responseFormat == "json_object" {
		schemaObject := wire.ResponseFormat.JSONSchema.Schema
		wire.ResponseFormat = responseFormat{Type: "json_object"}
		schema, err := common.CanonicalJSON(schemaObject)
		if err != nil {
			return contract.AIResponse{}, err
		}
		wire.Messages[0].Content += "\nReturn only a JSON object matching this schema: " + string(schema)
		if example, ok := responseExample(request); ok {
			wire.Messages[0].Content += "\nExample structure (replace its advisory text with your analysis): " + string(example)
		}
	}
	body, err := common.CanonicalJSON(wire)
	if err != nil || len(body) > maxProviderRequestBytes {
		return contract.AIResponse{}, moduleError(common.ErrorAIBudgetExceeded, "AI provider request exceeds its byte budget", err, nil)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiURL, bytes.NewReader(body))
	if err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider request cannot be created", err, nil)
	}
	httpRequest.Header.Set("Authorization", authorization)
	authorization = ""
	httpRequest.Header.Set("Content-Type", "application/json; charset=utf-8")
	httpRequest.Header.Set("Accept", "application/json")
	response, err := p.client.client.Do(httpRequest)
	if err != nil {
		return contract.AIResponse{}, classifyContextError(parent, ctx, moduleError(common.ErrorAINetwork, "AI provider request failed", err, nil))
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxProviderErrorBytes))
		switch response.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return contract.AIResponse{}, moduleError(common.ErrorAIAuthFailed, "AI provider authentication failed", nil, map[string]any{"status": response.StatusCode})
		case http.StatusTooManyRequests:
			return contract.AIResponse{}, moduleError(common.ErrorAIRateLimited, "AI provider rate limit was reached", nil, map[string]any{"status": response.StatusCode})
		default:
			code := common.ErrorAIProviderInvalid
			if response.StatusCode >= 500 {
				code = common.ErrorAINetwork
			}
			return contract.AIResponse{}, moduleError(code, "AI provider returned an unsuccessful status", nil, map[string]any{"status": response.StatusCode})
		}
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider response encoding is unsupported", nil, nil)
	}
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if contentType != "" && !strings.HasPrefix(contentType, "application/json") {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider response is not JSON", nil, nil)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponseBytes+1))
	if err != nil {
		return contract.AIResponse{}, classifyContextError(parent, ctx, moduleError(common.ErrorAINetwork, "AI provider response cannot be read", err, nil))
	}
	if len(data) > maxProviderResponseBytes {
		return contract.AIResponse{}, moduleError(common.ErrorAIOutputTruncated, "AI provider response exceeds its byte budget", nil, nil)
	}
	if err := ctx.Err(); err != nil {
		return contract.AIResponse{}, classifyContextError(parent, ctx, err)
	}
	return decodeChatResponseMode(p.schema, data, request.Model, request.SchemaVersion == SkillRequestVersion)
}

func responseExample(request contract.AIRequest) ([]byte, bool) {
	var profile InputProfile
	if err := json.Unmarshal(request.Input, &profile); err != nil || len(profile.Findings) == 0 {
		return nil, false
	}
	example, err := common.CanonicalJSON(map[string]any{
		"title": "请复核该风险", "suggested_severity": "UNKNOWN", "confidence": "LOW",
		"analysis":    "现有事实尚不足以确认实际影响，需要核对调用上下文。",
		"remediation": "确认输入来源和执行条件后，再采取相应限制措施。",
	})
	return example, err == nil
}

func thinkingModeForHost(host string) *chatThinking {
	if host != "api.deepseek.com" {
		return nil
	}
	// DeepSeek enables high-effort thinking by default. Its reasoning tokens
	// share max_tokens with the final JSON, so a short advisory response can
	// otherwise end with finish_reason=length at the configured budget.
	return &chatThinking{Type: "disabled"}
}

func decodeChatResponse(schema *common.SchemaValidator, data []byte, expectedModel string) (contract.AIResponse, error) {
	return decodeChatResponseMode(schema, data, expectedModel, false)
}
func decodeChatResponseMode(schema *common.SchemaValidator, data []byte, expectedModel string, skillMode bool) (contract.AIResponse, error) {
	if !utf8.Valid(data) {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider response is not valid UTF-8", nil, nil)
	}
	if _, err := common.CanonicalJSON(json.RawMessage(data)); err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider envelope is invalid", nil, nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var envelope chatResponse
	if err := decoder.Decode(&envelope); err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider envelope is invalid", err, nil)
	}
	if len(envelope.Choices) != 1 || envelope.Choices[0].Index != 0 {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider returned an unexpected number of choices", nil, nil)
	}
	choice := envelope.Choices[0]
	if choice.Message.Refusal != "" {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderRefused, "AI provider refused the request", nil, nil)
	}
	if len(choice.Message.ToolCalls) != 0 && string(choice.Message.ToolCalls) != "null" || len(choice.Message.FunctionCall) != 0 && string(choice.Message.FunctionCall) != "null" {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider attempted a tool or function call", nil, nil)
	}
	if choice.FinishReason != "stop" {
		if choice.FinishReason == "length" {
			return contract.AIResponse{}, moduleError(common.ErrorAIOutputTruncated, "AI provider output was truncated", nil, nil)
		}
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider returned an unsuccessful finish reason", nil, nil)
	}
	if choice.Message.Role != "assistant" || strings.TrimSpace(choice.Message.Content) == "" {
		return contract.AIResponse{}, moduleError(common.ErrorAIProviderInvalid, "AI provider returned no assistant JSON content", nil, nil)
	}
	content := []byte(choice.Message.Content)
	if _, err := common.CanonicalJSON(json.RawMessage(content)); err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response JSON is invalid", nil, nil)
	}
	if skillMode {
		if schema == nil || !schema.Validate(common.SchemaAISkillResult, json.RawMessage(content)).Valid {
			return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "invalid Skill findings response", nil, nil)
		}
		var result contract.AISkillResult
		if err := json.Unmarshal(content, &result); err != nil {
			return contract.AIResponse{}, err
		}
		return contract.AIResponse{SchemaVersion: SkillResponseVersion, Provider: ProviderOpenAICompatible, Model: expectedModel, Insights: []contract.AIResponseInsight{}, SkillResult: &result}, nil
	}
	var modelFields map[string]json.RawMessage
	if err := json.Unmarshal(content, &modelFields); err != nil || len(modelFields) != 5 {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response must contain exactly five suggestion fields", nil, nil)
	}
	for _, key := range []string{"title", "suggested_severity", "confidence", "analysis", "remediation"} {
		if _, ok := modelFields[key]; !ok {
			return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response is missing a suggestion field", nil, nil)
		}
	}
	contentDecoder := json.NewDecoder(bytes.NewReader(content))
	contentDecoder.DisallowUnknownFields()
	var model modelSuggestion
	if err := contentDecoder.Decode(&model); err != nil {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response does not match the suggestion format", err, nil)
	}
	var trailing any
	if err := contentDecoder.Decode(&trailing); err != io.EOF {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response has trailing data", err, nil)
	}
	if schema == nil || !schema.Validate(common.SchemaAIModelSuggestion, model).Valid {
		return contract.AIResponse{}, moduleError(common.ErrorAISchemaInvalid, "AI response fields are missing or outside their limits", nil, nil)
	}
	return contract.AIResponse{SchemaVersion: ResponseSchemaVersion, Provider: ProviderOpenAICompatible, Model: expectedModel, Insights: []contract.AIResponseInsight{{
		Title: model.Title, SuggestedSeverity: model.SuggestedSeverity, Confidence: model.Confidence,
		Analysis: model.Analysis, Remediation: model.Remediation,
	}}}, nil
}

type modelSuggestion struct {
	Title             string              `json:"title"`
	SuggestedSeverity contract.Severity   `json:"suggested_severity"`
	Confidence        contract.Confidence `json:"confidence"`
	Analysis          string              `json:"analysis"`
	Remediation       string              `json:"remediation"`
}

func classifyContextError(parent, local context.Context, err error) error {
	if parent.Err() != nil {
		return parent.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(local.Err(), context.DeadlineExceeded) {
		return common.NewError(common.ErrorAITimeout, "AI request timed out", nil, context.DeadlineExceeded)
	}
	return err
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (p *OpenAIProvider) Close() error {
	if p == nil || p.client == nil {
		return nil
	}
	return p.client.Close()
}

var _ contract.AIProvider = (*OpenAIProvider)(nil)
var _ io.Closer = (*OpenAIProvider)(nil)
