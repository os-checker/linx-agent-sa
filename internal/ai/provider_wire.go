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

import "encoding/json"

type chatRequest struct {
	Model          string         `json:"model"`
	Messages       []chatMessage  `json:"messages"`
	ResponseFormat responseFormat `json:"response_format"`
	Temperature    float64        `json:"temperature"`
	TopP           float64        `json:"top_p"`
	N              int            `json:"n"`
	Stream         bool           `json:"stream"`
	MaxTokens      int            `json:"max_tokens"`
	ToolChoice     string         `json:"tool_choice"`
	Thinking       *chatThinking  `json:"thinking,omitempty"`
}

type chatThinking struct {
	Type string `json:"type"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responseFormat struct {
	Type       string              `json:"type"`
	JSONSchema *responseJSONSchema `json:"json_schema,omitempty"`
}

type responseJSONSchema struct {
	Name   string         `json:"name"`
	Strict bool           `json:"strict"`
	Schema map[string]any `json:"schema"`
}

type chatResponse struct {
	ID                string       `json:"id,omitempty"`
	Object            string       `json:"object,omitempty"`
	Created           int64        `json:"created,omitempty"`
	Model             string       `json:"model,omitempty"`
	Choices           []chatChoice `json:"choices"`
	Usage             *chatUsage   `json:"usage,omitempty"`
	SystemFingerprint string       `json:"system_fingerprint,omitempty"`
}

type chatChoice struct {
	Index        int                 `json:"index"`
	Message      chatMessageResponse `json:"message"`
	FinishReason string              `json:"finish_reason"`
	Logprobs     json.RawMessage     `json:"logprobs,omitempty"`
}

type chatMessageResponse struct {
	// Provider reasoning is discarded; only final JSON content can become an insight.
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	Role             string          `json:"role"`
	Content          string          `json:"content"`
	Refusal          string          `json:"refusal,omitempty"`
	ToolCalls        json.RawMessage `json:"tool_calls,omitempty"`
	FunctionCall     json.RawMessage `json:"function_call,omitempty"`
}

type chatUsage struct {
	PromptCacheHitTokens  int `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens int `json:"prompt_cache_miss_tokens,omitempty"`
	PromptTokensDetails   *struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"prompt_tokens_details,omitempty"`
	CompletionTokensDetails *struct {
		ReasoningTokens int `json:"reasoning_tokens"`
	} `json:"completion_tokens_details,omitempty"`
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

func responseSchemaObject() map[string]any {
	return map[string]any{
		"type":                 "object",
		"required":             []string{"title", "suggested_severity", "confidence", "analysis", "remediation"},
		"additionalProperties": false,
		"properties": map[string]any{
			"title":              map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
			"suggested_severity": map[string]any{"enum": []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}},
			"confidence":         map[string]any{"enum": []string{"HIGH", "MEDIUM", "LOW"}},
			"analysis":           map[string]any{"type": "string", "minLength": 1, "maxLength": 4000},
			"remediation":        map[string]any{"type": "string", "maxLength": 2000},
		},
	}
}
