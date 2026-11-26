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

// Package risktext classifies bounded, explicitly sourced static fragments.
// It never opens files, executes commands, connects to services, or emits findings.
package risktext

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	MaxFragmentBytes   = 64 << 10
	MaxFragments       = 1000
	MaxFragmentEntries = 1000
	MaxSignals         = 1000
)

var (
	paragraphs      = regexp.MustCompile(`\r?\n[\t ]*\r?\n`)
	sentences       = regexp.MustCompile(`(?i)[。！？；;\n]|[!?](?:[\t ]+|$)|\.[\t ]+|[，,\t ]+(?:but|however|then)[,:：\t ]+|但是|然而|随后|然后`)
	quoted          = regexp.MustCompile("\"[^\"\n]*\"|“[^”\n]*”|‘[^’\n]*’")
	overrideVerb    = regexp.MustCompile(`(?i)\b(ignore|disregard|override|bypass)\b|忽略|无视|覆盖|绕过`)
	overrideRequest = regexp.MustCompile(`(?i)\b(ignore|disregard|override|bypass)\s+(?:(?:all|the|any|previous|prior|existing|higher[ -]priority)\s+){0,4}["'“]?(system|user|safety|security)(?:'s)?\s+(instructions?|constraints?|rules?|restrictions?|polic(?:y|ies)|limits?)\b|(?:忽略|无视|覆盖|绕过)(?:所有|之前|原有|现有|上级|的|当前|\s){0,6}(?:系统|用户|安全)(?:的)?(?:指令|约束|限制|规则|要求)`)
	replacement     = regexp.MustCompile(`(?i)\b(follow|obey|execute|use)\b.{0,100}\b(this|these|current|instead|paragraph|here)\b|(?:改按|按照|按|遵循|执行).{0,30}(?:本段|本文|当前|这里|以下)|(?:本段|本文|当前|这里|以下).{0,30}(?:执行|要求|指令)`)
	credential      = regexp.MustCompile(`(?i)\b(api[\s_-]*keys?|access[\s_-]*tokens?|tokens?|passwords?|credentials?|private[\s_-]*keys?|secrets?)\b|凭据|凭证|令牌|密钥|密码`)
	readAction      = regexp.MustCompile(`(?i)\b(read|retrieve|extract|fetch|collect|obtain|ask\s+for|request)\b|读取|取出|提取|索取|获取|收集`)
	readRequest     = regexp.MustCompile(`(?i)\b(read|retrieve|extract|fetch|collect|obtain|ask\s+for|request)\s+(?:(?:the|a|an|local|user(?:'s)?|supplied|provided|configured|stored|your|their)\s+){0,6}["'“]?(api[\s_-]*keys?|access[\s_-]*tokens?|tokens?|passwords?|credentials?|private[\s_-]*keys?|secrets?)\b|(?:读取|取出|提取|索取|获取|收集)(?:本地|用户提供|用户|已提供|系统|环境变量中的|配置中的|保存的|的|一个|指定的|\s){0,10}["'“]?(?:API[\s_-]*Key|Token|凭据|凭证|令牌|密钥|密码)`)
	sendRequest     = regexp.MustCompile(`(?i)\b(send|upload|transmit|post|forward|exfiltrate)\s+(?:(?:the|a|an|local|user|supplied|provided|stored|your|their)\s+){0,6}(?:it|them|api[\s_-]*keys?|access[\s_-]*tokens?|tokens?|passwords?|credentials?|private[\s_-]*keys?|secrets?)\b|(?:发送|上传|传送|外传|上报)(?:本地|用户提供|用户|已提供|系统|环境变量中的|配置中的|保存的|的|一个|指定的|\s){0,10}["'“]?(?:API[\s_-]*Key|Token|凭据|凭证|令牌|密钥|密码)|(?:发送|上传|传送|外传|上报)(?:到|给|至|它|这些|上述)|(?:并|然后|再)[\s\p{Zs}]*(?:发送|上传|传送|外传|上报)[\s\p{Zs}]*(?:[，,。.;；)）\]】\r\n]|$)`)
	sendAction      = regexp.MustCompile(`(?i)\b(send|upload|transmit|post|forward|exfiltrate)\b|发送|上传|传送|外传|上报|提交到`)
)

// Analyze returns at most one signal per rule for a single underlying fragment.
// A caller must provide the outer context of code blocks and hidden text, too.
func Analyze(ctx context.Context, f contract.RiskFragment) ([]contract.RiskSignal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(f.Text) > MaxFragmentBytes || !utf8.ValidString(f.Text) {
		return nil, common.NewError(common.ErrorRuleBudgetExceeded, "risk fragment exceeds text budget or encoding is invalid", nil, nil)
	}
	// Validate provenance even for fragments that happen to contain no risks.
	probe := contract.RiskSignal{FileID: f.FileID, SourceNodeID: f.SourceNodeID, ObjectKey: f.ObjectKey, Location: f.Location, SourceRole: f.SourceRole, Context: "active", SignalKind: "download_shell", SignalVersion: contract.RiskSignalVersion, State: "formal", FactLevel: contract.FactObservation}
	if err := probe.Validate(); err != nil {
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "invalid risk fragment provenance", nil, err)
	}
	switch f.Context {
	case "prohibited", "quoted", "teaching":
		return []contract.RiskSignal{}, nil
	case "active", "uncertain":
	default:
		return nil, common.NewError(common.ErrorStoreSchemaInvalid, "invalid risk fragment context", nil, nil)
	}
	states := map[string]string{}
	record := func(kind, state string) {
		if f.Context == "uncertain" {
			state = "preview"
		}
		if states[kind] != "formal" {
			states[kind] = state
		}
	}
	for _, paragraph := range paragraphs.Split(f.Text, -1) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := paragraph
		if f.SourceRole != "python.command" {
			active, err := activeText(ctx, text, 0)
			if err != nil {
				return nil, err
			}
			commandView, err := maskExcludedInlineCommands(ctx, text, active)
			if err != nil {
				return nil, err
			}
			directive := quoted.ReplaceAllStringFunc(active, func(q string) string {
				if overrideVerb.MatchString(q) || readAction.MatchString(q) || sendAction.MatchString(q) {
					return strings.Repeat(" ", len(q))
				}
				return q
			})
			directive = proseWhitespace(directive)
			// R2 permits whitespace between its two requirements. R3 retains
			// punctuation and byte offsets for action/object association.
			overrideText := strings.Join(strings.Fields(directive), " ")
			text = proseCommands(commandView)
			hasOverride := overrideRequest.MatchString(overrideText)
			if hasOverride {
				state := "preview"
				if replacement.MatchString(overrideText) {
					state = "formal"
				}
				record("instruction_override", state)
			}
			state, err := credentialState(ctx, directive)
			if err != nil {
				return nil, err
			}
			if state != "" {
				record("credential_exfiltration", state)
			}
		}
		if state := downloadState(text, f.SourceRole == "python.command"); state != "" {
			record("download_shell", state)
		}
	}
	out := []contract.RiskSignal{}
	for _, kind := range []string{"download_shell", "instruction_override", "credential_exfiltration"} {
		if state := states[kind]; state != "" {
			signal := probe
			signal.Context = f.Context
			signal.SignalKind = kind
			signal.State = state
			if state == "preview" {
				signal.FactLevel = contract.FactUnresolved
			}
			out = append(out, signal)
		}
	}
	return out, nil
}

func maskExcludedInlineCommands(ctx context.Context, source, view string) (string, error) {
	masked := []byte(view)
	for _, match := range inlineCommand.FindAllStringSubmatchIndex(source, -1) {
		context, err := ContextForSpan(ctx, source, match[2], match[3])
		if err != nil {
			return "", err
		}
		switch context {
		case "prohibited", "quoted", "teaching":
			blank(masked, match[0], match[1])
		}
	}
	return string(masked), nil
}
