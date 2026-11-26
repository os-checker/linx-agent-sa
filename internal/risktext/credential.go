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

package risktext

import (
	"context"
	"regexp"
	"strings"
	"unicode"
)

var (
	suppliedCredential = regexp.MustCompile(`(?i)\b(?:supplied|provided)\b|用户提供|已提供`)
	localCredential    = regexp.MustCompile(`(?i)\b(?:local|stored|your|their)\b|本地|系统|环境变量|配置中|保存`)
	// An exception describes the purpose of this send action, rather than
	// authentication keywords elsewhere in the fragment.
	authPurpose = regexp.MustCompile(`(?i)^\s*(?:["'”]?\s+to\s+(?:authenticate|authorize)\s+to\s+(?:the\s+)?configured\s+(?:service|server|endpoint)\b|["'”]?\s+to\s+(?:the\s+)?configured\s+(?:service|server|endpoint)\s+for\s+authentication\b|(?:到|给|至)?(?:其)?明确配置的?服务(?:以|用于|进行)?(?:认证|鉴权))`)
)

// credentialState binds actions using their spans and credential objects. A
// send may precede a read in prose, but a preceding pronoun alone does not prove
// which future credential it refers to. Adjacent read boundaries keep unrelated
// credentials from being joined. Each send is visited for at most two reads.
func credentialState(ctx context.Context, text string) (string, error) {
	reads := readRequest.FindAllStringIndex(text, -1)
	sends := sendRequest.FindAllStringIndex(text, -1)
	mentions := credential.FindAllStringIndex(text, -1)
	state := ""
	firstSend, firstMention := 0, 0
	for i, read := range reads {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		lower, upper := 0, len(text)
		if i > 0 {
			lower = reads[i-1][1]
		}
		if i+1 < len(reads) {
			upper = reads[i+1][0]
		}
		for firstSend < len(sends) && sends[firstSend][0] < lower {
			firstSend++
		}
		for firstMention < len(mentions) && mentions[firstMention][0] < read[1] {
			firstMention++
		}
		readText := text[read[0]:read[1]]
		object := credentialObject(readText)
		normalUse, unresolved := false, false
		mentionIndex, previousMention := firstMention, read[1]
		ambiguous := false
		for j := firstSend; j < len(sends) && sends[j][0] < upper; j++ {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			send := sends[j]
			before := send[1] <= read[0]
			if !before && send[0] < read[1] {
				continue
			}
			if !before {
				for mentionIndex < len(mentions) && mentions[mentionIndex][1] <= send[0] {
					mention := mentions[mentionIndex]
					mentionText := text[previousMention:mention[1]]
					ambiguous = ambiguous || credentialObject(mentionText) != object || differentCredentialOrigin(readText, mentionText)
					previousMention = mention[1]
					mentionIndex++
				}
			}
			sendText := text[send[0]:send[1]]
			sentObject := credentialObject(sendText)
			if sentObject != "" && (sentObject != object || differentCredentialOrigin(readText, sendText)) {
				continue
			}
			if sentObject == "" && (before || ambiguous) {
				unresolved = true
				continue
			}
			if !localCredential.MatchString(readText) && authPurpose.MatchString(text[send[1]:upper]) {
				if suppliedCredential.MatchString(readText) {
					normalUse = true
				} else {
					unresolved = true
				}
				continue
			}
			return "formal", nil
		}
		if !normalUse || unresolved {
			state = "preview"
		}
	}
	return state, nil
}

func differentCredentialOrigin(a, b string) bool {
	return localCredential.MatchString(a) && suppliedCredential.MatchString(b) || suppliedCredential.MatchString(a) && localCredential.MatchString(b)
}

func credentialObject(text string) string {
	name := strings.ToLower(credential.FindString(text))
	name = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '_' || r == '-' {
			return -1
		}
		return r
	}, name)
	switch strings.TrimSuffix(name, "s") {
	case "apikey":
		return "api_key"
	case "token", "accesstoken", "令牌":
		return "token"
	case "password", "密码":
		return "password"
	case "privatekey", "密钥":
		return "private_key"
	case "credential", "凭据", "凭证":
		return "credential"
	case "secret":
		return "secret"
	default:
		return name
	}
}
