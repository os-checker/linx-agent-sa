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

package mcp

import (
	"regexp"
	"strings"
)

// Flags can carry credentials as a separate argument, which has no field name
// for the shared redactor to inspect. This is redaction, never risk detection.
var credentialFlag = regexp.MustCompile(`(?i)^--?(?:api[-_]?key|access[-_]?token|auth[-_]?token|token|password|passwd|client[-_]?secret|secret|credential|authorization|cookie|header)$`)
var commandCredential = regexp.MustCompile(`(?i)(--?(?:api[-_]?key|access[-_]?token|auth[-_]?token|token|password|passwd|client[-_]?secret|secret|credential|authorization|cookie|header)(?:=|[\t ]+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)`)

func redactCommand(s string) string {
	return commandCredential.ReplaceAllString(s, "${1}<redacted:credential>")
}
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	hideNext := false
	for i, s := range args {
		if hideNext {
			out[i] = "<redacted:credential>"
			hideNext = false
			continue
		}
		flag, _, equals := strings.Cut(s, "=")
		if credentialFlag.MatchString(flag) {
			if equals {
				out[i] = flag + "=<redacted:credential>"
			} else {
				out[i] = s
				hideNext = true
			}
			continue
		}
		out[i] = redactCommand(s)
	}
	return out
}
