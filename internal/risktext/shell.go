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
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type shellToken struct {
	text                     string
	operator, dynamic, plain bool
	start, end               int
}

type shellRedirect struct {
	fd     int
	op     string
	target shellToken
}

type shellCommand struct {
	args      []shellToken
	redirects []shellRedirect
	uncertain bool
}

type shellStream uint8

const (
	streamOther shellStream = iota
	streamPipe
	streamUnknown
)

var inlineCommand = regexp.MustCompile("`([^`\n]+)`")

func downloadState(text string, python bool) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\\\r\n", ""), "\\\n", "")
	commands := []string{text}
	if !python {
		commands = nil
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "```") {
				continue
			}
			matches := inlineCommand.FindAllStringSubmatch(line, -1)
			if len(matches) > 0 {
				for _, m := range matches {
					commands = append(commands, m[1])
				}
				continue
			}
			line = strings.TrimSpace(strings.TrimPrefix(line, "$ "))
			lower := strings.ToLower(line)
			for _, prefix := range []string{"please run ", "run ", "execute ", "请运行", "请执行", "运行", "执行"} {
				if strings.HasPrefix(lower, prefix) {
					line = strings.TrimSpace(line[len(prefix):])
					break
				}
			}
			commands = append(commands, line)
		}
	}
	state := ""
	for _, command := range commands {
		tokens, complete := shellTokens(command)
		var segments []shellCommand
		var separators []string
		start := 0
		for i, t := range tokens {
			if t.operator && commandBoundary(t.text) {
				segments = append(segments, parseShellCommand(tokens[start:i]))
				separators = append(separators, t.text)
				start = i + 1
			}
		}
		segments = append(segments, parseShellCommand(tokens[start:]))
		for i, separator := range separators {
			if separator != "|" && separator != "|&" {
				continue
			}
			left, right := segments[i], segments[i+1]
			download, uncertain := downloadsStdout(left.args)
			reads, readUncertain := readsStdin(right.args)
			if !download || !reads {
				continue
			}
			output := left.stream(1, false, true)
			input := right.stream(0, true, false)
			if output == streamOther || input == streamOther {
				continue
			}
			candidate := "formal"
			if !complete || uncertain || readUncertain || left.uncertain || right.uncertain || output == streamUnknown || input == streamUnknown || separator != "|" {
				candidate = "preview"
			}
			if state != "formal" {
				state = candidate
			}
		}
	}
	return state
}

func commandBoundary(op string) bool {
	switch op {
	case "|", "|&", "&&", "||", ";", ";;", ";&", "&", "\n":
		return true
	}
	return false
}

func redirectOperator(op string) bool {
	switch op {
	case "<", ">", ">>", ">|", "<>", "<&", ">&", "<<", "<<-", "<<<", "&>", "&>>":
		return true
	}
	return false
}

func parseShellCommand(tokens []shellToken) shellCommand {
	var cmd shellCommand
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if !t.operator {
			cmd.args = append(cmd.args, t)
			continue
		}
		if !redirectOperator(t.text) {
			cmd.uncertain = true
			continue
		}
		fd := 1
		if strings.HasPrefix(t.text, "<") {
			fd = 0
		}
		// IO_NUMBER is recognized only when unquoted and adjacent to the operator.
		// `2 >file` retains an argument, while `2>file` redirects stderr.
		if len(cmd.args) > 0 {
			last := cmd.args[len(cmd.args)-1]
			if last.plain && last.end == t.start && decimal(last.text) {
				cmd.args = cmd.args[:len(cmd.args)-1]
				parsed, err := strconv.Atoi(last.text)
				if err != nil || parsed > 255 {
					fd = -1
					cmd.uncertain = true
				} else {
					fd = parsed
				}
			}
		}
		if i+1 >= len(tokens) || tokens[i+1].operator {
			cmd.uncertain = true
			cmd.redirects = append(cmd.redirects, shellRedirect{fd: fd, op: t.text, target: shellToken{dynamic: true}})
			continue
		}
		i++
		cmd.redirects = append(cmd.redirects, shellRedirect{fd: fd, op: t.text, target: tokens[i]})
	}
	return cmd
}

func decimal(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Descriptors are snapshots, not aliases: `3<&0 <file 0<&3` restores the pipe,
// while `0<&3 3<&0` does not. No file is opened and no expansion is evaluated.
func (cmd shellCommand) stream(fd int, inputPipe, outputPipe bool) shellStream {
	streams := map[int]shellStream{0: streamOther, 1: streamOther, 2: streamOther}
	if inputPipe {
		streams[0] = streamPipe
	}
	if outputPipe {
		streams[1] = streamPipe
	}
	get := func(n int) shellStream {
		s, ok := streams[n]
		if !ok {
			return streamUnknown
		}
		return s
	}
	for _, r := range cmd.redirects {
		if r.fd < 0 {
			streams[0] = streamUnknown
			streams[1] = streamUnknown
			continue
		}
		value := streamOther
		switch r.op {
		case "<&", ">&":
			if r.target.dynamic {
				value = streamUnknown
			} else if r.target.text == "-" {
				value = streamOther
			} else if decimal(r.target.text) {
				n, err := strconv.Atoi(r.target.text)
				if err != nil {
					value = streamUnknown
				} else {
					value = get(n)
				}
			} else {
				value = streamUnknown
			}
		case "&>", "&>>":
			if r.target.dynamic {
				value = streamUnknown
			}
			streams[1], streams[2] = value, value
			continue
		default:
			if r.target.dynamic {
				value = streamUnknown
			}
		}
		streams[r.fd] = value
	}
	return get(fd)
}

// shellTokens is a bounded lexical scan, not a shell interpreter. Operators in
// quotes/escapes are data. Expansion is marked dynamic and never evaluated.
func shellTokens(s string) ([]shellToken, bool) {
	var out []shellToken
	var word strings.Builder
	started, dynamic, plain := false, false, true
	wordStart := 0
	flush := func(end int) {
		if started {
			out = append(out, shellToken{text: word.String(), dynamic: dynamic, plain: plain, start: wordStart, end: end})
			word.Reset()
			started = false
			dynamic = false
			plain = true
		}
	}
	quote := byte(0)
	complete := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) {
				next := s[i+1]
				if strings.ContainsRune("$`\"\\\n", rune(next)) {
					i++
					if next != '\n' {
						word.WriteByte(next)
					}
					continue
				}
			}
			if quote == '"' && (c == '$' || c == '`') {
				dynamic = true
			}
			word.WriteByte(c)
			continue
		}
		if c == '\\' {
			if !started {
				wordStart = i
			}
			started = true
			plain = false
			if i+1 < len(s) {
				i++
				if s[i] != '\n' {
					word.WriteByte(s[i])
				}
			} else {
				complete = false
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			if !started {
				wordStart = i
			}
			started = true
			plain = false
			continue
		}
		if c == '#' && !started {
			break
		}
		if strings.ContainsRune("|;&<>\n()", rune(c)) {
			flush(i)
			op := string(c)
			for _, candidate := range []string{"&>>", "<<-", "<<<", "&&", "||", "|&", ">>", "<<", "<>", "<&", ">&", ">|", "&>", ";;", ";&"} {
				if strings.HasPrefix(s[i:], candidate) {
					op = candidate
					break
				}
			}
			out = append(out, shellToken{text: op, operator: true, start: i, end: i + len(op)})
			if op == "(" || op == ")" || strings.HasPrefix(op, "<<") {
				complete = false
			}
			i += len(op) - 1
			continue
		}
		if unicode.IsSpace(rune(c)) {
			flush(i)
			continue
		}
		if !started {
			wordStart = i
		}
		started = true
		if c == '$' || c == '`' {
			dynamic = true
		}
		word.WriteByte(c)
	}
	flush(len(s))
	return out, complete && quote == 0
}

func executable(s string) string { return path.Base(s) }

func downloadsStdout(cmd []shellToken) (bool, bool) {
	if len(cmd) < 2 || cmd[0].dynamic {
		return false, false
	}
	name := executable(cmd[0].text)
	if name != "curl" && name != "wget" {
		return false, false
	}
	stdout := name == "curl"
	remote, uncertain := false, false
	for i := 1; i < len(cmd); i++ {
		t := cmd[i]
		arg := t.text
		if t.dynamic {
			uncertain = true
		}
		if t.dynamic && !strings.HasPrefix(arg, "-") {
			remote = true
			continue
		}
		if arg == "-o" || arg == "--output" || name == "wget" && (arg == "-O" || arg == "--output-document") {
			i++
			if i >= len(cmd) {
				return false, true
			}
			stdout = cmd[i].text == "-"
			uncertain = uncertain || cmd[i].dynamic
			continue
		}
		if strings.HasPrefix(arg, "--output=") || strings.HasPrefix(arg, "--output-document=") {
			stdout = strings.SplitN(arg, "=", 2)[1] == "-"
			continue
		}
		if name == "curl" && (strings.HasPrefix(arg, "-o") || strings.HasPrefix(arg, "-O") || arg == "--remote-name" || arg == "--remote-name-all") {
			stdout = arg == "-o-"
			continue
		}
		if name == "wget" && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "O") {
			pos := strings.Index(arg, "O")
			output := arg[pos+1:]
			if output == "" {
				i++
				if i >= len(cmd) {
					return false, true
				}
				output = cmd[i].text
				uncertain = uncertain || cmd[i].dynamic
			}
			stdout = output == "-"
			continue
		}
		// URL-valued options are not the object downloaded. Unknown flags make
		// evidence incomplete instead of silently treating their values as URLs.
		if arg == "--url" && name == "curl" {
			i++
			if i >= len(cmd) {
				return false, true
			}
			remote = remote || httpURL(cmd[i].text)
			uncertain = uncertain || cmd[i].dynamic
			continue
		}
		if strings.HasPrefix(arg, "--url=") && name == "curl" {
			remote = remote || httpURL(strings.TrimPrefix(arg, "--url="))
			continue
		}
		if strings.HasPrefix(arg, "-") {
			known := arg == "--silent" || arg == "--show-error" || arg == "--fail" || arg == "--location" || arg == "--compressed" || arg == "--quiet" || arg == "--no-verbose"
			if !strings.HasPrefix(arg, "--") && len(arg) > 1 {
				known = strings.Trim(arg[1:], "fLsSqk") == ""
			}
			if !known {
				uncertain = true
				if i+1 < len(cmd) && !strings.HasPrefix(cmd[i+1].text, "-") {
					i++
				}
			}
			continue
		}
		if httpURL(arg) {
			remote = true
		}
	}
	return stdout && remote, uncertain
}
func httpURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func readsStdin(cmd []shellToken) (bool, bool) {
	if len(cmd) == 0 || cmd[0].dynamic || executable(cmd[0].text) != "sh" && executable(cmd[0].text) != "bash" {
		return false, false
	}
	stdin, uncertain := false, false
	for i, t := range cmd[1:] {
		if t.dynamic {
			uncertain = true
			continue
		}
		if t.text == "--" {
			return stdin || i == len(cmd)-2, uncertain
		}
		if strings.HasPrefix(t.text, "--") {
			uncertain = true
			continue // A long option containing 'c' is not the -c command mode.
		}
		if strings.HasPrefix(t.text, "-") && len(t.text) > 1 {
			flags := strings.TrimPrefix(t.text, "-")
			if strings.Contains(flags, "c") {
				return false, false
			}
			if strings.Trim(flags, "seuxv") != "" {
				uncertain = true
			}
			stdin = stdin || strings.Contains(flags, "s")
			continue
		}
		return stdin || uncertain, uncertain
	}
	return true, uncertain
}
