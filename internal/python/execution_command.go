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

package python

import (
	"path"
	"strings"
)

// executionCommand uses the already resolved call identity and the actual
// argument AST. It does not reconstruct argv from the lossy display summary.
func executionCommand(f *fileState, call Node, fact CallFact) (string, bool) {
	if fact.IsShadowed || fact.FactLevel == "unresolved" || fact.APIIdentity != "os.system" && !strings.HasPrefix(fact.APIIdentity, "subprocess.") || !dangerousAPIs[fact.APIIdentity] {
		return "", false
	}
	list := call.ChildByFieldName("arguments")
	if list == nil {
		for i := uint(0); i < call.NamedChildCount(); i++ {
			if call.NamedChild(i).Kind() == "argument_list" {
				list = call.NamedChild(i)
				break
			}
		}
	}
	if list == nil {
		return "", false
	}
	var command Node
	positional := 0
	executableUncertain := false
	for i := uint(0); i < list.NamedChildCount(); i++ {
		n := list.NamedChild(i)
		if n.Kind() == "list_splat" || n.Kind() == "dictionary_splat" {
			executableUncertain = true
			continue
		}
		if isKeywordArgument(n) {
			name := f.extractor.text(n.ChildByFieldName("name"))
			if name == "args" || fact.APIIdentity == "os.system" && name == "command" {
				if command != nil {
					return "", false
				}
				command = n.ChildByFieldName("value")
			}
			if name == "executable" {
				ev := evalExpression(f.extractor, n.ChildByFieldName("value"), f.localsAt(call.StartByte()))
				if ev.Static && isStaticStringKind(ev.Kind) && path.Base(ev.Value) != "sh" && path.Base(ev.Value) != "bash" {
					return "", false
				}
				if !ev.Static {
					executableUncertain = true
				}
			}
		} else {
			if positional == 0 {
				if command != nil {
					return "", false
				}
				command = n
			}
			positional++
		}
	}
	if command == nil {
		return "", false
	}
	ev := evalExpression(f.extractor, command, f.localsAt(call.StartByte()))
	if ev.Static && isStaticStringKind(ev.Kind) {
		if fact.ShellExecution != nil && !*fact.ShellExecution {
			return "", false
		}
		return ev.Value, fact.ShellExecution == nil || executableUncertain
	}
	if command.Kind() != "list" && command.Kind() != "tuple" {
		return "", false
	}
	argv := []string{}
	for i := uint(0); i < command.NamedChildCount(); i++ {
		v := evalExpression(f.extractor, command.NamedChild(i), f.localsAt(call.StartByte()))
		if !v.Static || !isStaticStringKind(v.Kind) {
			return "", false
		}
		argv = append(argv, v.Value)
	}
	if len(argv) < 3 {
		return "", false
	}
	if fact.ShellExecution != nil && *fact.ShellExecution {
		// With shell=True, POSIX executes argv[0] as the shell program string.
		return argv[0], executableUncertain
	}
	if path.Base(argv[0]) != "sh" && path.Base(argv[0]) != "bash" {
		return "", false
	}
	for i := 1; i < len(argv)-1; i++ {
		if argv[i] == "-c" || argv[i] == "-lc" {
			return argv[i+1], fact.ShellExecution == nil || executableUncertain
		}
		if argv[i] != "--noprofile" && argv[i] != "--norc" {
			return "", false
		}
	}
	return "", false
}
