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
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

type flowArgument struct {
	name   string // empty for a positional argument
	taint  taintSet
	isNone bool
}

// callArguments preserves argument identity and Python evaluation order. Starred
// positional arguments are evaluated before keywords, even when written later.
// Unpacking is evaluated for side effects, but cannot prove a parameter binding.
func (w *flowWalker) callArguments(call Node, env map[string]taintSet) ([]flowArgument, taintSet, bool) {
	var arguments []flowArgument
	var all taintSet
	explicit := true
	list := firstNamedChildOfKind(call, "argument_list")
	if list == nil {
		return nil, nil, true
	}
	for _, keywords := range []bool{false, true} {
		for i := uint(0); i < list.NamedChildCount(); i++ {
			arg := list.NamedChild(i)
			isKeyword := isKeywordArgument(arg) || arg.Kind() == "dictionary_splat"
			if arg.Kind() == "comment" || isKeyword != keywords {
				continue
			}
			var value taintSet
			valueNode := arg
			name := ""
			switch arg.Kind() {
			case "dictionary_splat", "list_splat":
				value = w.children(arg, env)
				// Iteration/mapping expansion can invoke unmodeled user code
				// before the next argument is evaluated.
				w.incomplete = true
				w.invalidate(env)
				explicit = false
			default:
				if isKeyword {
					name = expressionText(arg.ChildByFieldName("name"))
					valueNode = arg.ChildByFieldName("value")
					value = w.eval(valueNode, env)
					explicit = explicit && name != ""
				} else {
					value = w.eval(arg, env)
				}
			}
			arguments = append(arguments, flowArgument{name: name, taint: value, isNone: valueNode != nil && valueNode.Kind() == "none"})
			all = unionTaint(all, value)
		}
	}
	return arguments, all, explicit
}

// A sink family alone does not prove transmission. Only the parameter roles of
// these explicitly modeled signatures can produce a complete content flow.
// Other known APIs remain call/permission facts with a flow coverage limitation.
type flowSignature struct {
	positional     string
	payload        string
	contextual     string // record fields whose final output is not modeled
	controls       string
	required       string
	variadic       bool
	positionalOnly bool
}

// Method signatures below describe bound methods. A class attribute or a
// detached alias does not establish whether an implicit self argument exists.
// Only a direct, statically modeled constructor proves that binding here.
func (w *flowWalker) sinkReceiverKnown(api string, callee Node) bool {
	constructor := ""
	for _, class := range []string{"pathlib.Path", "logging.Logger", "http.client.HTTPConnection"} {
		if strings.HasPrefix(api, class+".") {
			constructor = class
			break
		}
	}
	if constructor == "" {
		return true
	}
	if callee == nil || callee.Kind() != "attribute" {
		return false
	}
	receiver := callee.ChildByFieldName("object")
	if receiver == nil || receiver.Kind() != "call" {
		return false
	}
	function := receiver.ChildByFieldName("function")
	if function == nil {
		return false
	}
	call, ok := w.calls[locationRange(nodeLoc(function))]
	return ok && call.CodeUnitID == w.unitID && call.APIIdentity == constructor &&
		call.ArgumentState == ArgStatic && !call.IsShadowed && call.FactLevel != contract.FactUnresolved
}

func sinkSignature(api string) (flowSignature, bool) {
	switch api {
	case "requests.request", "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.head", "requests.options":
		s := flowSignature{
			positional: "url", required: "url",
			payload:  "url params data json headers cookies files auth",
			controls: "timeout verify stream allow_redirects cert proxies",
		}
		switch api {
		case "requests.request":
			s.positional, s.required = "method url", "method url"
			s.payload += " method"
		case "requests.get":
			s.positional = "url params"
		case "requests.post":
			s.positional = "url data json"
		case "requests.put", "requests.patch":
			s.positional = "url data"
		}
		return s, true
	case "httpx.request", "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.head", "httpx.options":
		s := flowSignature{
			positional: "url", required: "url",
			payload:  "url params headers cookies auth",
			controls: "proxy timeout follow_redirects verify trust_env",
		}
		switch api {
		case "httpx.request":
			s.positional, s.required = "method url", "method url"
			s.payload += " method content data files json"
		case "httpx.post", "httpx.put", "httpx.patch":
			s.payload += " content data files json"
		}
		return s, true
	case "urllib.request.urlopen":
		return flowSignature{positional: "url data timeout", payload: "url data", controls: "timeout context", required: "url"}, true
	case "http.client.HTTPConnection.request":
		return flowSignature{positional: "method url body headers", payload: "method url body headers", controls: "encode_chunked", required: "method url"}, true
	case "pathlib.Path.write_text":
		return flowSignature{positional: "data encoding errors newline", payload: "data", controls: "encoding errors newline", required: "data"}, true
	case "pathlib.Path.write_bytes":
		return flowSignature{positional: "data", payload: "data", required: "data"}, true
	case "builtins.open":
		// Opening a destination does not write the filename into the file.
		return flowSignature{positional: "file mode buffering encoding errors newline closefd opener", controls: "file mode buffering encoding errors newline closefd", required: "file"}, true
	case "print", "builtins.print":
		return flowSignature{payload: "sep end", controls: "file flush", variadic: true}, true
	case "logging.debug", "logging.info", "logging.warning", "logging.warn", "logging.error", "logging.critical", "logging.fatal", "logging.exception",
		"logging.Logger.debug", "logging.Logger.info", "logging.Logger.warning", "logging.Logger.warn", "logging.Logger.error", "logging.Logger.critical", "logging.Logger.fatal", "logging.Logger.exception":
		return flowSignature{positional: "msg", payload: "msg", contextual: "extra", controls: "exc_info stack_info stacklevel", required: "msg", variadic: true}, true
	case "socket.send", "socket.sendall":
		return flowSignature{positional: "data flags", payload: "data", controls: "flags", required: "data", positionalOnly: true}, true
	}
	return flowSignature{}, false
}

func signatureHas(names, name string) bool {
	for _, candidate := range strings.Fields(names) {
		if candidate == name {
			return true
		}
	}
	return false
}

func sinkPayload(api string, arguments []flowArgument) (payload, contextual taintSet, modeled bool) {
	signature, ok := sinkSignature(api)
	if !ok {
		return nil, nil, false
	}
	positions := strings.Fields(signature.positional)
	bound := map[string]bool{}
	activeBodies := map[string]bool{}
	position := 0
	for _, argument := range arguments {
		name := argument.name
		if name == "" {
			if position >= len(positions) {
				if !signature.variadic {
					return nil, nil, false
				}
				payload = unionTaint(payload, argument.taint)
				continue
			}
			name = positions[position]
			position++
		} else if signature.positionalOnly {
			return nil, nil, false
		}
		if bound[name] {
			return nil, nil, false
		}
		bound[name] = true
		if !argument.isNone {
			activeBodies[name] = true
		}
		if signatureHas(signature.payload, name) {
			payload = unionTaint(payload, argument.taint)
		} else if signatureHas(signature.contextual, name) {
			contextual = unionTaint(contextual, argument.taint)
		} else if !signatureHas(signature.controls, name) {
			return nil, nil, false
		}
	}
	for _, required := range strings.Fields(signature.required) {
		if !bound[required] {
			return nil, nil, false
		}
	}
	// These APIs choose one body encoding. Without value/type proof we cannot
	// claim that a particular competing body was actually transmitted.
	if strings.HasPrefix(api, "requests.") || strings.HasPrefix(api, "httpx.") {
		bodies := 0
		for _, name := range []string{"data", "json", "files", "content"} {
			if activeBodies[name] {
				bodies++
			}
		}
		if bodies > 1 {
			return nil, nil, false
		}
	}
	return payload, contextual, true
}
