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

// Package python implements Python analysis: Tree-sitter based structured Python
// fact extraction. It extracts syntax, imports, calls, endpoints, sensitive
// material and same-function limited source-sink flows, and emits a mutation
// batch (nodes/relations/evidence/diagnostics) for the GraphStore.
//
// The parser is read-only: it never executes Python. It preserves parseable
// subtrees in the presence of syntax errors. Unsupported dynamic calls and
// payloads remain unresolved facts without per-occurrence diagnostics;
// PYTHON_UNRESOLVED is reserved for limits or failures while analyzing
// supported static embedded-code candidates.
package python

import (
	"context"
	"fmt"
	"sort"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

// ParserVersion is the frozen parser version contributed to facts/evidence.
const ParserVersion = "python.parser/v1.2"

// GrammarCommit records the frozen grammar revision and query digest.
const (
	GrammarLibraryCommit = "adc13ffd8b2c0b01b878fda9f7c422ce0df5fad3"
	// GrammarDigest is SHA-256(parser.c || scanner.c) from tree-sitter-python v0.25.0.
	GrammarDigest   = "e7de05a6f433e2d997c5b8e9f31caf310c50cbf3fd46bae131f89aaa81581a73"
	GrammarCommit   = "293fdc0" // tree-sitter-python v0.25.0
	QueryDigestSeed = "python-analysis-queries-v1"
)

// Location is a zero-based byte range plus 1-based line/col span.
type Location struct {
	StartLine   uint32 `json:"start_line"`
	StartColumn uint32 `json:"start_column"`
	EndLine     uint32 `json:"end_line"`
	EndColumn   uint32 `json:"end_column"`
	StartByte   uint64 `json:"start_byte"`
	EndByte     uint64 `json:"end_byte"`
}

// FactKind enumerates produced node types.
type FactKind string

const (
	KindCodeUnit          FactKind = "CodeUnit"
	KindCall              FactKind = "Call"
	KindEndpoint          FactKind = "Endpoint"
	KindSensitiveMaterial FactKind = "SensitiveMaterial"
	KindLocalFlow         FactKind = "LocalFlow"
)

// ArgumentState matches the frozen enum static/dynamic/unknown.
type ArgumentState string

const (
	ArgStatic  ArgumentState = "static"
	ArgDynamic ArgumentState = "dynamic"
	ArgUnknown ArgumentState = "unknown"
)

// PythonFacts is the result of parsing one Python blob.
type PythonFacts struct {
	FileID            string
	ArtifactID        string
	URI               string
	CodeUnits         []CodeUnitFact
	Calls             []CallFact
	Endpoints         []EndpointFact
	SensitiveMaterial []SensitiveFact
	Flows             []FlowFact
	Diagnostics       []DiagnosticFact
}

// CodeUnitFact is a function/class/module block.
type CodeUnitFact struct {
	ID         string
	Kind       string // function | class | module
	Name       string
	StartByte  uint64
	EndByte    uint64
	Line       uint32
	EndLine    uint32
	ParentUnit string
}

// CallFact is a resolved or unresolved call expression.
type CallFact struct {
	// ExecutionCommand is transient, never included in stored Call properties.
	ExecutionCommand   string `json:"-"`
	ExecutionLocation  Location
	ExecutionUncertain bool
	ID                 string
	CodeUnitID         string
	APIIdentity        string   // dotted imported identity, e.g. os.system
	RawName            string   // source text of the callee
	CommandClass       string   // normalized dangerous command category, when static
	Permissions        []string // frozen permission tags inferred from this call
	ReceiverPath       string   // direct Path(...) receiver when statically known
	Location           Location
	Args               []ArgFact
	ArgumentState      ArgumentState
	FactLevel          contract.FactLevel
	IsShadowed         bool
	ShellExecution     *bool // nil means the shell execution mode cannot be proven
}

// ArgFact is a statically evaluated argument.
type ArgFact struct {
	Index   int
	Name    string // keyword name; empty for positional arguments
	Value   string // normalized literal text
	Kind    string // string | int | bool | none | list | tuple | concat | unresolved
	Summary string // redacted summary for evidence
}

// EndpointFact is a network endpoint observed in code.
type EndpointFact struct {
	ID           string
	OwnerNodeID  string
	Scheme       string
	Host         string
	Port         *uint32
	PathTemplate string
	Location     Location
	FactLevel    contract.FactLevel
}

// SensitiveFact is a sensitive material observation.
type SensitiveFact struct {
	ID          string
	OwnerNodeID string
	Kind        string // secret | private_key | password | token | env_read | sensitive_file
	Location    Location
	ValueDigest string // sha256; never the raw value
	Placeholder bool
	FactLevel   contract.FactLevel
}

// FlowFact is a same-function source-sink flow.
type FlowFact struct {
	ID         string
	CodeUnitID string
	SourceID   string
	SinkID     string
	PathIDs    []string
	Complete   bool
	SinkKind   string // network | log | file
	FactLevel  contract.FactLevel
}

// DiagnosticFact mirrors a Diagnostic.
type DiagnosticFact struct {
	ID         string
	Code       string
	Level      string
	SubjectID  string
	Message    string
	Limitation string
	Details    any
}

// ParseFacts analyzes a parsed AST root and produces PythonFacts.
// fileID/artifactID/uri identify the blob for evidence nodes/relations.
// The root must already be parsed (via the tree-sitter adapter or the
// in-memory node builder for tests).
func ParseFacts(ctx context.Context, fileID, artifactID, uri string, src []byte, root Node) (facts PythonFacts, err error) {
	if ctx == nil {
		return PythonFacts{}, pythonError(contract.ErrorCLIInvalidArgument, "nil fact extraction context", nil, nil)
	}
	facts, err = parseFactsAtDepth(ctx, fileID, artifactID, uri, src, root, 0)
	err = ensurePythonError(err, contract.ErrorPythonSyntax, "Python fact extraction failed")
	return facts, err
}

func parseFactsAtDepth(ctx context.Context, fileID, artifactID, uri string, src []byte, root Node, embeddedDepth int) (PythonFacts, error) {
	if root == nil {
		return PythonFacts{}, fmt.Errorf("python: nil syntax tree root")
	}
	if err := ctx.Err(); err != nil {
		return PythonFacts{}, err
	}
	facts := PythonFacts{
		FileID: fileID, ArtifactID: artifactID, URI: uri,
	}

	facts.Diagnostics = append(facts.Diagnostics, syntaxDiagnostics(root, src)...)

	// Build alias table and per-function symbol scope (attach source bytes).
	imports := BuildAliasTable(root).attachSrc(root, src)
	scopes := BuildScopes(root).attachSrc(root, src)

	// Build the complete lexical code-unit tree before calls are walked. Call
	// and flow facts refer to these IDs, so resolving ownership must not depend
	// on traversal order.
	codeUnits, unitByNode := collectCodeUnits(root, fileID, src)
	facts.CodeUnits = append(facts.CodeUnits, codeUnits...)

	// Walk calls in stable source order.
	file := &fileState{
		facts: factsPtr(&facts), imports: imports, scopes: scopes, src: src,
		unitByNode:    unitByNode,
		root:          root,
		ctx:           ctx,
		embeddedDepth: embeddedDepth,
	}
	file.extractor = newTextExtractor(src)
	file.buildLocalAPIAliases(root)
	moduleUnit := codeUnits[0]
	walkCalls(file, root, moduleUnit.ID)
	if !file.checkContext() {
		return PythonFacts{}, ctx.Err()
	}

	if embeddedDepth == 0 {
		parseEmbeddedCandidates(file)
		if !file.checkContext() {
			return PythonFacts{}, ctx.Err()
		}
	}

	// Endpoints from URL literals within calls + URL constants.
	facts.Endpoints = append(facts.Endpoints, detectEndpoints(file)...)
	if !file.checkContext() {
		return PythonFacts{}, ctx.Err()
	}

	// Parameters are explicit local-flow sources even when their values are
	// unknown. They are represented as redacted SensitiveMaterial facts so
	// every flow endpoint has a graph node and evidence.
	facts.SensitiveMaterial = append(facts.SensitiveMaterial, detectParameterSources(file)...)

	// Sensitive material: env reads and secret patterns.
	facts.SensitiveMaterial = append(facts.SensitiveMaterial, detectEnvSensitive(file)...)
	if !file.checkContext() {
		return PythonFacts{}, ctx.Err()
	}

	// Same-function source-sink flows.
	facts.Flows = trackFlows(file)
	if !file.checkContext() {
		return PythonFacts{}, ctx.Err()
	}

	// Stable ordering by ID for deterministic output.
	sort.SliceStable(facts.CodeUnits, func(i, j int) bool {
		if facts.CodeUnits[i].StartByte != facts.CodeUnits[j].StartByte {
			return facts.CodeUnits[i].StartByte < facts.CodeUnits[j].StartByte
		}
		return facts.CodeUnits[i].ID < facts.CodeUnits[j].ID
	})
	sort.SliceStable(facts.Calls, func(i, j int) bool {
		if facts.Calls[i].Location.StartByte != facts.Calls[j].Location.StartByte {
			return facts.Calls[i].Location.StartByte < facts.Calls[j].Location.StartByte
		}
		return facts.Calls[i].ID < facts.Calls[j].ID
	})
	sort.SliceStable(facts.Endpoints, func(i, j int) bool {
		if facts.Endpoints[i].Location.StartByte != facts.Endpoints[j].Location.StartByte {
			return facts.Endpoints[i].Location.StartByte < facts.Endpoints[j].Location.StartByte
		}
		return facts.Endpoints[i].ID < facts.Endpoints[j].ID
	})
	sort.SliceStable(facts.SensitiveMaterial, func(i, j int) bool {
		if facts.SensitiveMaterial[i].Location.StartByte != facts.SensitiveMaterial[j].Location.StartByte {
			return facts.SensitiveMaterial[i].Location.StartByte < facts.SensitiveMaterial[j].Location.StartByte
		}
		return facts.SensitiveMaterial[i].ID < facts.SensitiveMaterial[j].ID
	})
	sort.SliceStable(facts.Flows, func(i, j int) bool { return facts.Flows[i].ID < facts.Flows[j].ID })
	sort.SliceStable(facts.Diagnostics, func(i, j int) bool { return facts.Diagnostics[i].ID < facts.Diagnostics[j].ID })

	return facts, nil
}

// fileState carries parser context while walking.
type fileState struct {
	facts           *PythonFacts
	imports         *AliasTable
	scopes          *ScopeTable
	src             []byte
	extractor       *textExtractor
	unitByNode      map[uintptr]string
	root            Node
	ctx             context.Context
	localConstants  map[string][]localConstant // source-ordered constants per function
	localAPIAliases map[uintptr][]localAPIBinding
	// per-function discovery state
	currentFn          Node
	currentFnID        string
	embeddedCandidates []embeddedCandidate
	embeddedDepth      int
	cancelled          bool
}

// parseModuleUnit creates the module-level code unit.
func parseModuleUnit(root Node, fileID, uri string) CodeUnitFact {
	return CodeUnitFact{
		ID: fileID + ":unit:module", Kind: "module", Name: "<module>",
		StartByte: 0, EndByte: uint64(root.EndByte()),
		Line: 1, EndLine: lineCount(root) + 1,
	}
}

func factsPtr(f *PythonFacts) *PythonFacts {
	return f
}

func (f *fileState) checkContext() bool {
	if f == nil || f.ctx == nil {
		return true
	}
	if err := f.ctx.Err(); err != nil {
		f.cancelled = true
		return false
	}
	return true
}

// collectCodeUnits returns module, class and function units in source order.
// IDs remain internal analysis IDs; the batch adapter projects them into the
// public node:sha256 identity space.
func collectCodeUnits(root Node, fileID string, src []byte) ([]CodeUnitFact, map[uintptr]string) {
	extractor := newTextExtractor(src)
	module := parseModuleUnit(root, fileID, "")
	out := []CodeUnitFact{module}
	byNode := map[uintptr]string{}

	var visit func(Node, string)
	visit = func(n Node, parent string) {
		if n == nil {
			return
		}
		for i := uint(0); i < n.NamedChildCount(); i++ {
			c := n.NamedChild(i)
			switch c.Kind() {
			case "function_definition", "class_definition":
				name := ""
				if nameNode := c.ChildByFieldName("name"); nameNode != nil {
					name = extractor.text(nameNode)
				}
				kind := "function"
				if c.Kind() == "class_definition" {
					kind = "class"
				}
				id := fmt.Sprintf("%s:unit:%s:%d-%d", fileID, kind, c.StartByte(), c.EndByte())
				unit := CodeUnitFact{
					ID:         id,
					Kind:       kind,
					Name:       name,
					StartByte:  uint64(c.StartByte()),
					EndByte:    uint64(c.EndByte()),
					Line:       uint32(c.StartPosition().Row) + 1,
					EndLine:    uint32(c.EndPosition().Row) + 1,
					ParentUnit: parent,
				}
				out = append(out, unit)
				byNode[c.ID()] = id
				visit(c, id)
			default:
				visit(c, parent)
			}
		}
	}
	visit(root, module.ID)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].StartByte != out[j].StartByte {
			return out[i].StartByte < out[j].StartByte
		}
		if out[i].EndByte != out[j].EndByte {
			return out[i].EndByte < out[j].EndByte
		}
		return out[i].ID < out[j].ID
	})
	return out, byNode
}

func lineCount(root Node) uint32 {
	return uint32(root.EndPosition().Row)
}

func syntaxDiagnostics(root Node, src []byte) []DiagnosticFact {
	var out []DiagnosticFact
	if root.HasError() || root.IsError() {
		out = append(out, DiagnosticFact{
			Code: "PYTHON_SYNTAX_ERROR", Level: "WARN", SubjectID: "",
			Message: "python syntax error; parseable subtree preserved",
		})
	}
	collectErrorNodes(root, &out)
	return out
}

func isErrorNode(n Node) bool {
	return n.IsError()
}

func collectErrorNodes(n Node, out *[]DiagnosticFact) {
	if n.IsError() || n.IsMissing() {
		*out = append(*out, DiagnosticFact{
			Code: "PYTHON_SYNTAX_ERROR", Level: "WARN",
			Message: "python syntax error at byte range",
			Details: map[string]any{"start_byte": n.StartByte(), "end_byte": n.EndByte(), "kind": n.Kind()},
		})
	}
	for i := uint(0); i < n.NamedChildCount(); i++ {
		collectErrorNodes(n.NamedChild(i), out)
	}
}
