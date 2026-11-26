//go:build !cgo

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
	"context"
	"errors"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var errTreeSitterRequiresCGO = errors.New("python: tree-sitter requires CGO and a C compiler")

// ParseWithTreeSitter reports the build-time prerequisite explicitly when the
// binary is built without CGO. The non-CGO build must remain compilable so
// manifest-independent tooling and fuzz tests can still run.
func ParseWithTreeSitter(ctx context.Context, _ []byte) (Node, func(), error) {
	if ctx == nil {
		return nil, nil, pythonError(contract.ErrorCLIInvalidArgument, "nil Tree-sitter context", nil, nil)
	}
	return nil, nil, errTreeSitterRequiresCGO
}

func ParseFactsWithTreeSitter(ctx context.Context, fileID, artifactID, uri string, src []byte) (PythonFacts, error) {
	_, _, err := ParseWithTreeSitter(ctx, src)
	return PythonFacts{}, err
}

func parseEmbeddedSource(ctx context.Context, src []byte) (Node, func(), error) {
	return ParseWithTreeSitter(ctx, src)
}
