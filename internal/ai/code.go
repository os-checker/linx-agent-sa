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
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const defaultMaxCodeSnippetBytes uint64 = 4096

func attachCodeSnippet(ctx context.Context, item *EvidenceProjection, input FrozenInput, blobs contract.BlobReader) error {
	if blobs == nil {
		return moduleError(common.ErrorAIInputRejected, "AI code sending requires a blob reader", nil, nil)
	}
	if item.Location.StartByte == nil || item.Location.EndByte == nil || *item.Location.EndByte <= *item.Location.StartByte {
		return nil
	}
	length := *item.Location.EndByte - *item.Location.StartByte
	if length > defaultMaxCodeSnippetBytes {
		return nil
	}
	nodes := make(map[string]contract.Node, len(input.Nodes))
	for _, node := range input.Nodes {
		nodes[node.ID] = node
	}
	blobID, err := resolveBlobID(item.SourceNodeID, nodes)
	if err != nil || blobID == "" {
		return nil
	}
	before, err := blobs.Stat(ctx, blobID)
	if err != nil {
		return moduleError(common.ErrorAIInputRejected, "AI code blob metadata cannot be read", err, nil)
	}
	if before.Digest != blobID || before.Size < 0 || *item.Location.EndByte > uint64(before.Size) {
		return moduleError(common.ErrorAIInputRejected, "AI code blob metadata does not match the evidence", nil, nil)
	}
	reader, err := blobs.Open(ctx, blobID, contract.BlobRange{Offset: int64(*item.Location.StartByte), Length: int64(length)})
	if err != nil {
		return moduleError(common.ErrorAIInputRejected, "AI code range cannot be opened", err, nil)
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, int64(length)+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || uint64(len(data)) != length {
		return moduleError(common.ErrorAIInputRejected, "AI code range cannot be read exactly", errorsJoin(readErr, closeErr), nil)
	}
	after, err := blobs.Stat(ctx, blobID)
	if err != nil || after != before {
		return moduleError(common.ErrorAIInputRejected, "AI code blob changed while reading", err, nil)
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return moduleError(common.ErrorAIInputRejected, "AI code range is not valid UTF-8 text", nil, nil)
	}
	item.Code = string(data)
	return nil
}

func resolveBlobID(nodeID string, nodes map[string]contract.Node) (string, error) {
	seen := map[string]struct{}{}
	current := nodeID
	for depth := 0; depth < 8; depth++ {
		if _, exists := seen[current]; exists {
			return "", moduleError(common.ErrorStoreReferenceInvalid, "AI code ownership contains a cycle", nil, nil)
		}
		seen[current] = struct{}{}
		node, exists := nodes[current]
		if !exists {
			return "", moduleError(common.ErrorStoreReferenceInvalid, "AI code owner is unavailable", nil, nil)
		}
		var properties map[string]any
		if err := json.Unmarshal(node.Properties, &properties); err != nil {
			return "", moduleError(common.ErrorStoreSchemaInvalid, "AI code owner properties are invalid", err, nil)
		}
		if node.Type == "File" {
			blob, _ := properties["blob_digest"].(string)
			return blob, nil
		}
		for _, key := range []string{"file_id", "code_unit_id", "owner_node_id"} {
			if next, ok := properties[key].(string); ok && next != "" {
				current = next
				goto nextNode
			}
		}
		return "", nil
	nextNode:
	}
	return "", moduleError(common.ErrorStoreReferenceInvalid, "AI code ownership chain is too deep", nil, nil)
}

func errorsJoin(values ...error) error {
	return errors.Join(values...)
}
