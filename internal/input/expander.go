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

package input

import contract "example.com/linx-agent-sa/internal/contract/v1"

type SourceKind string

const (
	SourceKindFile      SourceKind = "file"
	SourceKindDirectory SourceKind = "directory"
	SourceKindArchive   SourceKind = "archive"
)

type InputTask struct {
	SourcePath   string                `json:"source_path"`
	ArtifactType contract.ArtifactType `json:"artifact_type,omitempty"`
	SourceKind   SourceKind            `json:"source_kind,omitempty"`
	Limits       ExpansionLimits       `json:"limits"`
}

type ExpansionLimits struct {
	MaxFiles      int     `json:"max_files"`
	MaxTotalBytes int64   `json:"max_total_bytes"`
	MaxFileBytes  int64   `json:"max_file_bytes"`
	MaxRatio      float64 `json:"max_ratio"`
	MaxDepth      int     `json:"max_depth"`
}

func DefaultExpansionLimits() ExpansionLimits {
	return ExpansionLimits{
		MaxFiles:      100000,
		MaxTotalBytes: 2147483648,
		MaxFileBytes:  134217728,
		MaxRatio:      100,
		MaxDepth:      32,
	}
}

type FileFact struct {
	URI        string `json:"uri"`
	BlobID     string `json:"blob_id"`
	BlobDigest string `json:"blob_digest"`
	FileType   string `json:"file_type"`
	Size       int64  `json:"size"`
}

type ExpandedArtifact struct {
	SourceNode     contract.Node         `json:"source_node"`
	ArtifactNode   contract.Node         `json:"artifact_node"`
	DirectoryNodes []contract.Node       `json:"directory_nodes"`
	FileNodes      []contract.Node       `json:"file_nodes"`
	FileFacts      []FileFact            `json:"file_facts"`
	Relations      []contract.Relation   `json:"relations"`
	Evidence       []contract.Evidence   `json:"evidence"`
	Diagnostics    []contract.Diagnostic `json:"diagnostics"`
}

func NewInputTask(sourcePath string) InputTask {
	return InputTask{
		SourcePath: sourcePath,
		Limits:     DefaultExpansionLimits(),
	}
}

func (t InputTask) WithSourceKind(kind SourceKind) InputTask {
	t.SourceKind = kind
	return t
}

func (t InputTask) WithLimits(limits ExpansionLimits) InputTask {
	t.Limits = limits
	return t
}

func NewExpandedArtifact() ExpandedArtifact {
	return ExpandedArtifact{
		DirectoryNodes: []contract.Node{},
		FileNodes:      []contract.Node{},
		FileFacts:      []FileFact{},
		Relations:      []contract.Relation{},
		Evidence:       []contract.Evidence{},
		Diagnostics:    []contract.Diagnostic{},
	}
}
