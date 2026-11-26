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

package cli

import (
	"context"
	"encoding/json"
	"example.com/linx-agent-sa/internal/cleanup"

	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/core"
	"example.com/linx-agent-sa/internal/result"
)

// Service interfaces are in-process integration ports, not new wire contracts.
// Implementations preserve StructuredError codes and honor context cancellation.
type Scanner interface {
	RunScan(context.Context, core.ScanRequest) (core.JobResult, error)
}

// OpenReadOnly must verify the job identity and immutable snapshot and must not
// repair or write the Job. The caller closes every successfully opened snapshot.
type Snapshot interface {
	result.ReadOnlySnapshot
	Close() error
}
type JobReader interface {
	OpenReadOnly(context.Context, string, string) (Snapshot, error)
}

// OutputRequest carries trusted configuration separately from the frozen DTO.
// Empty OutputOptions.Path is resolved only after the snapshot Job ID is known.
type OutputRequest struct {
	Warning cleanup.Observer
	JobRoot string
	contract.OutputOptions
}

// Publish owns output ownership validation, redaction, staging, fsync and atomic
// commit. It must reject foreign existing output with CLI_OUTPUT_EXISTS. An
// empty path means this Job's own output set. CLI never writes report files.
type OutputPublisher interface {
	Publish(context.Context, result.ReadOnlySnapshot, OutputRequest) (contract.OutputManifest, error)
}

type CapabilityInfo struct {
	Descriptor contract.CapabilityDescriptor `json:"descriptor"`
	Enabled    bool                          `json:"enabled"`
	Reason     string                        `json:"reason"`
}
type CapabilityCatalog interface {
	List(context.Context, contract.EffectiveConfig) ([]CapabilityInfo, error)
}

type DatasetInfo struct {
	ID         string            `json:"id"`
	Active     bool              `json:"active"`
	Manifest   json.RawMessage   `json:"manifest"`
	Digest     string            `json:"digest"`
	Adapters   []string          `json:"adapters"`
	Statistics map[string]uint64 `json:"statistics"`
}

// DatasetService merges installed read-only datasets with the user root.
// Import alone may write: validate/build in a private temporary directory,
// fsync and atomically publish an immutable dataset plus its active pointer.
type DatasetService interface {
	List(context.Context, string) ([]DatasetInfo, error)
	Import(context.Context, string, string) (DatasetInfo, error)
	Inspect(context.Context, string, string) (DatasetInfo, error)
}

// ValidateRulePack only validates; it must never install or activate a pack.
type RuleValidator interface {
	ValidateRulePack(context.Context, string) error
}

type Services struct {
	Scanner      Scanner
	Jobs         JobReader
	Outputs      OutputPublisher
	Capabilities CapabilityCatalog
	Datasets     DatasetService
	Rules        RuleValidator
	Resources    core.InstallationResources
}
