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

package result

import (
	"encoding/json"
	"sort"

	"example.com/linx-agent-sa/internal/common"
)

const (
	DependencyInventoryVersion = "dependency.inventory/v1"
	DependencyEmptyMessage     = "本次扫描未取得可展示的依赖记录。"
	DependencyLegacyMessage    = "旧版本未提供"
)

type DependencyInventory struct {
	Version string                    `json:"version"`
	Items   []DependencyInventoryItem `json:"items"`
}

type DependencyInventoryItem struct {
	ID             string                        `json:"id"`
	Ecosystem      string                        `json:"ecosystem"`
	NormalizedName string                        `json:"normalized_name"`
	ExactVersion   string                        `json:"exact_version"`
	PURL           string                        `json:"purl"`
	ArtifactID     string                        `json:"artifact_id"`
	OwnerNodeID    string                        `json:"owner_node_id"`
	Source         DependencyInventorySource     `json:"source"`
	Location       Location                      `json:"location"`
	Evidence       []DependencyInventoryEvidence `json:"evidence"`
}

type DependencyInventorySource struct {
	URI           string `json:"uri"`
	Pointer       string `json:"pointer"`
	Line          *int   `json:"line,omitempty"`
	Direct        bool   `json:"direct"`
	Manifest      string `json:"manifest"`
	ParserVersion string `json:"parser_version"`
}

type DependencyInventoryEvidence struct {
	ID       string   `json:"id"`
	URI      string   `json:"uri"`
	Location Location `json:"location"`
	Preview  string   `json:"preview"`
}

func cloneDependencyInventory(in *DependencyInventory) *DependencyInventory {
	if in == nil {
		return nil
	}
	out := *in
	out.Items = append([]DependencyInventoryItem{}, in.Items...)
	for i := range out.Items {
		item := &out.Items[i]
		item.Source.Line = clonePermissionPointer(item.Source.Line)
		cloneDependencyLocation(&item.Location)
		item.Evidence = append([]DependencyInventoryEvidence{}, item.Evidence...)
		for j := range item.Evidence {
			cloneDependencyLocation(&item.Evidence[j].Location)
		}
	}
	return &out
}

func cloneDependencyLocation(location *Location) {
	location.StartLine = clonePermissionPointer(location.StartLine)
	location.StartColumn = clonePermissionPointer(location.StartColumn)
	location.EndLine = clonePermissionPointer(location.EndLine)
	location.EndColumn = clonePermissionPointer(location.EndColumn)
	location.StartByte = clonePermissionPointer(location.StartByte)
	location.EndByte = clonePermissionPointer(location.EndByte)
}

// BuildDependencyInventory reads only Dependency facts and their source evidence.
func BuildDependencyInventory(results SnapshotResults) (*DependencyInventory, error) {
	dependencies := map[string]bool{}
	for _, node := range results.Nodes {
		if node.Type == "Dependency" {
			dependencies[node.ID] = true
		}
	}
	owners := map[string]string{}
	for _, relation := range results.Relations {
		if relation.Type != "declares" || !dependencies[relation.ToNode] {
			continue
		}
		if previous := owners[relation.ToNode]; previous != "" && previous != relation.FromNode {
			return nil, resultError(common.ErrorStoreReferenceInvalid, "dependency has conflicting declaration owners", map[string]any{"node_id": relation.ToNode})
		}
		owners[relation.ToNode] = relation.FromNode
	}
	proofs := map[string][]DependencyInventoryEvidence{}
	artifacts := map[string]string{}
	for _, evidence := range results.Evidence {
		if evidence.Producer != "dependency.parser" || !dependencies[evidence.SourceNodeID] {
			continue
		}
		proof, err := redactEvidence(evidence)
		if err != nil {
			return nil, err
		}
		proofs[evidence.SourceNodeID] = append(proofs[evidence.SourceNodeID], DependencyInventoryEvidence{
			ID: proof.ID, URI: proof.URI, Location: proof.Location, Preview: proof.Preview,
		})
		if previous := artifacts[evidence.SourceNodeID]; previous != "" && previous != evidence.ArtifactID {
			return nil, resultError(common.ErrorStoreReferenceInvalid, "dependency evidence has conflicting artifact ownership", map[string]any{"node_id": evidence.SourceNodeID})
		}
		artifacts[evidence.SourceNodeID] = evidence.ArtifactID
	}
	inventory := &DependencyInventory{Version: DependencyInventoryVersion, Items: []DependencyInventoryItem{}}
	for _, node := range results.Nodes {
		if node.Type != "Dependency" {
			continue
		}
		if node.Producer != "dependency.parser" {
			return nil, invalidDTO("dependency producer", node.ID)
		}
		if _, err := decodeStrictJSON(node.Properties); err != nil {
			return nil, invalidDTOWithCause("dependency properties", node.ID, err)
		}
		var properties struct {
			Ecosystem      string                    `json:"ecosystem"`
			NormalizedName string                    `json:"normalized_name"`
			ExactVersion   string                    `json:"exact_version"`
			PURL           string                    `json:"purl"`
			ProfileID      string                    `json:"profile_id"`
			OwnerNodeID    string                    `json:"owner_node_id"`
			Source         DependencyInventorySource `json:"source"`
			Location       Location                  `json:"location"`
		}
		if err := json.Unmarshal(node.Properties, &properties); err != nil {
			return nil, invalidDTOWithCause("dependency properties", node.ID, err)
		}
		owner := properties.OwnerNodeID
		if owner == "" {
			owner = properties.ProfileID
		}
		if owner == "" || (properties.OwnerNodeID != "" && properties.ProfileID != "") || owners[node.ID] != owner ||
			artifacts[node.ID] == "" || len(proofs[node.ID]) == 0 {
			return nil, resultError(common.ErrorStoreReferenceInvalid, "dependency source or owner is missing", map[string]any{"node_id": node.ID})
		}
		for _, proof := range proofs[node.ID] {
			matching, err := canonicalEqual(proof.Location, properties.Location)
			if err != nil || proof.URI != properties.Source.URI || !matching {
				return nil, resultError(common.ErrorStoreReferenceInvalid, "dependency source evidence disagrees with saved location", map[string]any{"node_id": node.ID})
			}
		}
		item := DependencyInventoryItem{
			ID: node.ID, Ecosystem: properties.Ecosystem, NormalizedName: properties.NormalizedName,
			ExactVersion: properties.ExactVersion, PURL: properties.PURL, ArtifactID: artifacts[node.ID],
			OwnerNodeID: owner, Source: properties.Source, Location: properties.Location,
			Evidence: proofs[node.ID],
		}
		sort.Slice(item.Evidence, func(i, j int) bool { return item.Evidence[i].ID < item.Evidence[j].ID })
		item.Evidence = compactDependencyEvidence(item.Evidence)
		inventory.Items = append(inventory.Items, item)
	}
	sort.Slice(inventory.Items, func(i, j int) bool { return inventory.Items[i].ID < inventory.Items[j].ID })
	if err := validateDependencyInventory(inventory); err != nil {
		return nil, err
	}
	return inventory, nil
}

func compactDependencyEvidence(values []DependencyInventoryEvidence) []DependencyInventoryEvidence {
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1].ID != value.ID {
			out = append(out, value)
		}
	}
	return out
}

func validateDependencyInventory(inventory *DependencyInventory) error {
	if inventory == nil {
		return nil
	}
	if inventory.Version != DependencyInventoryVersion || inventory.Items == nil {
		return invalidDTO("dependency inventory", inventory.Version)
	}
	previousID := ""
	for _, item := range inventory.Items {
		if !nodeIDPattern.MatchString(item.ID) || item.ID <= previousID ||
			(item.Ecosystem != "PyPI" && item.Ecosystem != "npm") ||
			!validText(item.NormalizedName, 1, 0) || !validText(item.ExactVersion, 1, 0) ||
			!validText(item.PURL, 1, 0) || !validText(item.ArtifactID, 1, 0) ||
			!nodeIDPattern.MatchString(item.OwnerNodeID) ||
			item.Source.URI == "" || item.Source.Manifest == "" || item.Source.ParserVersion == "" ||
			(item.Source.Pointer == "" && item.Source.Line == nil) ||
			item.Source.Pointer != item.Location.JSONPointer || len(item.Evidence) == 0 {
			return invalidDTO("dependency inventory item", item.ID)
		}
		if item.Source.Line != nil {
			if *item.Source.Line < 1 || uint64(*item.Source.Line) > uint64(^uint32(0)) ||
				item.Location.StartLine == nil || *item.Location.StartLine != uint32(*item.Source.Line) {
				return invalidDTO("dependency inventory location", item.ID)
			}
		} else if item.Location.StartLine != nil {
			return invalidDTO("dependency inventory location", item.ID)
		}
		previousID = item.ID
		previousEvidenceID := ""
		for _, evidence := range item.Evidence {
			matching, err := canonicalEqual(evidence.Location, item.Location)
			if evidence.ID == "" || evidence.ID <= previousEvidenceID || evidence.URI != item.Source.URI ||
				err != nil || !matching {
				return invalidDTO("dependency inventory evidence", item.ID)
			}
			previousEvidenceID = evidence.ID
		}
	}
	return nil
}
