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
	"net"
	"sort"
	"strconv"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const (
	PermissionInventoryVersion = "permission.inventory/v1"
	PermissionScopeUnknown     = "范围未知"
	PermissionEmptyMessage     = "未识别到相关声明或使用迹象。"
	PermissionLegacyMessage    = "旧版本未提供"
)

var permissionKinds = []string{"file_read", "file_write_delete", "command_execution", "network_access"}

type PermissionInventory struct {
	Version string                    `json:"version"`
	Items   []PermissionInventoryItem `json:"items"`
}

type PermissionInventoryItem struct {
	Kind   string                     `json:"kind"`
	Status string                     `json:"status"`
	Groups []PermissionInventoryGroup `json:"groups"`
}

type PermissionInventoryGroup struct {
	Capability string                      `json:"capability"`
	SourceType string                      `json:"source_type"`
	Scope      string                      `json:"scope"`
	ArtifactID string                      `json:"artifact_id"`
	Records    []PermissionInventoryRecord `json:"records"`
	Evidence   []PermissionInventoryProof  `json:"evidence"`
}

type PermissionInventoryRecord struct {
	FactID      string   `json:"fact_id"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type PermissionInventoryProof struct {
	ID       string   `json:"id"`
	URI      string   `json:"uri"`
	Location Location `json:"location"`
	Preview  string   `json:"preview"`
}

func clonePermissionInventory(in *PermissionInventory) *PermissionInventory {
	if in == nil {
		return nil
	}
	out := *in
	out.Items = append([]PermissionInventoryItem{}, in.Items...)
	for i := range out.Items {
		out.Items[i].Groups = append([]PermissionInventoryGroup{}, in.Items[i].Groups...)
		for j := range out.Items[i].Groups {
			group := &out.Items[i].Groups[j]
			group.Records = append([]PermissionInventoryRecord{}, group.Records...)
			for k := range group.Records {
				group.Records[k].EvidenceIDs = cloneStrings(group.Records[k].EvidenceIDs)
			}
			group.Evidence = append([]PermissionInventoryProof{}, group.Evidence...)
			for k := range group.Evidence {
				location := &group.Evidence[k].Location
				location.StartLine = clonePermissionPointer(location.StartLine)
				location.StartColumn = clonePermissionPointer(location.StartColumn)
				location.EndLine = clonePermissionPointer(location.EndLine)
				location.EndColumn = clonePermissionPointer(location.EndColumn)
				location.StartByte = clonePermissionPointer(location.StartByte)
				location.EndByte = clonePermissionPointer(location.EndByte)
			}
		}
	}
	return &out
}

func clonePermissionPointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

// BuildPermissionInventory maps only graph facts already saved in the frozen Job.
func BuildPermissionInventory(results SnapshotResults) (*PermissionInventory, error) {
	byID := make(map[string]contract.Node, len(results.Nodes))
	for _, node := range results.Nodes {
		byID[node.ID] = node
	}
	owners := map[string]string{}
	targets := map[string][]contract.Node{}
	for _, relation := range results.Relations {
		switch relation.Type {
		case "declares":
			if byID[relation.FromNode].Type == "Agent" || byID[relation.FromNode].Type == "SKILL" {
				owners[relation.ToNode] = relation.FromNode
			}
		case "targets":
			if endpoint := byID[relation.ToNode]; endpoint.Type == "Endpoint" && endpoint.Producer == "python.parser" {
				targets[relation.FromNode] = append(targets[relation.FromNode], endpoint)
			}
		}
	}
	evidence := map[string][]PermissionInventoryProof{}
	artifacts := map[string]string{}
	for _, item := range results.Evidence {
		if (item.Producer != "profile.resolver" && item.Producer != "python.parser") ||
			byID[item.SourceNodeID].Producer != item.Producer {
			continue
		}
		proof, err := redactEvidence(item)
		if err != nil {
			return nil, err
		}
		evidence[item.SourceNodeID] = append(evidence[item.SourceNodeID], PermissionInventoryProof{
			ID: proof.ID, URI: proof.URI, Location: proof.Location, Preview: proof.Preview,
		})
		if previous := artifacts[item.SourceNodeID]; previous != "" && previous != item.ArtifactID {
			return nil, resultError(common.ErrorStoreReferenceInvalid, "permission fact has conflicting artifact ownership", map[string]any{"fact_id": item.SourceNodeID})
		}
		artifacts[item.SourceNodeID] = item.ArtifactID
	}
	inventory := &PermissionInventory{Version: PermissionInventoryVersion, Items: make([]PermissionInventoryItem, len(permissionKinds))}
	groups := make([]map[string]*PermissionInventoryGroup, len(permissionKinds))
	for i, kind := range permissionKinds {
		inventory.Items[i] = PermissionInventoryItem{Kind: kind, Status: "empty", Groups: []PermissionInventoryGroup{}}
		groups[i] = map[string]*PermissionInventoryGroup{}
	}
	add := func(index int, capability, source, scope, factID string) {
		artifactID := artifacts[factID]
		if artifactID == "" {
			return
		}
		if scope == "" {
			scope = PermissionScopeUnknown
		}
		key := capability + "\x00" + source + "\x00" + scope + "\x00" + artifactID
		group := groups[index][key]
		if group == nil {
			group = &PermissionInventoryGroup{Capability: capability, SourceType: source, Scope: scope, ArtifactID: artifactID, Records: []PermissionInventoryRecord{}, Evidence: []PermissionInventoryProof{}}
			groups[index][key] = group
		}
		proofs := evidence[factID]
		ids := make([]string, 0, len(proofs))
		for _, proof := range proofs {
			ids = append(ids, proof.ID)
			group.Evidence = append(group.Evidence, proof)
		}
		group.Records = append(group.Records, PermissionInventoryRecord{FactID: factID, EvidenceIDs: stableStrings(ids)})
	}
	for _, node := range results.Nodes {
		switch {
		case node.Type == "Permission" && node.Producer == "profile.resolver":
			if owners[node.ID] == "" {
				continue
			}
			var props struct {
				PolicyTag string `json:"policy_tag"`
				Scope     string `json:"scope"`
				ProfileID string `json:"profile_id"`
				FactLevel string `json:"fact_level"`
			}
			if err := json.Unmarshal(node.Properties, &props); err != nil {
				return nil, err
			}
			if props.ProfileID != owners[node.ID] || props.FactLevel != string(contract.FactObservation) {
				continue
			}
			var profile struct {
				ArtifactID string `json:"artifact_id"`
			}
			if err := json.Unmarshal(byID[props.ProfileID].Properties, &profile); err != nil {
				return nil, err
			}
			if "artifact:"+strings.TrimPrefix(profile.ArtifactID, "node:") != artifacts[node.ID] {
				continue
			}
			index, capability := permissionDeclarationKind(props.PolicyTag)
			if index < 0 {
				continue
			}
			capability, err := redactOutputText(capability)
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(capability, "[redacted:") {
				capability = "权限声明"
			}
			scope, err := inventoryScope(props.Scope)
			if err != nil {
				return nil, err
			}
			add(index, capability, "明确声明", scope, node.ID)
		case node.Type == "Call" && node.Producer == "python.parser":
			var props struct {
				APIIdentity  string   `json:"api_identity"`
				Permissions  []string `json:"permissions"`
				ReceiverPath string   `json:"receiver_path"`
				FactLevel    string   `json:"fact_level"`
				IsShadowed   bool     `json:"is_shadowed"`
			}
			if err := json.Unmarshal(node.Properties, &props); err != nil {
				return nil, err
			}
			if props.FactLevel == string(contract.FactUnresolved) || props.IsShadowed || props.APIIdentity == "" {
				continue
			}
			for _, tag := range props.Permissions {
				index, capability := permissionCallKind(tag)
				if index < 0 || index == 0 && !isSavedSensitiveFileRead(props.APIIdentity) {
					continue
				}
				scope := PermissionScopeUnknown
				var err error
				if index == 0 || index == 1 {
					scope, err = inventoryScope(props.ReceiverPath)
				} else if index == 3 {
					scope, err = networkCallScope(targets[node.ID])
				}
				if err != nil {
					return nil, err
				}
				add(index, capability, "代码使用迹象", scope, node.ID)
			}
		}
	}
	for i := range inventory.Items {
		item := &inventory.Items[i]
		for _, group := range groups[i] {
			sort.Slice(group.Records, func(a, b int) bool { return group.Records[a].FactID < group.Records[b].FactID })
			sort.Slice(group.Evidence, func(a, b int) bool { return group.Evidence[a].ID < group.Evidence[b].ID })
			group.Evidence = compactPermissionEvidence(group.Evidence)
			item.Groups = append(item.Groups, *group)
		}
		sort.Slice(item.Groups, func(a, b int) bool {
			left, right := item.Groups[a], item.Groups[b]
			return left.SourceType+"\x00"+left.Scope+"\x00"+left.ArtifactID+"\x00"+left.Capability <
				right.SourceType+"\x00"+right.Scope+"\x00"+right.ArtifactID+"\x00"+right.Capability
		})
		if len(item.Groups) != 0 {
			item.Status = "identified"
		}
	}
	return inventory, nil
}

func permissionDeclarationKind(tag string) (int, string) {
	switch {
	case tag == "filesystem:read:sensitive-glob" || strings.HasPrefix(tag, "filesystem:read:"):
		return 0, tag
	case tag == "filesystem:write:any" || strings.HasPrefix(tag, "filesystem:write:"),
		strings.HasPrefix(tag, "filesystem:delete:"):
		return 1, tag
	case tag == "command:any" || strings.HasPrefix(tag, "command:"):
		return 2, tag
	case tag == "network:connect:any" || strings.HasPrefix(tag, "network:connect:"):
		return 3, tag
	default:
		return -1, ""
	}
}

func permissionCallKind(tag string) (int, string) {
	switch tag {
	case "filesystem:read:sensitive-glob":
		return 0, "文件读取"
	case "filesystem:write:any":
		return 1, "文件写入"
	case "command:any":
		return 2, "命令执行"
	case "network:connect:any":
		return 3, "网络访问"
	default:
		return -1, ""
	}
}

func isSavedSensitiveFileRead(api string) bool {
	switch api {
	case "builtins.open", "pathlib.Path.read_text", "pathlib.Path.read_bytes":
		return true
	default:
		return false
	}
}

func inventoryScope(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return PermissionScopeUnknown, nil
	}
	safe, err := redactOutputText(value)
	if err != nil {
		return "", err
	}
	if safe == "" {
		return PermissionScopeUnknown, nil
	}
	return safe, nil
}

func networkCallScope(endpoints []contract.Node) (string, error) {
	if len(endpoints) != 1 {
		return PermissionScopeUnknown, nil
	}
	var props struct {
		Scheme string  `json:"scheme"`
		Host   string  `json:"host"`
		Port   *uint32 `json:"port"`
	}
	if err := json.Unmarshal(endpoints[0].Properties, &props); err != nil {
		return "", err
	}
	if props.Scheme == "" || props.Host == "" {
		return PermissionScopeUnknown, nil
	}
	if unsafeRuntimeHost(props.Host) {
		return "[redacted:runtime]", nil
	}
	authority := props.Host
	if props.Port != nil {
		authority = net.JoinHostPort(props.Host, strconv.FormatUint(uint64(*props.Port), 10))
	} else if strings.Contains(props.Host, ":") {
		authority = "[" + props.Host + "]"
	}
	return inventoryScope(props.Scheme + "://" + authority)
}

func compactPermissionEvidence(values []PermissionInventoryProof) []PermissionInventoryProof {
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1].ID != value.ID {
			out = append(out, value)
		}
	}
	return out
}

func validatePermissionInventory(inventory *PermissionInventory) error {
	if inventory == nil {
		return nil
	}
	if inventory.Version != PermissionInventoryVersion || len(inventory.Items) != len(permissionKinds) {
		return invalidDTO("permission inventory", inventory.Version)
	}
	for i, item := range inventory.Items {
		if item.Kind != permissionKinds[i] || item.Groups == nil ||
			(item.Status != "empty" && item.Status != "identified") ||
			(item.Status == "empty") != (len(item.Groups) == 0) {
			return invalidDTO("permission inventory item", item.Kind)
		}
		previousGroup := ""
		for _, group := range item.Groups {
			if group.Capability == "" || group.Scope == "" || group.ArtifactID == "" ||
				(group.SourceType != "明确声明" && group.SourceType != "代码使用迹象") ||
				len(group.Records) == 0 || group.Evidence == nil {
				return invalidDTO("permission inventory group", item.Kind)
			}
			key := group.SourceType + "\x00" + group.Scope + "\x00" + group.ArtifactID + "\x00" + group.Capability
			if previousGroup != "" && key <= previousGroup {
				return invalidDTO("permission inventory group order", item.Kind)
			}
			previousGroup = key
			proofIDs := map[string]bool{}
			previousProof := ""
			for _, proof := range group.Evidence {
				if proof.ID == "" || proof.URI == "" || proof.ID <= previousProof {
					return invalidDTO("permission inventory evidence", item.Kind)
				}
				proofIDs[proof.ID] = true
				previousProof = proof.ID
			}
			previousFact := ""
			for _, record := range group.Records {
				if record.FactID == "" || record.FactID <= previousFact || record.EvidenceIDs == nil {
					return invalidDTO("permission inventory record", item.Kind)
				}
				previousFact = record.FactID
				previousID := ""
				for _, id := range record.EvidenceIDs {
					if id <= previousID || !proofIDs[id] {
						return invalidDTO("permission inventory record evidence", record.FactID)
					}
					previousID = id
				}
			}
		}
	}
	return nil
}
