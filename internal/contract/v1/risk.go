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

package v1

import (
	"fmt"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

const RiskSignalVersion = "risktext/v1"

// RiskFragment is an in-memory handoff from a trusted static extractor. Text
// must never be serialized; only redacted evidence and structured signals persist.
type RiskFragment struct {
	FileID       string
	SourceNodeID string // File for text, resolved Call for python.command.
	URI          string
	ObjectKey    string
	Location     Location
	SourceRole   string
	Context      string
	Text         string `json:"-"` // Semantic matching view.
	EvidenceText string `json:"-"` // Optional source-faithful preview view.
	Entries      []RiskEntry
}

// RiskEntry preserves a reference to the same underlying content without
// changing its identity. Entries must belong to the same artifact as FileID.
type RiskEntry struct {
	FileID   string   `json:"file_id"`
	Location Location `json:"location"`
}

type RiskSignal struct {
	FileID        string    `json:"file_id"`
	SourceNodeID  string    `json:"source_node_id"`
	ObjectKey     string    `json:"object_key"`
	Location      Location  `json:"location"`
	SourceRole    string    `json:"source_role"`
	Context       string    `json:"context"`
	SignalKind    string    `json:"signal_kind"`
	SignalVersion string    `json:"signal_version"`
	State         string    `json:"state"`
	FactLevel     FactLevel `json:"fact_level"`
}

func (s RiskSignal) Validate() error {
	roleOK := false
	for _, role := range []string{"skill.paragraph", "skill.list", "skill.code", "skill.hidden", "skill.reference", "mcp.field", "mcp.registration", "python.command"} {
		roleOK = roleOK || s.SourceRole == role
	}
	if !roleOK || s.FileID == "" || s.SourceNodeID == "" || len(s.ObjectKey) > 512 || s.SignalVersion != RiskSignalVersion {
		return fmt.Errorf("invalid risk signal source or version")
	}
	if s.SignalKind != "download_shell" && s.SignalKind != "instruction_override" && s.SignalKind != "credential_exfiltration" {
		return fmt.Errorf("invalid risk signal kind")
	}
	if s.SourceRole == "python.command" && s.SignalKind != "download_shell" {
		return fmt.Errorf("Python commands only support download-shell signals")
	}
	if s.Context != "active" && s.Context != "uncertain" || s.State != "formal" && s.State != "preview" || s.Context == "uncertain" && s.State != "preview" {
		return fmt.Errorf("invalid risk signal context or state")
	}
	if s.FactLevel != FactObservation && s.FactLevel != FactUnresolved {
		return fmt.Errorf("invalid risk signal fact level")
	}
	if s.State == "formal" && s.FactLevel != FactObservation {
		return fmt.Errorf("formal risk signal must describe an observation")
	}
	l := s.Location
	if issues := common.ValidateLocation(common.Location(l)); len(issues) != 0 {
		return fmt.Errorf("invalid risk signal location")
	}
	if l.StartByte == nil != (l.EndByte == nil) || l.StartByte != nil && *l.EndByte < *l.StartByte {
		return fmt.Errorf("invalid risk signal byte range")
	}
	if l.StartLine == nil != (l.EndLine == nil) || l.StartLine != nil && (*l.StartLine == 0 || *l.EndLine < *l.StartLine) {
		return fmt.Errorf("invalid risk signal line range")
	}
	if l.StartByte == nil && !strings.HasPrefix(l.JSONPointer, "/") {
		return fmt.Errorf("risk signal requires byte range or JSON Pointer")
	}
	return nil
}

// RiskProducerAllowsRole is the closed risk signal producer registry.
func RiskProducerAllowsRole(producer, role string) bool {
	switch producer {
	case "python.parser":
		return role == "python.command"
	case "skill.text":
		return strings.HasPrefix(role, "skill.")
	case "mcp.static":
		return role == "mcp.field" || role == "mcp.registration"
	}
	return false
}
