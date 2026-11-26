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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

// MCPObject is an observed static object, never a permission or executed call.
// Descriptions stay transient in RiskFragment; only redacted metadata persists.
type MCPObject struct {
	ArtifactID string      `json:"artifact_id"`
	FileID     string      `json:"file_id"`
	Kind       string      `json:"kind"`
	Location   Location    `json:"location"`
	Name       string      `json:"name"`
	Metadata   MCPMetadata `json:"metadata"`
}
type MCPMetadata struct {
	ResourceURI string              `json:"resource_uri,omitempty"`
	MIMEType    string              `json:"mime_type,omitempty"`
	URL         string              `json:"url,omitempty"`
	Command     string              `json:"command,omitempty"`
	Args        []string            `json:"args,omitempty"`
	Parameters  []MCPParameter      `json:"parameters,omitempty"`
	Fields      map[string]Location `json:"fields,omitempty"`
}
type MCPParameter struct {
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"`
	Required bool     `json:"required"`
	Location Location `json:"location"`
}

func (o MCPObject) Identity() map[string]any {
	return map[string]any{"file_id": o.FileID, "kind": o.Kind, "location": o.Location}
}
func (o MCPObject) Validate() error {
	switch o.Kind {
	case "tool", "prompt", "resource", "content", "server":
	default:
		return fmt.Errorf("invalid MCP object kind")
	}
	if !mcpNodeID.MatchString(o.ArtifactID) || !mcpNodeID.MatchString(o.FileID) || strings.TrimSpace(o.Name) == "" {
		return fmt.Errorf("missing MCP ownership")
	}
	if len(o.Metadata.Args) > 1000 || len(o.Metadata.Fields) > 1000 || len(o.Metadata.Parameters) > 1000 {
		return fmt.Errorf("MCP metadata exceeds budget")
	}
	locations := []Location{o.Location}
	for _, p := range o.Metadata.Parameters {
		locations = append(locations, p.Location)
	}
	for _, l := range o.Metadata.Fields {
		locations = append(locations, l)
	}
	for _, l := range locations {
		if len(common.ValidateLocation(common.Location(l))) != 0 || l.StartByte == nil && !strings.HasPrefix(l.JSONPointer, "/") || (l.StartByte == nil) != (l.EndByte == nil) {
			return fmt.Errorf("invalid MCP object location")
		}
		if o.Location.JSONPointer != "" && l.JSONPointer != o.Location.JSONPointer && !strings.HasPrefix(l.JSONPointer, o.Location.JSONPointer+"/") {
			return fmt.Errorf("MCP field escapes its object")
		}
	}
	return nil
}

var mcpNodeID = regexp.MustCompile(`^node:[a-f0-9]{64}$`)

func DecodeMCPObject(raw json.RawMessage) (MCPObject, error) {
	var o MCPObject
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil {
		return o, err
	}
	if _, err := d.Token(); err != io.EOF {
		return o, fmt.Errorf("trailing MCP object JSON")
	}
	return o, o.Validate()
}
