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
	"path"
	"strings"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func validateFrozenAIFinding(f Finding, nodes map[string]contract.Node, evidence map[string]Evidence) error {
	root := nodes[f.SubjectID]
	var props struct {
		ArtifactID string `json:"artifact_id"`
		URI        string `json:"uri"`
	}
	if root.Type != "File" || json.Unmarshal(root.Properties, &props) != nil || path.Base(props.URI) != "SKILL.md" {
		return referenceError("AI finding lacks Skill entry File", "finding_id", f.ID)
	}
	base := "artifact:///"
	if dir := path.Dir(strings.TrimPrefix(props.URI, "artifact:///")); dir != "." {
		base += dir + "/"
	}
	meta, err := contract.AIFindingSource(f)
	if err != nil {
		return err
	}
	for _, id := range f.EvidenceIDs {
		ev, ok := evidence[id]
		if !ok {
			return referenceError("AI evidence missing", "evidence_id", id)
		}
		source := nodes[ev.SourceNodeID]
		var sourceProps struct {
			ArtifactID string `json:"artifact_id"`
			URI        string `json:"uri"`
		}
		if source.Type != "File" || json.Unmarshal(source.Properties, &sourceProps) != nil || sourceProps.ArtifactID != props.ArtifactID || sourceProps.URI != ev.URI || ev.ArtifactID != "artifact:"+strings.TrimPrefix(props.ArtifactID, "node:") || !strings.HasPrefix(ev.URI, base) || ev.Producer != meta.Producer || ev.ProducerVersion != meta.ProducerVersion || ev.Location.StartByte == nil || ev.Location.EndByte == nil || *ev.Location.EndByte <= *ev.Location.StartByte {
			return referenceError("AI evidence has invalid package ownership or location", "evidence_id", id)
		}
		expected, err := common.StableID("evidence", map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview_digest": common.SHA256Hex([]byte(ev.Preview)), "fact_level": ev.FactLevel, "producer": ev.Producer, "producer_version": ev.ProducerVersion})
		digest, _ := common.CanonicalDigest(map[string]any{"uri": ev.URI, "location": ev.Location, "preview": ev.Preview})
		if err != nil || expected != ev.ID || digest != ev.Digest {
			return referenceError("AI evidence digest or identity differs from frozen content", "evidence_id", id)
		}
	}
	return nil
}
