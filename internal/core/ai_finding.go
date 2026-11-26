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

package core

import (
	"path"
	"strings"
)

// Formal model results remain confined to a Skill entry and locatable File
// evidence owned by the same package. They cannot borrow a rule's provenance.
func (c *Committer) validateAIFindingReferences(v *mutationView, m map[string]any) error {
	subject, err := v.node(stringField(m, "subject_id"), "File")
	if err != nil {
		return err
	}
	sp := objectField(subject, "properties")
	rootURI := stringField(sp, "uri")
	if path.Base(rootURI) != "SKILL.md" {
		return referenceFailure("AI finding subject must be a Skill entry File")
	}
	base := "artifact:///"
	if dir := path.Dir(strings.TrimPrefix(rootURI, "artifact:///")); dir != "." {
		base += dir + "/"
	}
	for _, id := range m["evidence_ids"].([]any) {
		ev, err := v.get("put_evidence", id.(string))
		if err != nil {
			return err
		}
		if stringField(ev, "producer") != "ai.auditor" {
			return referenceFailure("AI finding requires independently grounded AI evidence")
		}
		source, err := v.node(stringField(ev, "source_node_id"), "File")
		if err != nil {
			return err
		}
		fp := objectField(source, "properties")
		if stringField(fp, "artifact_id") != stringField(sp, "artifact_id") || stringField(fp, "uri") != stringField(ev, "uri") || !strings.HasPrefix(stringField(ev, "uri"), base) {
			return referenceFailure("AI finding evidence crosses Skill package")
		}
		loc := objectField(ev, "location")
		start, ok := loc["start_byte"].(float64)
		end, endOK := loc["end_byte"].(float64)
		if !ok || !endOK || end <= start {
			return referenceFailure("AI evidence requires a nonempty source range")
		}
		if err := c.validateRiskLocation(v, fp, loc); err != nil {
			return err
		}
	}
	return nil
}
