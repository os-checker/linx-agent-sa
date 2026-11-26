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
	"example.com/linx-agent-sa/internal/common"
)

func (c *Committer) validateRiskLocation(v *mutationView, file, loc map[string]any) error {
	if !v.schema.Validate(common.SchemaLocation, loc).Valid {
		return schemaFailure("invalid risk location")
	}
	start, hasStart := loc["start_byte"].(float64)
	end, hasEnd := loc["end_byte"].(float64)
	pointer, _ := loc["json_pointer"].(string)
	if !hasStart && pointer == "" {
		return referenceFailure("risk location lacks byte range or field pointer")
	}
	if hasStart != hasEnd || hasStart && end < start {
		return referenceFailure("invalid risk byte range")
	}
	if hasEnd {
		if c.blobs == nil {
			return schemaFailure("risk byte ranges require BlobMetadata")
		}
		size, err := c.blobs.Size(v.ctx, stringField(file, "blob_digest"))
		if err != nil {
			return err
		}
		if end > float64(size) {
			return referenceFailure("risk range exceeds source blob")
		}
	}
	return nil
}

func (c *Committer) validateRiskSignalSource(v *mutationView, node map[string]any) error {
	p := objectField(node, "properties")
	file, err := v.node(stringField(p, "file_id"), "File")
	if err != nil {
		return err
	}
	if err = c.validateRiskLocation(v, objectField(file, "properties"), objectField(p, "location")); err != nil {
		return err
	}
	source, err := v.node(stringField(p, "source_node_id"), "File Call")
	if err != nil {
		return err
	}
	if p["source_role"] != "python.command" {
		if source["id"] != file["id"] {
			return referenceFailure("text risk source must be its underlying file")
		}
		return nil
	}
	if source["type"] != "Call" || source["producer"] != "python.parser" {
		return referenceFailure("Python risk requires a resolved execution call")
	}
	sp := objectField(source, "properties")
	if sp["is_shadowed"] == true || sp["fact_level"] == "unresolved" || !member(stringField(sp, "api_identity"), "os.system subprocess.Popen subprocess.run subprocess.call subprocess.check_call subprocess.check_output") {
		return referenceFailure("Python risk source is not a supported execution call")
	}
	unit, err := v.node(stringField(sp, "code_unit_id"), "CodeUnit")
	if err != nil {
		return err
	}
	up := objectField(unit, "properties")
	if up["file_id"] != file["id"] {
		return referenceFailure("risk command belongs to another file")
	}
	loc := objectField(p, "location")
	start, sok := loc["start_byte"].(float64)
	end, eok := loc["end_byte"].(float64)
	callLoc := objectField(sp, "location")
	callStart, csok := callLoc["start_byte"].(float64)
	callEnd, ceok := callLoc["end_byte"].(float64)
	if !sok || !eok || !csok || !ceok || start < up["start_byte"].(float64) || end > up["end_byte"].(float64) || callStart < start || callEnd > end {
		return referenceFailure("risk command range differs from its call or code unit")
	}
	return nil
}

func validateRiskEvidence(v *mutationView, m map[string]any) error {
	source, err := v.node(stringField(m, "source_node_id"), "")
	if err != nil {
		return err
	}
	if source["type"] != "RiskSignal" {
		return nil
	}
	p := objectField(source, "properties")
	file, err := v.node(stringField(p, "file_id"), "File")
	if err != nil {
		return err
	}
	if stringField(objectField(file, "properties"), "uri") != stringField(m, "uri") || m["producer"] != source["producer"] || m["producer_version"] != source["producer_version"] || m["fact_level"] != p["fact_level"] {
		return referenceFailure("risk evidence differs from its source")
	}
	a, err := common.CanonicalJSON(m["location"])
	if err != nil {
		return err
	}
	b, err := common.CanonicalJSON(p["location"])
	if err != nil {
		return err
	}
	if string(a) != string(b) {
		return referenceFailure("risk evidence must locate its entire fragment")
	}
	return nil
}
