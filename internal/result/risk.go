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

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"example.com/linx-agent-sa/internal/risktext"
)

// Frozen readers validate risk signals using saved facts only. In particular,
// this must never re-open input files, infer registration, or re-run matching.
func validateFrozenRiskSignals(nodes map[string]contract.Node, relations []contract.Relation, evidence []Evidence) error {
	signals := map[string]contract.RiskSignal{}
	fileProps := func(id string) (map[string]any, error) {
		n, ok := nodes[id]
		if !ok || n.Type != "File" {
			return nil, referenceError("risk source file is missing", "file_id", id)
		}
		var p map[string]any
		if err := json.Unmarshal(n.Properties, &p); err != nil {
			return nil, err
		}
		return p, nil
	}
	owned := map[string]bool{}
	for id, n := range nodes {
		if n.Type != "RiskSignal" {
			continue
		}
		s, err := risktext.DecodeSignal(n.Properties)
		if err != nil || !contract.RiskProducerAllowsRole(n.Producer, s.SourceRole) {
			return invalidDTO("risk signal", id)
		}
		key, err := common.CanonicalJSON(risktext.SignalIdentity(s))
		if err != nil {
			return err
		}
		expected, err := common.StableID("node", risktext.SignalIdentity(s))
		if err != nil {
			return err
		}
		if n.ID != expected || n.CanonicalKey != string(key) {
			return invalidDTO("risk signal identity", id)
		}
		if _, err = fileProps(s.FileID); err != nil {
			return err
		}
		source, ok := nodes[s.SourceNodeID]
		if !ok {
			return referenceError("risk source node is missing", "source_node_id", s.SourceNodeID)
		}
		if s.SourceRole != "python.command" {
			if source.ID != s.FileID {
				return invalidDTO("text signal source", id)
			}
		} else {
			if source.Type != "Call" || source.Producer != "python.parser" {
				return invalidDTO("command signal source", id)
			}
			var call struct {
				CodeUnitID string `json:"code_unit_id"`
				API        string `json:"api_identity"`
				Shadowed   bool   `json:"is_shadowed"`
				Level      string `json:"fact_level"`
			}
			if json.Unmarshal(source.Properties, &call) != nil || call.Shadowed || call.Level == "unresolved" {
				return invalidDTO("command signal call", id)
			}
			supported := false
			for _, api := range []string{"os.system", "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output"} {
				supported = supported || call.API == api
			}
			if !supported {
				return invalidDTO("command execution API", id)
			}
			unit := nodes[call.CodeUnitID]
			var u struct {
				File string `json:"file_id"`
			}
			if unit.Type != "CodeUnit" || json.Unmarshal(unit.Properties, &u) != nil || u.File != s.FileID {
				return invalidDTO("command signal ownership", id)
			}
		}
		signals[id] = s
	}
	for _, r := range relations {
		if r.Type != "has_risk_signal" && r.Type != "references_signal" {
			continue
		}
		s, ok := signals[r.ToNode]
		if !ok {
			return invalidDTO("risk relation target", r.ID)
		}
		from, err := fileProps(r.FromNode)
		if err != nil {
			return err
		}
		to, err := fileProps(s.FileID)
		if err != nil {
			return err
		}
		n := nodes[r.ToNode]
		if from["artifact_id"] != to["artifact_id"] || r.Producer != n.Producer || r.ProducerVersion != n.ProducerVersion {
			return invalidDTO("risk relation ownership", r.ID)
		}
		if r.Type == "has_risk_signal" {
			if r.FromNode != s.FileID || r.RelationKey != r.ToNode || string(r.Properties) != "{}" {
				return invalidDTO("risk ownership relation", r.ID)
			}
			owned[r.ToNode] = true
		} else {
			var props struct {
				Location contract.Location `json:"location"`
			}
			if json.Unmarshal(r.Properties, &props) != nil {
				return invalidDTO("risk entry location", r.ID)
			}
			raw, _ := common.CanonicalJSON(props.Location)
			if string(raw) != r.RelationKey {
				return invalidDTO("risk entry identity", r.ID)
			}
		}
	}
	for id := range signals {
		if !owned[id] {
			return referenceError("risk signal ownership relation is missing", "node_id", id)
		}
	}
	for _, ev := range evidence {
		s, ok := signals[ev.SourceNodeID]
		if !ok {
			continue
		}
		p, err := fileProps(s.FileID)
		if err != nil {
			return err
		}
		n := nodes[ev.SourceNodeID]
		loc, _ := common.CanonicalJSON(ev.Location)
		sourceLoc, _ := common.CanonicalJSON(s.Location)
		digest, err := common.CanonicalDigest(map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview": ev.Preview, "signal_version": s.SignalVersion})
		if err != nil {
			return err
		}
		id, err := common.StableID("evidence", map[string]any{"source_node_id": ev.SourceNodeID, "uri": ev.URI, "location": ev.Location, "preview_digest": common.SHA256Hex([]byte(ev.Preview)), "fact_level": ev.FactLevel, "producer": ev.Producer, "producer_version": ev.ProducerVersion})
		if err != nil {
			return err
		}
		if ev.ID != id || ev.Digest != digest || ev.URI != p["uri"] || string(loc) != string(sourceLoc) || ev.Producer != n.Producer || ev.ProducerVersion != n.ProducerVersion || ev.FactLevel != common.FactLevel(s.FactLevel) {
			return invalidDTO("risk evidence source", ev.ID)
		}
	}
	return nil
}
