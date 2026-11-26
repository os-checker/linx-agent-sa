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

package rules

import (
	"context"
	"encoding/json"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"fmt"
	"sort"
	"strings"
)

// EvidenceSnapshot extends the graph selection port with job-scoped evidence.
// Production snapshots implement it; selectors without it cannot supply evidence.
type EvidenceSnapshot interface {
	RuleSnapshot
	QueryEvidence(context.Context, contract.EvidenceQuery, contract.PageRequest) (contract.Page[contract.Evidence], error)
}

type selectionIndex struct {
	loaded             bool
	owners             map[string][]string
	nodes              []contract.Node
	byID               map[string]contract.Node
	incoming, profiles map[string][]contract.Relation
	declarations       map[string][]contract.Relation
	evidence           map[string][]contract.Evidence
}

func (s *selectionIndex) load(ctx context.Context, e EvaluationContext) error {
	if s.loaded {
		return nil
	}
	nodes, err := queryAllNodes(ctx, e.Snapshot)
	if err != nil {
		return err
	}
	rels, err := queryAllRelations(ctx, e.Snapshot)
	if err != nil {
		return err
	}
	s.declarations = map[string][]contract.Relation{}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	s.nodes = nodes
	s.byID = map[string]contract.Node{}
	s.incoming = map[string][]contract.Relation{}
	s.profiles = map[string][]contract.Relation{}
	s.evidence = map[string][]contract.Evidence{}
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if n.ID == "" {
			return fmt.Errorf("rules: node identity is empty")
		}
		if _, ok := s.byID[n.ID]; ok {
			return fmt.Errorf("rules: duplicate node identity")
		}
		if n.JobID != "" && n.JobID != e.JobID {
			return fmt.Errorf("rules: foreign job node")
		}
		s.byID[n.ID] = n
	}
	for _, r := range rels {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.FromNode == "" || r.ToNode == "" {
			return fmt.Errorf("rules: empty relation endpoint")
		}
		if r.JobID != "" && r.JobID != e.JobID {
			return fmt.Errorf("rules: foreign job relation")
		}
		s.incoming[r.ToNode] = append(s.incoming[r.ToNode], r)
		if r.Type == "declares" {
			s.declarations[r.FromNode] = append(s.declarations[r.FromNode], r)
		}
		if r.Type == "profiles" {
			s.profiles[r.FromNode] = append(s.profiles[r.FromNode], r)
		}
	}
	if source, ok := e.Snapshot.(EvidenceSnapshot); ok {
		cursor := ""
		count := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			page, err := source.QueryEvidence(ctx, contract.EvidenceQuery{}, contract.PageRequest{Limit: selectorPageSize, AfterID: cursor})
			if err != nil {
				return err
			}
			count += len(page.Items)
			if count > 1_000_000 {
				return ruleBudgetError(ErrEvaluationBudgetExceeded, nil)
			}
			for _, v := range page.Items {
				s.evidence[v.SourceNodeID] = append(s.evidence[v.SourceNodeID], v)
			}
			if page.NextAfterID == "" {
				break
			}
			if page.NextAfterID <= cursor {
				return fmt.Errorf("rules: non advancing evidence cursor")
			}
			cursor = page.NextAfterID
		}
	}
	s.loaded = true
	return nil
}

func (s *selectionIndex) attachEvidence(ctx context.Context, job string, c *Candidate) error {
	sources := map[string]string{c.ID: ""}
	if c.Node.Type == "Permission" || c.Node.Type == "Tool" {
		var p struct {
			Profile string `json:"profile_id"`
		}
		if err := json.Unmarshal(c.Node.Properties, &p); err != nil {
			return err
		}
		if p.Profile != c.SubjectID && s.byID[c.SubjectID].Type != "Artifact" {
			return fmt.Errorf("rules: declaration owner mismatch")
		}
		for _, rel := range s.declarations[p.Profile] {
			if c.Node.Type == "Permission" {
				continue
			}
			n := s.byID[rel.ToNode]
			if n.Type == "Manifest" {
				var m struct {
					File string `json:"file_id"`
				}
				if err := json.Unmarshal(n.Properties, &m); err != nil {
					return err
				}
				sources[m.File] = ""
			}
		}
	}
	if c.Node.Type == "VulnerabilityMatch" {
		var p struct {
			Dependency string `json:"dependency_id"`
		}
		if err := json.Unmarshal(c.Node.Properties, &p); err != nil {
			return err
		}
		sources[p.Dependency] = "dependency-location"
		sources[c.ID] = "vulnerability-match"
	}
	if c.Node.Type == "LocalFlow" {
		var p struct {
			Source string   `json:"source_id"`
			Sink   string   `json:"sink_id"`
			Path   []string `json:"path_ids"`
		}
		if err := json.Unmarshal(c.Node.Properties, &p); err != nil {
			return err
		}
		sources[c.ID] = "path"
		sources[p.Source] = "source"
		sources[p.Sink] = "sink"
	}
	c.EvidenceLocatable = map[string]bool{}
	c.EvidenceRoles = map[string]string{}
	for id, role := range sources {
		for _, ev := range s.evidence[id] {
			if id != c.ID && (c.Node.Type == "Permission" || c.Node.Type == "Tool") && ev.Producer != "profile.resolver" {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			n, ok := s.byID[id]
			if !ok || n.JobID != job {
				return fmt.Errorf("rules: evidence source belongs to another job")
			}
			physical := "node:" + strings.TrimPrefix(ev.ArtifactID, "artifact:")
			artifact, ok := s.byID[physical]
			if !ok || artifact.JobID != job || artifact.Type != "Artifact" {
				return fmt.Errorf("rules: evidence artifact is unavailable")
			}
			// Locate the owning artifact through the same graph, without accepting
			// an arbitrary artifact just because its ID exists in the job.
			owners, err := s.subjects(ctx, id, map[string]struct{}{"Artifact": {}})
			if err != nil {
				return err
			}
			owned := false
			for _, owner := range owners {
				if owner == physical {
					owned = true
				}
			}
			if !owned {
				return fmt.Errorf("rules: evidence artifact does not own its source")
			}
			if err := s.validateLocator(ev); err != nil {
				return err
			}
			loc := ev.Location
			locatable := loc.StartByte != nil && loc.EndByte != nil && *loc.EndByte >= *loc.StartByte
			if loc.JSONPointer != "" {
				locatable = true
			}
			if loc.StartLine != nil && *loc.StartLine > 0 && loc.EndLine != nil && *loc.EndLine >= *loc.StartLine {
				locatable = true
			}
			c.Evidence = append(c.Evidence, ev)
			c.EvidenceLocatable[ev.ID] = locatable
			if role != "" {
				c.EvidenceRoles[ev.ID] = role
			}
		}
	}
	return nil
}

func (s *selectionIndex) subjects(ctx context.Context, id string, types map[string]struct{}) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(types))
	for name := range types {
		names = append(names, name)
	}
	sort.Strings(names)
	key := id + "\x00" + strings.Join(names, "\x00")
	if s.owners == nil {
		s.owners = map[string][]string{}
	}
	if cached, ok := s.owners[key]; ok {
		return cached, nil
	}
	owners, err := findSubjects(ctx, id, s.byID, types, s.incoming, s.profiles)
	if err != nil {
		return nil, err
	}
	sort.Strings(owners)
	s.owners[key] = owners
	return owners, nil
}

// Check the evidence locator against the source facts, without reading source
// files or accepting another file just because it belongs to the same artifact.
func (s *selectionIndex) validateLocator(ev contract.Evidence) error {
	id := ev.SourceNodeID
	visited := map[string]bool{}
	for id != "" && !visited[id] {
		visited[id] = true
		n, ok := s.byID[id]
		if !ok {
			return fmt.Errorf("rules: evidence source chain is missing")
		}
		var p struct {
			URI        string            `json:"uri"`
			Artifact   string            `json:"artifact_id"`
			Profile    string            `json:"profile_id"`
			File       string            `json:"file_id"`
			Unit       string            `json:"code_unit_id"`
			Dependency string            `json:"dependency_id"`
			Location   contract.Location `json:"location"`
			Source     struct {
				URI string `json:"uri"`
			} `json:"source"`
		}
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &p); err != nil {
				return err
			}
		}
		if p.Artifact != "" && p.Artifact != "node:"+strings.TrimPrefix(ev.ArtifactID, "artifact:") {
			return fmt.Errorf("rules: evidence artifact differs from its source ownership")
		}
		uri := p.URI
		if uri == "" {
			uri = p.Source.URI
		}
		if uri != "" && uri != ev.URI {
			return fmt.Errorf("rules: evidence URI differs from its source")
		}
		if id == ev.SourceNodeID && p.Location.StartByte != nil && p.Location.EndByte != nil && ev.Location.StartByte != nil && ev.Location.EndByte != nil {
			if *ev.Location.StartByte < *p.Location.StartByte || *ev.Location.EndByte > *p.Location.EndByte {
				return fmt.Errorf("rules: evidence location exceeds its source")
			}
		}
		switch {
		case p.File != "":
			id = p.File
		case p.Unit != "":
			id = p.Unit
		case p.Dependency != "":
			id = p.Dependency
		case p.Profile != "":
			id = p.Profile
		default:
			return nil
		}
	}
	if id != "" {
		return fmt.Errorf("rules: cyclic evidence source")
	}
	return nil
}
