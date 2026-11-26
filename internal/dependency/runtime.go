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

package dependency

import (
	"context"
	"encoding/json"
	contract "example.com/linx-agent-sa/internal/contract/v1"
	"fmt"
	"net/url"
	"path"
)

// discoverManifestTasks covers supported dependency files not already modeled
// by Profile. Their Manifest nodes are emitted by Dependency's own batch.
func (c *DependencyCapability) discoverManifestTasks(ctx context.Context, p contract.PlanningContext, existing []contract.Task) ([]contract.Task, error) {
	seen := map[string]bool{}
	for _, t := range existing {
		var v DependencyManifestTask
		if err := json.Unmarshal(t.Payload, &v); err != nil {
			return nil, err
		}
		seen[v.FileID] = true
	}
	cursor := ""
	tasks := []contract.Task{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := p.Graph.QueryNodes(ctx, contract.NodeQuery{Types: []string{"File"}}, contract.PageRequest{Limit: 1000, AfterID: cursor})
		if err != nil {
			return nil, err
		}
		for _, n := range page.Items {
			if n.Type != "File" || seen[n.ID] {
				continue
			}
			var props struct {
				Artifact string `json:"artifact_id"`
				URI      string `json:"uri"`
				Blob     string `json:"blob_digest"`
			}
			if err = json.Unmarshal(n.Properties, &props); err != nil {
				return nil, err
			}
			u, err := url.Parse(props.URI)
			if err != nil {
				return nil, err
			}
			kind := path.Base(u.Path)
			if !supportedManifest(kind) {
				continue
			}
			payload := DependencyManifestTask{FileID: n.ID, ArtifactID: props.Artifact, Manifest: kind, DocumentPointer: "/", URI: props.URI, BlobID: props.Blob, DatasetID: c.DatasetID}
			raw, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			tasks = append(tasks, contract.Task{ID: stableDependencyTaskID(p.JobID, payload), Type: "dependency.parse_manifest", Phase: contract.PhaseFacts, Producer: capabilityID, SubjectIDs: []string{n.ID}, Payload: raw})
		}
		if page.NextAfterID == "" {
			break
		}
		if page.NextAfterID <= cursor {
			return nil, fmt.Errorf("dependency: non advancing graph cursor")
		}
		cursor = page.NextAfterID
	}
	return tasks, nil
}
