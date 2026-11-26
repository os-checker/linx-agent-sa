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

package app

import (
	"context"
	"encoding/json"
	"errors"
	"example.com/linx-agent-sa/internal/cli"
	"example.com/linx-agent-sa/internal/common"
	"example.com/linx-agent-sa/internal/dependency"
	"example.com/linx-agent-sa/internal/storage"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type datasetService struct{}

func datasetInfo(m dependency.DatasetMetadata, active bool) (cli.DatasetInfo, error) {
	b, e := json.Marshal(m)
	out := cli.DatasetInfo{ID: m.DatasetID, Active: active, Manifest: b, Digest: m.DatabaseDigest, Adapters: []string{}, Statistics: map[string]uint64{}}
	for k, v := range m.Ecosystems {
		out.Statistics[k] = uint64(v)
	}
	for _, v := range m.Adapters {
		out.Adapters = append(out.Adapters, v.ID+"@"+v.Version)
	}
	sort.Strings(out.Adapters)
	return out, e
}
func (datasetService) Import(ctx context.Context, root, path string) (cli.DatasetInfo, error) {
	s, e := storage.NewSQLiteVulnerabilityStore(root)
	if e != nil {
		return cli.DatasetInfo{}, e
	}
	defer s.Close()
	m, e := dependency.ImportDataset(ctx, path, s)
	if e != nil {
		return cli.DatasetInfo{}, e
	}
	return datasetInfo(m, true)
}
func (datasetService) Inspect(ctx context.Context, root, id string) (cli.DatasetInfo, error) {
	if !storage.ValidDatasetID(id) {
		return cli.DatasetInfo{}, common.NewError(common.ErrorStoreReferenceInvalid, "invalid dataset_id", nil, nil)
	}
	for _, dir := range datasetRoots(root) {
		_, e := os.Lstat(filepath.Join(dir, id))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return cli.DatasetInfo{}, common.NewError(common.ErrorStoreIO, "inspect dataset path", nil, e)
		}
		s, e := storage.NewSQLiteVulnerabilityStoreReadOnly(dir)
		if e != nil {
			return cli.DatasetInfo{}, e
		}
		m, e := dependency.InspectDatasetWith(ctx, id, s)
		if e != nil {
			s.Close()
			return cli.DatasetInfo{}, e
		}
		active, e := s.ActiveDatasetID(ctx)
		s.Close()
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return cli.DatasetInfo{}, e
		}
		activeRoot, e := selectDatasetRoot(root, "builtin")
		if e != nil {
			return cli.DatasetInfo{}, e
		}
		return datasetInfo(m, active == id && dir == activeRoot)
	}
	return cli.DatasetInfo{}, common.NewError(common.ErrorStoreReferenceInvalid, "dataset_id does not exist", map[string]any{"dataset_id": id}, nil)
}
func (d datasetService) List(ctx context.Context, root string) ([]cli.DatasetInfo, error) {
	activeRoot, err := selectDatasetRoot(root, "builtin")
	if err != nil {
		return nil, err
	}
	out := []cli.DatasetInfo{}
	seen := map[string]bool{}
	for _, dir := range datasetRoots(root) {
		entries, e := os.ReadDir(dir)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return nil, e
		}
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "dataset:") || seen[entry.Name()] {
				continue
			}
			item, e := d.Inspect(ctx, dir, entry.Name())
			if e != nil {
				return nil, e
			}
			item.Active = item.Active && dir == activeRoot
			seen[item.ID] = true
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, ctx.Err()
}

// datasetRoots keeps user imports first and discovers relocated portable data
// from the executable, never from the caller's working directory.
func datasetRoots(userRoot string) []string {
	roots := []string{userRoot}
	executable, err := os.Executable()
	if err == nil {
		if resolved, e := filepath.EvalSymlinks(executable); e == nil {
			executable = resolved
		}
		roots = append(roots, filepath.Join(filepath.Dir(executable), "datasets"))
	}
	roots = append(roots, "/usr/share/linx-agent-sa/datasets")
	unique := []string{}
	seen := map[string]bool{}
	for _, root := range roots {
		if !seen[root] {
			seen[root] = true
			unique = append(unique, root)
		}
	}
	return unique
}

func selectDatasetRoot(userRoot, selected string) (string, error) {
	return resolveDatasetRoot(datasetRoots(userRoot), selected)
}

func resolveDatasetRoot(roots []string, selected string) (string, error) {
	for _, root := range roots {
		name := "active.json"
		if selected != "" && selected != "builtin" {
			name = selected
		}
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			return root, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", common.NewError(common.ErrorStoreIO, "cannot inspect vulnerability dataset location", map[string]any{"path": filepath.Join(root, name)}, err)
		}
	}
	return roots[0], nil
}
