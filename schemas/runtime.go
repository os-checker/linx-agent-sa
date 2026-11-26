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

package schemas

import (
	"context"
	"embed"
	"example.com/linx-agent-sa/internal/cleanup"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed runtime_assets/*.json runtime_assets/rules/*.yaml
var RuntimeAssets embed.FS

// MaterializeRuntime writes only trusted compiled assets to a private temporary
// directory for the existing path-based rule loader. The caller removes it.
func MaterializeRuntime() (string, error) {
	return MaterializeRuntimeContext(context.Background())
}

// MaterializeRuntimeContext journals resources before any compiled payload is written.
func MaterializeRuntimeContext(ctx context.Context) (string, error) {
	root, err := cleanup.MkdirTemp(ctx, "", "linx-agent-sa-resources-", "resources", "")
	if err != nil {
		return "", err
	}
	err = fs.WalkDir(RuntimeAssets, "runtime_assets", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("runtime_assets", path)
		if err != nil {
			return err
		}
		target := filepath.Join(root, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		b, err := RuntimeAssets.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0600)
	})
	if err != nil {
		cleanup.Dispose(ctx, root)
		return "", err
	}
	return root, nil
}
