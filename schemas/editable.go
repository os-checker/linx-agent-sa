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
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"example.com/linx-agent-sa/internal/common"
)

const initializingRules = ".initializing"

// ValidateEditableRules discovers a flat directory and freezes a generated
// rule-pack/v1 manifest. Published packs retain their declared-digest checks.
func (l Loader) ValidateEditableRules(ctx context.Context, path string) (ValidatedPack, error) {
	if l.optionsErr != nil {
		return ValidatedPack{}, schemaError("rule loader budget is invalid", map[string]any{"field": "budget"}, l.optionsErr)
	}
	return l.validateRulePackRequest(ctx, sourceRequest{source: RulePackSource{Kind: SourceConfig, Root: path}, manifestRel: manifestFileName, editable: true})
}

func (l Loader) readManifest(ctx context.Context, root *safeRoot, request sourceRequest, manifestRel string) (map[string]any, error) {
	if !request.editable {
		data, err := root.readFile(ctx, manifestRel, l.budget.MaxFileBytes)
		if err != nil {
			return nil, fileReadError(request.source, manifestRel, err)
		}
		object, err := parseYAMLDocument(data)
		if err != nil {
			return nil, schemaError("rule pack manifest yaml is invalid", pathDetails(request.source, manifestRel), err)
		}
		return object, ctx.Err()
	}
	if err := syscall.Flock(root.fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return nil, schemaError("user rules directory is being initialized", sourceDetails(request.source), err)
	}
	if _, err := root.readFile(ctx, initializingRules, 1024); !errors.Is(err, os.ErrNotExist) {
		return nil, schemaError("user rules initialization is incomplete", sourceDetails(request.source), err)
	}
	// A new directory descriptor starts enumeration at offset zero and remains
	// pinned to the same directory used for every bounded, non-following read.
	fd, err := syscall.Openat(root.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fileReadError(request.source, ".", err)
	}
	dir := os.NewFile(uintptr(fd), request.source.Root)
	defer dir.Close()
	files := []string{}
	entries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, readErr := dir.ReadDir(32)
		entries += len(batch)
		if entries > int(l.budget.MaxFiles) {
			return nil, budgetError("editable rules directory entry budget exceeded", sourceDetails(request.source), nil)
		}
		for _, entry := range batch {
			if entry.IsDir() {
				return nil, schemaError("editable rules must be flat files", pathDetails(request.source, entry.Name()), nil)
			}
			if !strings.HasSuffix(entry.Name(), ".yaml") {
				continue
			}
			rel, err := validateRulePath("rules/" + entry.Name())
			if err != nil {
				return nil, schemaError("editable rule filename is invalid", pathDetails(request.source, entry.Name()), err)
			}
			files = append(files, rel)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fileReadError(request.source, ".", readErr)
		}
	}
	if len(files) == 0 {
		return nil, schemaError("editable rules directory contains no rules", sourceDetails(request.source), nil)
	}
	sort.Strings(files)
	values := make([]any, len(files))
	for i, file := range files {
		values[i] = file
	}
	return map[string]any{
		"schema_version": RulePackSchemaVersion,
		"pack_id":        "user.default",
		"version":        "v1",
		"engine_range":   ">=1.1.0 <2.0.0",
		"rule_files":     values,
		// No source manifest timestamp exists. A fixed value keeps the generated
		// snapshot stable; the final digest is computed from the loaded bytes.
		"generated_at": "1970-01-01T00:00:00Z",
		"digest":       strings.Repeat("0", 64),
	}, nil
}

// InitEditableRules builds a complete private sibling and publishes it once.
// A parent-directory lock serializes initializers; readers see no partial rules.
func InitEditableRules(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	failure := func(err error) error {
		code := common.ErrorStoreIO
		if errors.Is(err, os.ErrExist) {
			code = common.ErrorCLIOutputExists
		}
		return common.NewError(code, "cannot initialize user rules", map[string]any{"path": path}, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return failure(err)
	}
	// Refuse linked parent paths, matching the rule loader's path policy.
	parent, err := openSafeRoot(filepath.Dir(path))
	if err != nil {
		return failure(err)
	}
	defer parent.Close()
	for {
		err = syscall.Flock(parent.fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return failure(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer syscall.Flock(parent.fd, syscall.LOCK_UN)
	if _, e := os.Lstat(path); e == nil {
		return failure(os.ErrExist)
	} else if !errors.Is(e, os.ErrNotExist) {
		return failure(e)
	}
	name := ".rules-init-" + rand.Text()
	if err = syscall.Mkdirat(parent.fd, name, 0700); err != nil {
		return failure(err)
	}
	cleanupRoot, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return failure(err)
	}
	defer cleanupRoot.Close()
	defer cleanupRoot.RemoveAll(name)
	fd, err := syscall.Openat(parent.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return failure(err)
	}
	root := &safeRoot{fd: fd}
	defer root.Close()
	write := func(name string, data []byte) error {
		fd, err := syscall.Openat(root.fd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), name)
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		return err
	}
	entries, err := RuntimeAssets.ReadDir("runtime_assets/rules")
	if err != nil {
		return failure(err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Name() == manifestFileName || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := RuntimeAssets.ReadFile("runtime_assets/rules/" + entry.Name())
		if err == nil {
			err = write(entry.Name(), data)
		}
		if err != nil {
			return failure(err)
		}
	}
	if err = write("README.md", []byte(editableRulesReadme)); err != nil {
		return failure(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syscall.Fsync(root.fd); err != nil {
		return failure(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := publishRulesDirectory(parent.fd, name, filepath.Base(path)); err != nil {
		return failure(err)
	}
	if err := syscall.Fsync(parent.fd); err != nil {
		return failure(err)
	}
	return nil
}

const editableRulesReadme = `# 用户规则

首次默认扫描自动创建此目录，也可通过 rules init 提前生成。
此目录是完整的默认规则集，替代内置规则；修改在下次扫描时自动生效。
可以编辑、添加或删除当前目录中的 .yaml 文件，至少保留一条规则。
文件名仅使用英文字母、数字、点、下划线和连字符；不递归读取子目录。
规则必须符合 rule/v1，同一 (id, version) 不得重复。符号链接和特殊文件拒绝加载。
文件列表和摘要由工具自动生成，无需维护 rule-pack.yaml。
校验：linx-agent-sa rules validate <此目录的绝对路径>
规则使用已有事实和算子；新增底层检测能力仍需修改程序。
升级和重复执行 rules init 不会覆盖此目录，请自行比较、合并新版默认规则。
初始化若中断，.initializing 标记会阻止扫描；请移走整个目录后重新初始化。
`
