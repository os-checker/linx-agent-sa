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

package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"example.com/linx-agent-sa/internal/common"
	"example.com/linx-agent-sa/schemas"
)

func (l ConfigLoader) resolveDirectory(key, fallback string) (string, error) {
	env := l.LookupEnv
	if env == nil {
		env = os.LookupEnv
	}
	value, _ := env(key)
	if filepath.IsAbs(value) {
		return value, nil
	}
	home, _ := env("HOME")
	if !filepath.IsAbs(home) {
		return "", cfgError(common.ErrorCFGSchemaInvalid, "absolute HOME is required when XDG directory is absent", key, "environment", nil)
	}
	return filepath.Join(home, fallback), nil
}

func (l ConfigLoader) userConfigPath() (string, error) {
	if l.UserPath != "" {
		return l.UserPath, nil
	}
	base, err := l.resolveDirectory("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "linx-agent-sa", "config.yaml"), nil
}

func (l ConfigLoader) userRulesPath() (string, error) {
	path, err := l.userConfigPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), "rules"), nil
}

// Publish a complete template without replacing any existing file or symlink.
// The temporary and final names share a pinned directory and a private inode.
func (l ConfigLoader) initUserConfig(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path, err := l.userConfigPath()
	if err != nil {
		return "", err
	}
	failure := func(err error) (string, error) {
		code := common.ErrorStoreIO
		if errors.Is(err, os.ErrExist) {
			code = common.ErrorCLIOutputExists
		}
		return "", common.NewError(code, "cannot initialize user configuration", map[string]any{"path": path}, err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return failure(err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return failure(err)
	}
	defer root.Close()
	name := ".config-init-" + rand.Text()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return failure(err)
	}
	defer root.Remove(name)
	defaults, err := assets.ReadFile("assets/defaults.yaml")
	if err == nil {
		_, err = f.Write(append([]byte(userConfigComment), defaults...))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return failure(err)
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if err = root.Link(name, filepath.Base(path)); err != nil {
		return failure(err)
	}
	directory, err := root.Open(".")
	if err != nil {
		return failure(err)
	}
	err = directory.Sync()
	closeErr = directory.Close()
	if err != nil {
		return failure(err)
	}
	if closeErr != nil {
		return failure(closeErr)
	}
	return path, nil
}

const userConfigComment = `# linx-agent-sa 用户配置：修改后在下次运行时自动生效，无需 --config。
# 首次默认扫描自动创建此文件；也可使用 config init 提前生成。
# --config 只读取指定文件，不合并本文件；缺省字段使用内置默认值。
# rules.fail_on：none / low / medium / high / critical，设置风险退出码阈值。
# runtime.partial_as_failure：设为 true 时，部分完成返回退出码 4。
# output.formats：首次扫描报告格式，可选 json、html。
# AI 默认关闭；启用前填写 endpoint、model、allowed_hosts 和 credential_ref。
# credential_ref 仅填写 env:变量名 或 file:文件路径，不要填写密钥原文。
# 执行 linx-agent-sa config validate --effective 查看脱敏后的有效配置。
`

// ensureUserFiles publishes only absent defaults. Each publisher is atomic and
// rejects replacement; another initializer winning is success for bootstrap.
func (l ConfigLoader) ensureUserFiles(ctx context.Context) error {
	config, err := l.userConfigPath()
	if err != nil {
		return err
	}
	rules, err := l.userRulesPath()
	if err != nil {
		return err
	}
	for _, item := range []struct {
		path   string
		create func() error
	}{
		{config, func() error { _, e := l.initUserConfig(ctx); return e }},
		{rules, func() error { return schemas.InitEditableRules(ctx, rules) }},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := os.Lstat(item.path); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return common.NewError(common.ErrorStoreIO, "cannot inspect user initialization path", map[string]any{"path": item.path}, err)
		}
		if err := item.create(); err != nil {
			if code, _ := common.CodeOf(err); code != common.ErrorCLIOutputExists {
				return err
			}
		}
	}
	return nil
}
