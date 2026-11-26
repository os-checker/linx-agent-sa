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

package ai

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/linx-agent-sa/internal/common"
)

const defaultMaxCredentialBytes int64 = 64 * 1024

var environmentNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

type CredentialResolver interface {
	Resolve(context.Context, string) (string, error)
}

type DefaultCredentialResolver struct {
	SecretRoot   string
	MaxFileBytes int64
	LookupEnv    func(string) (string, bool)
}

func (r DefaultCredentialResolver) Resolve(ctx context.Context, ref string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		if !environmentNamePattern.MatchString(name) {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI credential environment reference is invalid", nil, nil)
		}
		lookup := r.LookupEnv
		if lookup == nil {
			lookup = os.LookupEnv
		}
		value, ok := lookup(name)
		if !ok {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI credential is unavailable", nil, nil)
		}
		return validateCredential(value)
	case strings.HasPrefix(ref, "file:"):
		return r.resolveFile(ctx, strings.TrimPrefix(ref, "file:"))
	default:
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential reference is unsupported", nil, nil)
	}
}

func (r DefaultCredentialResolver) resolveFile(ctx context.Context, name string) (string, error) {
	return r.resolveFileWithPostOpen(ctx, name, nil)
}

func (r DefaultCredentialResolver) resolveFileWithPostOpen(ctx context.Context, name string, postOpen func(string) error) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file reference is invalid", nil, nil)
	}
	root := r.SecretRoot
	var path string
	if root != "" {
		absoluteRoot, err := filepath.Abs(root)
		if err != nil {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI secret root is invalid", err, nil)
		}
		if filepath.IsAbs(name) {
			path = filepath.Clean(name)
		} else {
			path = filepath.Join(absoluteRoot, name)
		}
		relative, err := filepath.Rel(absoluteRoot, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file is outside the trusted root", err, nil)
		}
	} else {
		if !filepath.IsAbs(name) {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file must be absolute without a trusted root", nil, nil)
		}
		path = filepath.Clean(name)
	}
	file, before, err := openCredentialFile(path)
	if err != nil {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file cannot be opened safely", err, nil)
	}
	defer file.Close()
	if postOpen != nil {
		if err := postOpen(path); err != nil {
			return "", err
		}
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file does not satisfy the security policy", nil, nil)
	}
	if !credentialOwnerTrusted(before) {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file owner is not trusted", nil, nil)
	}
	limit := r.MaxFileBytes
	if limit <= 0 {
		limit = defaultMaxCredentialBytes
	}
	if before.Size() < 1 || before.Size() > limit {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file size is invalid", nil, nil)
	}
	after, err := file.Stat()
	if !credentialFileStatMatches(before, after) {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file changed while opening", err, nil)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file cannot be read safely", err, nil)
	}
	currentFile, current, err := openCredentialFile(path)
	if currentFile != nil {
		_ = currentFile.Close()
	}
	if err != nil || !credentialFileStatMatches(before, current) {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential file changed while reading", err, nil)
	}
	value := string(data)
	if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(value, "\n")
	}
	return validateCredential(value)
}

func credentialFileStatMatches(before, after os.FileInfo) bool {
	return after != nil && os.SameFile(before, after) && after.Mode().IsRegular() &&
		after.Mode().Perm()&0o077 == 0 && credentialOwnerTrusted(after) && after.Size() == before.Size()
}

func validateCredential(value string) (string, error) {
	if value == "" || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential value is invalid", nil, nil)
	}
	for _, r := range value {
		if r == 0 || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", moduleError(common.ErrorAICredentialInvalid, "AI credential contains prohibited control characters", nil, nil)
		}
	}
	if len(value) > int(defaultMaxCredentialBytes) {
		return "", moduleError(common.ErrorAICredentialInvalid, "AI credential value is too large", nil, nil)
	}
	return value, nil
}

func credentialHeader(secret string) (string, error) {
	value, err := validateCredential(secret)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Bearer %s", value), nil
}
func validateCredentialReference(ref string) error {
	switch {
	case strings.HasPrefix(ref, "env:"):
		if !environmentNamePattern.MatchString(strings.TrimPrefix(ref, "env:")) {
			return moduleError(common.ErrorCFGSchemaInvalid, "AI credential environment reference is invalid", nil, nil)
		}
	case strings.HasPrefix(ref, "file:"):
		name := strings.TrimPrefix(ref, "file:")
		if name == "" || strings.ContainsRune(name, 0) || strings.ContainsAny(name, "\r\n") {
			return moduleError(common.ErrorCFGSchemaInvalid, "AI credential file reference is invalid", nil, nil)
		}
	default:
		return moduleError(common.ErrorCFGSchemaInvalid, "AI credential reference is invalid", nil, nil)
	}
	return nil
}
