//go:build !linux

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
	"errors"
	"os"
)

var errSecureCredentialFileUnsupported = errors.New("secure credential files are unsupported on this platform")

// The release targets are Linux. Other builds fail closed for file references
// until they provide an equivalent descriptor-relative, no-follow open.
func openCredentialFile(path string) (*os.File, os.FileInfo, error) {
	return nil, nil, errSecureCredentialFileUnsupported
}

func credentialOwnerTrusted(os.FileInfo) bool {
	return false
}
