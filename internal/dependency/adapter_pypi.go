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
	pep440 "example.com/linx-agent-sa/internal/dependency/version/pep440"
)

// pypiAdapter implements VersionAdapter with PEP 440.
type pypiAdapter struct{}

func (pypiAdapter) Ecosystem() string { return EcosystemPyPI }
func (pypiAdapter) ParseExact(v string) (any, error) {
	return pep440.ParseExact(v)
}
func (pypiAdapter) NormalizeExact(v string) (string, error) {
	parsed, err := pep440.ParseExact(v)
	if err != nil {
		return "", err
	}
	return parsed.Normalized(), nil
}
func (pypiAdapter) Compare(a, b any) int {
	return a.(pep440.Version).Compare(b.(pep440.Version))
}
func (pypiAdapter) NormalizeLowerBound(v string) (any, error) {
	if v == "" || v == "0" {
		// 0 means the earliest representable version.
		return pep440.Version{Release: []uint32{0}}, nil
	}
	return pep440.ParseExact(v)
}
func (pypiAdapter) NormalizeBound(v string) (any, error) {
	if v == "" {
		return nil, nil
	}
	return pep440.ParseExact(v)
}
