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
	npmsemver "example.com/linx-agent-sa/internal/dependency/version/npmsemver"
)

// npmAdapter implements VersionAdapter with npm SemVer.
type npmAdapter struct{}

func (npmAdapter) Ecosystem() string { return EcosystemNPM }
func (npmAdapter) ParseExact(v string) (any, error) {
	return npmsemver.ParseExact(v)
}
func (npmAdapter) NormalizeExact(v string) (string, error) {
	parsed, err := npmsemver.ParseExact(v)
	if err != nil {
		return "", err
	}
	return parsed.Normalized(), nil
}
func (npmAdapter) Compare(a, b any) int {
	return a.(npmsemver.Version).Compare(b.(npmsemver.Version))
}
func (npmAdapter) NormalizeLowerBound(v string) (any, error) {
	if v == "" || v == "0" {
		return npmsemver.Version{Major: 0, Minor: 0, Patch: 0}, nil
	}
	return npmsemver.ParseExact(v)
}
func (npmAdapter) NormalizeBound(v string) (any, error) {
	if v == "" {
		return nil, nil
	}
	return npmsemver.ParseExact(v)
}
