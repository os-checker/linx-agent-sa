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
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var semverPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

var versionRangeOperators = []string{">=", "<=", ">", "<", "="}

type semver struct {
	major      uint64
	minor      uint64
	patch      uint64
	prerelease []semverIdentifier
	build      []string
}

type semverIdentifier struct {
	value   string
	numeric bool
}

func versionRangeContains(rangeText, versionText string) (bool, error) {
	version, err := parseSemver(versionText)
	if err != nil {
		return false, err
	}
	parts, err := versionRangeParts(rangeText)
	if err != nil {
		return false, err
	}
	for _, part := range parts {
		ok, err := compareRangePart(part, version)
		if err != nil || !ok {
			return ok, err
		}
	}
	return true, nil
}

func versionRangeParts(rangeText string) ([]string, error) {
	parts := make([]string, 0)
	start := -1
	for i := 0; i < len(rangeText); i++ {
		if rangeText[i] >= 0x80 {
			return nil, fmt.Errorf("version range contains non-ascii syntax")
		}
		if isASCIISpace(rangeText[i]) {
			if start >= 0 {
				parts = append(parts, rangeText[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		parts = append(parts, rangeText[start:])
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty version range")
	}
	return parts, nil
}

func isASCIISpace(value byte) bool {
	switch value {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	default:
		return false
	}
}

func compareRangePart(part string, version semver) (bool, error) {
	operator := "="
	operand := part
	for _, candidate := range versionRangeOperators {
		if strings.HasPrefix(part, candidate) {
			operator = candidate
			operand = strings.TrimPrefix(part, candidate)
			break
		}
	}
	if strings.HasPrefix(part, "~") || strings.HasPrefix(part, "^") {
		return false, fmt.Errorf("unsupported version range operator %q", part[:1])
	}
	if operand == "" {
		return false, fmt.Errorf("version range operand is empty")
	}
	want, err := parseSemver(operand)
	if err != nil {
		return false, err
	}
	order := compareSemver(version, want)
	switch operator {
	case ">=":
		return order >= 0, nil
	case "<=":
		return order <= 0, nil
	case ">":
		return order > 0, nil
	case "<":
		return order < 0, nil
	case "=":
		return order == 0, nil
	default:
		return false, fmt.Errorf("unsupported version range operator %q", operator)
	}
}

func parseSemver(text string) (semver, error) {
	matches := semverPattern.FindStringSubmatch(text)
	if matches == nil {
		return semver{}, fmt.Errorf("invalid semver %q", text)
	}
	major, err := parseSemverCore(matches[1], "major", text)
	if err != nil {
		return semver{}, err
	}
	minor, err := parseSemverCore(matches[2], "minor", text)
	if err != nil {
		return semver{}, err
	}
	patch, err := parseSemverCore(matches[3], "patch", text)
	if err != nil {
		return semver{}, err
	}
	prerelease, err := parsePrerelease(matches[4], text)
	if err != nil {
		return semver{}, err
	}
	return semver{major: major, minor: minor, patch: patch, prerelease: prerelease, build: parseBuildMetadata(matches[5])}, nil
}

func parseSemverCore(component, name, version string) (uint64, error) {
	value, err := strconv.ParseUint(component, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid semver %q %s component: %w", version, name, err)
	}
	return value, nil
}

func parsePrerelease(text, version string) ([]semverIdentifier, error) {
	if text == "" {
		return nil, nil
	}
	parts := strings.Split(text, ".")
	identifiers := make([]semverIdentifier, 0, len(parts))
	for _, part := range parts {
		numeric := isNumericIdentifier(part)
		if numeric && len(part) > 1 && part[0] == '0' {
			return nil, fmt.Errorf("invalid semver %q prerelease numeric identifier %q has leading zero", version, part)
		}
		identifiers = append(identifiers, semverIdentifier{value: part, numeric: numeric})
	}
	return identifiers, nil
}

func parseBuildMetadata(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(text, ".")
}

func isNumericIdentifier(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return text != ""
}

func compareSemver(left, right semver) int {
	if left.major != right.major {
		if left.major < right.major {
			return -1
		}
		return 1
	}
	if left.minor != right.minor {
		if left.minor < right.minor {
			return -1
		}
		return 1
	}
	if left.patch != right.patch {
		if left.patch < right.patch {
			return -1
		}
		return 1
	}
	return comparePrerelease(left.prerelease, right.prerelease)
}

func comparePrerelease(left, right []semverIdentifier) int {
	if len(left) == 0 && len(right) == 0 {
		return 0
	}
	if len(left) == 0 {
		return 1
	}
	if len(right) == 0 {
		return -1
	}
	limit := len(left)
	if len(right) < limit {
		limit = len(right)
	}
	for i := 0; i < limit; i++ {
		order := comparePrereleaseIdentifier(left[i], right[i])
		if order != 0 {
			return order
		}
	}
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return 0
}

func comparePrereleaseIdentifier(left, right semverIdentifier) int {
	if left.numeric && right.numeric {
		return compareNumericIdentifier(left.value, right.value)
	}
	if left.numeric {
		return -1
	}
	if right.numeric {
		return 1
	}
	return strings.Compare(left.value, right.value)
}

func compareNumericIdentifier(left, right string) int {
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}
