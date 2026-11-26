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

// Package npmsemver implements npm's SemVer comparison subset (Append is
// intentionally excluded) for the linx-agent-sa. It parses only *exact* versions
// of the strict form MAJOR.MINOR.PATCH(-prerelease)(build metadata). Ranges,
// wildcards, and x-ranges are rejected because only precise versions
// participate in OSV matching.
package npmsemver

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Version is a parsed npm SemVer.
type Version struct {
	Major, Minor, Patch uint64
	Pre                 []string // prerelease identifiers; nil when absent
	Build               string   // build metadata; not used in precedence
	raw                 string
}

// ErrNotExact is returned for range/wildcard or ambiguous input.
var ErrNotExact = errors.New("npmsemver: not an exact version")

// ParseExact parses s as an exact npm SemVer.
func ParseExact(s string) (Version, error) {
	v, err := parse(s)
	if err != nil {
		return Version{}, fmt.Errorf("%w: %q", ErrNotExact, s)
	}
	return v, nil
}

// Compare returns -1, 0, or 1. Build metadata does not participate.
func (v Version) Compare(o Version) int {
	if d := cmp(afterU64(v.Major), afterU64(o.Major)); d != 0 {
		return d
	}
	if d := cmp(afterU64(v.Minor), afterU64(o.Minor)); d != 0 {
		return d
	}
	if d := cmp(afterU64(v.Patch), afterU64(o.Patch)); d != 0 {
		return d
	}
	return comparePre(v.Pre, o.Pre)
}

// CompareVersion reports the order of two raw exact version strings.
func CompareVersion(a, b string) (int, error) {
	av, err := parse(a)
	if err != nil {
		return 0, err
	}
	bv, err := parse(b)
	if err != nil {
		return 0, err
	}
	return av.Compare(bv), nil
}

// Less reports whether v sorts strictly before o.
func (v Version) Less(o Version) bool { return v.Compare(o) < 0 }

// Equal reports ordering equality (ignores build metadata).
func (v Version) Equal(o Version) bool { return v.Compare(o) == 0 }

// String returns the raw spelling.
func (v Version) String() string { return v.raw }

// Normalized returns the canonical MAJOR.MINOR.PATCH(-pre)(build metadata) form.
func (v Version) Normalized() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Pre) > 0 {
		b.WriteByte('-')
		b.WriteString(strings.Join(v.Pre, "."))
	}
	if v.Build != "" {
		b.WriteByte('+')
		b.WriteString(v.Build)
	}
	return b.String()
}

func parse(s string) (Version, error) {
	if s == "" || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return Version{}, fmt.Errorf("npmsemver: empty or whitespace-containing version")
	}
	// An x in a prerelease identifier (for example, "next") is part of an
	// exact SemVer, not an npm x-range.
	if strings.ContainsAny(s, "*<>~^= |,") {
		return Version{}, fmt.Errorf("npmsemver: range/wildcard not allowed")
	}
	var v Version
	v.raw = s

	// Split build metadata.
	if i := strings.Index(s, "+"); i >= 0 {
		v.Build = s[i+1:]
		if !validIdentifiers(v.Build, false) {
			return Version{}, fmt.Errorf("npmsemver: invalid build metadata")
		}
		s = s[:i]
	}
	// Split prerelease.
	if i := strings.Index(s, "-"); i >= 0 {
		v.Pre = strings.Split(s[i+1:], ".")
		if !validIdentifiersSlice(v.Pre) {
			return Version{}, fmt.Errorf("npmsemver: invalid prerelease")
		}
		for _, id := range v.Pre {
			if isNumericIdentifier(id) {
				if _, err := strconv.ParseUint(id, 10, 64); err != nil {
					return Version{}, fmt.Errorf("npmsemver: prerelease numeric overflow")
				}
			}
		}
		s = s[:i]
	}
	// Core: MAJOR.MINOR.PATCH, each numeric, no leading zeros beyond single 0.
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("npmsemver: need MAJOR.MINOR.PATCH")
	}
	for i, p := range parts {
		if p == "" {
			return Version{}, fmt.Errorf("npmsemver: empty core segment")
		}
		if len(p) > 1 && p[0] == '0' {
			return Version{}, fmt.Errorf("npmsemver: leading zero in %q", p)
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return Version{}, fmt.Errorf("npmsemver: non-numeric core segment %q", p)
		}
		switch i {
		case 0:
			v.Major = n
		case 1:
			v.Minor = n
		case 2:
			v.Patch = n
		}
	}
	return v, nil
}

// validIdentifiersSlice checks that every dot-separated prerelease identifier
// is numeric (no leading zeros) or a non-empty alphanumeric/hyphen string.
func validIdentifiersSlice(idents []string) bool {
	if len(idents) == 0 {
		return false
	}
	for _, id := range idents {
		if !validIdentifier(id) {
			return false
		}
	}
	return true
}

func validIdentifier(id string) bool {
	if id == "" {
		return false
	}
	allNum := true
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if !isAlphaNumericHyphen(c) {
			return false
		}
		allNum = false
	}
	if allNum && len(id) > 1 && id[0] == '0' {
		return false // numeric identifiers must not have leading zeros
	}
	return true
}

func validIdentifiers(s string, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for i := 0; i < len(id); i++ {
			if !isAlphaNumericHyphen(id[i]) {
				return false
			}
		}
	}
	return true
}

func isAlphaNumericHyphen(c byte) bool {
	return c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func afterU64(n uint64) uint64 { return n }

func cmp(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// comparePre implements npm prerelease precedence:
// absence > numeric < alphanumeric, with numeric and alphanumeric handled
// independently per position. Shorter list wins when all common parts equal.
func comparePre(a, b []string) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return 1 // release without pre has higher precedence
	}
	if len(b) == 0 {
		return -1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ai, aNum := identKind(a[i])
		bi, bNum := identKind(b[i])
		if aNum && bNum {
			if d := cmp(ai, bi); d != 0 {
				return d
			}
			continue
		}
		if aNum != bNum {
			// numeric identifiers have lower precedence than alphanumeric
			if aNum {
				return -1
			}
			return 1
		}
		if d := strings.Compare(a[i], b[i]); d != 0 {
			return d
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

// identKind returns the numeric value when id is an unsigned (non-leading-zero)
// number, and whether it is numeric.
func identKind(id string) (uint64, bool) {
	if id == "" {
		return 0, false
	}
	if len(id) > 1 && id[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func isNumericIdentifier(id string) bool {
	return id != "" && strings.Trim(id, "0123456789") == ""
}
