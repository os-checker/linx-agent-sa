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

// Package pep440 implements the exact-version subset of PEP 440 used by
// offline OSV matching. It accepts normalized PEP 440 spellings, but rejects
// ranges, wildcards, malformed separators, whitespace and integer overflow.
package pep440

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type Version struct {
	Epoch      uint64
	Release    []uint32
	Pre        *PreRelease
	Post       *PostRelease
	Dev        *uint64
	Local      string
	raw        string
	releaseRaw []string
	localParts []localPart
}

type PreRelease struct {
	Kind  uint8
	N     uint64
	IsRC  bool
	Spell string
}

type PostRelease struct{ N uint64 }

var ErrNotExact = errors.New("pep440: not an exact version")

var pepPattern = regexp.MustCompile(`(?i)^(?:(\d+)!)?(?:v)?(\d+(?:\.\d+)*)(?:(?:[-_.]?)(a|alpha|b|beta|rc|c)(?:[-_.]?(\d*))?)?(?:(?:[-_.]?)(post|rev|r)(?:[-_.]?(\d*))?)?(?:(?:[-_.]?)(dev)(?:[-_.]?(\d*))?)?(?:\+([0-9a-z]+(?:[-_.][0-9a-z]+)*))?$`)

type localPart struct {
	raw string
	num *uint64
}

func ParseExact(s string) (Version, error) {
	v, err := parse(s)
	if err != nil {
		return Version{}, fmt.Errorf("%w: %q", ErrNotExact, s)
	}
	return v, nil
}

func (v Version) Compare(o Version) int {
	if v.Epoch != o.Epoch {
		return cmpU64(v.Epoch, o.Epoch)
	}
	aRelease, bRelease := v.releaseSegments(), o.releaseSegments()
	n := len(aRelease)
	if len(bRelease) > n {
		n = len(bRelease)
	}
	for i := 0; i < n; i++ {
		var a, b string
		if i < len(aRelease) {
			a = aRelease[i]
		}
		if i < len(bRelease) {
			b = bRelease[i]
		}
		if d := compareNumericString(a, b); d != 0 {
			return d
		}
	}

	// PEP 440 ordering: development < pre-release < final < post-release.
	// Development releases remain attached to their pre/final/post release.
	if d := comparePreKey(preKey(v), preKey(o)); d != 0 {
		return d
	}
	if d := compareOptionalUint(postKey(v), postKey(o)); d != 0 {
		return d
	}
	if d := compareOptionalUint(devKey(v), devKey(o)); d != 0 {
		return d
	}
	return compareLocal(v.localParts, o.localParts)
}

func (v Version) Less(o Version) bool  { return v.Compare(o) < 0 }
func (v Version) Equal(o Version) bool { return v.Compare(o) == 0 }
func (v Version) String() string       { return v.raw }

func (v Version) Normalized() string {
	var b strings.Builder
	if v.Epoch != 0 {
		fmt.Fprintf(&b, "%d!", v.Epoch)
	}
	for i, r := range v.releaseSegments() {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(r)
	}
	if v.Pre != nil {
		fmt.Fprintf(&b, "%s%d", v.Pre.Spell, v.Pre.N)
	}
	if v.Post != nil {
		fmt.Fprintf(&b, ".post%d", v.Post.N)
	}
	if v.Dev != nil {
		fmt.Fprintf(&b, ".dev%d", *v.Dev)
	}
	if v.Local != "" {
		b.WriteByte('+')
		b.WriteString(v.Local)
	}
	return b.String()
}

func parse(s string) (Version, error) {
	if s == "" || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return Version{}, fmt.Errorf("pep440: empty or whitespace-containing version")
	}
	m := pepPattern.FindStringSubmatch(s)
	implicitPost := ""
	if m == nil {
		// PEP 440 accepts the legacy post-release spelling 1.0-1.
		if legacy := regexp.MustCompile(`^(.*)-([0-9]+)$`).FindStringSubmatch(s); legacy != nil {
			m = pepPattern.FindStringSubmatch(legacy[1])
			if m != nil {
				implicitPost = legacy[2]
			}
		}
	}
	if m == nil {
		return Version{}, fmt.Errorf("pep440: invalid version")
	}
	var v Version
	v.raw = s
	var err error
	if m[1] != "" {
		v.Epoch, err = parseUint(m[1])
		if err != nil {
			return Version{}, err
		}
	}
	for _, segment := range strings.Split(m[2], ".") {
		normalized := normalizeNumericString(segment)
		v.releaseRaw = append(v.releaseRaw, normalized)
		n, err := parseUint32(segment)
		if err != nil {
			return Version{}, err
		}
		v.Release = append(v.Release, n)
	}
	if m[3] != "" {
		spell := strings.ToLower(m[3])
		switch spell {
		case "alpha":
			spell = "a"
		case "beta":
			spell = "b"
		case "c":
			spell = "rc"
		}
		n, err := optionalUint(m[4])
		if err != nil {
			return Version{}, err
		}
		kind := uint8(2)
		if spell == "a" {
			kind = 0
		} else if spell == "b" {
			kind = 1
		}
		v.Pre = &PreRelease{Kind: kind, N: n, IsRC: kind == 2, Spell: spell}
	}
	if m[5] != "" || implicitPost != "" {
		postNumber := m[6]
		if implicitPost != "" {
			postNumber = implicitPost
		}
		n, err := optionalUint(postNumber)
		if err != nil {
			return Version{}, err
		}
		v.Post = &PostRelease{N: n}
	}
	if m[7] != "" {
		n, err := optionalUint(m[8])
		if err != nil {
			return Version{}, err
		}
		v.Dev = &n
	}
	if m[9] != "" {
		local, parts, err := parseLocal(m[9])
		if err != nil {
			return Version{}, err
		}
		v.Local, v.localParts = local, parts
	}
	return v, nil
}

func parseUint(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pep440: integer overflow")
	}
	return n, nil
}

func parseUint32(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("pep440: release segment overflow")
	}
	return uint32(n), nil
}

func optionalUint(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	return parseUint(s)
}

func parseLocal(s string) (string, []localPart, error) {
	s = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(s, "-", "."), "_", "."))
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", nil, fmt.Errorf("pep440: invalid local label")
	}
	var parts []localPart
	var normalized strings.Builder
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return "", nil, fmt.Errorf("pep440: invalid local label")
		}
		p := localPart{raw: part}
		if allDigits(part) {
			n, err := parseUint(part)
			if err != nil {
				return "", nil, err
			}
			part = strconv.FormatUint(n, 10)
			p.num = &n
		} else {
			for _, r := range part {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
					return "", nil, fmt.Errorf("pep440: invalid local label")
				}
			}
		}
		if normalized.Len() > 0 {
			normalized.WriteByte('.')
		}
		normalized.WriteString(part)
		p.raw = part
		parts = append(parts, p)
	}
	return normalized.String(), parts, nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (v Version) releaseSegments() []string {
	if len(v.releaseRaw) > 0 {
		return v.releaseRaw
	}
	out := make([]string, len(v.Release))
	for i, n := range v.Release {
		out[i] = strconv.FormatUint(uint64(n), 10)
	}
	return out
}

func normalizeNumericString(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func compareNumericString(a, b string) int {
	a = normalizeNumericString(a)
	b = normalizeNumericString(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

type preSentinel struct {
	kind int
	num  uint64
}

func preKey(v Version) preSentinel {
	if v.Pre == nil {
		if v.Dev != nil && v.Post == nil {
			return preSentinel{kind: -1}
		}
		return preSentinel{kind: 3}
	}
	return preSentinel{kind: int(v.Pre.Kind), num: v.Pre.N}
}

func comparePreKey(a, b preSentinel) int {
	if a.kind != b.kind {
		if a.kind < b.kind {
			return -1
		}
		return 1
	}
	return cmpU64(a.num, b.num)
}

func postKey(v Version) *uint64 {
	if v.Post == nil {
		return nil
	}
	n := v.Post.N
	return &n
}

func devKey(v Version) *uint64 {
	if v.Dev == nil {
		n := ^uint64(0)
		return &n
	}
	n := *v.Dev
	return &n
}

func compareOptionalUint(a, b *uint64) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	return cmpU64(*a, *b)
}

func compareLocal(a, b []localPart) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return -1
	}
	if len(b) == 0 {
		return 1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		aa, bb := a[i], b[i]
		switch {
		case aa.num != nil && bb.num != nil:
			if d := cmpU64(*aa.num, *bb.num); d != 0 {
				return d
			}
		case aa.num != nil:
			return 1
		case bb.num != nil:
			return -1
		default:
			if d := strings.Compare(aa.raw, bb.raw); d != 0 {
				return d
			}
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

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func cmpU32(a, b uint32) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
