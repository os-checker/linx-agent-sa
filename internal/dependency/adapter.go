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
	"fmt"
	"strings"
)

const (
	pypiAdapterID      = "pypi.pep440"
	pypiAdapterVersion = "v1"
	npmAdapterID       = "npm.semver"
	npmAdapterVersion  = "v1"
)

// RangeEvent is one event in an OSV affected range (mapped from
// vulnerability-schema-v1.sql range_events).
type RangeEvent struct {
	Sequence     int64  `json:"sequence"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// RangeInfo groups the events of one OSV affected range.
type RangeInfo struct {
	RangeID   string       `json:"range_id"`
	RangeType string       `json:"range_type"` // SEMVER | ECOSYSTEM | GIT
	Repo      string       `json:"repo,omitempty"`
	Events    []RangeEvent `json:"events"`
}

// MatchStatus is the four-state OSV match outcome.
type MatchStatus string

const (
	StatusAffected    MatchStatus = "AFFECTED"
	StatusNotAffected MatchStatus = "NOT_AFFECTED"
	StatusUnknown     MatchStatus = "UNKNOWN"
	StatusUnsupported MatchStatus = "UNSUPPORTED"
)

// VersionAdapter abstracts ecosystem-specific exact version parse & compare.
type VersionAdapter interface {
	// Ecosystem returns "PyPI" or "npm".
	Ecosystem() string
	// ParseExact parses an exact version; returns error for ambiguous forms.
	ParseExact(v string) (any, error)
	// NormalizeExact returns the adapter's canonical exact-version spelling.
	NormalizeExact(v string) (string, error)
	// Compare compares two parsed exact versions: -1, 0, +1.
	Compare(a, b any) int
	// NormalizeLowerBound maps an introduced value to a comparable version;
	// empty means the earliest representable version.
	NormalizeLowerBound(v string) (any, error)
	// NormalizeBound maps fixed/last_affected/limit values; empty string kept
	// as-is for last_affected (absent → unbounded).
	NormalizeBound(v string) (any, error)
}

// adapterFor returns the frozen adapter for an ecosystem.
func adapterFor(ecosystem string) VersionAdapter {
	switch ecosystem {
	case EcosystemPyPI:
		return pypiAdapter{}
	case EcosystemNPM:
		return npmAdapter{}
	default:
		return nil
	}
}

func adapterProvenance(ecosystem string) (id, version string) {
	switch ecosystem {
	case EcosystemPyPI:
		return pypiAdapterID, pypiAdapterVersion
	case EcosystemNPM:
		return npmAdapterID, npmAdapterVersion
	default:
		return "", ""
	}
}

// ValidateRangeInfo validates the normalized range event semantics before a
// row crosses into VulnerabilityStore. It is exported for the storage writer
// boundary; callers must provide the package ecosystem associated with the
// affected row.
func ValidateRangeInfo(ecosystem string, info RangeInfo) error {
	adapter := adapterFor(ecosystem)
	if adapter == nil {
		return fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
	rangeType := strings.ToUpper(strings.TrimSpace(info.RangeType))
	if rangeType != "SEMVER" && rangeType != "ECOSYSTEM" && rangeType != "GIT" {
		return fmt.Errorf("unsupported range type %q", info.RangeType)
	}
	if rangeType == "GIT" && strings.TrimSpace(info.Repo) == "" {
		return fmt.Errorf("GIT range requires repo")
	}
	if rangeType == "GIT" {
		// Git events describe commit ancestry, which the package-version adapter
		// cannot order. Multiple fixed commits may close different branches.
		return validateGitRangeEvents(info.Events)
	}
	return validateRangeInfoEvents(adapter, rangeType, info.Events)
}

// matchVersionEvent evaluates one range event against the exact version.
// It returns bool for "contained" plus an interpretable flag.
func matchRange(adapter VersionAdapter, version any, events []RangeEvent) (contained, interpretable bool) {
	if len(events) == 0 {
		return false, false
	}
	// A range is an ordered sequence of introduced/closing events. Malformed
	// data is not repaired here; it is surfaced as UNKNOWN by the caller.
	intervalOpen := false
	versionInInterval := false
	affected := false
	var lower any
	var previousSequence int64
	for i, ev := range events {
		if ev.Sequence < 0 || (i > 0 && ev.Sequence <= previousSequence) {
			return false, false
		}
		previousSequence = ev.Sequence

		ends := 0
		if ev.Introduced != "" {
			ends++
		}
		if ev.Fixed != "" {
			ends++
		}
		if ev.LastAffected != "" {
			ends++
		}
		if ev.Limit != "" {
			ends++
		}
		if ends != 1 {
			return false, false
		}
		if ev.Introduced != "" {
			lo, err := adapter.NormalizeLowerBound(ev.Introduced)
			if err != nil {
				return false, false
			}
			if intervalOpen {
				return false, false
			}
			lower = lo
			intervalOpen = true
			versionInInterval = adapter.Compare(version, lo) >= 0
			continue
		}
		if !intervalOpen {
			return false, false
		}
		var hi any
		exclusive := false
		switch {
		case ev.Fixed != "":
			h, err := adapter.NormalizeBound(ev.Fixed)
			if err != nil {
				return false, false
			}
			hi, exclusive = h, true
		case ev.LastAffected != "":
			h, err := adapter.NormalizeBound(ev.LastAffected)
			if err != nil {
				return false, false
			}
			hi, exclusive = h, false
		case ev.Limit != "":
			h, err := adapter.NormalizeBound(ev.Limit)
			if err != nil {
				return false, false
			}
			hi, exclusive = h, true // limit excludes end (no fix semantics)
		default:
			continue
		}
		if hi == nil {
			return false, false
		}
		boundaryOrder := adapter.Compare(hi, lower)
		if (exclusive && boundaryOrder <= 0) || (!exclusive && boundaryOrder < 0) {
			return false, false
		}
		c := adapter.Compare(version, hi)
		if versionInInterval {
			if exclusive {
				if c < 0 {
					affected = true
				}
			} else {
				if c <= 0 {
					affected = true
				}
			}
		}
		intervalOpen = false
		versionInInterval = false
	}
	if intervalOpen && versionInInterval {
		// introduced without closing event: versions >= introduced affected.
		affected = true
	}
	return affected, true
}

// matchVersions checks the explicit `versions` list (normalized equality).
func matchVersions(adapter VersionAdapter, version any, versions []string) (bool, bool) {
	if len(versions) == 0 {
		return false, false
	}
	for _, raw := range versions {
		n, err := adapter.NormalizeExact(raw)
		if err != nil || n == "" {
			return false, false
		}
		o, err := adapter.ParseExact(n)
		if err != nil {
			return false, false
		}
		if adapter.Compare(version, o) == 0 {
			return true, true
		}
	}
	return false, true
}
