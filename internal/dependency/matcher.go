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
	"sort"
	"strings"
)

// SeveritySource is one normalized severity value from an OSV advisory.
// Score is optional because vendor labels may only carry a qualitative level.
type SeveritySource struct {
	SourcePath string        `json:"source_path,omitempty"`
	Type       string        `json:"type,omitempty"`
	RawValue   string        `json:"raw_value,omitempty"`
	Level      SeverityLevel `json:"level"`
	Score      *float64      `json:"score,omitempty"`
}

// OSV advisory-level data needed for matching (subset of the SQLite
// VulnerabilityStore rows).
type VulnerabilityCandidate struct {
	OSVID                string           `json:"osv_id"`
	DatasetID            string           `json:"dataset_id"`
	DatasetDigest        string           `json:"dataset_digest,omitempty"`
	AffectedID           string           `json:"affected_id"`
	AffectedRange        string           `json:"affected_range_id"`
	Ecosystem            string           `json:"ecosystem"`
	NormalizedPkg        string           `json:"normalized_package"`
	Versions             []string         `json:"versions,omitempty"` // explicit versions (normalized)
	Ranges               []RangeInfo      `json:"ranges,omitempty"`   // affected ranges
	Aliases              []string         `json:"aliases,omitempty"`
	AdapterID            string           `json:"adapter_id,omitempty"`
	AdapterVersion       string           `json:"adapter_version,omitempty"`
	Severity             SeverityLevel    `json:"severity,omitempty"` // compatibility fallback
	AffectedStandardCVSS []SeveritySource `json:"affected_standard_cvss,omitempty"`
	TopStandardCVSS      []SeveritySource `json:"top_standard_cvss,omitempty"`
	RecognizedVendor     []SeveritySource `json:"recognized_vendor,omitempty"`
	SourcePaths          []string         `json:"source_paths,omitempty"`
}

// SeverityLevel mirrors the shared severity enum.
type SeverityLevel string

const (
	SevCritical SeverityLevel = "CRITICAL"
	SevHigh     SeverityLevel = "HIGH"
	SevMedium   SeverityLevel = "MEDIUM"
	SevLow      SeverityLevel = "LOW"
	SevUnknown  SeverityLevel = "UNKNOWN"
)

// MatchResult is the four-state outcome for one dependency vs one advisory.
type MatchResult struct {
	OSVID              string        `json:"osv_id"`
	DatasetID          string        `json:"dataset_id"`
	DatasetDigest      string        `json:"dataset_digest,omitempty"`
	AffectedID         string        `json:"affected_id"`
	AffectedRangeID    string        `json:"affected_range_id,omitempty"`
	Status             MatchStatus   `json:"match_status"`
	EffectiveSeverity  SeverityLevel `json:"effective_severity"`
	Confidence         string        `json:"confidence"`
	MatchedBy          string        `json:"matched_by,omitempty"`
	FixedVersion       string        `json:"fixed_version,omitempty"`
	Aliases            []string      `json:"aliases,omitempty"`
	AdapterID          string        `json:"adapter_id,omitempty"`
	AdapterVersion     string        `json:"adapter_version,omitempty"`
	SeveritySourcePath string        `json:"severity_source_path,omitempty"`
	Detail             string        `json:"detail,omitempty"`
}

// MatchDependency runs the four-state matching for a single dependency
// against its frozen candidate advisories.
//
// Returns the list of per-advisory match results (only AFFECTED should be
// promoted by consumers to formal findings) plus a flag indicating whether
// any UNKNOWN/UNSUPPORTED diagnostics should be emitted.
func MatchDependency(dep Dependency, candidates []VulnerabilityCandidate) ([]MatchResult, bool) {
	adapter := adapterFor(dep.Ecosystem)
	if adapter == nil {
		return nil, true
	}
	normalizedDepName := normalizePackageName(dep.Ecosystem, dep.NormalizedName)
	if normalizedDepName == "" || dep.ExactVersion == "" {
		return nil, true
	}
	ver, err := adapter.ParseExact(dep.ExactVersion)
	if err != nil {
		// An unparseable version has no advisory identity to attach to. The
		// caller emits a diagnostic; returning a synthetic match here would
		// create an invalid VulnerabilityMatch node with an empty osv_id.
		return nil, true
	}

	var results []MatchResult
	for _, cand := range candidates {
		if cand.Ecosystem != dep.Ecosystem ||
			normalizePackageName(cand.Ecosystem, cand.NormalizedPkg) != normalizedDepName {
			continue
		}
		if outsideVersionMatchingScope(cand) {
			continue
		}
		r := matchAdvisory(adapter, ver, cand)
		if r != nil {
			results = append(results, *r)
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OSVID != results[j].OSVID {
			return results[i].OSVID < results[j].OSVID
		}
		if results[i].AffectedID != results[j].AffectedID {
			return results[i].AffectedID < results[j].AffectedID
		}
		if results[i].AffectedRangeID != results[j].AffectedRangeID {
			return results[i].AffectedRangeID < results[j].AffectedRangeID
		}
		return results[i].Status < results[j].Status
	})
	return results, hasUnknownOrUnsupported(results)
}

// A Git-only advisory has no package-version condition to evaluate. An empty
// candidate is not skipped: it may also represent quarantined invalid source
// versions, which must remain an UNKNOWN coverage failure.
func outsideVersionMatchingScope(cand VulnerabilityCandidate) bool {
	if len(cand.Versions) != 0 || len(cand.Ranges) == 0 {
		return false
	}
	for _, rg := range cand.Ranges {
		if rg.RangeType != "GIT" {
			return false
		}
	}
	return true
}

func matchAdvisory(adapter VersionAdapter, ver any, cand VulnerabilityCandidate) *MatchResult {
	severity, severityPath := selectSeverity(cand)
	adapterID, adapterVersion := adapterProvenance(cand.Ecosystem)
	if cand.AdapterID != "" {
		adapterID = cand.AdapterID
	}
	if cand.AdapterVersion != "" {
		adapterVersion = cand.AdapterVersion
	}
	base := func(status MatchStatus, rangeID, confidence, matchedBy, fixedVersion, detail string) *MatchResult {
		return &MatchResult{
			OSVID:              cand.OSVID,
			DatasetID:          cand.DatasetID,
			DatasetDigest:      cand.DatasetDigest,
			AffectedID:         cand.AffectedID,
			AffectedRangeID:    rangeID,
			Status:             status,
			EffectiveSeverity:  severity,
			Confidence:         confidence,
			MatchedBy:          matchedBy,
			FixedVersion:       fixedVersion,
			Aliases:            sortedUniqueStrings(cand.Aliases),
			AdapterID:          adapterID,
			AdapterVersion:     adapterVersion,
			SeveritySourcePath: severityPath,
			Detail:             detail,
		}
	}

	explicitPresent := len(cand.Versions) > 0
	explicitMatch := false
	explicitRangeID := cand.AffectedRange
	if explicitRangeID == "" {
		explicitRangeID = cand.AffectedID
	}
	if explicitPresent {
		var interpretable bool
		explicitMatch, interpretable = matchVersions(adapter, ver, cand.Versions)
		if !interpretable {
			rangeID := firstRangeID(orderedRanges(cand.Ranges))
			if rangeID == "" {
				rangeID = explicitRangeID
			}
			return base(StatusUnknown, rangeID, "LOW", "explicit_version", "", "unparseable explicit affected version")
		}
	}
	if len(cand.Ranges) == 0 {
		if !explicitPresent {
			return base(StatusUnknown, explicitRangeID, "LOW", "", "", "no versions or ranges")
		}
		if explicitMatch {
			return base(StatusAffected, explicitRangeID, "HIGH", "explicit_version", "", "explicit version match")
		}
		return base(StatusNotAffected, explicitRangeID, "MEDIUM", "explicit_version", "", "explicit versions do not match")
	}

	anyAffected := explicitMatch
	affectedRangeID := ""
	matchedBy := ""
	fixedVersion := ""
	if explicitMatch {
		affectedRangeID = firstRangeID(orderedRanges(cand.Ranges))
		matchedBy = "explicit_version"
	}
	hasUnknown := false
	unknownRangeID := ""
	for _, rg := range orderedRanges(cand.Ranges) {
		switch rg.RangeType {
		case "GIT":
			// The dependency is identified by a released package version, not
			// a repository commit. Other version conditions in this advisory
			// remain authoritative for this matcher.
			continue
		case "SEMVER", "ECOSYSTEM":
			detail, interp := matchRangeDetail(adapter, ver, rg.Events)
			if !interp {
				hasUnknown = true
				if unknownRangeID == "" {
					unknownRangeID = rg.RangeID
				}
				continue
			}
			if detail.affected {
				anyAffected = true
				if affectedRangeID == "" {
					affectedRangeID = rg.RangeID
				}
				if matchedBy == "" {
					matchedBy = detail.matchedBy
					fixedVersion = detail.fixedVersion
				}
			}
		default:
			hasUnknown = true
			if unknownRangeID == "" {
				unknownRangeID = rg.RangeID
			}
		}
	}
	if anyAffected {
		return base(StatusAffected, affectedRangeID, "HIGH", matchedBy, fixedVersion, "version matches affected versions or range")
	}
	if hasUnknown {
		return base(StatusUnknown, unknownRangeID, "LOW", "range", "", "uninterpretable range events")
	}
	return base(StatusNotAffected, firstRangeID(orderedRanges(cand.Ranges)), "MEDIUM", "range", "", "outside affected ranges")
}

func firstRangeID(ranges []RangeInfo) string {
	if len(ranges) == 0 {
		return ""
	}
	return ranges[0].RangeID
}

func orderedRanges(ranges []RangeInfo) []RangeInfo {
	out := append([]RangeInfo(nil), ranges...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RangeID != out[j].RangeID {
			return out[i].RangeID < out[j].RangeID
		}
		return out[i].RangeType < out[j].RangeType
	})
	return out
}

func hasUnknownOrUnsupported(results []MatchResult) bool {
	for _, r := range results {
		if r.Status == StatusUnknown || r.Status == StatusUnsupported {
			return true
		}
	}
	return false
}

func selectSeverity(cand VulnerabilityCandidate) (SeverityLevel, string) {
	if level, path, ok := highestSeverity(cand.AffectedStandardCVSS, false); ok {
		return level, path
	}
	if level, path, ok := highestSeverity(cand.TopStandardCVSS, false); ok {
		return level, path
	}
	if level, path, ok := highestSeverity(cand.RecognizedVendor, true); ok {
		return level, path
	}
	if validSeverity(cand.Severity) {
		return cand.Severity, ""
	}
	return SevUnknown, ""
}

func highestSeverity(sources []SeveritySource, vendorOnly bool) (SeverityLevel, string, bool) {
	var best SeverityLevel
	bestPath := ""
	found := false
	for _, source := range sources {
		if vendorOnly {
			if !recognizedVendorType(source.Type) {
				continue
			}
		} else if !isStandardCVSS(source.Type) {
			continue
		}
		level, ok := severityFromSource(source)
		if !ok {
			continue
		}
		if !found || severityRank(level) > severityRank(best) {
			best, bestPath, found = level, source.SourcePath, true
			continue
		}
		if found && severityRank(level) == severityRank(best) &&
			strings.Compare(source.SourcePath, bestPath) < 0 {
			bestPath = source.SourcePath
		}
	}
	return best, bestPath, found
}

func recognizedVendorType(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "github", "redhat", "ubuntu", "debian", "suse", "oracle",
		"microsoft", "google", "amazon", "rocky", "almalinux", "cisa":
		return true
	default:
		return false
	}
}

func severityFromSource(source SeveritySource) (SeverityLevel, bool) {
	if source.Score != nil {
		return severityFromScore(*source.Score)
	}
	if source.RawValue != "" {
		if score, ok := parseSeverityScore(source.RawValue, source.Type); ok {
			return severityFromScore(score)
		}
		// Do not fall back from an invalid CVSS vector or score to a
		// potentially hand-populated qualitative level.
		if isStandardCVSS(source.Type) {
			return SevUnknown, false
		}
	}
	if validSeverity(source.Level) {
		return source.Level, true
	}
	return SevUnknown, false
}

func severityFromScore(score float64) (SeverityLevel, bool) {
	if score < 0 || score > 10 {
		return SevUnknown, false
	}
	switch {
	case score >= 9.0:
		return SevCritical, true
	case score >= 7.0:
		return SevHigh, true
	case score >= 4.0:
		return SevMedium, true
	case score >= 0.1:
		return SevLow, true
	default:
		return SevUnknown, false
	}
}

func validSeverity(level SeverityLevel) bool {
	switch level {
	case SevCritical, SevHigh, SevMedium, SevLow:
		return true
	default:
		return false
	}
}

type rangeMatchDetail struct {
	affected     bool
	matchedBy    string
	fixedVersion string
}

func matchRangeDetail(adapter VersionAdapter, version any, events []RangeEvent) (rangeMatchDetail, bool) {
	if len(events) == 0 {
		return rangeMatchDetail{}, false
	}
	intervalOpen := false
	versionInInterval := false
	var lower any
	var previousSequence int64
	for i, ev := range events {
		if ev.Sequence < 0 || (i > 0 && ev.Sequence <= previousSequence) {
			return rangeMatchDetail{}, false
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
			return rangeMatchDetail{}, false
		}
		if ev.Introduced != "" {
			lo, err := adapter.NormalizeLowerBound(ev.Introduced)
			if err != nil || intervalOpen {
				return rangeMatchDetail{}, false
			}
			lower = lo
			intervalOpen = true
			versionInInterval = adapter.Compare(version, lo) >= 0
			continue
		}
		if !intervalOpen {
			return rangeMatchDetail{}, false
		}
		var hi any
		exclusive := false
		matchedBy := ""
		switch {
		case ev.Fixed != "":
			h, err := adapter.NormalizeBound(ev.Fixed)
			if err != nil {
				return rangeMatchDetail{}, false
			}
			hi, exclusive, matchedBy = h, true, "introduced-fixed"
		case ev.LastAffected != "":
			h, err := adapter.NormalizeBound(ev.LastAffected)
			if err != nil {
				return rangeMatchDetail{}, false
			}
			hi, matchedBy = h, "introduced-last_affected"
		case ev.Limit != "":
			h, err := adapter.NormalizeBound(ev.Limit)
			if err != nil {
				return rangeMatchDetail{}, false
			}
			hi, exclusive, matchedBy = h, true, "introduced-limit"
		}
		if hi == nil {
			return rangeMatchDetail{}, false
		}
		boundaryOrder := adapter.Compare(hi, lower)
		if (exclusive && boundaryOrder <= 0) || (!exclusive && boundaryOrder < 0) {
			return rangeMatchDetail{}, false
		}
		if versionInInterval {
			c := adapter.Compare(version, hi)
			if (exclusive && c < 0) || (!exclusive && c <= 0) {
				detail := rangeMatchDetail{affected: true, matchedBy: matchedBy}
				if ev.Fixed != "" {
					if normalized, err := adapter.NormalizeExact(ev.Fixed); err == nil {
						detail.fixedVersion = normalized
					} else {
						detail.fixedVersion = ev.Fixed
					}
				}
				return detail, true
			}
		}
		intervalOpen = false
		versionInInterval = false
		lower = nil
	}
	if intervalOpen && versionInInterval {
		return rangeMatchDetail{affected: true, matchedBy: "introduced-open"}, true
	}
	return rangeMatchDetail{}, true
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	result := out[:0]
	for _, value := range out {
		if value == "" || (len(result) > 0 && result[len(result)-1] == value) {
			continue
		}
		result = append(result, value)
	}
	return result
}

func severityRank(level SeverityLevel) int {
	switch level {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}
