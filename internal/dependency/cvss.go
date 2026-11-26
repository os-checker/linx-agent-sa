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
	"math"
	"strconv"
	"strings"
)

// parseSeverityScore accepts the numeric and vector encodings used by OSV
// severity sources. A vector is reduced to its CVSS base score; temporal and
// environmental metrics are intentionally not inferred.
func parseSeverityScore(raw, typ string) (float64, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, false
	}
	if score, err := strconv.ParseFloat(value, 64); err == nil && score >= 0 && score <= 10 {
		return score, true
	}
	normalizedType := normalizeSeverityType(typ)
	if normalizedType == "CVSS_V4" {
		// CVSS v4 scoring is intentionally not inferred by this v1 adapter.
		return 0, false
	}
	switch normalizedType {
	case "CVSS_V2":
		return parseCVSSV2BaseScore(value)
	case "CVSS_V3":
		return parseCVSSV3BaseScore(value)
	default:
		return 0, false
	}
}

func normalizeSeverityType(typ string) string {
	normalized := strings.ToUpper(strings.TrimSpace(typ))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, ".", "_")
	if normalized == "CVSS2" || normalized == "CVSS_V2" {
		return "CVSS_V2"
	}
	if normalized == "CVSS3" || normalized == "CVSS_V3" || normalized == "CVSS_V3_0" || normalized == "CVSS_V3_1" {
		return "CVSS_V3"
	}
	return normalized
}

func isStandardCVSS(sourceType string) bool {
	switch normalizeSeverityType(sourceType) {
	case "CVSS_V2", "CVSS_V3", "CVSS_V4":
		return true
	default:
		return false
	}
}

func parseCVSSV3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:") {
		return 0, false
	}
	if parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1" {
		return 0, false
	}
	metrics, ok := parseCVSSMetrics(parts[1:])
	if !ok {
		return 0, false
	}
	optional := map[string]string{"E": "XHFPU", "RL": "XUWTO", "RC": "XCRU", "CR": "XHML", "IR": "XHML", "AR": "XHML", "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC", "MC": "XNLH", "MI": "XNLH", "MA": "XNLH"}
	for key, values := range optional {
		if value, found := metrics[key]; found {
			if len(value) != 1 || !strings.Contains(values, value) {
				return 0, false
			}
			delete(metrics, key) // This adapter reports the base score only.
		}
	}
	if !hasExactMetricSet(metrics, map[string]bool{
		"AV": true, "AC": true, "PR": true, "UI": true, "S": true,
		"C": true, "I": true, "A": true,
	}) {
		return 0, false
	}
	av, ok := mapCVSSV3AV(metrics["AV"])
	if !ok {
		return 0, false
	}
	ac, ok := mapCVSSV3AC(metrics["AC"])
	if !ok {
		return 0, false
	}
	pr, ok := mapCVSSV3PR(metrics["PR"], metrics["S"])
	if !ok {
		return 0, false
	}
	ui, ok := mapCVSSV3UI(metrics["UI"])
	if !ok {
		return 0, false
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return 0, false
	}
	confidentiality, ok := mapCVSSV3CIA(metrics["C"])
	if !ok {
		return 0, false
	}
	integrity, ok := mapCVSSV3CIA(metrics["I"])
	if !ok {
		return 0, false
	}
	availability, ok := mapCVSSV3CIA(metrics["A"])
	if !ok {
		return 0, false
	}

	iscBase := 1 - (1-confidentiality)*(1-integrity)*(1-availability)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iscBase
	} else {
		impact = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	score := impact + exploitability
	if scope == "C" {
		score *= 1.08
	}
	if score > 10 {
		score = 10
	}
	return cvssRoundUp(score), true
}

func parseCVSSV2BaseScore(vector string) (float64, bool) {
	if strings.HasPrefix(vector, "CVSS:2.0/") {
		vector = strings.TrimPrefix(vector, "CVSS:2.0/")
	}
	parts := strings.Split(vector, "/")
	if len(parts) < 6 {
		return 0, false
	}
	metrics, ok := parseCVSSMetrics(parts)
	if !ok {
		return 0, false
	}
	if !hasExactMetricSet(metrics, map[string]bool{
		"AV": true, "AC": true, "Au": true, "C": true, "I": true, "A": true,
	}) {
		return 0, false
	}
	av, ok := mapCVSSV2AV(metrics["AV"])
	if !ok {
		return 0, false
	}
	ac, ok := mapCVSSV2AC(metrics["AC"])
	if !ok {
		return 0, false
	}
	au, ok := mapCVSSV2AU(metrics["Au"])
	if !ok {
		return 0, false
	}
	confidentiality, ok := mapCVSSV2CIA(metrics["C"])
	if !ok {
		return 0, false
	}
	integrity, ok := mapCVSSV2CIA(metrics["I"])
	if !ok {
		return 0, false
	}
	availability, ok := mapCVSSV2CIA(metrics["A"])
	if !ok {
		return 0, false
	}
	impact := 10.41 * (1 - (1-confidentiality)*(1-integrity)*(1-availability))
	if impact <= 0 {
		return 0, true
	}
	exploitability := 20 * av * ac * au
	score := ((0.6 * impact) + (0.4 * exploitability) - 1.5) * 1.176
	if score < 0 {
		score = 0
	}
	if score > 10 {
		score = 10
	}
	return cvssRoundNearest(score), true
}

func parseCVSSMetrics(parts []string) (map[string]string, bool) {
	metrics := make(map[string]string, len(parts))
	for _, part := range parts {
		pair := strings.SplitN(part, ":", 2)
		if len(pair) != 2 || pair[0] == "" || pair[1] == "" {
			return nil, false
		}
		if _, exists := metrics[pair[0]]; exists {
			return nil, false
		}
		metrics[pair[0]] = pair[1]
	}
	return metrics, true
}

func hasExactMetricSet(metrics map[string]string, expected map[string]bool) bool {
	if len(metrics) != len(expected) {
		return false
	}
	for key := range expected {
		if _, ok := metrics[key]; !ok {
			return false
		}
	}
	return true
}

func mapCVSSV3AV(value string) (float64, bool) {
	switch value {
	case "N":
		return 0.85, true
	case "A":
		return 0.62, true
	case "L":
		return 0.55, true
	case "P":
		return 0.20, true
	default:
		return 0, false
	}
}

func mapCVSSV3AC(value string) (float64, bool) {
	switch value {
	case "L":
		return 0.77, true
	case "H":
		return 0.44, true
	default:
		return 0, false
	}
}

func mapCVSSV3PR(value, scope string) (float64, bool) {
	switch scope {
	case "U":
		switch value {
		case "N":
			return 0.85, true
		case "L":
			return 0.62, true
		case "H":
			return 0.27, true
		}
	case "C":
		switch value {
		case "N":
			return 0.85, true
		case "L":
			return 0.68, true
		case "H":
			return 0.50, true
		}
	}
	return 0, false
}

func mapCVSSV3UI(value string) (float64, bool) {
	switch value {
	case "N":
		return 0.85, true
	case "R":
		return 0.62, true
	default:
		return 0, false
	}
}

func mapCVSSV3CIA(value string) (float64, bool) {
	switch value {
	case "N":
		return 0, true
	case "L":
		return 0.22, true
	case "H":
		return 0.56, true
	default:
		return 0, false
	}
}

func mapCVSSV2AV(value string) (float64, bool) {
	switch value {
	case "N":
		return 1.0, true
	case "A":
		return 0.646, true
	case "L":
		return 0.395, true
	default:
		return 0, false
	}
}

func mapCVSSV2AC(value string) (float64, bool) {
	switch value {
	case "L":
		return 0.71, true
	case "M":
		return 0.61, true
	case "H":
		return 0.35, true
	default:
		return 0, false
	}
}

func mapCVSSV2AU(value string) (float64, bool) {
	switch value {
	case "N":
		return 0.704, true
	case "S":
		return 0.603, true
	case "M":
		return 0.45, true
	default:
		return 0, false
	}
}

func mapCVSSV2CIA(value string) (float64, bool) {
	switch value {
	case "N":
		return 0, true
	case "P":
		return 0.275, true
	case "C":
		return 0.660, true
	default:
		return 0, false
	}
}

func cvssRoundUp(score float64) float64 {
	return math.Ceil((score-1e-10)*10) / 10
}

func cvssRoundNearest(score float64) float64 {
	return math.Round(score*10) / 10
}
