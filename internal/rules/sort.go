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

package rules

import "sort"

// SortRules orders rules by their stable identity. The input slice is sorted
// in place; use StableRules when the caller must retain its original order.
func SortRules(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].ID != rules[j].ID {
			return rules[i].ID < rules[j].ID
		}
		return rules[i].Version < rules[j].Version
	})
}

func StableRules(rules []Rule) []Rule {
	ordered := append([]Rule(nil), rules...)
	SortRules(ordered)
	return ordered
}

func (set FrozenRuleSet) StableRules() []Rule {
	return StableRules(set.Rules)
}

// SortCandidates orders selected facts by candidate identity and uses the
// subject and node IDs as deterministic tie breakers.
func SortCandidates(candidates []Candidate) {
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].ID != candidates[j].ID {
			return candidates[i].ID < candidates[j].ID
		}
		if candidates[i].SubjectID != candidates[j].SubjectID {
			return candidates[i].SubjectID < candidates[j].SubjectID
		}
		return candidates[i].Node.ID < candidates[j].Node.ID
	})
}

func StableCandidates(candidates []Candidate) []Candidate {
	ordered := append([]Candidate(nil), candidates...)
	SortCandidates(ordered)
	return ordered
}

// SortResults orders internal results by the identity used for Finding and
// Preview de-duplication.
func SortResults(results []RuleResult) {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].RuleID != results[j].RuleID {
			return results[i].RuleID < results[j].RuleID
		}
		if results[i].RuleVersion != results[j].RuleVersion {
			return results[i].RuleVersion < results[j].RuleVersion
		}
		if results[i].CandidateID != results[j].CandidateID {
			return results[i].CandidateID < results[j].CandidateID
		}
		if results[i].SubjectID != results[j].SubjectID {
			return results[i].SubjectID < results[j].SubjectID
		}
		return results[i].CaseID < results[j].CaseID
	})
}

func StableResults(results []RuleResult) []RuleResult {
	ordered := make([]RuleResult, len(results))
	copy(ordered, results)
	for index := range ordered {
		ordered[index].Evidence = StableResultEvidence(ordered[index].Evidence)
	}
	SortResults(ordered)
	return ordered
}

func SortResultEvidence(evidence []ResultEvidence) {
	sort.SliceStable(evidence, func(i, j int) bool {
		if evidence[i].ID != evidence[j].ID {
			return evidence[i].ID < evidence[j].ID
		}
		return evidence[i].Role < evidence[j].Role
	})
}

func StableResultEvidence(evidence []ResultEvidence) []ResultEvidence {
	ordered := make([]ResultEvidence, len(evidence))
	copy(ordered, evidence)
	SortResultEvidence(ordered)
	return ordered
}
