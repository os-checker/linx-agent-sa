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

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

var (
	ErrInvalidEvidence      = errors.New("rules: invalid evidence")
	ErrInsufficientEvidence = errors.New("rules: insufficient evidence")
	ErrEvidenceConflict     = errors.New("rules: conflicting duplicate evidence")
)

func ResolveAndValidateEvidence(ctx context.Context, policy EvidencePolicy, candidate Candidate) ([]ResultEvidence, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	unique := make(map[string]contract.Evidence, len(candidate.Evidence))
	for _, evidence := range candidate.Evidence {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := validateEvidence(evidence, policy.RequireLocatable, candidate.EvidenceLocatable[evidence.ID]); err != nil {
			return nil, err
		}
		previous, exists := unique[evidence.ID]
		if !exists {
			unique[evidence.ID] = evidence
			continue
		}
		if !reflect.DeepEqual(previous, evidence) {
			return nil, fmt.Errorf("%w: %s", ErrEvidenceConflict, evidence.ID)
		}
	}
	if len(unique) < policy.MinCount {
		return nil, fmt.Errorf("%w: got=%d want=%d", ErrInsufficientEvidence, len(unique), policy.MinCount)
	}

	evidenceList := make([]contract.Evidence, 0, len(unique))
	for _, evidence := range unique {
		evidenceList = append(evidenceList, evidence)
	}
	sort.Slice(evidenceList, func(i, j int) bool { return evidenceList[i].ID < evidenceList[j].ID })

	result := make([]ResultEvidence, 0, len(evidenceList))
	for index, evidence := range evidenceList {
		role := candidate.EvidenceRoles[evidence.ID]
		if role == "" {
			role = policy.Roles[min(index, len(policy.Roles)-1)]
		}
		if !containsRole(policy.Roles, role) {
			return nil, fmt.Errorf("%w: evidence %q has unsupported role %q", ErrInvalidEvidence, evidence.ID, role)
		}
		result = append(result, ResultEvidence{ID: evidence.ID, Role: role})
	}
	if candidate.Node.Type == "LocalFlow" {
		for _, required := range []string{"source", "path", "sink"} {
			found := false
			for _, ev := range result {
				if ev.Role == required {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("%w: LocalFlow role %s is missing", ErrInsufficientEvidence, required)
			}
		}
	}
	return result, nil
}

func ValidateEvidence(ctx context.Context, policy EvidencePolicy, candidate Candidate) ([]ResultEvidence, error) {
	return ResolveAndValidateEvidence(ctx, policy, candidate)
}

func validateEvidence(evidence contract.Evidence, requireLocatable, evidenceLocatable bool) error {
	if !validStableID(evidence.ID, "evidence:") || !validStableID(evidence.ArtifactID, "artifact:") || !validStableID(evidence.SourceNodeID, "node:") || len(evidence.Digest) != 64 || !isHex(evidence.Digest) || !strings.HasPrefix(evidence.URI, "artifact:///") {
		return fmt.Errorf("%w: invalid identity or source for %q", ErrInvalidEvidence, evidence.ID)
	}
	if requireLocatable && !evidenceLocatable {
		return fmt.Errorf("%w: evidence %q is not locatable", ErrInvalidEvidence, evidence.ID)
	}
	if evidence.FactLevel != contract.FactObservation && evidence.FactLevel != contract.FactInference && evidence.FactLevel != contract.FactUnresolved {
		return fmt.Errorf("%w: evidence %q has invalid fact level", ErrInvalidEvidence, evidence.ID)
	}
	switch evidence.Confidence {
	case contract.ConfidenceHigh, contract.ConfidenceMedium, contract.ConfidenceLow:
	default:
		return fmt.Errorf("%w: evidence %q has invalid confidence", ErrInvalidEvidence, evidence.ID)
	}
	return nil
}

func validStableID(value, prefix string) bool {
	return strings.HasPrefix(value, prefix) && len(value) == len(prefix)+64 && isHex(value[len(prefix):])
}

func isHex(value string) bool {
	if len(value) == 0 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func containsRole(roles []string, wanted string) bool {
	for _, role := range roles {
		if role == wanted {
			return true
		}
	}
	return false
}

func min(left, right int) int {
	if left < right {
		return left
	}
	return right
}
