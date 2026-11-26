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

package result

import (
	"fmt"
	"strconv"

	"example.com/linx-agent-sa/internal/common"
)

func validateReportJSONShape(value any) error {
	root, err := shapeObject(value, "", []string{
		"schema_version", "job", "artifact_profiles", "findings", "previews",
		"summary", "vulnerability_aggregation", "permission_inventory", "dependency_inventory", "ai_insights", "diagnostics", "provenance", "canonical_digest",
	}, []string{"vulnerability_aggregation", "permission_inventory", "dependency_inventory"})
	if err != nil {
		return err
	}
	if _, err := shapeObject(root["job"], "/job", []string{
		"id", "status", "artifact_type", "scan_object", "input_digest", "platform", "started_at", "completed_at", "duration_ms",
	}, []string{"artifact_type", "started_at", "completed_at", "duration_ms"}); err != nil {
		return err
	}
	if err := validateShapeArray(root, "artifact_profiles", "/artifact_profiles", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{
			"artifact_id", "kind", "confidence", "entries", "languages", "permissions",
			"tools", "endpoints", "dependencies", "evidence_ids",
		}, nil)
		return err
	}); err != nil {
		return err
	}
	if err := validateShapeArray(root, "findings", "/findings", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{
			"id", "rule_id", "rule_version", "rule_pack_id", "rule_pack_version",
			"rule_pack_digest", "title", "category", "severity", "confidence", "subject_id",
			"evidence_ids", "remediation", "origin", "status", "details",
		}, []string{"details", "rule_id", "rule_version", "rule_pack_id", "rule_pack_version", "rule_pack_digest"})
		return err
	}); err != nil {
		return err
	}
	if err := validateShapeArray(root, "previews", "/previews", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{
			"id", "rule_id", "rule_version", "rule_pack_id", "rule_pack_version",
			"rule_pack_digest", "title", "category", "confidence", "subject_id",
			"evidence_ids", "description", "origin",
		}, nil)
		return err
	}); err != nil {
		return err
	}
	if err := validateShapeArray(root, "ai_insights", "/ai_insights", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{
			"id", "title", "category", "suggested_severity", "confidence", "subject_id",
			"evidence_ids", "analysis", "remediation", "provider", "model",
			"prompt_template_version", "response_digest",
		}, nil)
		return err
	}); err != nil {
		return err
	}
	if err := validateShapeArray(root, "diagnostics", "/diagnostics", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{
			"id", "code", "level", "phase", "subject_id", "message", "limitation", "producer", "details",
		}, []string{"subject_id", "limitation", "details"})
		return err
	}); err != nil {
		return err
	}
	if err := validateSummaryJSONShape(root["summary"]); err != nil {
		return err
	}
	if value, ok := root["vulnerability_aggregation"]; ok {
		if err := validateVulnerabilityJSONShape(value); err != nil {
			return err
		}
	}
	if value, ok := root["permission_inventory"]; ok {
		if err := validatePermissionInventoryJSONShape(value); err != nil {
			return err
		}
	}
	if value, ok := root["dependency_inventory"]; ok {
		if err := validateDependencyInventoryJSONShape(value); err != nil {
			return err
		}
	}
	if err := validateProvenanceJSONShape(root["provenance"]); err != nil {
		return err
	}
	return nil
}

func validateDependencyInventoryJSONShape(value any) error {
	inventory, err := shapeObject(value, "/dependency_inventory", []string{"version", "items"}, nil)
	if err != nil {
		return err
	}
	return validateShapeArray(inventory, "items", "/dependency_inventory/items", func(value any, path string) error {
		item, err := shapeObject(value, path, []string{
			"id", "ecosystem", "normalized_name", "exact_version", "purl", "artifact_id", "owner_node_id", "source", "location", "evidence",
		}, nil)
		if err != nil {
			return err
		}
		if _, err := shapeObject(item["source"], path+"/source", []string{"uri", "pointer", "line", "direct", "manifest", "parser_version"}, []string{"line"}); err != nil {
			return err
		}
		return validateShapeArray(item, "evidence", path+"/evidence", func(value any, path string) error {
			_, err := shapeObject(value, path, []string{"id", "uri", "location", "preview"}, nil)
			return err
		})
	})
}

func validatePermissionInventoryJSONShape(value any) error {
	inventory, err := shapeObject(value, "/permission_inventory", []string{"version", "items"}, nil)
	if err != nil {
		return err
	}
	return validateShapeArray(inventory, "items", "/permission_inventory/items", func(value any, path string) error {
		item, err := shapeObject(value, path, []string{"kind", "status", "groups"}, nil)
		if err != nil {
			return err
		}
		return validateShapeArray(item, "groups", path+"/groups", func(value any, path string) error {
			group, err := shapeObject(value, path, []string{"capability", "source_type", "scope", "artifact_id", "records", "evidence"}, nil)
			if err != nil {
				return err
			}
			if err := validateShapeArray(group, "records", path+"/records", func(value any, path string) error {
				_, err := shapeObject(value, path, []string{"fact_id", "evidence_ids"}, nil)
				return err
			}); err != nil {
				return err
			}
			return validateShapeArray(group, "evidence", path+"/evidence", func(value any, path string) error {
				_, err := shapeObject(value, path, []string{"id", "uri", "location", "preview"}, nil)
				return err
			})
		})
	})
}

func validateVulnerabilityJSONShape(value any) error {
	agg, err := shapeObject(value, "/vulnerability_aggregation", []string{"advisory_hits", "alias_groups", "groups", "unmapped_finding_ids"}, nil)
	if err != nil {
		return err
	}
	return validateShapeArray(agg, "groups", "/vulnerability_aggregation/groups", func(value any, path string) error {
		group, err := shapeObject(value, path, []string{"id", "dependency_id", "package", "version", "advisories", "aliases"}, nil)
		if err != nil {
			return err
		}
		return validateShapeArray(group, "advisories", path+"/advisories", func(value any, path string) error {
			_, err := shapeObject(value, path, []string{"finding_id", "osv_id"}, nil)
			return err
		})
	})
}

func validateSummaryJSONShape(value any) error {
	summary, err := shapeObject(value, "/summary", []string{
		"job_status", "counts", "highest_severity", "fail_on_triggered", "partial_reasons", "ai_only_partial_reasons",
	}, []string{"ai_only_partial_reasons"})
	if err != nil {
		return err
	}
	counts, err := shapeObject(summary["counts"], "/summary/counts", []string{
		"findings", "previews", "ai_insights", "diagnostics", "by_severity", "by_category", "by_artifact",
	}, nil)
	if err != nil {
		return err
	}
	if _, err := shapeObject(counts["by_severity"], "/summary/counts/by_severity", []string{
		"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN",
	}, nil); err != nil {
		return err
	}
	for _, key := range []string{"by_category", "by_artifact"} {
		if _, ok := counts[key].(map[string]any); !ok {
			return shapeError("/summary/counts/"+key, "expected object")
		}
	}
	return nil
}

func validateProvenanceJSONShape(value any) error {
	provenance, err := shapeObject(value, "/provenance", []string{
		"semantic_config_digest", "ruleset", "capabilities", "parser", "dataset", "ai", "tool",
	}, []string{"ai", "tool"})
	if err != nil {
		return err
	}
	if tool, ok := provenance["tool"]; ok {
		if _, err := shapeObject(tool, "/provenance/tool", []string{"version"}, nil); err != nil {
			return err
		}
	}
	ruleset, err := shapeObject(provenance["ruleset"], "/provenance/ruleset", []string{"digest", "packs"}, nil)
	if err != nil {
		return err
	}
	if err := validateShapeArray(ruleset, "packs", "/provenance/ruleset/packs", func(value any, path string) error {
		pack, err := shapeObject(value, path, []string{
			"pack_id", "version", "source_kind", "schema_version", "engine_range", "digest", "rules",
		}, nil)
		if err != nil {
			return err
		}
		return validateShapeArray(pack, "rules", path+"/rules", func(value any, path string) error {
			_, err := shapeObject(value, path, []string{"rule_id", "version", "source_path", "digest", "output_kind", "case_output_kinds"}, []string{"case_output_kinds"})
			return err
		})
	}); err != nil {
		return err
	}
	if err := validateShapeArray(provenance, "capabilities", "/provenance/capabilities", func(value any, path string) error {
		_, err := shapeObject(value, path, []string{"id", "version", "api_version", "config_schema_digest"}, nil)
		return err
	}); err != nil {
		return err
	}
	if err := validateShapeObjectField(provenance, "parser", "/provenance/parser", []string{
		"language", "implementation", "version", "grammar_digest",
	}); err != nil {
		return err
	}
	datasetFields := []string{"dataset_id", "schema_version", "digest", "ecosystems"}
	if dataset, ok := provenance["dataset"].(map[string]any); ok && dataset["unavailable"] == true {
		datasetFields = []string{"unavailable", "ecosystems"}
	}
	if err := validateShapeObjectField(provenance, "dataset", "/provenance/dataset", datasetFields); err != nil {
		return err
	}
	if ai, exists := provenance["ai"]; exists {
		aiObject, err := shapeObject(ai, "/provenance/ai", []string{
			"enabled", "provider", "model", "prompt_template_version", "skill_prompt_template_version", "response_count", "capability_ids",
		}, []string{"provider", "model", "prompt_template_version", "skill_prompt_template_version", "response_count", "capability_ids"})
		if err != nil {
			return err
		}
		if enabled, _ := aiObject["enabled"].(bool); enabled {
			for _, key := range []string{"provider", "model", "prompt_template_version", "response_count"} {
				if _, ok := aiObject[key]; !ok {
					return shapeError("/provenance/ai/"+key, "required property is missing when ai is enabled")
				}
			}
		}
	}
	return nil
}

func validateShapeObjectField(parent map[string]any, key, path string, allowed []string) error {
	_, err := shapeObject(parent[key], path, allowed, nil)
	return err
}

func validateShapeArray(parent map[string]any, key, path string, validate func(any, string) error) error {
	values, ok := parent[key].([]any)
	if !ok {
		return shapeError(path, "expected array")
	}
	for index, value := range values {
		if err := validate(value, path+"/"+strconv.Itoa(index)); err != nil {
			return err
		}
	}
	return nil
}

func shapeObject(value any, path string, allowed, optional []string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, shapeError(path, "expected object")
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedSet[key] = struct{}{}
	}
	optionalSet := make(map[string]struct{}, len(optional))
	for _, key := range optional {
		optionalSet[key] = struct{}{}
	}
	for key := range object {
		if _, ok := allowedSet[key]; !ok {
			return nil, shapeError(path+"/"+key, "unknown property")
		}
	}
	for _, key := range allowed {
		if _, optional := optionalSet[key]; optional {
			continue
		}
		if _, exists := object[key]; !exists {
			return nil, shapeError(path+"/"+key, "required property is missing")
		}
	}
	return object, nil
}

func shapeError(path, message string) error {
	return common.NewError(common.ErrorReportSchemaInvalid, "report json shape is invalid", map[string]any{
		"path":   path,
		"reason": fmt.Sprintf("%s", message),
	}, nil)
}
