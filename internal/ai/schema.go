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

package ai

import (
	"encoding/json"

	"example.com/linx-agent-sa/internal/common"
	contract "example.com/linx-agent-sa/internal/contract/v1"
)

func validateRequestSchema(schema *common.SchemaValidator, request contract.AIRequest) error {
	if schema == nil {
		return moduleError(common.ErrorStoreSchemaInvalid, "AI schema validator is missing", nil, nil)
	}
	if result := schema.Validate(common.SchemaAIRequest, request); !result.Valid {
		return moduleError(common.ErrorAISchemaInvalid, "AI request failed schema validation", nil, map[string]any{"issue_count": len(result.Issues)})
	}
	return nil
}

func validateRawResponseSchema(schema *common.SchemaValidator, content json.RawMessage) error {
	if schema == nil {
		return moduleError(common.ErrorStoreSchemaInvalid, "AI schema validator is missing", nil, nil)
	}
	if result := schema.Validate(common.SchemaAIResponse, content); !result.Valid {
		return moduleError(common.ErrorAISchemaInvalid, "AI response failed schema validation", nil, map[string]any{"issue_count": len(result.Issues)})
	}
	return nil
}

func validateResponseSchema(schema *common.SchemaValidator, response contract.AIResponse) error {
	if schema == nil {
		return moduleError(common.ErrorStoreSchemaInvalid, "AI schema validator is missing", nil, nil)
	}
	if result := schema.Validate(common.SchemaAIResponse, response); !result.Valid {
		return moduleError(common.ErrorAISchemaInvalid, "AI response failed schema validation", nil, map[string]any{"issue_count": len(result.Issues)})
	}
	for _, insight := range response.Insights {
		if result := schema.Validate(common.SchemaAIResponseInsight, insight); !result.Valid {
			return moduleError(common.ErrorAISchemaInvalid, "AI response insight failed schema validation", nil, map[string]any{"issue_count": len(result.Issues)})
		}
	}
	return nil
}
