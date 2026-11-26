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
	"context"
	"errors"

	"example.com/linx-agent-sa/internal/common"
)

func moduleError(code common.ErrorCode, message string, cause error, details map[string]any) error {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	return common.NewError(code, message, details, cause)
}

func errorCode(err error) common.ErrorCode {
	if code, ok := common.CodeOf(err); ok {
		return code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return common.ErrorAITimeout
	}
	return common.ErrorAIProviderInvalid
}

func isStoreFailure(err error) bool {
	code, ok := common.CodeOf(err)
	if !ok {
		return false
	}
	switch code {
	case common.ErrorStoreIO, common.ErrorStoreSchemaInvalid, common.ErrorStoreReferenceInvalid, common.ErrorStoreIDConflict:
		return true
	default:
		return false
	}
}
