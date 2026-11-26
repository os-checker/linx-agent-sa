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

package core

import (
	"context"
	"errors"

	"example.com/linx-agent-sa/internal/common"
)

func aiFailureReason(failure CapabilityFailure) (string, error) {
	if failure.ErrorCode != "" {
		if !common.IsKnownErrorCode(failure.ErrorCode) || !isAIErrorCode(failure.ErrorCode) {
			return "", coreError(common.ErrorStoreSchemaInvalid, "invalid AI failure error code", failure.Err)
		}
		return string(failure.ErrorCode), nil
	}
	if code, ok := common.CodeOf(failure.Err); ok && isAIErrorCode(code) {
		return string(code), nil
	}
	if errors.Is(failure.Err, context.DeadlineExceeded) {
		return string(common.ErrorAITimeout), nil
	}
	return string(common.ErrorAIProviderInvalid), nil
}

func isAIErrorCode(code common.ErrorCode) bool {
	switch code {
	case common.ErrorAICredentialInvalid, common.ErrorAIInputRejected,
		common.ErrorAITLSVerificationDisabled, common.ErrorAIAuthFailed,
		common.ErrorAITimeout, common.ErrorAIRateLimited, common.ErrorAINetwork,
		common.ErrorAIProviderInvalid, common.ErrorAIProviderRefused,
		common.ErrorAIBudgetExceeded, common.ErrorAIOutputTruncated,
		common.ErrorAIOutputRejected, common.ErrorAISchemaInvalid:
		return true
	default:
		return false
	}
}
