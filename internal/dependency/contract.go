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
	"context"
	"errors"
	"fmt"

	contract "example.com/linx-agent-sa/internal/contract/v1"
)

const configSchemaDigest = "a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"

func dependencyError(code contract.ErrorCode, message string, details map[string]any, cause error) error {
	if cause != nil {
		message = fmt.Sprintf("%s: %v", message, cause)
	}
	return contract.NewError(code, message, details, cause)
}

func ensureDependencyError(err error, code contract.ErrorCode, message string) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var structured contract.StructuredError
	if errors.As(err, &structured) {
		return err
	}
	return dependencyError(code, message+": "+err.Error(), nil, err)
}
