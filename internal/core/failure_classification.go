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
	"errors"
	"strings"

	"example.com/linx-agent-sa/internal/common"
)

// capabilityErrorClass describes the error itself. A core capability is fatal
// independently of this result; isolated core callback failures can still emit
// diagnostics, whereas contract/storage failures must not write to the graph.
type capabilityErrorClass struct {
	Fatal bool
	Code  common.ErrorCode
}

// classifyCapabilityError examines each node, including every joined branch.
// Only the exact scheduler-owned synthetic STORE_IO_ERROR wrapper is exempt.
// The lexically smallest fatal code represents the failure independently of
// join order. Nonfatal errors retain their first code (or the existing fallback).
func classifyCapabilityError(err error) capabilityErrorClass {
	var result capabilityErrorClass
	record := func(code common.ErrorCode, fatal bool) {
		if fatal {
			if !result.Fatal || code < result.Code {
				result.Code = code
			}
			result.Fatal = true
		} else if result.Code == "" {
			result.Code = code
		}
	}
	var visit func(error)
	visit = func(current error) {
		if current == nil {
			return
		}
		if local, ok := current.(*localTaskFailure); ok {
			record(common.ErrorStoreIO, false)
			visit(errors.Unwrap(local.error))
			return
		}
		if structured, ok := current.(common.StructuredError); ok {
			code := structured.Code()
			fatal := false
			if common.IsKnownErrorCode(code) {
				switch code {
				case common.ErrorStoreIO, common.ErrorStoreReferenceInvalid, common.ErrorStoreIDConflict, common.ErrorRuleDigestMismatch:
					fatal = true
				default:
					fatal = strings.HasSuffix(string(code), "_SCHEMA_INVALID")
				}
			}
			record(code, fatal)
		}
		switch wrapped := current.(type) {
		case interface{ Unwrap() []error }:
			for _, child := range wrapped.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			visit(wrapped.Unwrap())
		}
	}
	visit(err)
	if err != nil && result.Code == "" {
		result.Code = common.ErrorStoreIO
	}
	return result
}
